package io.github.yashringe.reachability.adapter.out.report;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.github.yashringe.reachability.application.model.TriageReport;
import io.github.yashringe.reachability.application.port.ReportRenderer;
import io.github.yashringe.reachability.domain.model.Advisory;
import io.github.yashringe.reachability.domain.model.Finding;
import io.github.yashringe.reachability.domain.model.MethodRef;
import io.github.yashringe.reachability.domain.model.Verdict;

import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.net.URI;
import java.net.URISyntaxException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * SARIF 2.1.0 for GitHub code scanning. Reachable findings are errors, unknown ones warnings and
 * not reachable ones notes, so code scanning alerts follow the triage instead of raw CVE counts.
 */
public final class SarifReport implements ReportRenderer {

    private final ObjectMapper mapper;
    private final String toolVersion;
    private final String manifestPath;
    private final ManifestLines manifestLines;

    /** @param manifestPath file the results point at, relative to the repository root, e.g. "pom.xml" */
    public SarifReport(ObjectMapper mapper, String toolVersion, String manifestPath) {
        this.mapper = mapper.copy().enable(SerializationFeature.INDENT_OUTPUT);
        this.toolVersion = toolVersion;
        this.manifestPath = artifactUri(manifestPath);
        this.manifestLines = ManifestLines.read(Path.of(manifestPath));
    }

    /**
     * SARIF wants a URI: forward slashes, no "./", spaces and non-ASCII characters percent-encoded.
     * A Windows path such as {@code examples\app\pom.xml} would otherwise not match any file.
     */
    static String artifactUri(String manifestPath) {
        String path = manifestPath.replace('\\', '/');
        while (path.startsWith("./")) {
            path = path.substring(2);
        }
        boolean drive = path.matches("[A-Za-z]:/.*");
        try {
            String encoded = new URI(null, null, drive ? "/" + path : path, null).toASCIIString();
            return drive || path.startsWith("/") ? "file://" + encoded : encoded;
        } catch (URISyntaxException e) {
            return path;
        }
    }

    @Override
    public String format() {
        return "sarif";
    }

    @Override
    public String render(TriageReport report) {
        ObjectNode root = mapper.createObjectNode();
        root.put("$schema", "https://json.schemastore.org/sarif-2.1.0.json");
        root.put("version", "2.1.0");
        ObjectNode run = root.putArray("runs").addObject();
        ObjectNode driver = run.putObject("tool").putObject("driver");
        driver.put("name", "vuln-reachability-triage").put("semanticVersion", semantic(toolVersion))
                .put("informationUri", "https://github.com/yashringe/vuln-reachability-triage");
        ArrayNode rules = driver.putArray("rules");
        Map<String, Integer> ruleIndex = new LinkedHashMap<>();
        ArrayNode results = run.putArray("results");
        for (Finding f : report.findings()) {
            Advisory a = f.advisory();
            String ruleId = a.displayId();
            Integer index = ruleIndex.get(ruleId);
            if (index == null) {
                index = ruleIndex.size();
                ruleIndex.put(ruleId, index);
                rule(rules.addObject(), a);
            }
            ObjectNode result = results.addObject();
            result.put("ruleId", ruleId).put("ruleIndex", index).put("level", level(f.verdict()));
            result.putObject("message").put("text", message(f));
            ObjectNode location = result.putArray("locations").addObject().putObject("physicalLocation");
            location.putObject("artifactLocation").put("uri", manifestPath);
            location.putObject("region").put("startLine", manifestLines.lineOf(f.dependency()));
            result.putObject("partialFingerprints").put("dependencyAdvisory/v1",
                    sha256(f.dependency().coordinates().packageName() + "|" + a.id()));
            if (f.accepted()) {
                // SARIF's own way to say "known and accepted", so viewers can hide it
                result.putArray("suppressions").addObject().put("kind", "external").put("status", "accepted")
                        .put("justification", f.acceptance().describe());
            }
            ObjectNode properties = result.putObject("properties");
            properties.put("verdict", f.verdict().name().toLowerCase(Locale.ROOT));
            properties.put("dependency", f.dependency().coordinates().display());
            if (f.fixVersion() != null) {
                properties.put("fixVersion", f.fixVersion());
            }
            ArrayNode path = properties.putArray("callPath");
            f.path().stream().map(MethodRef::display).forEach(path::add);
        }
        try {
            return mapper.writeValueAsString(root) + "\n";
        } catch (JsonProcessingException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static void rule(ObjectNode rule, Advisory a) {
        rule.put("id", a.displayId());
        rule.putObject("shortDescription").put("text", a.summary().isBlank() ? a.displayId() : a.summary());
        rule.put("helpUri", "https://osv.dev/vulnerability/" + a.id());
        ObjectNode properties = rule.putObject("properties");
        ArrayNode tags = properties.putArray("tags");
        tags.add("security");
        tags.add("vulnerability");
        if (a.score() != null) {
            // GitHub maps this to critical/high/medium/low
            properties.put("security-severity", String.format(Locale.ROOT, "%.1f", a.score()));
        }
    }

    private static String message(Finding f) {
        StringBuilder text = new StringBuilder();
        text.append(f.advisory().displayId()).append(" in ").append(f.dependency().coordinates().display())
                .append(": ").append(f.verdict().name().toLowerCase(Locale.ROOT).replace('_', ' ')).append(". ")
                .append(f.reason());
        if (!f.path().isEmpty()) {
            text.append(" Path: ").append(f.path().getFirst().display()).append(" → … → ")
                    .append(f.path().getLast().display()).append(" (").append(f.path().size()).append(" steps).");
        }
        if (f.fixVersion() != null) {
            text.append(" Fixed in ").append(f.fixVersion()).append('.');
        }
        return text.toString();
    }

    private static String level(Verdict verdict) {
        return switch (verdict) {
            case REACHABLE -> "error";
            case UNKNOWN -> "warning";
            case NOT_REACHABLE -> "note";
        };
    }

    private static String semantic(String version) {
        return version.matches("\\d+\\.\\d+\\.\\d+.*") ? version : "0.0.0";
    }

    private static String sha256(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
