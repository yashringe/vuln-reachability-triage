package io.github.yashringe.reachability.adapter.out.report;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.github.yashringe.reachability.application.model.TriageReport;
import io.github.yashringe.reachability.application.port.ReportRenderer;
import io.github.yashringe.reachability.domain.model.Coordinates;
import io.github.yashringe.reachability.domain.model.Finding;
import io.github.yashringe.reachability.domain.model.FixRecommendation;

import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.UUID;

/**
 * OpenVEX 0.2.0: one statement per finding, so scanners that read VEX (Trivy, Grype and others)
 * can drop alerts that this analysis showed to be unreachable.
 * <ul>
 *   <li>NOT_REACHABLE → {@code not_affected} with justification {@code vulnerable_code_not_in_execute_path}.
 *       Only findings that met the strict rules of the triage policy get it.</li>
 *   <li>REACHABLE → {@code affected} with the fix as action statement.</li>
 *   <li>UNKNOWN → {@code under_investigation}: the tool does not claim anything it could not show.</li>
 * </ul>
 */
public final class OpenVexReport implements ReportRenderer {

    public static final String CONTEXT = "https://openvex.dev/ns/v0.2.0";

    private final ObjectMapper mapper;
    private final String toolVersion;
    private final String author;
    private final String productOverride;

    /**
     * @param author          who stands behind the statements, e.g. a team name or e-mail
     * @param productOverride product identifier; null derives a Maven purl from the SBOM's root component
     */
    public OpenVexReport(ObjectMapper mapper, String toolVersion, String author, String productOverride) {
        this.mapper = mapper.copy().enable(SerializationFeature.INDENT_OUTPUT);
        this.toolVersion = toolVersion;
        this.author = author;
        this.productOverride = productOverride;
    }

    @Override
    public String format() {
        return "openvex";
    }

    @Override
    public String render(TriageReport report) {
        String product = productOverride != null ? productOverride : product(report.application());
        ObjectNode root = mapper.createObjectNode();
        root.put("@context", CONTEXT);
        root.put("@id", "urn:uuid:" + documentId(report, product));
        root.put("author", author);
        root.put("timestamp", report.generatedAt().toString());
        root.put("version", 1);
        root.put("tooling", "vuln-reachability-triage " + toolVersion);
        ArrayNode statements = root.putArray("statements");
        for (Finding f : report.findings()) {
            ObjectNode statement = statements.addObject();
            ObjectNode vulnerability = statement.putObject("vulnerability");
            vulnerability.put("name", f.advisory().displayId());
            Set<String> aliases = new LinkedHashSet<>();
            aliases.add(f.advisory().id());
            aliases.addAll(f.advisory().aliases());
            aliases.remove(f.advisory().displayId());
            if (!aliases.isEmpty()) {
                aliases.forEach(vulnerability.putArray("aliases")::add);
            }
            ObjectNode productNode = statement.putArray("products").addObject();
            productNode.put("@id", product);
            productNode.putArray("subcomponents").addObject().put("@id", purl(f.dependency().coordinates()));
            switch (f.verdict()) {
                case NOT_REACHABLE -> {
                    statement.put("status", "not_affected");
                    statement.put("justification", "vulnerable_code_not_in_execute_path");
                    statement.put("impact_statement", (f.reason() + " " + f.catalogNote()).strip());
                }
                case REACHABLE -> {
                    statement.put("status", "affected");
                    statement.put("action_statement", action(report, f));
                    statement.put("status_notes", f.reason() + " Call path: " + f.path().getFirst().display()
                            + " → … → " + f.path().getLast().display());
                }
                case UNKNOWN -> {
                    statement.put("status", "under_investigation");
                    statement.put("status_notes", f.reason());
                }
            }
        }
        try {
            return mapper.writeValueAsString(root) + "\n";
        } catch (JsonProcessingException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static String action(TriageReport report, Finding f) {
        return report.fixPlan().stream()
                .filter(r -> r.dependency().coordinates().equals(f.dependency().coordinates()))
                .map(FixRecommendation::instruction)
                .findFirst()
                .orElse(f.fixVersion() == null ? "No fixed version is known; see the advisory."
                        : "Upgrade to " + f.fixVersion() + " or later.");
    }

    /** The application's purl if its name is Maven coordinates, else a generic purl. */
    static String product(String application) {
        String[] parts = application.split(":");
        if (parts.length == 3) {
            try {
                return purl(new Coordinates(parts[0], parts[1], parts[2]));
            } catch (IllegalArgumentException e) {
                // not coordinates after all
            }
        }
        return "pkg:generic/" + encode(application);
    }

    static String purl(Coordinates c) {
        return "pkg:maven/" + encode(c.groupId()) + "/" + encode(c.artifactId()) + "@" + encode(c.version());
    }

    /** Percent-encodes everything except letters, digits and {@code . - _ ~} (purl spec). */
    static String encode(String text) {
        StringBuilder out = new StringBuilder();
        for (byte b : text.getBytes(StandardCharsets.UTF_8)) {
            char c = (char) (b & 0xff);
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || ".-_~".indexOf(c) >= 0) {
                out.append(c);
            } else {
                out.append('%').append(String.format("%02X", b & 0xff));
            }
        }
        return out.toString();
    }

    /** Same report content, same id; a new run gives a new id because the timestamp changes. */
    private static UUID documentId(TriageReport report, String product) {
        StringBuilder seed = new StringBuilder(product).append('|').append(report.generatedAt());
        report.findings().forEach(f -> seed.append('|').append(f.advisory().id()).append(f.verdict()));
        return UUID.nameUUIDFromBytes(seed.toString().getBytes(StandardCharsets.UTF_8));
    }
}
