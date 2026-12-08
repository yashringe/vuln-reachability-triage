package io.github.yashringe.reachability.adapter.out.report;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.github.yashringe.reachability.application.model.TriageReport;
import io.github.yashringe.reachability.application.port.ReportRenderer;
import io.github.yashringe.reachability.domain.model.Advisory;
import io.github.yashringe.reachability.domain.model.Dependency;
import io.github.yashringe.reachability.domain.model.Finding;
import io.github.yashringe.reachability.domain.model.FixRecommendation;
import io.github.yashringe.reachability.domain.model.MethodRef;
import io.github.yashringe.reachability.domain.model.VulnerableSymbol;

import java.io.UncheckedIOException;
import java.util.Locale;

/** Machine-readable report with a versioned, explicit schema (no reflection on domain classes). */
public final class JsonReport implements ReportRenderer {

    public static final int SCHEMA_VERSION = 1;

    private final ObjectMapper mapper;
    private final String toolVersion;

    public JsonReport(ObjectMapper mapper, String toolVersion) {
        this.mapper = mapper.copy().enable(SerializationFeature.INDENT_OUTPUT);
        this.toolVersion = toolVersion;
    }

    @Override
    public String format() {
        return "json";
    }

    @Override
    public String render(TriageReport report) {
        ObjectNode root = mapper.createObjectNode();
        root.put("schemaVersion", SCHEMA_VERSION);
        root.putObject("tool").put("name", "vuln-reachability-triage").put("version", toolVersion);
        root.put("application", report.application());
        root.put("generatedAt", report.generatedAt().toString());
        root.put("symbolAdvisor", report.symbolAdvisor());
        TriageReport.Statistics s = report.statistics();
        root.putObject("statistics")
                .put("dependencies", s.dependencies())
                .put("vulnerableDependencies", s.vulnerableDependencies())
                .put("advisories", s.advisories())
                .put("jarsAnalysed", s.jarsAnalysed())
                .put("jarsMissing", s.jarsMissing())
                .put("applicationClasses", s.applicationClasses())
                .put("methodsVisited", s.methodsVisited())
                .put("analysisComplete", s.analysisComplete())
                .put("modelCalls", s.modelCalls());
        ArrayNode findings = root.putArray("findings");
        for (Finding f : report.findings()) {
            ObjectNode node = findings.addObject();
            dependency(node.putObject("dependency"), f.dependency());
            Advisory a = f.advisory();
            ObjectNode advisory = node.putObject("advisory");
            advisory.put("id", a.id()).put("displayId", a.displayId()).put("summary", a.summary())
                    .put("severity", a.severity().name().toLowerCase(Locale.ROOT));
            if (a.score() == null) {
                advisory.putNull("cvssScore");
            } else {
                advisory.put("cvssScore", a.score());
            }
            a.aliases().forEach(advisory.putArray("aliases")::add);
            a.references().forEach(advisory.putArray("references")::add);
            node.put("verdict", f.verdict().name().toLowerCase(Locale.ROOT));
            node.put("reason", f.reason());
            node.put("catalogNote", f.catalogNote());
            if (f.explanation() == null) {
                node.putNull("modelExplanation");
            } else {
                node.put("modelExplanation", f.explanation());
            }
            ArrayNode symbols = node.putArray("vulnerableMethods");
            for (VulnerableSymbol symbol : f.symbols()) {
                symbols.addObject().put("class", symbol.className()).put("method", symbol.method())
                        .put("source", symbol.source().name().toLowerCase(Locale.ROOT));
            }
            ArrayNode path = node.putArray("callPath");
            for (MethodRef m : f.path()) {
                path.add(m.display());
            }
            if (f.accepted()) {
                ObjectNode acceptance = node.putObject("acceptedRisk");
                acceptance.put("reason", f.acceptance().reason()).put("expires", f.acceptance().expires().toString());
                if (f.acceptance().reference() != null) {
                    acceptance.put("reference", f.acceptance().reference());
                }
            } else {
                node.putNull("acceptedRisk");
            }
            if (f.fixVersion() == null) {
                node.putNull("fixVersion");
            } else {
                node.put("fixVersion", f.fixVersion());
            }
        }
        ArrayNode plan = root.putArray("fixPlan");
        for (FixRecommendation r : report.fixPlan()) {
            ObjectNode node = plan.addObject();
            dependency(node.putObject("dependency"), r.dependency());
            if (r.targetVersion() == null) {
                node.putNull("targetVersion");
            } else {
                node.put("targetVersion", r.targetVersion());
            }
            node.put("instruction", r.instruction());
            node.put("mostUrgentVerdict", r.mostUrgent().name().toLowerCase(Locale.ROOT));
            r.advisoryIds().forEach(node.putArray("advisories")::add);
        }
        report.warnings().forEach(root.putArray("warnings")::add);
        try {
            return mapper.writeValueAsString(root) + "\n";
        } catch (JsonProcessingException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static void dependency(ObjectNode node, Dependency d) {
        node.put("groupId", d.coordinates().groupId()).put("artifactId", d.coordinates().artifactId())
                .put("version", d.coordinates().version()).put("direct", d.direct());
        d.via().forEach(c -> node.withArray("via").add(c.display()));
    }
}
