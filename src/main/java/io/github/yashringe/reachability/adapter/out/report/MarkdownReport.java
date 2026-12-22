package io.github.yashringe.reachability.adapter.out.report;

import io.github.yashringe.reachability.application.model.TriageReport;
import io.github.yashringe.reachability.application.port.ReportRenderer;
import io.github.yashringe.reachability.domain.model.Advisory;
import io.github.yashringe.reachability.domain.model.Finding;
import io.github.yashringe.reachability.domain.model.FixRecommendation;
import io.github.yashringe.reachability.domain.model.MethodRef;
import io.github.yashringe.reachability.domain.model.Verdict;

import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Locale;

/** Report for people: pull request comments, job summaries, terminals. */
public final class MarkdownReport implements ReportRenderer {

    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm 'UTC'")
            .withZone(ZoneOffset.UTC);
    private static final int MAX_PATH_STEPS = 25;

    private final String toolVersion;

    public MarkdownReport(String toolVersion) {
        this.toolVersion = toolVersion;
    }

    @Override
    public String format() {
        return "markdown";
    }

    @Override
    public String render(TriageReport report) {
        StringBuilder md = new StringBuilder();
        TriageReport.Statistics s = report.statistics();
        md.append("# Vulnerability reachability: ").append(text(report.application())).append("\n\n");
        md.append("| Reachable | Unknown | Not reachable | Vulnerable dependencies | Dependencies |\n");
        md.append("|---:|---:|---:|---:|---:|\n");
        md.append("| ").append(report.count(Verdict.REACHABLE)).append(" | ").append(report.count(Verdict.UNKNOWN))
                .append(" | ").append(report.count(Verdict.NOT_REACHABLE)).append(" | ")
                .append(s.vulnerableDependencies()).append(" | ").append(s.dependencies()).append(" |\n\n");

        if (report.findings().isEmpty()) {
            md.append("No known vulnerabilities in the dependencies.\n\n");
        }
        long accepted = report.findings().stream().filter(Finding::accepted).count();
        if (accepted > 0) {
            md.append(accepted == 1 ? "1 finding is" : accepted + " findings are")
                    .append(" accepted as a known risk until a date; accepted findings do not fail the build.\n\n");
        }
        if (!report.fixPlan().isEmpty()) {
            md.append("## Fix plan\n\n| Priority | Dependency | Change | Advisories |\n|---|---|---|---|\n");
            for (FixRecommendation r : report.fixPlan()) {
                md.append("| ").append(label(r.mostUrgent())).append(" · ").append(r.highestSeverity().name()
                        .toLowerCase(Locale.ROOT)).append(" | `").append(r.dependency().coordinates().display())
                        .append("` | ").append(cell(r.instruction())).append(" | ")
                        .append(cell(String.join(", ", r.advisoryIds()))).append(" |\n");
            }
            md.append('\n');
        }
        for (Verdict verdict : Verdict.values()) {
            List<Finding> group = report.findings().stream().filter(f -> f.verdict() == verdict).toList();
            if (group.isEmpty()) {
                continue;
            }
            md.append("## ").append(label(verdict)).append(" (").append(group.size()).append(")\n\n");
            for (Finding f : group) {
                finding(md, f);
            }
        }
        if (!report.warnings().isEmpty()) {
            md.append("## Analysis notes\n\n");
            report.warnings().forEach(w -> md.append("- ").append(text(w)).append('\n'));
            md.append('\n');
        }
        md.append("---\n_").append(plural(s.applicationClasses(), "application class", "application classes"))
                .append(", ").append(plural(s.jarsAnalysed(), "jar", "jars")).append(" analysed, ")
                .append(plural(s.methodsVisited(), "method", "methods")).append(" reachable")
                .append(s.analysisComplete() ? "" : " (analysis incomplete)")
                .append(". Model: ").append(text(report.symbolAdvisor()))
                .append(s.modelCalls() > 0 ? " (" + s.modelCalls() + " calls)" : "")
                .append(". vuln-reachability-triage ").append(text(toolVersion)).append(", ")
                .append(TIME.format(report.generatedAt())).append("._\n");
        return md.toString();
    }

    private static void finding(StringBuilder md, Finding f) {
        Advisory a = f.advisory();
        md.append("### ").append(text(a.displayId())).append(" in `").append(f.dependency().coordinates().display())
                .append("`\n\n");
        md.append("**").append(a.severity().name().toLowerCase(Locale.ROOT)).append("**");
        if (a.score() != null) {
            md.append(" (CVSS ").append(String.format(Locale.ROOT, "%.1f", a.score())).append(')');
        }
        md.append(" · ").append(f.dependency().direct() ? "direct" : "transitive").append(" dependency");
        if (!f.dependency().via().isEmpty()) {
            md.append(" via ").append(String.join(" → ", f.dependency().via().stream()
                    .map(c -> "`" + code(c.display()) + "`").toList()));
        }
        if (f.fixVersion() != null) {
            md.append(" · fixed in ").append(text(f.fixVersion()));
        }
        md.append("\n\n");
        if (!a.summary().isBlank()) {
            md.append("> ").append(text(a.summary())).append("\n\n");
        }
        md.append(text(f.reason())).append('\n');
        if (!f.path().isEmpty()) {
            md.append("\nCall path:\n\n");
            List<MethodRef> path = f.path();
            int shown = Math.min(path.size(), MAX_PATH_STEPS);
            for (int i = 0; i < shown; i++) {
                md.append(i + 1).append(". `").append(code(path.get(i).display())).append("`\n");
            }
            if (path.size() > shown) {
                md.append("\n_…and ").append(path.size() - shown).append(" more steps._\n");
            }
        }
        if (!f.symbols().isEmpty()) {
            md.append("\nVulnerable methods");
            md.append(f.usesModelSymbols() ? " (suggested by the model, checked against the jar)" : " (reviewed catalog)");
            md.append(": ").append(String.join(", ", f.symbols().stream().map(sym -> "`" + code(sym.display()) + "`")
                    .toList())).append('\n');
        }
        if (!f.catalogNote().isBlank()) {
            md.append("\n").append(text(f.catalogNote())).append('\n');
        }
        if (f.accepted()) {
            md.append("\n**Accepted risk**, ").append(text(f.acceptance().describe())).append(" — does not fail the build.\n");
        }
        if (f.explanation() != null) {
            md.append("\n_Model's explanation (check before acting):_ ").append(text(f.explanation())).append('\n');
        }
        md.append('\n');
    }

    private static String plural(int count, String one, String many) {
        return count + " " + (count == 1 ? one : many);
    }

    private static String label(Verdict verdict) {
        return switch (verdict) {
            case REACHABLE -> "Reachable";
            case UNKNOWN -> "Unknown";
            case NOT_REACHABLE -> "Not reachable";
        };
    }

    /** Neutralises Markdown and HTML from external text (advisories, models). */
    static String text(String value) {
        return value.replace("\r", "").replace("\n", " ").replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;").replace("[", "\\[").replace("]", "\\]").replace("`", "'")
                .replace("@", "@​");
    }

    private static String cell(String value) {
        return text(value).replace("|", "\\|");
    }

    private static String code(String value) {
        return value.replace("`", "'");
    }
}
