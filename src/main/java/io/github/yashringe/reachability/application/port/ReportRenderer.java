package io.github.yashringe.reachability.application.port;

import io.github.yashringe.reachability.application.model.TriageReport;

/** Turns a report into a file format (Markdown, JSON, SARIF). */
public interface ReportRenderer {

    String format();

    String render(TriageReport report);
}
