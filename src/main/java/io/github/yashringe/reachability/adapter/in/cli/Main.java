package io.github.yashringe.reachability.adapter.in.cli;

import io.github.yashringe.reachability.application.model.TriageReport;
import io.github.yashringe.reachability.application.port.AdvisorySource;
import io.github.yashringe.reachability.application.port.InputException;
import io.github.yashringe.reachability.application.port.ReportRenderer;
import io.github.yashringe.reachability.config.Bootstrap;
import io.github.yashringe.reachability.config.ScanOptions;
import io.github.yashringe.reachability.domain.model.Finding;
import io.github.yashringe.reachability.domain.model.Verdict;

import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Command line entry point. Maps outcomes to exit codes; everything else lives behind the service. */
public final class Main {

    public static final int OK = 0;
    public static final int POLICY_FAILED = 1;
    public static final int INVALID_INPUT = 2;
    public static final int ERROR = 3;

    private Main() {
    }

    public static void main(String[] args) {
        // Reports contain non-ASCII characters (arrows, names); without this a POSIX locale turns them into "?"
        PrintStream out = new PrintStream(new FileOutputStream(FileDescriptor.out), true, StandardCharsets.UTF_8);
        PrintStream err = new PrintStream(new FileOutputStream(FileDescriptor.err), true, StandardCharsets.UTF_8);
        System.exit(run(args, out, err, System.getenv(), Clock.systemUTC()));
    }

    /**
     * Runs the command. Never throws: an unexpected failure exits with {@link #ERROR}, not with the
     * JVM's 1, which would read as "the policy failed".
     */
    public static int run(String[] args, PrintStream out, PrintStream err, Map<String, String> env, Clock clock) {
        try {
            return dispatch(args, out, err, env, clock);
        } catch (OutOfMemoryError e) {
            err.println("error: out of memory. Give the JVM more (java -Xmx4g -jar ...) or lower --max-methods.");
            return ERROR;
        } catch (RuntimeException e) {
            err.println("error: unexpected failure: " + e);
            return ERROR;
        }
    }

    private static int dispatch(String[] args, PrintStream out, PrintStream err, Map<String, String> env, Clock clock) {
        CliArguments.Command command;
        try {
            command = CliArguments.parse(args, Path.of(System.getProperty("user.home")));
        } catch (CliArguments.UsageException e) {
            err.println("error: " + e.getMessage());
            err.println("Run 'vuln-triage --help' for usage.");
            return INVALID_INPUT;
        }
        return switch (command) {
            case CliArguments.Help h -> {
                out.print(CliArguments.USAGE);
                yield OK;
            }
            case CliArguments.Version v -> {
                out.println("vuln-reachability-triage " + version());
                yield OK;
            }
            case CliArguments.Scan scan -> scan(scan.options(), out, err, env, clock);
        };
    }

    private static int scan(ScanOptions options, PrintStream out, PrintStream err, Map<String, String> env,
                            Clock clock) {
        Bootstrap.Wiring wiring;
        try {
            wiring = Bootstrap.create(options, env, clock, version());
        } catch (InputException | IllegalArgumentException e) {
            err.println("error: " + e.getMessage());
            return INVALID_INPUT;
        }
        try (wiring) {
            return scan(options, wiring, out, err);
        }
    }

    private static int scan(ScanOptions options, Bootstrap.Wiring wiring, PrintStream out, PrintStream err) {
        TriageReport report;
        try {
            report = wiring.service().triage(wiring.request());
        } catch (InputException | IllegalArgumentException e) {
            err.println("error: " + e.getMessage());
            return INVALID_INPUT;
        } catch (AdvisorySource.LookupException e) {
            err.println("error: " + e.getMessage());
            err.println("No result was produced: a failed lookup is not the same as no vulnerabilities.");
            return ERROR;
        } catch (RuntimeException e) {
            err.println("error: analysis failed: " + e);
            return ERROR;
        }

        try {
            if (options.outputs().isEmpty()) {
                out.print(wiring.renderers().get("markdown").render(report));
            }
            for (Map.Entry<String, Path> output : options.outputs().entrySet()) {
                ReportRenderer renderer = wiring.renderers().get(output.getKey());
                write(output.getValue(), renderer.render(report));
            }
        } catch (IOException e) {
            err.println("error: cannot write report: " + e.getMessage());
            return ERROR;
        }

        long accepted = report.findings().stream().filter(Finding::accepted).count();
        err.printf(Locale.ROOT, "vuln-triage: %d advisories in %d of %d dependencies: %d reachable, %d unknown, "
                        + "%d not reachable%s.%n", report.findings().size(), report.statistics().vulnerableDependencies(),
                report.statistics().dependencies(), report.count(Verdict.REACHABLE), report.count(Verdict.UNKNOWN),
                report.count(Verdict.NOT_REACHABLE), accepted == 0 ? "" : " (" + accepted + " accepted)");
        List<Finding> failing = options.failurePolicy().failing(report.findings());
        if (!failing.isEmpty()) {
            err.printf(Locale.ROOT, "vuln-triage: failed: %d finding(s) match --fail-on %s --min-severity %s%n",
                    failing.size(), options.failurePolicy().failOn().name().toLowerCase(Locale.ROOT),
                    options.failurePolicy().minimumSeverity().name().toLowerCase(Locale.ROOT));
            return POLICY_FAILED;
        }
        return OK;
    }

    private static void write(Path file, String content) throws IOException {
        Path parent = file.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Files.writeString(file, content, StandardCharsets.UTF_8);
    }

    static String version() {
        String version = Main.class.getPackage().getImplementationVersion();
        return version == null ? "dev" : version;
    }
}
