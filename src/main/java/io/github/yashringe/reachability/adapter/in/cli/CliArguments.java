package io.github.yashringe.reachability.adapter.in.cli;

import io.github.yashringe.reachability.application.model.TriageSettings;
import io.github.yashringe.reachability.config.ScanOptions;
import io.github.yashringe.reachability.domain.model.Severity;
import io.github.yashringe.reachability.domain.service.FailurePolicy;

import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Parses the command line. Hand-written on purpose: a security tool should not need a
 * dependency for ten options, and strict parsing (unknown options fail) avoids silently
 * ignored typos such as {@code --fail-on=reachble}.
 */
public final class CliArguments {

    public static final String USAGE = """
            Usage: vuln-triage scan --sbom FILE --classes DIR [options]
                   vuln-triage scan --jar app.jar [options]

            Finds known vulnerabilities in the dependencies listed in a CycloneDX SBOM and checks
            whether the application's code can reach the vulnerable methods.

              --sbom FILE              CycloneDX JSON SBOM (cyclonedx-maven-plugin, outputFormat=json);
                                       optional with --jar if the jar contains one (Spring Boot 3.3+)
              --classes DIR|JAR        compiled application classes, e.g. target/classes (repeatable)
              --jar FILE               the packaged application instead of --classes: a Spring Boot jar or war
                                       (classes, nested dependency jars and SBOM are read from it) or a plain jar
              --maven-repo DIR         local Maven repository with the dependency jars (default ~/.m2/repository)
              --gradle-cache DIR       Gradle's jar cache (default ~/.gradle/caches/modules-2/files-2.1)
              --jars-dir DIR           folder of jars, e.g. from mvn dependency:copy-dependencies, or the root of a
                                       multi-module build to find the modules' jars (repeatable)
              --osv-url URL            OSV API (default https://api.osv.dev)
              --osv-offline PATH       directory of OSV JSON files or Maven all.zip; no network access
              --catalog FILE           additional reviewed vulnerable-method entries (repeatable)
              --accepted FILE          accepted risks with reason and end date; they do not fail the build
              --markdown FILE          write the Markdown report (default: print it)
              --json FILE              write the JSON report
              --sarif FILE             write SARIF 2.1.0 for code scanning
              --sarif-manifest PATH    build file the SARIF results point to (default pom.xml)
              --openvex FILE           write OpenVEX statements (not_affected only for "not reachable")
              --vex-author NAME        author of the VEX statements (default vuln-reachability-triage)
              --vex-product ID         product id in the VEX statements (default: purl of the SBOM's root)
              --fail-on LEVEL          never | reachable | unknown (default reachable)
              --min-severity LEVEL     low | medium | high | critical: ignore less severe findings for --fail-on
              --max-methods N          call graph exploration limit (default 500000)
              --llm PROVIDER           none | anthropic | openai (default none). Keys come from
                                       ANTHROPIC_API_KEY or OPENAI_API_KEY, never from the command line.
              --llm-model NAME         model name (required for openai; anthropic default claude-sonnet-5-5)
              --llm-url URL            OpenAI-compatible base URL, e.g. http://localhost:11434/v1 for Ollama
              --suggest-symbols        let the model pick vulnerable methods for advisories outside the catalog
              --explain                let the model explain reachable findings
              --max-model-calls N      upper bound per run (default 20)
              -h, --help               show this help
              --version                show the version

            Exit codes: 0 passed, 1 failed the --fail-on policy, 2 invalid input, 3 lookup or analysis error.
            """;

    private static final Set<String> FLAGS = Set.of("--suggest-symbols", "--explain");
    private static final Set<String> REPEATABLE = Set.of("--classes", "--catalog", "--jars-dir");
    private static final Set<String> OPTIONS = Set.of(
            "--sbom", "--classes", "--jar", "--maven-repo", "--gradle-cache", "--jars-dir",
            "--osv-url", "--osv-offline", "--catalog", "--accepted",
            "--markdown", "--json", "--sarif", "--sarif-manifest", "--openvex", "--vex-author", "--vex-product",
            "--fail-on", "--min-severity", "--max-methods",
            "--llm", "--llm-model", "--llm-url", "--max-model-calls");

    /** What the user asked for. */
    public sealed interface Command permits Help, Version, Scan {
    }

    public record Help() implements Command {
    }

    public record Version() implements Command {
    }

    public record Scan(ScanOptions options) implements Command {
    }

    public static final class UsageException extends Exception {

        @java.io.Serial
        private static final long serialVersionUID = 1L;

        public UsageException(String message) {
            super(message);
        }
    }

    private CliArguments() {
    }

    public static Command parse(String[] args, Path home) throws UsageException {
        if (args.length == 0 || List.of("-h", "--help", "help").contains(args[0])) {
            return new Help();
        }
        if (args[0].equals("--version")) {
            return new Version();
        }
        if (!args[0].equals("scan")) {
            throw new UsageException("Unknown command '" + args[0] + "'. Use: vuln-triage scan --help");
        }
        Map<String, List<String>> values = new LinkedHashMap<>();
        for (int i = 1; i < args.length; i++) {
            String arg = args[i];
            if (arg.equals("-h") || arg.equals("--help")) {
                return new Help();
            }
            String name = arg;
            String value = null;
            int eq = arg.indexOf('=');
            if (arg.startsWith("--") && eq > 0) {
                name = arg.substring(0, eq);
                value = arg.substring(eq + 1);
            }
            if (FLAGS.contains(name)) {
                if (value != null) {
                    throw new UsageException(name + " does not take a value");
                }
                values.computeIfAbsent(name, k -> new ArrayList<>()).add("true");
                continue;
            }
            if (!OPTIONS.contains(name)) {
                throw new UsageException("Unknown option '" + name + "'");
            }
            if (value == null) {
                if (i + 1 >= args.length || args[i + 1].startsWith("--")) {
                    throw new UsageException(name + " needs a value");
                }
                value = args[++i];
            }
            List<String> list = values.computeIfAbsent(name, k -> new ArrayList<>());
            if (!list.isEmpty() && !REPEATABLE.contains(name)) {
                throw new UsageException(name + " can only be given once");
            }
            list.add(value);
        }
        return new Scan(toOptions(values, home));
    }

    private static ScanOptions toOptions(Map<String, List<String>> v, Path home) throws UsageException {
        String sbom = single(v, "--sbom", null);
        String jar = single(v, "--jar", null);
        List<Path> classes = paths(v, "--classes", home);
        if (jar != null && !classes.isEmpty()) {
            throw new UsageException("Use either --classes or --jar");
        }
        if (jar == null && classes.isEmpty()) {
            throw new UsageException("--classes (for example target/classes) or --jar is required");
        }
        if (sbom == null && jar == null) {
            throw new UsageException("--sbom is required (it can only be left out with --jar)");
        }
        if (v.containsKey("--osv-offline") && v.containsKey("--osv-url")) {
            throw new UsageException("Use either --osv-url or --osv-offline");
        }
        Map<String, Path> outputs = new LinkedHashMap<>();
        for (String format : List.of("markdown", "json", "sarif", "openvex")) {
            String file = single(v, "--" + format, null);
            if (file != null) {
                outputs.put(format, path("--" + format, file, home));
            }
        }
        if (outputs.values().stream().map(p -> p.toAbsolutePath().normalize()).distinct().count() < outputs.size()) {
            throw new UsageException("Each report needs its own file");
        }
        FailurePolicy policy;
        try {
            policy = new FailurePolicy(FailurePolicy.FailOn.parse(single(v, "--fail-on", "reachable")),
                    severity(single(v, "--min-severity", "low")));
        } catch (IllegalArgumentException e) {
            throw new UsageException(e.getMessage());
        }
        ScanOptions.Llm llm = switch (single(v, "--llm", "none").toLowerCase(Locale.ROOT)) {
            case "none" -> ScanOptions.Llm.NONE;
            case "anthropic" -> ScanOptions.Llm.ANTHROPIC;
            case "openai" -> ScanOptions.Llm.OPENAI;
            default -> throw new UsageException("--llm must be none, anthropic or openai");
        };
        boolean suggest = v.containsKey("--suggest-symbols");
        boolean explain = v.containsKey("--explain");
        if ((suggest || explain) && llm == ScanOptions.Llm.NONE) {
            throw new UsageException("--suggest-symbols and --explain need --llm anthropic or --llm openai");
        }
        if (llm != ScanOptions.Llm.NONE && !suggest && !explain) {
            throw new UsageException("--llm is set but neither --suggest-symbols nor --explain is enabled");
        }
        if (llm == ScanOptions.Llm.OPENAI && single(v, "--llm-model", null) == null) {
            // OpenAI-compatible servers (OpenAI, Ollama, vLLM) have no model name that is right for all of them
            throw new UsageException("--llm openai needs --llm-model, e.g. gpt-4.1-mini or qwen2.5:7b for Ollama");
        }
        String mavenRepo = single(v, "--maven-repo", null);
        String gradleCache = single(v, "--gradle-cache", null);
        return new ScanOptions(
                sbom == null ? null : path("--sbom", sbom, home),
                classes,
                jar == null ? null : path("--jar", jar, home),
                mavenRepo == null ? home.resolve(".m2").resolve("repository") : path("--maven-repo", mavenRepo, home),
                gradleCache == null ? home.resolve(".gradle").resolve("caches").resolve("modules-2").resolve("files-2.1")
                        : path("--gradle-cache", gradleCache, home),
                paths(v, "--jars-dir", home),
                single(v, "--osv-url", "https://api.osv.dev"),
                v.containsKey("--osv-offline") ? path("--osv-offline", single(v, "--osv-offline", null), home) : null,
                paths(v, "--catalog", home),
                v.containsKey("--accepted") ? path("--accepted", single(v, "--accepted", null), home) : null,
                outputs,
                single(v, "--sarif-manifest", "pom.xml"),
                single(v, "--vex-author", "vuln-reachability-triage"),
                single(v, "--vex-product", null),
                policy,
                integer(v, "--max-methods", TriageSettings.DEFAULT_MAX_METHODS, 1_000, 20_000_000),
                llm,
                single(v, "--llm-model", null),
                single(v, "--llm-url", null),
                suggest,
                explain,
                integer(v, "--max-model-calls", 20, 1, 500));
    }

    /**
     * A path option. A leading {@code ~} means the home folder, also where the shell does not expand
     * it (PowerShell passes {@code ~/.m2} to programs unchanged).
     */
    static Path path(String option, String value, Path home) throws UsageException {
        try {
            if (value.equals("~")) {
                return home;
            }
            if (value.startsWith("~/") || value.startsWith("~\\")) {
                return home.resolve(value.substring(2));
            }
            return Path.of(value);
        } catch (InvalidPathException e) {
            throw new UsageException(option + " is not a valid path: " + value);
        }
    }

    private static List<Path> paths(Map<String, List<String>> values, String option, Path home) throws UsageException {
        List<Path> result = new ArrayList<>();
        for (String value : values.getOrDefault(option, List.of())) {
            result.add(path(option, value, home));
        }
        return List.copyOf(result);
    }

    private static Severity severity(String text) {
        Severity severity = Severity.parse(text);
        if (severity == Severity.UNKNOWN) {
            throw new IllegalArgumentException("--min-severity must be low, medium, high or critical");
        }
        return severity;
    }

    private static String single(Map<String, List<String>> values, String name, String fallback) {
        List<String> list = values.get(name);
        return list == null ? fallback : list.getFirst();
    }

    private static int integer(Map<String, List<String>> values, String name, int fallback, int min, int max)
            throws UsageException {
        String text = single(values, name, null);
        if (text == null) {
            return fallback;
        }
        try {
            int value = Integer.parseInt(text.replace("_", ""));
            if (value < min || value > max) {
                throw new UsageException(name + " must be between " + min + " and " + max);
            }
            return value;
        } catch (NumberFormatException e) {
            throw new UsageException(name + " must be a number");
        }
    }
}
