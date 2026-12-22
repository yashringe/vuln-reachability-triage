package io.github.yashringe.reachability.config;

import io.github.yashringe.reachability.domain.model.Severity;
import io.github.yashringe.reachability.domain.service.FailurePolicy;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;

/**
 * Validated options of a scan, independent of how they were given (command line, tests).
 *
 * @param sbom    null when the SBOM comes from inside {@code jar}
 * @param classes application classes; empty when {@code jar} is given
 * @param jar     a packaged application (Spring Boot jar or war, or a plain jar), or null
 */
public record ScanOptions(
        Path sbom,
        List<Path> classes,
        Path jar,
        Path mavenRepository,
        Path gradleCache,
        List<Path> jarDirectories,
        String osvUrl,
        Path osvOffline,
        List<Path> catalogs,
        Path acceptedRisks,
        Map<String, Path> outputs,
        String sarifManifest,
        String vexAuthor,
        String vexProduct,
        FailurePolicy failurePolicy,
        int maxMethods,
        Llm llm,
        String llmModel,
        String llmUrl,
        boolean suggestSymbols,
        boolean explain,
        int maxModelCalls) {

    public enum Llm { NONE, ANTHROPIC, OPENAI }

    public ScanOptions {
        classes = List.copyOf(classes);
        jarDirectories = List.copyOf(jarDirectories);
        catalogs = List.copyOf(catalogs);
        outputs = Map.copyOf(outputs);
    }

    public static FailurePolicy defaultPolicy() {
        return new FailurePolicy(FailurePolicy.FailOn.REACHABLE, Severity.LOW);
    }
}
