package io.github.yashringe.reachability.config;

import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import io.github.yashringe.reachability.adapter.out.accept.AcceptedRiskFile;
import io.github.yashringe.reachability.adapter.out.bytecode.AsmCodeAnalyzer;
import io.github.yashringe.reachability.adapter.out.catalog.JsonSymbolCatalog;
import io.github.yashringe.reachability.adapter.out.http.JsonHttp;
import io.github.yashringe.reachability.adapter.out.llm.AnthropicChatModel;
import io.github.yashringe.reachability.adapter.out.llm.ChatModel;
import io.github.yashringe.reachability.adapter.out.llm.LlmSymbolAdvisor;
import io.github.yashringe.reachability.adapter.out.llm.OpenAiCompatibleChatModel;
import io.github.yashringe.reachability.adapter.out.jars.CompositeResolver;
import io.github.yashringe.reachability.adapter.out.jars.ExecutableArchive;
import io.github.yashringe.reachability.adapter.out.jars.GradleCache;
import io.github.yashringe.reachability.adapter.out.jars.JarDirectory;
import io.github.yashringe.reachability.adapter.out.jars.LocalMavenRepository;
import io.github.yashringe.reachability.adapter.out.osv.OsvApiSource;
import io.github.yashringe.reachability.adapter.out.osv.OsvOfflineSource;
import io.github.yashringe.reachability.adapter.out.report.JsonReport;
import io.github.yashringe.reachability.adapter.out.report.MarkdownReport;
import io.github.yashringe.reachability.adapter.out.report.OpenVexReport;
import io.github.yashringe.reachability.adapter.out.report.SarifReport;
import io.github.yashringe.reachability.adapter.out.sbom.CycloneDxReader;
import io.github.yashringe.reachability.application.model.TriageRequest;
import io.github.yashringe.reachability.application.model.TriageSettings;
import io.github.yashringe.reachability.application.port.AdvisorySource;
import io.github.yashringe.reachability.application.port.ArtifactResolver;
import io.github.yashringe.reachability.application.port.InputException;
import io.github.yashringe.reachability.application.port.ReportRenderer;
import io.github.yashringe.reachability.application.port.SymbolAdvisor;
import io.github.yashringe.reachability.application.service.TriageService;
import io.github.yashringe.reachability.domain.model.AcceptedRisk;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Composition root: the only place that knows every adapter. */
public final class Bootstrap {

    public static final String DEFAULT_ANTHROPIC_MODEL = "claude-sonnet-5-5";
    public static final String DEFAULT_OPENAI_MODEL = "gpt-4.1-mini";
    public static final String DEFAULT_OPENAI_URL = "https://api.openai.com/v1";

    /** Everything a scan needs. Close it to delete temporary files (nested jars of a Spring Boot jar). */
    public record Wiring(TriageService service, Map<String, ReportRenderer> renderers, TriageRequest request,
                         AutoCloseable resources) implements AutoCloseable {

        @Override
        public void close() {
            try {
                resources.close();
            } catch (Exception e) {
                // only temporary files; nothing else to do
            }
        }
    }

    private Bootstrap() {
    }

    public static ObjectMapper objectMapper() {
        return JsonMapper.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build();
    }

    /**
     * @throws InputException           if a catalog file is invalid
     * @throws IllegalArgumentException for unsafe URLs or a missing API key
     */
    public static Wiring create(ScanOptions options, Map<String, String> env, Clock clock, String toolVersion)
            throws InputException {
        ObjectMapper mapper = objectMapper();
        ExecutableArchive archive = options.jar() == null ? null : ExecutableArchive.open(options.jar());
        try {
            return wire(options, env, clock, toolVersion, mapper, archive);
        } catch (InputException | RuntimeException e) {
            if (archive != null) {
                archive.close();
            }
            throw e;
        }
    }

    private static Wiring wire(ScanOptions options, Map<String, String> env, Clock clock, String toolVersion,
                               ObjectMapper mapper, ExecutableArchive archive) throws InputException {
        List<AcceptedRisk> accepted = options.acceptedRisks() == null ? List.of()
                : AcceptedRiskFile.load(mapper, options.acceptedRisks());
        TriageRequest request;
        if (archive == null) {
            request = new TriageRequest(options.sbom(), options.classes(), accepted);
        } else {
            Path sbom = options.sbom() != null ? options.sbom() : archive.embeddedSbom().orElseThrow(
                    () -> new InputException(options.jar().getFileName() + " contains no SBOM (Spring Boot 3.3+ adds "
                            + "META-INF/sbom/application.cdx.json with cyclonedx-maven-plugin); pass --sbom."));
            request = new TriageRequest(sbom, List.of(options.jar()), accepted);
        }
        AdvisorySource advisories = options.osvOffline() != null
                ? new OsvOfflineSource(options.osvOffline(), mapper)
                : new OsvApiSource(JsonHttp.create(mapper, Duration.ofSeconds(30), 20L * 1024 * 1024, userAgent(toolVersion)),
                        options.osvUrl());
        SymbolAdvisor advisor = switch (options.llm()) {
            case NONE -> null;
            case ANTHROPIC, OPENAI -> new LlmSymbolAdvisor(chatModel(options, env, mapper, toolVersion), mapper);
        };
        TriageSettings settings = new TriageSettings(options.maxMethods(), options.suggestSymbols(),
                options.explain(), advisor == null ? 0 : options.maxModelCalls());
        TriageService service = new TriageService(
                new CycloneDxReader(mapper),
                advisories,
                artifactResolver(options, archive),
                new AsmCodeAnalyzer(),
                JsonSymbolCatalog.load(mapper, options.catalogs()),
                advisor,
                settings,
                clock);
        Map<String, ReportRenderer> renderers = Map.of(
                "markdown", new MarkdownReport(toolVersion),
                "json", new JsonReport(mapper, toolVersion),
                "sarif", new SarifReport(mapper, toolVersion, options.sarifManifest()),
                "openvex", new OpenVexReport(mapper, toolVersion, options.vexAuthor(), options.vexProduct()));
        return new Wiring(service, renderers, request, archive == null ? () -> { } : archive);
    }

    /** The packaged application's own jars first, then jar folders, the Maven repository and Gradle's cache. */
    static ArtifactResolver artifactResolver(ScanOptions options, ExecutableArchive archive) {
        List<ArtifactResolver> resolvers = new ArrayList<>();
        if (archive != null) {
            resolvers.add(archive);
        }
        options.jarDirectories().forEach(dir -> resolvers.add(new JarDirectory(dir)));
        resolvers.add(new LocalMavenRepository(options.mavenRepository()));
        resolvers.add(new GradleCache(options.gradleCache()));
        return new CompositeResolver(resolvers);
    }

    static String userAgent(String toolVersion) {
        return "vuln-reachability-triage/" + toolVersion + " (+https://github.com/yashringe/vuln-reachability-triage)";
    }

    private static ChatModel chatModel(ScanOptions options, Map<String, String> env, ObjectMapper mapper,
                                       String toolVersion) {
        JsonHttp http = JsonHttp.create(mapper, Duration.ofSeconds(60), 2L * 1024 * 1024, userAgent(toolVersion));
        return switch (options.llm()) {
            case ANTHROPIC -> new AnthropicChatModel(http,
                    options.llmUrl() == null ? "https://api.anthropic.com" : options.llmUrl(),
                    env.get("ANTHROPIC_API_KEY"),
                    options.llmModel() == null ? DEFAULT_ANTHROPIC_MODEL : options.llmModel());
            case OPENAI -> new OpenAiCompatibleChatModel(http,
                    options.llmUrl() == null ? DEFAULT_OPENAI_URL : options.llmUrl(),
                    requireKeyForRemote(options.llmUrl(), env.get("OPENAI_API_KEY")),
                    options.llmModel() == null ? DEFAULT_OPENAI_MODEL : options.llmModel());
            case NONE -> throw new IllegalStateException("no model configured");
        };
    }

    private static String requireKeyForRemote(String url, String key) {
        boolean local = url != null && (url.startsWith("http://localhost") || url.startsWith("http://127.0.0.1"));
        if (!local && (key == null || key.isBlank())) {
            throw new IllegalArgumentException("OPENAI_API_KEY is not set (not needed for a local --llm-url)");
        }
        return key;
    }
}
