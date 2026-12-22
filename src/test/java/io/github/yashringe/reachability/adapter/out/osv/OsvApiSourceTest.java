package io.github.yashringe.reachability.adapter.out.osv;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.yashringe.reachability.adapter.out.http.JsonHttp;
import io.github.yashringe.reachability.application.port.AdvisorySource;
import io.github.yashringe.reachability.domain.model.Advisory;
import io.github.yashringe.reachability.domain.model.Coordinates;
import io.github.yashringe.reachability.testing.StubHttpServer;
import io.github.yashringe.reachability.testing.StubHttpServer.Response;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.http.HttpClient;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OsvApiSourceTest {

    static final ObjectMapper MAPPER = new ObjectMapper();
    static final Coordinates LOG4J = new Coordinates("org.apache.logging.log4j", "log4j-core", "2.14.1");
    static final Coordinates YAML = new Coordinates("org.yaml", "snakeyaml", "1.33");
    static final Coordinates CLEAN = new Coordinates("com.example", "clean", "1.0");

    StubHttpServer server;
    final List<Duration> sleeps = new ArrayList<>();

    @BeforeEach
    void start() throws Exception {
        server = new StubHttpServer();
    }

    @AfterEach
    void stop() {
        server.close();
    }

    OsvApiSource source() {
        JsonHttp http = new JsonHttp(HttpClient.newHttpClient(), MAPPER, Duration.ofSeconds(5), 1024 * 1024, sleeps::add);
        return new OsvApiSource(http, server.url());
    }

    @Test
    void queriesInABatchFollowsPagesAndFetchesDetailsOnce() throws Exception {
        server.enqueue("/v1/querybatch", r -> Response.json("""
                {"results": [
                  {"vulns": [{"id": "GHSA-jfh8-c2jp-5v3q"}], "next_page_token": "page2"},
                  {"vulns": [{"id": "GHSA-mjmj-j48q-9wg2"}]},
                  {}]}"""));
        server.enqueue("/v1/querybatch", r -> Response.json("""
                {"results": [{"vulns": [{"id": "GHSA-7rjr-3q55-vv33"}, {"id": "GHSA-jfh8-c2jp-5v3q"}]}]}"""));
        server.always("/v1/vulns/GHSA-jfh8-c2jp-5v3q", r -> Response.json(OsvJsonTest.LOG4SHELL));
        server.always("/v1/vulns/GHSA-7rjr-3q55-vv33", r -> Response.json(record("GHSA-7rjr-3q55-vv33",
                "org.apache.logging.log4j:log4j-core", false)));
        server.always("/v1/vulns/GHSA-mjmj-j48q-9wg2", r -> Response.json(record("GHSA-mjmj-j48q-9wg2",
                "org.yaml:snakeyaml", true)));

        Map<Coordinates, List<Advisory>> result = source().advisoriesFor(List.of(LOG4J, YAML, CLEAN, LOG4J));

        assertEquals(List.of("GHSA-jfh8-c2jp-5v3q", "GHSA-7rjr-3q55-vv33"),
                result.get(LOG4J).stream().map(Advisory::id).toList());
        assertFalse(result.containsKey(YAML), "withdrawn records are dropped");
        assertFalse(result.containsKey(CLEAN));
        List<StubHttpServer.Request> batches = server.requests().stream()
                .filter(r -> r.path().equals("/v1/querybatch")).toList();
        assertEquals(2, batches.size());
        assertTrue(batches.get(0).body().contains("\"name\":\"org.apache.logging.log4j:log4j-core\""));
        assertTrue(batches.get(0).body().contains("\"ecosystem\":\"Maven\""));
        assertEquals(3, batches.get(0).body().split("\"version\"").length - 1, "duplicates are queried once");
        assertTrue(batches.get(1).body().contains("\"page_token\":\"page2\""));
        assertEquals("vuln-reachability-triage", batches.get(0).headers().get("user-agent"));
        assertEquals(1, server.requests().stream().filter(r -> r.path().equals("/v1/vulns/GHSA-jfh8-c2jp-5v3q")).count());
    }

    @Test
    void retriesServerErrorsWithBackoff() throws Exception {
        server.enqueue("/v1/querybatch", r -> new Response(503, "", Map.of()));
        server.enqueue("/v1/querybatch", r -> new Response(429, "", Map.of("Retry-After", "2")));
        server.enqueue("/v1/querybatch", r -> Response.json("{\"results\": [{}]}"));
        assertTrue(source().advisoriesFor(List.of(CLEAN)).isEmpty());
        assertEquals(List.of(Duration.ofMillis(500), Duration.ofSeconds(2)), sleeps);
    }

    @Test
    void aFailedLookupIsAnErrorNotAnEmptyResult() {
        server.always("/v1/querybatch", r -> new Response(500, "{\"secret\":\"echo\"}", Map.of()));
        AdvisorySource.LookupException e = assertThrows(AdvisorySource.LookupException.class,
                () -> source().advisoriesFor(List.of(CLEAN)));
        assertTrue(e.getMessage().contains("HTTP 500"), e.getMessage());
        assertFalse(e.getMessage().contains("secret"), "response bodies are not echoed");
        assertEquals(2, sleeps.size(), "three attempts");
    }

    @Test
    void clientErrorsAreNotRetried() {
        server.always("/v1/querybatch", r -> new Response(400, "{}", Map.of()));
        assertThrows(AdvisorySource.LookupException.class, () -> source().advisoriesFor(List.of(CLEAN)));
        assertTrue(sleeps.isEmpty());
    }

    @Test
    void mismatchedResultCountsAreRejected() {
        server.always("/v1/querybatch", r -> Response.json("{\"results\": []}"));
        assertThrows(AdvisorySource.LookupException.class, () -> source().advisoriesFor(List.of(CLEAN)));
    }

    @Test
    void onlyHttpsOrLocalhost() {
        JsonHttp http = JsonHttp.create(MAPPER, Duration.ofSeconds(1), 100, "test");
        assertThrows(IllegalArgumentException.class, () -> new OsvApiSource(http, "http://api.osv.dev"));
        assertThrows(IllegalArgumentException.class, () -> new OsvApiSource(http, "https://user:pw@api.osv.dev"));
        new OsvApiSource(http, "https://api.osv.dev");
    }

    static String record(String id, String pkg, boolean withdrawn) {
        return """
                {"id": "%s", %s "summary": "s",
                 "affected": [{"package": {"ecosystem": "Maven", "name": "%s"},
                   "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "9.9"}]}]}]}"""
                .formatted(id, withdrawn ? "\"withdrawn\": \"2024-01-01T00:00:00Z\"," : "", pkg);
    }
}
