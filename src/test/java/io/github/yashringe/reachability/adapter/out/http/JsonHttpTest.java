package io.github.yashringe.reachability.adapter.out.http;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.yashringe.reachability.testing.StubHttpServer;
import io.github.yashringe.reachability.testing.StubHttpServer.Response;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JsonHttpTest {

    @Test
    void urlRules() {
        assertEquals(URI.create("https://api.osv.dev/"), JsonHttp.requireSafe("https://api.osv.dev/"));
        JsonHttp.requireSafe("http://localhost:11434/v1");
        JsonHttp.requireSafe("http://127.0.0.1:8080");
        assertThrows(IllegalArgumentException.class, () -> JsonHttp.requireSafe("http://example.org"));
        assertThrows(IllegalArgumentException.class, () -> JsonHttp.requireSafe("ftp://example.org"));
        assertThrows(IllegalArgumentException.class, () -> JsonHttp.requireSafe("file:///etc/passwd"));
        assertThrows(IllegalArgumentException.class, () -> JsonHttp.requireSafe("https://a:b@example.org"));
        assertThrows(IllegalArgumentException.class, () -> JsonHttp.requireSafe("not a url"));
    }

    @Test
    void responsesLargerThanTheLimitAreRejected() throws Exception {
        try (StubHttpServer server = new StubHttpServer()) {
            server.always("/big", r -> Response.json("{\"data\": \"" + "x".repeat(2000) + "\"}"));
            JsonHttp http = new JsonHttp(HttpClient.newHttpClient(), new ObjectMapper(), Duration.ofSeconds(5), 1000, d -> { });
            JsonHttp.HttpFailure e = assertThrows(JsonHttp.HttpFailure.class,
                    () -> http.get(URI.create(server.url() + "/big"), Map.of()));
            assertTrue(e.getMessage().contains("larger than 1000 bytes"));
        }
    }

    @Test
    void negativeRetryAfterFallsBackToBackoff() throws Exception {
        try (StubHttpServer server = new StubHttpServer()) {
            server.enqueue("/x", r -> new Response(503, "", Map.of("Retry-After", "-5")));
            server.enqueue("/x", r -> Response.json("{\"ok\": true}"));
            java.util.List<Duration> sleeps = new java.util.ArrayList<>();
            JsonHttp http = new JsonHttp(HttpClient.newHttpClient(), new ObjectMapper(), Duration.ofSeconds(5), 1000, sleeps::add);
            assertTrue(http.get(URI.create(server.url() + "/x"), Map.of()).path("ok").asBoolean());
            assertEquals(java.util.List.of(Duration.ofMillis(500)), sleeps);
        }
    }
}
