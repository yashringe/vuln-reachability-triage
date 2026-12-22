package io.github.yashringe.reachability.adapter.out.http;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;
import java.util.Optional;

/**
 * Small JSON-over-HTTP client with the rules every outbound call here needs: HTTPS only (plain
 * HTTP only for localhost), timeouts, bounded response size, and retries with backoff for
 * timeouts, 429 and 5xx. Response bodies of failed calls are not put into exception messages,
 * since they can echo request data.
 */
public final class JsonHttp {

    /** Waits between retries; replaced in tests. */
    @FunctionalInterface
    public interface Sleeper {
        void sleep(Duration duration) throws InterruptedException;
    }

    public static final class HttpFailure extends IOException {

        @java.io.Serial
        private static final long serialVersionUID = 1L;

        private final int status;

        public HttpFailure(int status, String message) {
            super(message);
            this.status = status;
        }

        public int status() {
            return status;
        }
    }

    private static final int MAX_ATTEMPTS = 3;
    private static final Duration MAX_RETRY_AFTER = Duration.ofSeconds(30);

    private final HttpClient client;
    private final ObjectMapper mapper;
    private final Duration timeout;
    private final long maxResponseBytes;
    private final Sleeper sleeper;
    private final String userAgent;

    public JsonHttp(HttpClient client, ObjectMapper mapper, Duration timeout, long maxResponseBytes, Sleeper sleeper) {
        this(client, mapper, timeout, maxResponseBytes, sleeper, "vuln-reachability-triage");
    }

    /** @param userAgent sent with every request, so API operators can tell this tool apart */
    public JsonHttp(HttpClient client, ObjectMapper mapper, Duration timeout, long maxResponseBytes, Sleeper sleeper,
                    String userAgent) {
        this.client = client;
        this.mapper = mapper;
        this.timeout = timeout;
        this.maxResponseBytes = maxResponseBytes;
        this.sleeper = sleeper;
        this.userAgent = userAgent;
    }

    public static JsonHttp create(ObjectMapper mapper, Duration timeout, long maxResponseBytes, String userAgent) {
        HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
        return new JsonHttp(client, mapper, timeout, maxResponseBytes, d -> Thread.sleep(d.toMillis()), userAgent);
    }

    /** Throws for URLs that would send data unencrypted to another machine. */
    public static URI requireSafe(String url) {
        URI uri;
        try {
            uri = URI.create(url);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid URL: " + url, e);
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme();
        String host = uri.getHost() == null ? "" : uri.getHost();
        boolean local = host.equals("localhost") || host.equals("127.0.0.1") || host.equals("[::1]") || host.equals("::1");
        if (!(scheme.equals("https") || (scheme.equals("http") && local))) {
            throw new IllegalArgumentException("Only https URLs are allowed (http only for localhost): " + url);
        }
        if (uri.getUserInfo() != null) {
            throw new IllegalArgumentException("Credentials in URLs are not allowed: " + host);
        }
        return uri;
    }

    public JsonNode get(URI uri, Map<String, String> headers) throws IOException, InterruptedException {
        return send(uri, headers, null);
    }

    public JsonNode post(URI uri, Map<String, String> headers, Object body) throws IOException, InterruptedException {
        return send(uri, headers, mapper.writeValueAsBytes(body));
    }

    private JsonNode send(URI uri, Map<String, String> headers, byte[] body) throws IOException, InterruptedException {
        IOException last = null;
        for (int attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
            HttpRequest.Builder request = HttpRequest.newBuilder(uri).timeout(timeout)
                    .header("Accept", "application/json").header("User-Agent", userAgent);
            headers.forEach(request::header);
            if (body == null) {
                request.GET();
            } else {
                request.header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofByteArray(body));
            }
            Duration wait = backoff(attempt);
            try {
                HttpResponse<InputStream> response = client.send(request.build(), HttpResponse.BodyHandlers.ofInputStream());
                int status = response.statusCode();
                try (InputStream in = response.body()) {
                    if (status >= 200 && status < 300) {
                        byte[] bytes = in.readNBytes((int) Math.min(Integer.MAX_VALUE - 8, maxResponseBytes + 1));
                        if (bytes.length > maxResponseBytes) {
                            throw new HttpFailure(status, "Response from " + uri.getHost() + " is larger than "
                                    + maxResponseBytes + " bytes");
                        }
                        return mapper.readTree(bytes);
                    }
                }
                last = new HttpFailure(status, "HTTP " + status + " from " + uri.getHost() + uri.getPath());
                if (status != 429 && status < 500) {
                    throw last; // client errors do not get better by retrying
                }
                wait = retryAfter(response).orElse(wait);
            } catch (HttpFailure e) {
                throw e;
            } catch (IOException e) {
                last = new IOException("Request to " + uri.getHost() + " failed: " + e.getClass().getSimpleName(), e);
            }
            if (attempt < MAX_ATTEMPTS) {
                sleeper.sleep(wait);
            }
        }
        throw last;
    }

    private static Duration backoff(int attempt) {
        return Duration.ofMillis(500L << (attempt - 1));
    }

    private static Optional<Duration> retryAfter(HttpResponse<?> response) {
        return response.headers().firstValue("Retry-After").flatMap(value -> {
            try {
                Duration d = Duration.ofSeconds(Long.parseLong(value.strip()));
                if (d.isNegative()) {
                    return Optional.empty();
                }
                return Optional.of(d.compareTo(MAX_RETRY_AFTER) > 0 ? MAX_RETRY_AFTER : d);
            } catch (NumberFormatException e) {
                return Optional.empty(); // HTTP dates are rare here; use the normal backoff
            }
        });
    }
}
