package io.github.yashringe.reachability.testing;

import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/** A local HTTP server with scripted responses per path, built on the JDK's HttpServer. */
public final class StubHttpServer implements AutoCloseable {

    public record Request(String method, String path, Map<String, String> headers, String body) {
    }

    public record Response(int status, String body, Map<String, String> headers) {
        public static Response json(String body) {
            return new Response(200, body, Map.of());
        }
    }

    private final HttpServer server;
    private final Map<String, Deque<Function<Request, Response>>> scripted = new HashMap<>();
    private final Map<String, Function<Request, Response>> fallback = new HashMap<>();
    private final List<Request> requests = Collections.synchronizedList(new ArrayList<>());

    public StubHttpServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            Map<String, String> headers = new HashMap<>();
            exchange.getRequestHeaders().forEach((k, v) -> headers.put(k.toLowerCase(java.util.Locale.ROOT), v.getFirst()));
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            Request request = new Request(exchange.getRequestMethod(), exchange.getRequestURI().getRawPath(), headers, body);
            requests.add(request);
            Response response = respond(request);
            byte[] bytes = response.body().getBytes(StandardCharsets.UTF_8);
            response.headers().forEach((k, v) -> exchange.getResponseHeaders().add(k, v));
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(response.status(), bytes.length == 0 ? -1 : bytes.length);
            if (bytes.length > 0) {
                exchange.getResponseBody().write(bytes);
            }
            exchange.close();
        });
        server.start();
    }

    /** Responses used once each, in order, before the fallback. */
    public synchronized StubHttpServer enqueue(String path, Function<Request, Response> response) {
        scripted.computeIfAbsent(path, k -> new ArrayDeque<>()).add(response);
        return this;
    }

    public synchronized StubHttpServer always(String path, Function<Request, Response> response) {
        fallback.put(path, response);
        return this;
    }

    private synchronized Response respond(Request request) {
        Deque<Function<Request, Response>> queue = scripted.get(request.path());
        if (queue != null && !queue.isEmpty()) {
            return queue.poll().apply(request);
        }
        Function<Request, Response> f = fallback.get(request.path());
        return f != null ? f.apply(request) : new Response(404, "{\"error\":\"not found\"}", Map.of());
    }

    public String url() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    public List<Request> requests() {
        synchronized (requests) {
            return List.copyOf(requests);
        }
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
