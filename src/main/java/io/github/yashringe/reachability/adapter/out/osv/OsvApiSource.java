package io.github.yashringe.reachability.adapter.out.osv;

import com.fasterxml.jackson.databind.JsonNode;
import io.github.yashringe.reachability.adapter.out.http.JsonHttp;
import io.github.yashringe.reachability.application.port.AdvisorySource;
import io.github.yashringe.reachability.domain.model.Advisory;
import io.github.yashringe.reachability.domain.model.Coordinates;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.Semaphore;

/**
 * Queries the OSV API: one {@code /v1/querybatch} call per 500 packages for the ids, then
 * {@code /v1/vulns/{id}} for the details of each distinct id, a few at a time.
 */
public final class OsvApiSource implements AdvisorySource {

    static final int BATCH_SIZE = 500;
    private static final int MAX_PAGES = 20;
    private static final int PARALLEL_REQUESTS = 6;

    private final JsonHttp http;
    private final URI base;

    public OsvApiSource(JsonHttp http, String baseUrl) {
        this.http = http;
        this.base = JsonHttp.requireSafe(baseUrl.endsWith("/") ? baseUrl : baseUrl + "/");
    }

    @Override
    public Map<Coordinates, List<Advisory>> advisoriesFor(Collection<Coordinates> coordinates) throws LookupException {
        List<Coordinates> all = List.copyOf(new LinkedHashSet<>(coordinates));
        try {
            Map<Coordinates, Set<String>> ids = new LinkedHashMap<>();
            for (int start = 0; start < all.size(); start += BATCH_SIZE) {
                List<Coordinates> batch = all.subList(start, Math.min(all.size(), start + BATCH_SIZE));
                queryBatch(batch, ids);
            }
            Set<String> distinct = new LinkedHashSet<>();
            ids.values().forEach(distinct::addAll);
            Map<String, JsonNode> details = fetchAll(distinct);
            Map<Coordinates, List<Advisory>> result = new LinkedHashMap<>();
            for (Map.Entry<Coordinates, Set<String>> entry : ids.entrySet()) {
                List<Advisory> advisories = new ArrayList<>();
                for (String id : entry.getValue()) {
                    JsonNode vuln = details.get(id);
                    if (vuln != null && !OsvJson.isWithdrawn(vuln)) {
                        advisories.add(OsvJson.toAdvisory(vuln, entry.getKey().packageName()));
                    }
                }
                if (!advisories.isEmpty()) {
                    result.put(entry.getKey(), List.copyOf(advisories));
                }
            }
            return result;
        } catch (IOException | RuntimeException e) {
            throw new LookupException("OSV lookup failed: " + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new LookupException("OSV lookup interrupted", e);
        }
    }

    private void queryBatch(List<Coordinates> batch, Map<Coordinates, Set<String>> ids)
            throws IOException, InterruptedException {
        Map<Integer, String> pageTokens = new HashMap<>();
        List<Integer> pending = new ArrayList<>();
        for (int i = 0; i < batch.size(); i++) {
            pending.add(i);
        }
        for (int page = 0; !pending.isEmpty(); page++) {
            if (page >= MAX_PAGES) {
                throw new IOException("OSV returned more than " + MAX_PAGES + " pages of results");
            }
            List<Map<String, Object>> queries = new ArrayList<>();
            for (int index : pending) {
                Coordinates c = batch.get(index);
                Map<String, Object> query = new LinkedHashMap<>();
                query.put("package", Map.of("ecosystem", OsvJson.ECOSYSTEM, "name", c.packageName()));
                query.put("version", c.version());
                if (pageTokens.containsKey(index)) {
                    query.put("page_token", pageTokens.get(index));
                }
                queries.add(query);
            }
            JsonNode response = http.post(base.resolve("v1/querybatch"), Map.of(), Map.of("queries", queries));
            JsonNode results = response.path("results");
            if (!results.isArray() || results.size() != pending.size()) {
                throw new IOException("OSV returned " + results.size() + " results for " + pending.size() + " queries");
            }
            List<Integer> next = new ArrayList<>();
            for (int r = 0; r < results.size(); r++) {
                int index = pending.get(r);
                JsonNode result = results.get(r);
                for (JsonNode vuln : result.path("vulns")) {
                    String id = vuln.path("id").asText("");
                    if (OsvJson.ID.matcher(id).matches()) {
                        ids.computeIfAbsent(batch.get(index), k -> new LinkedHashSet<>()).add(id);
                    }
                }
                String token = result.path("next_page_token").asText("");
                if (!token.isEmpty()) {
                    pageTokens.put(index, token);
                    next.add(index);
                }
            }
            pending = next;
        }
    }

    private Map<String, JsonNode> fetchAll(Set<String> ids) throws IOException, InterruptedException {
        Map<String, JsonNode> result = new HashMap<>();
        if (ids.isEmpty()) {
            return result;
        }
        Semaphore permits = new Semaphore(PARALLEL_REQUESTS);
        try (ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor()) {
            Map<String, Future<JsonNode>> futures = new LinkedHashMap<>();
            for (String id : ids) {
                futures.put(id, executor.submit(() -> {
                    permits.acquire();
                    try {
                        URI uri = base.resolve("v1/vulns/" + URLEncoder.encode(id, StandardCharsets.UTF_8));
                        return http.get(uri, Map.of());
                    } finally {
                        permits.release();
                    }
                }));
            }
            for (Map.Entry<String, Future<JsonNode>> entry : futures.entrySet()) {
                try {
                    result.put(entry.getKey(), entry.getValue().get());
                } catch (ExecutionException e) {
                    futures.values().forEach(f -> f.cancel(true));
                    if (e.getCause() instanceof IOException io) {
                        throw io;
                    }
                    throw new IOException("Fetching " + entry.getKey() + " failed", e.getCause());
                }
            }
        }
        return result;
    }
}
