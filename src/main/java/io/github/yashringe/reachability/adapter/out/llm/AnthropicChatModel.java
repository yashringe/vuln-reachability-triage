package io.github.yashringe.reachability.adapter.out.llm;

import com.fasterxml.jackson.databind.JsonNode;
import io.github.yashringe.reachability.adapter.out.http.JsonHttp;

import java.io.IOException;
import java.net.URI;
import java.util.List;
import java.util.Map;

/** Anthropic Messages API. */
public final class AnthropicChatModel implements ChatModel {

    private final JsonHttp http;
    private final URI endpoint;
    private final String apiKey;
    private final String model;

    public AnthropicChatModel(JsonHttp http, String baseUrl, String apiKey, String model) {
        if (apiKey == null || apiKey.isBlank()) {
            throw new IllegalArgumentException("ANTHROPIC_API_KEY is not set");
        }
        this.http = http;
        this.endpoint = JsonHttp.requireSafe(trim(baseUrl) + "/v1/messages");
        this.apiKey = apiKey;
        this.model = model;
    }

    @Override
    public String complete(String system, String user, int maxTokens) throws IOException, InterruptedException {
        Map<String, Object> body = Map.of(
                "model", model,
                "max_tokens", maxTokens,
                "temperature", 0,
                "system", system,
                "messages", List.of(Map.of("role", "user", "content", user)));
        JsonNode response = http.post(endpoint, Map.of("x-api-key", apiKey, "anthropic-version", "2023-06-01"), body);
        StringBuilder text = new StringBuilder();
        for (JsonNode block : response.path("content")) {
            if ("text".equals(block.path("type").asText())) {
                text.append(block.path("text").asText());
            }
        }
        if (text.isEmpty()) {
            throw new IOException("Anthropic response contained no text (stop_reason="
                    + response.path("stop_reason").asText("?") + ")");
        }
        return text.toString();
    }

    @Override
    public String name() {
        return "anthropic:" + model;
    }

    static String trim(String url) {
        return url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    }
}
