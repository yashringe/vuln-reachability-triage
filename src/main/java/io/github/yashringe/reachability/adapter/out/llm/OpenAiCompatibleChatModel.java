package io.github.yashringe.reachability.adapter.out.llm;

import com.fasterxml.jackson.databind.JsonNode;
import io.github.yashringe.reachability.adapter.out.http.JsonHttp;

import java.io.IOException;
import java.net.URI;
import java.util.List;
import java.util.Map;

/** OpenAI chat completions, also served by Ollama, vLLM and others ({@code http://localhost:11434/v1}). */
public final class OpenAiCompatibleChatModel implements ChatModel {

    private final JsonHttp http;
    private final URI endpoint;
    private final String apiKey;
    private final String model;

    /** @param apiKey may be empty for local servers */
    public OpenAiCompatibleChatModel(JsonHttp http, String baseUrl, String apiKey, String model) {
        this.http = http;
        this.endpoint = JsonHttp.requireSafe(AnthropicChatModel.trim(baseUrl) + "/chat/completions");
        this.apiKey = apiKey == null ? "" : apiKey;
        this.model = model;
    }

    @Override
    public String complete(String system, String user, int maxTokens) throws IOException, InterruptedException {
        Map<String, Object> body = Map.of(
                "model", model,
                "temperature", 0,
                "max_tokens", maxTokens,
                "messages", List.of(Map.of("role", "system", "content", system),
                        Map.of("role", "user", "content", user)));
        Map<String, String> headers = apiKey.isEmpty() ? Map.of() : Map.of("Authorization", "Bearer " + apiKey);
        JsonNode response = http.post(endpoint, headers, body);
        JsonNode content = response.path("choices").path(0).path("message").path("content");
        if (!content.isTextual() || content.asText().isBlank()) {
            throw new IOException("Chat completion contained no text");
        }
        return content.asText();
    }

    @Override
    public String name() {
        return "openai-compatible:" + model;
    }
}
