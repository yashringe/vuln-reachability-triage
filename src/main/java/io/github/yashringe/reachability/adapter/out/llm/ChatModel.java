package io.github.yashringe.reachability.adapter.out.llm;

import java.io.IOException;

/** One request, one text answer. Implementations: Anthropic Messages API, OpenAI-compatible chat. */
public interface ChatModel {

    String complete(String system, String user, int maxTokens) throws IOException, InterruptedException;

    String name();
}
