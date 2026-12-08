package io.github.yashringe.reachability.adapter.out.accept;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.yashringe.reachability.application.port.InputException;
import io.github.yashringe.reachability.domain.model.AcceptedRisk;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Reads accepted risks, checked strictly because a typo here silently hides a finding:
 * <pre>
 * {"version": 1, "accepted": [
 *   {"id": "CVE-2022-1471", "package": "org.yaml:snakeyaml", "expires": "2027-03-31",
 *    "reason": "Only parses YAML from our own config repository", "reference": "EXC-2026-014"}]}
 * </pre>
 * The format is small on purpose, so exceptions approved in a risk register can be exported to it.
 */
public final class AcceptedRiskFile {

    private static final Pattern ID = Pattern.compile("(CVE-\\d{4}-\\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3})");
    private static final Pattern PACKAGE = Pattern.compile("[A-Za-z0-9_.\\-]+:[A-Za-z0-9_.\\-]+");
    private static final Set<String> FIELDS = Set.of("id", "package", "reason", "reference", "expires");

    private AcceptedRiskFile() {
    }

    public static List<AcceptedRisk> load(ObjectMapper mapper, Path file) throws InputException {
        JsonNode root;
        try {
            if (!Files.isRegularFile(file) || Files.size(file) > 5 * 1024 * 1024) {
                throw new InputException("Accepted risks file not found or too large: " + file);
            }
            root = mapper.readTree(file.toFile());
        } catch (IOException e) {
            throw new InputException("Cannot read accepted risks " + file + ": " + e.getMessage(), e);
        }
        if (root == null || root.path("version").asInt(-1) != 1 || !root.path("accepted").isArray()) {
            throw new InputException(file + ": expected {\"version\": 1, \"accepted\": [...]}");
        }
        List<AcceptedRisk> risks = new ArrayList<>();
        int index = 0;
        for (JsonNode node : root.get("accepted")) {
            String where = file.getFileName() + " entry " + index++;
            if (!node.isObject()) {
                throw new InputException(where + ": must be an object");
            }
            for (var names = node.fieldNames(); names.hasNext(); ) {
                String field = names.next();
                if (!FIELDS.contains(field)) {
                    throw new InputException(where + ": unknown field '" + field + "'");
                }
            }
            String id = node.path("id").asText("");
            if (!ID.matcher(id).matches()) {
                throw new InputException(where + ": 'id' must be a CVE or GHSA id, got '" + id + "'");
            }
            String packageName = node.hasNonNull("package") ? node.get("package").asText() : null;
            if (packageName != null && !PACKAGE.matcher(packageName).matches()) {
                throw new InputException(where + ": 'package' must be groupId:artifactId");
            }
            LocalDate expires;
            try {
                expires = LocalDate.parse(node.path("expires").asText(""));
            } catch (DateTimeParseException e) {
                throw new InputException(where + ": 'expires' must be a date like 2027-03-31 (it is required)", e);
            }
            try {
                risks.add(new AcceptedRisk(id, packageName, node.path("reason").asText(""),
                        node.hasNonNull("reference") ? node.get("reference").asText() : null, expires));
            } catch (IllegalArgumentException e) {
                throw new InputException(where + ": " + e.getMessage(), e);
            }
        }
        return List.copyOf(risks);
    }
}
