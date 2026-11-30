package io.github.yashringe.reachability.adapter.out.catalog;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.yashringe.reachability.application.port.InputException;
import io.github.yashringe.reachability.application.port.SymbolCatalog;
import io.github.yashringe.reachability.domain.model.Advisory;
import io.github.yashringe.reachability.domain.model.CatalogEntry;
import io.github.yashringe.reachability.domain.model.VulnerableSymbol;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The reviewed catalog: {@code curated-symbols.json} on the classpath plus optional team files.
 * Files are validated strictly, because a wrong entry can turn into a wrong NOT_REACHABLE.
 * Later files override earlier entries with the same id and package.
 */
public final class JsonSymbolCatalog implements SymbolCatalog {

    public static final String BUILT_IN = "/curated-symbols.json";
    private static final Pattern ID = Pattern.compile("(CVE-\\d{4}-\\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3})");
    private static final Pattern PACKAGE = Pattern.compile("[A-Za-z0-9_.\\-]+:[A-Za-z0-9_.\\-]+");
    private static final Set<String> ENTRY_FIELDS = Set.of("ids", "package", "symbols", "callGraphSound", "note",
            "references");

    private final List<CatalogEntry> entries;

    private JsonSymbolCatalog(List<CatalogEntry> entries) {
        this.entries = List.copyOf(entries);
    }

    public static JsonSymbolCatalog load(ObjectMapper mapper, List<Path> extraFiles) throws InputException {
        Map<String, CatalogEntry> byKey = new HashMap<>();
        List<String> order = new ArrayList<>();
        try (InputStream in = JsonSymbolCatalog.class.getResourceAsStream(BUILT_IN)) {
            if (in == null) {
                throw new InputException("Built-in catalog " + BUILT_IN + " is missing from the jar");
            }
            merge(parse(mapper.readTree(in), BUILT_IN), byKey, order);
        } catch (IOException e) {
            throw new InputException("Built-in catalog is invalid: " + e.getMessage(), e);
        }
        for (Path file : extraFiles) {
            try {
                if (!Files.isRegularFile(file) || Files.size(file) > 5 * 1024 * 1024) {
                    throw new InputException("Catalog file not found or too large: " + file);
                }
                merge(parse(mapper.readTree(file.toFile()), file.toString()), byKey, order);
            } catch (IOException e) {
                throw new InputException("Cannot read catalog " + file + ": " + e.getMessage(), e);
            }
        }
        List<CatalogEntry> result = new ArrayList<>();
        for (String key : order) {
            CatalogEntry entry = byKey.get(key);
            if (entry != null && !result.contains(entry)) {
                result.add(entry);
            }
        }
        return new JsonSymbolCatalog(result);
    }

    @Override
    public Optional<CatalogEntry> find(Advisory advisory) {
        return entries.stream().filter(e -> e.covers(advisory)).findFirst();
    }

    @Override
    public int size() {
        return entries.size();
    }

    private static void merge(List<CatalogEntry> parsed, Map<String, CatalogEntry> byKey, List<String> order) {
        for (CatalogEntry entry : parsed) {
            for (String id : entry.ids()) {
                String key = entry.packageName() + "|" + id.toUpperCase(Locale.ROOT);
                CatalogEntry previous = byKey.put(key, entry);
                if (previous == null) {
                    order.add(key);
                } else if (!previous.equals(entry)) {
                    // The overridden entry must not keep matching through its other ids
                    for (String other : previous.ids()) {
                        byKey.remove(previous.packageName() + "|" + other.toUpperCase(Locale.ROOT), previous);
                    }
                }
            }
        }
    }

    static List<CatalogEntry> parse(JsonNode root, String source) throws InputException {
        if (root == null || root.path("version").asInt(-1) != 1 || !root.path("entries").isArray()) {
            throw new InputException(source + ": expected {\"version\": 1, \"entries\": [...]}");
        }
        List<CatalogEntry> entries = new ArrayList<>();
        Set<String> keys = new HashSet<>();
        int index = 0;
        for (JsonNode node : root.get("entries")) {
            String where = source + " entry " + index++;
            if (!node.isObject()) {
                throw new InputException(where + ": must be an object");
            }
            for (var names = node.fieldNames(); names.hasNext(); ) {
                String field = names.next();
                if (!ENTRY_FIELDS.contains(field)) {
                    throw new InputException(where + ": unknown field '" + field + "'");
                }
            }
            List<String> ids = new ArrayList<>();
            for (JsonNode id : node.path("ids")) {
                if (!id.isTextual() || !ID.matcher(id.asText()).matches()) {
                    throw new InputException(where + ": invalid advisory id " + id);
                }
                ids.add(id.asText());
            }
            String packageName = node.path("package").asText("");
            if (!PACKAGE.matcher(packageName).matches()) {
                throw new InputException(where + ": 'package' must be groupId:artifactId");
            }
            if (!node.path("callGraphSound").isBoolean()) {
                throw new InputException(where + ": 'callGraphSound' must be true or false");
            }
            List<VulnerableSymbol> symbols = new ArrayList<>();
            for (JsonNode symbol : node.path("symbols")) {
                try {
                    symbols.add(new VulnerableSymbol(symbol.path("class").asText(""), symbol.path("method").asText(""),
                            VulnerableSymbol.Source.CATALOG));
                } catch (IllegalArgumentException e) {
                    throw new InputException(where + ": " + e.getMessage(), e);
                }
            }
            for (String id : ids) {
                if (!keys.add(packageName + "|" + id.toUpperCase(Locale.ROOT))) {
                    throw new InputException(where + ": " + id + " for " + packageName + " is listed twice");
                }
            }
            try {
                entries.add(new CatalogEntry(ids, packageName, symbols, node.get("callGraphSound").asBoolean(),
                        node.path("note").asText("")));
            } catch (IllegalArgumentException e) {
                throw new InputException(where + ": " + e.getMessage(), e);
            }
        }
        return entries;
    }
}
