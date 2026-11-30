package io.github.yashringe.reachability.adapter.out.osv;

import com.fasterxml.jackson.databind.JsonNode;
import io.github.yashringe.reachability.domain.model.Advisory;
import io.github.yashringe.reachability.domain.model.Severity;
import io.github.yashringe.reachability.domain.model.VersionRange;
import io.github.yashringe.reachability.domain.service.Cvss31;

import java.util.ArrayList;
import java.util.List;
import java.util.OptionalDouble;
import java.util.regex.Pattern;

/** Maps OSV JSON (https://ossf.github.io/osv-schema/) to {@link Advisory}. */
final class OsvJson {

    static final String ECOSYSTEM = "Maven";
    static final Pattern ID = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._:-]{1,100}");

    private OsvJson() {
    }

    static boolean isWithdrawn(JsonNode vuln) {
        return vuln.hasNonNull("withdrawn");
    }

    /** Package names (groupId:artifactId) this record affects in the Maven ecosystem. */
    static List<String> mavenPackages(JsonNode vuln) {
        List<String> names = new ArrayList<>();
        for (JsonNode affected : vuln.path("affected")) {
            JsonNode pkg = affected.path("package");
            if (ECOSYSTEM.equals(pkg.path("ecosystem").asText()) && pkg.hasNonNull("name")) {
                String name = pkg.get("name").asText();
                if (!names.contains(name)) {
                    names.add(name);
                }
            }
        }
        return names;
    }

    /** The advisory as it applies to one package; ranges of other packages in the record are ignored. */
    static Advisory toAdvisory(JsonNode vuln, String packageName) {
        String id = vuln.path("id").asText("");
        if (!ID.matcher(id).matches()) {
            throw new IllegalArgumentException("OSV record without a valid id");
        }
        List<VersionRange> ranges = new ArrayList<>();
        List<String> versions = new ArrayList<>();
        for (JsonNode affected : vuln.path("affected")) {
            JsonNode pkg = affected.path("package");
            if (!ECOSYSTEM.equals(pkg.path("ecosystem").asText()) || !packageName.equals(pkg.path("name").asText())) {
                continue;
            }
            for (JsonNode range : affected.path("ranges")) {
                if ("ECOSYSTEM".equals(range.path("type").asText())) {
                    ranges.addAll(ranges(range.path("events")));
                }
            }
            for (JsonNode version : affected.path("versions")) {
                versions.add(version.asText());
            }
        }
        Double score = null;
        for (JsonNode severity : vuln.path("severity")) {
            String type = severity.path("type").asText();
            if (type.equals("CVSS_V3")) {
                OptionalDouble s = Cvss31.baseScore(severity.path("score").asText());
                if (s.isPresent() && (score == null || s.getAsDouble() > score)) {
                    score = s.getAsDouble();
                }
            }
        }
        Severity rating = score != null ? Severity.fromScore(score)
                : Severity.parse(vuln.path("database_specific").path("severity").asText(null));
        List<String> aliases = new ArrayList<>();
        for (JsonNode alias : vuln.path("aliases")) {
            if (ID.matcher(alias.asText()).matches()) {
                aliases.add(alias.asText());
            }
        }
        List<String> references = new ArrayList<>();
        for (JsonNode reference : vuln.path("references")) {
            String url = reference.path("url").asText("");
            if (url.startsWith("https://") && references.size() < 10) {
                references.add(url);
            }
        }
        return new Advisory(id, aliases, vuln.path("summary").asText(""), vuln.path("details").asText(""),
                rating, score, packageName, ranges, versions, references);
    }

    /** OSV events are ordered: introduced, then fixed or last_affected, then introduced again. */
    private static List<VersionRange> ranges(JsonNode events) {
        List<VersionRange> result = new ArrayList<>();
        String introduced = null;
        boolean open = false;
        for (JsonNode event : events) {
            if (event.hasNonNull("introduced")) {
                if (open) {
                    result.add(new VersionRange(introduced, null, null));
                }
                introduced = event.get("introduced").asText();
                open = true;
            } else if (event.hasNonNull("fixed") && open) {
                result.add(new VersionRange(introduced, event.get("fixed").asText(), null));
                open = false;
            } else if (event.hasNonNull("last_affected") && open) {
                result.add(new VersionRange(introduced, null, event.get("last_affected").asText()));
                open = false;
            }
        }
        if (open) {
            result.add(new VersionRange(introduced, null, null)); // no fix released yet
        }
        return result;
    }
}
