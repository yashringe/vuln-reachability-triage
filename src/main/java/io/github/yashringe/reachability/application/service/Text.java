package io.github.yashringe.reachability.application.service;

/** Cleans text that comes from outside (advisory databases, models) before it is stored. */
public final class Text {

    private Text() {
    }

    /** Removes control characters, collapses whitespace and cuts at a word boundary. */
    public static String sanitize(String text, int maxLength) {
        if (text == null) {
            return "";
        }
        String clean = text.replaceAll("[\\p{Cntrl}&&[^\\n\\t]]", "")
                .replaceAll("[\\t ]+", " ")
                .replaceAll("\\n{3,}", "\n\n")
                .strip();
        if (clean.length() <= maxLength) {
            return clean;
        }
        int cut = clean.lastIndexOf(' ', maxLength - 1);
        return clean.substring(0, cut > maxLength / 2 ? cut : maxLength - 1) + "…";
    }
}
