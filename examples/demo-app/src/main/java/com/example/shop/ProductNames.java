package com.example.shop;

import org.apache.commons.text.WordUtils;

/** Uses commons-text, but only for capitalisation; string interpolation is never used. */
public class ProductNames {

    public String displayName(String raw) {
        return WordUtils.capitalizeFully(raw.strip());
    }
}
