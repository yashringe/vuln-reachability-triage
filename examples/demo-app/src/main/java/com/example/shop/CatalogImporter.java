package com.example.shop;

import org.yaml.snakeyaml.Yaml;

import java.util.Map;

/** Loads product data uploaded by partners with the default (unsafe) SnakeYAML constructor. */
public class CatalogImporter {

    public Map<String, Object> importCatalog(String uploadedYaml) {
        Yaml yaml = new Yaml();
        return yaml.load(uploadedYaml);
    }
}
