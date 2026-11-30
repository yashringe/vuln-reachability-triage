package io.github.yashringe.reachability.application.port;

import io.github.yashringe.reachability.domain.model.Advisory;
import io.github.yashringe.reachability.domain.model.CatalogEntry;

import java.util.Optional;

/** Reviewed knowledge about which methods a vulnerability needs. */
public interface SymbolCatalog {

    Optional<CatalogEntry> find(Advisory advisory);

    int size();
}
