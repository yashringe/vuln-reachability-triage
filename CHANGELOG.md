# Changelog

Versions follow [Semantic Versioning](https://semver.org). The release workflow takes the notes for a
tag from the section with the same version.

## [1.3.0] - 2026-12-08

### Added
- `--jar`: scan a Spring Boot executable jar or war as shipped. Application classes come from
  `BOOT-INF/classes`, dependencies from the nested jars, and the SBOM from the jar itself
  (Spring Boot 3.3+, `Sbom-Location`), so `--sbom` is optional.
- Dependency jars from Gradle's cache (`--gradle-cache`) and from plain folders (`--jars-dir`), matched
  by file name or `pom.properties`.
- The chain that pulls in a transitive dependency, in every report. Fix advice names the parent, and
  SARIF results point at the line of the build file that declares it.
- `--openvex`: OpenVEX 0.2.0 statements (`not_affected` only for "not reachable").
- `--accepted`: accepted risks with reason, reference and end date. They stay in the reports
  (SARIF suppressions) but do not fail the build; expired and unused entries are reported.
- Catalog: five Log4j 1.x CVEs and six SnakeYAML parser denial-of-service CVEs, and
  [docs/catalog.md](docs/catalog.md) on writing and reviewing entries.
- Release workflow (jar, SHA-256 and SBOM on GitHub Releases, image on GHCR) and a composite
  GitHub Action (`uses: yashringe/vuln-reachability-triage@v1.3.0`).

### Fixed
- An SBOM without Maven dependencies, or vulnerable dependencies whose jars cannot be found, gave a
  clean result or only unknown findings (which the default policy does not fail on). Both are now
  input errors (exit code 2).
- Catalog entries that name methods from several versions (`DnsStringLookup` exists only from
  commons-text 1.8) made older versions unknown. Methods missing from the scanned version are skipped
  with a warning.
- Reports printed to standard output turned non-ASCII characters into `?` under a POSIX locale.

### Changed
- `--llm openai` needs `--llm-model`; there is no model name that is right for OpenAI, Ollama and vLLM.
- The offline OSV source keeps only the records of the scanned packages in memory.
- Outbound requests send a User-Agent with the tool version.
- CI cancels superseded runs, has job timeouts and does not keep checkout credentials. Dependabot
  groups updates and no longer proposes another Java release for the Docker images.

## [1.2.1] - 2026-11-30

First published version: CycloneDX SBOM, OSV lookup (online and offline), call graph on bytecode with
class hierarchy analysis, reviewed catalog, optional model suggestions, Markdown, JSON and SARIF
reports, `--fail-on` policy.
