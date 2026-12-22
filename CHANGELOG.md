# Changelog

Versions follow [Semantic Versioning](https://semver.org). The release workflow takes the notes for a
tag from the section with the same version.

## [1.3.1] - 2026-12-22

### Fixed
- The 1.3.0 release published the jar but not the container image: ghcr.io refused the image index
  that Docker adds for its default attestation manifest. The image is now pushed as a single
  manifest, also tagged `latest`, and the release workflow can be re-run after a failure (an
  existing release gets its files replaced instead of failing).
- Dependabot proposed a Java 26 build image (`maven:3.9-eclipse-temurin-26`); the Java version
  in that tag's suffix is now really ignored.

### Changed
- CI builds the container image on every change and runs `--version` in it, so a broken Dockerfile
  or base image shows up in the pull request, not in a release.

## [1.3.0] - 2026-12-22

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
  (SARIF suppressions) but do not fail the build; expired and unused entries are reported, and an
  acceptance that ends within two weeks gets a warning before the build starts failing.
- Catalog: five Log4j 1.x CVEs and six SnakeYAML parser denial-of-service CVEs, and
  [docs/catalog.md](docs/catalog.md) on writing and reviewing entries.
- Release workflow (jar, SHA-256, signed build provenance and SBOM on GitHub Releases, image on GHCR)
  and a composite GitHub Action (`uses: yashringe/vuln-reachability-triage@v1.3.0`). The action checks
  the jar's SHA-256 and provenance, works when pinned to a commit SHA, runs on Linux, macOS and
  Windows runners, and only installs Java when the job has no Java 21 or newer.

### Fixed
- **A vulnerable method reached only through a missing dependency jar could be reported as "not
  reachable".** The call graph cannot see inside a jar it does not have, for example a sibling module
  of a multi-module build that is not in `~/.m2`. Calls into classes that no analysed jar or the JDK
  provides are now recorded; if a jar is missing and the code calls such classes, findings without a
  path are unknown and a warning names the missing jars
  ([ADR 7](docs/adr/0007-missing-jars-make-the-analysis-incomplete.md)). This also affected 1.2.1.
- `--jars-dir` searches four levels deep (`--jars-dir .` finds the jars of all modules of a build)
  and no longer takes a `-sources` or `-javadoc` jar for the real one.
- An SBOM without Maven dependencies, or vulnerable dependencies whose jars cannot be found, gave a
  clean result or only unknown findings (which the default policy does not fail on). Both are now
  input errors (exit code 2).
- Catalog entries that name methods from several versions (`DnsStringLookup` exists only from
  commons-text 1.8) made older versions unknown. Methods missing from the scanned version are skipped
  with a warning.
- Reports printed to standard output turned non-ASCII characters into `?` under a POSIX locale.
- An unexpected error, or running out of memory, ended the JVM with exit code 1, which reads as "the
  policy failed". It is now exit code 3 with a message (for memory: raise `-Xmx` or lower `--max-methods`).
- Windows: SARIF locations given as `examples\app\pom.xml` were not valid URIs and matched no file in
  code scanning; they are now `examples/app/pom.xml` (spaces and non-ASCII characters percent-encoded).
  `~` at the start of a path option works in PowerShell, which does not expand it, and an invalid path
  is a usage error instead of a stack trace.
- The temporary copies of a Spring Boot jar's nested jars are deleted when a scan is interrupted.
- Two report options that name the same file in different ways (`out/r.json`, `./out/r.json`) are
  rejected like identical ones.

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
