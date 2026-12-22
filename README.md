# vuln-reachability-triage

[![CI](https://github.com/yashringe/vuln-reachability-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/yashringe/vuln-reachability-triage/actions/workflows/ci.yml)

Dependency scanners report every CVE somewhere in your dependency tree. Most of them are in code your application never runs, so teams either drown in alerts or start ignoring them. This tool answers the question that matters for triage: **can my code actually reach the vulnerable method?**

It reads the CycloneDX SBOM of a Java application, looks up known vulnerabilities in [OSV](https://osv.dev), builds a call graph over the compiled application and all dependency jars, and gives every advisory one of three verdicts, with the call path as evidence:

| Verdict | Meaning |
|---|---|
| **Reachable** | A call path from your code to a vulnerable method exists. The report shows it. |
| **Unknown** | The tool cannot prove either way, and says why (no known vulnerable method, jar missing, analysis cut off, vulnerability can be triggered without a direct call). |
| **Not reachable** | Reviewed vulnerable methods exist in this version's jar, the analysis was complete, and no path leads there. |

```
SBOM (or the one inside a Spring Boot jar) ──▶ OSV lookup ──▶ affected dependencies ──┐
                                                                                        ├──▶ verdict per advisory
classes + dependency jars ──▶ call graph (ASM, class hierarchy analysis) ──────────────┘        │
            reviewed catalog of vulnerable methods ─┤ accepted risks ─┤                         ▼
            optional: a model suggests methods (checked against the jar, never dismisses)   Markdown · JSON · SARIF · OpenVEX
```

What changed in each version: [CHANGELOG.md](CHANGELOG.md).

## Example

From the sample project used in the end-to-end tests, scanned as a Spring Boot jar:

```markdown
| Reachable | Unknown | Not reachable | Vulnerable dependencies | Dependencies |
|---:|---:|---:|---:|---:|
| 1 | 2 | 1 | 2 | 2 |

1 finding is accepted as a known risk until a date; accepted findings do not fail the build.

## Fix plan
| Priority | Dependency | Change | Advisories |
|---|---|---|---|
| Reachable · critical | `com.example:lib:1.0` | Upgrade com.example:lib from 1.0 to 1.3. | CVE-2099-0001, CVE-2099-0003, CVE-2099-0002 |
| Unknown · low | `com.example:other:2.0` | Pin com.example:other to 2.1 in <dependencyManagement> (it comes in transitively at 2.0 via com.example:lib:1.0), or upgrade com.example:lib to a release that brings 2.1 or later. | CVE-2099-0004 |

## Reachable (1)
### CVE-2099-0001 in `com.example:lib:1.0`
**critical** (CVSS 9.8) · direct dependency · fixed in 1.2

Application code can reach a vulnerable method.

Call path:
1. `app.Main.main(String[])`
2. `lib.Substitutor.replace(String)`
3. `lib.DangerousLookup.lookup(String)`
```

The path goes through an interface: `Substitutor` calls `Lookup.lookup`, and `DangerousLookup` is one of its implementations. That is exactly how Log4Shell works (`StrSubstitutor` → `StrLookup` → `JndiLookup`).

`examples/demo-app` is a small shop app with log4j-core 2.14.1, snakeyaml 1.33 and commons-text 1.9. It logs customer input, loads uploaded YAML with the default constructor, and uses commons-text only for `WordUtils`. CI builds it, runs the tool against the live OSV API, checks that Log4Shell comes out as reachable with a call path and as `affected` in OpenVEX, and uploads the SARIF to code scanning. The full report is in the job summary of the `demo` job.

## Usage

Build the tool with `mvn -B package` (JDK 21) or download `vuln-triage.jar` from a [release](https://github.com/yashringe/vuln-reachability-triage/releases). Then pick what you have:

```bash
# 1. The Spring Boot jar you ship: classes and dependency jars come from inside it, and so does the
#    SBOM if the build has the CycloneDX plugin (Spring Boot 3.3+ packages it); otherwise add --sbom
java -jar vuln-triage.jar scan --jar target/shop.jar --markdown triage.md

# 2. Classes and an SBOM; dependency jars from ~/.m2 or Gradle's cache
mvn package org.cyclonedx:cyclonedx-maven-plugin:2.9.1:makeBom -DoutputFormat=json -DoutputName=bom
java -jar vuln-triage.jar scan --sbom target/bom.json --classes target/classes --sarif triage.sarif

# 3. Jars copied into a folder (works for any build tool)
mvn dependency:copy-dependencies
java -jar vuln-triage.jar scan --sbom target/bom.json --classes target/classes --jars-dir target/dependency

# 4. One module of a multi-module build: its sibling modules' jars are in their target folders
mvn package
java -jar vuln-triage.jar scan --sbom web/target/bom.json --classes web/target/classes --jars-dir .
```

A dependency jar that cannot be found matters when the code calls into it: the call graph cannot see what the jar's code calls next. Then findings without a path are **unknown**, never "not reachable", and a warning names the missing jars ([ADR 7](docs/adr/0007-missing-jars-make-the-analysis-incomplete.md)).

Exit codes: `0` passed, `1` the `--fail-on` policy failed, `2` invalid input, `3` lookup or analysis error, or any other failure. A failed OSV lookup, an SBOM without Maven dependencies, or vulnerable dependencies whose jars cannot be found are errors, never a clean report.

| Option | |
|---|---|
| `--fail-on never\|reachable\|unknown` | default `reachable`; `unknown` blocks everything not proven safe |
| `--min-severity high` | ignore less severe findings for the policy |
| `--accepted accepted-risks.json` | known risks with reason and end date: still reported, but they do not fail the build ([format](docs/accepted-risks.example.json)) |
| `--openvex triage.openvex.json` | VEX statements for Trivy, Grype and other scanners |
| `--sarif triage.sarif --sarif-manifest pom.xml` | code scanning alerts on the line that declares the dependency |
| `--maven-repo`, `--gradle-cache`, `--jars-dir` | where the dependency jars are; asked in the order jar folders, Maven, Gradle. `--jars-dir` searches four levels deep, so the root of a multi-module build finds `module/target/*.jar` |
| `--osv-offline Maven-all.zip` | no network: the [OSV export](https://osv-vulnerabilities.storage.googleapis.com/Maven/all.zip) or a folder of OSV JSON files |
| `--catalog team.json` | add reviewed vulnerable methods ([guide](docs/catalog.md)) |
| `--llm anthropic --suggest-symbols --explain` | let a model propose vulnerable methods and explain reachable findings. Keys only from `ANTHROPIC_API_KEY` / `OPENAI_API_KEY`; `--llm openai --llm-url http://localhost:11434/v1 --llm-model qwen2.5:7b` works with Ollama |
| `--max-methods N` | exploration limit (default 500 000); hitting it turns "not reachable" into "unknown" |

Or without installing Java, with the container image. Mount the project and run as your own user, so the reports written to the folder belong to you:

```bash
docker run --rm -v "$PWD:/work" --user "$(id -u):$(id -g)" ghcr.io/yashringe/vuln-reachability-triage:1.3 \
  scan --jar target/shop.jar --markdown triage.md
```

### GitHub Action

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
  - run: mvn -B package
  - uses: yashringe/vuln-reachability-triage@v1.3.1
    with:
      jar: target/shop.jar            # or: sbom: target/bom.json + classes: target/classes
      fail-on: reachable
      sarif: triage.sarif
      args: --accepted accepted-risks.json
  - if: always()
    uses: github/codeql-action/upload-sarif@v3
    with: { sarif_file: triage.sarif }
```

The action downloads the release jar, checks its SHA-256 and its signed build provenance ([how to check it yourself](SECURITY.md#verifying-a-release)), and adds the Markdown report to the job summary. Reachable findings show up as errors in code scanning, unknown ones as warnings, not reachable ones as notes, and accepted ones as suppressed.

- Pinning by commit, as GitHub's hardening guide recommends, works too: `uses: yashringe/vuln-reachability-triage@<commit SHA of v1.3.1> # v1.3.1`.
- It runs on Linux, macOS and Windows runners. If the job has no Java 21 or newer, the action installs Temurin 21, which then stays the job's Java; run it after your build steps.
- Inputs: `sbom`, `classes`, `jar`, `fail-on`, `min-severity`, `markdown`, `sarif`, `openvex`, `args`, `version`, `verify-attestation`; output `exit-code`.

### Accepted risks

```json
{"version": 1, "accepted": [
  {"id": "CVE-2022-1471", "package": "org.yaml:snakeyaml", "expires": "2027-03-31",
   "reason": "Only parses YAML from our own config repository", "reference": "EXC-2026-014"}]}
```

Every entry needs a reason and an end date. Two weeks before the date the report warns, after it the finding counts again, and entries that no longer match anything are reported so the file stays clean. The format is small on purpose, so exceptions approved in a risk register can be exported to it.

### OpenVEX

`--openvex` writes one statement per finding: **not reachable** becomes `not_affected` with justification `vulnerable_code_not_in_execute_path`, **reachable** becomes `affected` with the fix as action statement, and **unknown** becomes `under_investigation`. Scanners that read VEX can then drop exactly the alerts this analysis showed to be unreachable, and nothing else.

## How the call graph works

- **Entry points:** every method of the application's own classes (in a Spring Boot jar, `BOOT-INF/classes`; the launcher is not application code).
- **Virtual and interface calls:** class hierarchy analysis. A call to `Lookup.lookup` may go to every implementation in the classpath. This over-approximates, which is the safe direction.
- **Also followed:** lambdas and method references, static initialisers, and methods of classes that extend JDK types (`Thread.run`, `Comparator.compare`), since the JDK calls those back.
- **Lazy:** class headers are read up front, method bodies only when the search reaches them. One breadth-first search answers all advisories, and gives the shortest path.
- **Not followed:** reflection, `ServiceLoader`, code generated at run time, and framework entry points your code does not call. This is the reason "not reachable" needs a catalog entry that says the vulnerability needs an ordinary call.
- **Missing jars:** calls into classes that are in no analysed jar and not in the JDK are recorded. If a dependency jar is missing, such a call may lead into it, and the analysis counts as incomplete.

The built-in catalog (`src/main/resources/curated-symbols.json`) covers Log4Shell and CVE-2021-45046, Text4Shell, the SnakeYAML constructor issue and its six parser denial-of-service CVEs, and five Log4j 1.x CVEs (SocketServer, JMSAppender, JMSSink, JDBCAppender, Chainsaw). Each entry says whether a missing call path is meaningful (`callGraphSound`); entries for things created from configuration files, such as Log4j 1.x appenders, can make a finding reachable but never dismiss it. [docs/catalog.md](docs/catalog.md) explains how to write and review entries.

## Architecture

Ports and adapters. `domain` and `application` use only the JDK. ArchUnit tests check the layering and that there are no package cycles.

```
src/main/java/io/github/yashringe/reachability
├── domain/model        Coordinates, Dependency (with the chain that pulls it in), Advisory, Finding,
│                       AcceptedRisk, VulnerableSymbol, Verdict, ...
├── domain/service      MavenVersion ordering, affected ranges, CVSS 3.1, TriagePolicy,
│                       Reachability (BFS), FixPlanner, FailurePolicy, CandidateSymbols
├── application         TriageService (the use case), ports, report model
├── adapter/in/cli      argument parsing, exit codes
├── adapter/out/        sbom (CycloneDX) · osv (API, offline) · jars (Maven, Gradle, folders, Spring Boot jars)
│                       bytecode (ASM, CHA) · catalog · accept (accepted risks) · llm (Anthropic, OpenAI-compatible)
│                       report (Markdown, JSON, SARIF, OpenVEX) · http (shared client)
└── config/Bootstrap    composition root
```

Design decisions are in [`docs/adr`](docs/adr): CHA on bytecode, asymmetric evidence for verdicts, "the model suggests, the code decides", why there is no framework, scanning packaged applications, and VEX and accepted risks.

## Tests

```bash
mvn verify        # unit + integration tests, JaCoCo line coverage gate 85 %, ArchUnit rules
```

- **Domain:** Maven version ordering (`1.10 > 1.9`, `2.0-rc1 < 2.0`, qualifiers), affected ranges with Log4Shell's three maintenance lines, CVSS 3.1 scores of real CVEs, every branch of the verdict policy, BFS limits and cycles, fix planning when no single version fixes everything, accepted risks never failing the build.
- **Call graph:** a small app and library are compiled during the test and analysed as classes, as a jar in a Maven repository and as a Spring Boot jar: interface dispatch, `Thread` callbacks, static initialisers, lambdas, template methods, constructors as symbols, unreachable code, corrupt jars and class files, duplicate classes, limits.
- **Adapters:** OSV API against a local HTTP server (batching, pagination, retries with `Retry-After`, no retry on 4xx, response limits, withdrawn records, User-Agent), offline OSV folder and zip, CycloneDX edge cases and dependency chains, Gradle cache and jar folders, nested jars with zip-slip names and size limits, catalog and accepted-risk validation, both model APIs, report escaping, SARIF lines and suppressions, OpenVEX statuses.
- **Use case:** model suggestions that are invented, not declared or not Java names are dropped; model symbols never give "not reachable"; methods missing from a version are skipped with a warning; calls into a missing jar make the analysis incomplete; unusable input is an error, not a clean report.
- **End to end:** the CLI on the sample project with real files (classes, a jar folder and a Spring Boot jar), checking verdicts, call path, fix plan, SARIF, OpenVEX, accepted risks and exit codes, and a vulnerable method reached only through a jar that is first missing, then supplied.

CI also scans the tool with itself, through the GitHub Action in this repository.

## Limitations

- JVM bytecode and Maven coordinates. Gradle projects work with a CycloneDX JSON SBOM; jars are found in Gradle's cache or a jar folder.
- CHA can report paths that never run in practice. Read the path before acting on it.
- OSV advisories that only carry a CVSS 4.0 vector are rated by GitHub's severity label, without a numeric score.
- The catalog is still small. Without an entry (or a model suggestion) a finding stays unknown unless a path is found. Adding reviewed entries is the main way to make the tool more useful for a team.
