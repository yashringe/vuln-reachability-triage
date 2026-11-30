# vuln-reachability-triage

[![CI](https://github.com/yashringe/vuln-reachability-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/yashringe/vuln-reachability-triage/actions/workflows/ci.yml)

Dependency scanners report every CVE somewhere in your dependency tree. Most of them are in code your application never runs, so teams either drown in alerts or start ignoring them. This tool answers the question that matters for triage: **can my code actually reach the vulnerable method?**

It reads the CycloneDX SBOM of a Maven project, looks up known vulnerabilities in [OSV](https://osv.dev), builds a call graph over the compiled application and all dependency jars, and gives every advisory one of three verdicts, with the call path as evidence:

| Verdict | Meaning |
|---|---|
| **Reachable** | A call path from your code to a vulnerable method exists. The report shows it. |
| **Unknown** | The tool cannot prove either way, and says why (no known vulnerable method, jar missing, analysis cut off, vulnerability can be triggered without a direct call). |
| **Not reachable** | Reviewed vulnerable methods exist in this version's jar, the analysis was complete, and no path leads there. |

```
SBOM ──▶ OSV lookup ──▶ affected dependencies ──┐
                                                 ├──▶ verdict per advisory ──▶ Markdown · JSON · SARIF
target/classes + jars ──▶ call graph (ASM, CHA) ─┘          ▲
                  reviewed catalog of vulnerable methods ───┤
                  optional: model suggests methods ─────────┘ (checked against the jar, can never dismiss a finding)
```

## Example

From the sample project used in the end-to-end test (`SampleProject`):

```markdown
## Fix plan
| Priority | Dependency | Change | Advisories |
|---|---|---|---|
| Reachable · critical | `com.example:lib:1.0` | Upgrade com.example:lib from 1.0 to 1.3. | CVE-2099-0001, CVE-2099-0003, CVE-2099-0002 |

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

`examples/demo-app` is a small shop app with log4j-core 2.14.1, snakeyaml 1.33 and commons-text 1.9. It logs customer input, loads uploaded YAML with the default constructor, and uses commons-text only for `WordUtils`. CI builds it, runs the tool against the live OSV API, checks that Log4Shell comes out as reachable with a call path, and uploads the SARIF to code scanning. The full report is in the job summary of the `demo` job.

## Usage

```bash
mvn -B package                                    # builds target/vuln-triage.jar

# in the project you want to check
mvn package org.cyclonedx:cyclonedx-maven-plugin:2.9.1:makeBom -DoutputFormat=json -DoutputName=bom
java -jar vuln-triage.jar scan --sbom target/bom.json --classes target/classes \
     --markdown triage.md --sarif triage.sarif
```

Exit codes: `0` passed, `1` the `--fail-on` policy failed, `2` invalid input, `3` lookup or analysis error. A failed OSV lookup is always an error, never an empty report.

Useful options (`--help` lists all):

| Option | |
|---|---|
| `--fail-on never\|reachable\|unknown` | default `reachable`; `unknown` blocks everything not proven safe |
| `--min-severity high` | ignore less severe findings for the policy |
| `--osv-offline Maven-all.zip` | no network: use the [OSV export](https://osv-vulnerabilities.storage.googleapis.com/Maven/all.zip) or a folder of OSV JSON files |
| `--catalog team.json` | add reviewed vulnerable methods (format: `docs/team-catalog.example.json`) |
| `--llm anthropic --suggest-symbols --explain` | let a model propose vulnerable methods and explain reachable findings. Keys come from `ANTHROPIC_API_KEY` / `OPENAI_API_KEY`; `--llm openai --llm-url http://localhost:11434/v1` works with Ollama |
| `--max-methods N` | exploration limit (default 500 000); hitting it turns "not reachable" into "unknown" |

In GitHub Actions:

```yaml
- run: mvn -B package org.cyclonedx:cyclonedx-maven-plugin:2.9.1:makeBom -DoutputFormat=json -DoutputName=bom
- run: java -jar vuln-triage.jar scan --sbom target/bom.json --classes target/classes --sarif triage.sarif --markdown triage.md
- if: always()
  run: cat triage.md >> "$GITHUB_STEP_SUMMARY"
- if: always()
  uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: triage.sarif }
```

Reachable findings show up as errors in code scanning, unknown ones as warnings and not reachable ones as notes.

## How the call graph works

- **Entry points:** every method of the application's own classes.
- **Virtual and interface calls:** class hierarchy analysis. A call to `Lookup.lookup` may go to every implementation in the classpath. This over-approximates, which is the safe direction.
- **Also followed:** lambdas and method references, static initialisers, and methods of classes that extend JDK types (`Thread.run`, `Comparator.compare`), since the JDK calls those back.
- **Lazy:** class headers are read up front, method bodies only when the search reaches them. One breadth-first search answers all advisories, and gives the shortest path.
- **Not followed:** reflection, `ServiceLoader`, code generated at run time, and framework entry points your code does not call. This is the reason "not reachable" needs a catalog entry that says the vulnerability needs an ordinary call.

The built-in catalog (`src/main/resources/curated-symbols.json`) covers Log4Shell (CVE-2021-44228) and its follow-up CVE-2021-45046, Text4Shell and the SnakeYAML constructor issue. Entries are validated strictly when loaded, and each one says whether a missing call path is meaningful (`callGraphSound`). Set it to false when a vulnerability can be triggered without an ordinary call from your code, for example by a framework through reflection. Such an entry can make a finding reachable but never dismisses it.

## Architecture

Ports and adapters. `domain` and `application` use only the JDK. ArchUnit tests check the layering and that there are no package cycles.

```
src/main/java/io/github/yashringe/reachability
├── domain/model        Coordinates, Advisory, Finding, VulnerableSymbol, Verdict, ...
├── domain/service      MavenVersion ordering, affected ranges, CVSS 3.1, TriagePolicy,
│                       Reachability (BFS), FixPlanner, FailurePolicy, CandidateSymbols
├── application         TriageService (the use case), ports, report model
├── adapter/in/cli      argument parsing, exit codes
├── adapter/out/        sbom (CycloneDX) · osv (API, offline) · maven (local repository)
│                       bytecode (ASM, CHA) · catalog · llm (Anthropic, OpenAI-compatible)
│                       report (Markdown, JSON, SARIF) · http (shared client)
└── config/Bootstrap    composition root
```

Design decisions are in [`docs/adr`](docs/adr): CHA on bytecode, asymmetric evidence for verdicts, "the model suggests, the code decides", and why there is no framework.

## Tests

```bash
mvn verify        # unit + integration tests, JaCoCo line coverage gate 85 %, ArchUnit rules
```

- **Domain:** Maven version ordering (`1.10 > 1.9`, `2.0-rc1 < 2.0`, qualifiers), affected ranges with Log4Shell's three maintenance lines, CVSS 3.1 scores of real CVEs, every branch of the verdict policy, BFS limits and cycles, fix planning when no single version fixes everything.
- **Call graph:** a small app and library are compiled during the test, packed into a jar in a Maven repository layout, and analysed: interface dispatch, `Thread` callbacks, static initialisers, lambdas, template methods, unreachable code, corrupt jars and class files, duplicate classes, limits.
- **Adapters:** OSV API against a local HTTP server (batching, pagination, retries with `Retry-After`, no retry on 4xx, response limits, withdrawn records), offline OSV folder and zip, CycloneDX edge cases, catalog validation, both model APIs, report escaping and SARIF structure.
- **Use case:** model suggestions that are invented, not declared or not Java names are dropped; model symbols never give "not reachable"; model call budget; aliases reported once.
- **End to end:** the CLI on the sample project with real files, checking verdicts, call path, fix plan, SARIF and exit codes.

CI also scans the tool with itself and fails if any of its own dependencies has a reachable vulnerability.

## Limitations

- Maven and JVM bytecode only. Gradle works if you produce a CycloneDX JSON SBOM and pass the classes directory; the jars must be in a Maven-layout repository.
- Spring Boot fat jars are not unpacked; pass `target/classes`.
- CHA can report paths that never run in practice. Read the path before acting on it.
- The catalog is small. Without an entry (or a model suggestion) a finding stays unknown unless a path is found. Adding reviewed entries is the main way to make the tool more useful for a team.
