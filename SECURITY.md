# Security

## Reporting

Please report vulnerabilities in this tool privately through GitHub's "Report a vulnerability"
(Security tab), not in public issues.

## The demo app is vulnerable on purpose

`examples/demo-app` depends on log4j-core 2.14.1, snakeyaml 1.33 and commons-text 1.9 so that the
triage has something to find. It is never built into the tool and must not be deployed.
GitHub will show alerts for it; they are expected.

## Threat model

The tool reads input that can be wrong or hostile: the SBOM, class files and jars, OSV data, and
answers from a language model.

| Input | Risk | Control |
|---|---|---|
| SBOM | huge or malformed files, path tricks in coordinates | size limit, strict JSON (duplicate keys rejected), coordinates validated (no `..`), jar paths must stay inside the Maven repository |
| Jars and class files | zip bombs, corrupt classes, classes newer than ASM supports | per-class size limit, class count limit; unreadable classes make the analysis "incomplete", so no NOT_REACHABLE |
| OSV | outage, wrong or oversized responses | a failed lookup is an error (exit code 3), never "no vulnerabilities"; response size limit; ids validated before they go into URLs |
| Language model | invented methods, prompt injection through advisory text | answers checked against the jar, model symbols can never dismiss a finding, explanations labelled and sanitised |
| Packaged applications (`--jar`) | zip slip, decompression bombs, huge numbers of nested jars | entry names never become paths (sanitised file names in a private temporary folder), bytes counted while copying with limits per jar and in total, folder deleted after the scan |
| Accepted risks file | a typo or a stale entry hiding a real finding | strict validation (unknown fields are errors), a reason and an end date are required, expired and unused entries are reported, accepted findings stay in every report |
| Report output | advisory or model text rendering links, HTML or mentions in PR comments | Markdown/HTML neutralised in the Markdown report |
| Secrets | API keys in logs or shell history | keys only from environment variables; error messages never include response bodies |

Outbound HTTP is HTTPS only (plain HTTP only to localhost, for Ollama), with timeouts and no
redirects.

OpenVEX statements are claims made in the author's name. The tool writes `not_affected` only for
findings that passed the strict "not reachable" rules (reviewed catalog entry, complete analysis),
never for unknown ones.

The GitHub Action verifies the SHA-256 of the downloaded release jar and its signed build
provenance, and passes its inputs to the scripts through environment variables, so input values
cannot inject shell commands. It can be pinned to a commit SHA; it then uses the release tagged
at that commit.

## Verifying a release

Every release jar has a SHA-256 file and a build provenance attestation, signed through Sigstore
by the release workflow:

```bash
sha256sum --check vuln-triage.jar.sha256
gh attestation verify vuln-triage.jar --repo yashringe/vuln-reachability-triage
```

The second command fails for a jar that was not built by this repository's workflow, even if
the SHA-256 file was replaced along with it.
