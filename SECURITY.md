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
| Report output | advisory or model text rendering links, HTML or mentions in PR comments | Markdown/HTML neutralised in the Markdown report |
| Secrets | API keys in logs or shell history | keys only from environment variables; error messages never include response bodies |

Outbound HTTP is HTTPS only (plain HTTP only to localhost, for Ollama), with timeouts and no
redirects.
