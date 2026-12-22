# 2. Asymmetric evidence for verdicts

## Context

The two possible mistakes are not equally bad. Calling a reachable vulnerability "not reachable"
hides a real risk; calling an unreachable one "reachable" costs some review time.

## Decision

Three verdicts, decided only by `TriagePolicy` (deterministic code):

- REACHABLE: a call path from application code to a vulnerable method exists.
- NOT_REACHABLE: only if every vulnerable method comes from the reviewed catalog, exists in this
  version's jar, the analysis read every class, did not hit its limit and did not call into a
  missing jar ([ADR 7](0007-missing-jars-make-the-analysis-incomplete.md)), and the catalog entry
  says the vulnerability cannot be triggered without an ordinary call.
- UNKNOWN: everything else. The default `--fail-on reachable` lets teams start with the
  certain cases; `--fail-on unknown` blocks everything that is not proven safe.

## Consequences

- An UNKNOWN is honest: the tool says what it could not check instead of guessing.
- The value of NOT_REACHABLE grows with the catalog. Teams can add reviewed entries with
  `--catalog` (see `docs/team-catalog.example.json`).
