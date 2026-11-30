# 3. The language model suggests, the code decides

## Context

Most advisories do not name the vulnerable method in a machine-readable way, but their text
often mentions classes ("JndiLookup", "StringSubstitutor"). A language model can map that text
to methods, but it can also invent names or be steered by text in the advisory.

## Decision

- The model is optional and off by default.
- It only sees classes that exist in the dependency's jar and are mentioned in the advisory, with
  their real method names, and may only choose from them.
- Every answer is validated: the class must be a candidate and must declare the method. Anything
  else is dropped and counted in the report.
- Symbols from the model can lead to REACHABLE (a real path exists) but never to NOT_REACHABLE.
- Explanations written by the model are labelled as such, cleaned and length-limited.
- Calls per run are capped (`--max-model-calls`).

## Consequences

A wrong model answer can at worst make a finding look more urgent. It cannot hide one.
