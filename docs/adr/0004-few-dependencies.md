# 4. No framework, two runtime dependencies

## Context

This is a CLI that runs in CI for every build, and it is a security tool, so its own supply chain
should be small and easy to audit.

## Decision

Plain Java 21. Runtime dependencies: ASM (bytecode) and Jackson (JSON). HTTP with
`java.net.http`, command line parsing by hand, logging to stderr. No Spring, no picocli.

## Consequences

- Starts in well under a second, the fat jar stays small, and Dependabot has little to update.
- The architecture is still ports and adapters, enforced by ArchUnit tests. The composition
  root (`config/Bootstrap`) wires the adapters by hand.
- CI scans the tool with itself (`self-scan` job).
