# 1. Class hierarchy analysis on bytecode

## Context

To say whether a vulnerable method is reachable we need a call graph that covers the
application and all of its dependencies. Options: source analysis, the compiler's type
information, or bytecode; and for virtual calls: class hierarchy analysis (CHA), rapid type
analysis (RTA) or a points-to analysis.

## Decision

Read compiled classes with ASM and build the graph with CHA: a call to `Interface.m()` may go to
every implementation of `m` in the classpath. Method bodies are read lazily, only when the
breadth-first search reaches them. On top of CHA: lambdas link straight to their bodies, static
initialisers are edges, and classes that extend JDK types are treated as called back by the JDK.

## Consequences

- Works for any JVM language and needs no build plugin: `target/classes` plus the jars.
- CHA over-approximates. A REACHABLE path can be infeasible at run time; the report shows the
  path so a person can judge it. That is the safe direction for a triage tool.
- Reflection, `ServiceLoader` and framework entry points are not followed. This is why
  NOT_REACHABLE needs a catalog entry that says the vulnerability needs an ordinary call (ADR 2).
- A points-to analysis (for example via SootUp or WALA) would cut false REACHABLE paths but costs
  minutes and gigabytes on large classpaths. Can be added later behind the `CodeAnalyzer` port.
