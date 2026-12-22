# 7. Missing jars make the analysis incomplete when the code calls into them

## Context

Up to 1.3.0, a dependency jar that could not be found only produced a warning. The call graph
cannot see inside a jar it does not have: a call from the application into a class of that jar
leads nowhere. If the jar's code calls a vulnerable method of another dependency, the path is
invisible, and the finding could be reported as NOT_REACHABLE.

This is common in multi-module builds. The SBOM of a module lists its sibling modules, whose
jars are in `module/target`, not in `~/.m2`, unless the build ran `mvn install`. A sibling that
wraps SnakeYAML would hide every SnakeYAML call made through it.

Treating every missing jar as fatal for NOT_REACHABLE is too strict: some components never have
classes (`pom` dependencies), and a library's optional dependencies are referenced by its code
but are not on the class path at all, so their code cannot run.

## Decision

While exploring, the call graph records every class that the explored code calls, instantiates,
extends or reads a static field of, and that is neither in the analysed code nor in the JDK
(packages of the runtime's boot layer).

- If no dependency jar is missing, these classes are not on the application's class path; code
  that is not there cannot run, and the analysis stays complete.
- If a jar is missing and the explored code uses such classes, they may be in that jar. The
  analysis is incomplete: findings without a path are UNKNOWN, and a warning names some of the
  classes and the missing jars.

`--jars-dir` searches four levels deep, so `--jars-dir .` at the root of a multi-module build
finds the modules' jars (`module/target/*.jar`, `module/build/libs/*.jar`).

## Consequences

- A path through a jar the tool could not read is never taken as proof that nothing is reachable.
- Scans with missing jars give fewer NOT_REACHABLE verdicts, with a warning that says how to fix
  it. That is the honest result.
- The check needs no knowledge of which classes a missing jar contains, which the tool cannot
  know without the jar.
