# 5. Scan the packaged application

## Context

Until 1.2 the tool needed `target/classes`, an SBOM file and a Maven repository with every dependency
jar. That fits a build job, but not the question "is the jar we are about to deploy affected?", and it
rejected Spring Boot jars outright. Spring Boot 3.3 started to package the CycloneDX SBOM inside the
jar and to name it in the manifest (`Sbom-Location`).

## Decision

`--jar` accepts the packaged application. For a Spring Boot jar or war, application classes are read
from `BOOT-INF/classes` (`WEB-INF/classes`), the nested jars in `BOOT-INF/lib` are the dependencies,
and the embedded SBOM is used unless `--sbom` is given. Nested jars are copied to a private temporary
folder under sanitised names, with limits per jar, in total and on their number, and deleted at the
end. Jars from the archive are preferred over the local repositories because they are what ships.

## Consequences

- One command checks a release candidate without a build environment.
- Launcher classes at the root of the jar are not entry points.
- Archives are untrusted input: entry names never become paths, and sizes are counted while copying
  instead of trusting the zip headers.
