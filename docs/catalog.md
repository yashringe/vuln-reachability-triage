# Writing catalog entries

The catalog says which methods a vulnerability needs. It is the only thing that can turn a finding
into **not reachable**, so entries are reviewed like code. Built-in entries live in
`src/main/resources/curated-symbols.json`; teams add their own with `--catalog team.json`
(same format, later files override earlier entries for the same id and package).

```json
{
  "ids": ["CVE-2022-42889", "GHSA-599f-7c49-w659"],
  "package": "org.apache.commons:commons-text",
  "symbols": [{ "class": "org.apache.commons.text.lookup.ScriptStringLookup", "method": "lookup" }],
  "callGraphSound": true,
  "note": "One or two sentences for the people reading the report.",
  "references": ["https://github.com/advisories/GHSA-599f-7c49-w659"]
}
```

## Choosing the methods

- **Name the method that contains the flaw or that every exploit must pass through**, not a public
  entry point. For SnakeYAML's parser crashes that is the `ParserImpl` constructor: every way of
  reading YAML creates one.
- **Prefer constructors and static methods.** The call graph treats a call to an interface method as
  a call to every implementation (class hierarchy analysis). A symbol like `SocketNode.run` would be
  reached from any `Runnable.run()` call in a large application; `SocketNode.<init>` is only reached
  by code that really creates one.
- **Use the declaring class.** An inherited method is matched where it is declared, so name the class
  that has the code, including inner classes (`Constructor$ConstructYamlObject`).
- Methods that only exist in some versions are fine: the tool checks the ones present in the scanned
  jar and warns about the others. If none is present, the finding stays unknown.

## `callGraphSound`

Set it to `true` only if the vulnerable code can run **only through an ordinary call** that starts in
the application. Set it to `false` when it can also be triggered by:

- configuration files that create objects through reflection (Log4j appenders, Spring beans),
- deserialization (Java serialization, polymorphic JSON or YAML),
- a framework calling library code without the application asking for it.

With `false` the entry can still make a finding **reachable** (a path exists), but a missing path only
gives **unknown**.

## Review checklist

1. The ids are right and belong to this package (check OSV or the GitHub advisory).
2. Each symbol exists in an affected version: `unzip -l library.jar | grep ClassName`, then
   `javap -p -cp library.jar the.ClassName`.
3. The note says what makes the vulnerability exploitable and what a path in the report means.
4. `callGraphSound` follows the rules above; when in doubt, `false`.
5. Run the tool on a small app that uses the vulnerable feature (must be reachable) and on one that
   does not (must be not reachable or unknown).
