# 6. OpenVEX output and accepted risks

## Context

The result of a reachability analysis is only useful if other tools and processes can use it. Most
teams run a general scanner (Trivy, Grype, Dependabot) as well, and some findings are known risks
that a team has decided to live with for a while.

## Decision

- **OpenVEX** is written per finding. Only "not reachable", which already needs the strongest
  evidence (ADR 2), becomes `not_affected` with `vulnerable_code_not_in_execute_path`. "Unknown" is
  `under_investigation`, never `not_affected`.
- **Accepted risks** live in a separate file with a reason, an optional reference (ticket, exception
  id) and a required end date. An accepted finding keeps its verdict and stays in every report; it is
  only taken out of the failure policy. Expired entries stop applying, unused ones are reported.

## Consequences

- A VEX statement is a claim made in the author's name (`--vex-author`). Because the tool never says
  `not_affected` without a reviewed catalog entry, a team can publish these statements.
- There is no way to silence a finding forever, and every acceptance is visible in the reports and in
  version control.
