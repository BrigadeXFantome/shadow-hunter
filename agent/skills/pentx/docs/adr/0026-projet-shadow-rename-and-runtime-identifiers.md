# ADR-0026 — Projet-Shadow brand rename with stable pentx runtime identifiers

- **Status:** Accepted
- **Date:** 2027-01-01
- **Decision makers:** Operator, maintainer, security reviewer
- **Supersedes:** none
- **Related:** ADR-0025, ADR-0027

## Context and problem statement

The project currently carries three different names: the local checkout is
`pentest-pi`, the GitHub remote is `shadow-hunter`, and the runtime, CLI,
environment variables, and default state directory use `pentx` / `PENTX_*` /
`.pentx`. Some documentation also still refers to `~/.pentest-pi`, although
that is not the runtime default.

At baseline commit `72cc4c5`, `pentest-pi` occurs in 6 files (23 occurrences).
By contrast, `pentx` occurs in 195 files (1,881 case-insensitive occurrences),
with 59 distinct `PENTX_*` environment variables and the default state
directory `~/.pentx` holding mandates, keys, windows, and approval tokens.
`shadow-hunter` occurs in 14 files (156 occurrences), mostly historical pull
request links, and upstream attribution refers to `yashas-13`.

A global search-and-replace would mix a human-facing brand change with machine
contracts: it could change environment-variable names, invalidate persisted
state, break Pi skill discovery at `agent/skills/pentx`, rewrite historical
links or upstream attribution, and cross the boundary into `dev-env` and
GitHub without authorization.

## Decision drivers

- Preserve operator state, credentials, and environment contracts across the
  rename.
- Keep a human-facing brand change separate from technical migrations and
  external infrastructure changes.
- Keep changes reviewable, reversible, and independently authorizable.
- Preserve the installed Pi skill path and existing runtime CLI.
- Preserve historical records, upstream attribution, and license obligations.
- Make future renames possible through explicit compatibility and migration
  rather than implicit global replacement.

## Considered options

1. **Rename every layer at once (`Projet-Shadow`, paths, CLI, env, state).**
   Rejected: high risk of losing or orphaning state and credentials, breaking
   callers and Pi discovery, and mixing unrelated changes into a large
   irreversible diff.
2. **Keep all names unchanged.** Rejected: leaves misleading clone URLs, stale
   `~/.pentest-pi` references, and three unrelated product names.
3. **Staged, boundary-preserving rename: brand and slug separately from the
   runtime namespace.** Chosen: adopt `Projet-Shadow` / `projet-shadow` for
   human-facing and repository identity, keep `pentx` technical identifiers
   stable, and require a separate decision for any runtime or state rename.

## Decision outcome

### Human-facing and repository identity

- The display name MUST be **Projet-Shadow**.
- The repository and local checkout slug SHOULD be **`projet-shadow`**.
- The GitHub repository rename, the local directory rename, and the `dev-env`
  wrapper/state/manifest changes are separate, explicitly authorized cutovers.
  This ADR does not authorize changes to `dev-env` or GitHub by itself.

### Technical runtime boundary

- Until a superseding ADR is accepted and implemented, the runtime identifiers
  MUST remain:
  - skill directory `agent/skills/pentx`;
  - CLI `pentx`, entrypoint `scripts/pentx.py`;
  - environment variables prefixed `PENTX_`;
  - default state directory `.pentx`.
- A brand rename MUST NOT change `PENTX_*` names, semantics, or precedence, the
  CLI name, the skill directory, or the default state location.
- `~/.pentest-pi` is stale documentation/script material. It MUST NOT be
  introduced as a new default or renamed blindly to `~/.projet-shadow`. Path
  resolution fixes and any `.pentx` migration belong to a separate path/state
  lot with explicit compatibility and rollback.
- The root configuration filename (`pentest-pi.jsonc`) and `agentName` are
  compatibility-sensitive. They MAY be renamed with the brand only after
  verifying that Pi discovery and persisted identity do not depend on the old
  values; otherwise compatibility MUST be preserved.

### External cutover and historical material

- `dev-env` wrapper names, state paths, and virtual environments follow its own
  authorization and backup process. A Python virtual environment MUST be
  rebuilt rather than relocated, and secrets/state MUST be backed up and
  permission-preserving during any later migration.
- GitHub rename is a human-authorized operation. Active clone/install URLs are
  updated after the rename; verifying redirects is required, not a substitute
  for updating active references.
- Historical `shadow-hunter` pull request links SHOULD remain unchanged.
- Upstream attribution, banners, badges, license copyright, and third-party
  provenance MUST NOT be rewritten as part of the brand rename.

## Consequences

### Positive

- State, mandates, tokens, environment contracts, and Pi discovery remain
  stable while the visible product name changes.
- The repository, documentation, and external environment can be renamed in
  small, reviewable, reversible steps.
- Historical links and upstream licenses remain intact.

### Negative

- The codebase temporarily exposes both names: `Projet-Shadow` as the product
  and `pentx` as the runtime namespace.
- A later rename of the runtime namespace would require its own aliasing and
  migration program.
- Some active documentation needs careful manual editing rather than bulk
  replacement.

### Risks

- **Mixed-name confusion.** Operators may expect `pentx` to disappear. Mitigation:
  document the boundary in README, SKILL, VISION, status, and this ADR.
- **Accidental state split.** A partial rename of `.pentx` or the wrapper state
  could hide existing mandates/tokens. Mitigation: keep `.pentx` unchanged
  until a tested migration exists; verify state lookup after external cutovers.
- **Broken links or lost attribution.** Mitigation: preserve historical and
  upstream references; update only active clone/install URLs after the GitHub
  rename; run documentation link checks.

## Security and operational impact

- **Threat model impact:** none. Authorization, scope, risk, evidence, and
  audit contracts are unchanged.
- **Failure mode and fail-closed behavior:** if a later migration cannot prove
  that state and credentials are available at their new location, it MUST stop
  and retain the old location rather than silently create a fresh state.
- **Operator-visible changes:** the display name and active repository URL may
  change; runtime commands and environment variables do not.
- **Migration and rollback:** this documentation-only phase requires no
  migration. Repository brand edits are revertible; later external cutovers
  require backups and compatibility aliases before removing old paths.

## Compliance tests

- Inventory check: during the brand-only repository phase, `PENTX_*`, `.pentx`,
  `pentx.py`, and `agent/skills/pentx` remain unchanged, and historical/upstream
  references are not bulk-rewritten.
- Documentation checks: `scripts/tests/test_docs_consistency.py` passes, the
  ADR index and French summary are linked, and no new `~/.pentest-pi` default
  is introduced.
- Runtime checks in later code phases: existing default-state and CLI tests
  continue to pass with `.pentx` unchanged, and Pi can still discover the skill
  directory.
- External cutover checks in later authorized phases: wrapper `doctor`, state
  lookup, permissions, and full tests pass before old paths are removed.

## Links

- Related ADRs: [ADR-0025](0025-adaptive-execution-profiles.md),
  [ADR-0027](0027-modular-monorepo-in-place.md)
- Design: [architecture](../design/architecture.md)
- Plan: [status](../plan/status.md), [implementation plan](../plan/implementation-plan.md)
- French summary: [Résumé ADR-0026](../plan/adr-0026-summary.md)
