# ADR-0002 — Scope resolver, ephemeral attestation, and DNS pinning

- **Status:** Accepted
- **Date:** 2026-12-15
- **Decision makers:** Operator, maintainer, security reviewer
- **Supersedes:** none

## Context and problem statement

Scope is currently advisory. Host checks can return `True` unconditionally, and
the runtime distinguishes only a loose notion of target scope. CNAMEs, shared
CDN IPs, IDNs, and IPv6 make naive domain or IP matching unsafe. A dynamic
target can also change IPs between approval and execution, enabling rebinding.

The agent must answer "is this exact action against this exact endpoint
authorized?" without trusting the tool's own target normalization.

## Decision drivers

- No active action outside an explicit scope root.
- Safe behavior for CNAME, CDN, shared hosting, IPv6, and IDN.
- Ephemeral labs must be usable without broadly authorizing destructive actions.
- Deterministic, testable resolution.

## Considered options

1. **Domain suffix matching.** Simple, but allows sibling/subdomain escape and
   ignores CNAME/CDN boundaries.
2. **IP allowlist only.** Breaks virtual hosting and shared CDNs; encourages
   scanning a shared IP.
3. **Layered scope resolver with DNS pinning and attestation.** Slower but
   precise and fail-closed. Chosen.
4. **External policy engine.** Strong but introduces a service dependency and an
   unverified trust boundary.

## Decision outcome

The resolver MUST implement four scope modes:

| Mode | Passive enrichment | Active testing | Notes |
|---|---|---|---|
| `active` | Yes | Yes | Must resolve to an authorized hostname/vhost and pinned address set. |
| `passive` | Yes | No | Discover and enrich only. |
| `contextual` | Yes | No | Visible context; requires an explicit authorization event to become active. |
| `out` | No | No | Denied and quarantined. |

Rules:

- Normalize hostnames with IDNA 2008 (`idna` package) to ASCII, lowercase, and
  strip a single trailing dot. Reject labels that fail validation.
- Parse addresses with Python's `ipaddress` module; support IPv4 and IPv6.
- Resolve the authorized hostname and **pin** the resulting address set in the
  decision context. If the address changes before execution, re-resolve and
  re-evaluate; a mismatch denies or suspends.
- A CNAME is allowed only when it resolves within an active root, or when the
  final hostname/vhost and pinned address are explicitly authorized. A CDN is
  authorized at the **hostname/vhost** level with a pinned edge address; do not
  scan the CDN's shared IP range.
- The resolver MUST NOT expand an active root to an IP range unless the mandate
  explicitly contains that CIDR as an active root.
- The resolver MUST exclude, by default:
  - loopback, link-local, unspecified, multicast, and broadcast addresses;
  - cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`, and provider
    equivalents);
  - private ranges unless the mandate explicitly authorizes them;
  - hostnames that resolve only to excluded addresses.
- Wildcards are allowed only as an explicit mandate root (for example
  `*.lab.example.test`); they MUST NOT be inferred from a hostname.
- A dynamic or ephemeral root MUST be declared in the mandate as `ephemeral:
  true`. Tier 3 actions on it require **two signals**:
  1. the `ephemeral_roots` declaration in the signed mandate; and
  2. a machine attestation (container label/tag such as
     `pentx.ephemeral=true`) or a network attestation (DNS TXT record or HTTP
     response header with the mandate nonce).
- If either signal is missing, the action MUST fail closed to simulation or
  suspension. It MUST NOT execute Tier 3.
- The attestation result is recorded with the mandate ID and nonce, and expires
  with the mandate or the attestation TTL, whichever is sooner.
- Scope decisions are journaled with the resolved hostname, pinned addresses,
  matched root, mode, policy version, and epoch.

## Consequences

### Positive

- Active actions cannot silently escape the authorized root.
- CDN/shared-IP scanning is prevented by design.
- IPv6 and IDN targets are handled consistently.
- Ephemeral labs remain usable without a blanket destructive authorization.

### Negative

- Resolution adds latency and requires careful caching.
- Legitimate targets behind changing CDNs may need explicit vhost/address
  authorization.
- Operators must understand the difference between active, passive, contextual,
  and ephemeral roots.

### Risks

- **DNS rebinding** could change the address after resolution. Mitigation:
  pin, re-check before execution, and deny on mismatch.
- **Attestation spoofing** could mark a production target ephemeral. Mitigation:
  require two independent signals and log the evidence; a machine label alone is
  not sufficient.
- **IDN confusion** could authorize the wrong host. Mitigation: canonicalize,
  reject invalid labels, and display the ASCII form in approvals.

## Security and operational impact

- Failure mode: unresolvable, ambiguous, excluded, or changed scope → deny or
  suspend.
- The gate MUST use the resolver's pinned context, not a tool-provided hostname.
- Operators get a visible scope decision and the reason for denial.
- Existing tests that assert permissive scope are rewritten; see the Sprint 0
  test refactor.

## Compliance tests

- `192.168.1.0/24` allows `192.168.1.5` and denies `192.168.2.1`.
- IPv6 CIDR allow/deny, including compressed and expanded forms.
- `exämple.com` canonicalizes to `xn--exmple-cua.com` and is matched
  consistently.
- A CNAME outside the active root denies unless the final host/vhost is
  explicitly authorized.
- A CDN hostname with a pinned edge address allows the vhost and denies a direct
  scan of the shared IP range.
- Metadata and link-local addresses deny by default.
- An ephemeral root without two signals denies Tier 3; with two signals, it
  records `Auto-Approved-Ephemeral`.
- A rebinding change after pinning denies or suspends.

## Links

- [`../design/scope-resolver.md`](../design/scope-resolver.md)
- [`../design/threat-model.md`](../design/threat-model.md)
- ADR-0001, ADR-0004
- Code: `scope_context.py`, `run_context.py`, `risk_gate.py`,
  `scripts/lib/scope_resolver.py` (planned)
- Tests: `test_run_context.py`, `test_risk_gate.py`,
  `scripts/tests/test_scope_resolver.py` (planned)
