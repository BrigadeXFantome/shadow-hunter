# Scope resolver

## Purpose

Decide whether a specific target may receive a specific action under the
mission mandate. The resolver is the only source of scope truth used by the gate.

## Inputs

- Raw target (hostname, URL, IP, CIDR, or host:port).
- Mandate scope roots and modes.
- Policy version and epoch.
- Current DNS state and attestation evidence.
- Action class (active/passive) and tier.

## Output

`ScopeDecision`:

- `allowed` boolean and `mode`;
- `matched_root`;
- `canonical_host` and `pinned_ips`;
- `excluded_reason`;
- `attestation` result (if ephemeral) and `labels` (for example
  `Auto-Approved-Ephemeral`);
- `policy_version`, `epoch`, and a decision fingerprint.

## Algorithm

1. **Parse.** Reject malformed URLs/ports. Do not follow redirects here.
2. **Canonicalize.** IDNA 2008 to ASCII, lowercase, strip one trailing dot,
   reject invalid labels.
3. **Classify the target.** Hostname, IP, CIDR, or URL prefix.
4. **Match roots.** Longest/most-specific root wins. A wildcard root must be
   explicit in the mandate.
5. **Resolve.** Resolve the canonical hostname; collect A/AAAA records.
6. **Exclude.** Deny loopback, link-local, metadata, multicast, broadcast,
   unspecified, and unauthorized private ranges.
7. **Pin.** Store the address set in the decision context. Re-resolve before
   execution; mismatch → deny/suspend.
8. **CNAME/CDN.** Allow a CNAME only within an active root or with an explicit
   final host/vhost authorization. For a CDN, authorize the vhost and pinned
   edge address; never scan the shared IP range.
9. **Attestation.** For ephemeral roots, require the mandate declaration plus a
   machine label/tag or a network TXT/header bound to the mandate nonce.
10. **Emit.** Journal the decision with the matched root, addresses, policy
    version, and epoch.

## Ephemeral attestation

`ephemeral_attestation.py` verifies the second signal for Tier 3 on an
`ephemeral: true` mandate root. Evidence is a machine label/tag (for example
`pentx.ephemeral=true`, optionally with `pentx.nonce`), a DNS TXT record, or an
HTTP response header bound to the mandate nonce. Readers are injected, so
verification performs no network I/O by itself.

- An attestation is valid until the earlier of `now + ttl` (default 300 s) and
  the mandate expiry; expired or replayed evidence fails closed.
- Validation requires `mandate_id`, `nonce`, a valid `expires_at`, and the
  ephemeral root declaration. Missing/non-matching signals return
  `attestation_missing` or `attestation_invalid`.
- Success returns `Auto-Approved-Ephemeral`, both evidence references, and a
  decision label propagated into the gate audit.

## Invariants

- Default deny.
- No active action under `passive`, `contextual`, or `out`.
- No IP-range expansion from a hostname.
- No execution without pinned addresses.
- No Tier 3 without two attestation signals.

## Errors

`scope_unresolved`, `scope_denied`, `scope_excluded`, `scope_changed`,
`attestation_missing`, `attestation_invalid`.

## Tests

- IPv4/IPv6 CIDR boundaries.
- IDN canonicalization and display.
- CNAME inside/outside root.
- CDN vhost vs shared IP range.
- Metadata/link-local exclusions.
- Re-resolution change after pinning.
- Ephemeral one-signal vs two-signal.
