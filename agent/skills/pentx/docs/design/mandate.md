# Mandate

## Purpose

Provide a verifiable, bounded authorization envelope for a mission. The mandate
is the root of trust for scope, tiers, budget, and expiry.

## Fields

| Field | Required | Notes |
|---|---|---|
| `schema_version` | yes | `"1.0"` |
| `mandate_id` | yes | Unique |
| `mission_id` | yes | Unique |
| `operator` | yes | Operator identity |
| `goal` | yes | Authorized objective |
| `scope_roots` | yes | At least one; modes and optional ephemeral flag |
| `tier_limits` | yes | `max_tier`, optional signed window |
| `budget` | yes | Requests, concurrency, detection ceiling |
| `issued_at`, `expires_at` | yes | UTC ISO-8601 |
| `nonce` | yes | 128-bit random, replay binding |
| `policy_version`, `policy_hash` | yes | Gate policy binding |
| `plan_hash` | yes | Audit only; not authorization |
| `signature` | yes | HMAC-SHA256 over canonical JSON |

## Canonicalization

- UTF-8 JSON, sorted keys, no insignificant whitespace, no duplicate keys.
- Numbers use a fixed representation; avoid floating-point for security fields.
- The canonical bytes are signed/verified exactly; never re-serialize after
  verification for a different purpose.

## Key lifecycle

- `pentx mandate init` creates `~/.pentx/mandate.key` with `0600`.
- The key is never printed, logged, or committed.
- Key rotation requires a new mandate; old mandates are invalid.
- Loss of key fails closed; no silent regeneration.

## Verification

1. Parse and canonicalize.
2. Verify HMAC in constant time.
3. Check required fields and types.
4. Check `expires_at` against UTC now with a documented skew allowance.
5. Check `policy_hash` matches the active policy.
6. Check `nonce` and `mandate_id` against the mission.
7. Return `VerifiedMandate` or a typed error.

## Authorization rules

- The mandate scope is authoritative; CLI flags may narrow, not broaden.
- `plan_hash` is an audit reference; it does not authorize actions.
- Tier, budget, and expiry are enforced at every gate.
- An approval is valid only within the mandate and the action fingerprint.

## Errors

`mandate_missing`, `mandate_malformed`, `mandate_signature_invalid`,
`mandate_expired`, `mandate_policy_mismatch`, `mandate_key_unavailable`.

## Tests

- Valid signature/expiry/scope.
- Tampered payload, wrong key, malformed JSON.
- Expired mandate, clock skew boundary.
- Policy hash change.
- Key permissions.
- No key/signature in logs.
