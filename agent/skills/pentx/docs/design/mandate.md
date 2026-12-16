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
  Non-finite numbers are rejected.
- The signature is `hmac-sha256:<hex>` over the canonical UTF-8 bytes of all
  fields except `signature`. Missing or duplicate fields are rejected.
- The canonical bytes are signed/verified exactly; never re-serialize after
  verification for a different purpose.
- `plan_hash` is protected by the signature for audit integrity, but no
  authorization decision may compare or accept it as authority.

## Key lifecycle

- `pentx mandate init` creates `~/.pentx/mandate.key` with `0600` (parent
  directory `0700`) from 256 bits of local randomness; `--rotate` replaces it.
- The key is never printed, logged, or committed.
- Key rotation requires a new mandate; old mandates are invalid.
- Loss of key fails closed; no silent regeneration.
- The default clock-skew allowance is **60 seconds**: a mandate is valid while
  `now < expires_at + 60s`; at or after that instant verification returns
  `mandate_expired`.

## Verification

1. Parse strictly and canonicalize the unsigned fields once.
2. Verify HMAC in constant time with no key or signature in errors/logs.
3. Check required fields, unknown fields, and value types.
4. Check `expires_at` against UTC now with the 60-second skew allowance.
5. Check `policy_hash` matches the active policy.
6. Check `nonce`, `mandate_id`, and `mission_id` against the mission when
   supplied by the caller.
7. Return `VerifiedMandate` or a typed error with a stable `code`.

## Authorization rules

- The mandate scope is authoritative; CLI flags may narrow, not broaden.
- `plan_hash` is an audit reference; it does not authorize actions.
- Tier, budget, and expiry are enforced at every gate.
- An approval is valid only within the mandate and the action fingerprint.

## Errors

`mandate_missing`, `mandate_malformed`, `mandate_signature_invalid`,
`mandate_expired`, `mandate_policy_mismatch`, `mandate_key_unavailable`,
`mandate_mismatch` (mission/mandate id/nonce binding).

## Tests

- Valid signature/expiry/scope.
- Tampered payload, wrong key, malformed JSON.
- Expired mandate, clock skew boundary.
- Policy hash change.
- Key permissions, key rotation invalidating old mandates, and no silent key
  regeneration.
- Duplicate JSON keys, malformed fields, wrong key, and tampered plan hash.
- No key/signature in logs or error messages.
