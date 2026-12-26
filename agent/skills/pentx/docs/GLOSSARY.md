# Glossary

Terms are normative when used in ADRs, design documents, and sprint acceptance
criteria. Keep definitions short and link to the owning document.

| Term | Definition |
|---|---|
| **Action** | A single executable step selected by the planner (for example, a port scan, HTTP probe, or validation request). An action has an action profile, tier, cost, and confidence threshold. |
| **Action journal / WAL** | Append-only, hash-chained record of decisions and actions. It is written before execution and flushed for crash recovery. See ADR-0011. |
| **Active root** | A scope root for which active testing is authorized. Only active roots may receive active actions. |
| **Adaptive noise** | The process of calibrating request rate and concurrency from observed target resistance (`429`, `403`, `503`, WAF behavior, latency) while staying within mandate limits. See ADR-0003. |
| **Approval ledger** | Versioned, hash-chained record of approval requests, decisions, use counts, expiry, and revocations. See ADR-0001. |
| **Asset graph** | The dynamic graph of hosts, services, endpoints, identities, data, findings, techniques, and evidence, with structural, behavioral, and contextual edges. See ADR-0005. |
| **Auto-Pilot** | Opt-in autonomy mode in which the agent executes within a signed mandate without per-branch operator confirmation, but still suspends on the configured strategic conditions. |
| **Blast radius** | The set of assets, identities, data, and business processes that could be affected by an action or a failed action. |
| **Branch** | A sub-goal of a mission (for example, "validate SQL injection on the login endpoint"). Branches have their own budget, status, and suspension state. |
| **Branch suspension** | Pausing one branch (not the whole mission) when a strategic condition occurs: scope extension, tier increase, 80% budget consumption, or a destructive batch. Other branches may continue. |
| **Break-glass** | An exceptional, explicitly signed operator action that temporarily relaxes a limit. It is always logged, time-bounded, and reviewed. |
| **Co-Pilot** | Default autonomy mode: the agent executes tactically and suspends for operator input on strategic shifts. |
| **Compensation** | A planned action that restores the target to its pre-action state after a state-changing or destructive action. Required for Tier 2/3 where feasible. |
| **Compensation runner** | Bounded, fail-closed execution boundary for compensation capture/restore/verify. Spawns one worker per operation by default, allowlists adapters, and meters timeout/cancellation/termination. See ADR-0014. |
| **Confidence** | A calibrated score in `[0, 1]` combining independent signals, source trust, freshness, and conflicts. It is not a probability of business impact. See ADR-0007. |
| **Confirmed finding** | A finding with a replayable evidence artifact (raw output, hash, tool/version, timestamp, command, target). Without an artifact it is at most `Suspected` or `Simulated`. |
| **Contextual root** | A scope root that may be enriched passively but not actively tested without an explicit authorization event. |
| **Degraded mode** | A logged fallback (cache-only, greedy planner, reduced graph features) used when performance limits are exceeded. It must never bypass safety checks. |
| **Delta** | The observed or expected change that justifies an action: new asset, new evidence, reduced uncertainty, or a new goal-relevant path. |
| **Detection score** | A normalized estimate of target defensive sensitivity derived from status codes, WAF signatures, latency, and challenge behavior. See ADR-0003. |
| **Destructive batch** | A grouped request to perform multiple state-changing or destructive actions on a theme and target set. It requires a signed window or ephemeral attestation. |
| **Dynamic cost** | A versioned, lazily evaluated estimate of action cost combining exposure, resistance, confidence, business impact, and budget. See ADR-0006. |
| **Epoch** | A monotonically increasing identifier for a policy/scope/graph state. Gate caches are keyed by target, policy version, and epoch. |
| **Ephemeral attestation** | Evidence that a target is disposable for this engagement. Two signals are required: `ephemeral_roots` in the mandate plus a machine attestation (label/tag) or network attestation (TXT/header). See ADR-0002 and ADR-0004. |
| **Ephemeral root** | A scope root explicitly declared disposable in the mandate. It enables bounded Tier 3 testing only when attestation is complete. |
| **Evidence artifact** | A content-addressed, replayable artifact (raw output, HTTP exchange, command log) that supports a finding. |
| **Fail-closed** | The default behavior when a safety check cannot prove authorization or integrity: deny, suspend, or simulate. |
| **Goal selector** | A structured description of the next objective (for example, "prove impact on identity X" or "reduce uncertainty on service Y") used by the planner. |
| **Graph event** | An immutable, versioned event that changes the asset graph. Events are appended to `graph-events.jsonl` and replayed into the in-memory graph. |
| **Mandate** | A signed authorization envelope defining mission, scope roots, tiers, budget, expiry, nonce, and policy hash. See ADR-0001. |
| **Mandate HMAC** | HMAC-SHA256 over canonical JSON using a local key with `0600` permissions. Asymmetric signatures are an optional future extension. |
| **Min confidence** | The minimum confidence required before an action class may execute (for example, `SCAN_PORT` 0.3, `EXPLOIT_SQLI` 0.8, `PERSISTENCE` 0.9). |
| **Mission** | The top-level engagement identified by a target and goal, containing one or more branches. |
| **Noisy-OR** | The confidence combination rule for independent evidence signals: `1 - Π(1 - p_i)`, with source trust and conflict adjustments. |
| **Operator-provided** | Business or cost data supplied by the operator, which takes priority over model estimates. |
| **Model-based estimate** | A business or cost value derived from a documented model, with source, date, region, and range. |
| **Not quantified** | An explicitly unestimated impact. The system must display this label rather than invent a number. |
| **Passive root** | A scope root for which only passive reconnaissance is authorized. |
| **Policy version** | The semantic version of the gate/risk policy used for a decision. It participates in cache keys and audit records. |
| **Risk budget** | The mission/branch allowance for request volume, concurrency, detection score, and destructive potential. See ADR-0003. |
| **Scope root** | An authorized domain, host, CIDR, or URL prefix with a mode (`active`, `passive`, `contextual`, `out`). |
| **Signed window** | A time-bounded, signed authorization for a destructive batch on a target set. It is an alternative to ephemeral attestation for Tier 3. |
| **Tier 0** | Passive observation; no target mutation. |
| **Tier 1** | Reversible active validation with low blast radius. |
| **Tier 2** | State-changing but reversible action requiring compensation. |
| **Tier 3** | Destructive or irreversible action; only ephemeral attestation or a signed window, with two signals and compensation. |
| **Two signals** | The requirement that ephemeral Tier 3 authorization be supported by two independent sources: mandate declaration plus machine or network attestation. |
| **Uncertainty** | The graph's representation of what is not yet known, used by the Delta rule to justify actions. |
