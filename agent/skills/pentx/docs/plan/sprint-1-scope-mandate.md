# Sprint 1 — Mandat et scope resolver

**Branche :** `feat/s1-scope-mandate` depuis `feat/pentx-autonomy`
**Statut :** terminé ; S1-1 à S1-5 fusionnés via PR #21–#25, puis intégrés dans
`feat/pentx-autonomy` via la PR
[#26](https://github.com/BrigadeXFantome/shadow-hunter/pull/26) (`b8c76ba`) ;
inclus dans la promotion S3 vers `main` (tag `pentx-autonomy-s3`). Pas de porte
`main` distincte.
**Effort :** 5–7 j-h
**Objectif :** remplacer l'approbation de plan illimitée par un mandat signé et
un resolver de scope complet.

## Tâches

### S1-1 — Module de mandat

- `scripts/lib/mandate.py` : parsing, JSON canonique, HMAC-SHA256, vérification,
  erreurs typées.
- Champs : `mandate_id`, `mission_id`, `operator`, `goal`, `scope_roots`,
  `tier_limits`, `budget`, `issued_at`, `expires_at`, `nonce`,
  `policy_version`, `policy_hash`, `plan_hash` (audit), `signature`.
- Clé locale `~/.pentx/mandate.key` en `0600` ; commande `pentx mandate init`.
- `plan_hash` ne doit jamais autoriser une action.
- Tests : signature, expiration, nonce, policy hash, permissions, mauvais
  format.

### S1-2 — Ledger v2

- `approvals.py` : ledger versionné, `mandate_id`, empreinte d'action,
  `use_limit`, `used_count`, `revoked_at`, hash-chain.
- Migration v1 → v2 : les anciens ledgers sont refusés ou migrés explicitement,
  jamais interprétés comme v2.
- Tests : rejeu, expiry, révocation, corruption, migration, concurrence.

### S1-3 — Scope resolver complet

- `scripts/lib/scope_resolver.py` : modes active/passive/contextual/out, IDNA,
  IPv4/IPv6, CIDR, CNAME, CDN vhost, pinning, exclusions.
- Intégration dans `scope_context.py`, `run_context.py`, `risk_gate.py`.
- Tests : ADR-0002, plus rebinding et wildcard explicite.

### S1-4 — Attestation ephemeral

- `scripts/lib/scope_resolver.py` ou module dédié : lecture du label/tag machine,
  TXT DNS, header HTTP ; binding au nonce du mandat.
- Deux signaux obligatoires pour Tier 3 ; sinon simulation/suspension.
- Tests : un seul signal, deux signaux, nonce invalide, TTL expiré.

### S1-5 — Intégration gate et CLI

- Statut : `done` sur `feat/s1-gate-cli-integration` (2026-12-18), fusionné via
  PR [#25](https://github.com/BrigadeXFantome/shadow-hunter/pull/25) ; S1
  intégré dans `feat/pentx-autonomy` via PR [#26](https://github.com/BrigadeXFantome/shadow-hunter/pull/26) (`b8c76ba`).
- `risk_gate.py` vérifie le mandat, le scope, le ledger et le budget à chaque
  décision ; aucun chemin legacy ne contourne le mandat.
- Absence explicite `--gate-absent`/`GateAbsent`, sans fallback silencieux.
- CLI : `mandate init|create|status|amendments|history|approve|reject|
  propose-extension|propose-tier|propose-budget|propose-exclude`, wizard
  interactif et `--answers-file`, erreurs actionnables (`awaiting_mandate`).
- Mission : notices d'amendement, propositions issues des découvertes,
  auto-application bornée en Auto-Pilot.
- Tests : aucun chemin legacy ne doit contourner le mandat ; gate absent
  explicite et audité ; workflow complet proposition → décision → re-signature
  → historique.

## Critères d'acceptation

- Un mandat valide autorise une action in-scope/in-tier/in-budget.
- Un mandat absent, expiré, altéré ou hors scope refuse.
- Une approbation ne peut pas élargir le scope ni changer le tier.
- Un ledger v1 n'est pas accepté comme v2 sans migration explicite.
- Tier 3 sans deux signaux refuse ; avec deux signaux, label
  `Auto-Approved-Ephemeral`.
- Les tests de scope S0 restent verts.
- Aucun secret de clé dans les logs.

## Démo

Créer un mandat de test, tenter une action dans le scope, puis une action hors
scope, une approbation rejouée, et un Tier 3 sans attestation. Vérifier les
refus et les traces.
