# Plan d'implémentation — Pentx Autonomy

## 1. Objectif

Transformer Pentx en agent offensif autonome, sûr et auditable :

- **Mandat + Risk Budget + Delta** comme doctrine d'exécution ;
- **Co-Pilot par défaut**, Auto-Pilot opt-in ;
- scope fail-closed, Tier 3 à deux signaux, preuves rejouables ;
- AssetGraph dynamique et planner orienté moindre résistance ;
- impact business transparent, sans précision inventée ;
- performances Termux/ARM bornées.

Le plan corrige d'abord les fondations de sûreté, puis construit l'autonomie.

## 2. Décisions verrouillées

| Décision | ADR |
|---|---|
| Mandat signé HMAC-SHA256, ledger versionné, approbations à usage unique, anti-drift | [ADR-0001](../adr/0001-mandate-and-authorization.md) |
| Scope à quatre modes, DNS pinning, CNAME/CDN vhost, IDN/IPv6, attestation ephemeral à deux signaux | [ADR-0002](../adr/0002-scope-resolver-dns-pinning.md) |
| Budget de risque dynamique, baseline bornée, DetectionScore, réservations, circuit breaker | [ADR-0003](../adr/0003-risk-budget-and-adaptive-noise.md) |
| Tiers 0–3, compensation, fenêtres signées, batch destructif, suspension de branche | [ADR-0004](../adr/0004-destruction-tiers-and-branch-suspension.md) |
| AssetGraph custom, event sourcing JSONL + snapshot SQLite, invalidation | [ADR-0005](../adr/0005-asset-graph-and-event-sourcing.md) |
| Coût dynamique, goal selectors, alternatives, fallback greedy loggé | [ADR-0006](../adr/0006-dynamic-cost-and-planner.md) |
| Confiance noisy-OR, fraîcheur, conflits, `min_confidence` | [ADR-0007](../adr/0007-confidence-model.md) |
| Impact business hybride, labels, fourchettes, `Not-Quantified` | [ADR-0008](../adr/0008-business-impact-and-cost-models.md) |
| Co-Pilot par défaut, Auto-Pilot opt-in, dashboard, résumé exécutif | [ADR-0009](../adr/0009-autonomy-modes-and-operator-ux.md) |
| `Confirmed` seulement avec artefact rejouable, statuts explicites, redaction | [ADR-0010](../adr/0010-evidence-integrity-and-reporting.md) |
| WAL hash-chain, snapshots, replay, `Integrity-Error` fail-closed | [ADR-0011](../adr/0011-storage-persistence-and-recovery.md) |
| CI p95 < 500 ms, Termux < 1 000 ms, fallback `degraded` | [ADR-0012](../adr/0012-performance-and-benchmark-policy.md) |

## 3. Architecture cible

```text
CLI / dashboard
      |
      v
Mission controller (branches, goal selectors, suspension)
      |
      +--> Mandate verifier --> Scope resolver --> Risk budget --> Gate
      |                                                   |
      |                                                   v
      |                                            Action executor
      |                                                   |
      +<----------- Action journal (WAL) <----------------+
      |
      +--> AssetGraph (in-memory) <-- Graph events <-- Discovery/enrichment/correlation
      |          |
      |          v
      |     Dynamic cost engine --> Planner
      |
      +--> Evidence store --> Report generator (HTML/MD/JSON/exec summary)
```

Principes de dépendance :

- Le gate ne dépend pas du planner ; le planner ne contourne jamais le gate.
- Le journal est écrit avant l'exécution et après le résultat.
- Le graphe ne contient jamais de secrets.
- Le rapport lit des preuves content-addressed, pas des suppositions.
- Le mode `degraded` ne contourne aucun contrôle de sûreté.

## 4. Séquencement des sprints

| Sprint | Objectif | Effort | Gate |
|---|---|---:|---|
| S0 | Fondations : WAL, scope baseline, ledger, API, preuves, hygiène, CI, cache | 6–8 j-h | Merge `main` + tag `pentx-autonomy-s0` |
| S1 | Mandat signé, resolver complet, ledger v2, migration | 5–7 j-h | Non |
| S2 | Risk budget, bruit adaptatif, planner dynamique, alternatives | 6–8 j-h | Non |
| S3 | Tiers, fenêtres signées, compensation, suspension de branche | 6–8 j-h | Merge `main` + tag `pentx-autonomy-s3` |
| S4a | AssetGraph, event sourcing, corrélation, invalidation | 8–10 j-h | Non |
| S4b | Coût dynamique, goal selectors, k-shortest, fallback greedy | 7–9 j-h | Non |
| S5 | Impact business, dashboard, rapport exécutif, honnêteté docs | 7–9 j-h | Merge `main` + tag `pentx-autonomy-s5` |

Total estimé : **45–59 j-h**, soit 9–12 semaines pour un développeur unique, ou
6–8 semaines en parallèle avec un reviewer sécurité.

## 5. Dépendances

- S0-4 (scope) avant S0-2 (ledger) et S0-8 (cache de gate).
- S0-2 avant S0-3 (API d'approbation).
- S0-1 (WAL) avant S1 (mandat/ledger v2) et S3 (fenêtres).
- S1 avant S2 (le budget consomme le mandat).
- S2 avant S4b (le planner consomme le coût dynamique).
- S4a avant S4b (le planner consomme le graphe).
- S3 avant S5 (le rapport doit exposer les statuts de destruction).
- S0-7 (CI) peut démarrer en parallèle de S0-1.

## 6. Stratégie de branches et merge

- Branche programme : `feat/pentx-autonomy`.
- Une branche par sprint : `feat/s0-fondations`, `feat/s1-scope-mandate`,
  `feat/s2-risk-budget`, `feat/s3-destruction`,
  `feat/s4a-asset-graph-core`, `feat/s4b-dynamic-cost-planner`,
  `feat/s5-business-ux`.
- Branches de tâche : `feat/s{N}-{module}-{description}`.
- Hotfix : `fix/pentx-{description}` depuis la branche programme.
- PR de tâche → branche du sprint → branche programme. La PR de sprint peut être
  unique si le diff reste relisible ; sinon, découper par module.
- PR programme → `main` uniquement aux portes S0, S3, S5.
- CI déclenchée sur les PR vers `main`, `developshadow`, `feat/pentx-autonomy`
  et `feat/s*`, et sur les push vers `main`, `feat/pentx-autonomy` et
  `feat/s*`.

## 7. Definition of Done globale

Une tâche est terminée lorsque :

1. Le code respecte l'ADR et le design document liés.
2. Les tests de conformité de l'ADR existent et passent.
3. Les tests existants contraires ont été réécrits avec référence ADR.
4. Aucun secret, aucune donnée sensible dans le code, les logs, le graphe ou le
   rapport.
5. Les erreurs sont explicites et fail-closed.
6. La performance est mesurée si le chemin critique change.
7. La documentation et `status.md` sont à jour.
8. La PR a un résumé, un risque, un rollback, et une revue sécurité si le module
   est critique.
9. La CI est verte sur Python 3.11–3.14.

## 8. Invariants de sûreté

- Pas d'action active hors scope.
- Pas de Tier 3 sans deux signaux ou fenêtre signée.
- Pas de `Confirmed` sans artefact rejouable.
- Pas de mutation d'approbation sans authentification.
- Pas de secret dans le graphe, le journal, les logs ou le rapport.
- Pas de continuation silencieuse après `Integrity-Error`.
- Pas d'élargissement de scope sans événement opérateur visible.
- Pas de contournement du budget par le mode `degraded`.

## 9. Risques majeurs

| Risque | Impact | Mitigation |
|---|---|---|
| Tests existants encodent l'ancienne doctrine | Régression ou faux sentiment de sûreté | Branche `test/refactor-doctrine`, nouveaux tests d'abord, puis adaptation des anciens |
| Scope enforcement casse des missions | Blocage d'usage légitime | Erreurs explicites, note de migration, pas de bypass warn-only |
| Auth API casse les clients | Missions suspendues | `pentx auth init`, token `~/.pentx/token` 0600, mise à jour CLI/dashboard |
| Suppression de `shell=True` casse des wrappers | Outils inutilisables | Tests de chaque wrapper, arguments en liste |
| Attestation ephemeral spoofée | Tier 3 sur production | Deux signaux, binding au nonce, audit |
| Coût dynamique trop lent | Mission bloquée | Cache borné, fallback greedy loggé |
| Dérive documentaire | Décisions incohérentes | ADR + PR template + `status.md` |
| Perte de clé de mandat | Mission impossible | Runbook, sauvegarde opérateur, pas de régénération silencieuse |

## 10. Hors périmètre de ce programme

- Refactor global des chemins `scripts/lib` vers `lib/` ou `config/` racine.
- Réécriture marketing complète du README (faite progressivement, S5).
- Support multi-tenant ou service central.
- Persistance de secrets ou de credentials.
- Actions non autorisées, furtivité offensive, ou contournement légal.

## 11. Prochaines étapes

1. Fusionner la Phase 0 dans `feat/pentx-autonomy`.
2. Créer `feat/s0-fondations`.
3. Exécuter S0-7, S0-1, S0-4, S0-2, S0-3, S0-5, S0-6, S0-8.
4. Mettre à jour `status.md` et les ADR si une décision change.
5. Au jalon S0, ouvrir la PR programme → `main`, tag `pentx-autonomy-s0`.
