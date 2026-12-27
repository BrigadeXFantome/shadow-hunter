# Résumé ADR-0013 — Contrats d'exécution partagés

**ADR complet :** [0013-runtime-contracts.md](../adr/0013-runtime-contracts.md)

## Décision

- Vocabulaire unique et immuable dans `scripts/lib/runtime_contracts.py` :
  `ActorRef`, `ExecutionContext`, `BranchLease`, `AgentSpec`,
  `ModuleManifest`, `KnowledgeRef`.
- Enveloppes strictes `contract` + `schema_version` (`1.0`), champs inconnus ou
  manquants rejetés, JSON canonique et digest SHA-256 déterministes.
- Seul `ActorRef.kind == "operator"` accorde l'autorité opérateur ; un
  identifiant qui ressemble à un opérateur ne suffit pas.
- `ExecutionContext` porte explicitement mission, branche et acteur ; le
  handle de session est `session_ref` (et non `session_id`, réservé par le
  scanner de secrets des événements).
- `BranchLease` : un seul écrivain par branche, epoch de fencing strict,
  fenêtre active `[acquired_at, expires_at)`, rejet des leases libérés,
  expirés, futurs ou détenus par un autre acteur.
- `AgentSpec` et `ModuleManifest` sont déclaratifs : aucun pouvoir, aucun
  entrypoint, aucun chemin, aucune autorisation implicite.
- `KnowledgeRef` pointe un contenu par SHA-256, sans contenu brut, chemin ni
  secret, et vérifie l'appartenance à la mission.

## Pourquoi

Les dictionnaires et chaînes libres permettaient une identité implicite, des
écritures concurrentes ou obsolètes, des références inter-missions et
l'injection de secrets ou de chemins dans les métadonnées. Les contrats
partagés imposent un échec fermé avant tout effet de bord.

## Impact opérateur

- Aucun changement CLI ou de sortie d'observation dans cet incrément initial.
- C1–C3 ont été livrés sur `feat/s5-business-ux` (PR #59 `206ee69`, PR #60
  `ca83cc1`, PR #61 `63fd5af`) et inclus dans S5, promu sur `main` via PR #62
  (`66a2416`, tag `pentx-autonomy-s5`) : le service de commandes clos avec
  leases durables/audit, le registre de modules immuable et les bindings
  immuables adoptent ces contrats via des adaptateurs explicites. C4
  (`pentx command`) est fusionné dans `main` via PR #63 (`44c34cb`) ; le tag S5
  ne l'inclut pas.
- Toute valeur invalide, expirée ou porteuse de secret est refusée sans être
  persistée ni exécutée.
- D4 (PR #64, `1819bca`) et D6 (garde-fou documentaire, PR #65, `c8c7869`)
  sont fusionnés hors de cette décision ; D1 (isolation processus/compensations,
  ADR-0014) est terminé : D1a fusionné via PR #66 (`517f34b`), D1b via
  PR #67 (`9f55d68`), clôture via PR #68 (`006f83b`), D2a (ADR-0015,
  docs-only) via PR #69 (`7746dad`) et D2b-1 via PR #70 (`3e5eba3`, config,
  snapshot v2/migration, compaction graphe). D2b-2 (rotation ops, preuves, CLI
  `pentx storage`) est implémenté localement sur
  `feat/d2b-2-ops-rotation-evidence-cli` (en attente de revue). Les propositions
  D3, D5 et E1–E4 (scope évolutif, proxy obligatoire, sandbox, outils
  dynamiques, planner persistant/orchestration bornée) restent à valider.

## Points de vigilance

- Les contrats ne remplacent ni mandat, ni scope, ni budget, ni gate, ni
  approbations.
- L'acquisition/libération durable des leases et l'incrément d'epoch sont
  implémentés dans `CommandService` selon ADR-0011 (C1) ; les extensions
  proposées (proxy réseau, sandbox, outils dynamiques, planner persistant) sont
  hors périmètre et exigeraient leurs propres ADR/tests.
- Toute évolution de schéma exige une nouvelle version et une mise à jour ADR.
- Ne pas affaiblir le scanner de secrets pour accepter des libellés risqués.
