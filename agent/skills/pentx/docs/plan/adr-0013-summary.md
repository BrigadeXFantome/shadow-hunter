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
  docs-only) via PR #69 (`7746dad`), D2b-1 via PR #70 (`3e5eba3`, config,
  snapshot v2/migration, compaction graphe) et D2b-2 (rotation ops, preuves, CLI
  `pentx storage`) via PR #71 (`4136d0a`) ; D2 est terminé (D2c différé). Les
  D3 est validé et scindé en D3a–D3d : D3a (PR #73), D3b (PR #74), D3c
  job/rapport dédié (PR #75 `ba699e2`, réintégration progressive terminée :
  `owscan_wrapper.py` fusionné PR #83 `0a31a83`, `tool_manager.py` fusionné PR
  #84 `61b8834`, `pentx_common.py` fusionné PR #85 `32f3015`, `phase_scan.py`
  fusionné PR #86 `03f2fd7`, `phase_recon.py` fusionné PR #87 `7485490`,
  `phase_exploit.py` fusionné PR #88 `f3bdc93`, dernier module `phase_vuln.py`
  fusionné via PR #89 `5f1df3d`) et D3d (PR #76 `3414ded`) sont
  fusionnés ; les défauts D3b
  sont corrigés par PR #77 (`4a93593`), PR #79 (`3a41b15`), PR #80 (`78c80e8`)
  et PR #81 (`b865414`), et la validation quasi-réelle loopback est ajoutée par
  PR #78 (`4ef177e`, `quasi_real_validation.py --opt-in` ou
  `PENTX_QUASI_REAL_OPT_IN=1`, garde loopback interne, rapport JSON rédigé ;
  `--loopback-only` reste le mode réseau distinct de `pentx.py`). D3b et D3d
  sont clôturés ; D3c est clôturé avec les sept modules legacy réintégrés, dont
  `phase_vuln.py` fusionné via PR #89 (`5f1df3d`) ; D3 n'est plus une proposition.
  Lots 1–3 sont fusionnés via PR #90 (`1ccf40d`), PR #91 (`3775e23`) et PR #92
  (`c349a54`) ; Option A est fusionnée via PR #93 (`8bc510e`). D4 est fusionné
  (PR #64) et n'est plus une proposition. D2c est différé ; D5 est un lot
  docs-only en revue (ADR-0018 Accepté, ADR-0019 à ADR-0024 Proposés) et
  E1–E4 restent des propositions à valider. `main` est à `8bc510e` (mis à jour
  le 2026-12-30). Voir [`status.md`](status.md) pour l'état courant unique.

## Points de vigilance

- Les contrats ne remplacent ni mandat, ni scope, ni budget, ni gate, ni
  approbations.
- L'acquisition/libération durable des leases et l'incrément d'epoch sont
  implémentés dans `CommandService` selon ADR-0011 (C1) ; les extensions
  proposées (proxy réseau, sandbox, outils dynamiques, planner persistant) sont
  hors périmètre et exigeraient leurs propres ADR/tests.
- Toute évolution de schéma exige une nouvelle version et une mise à jour ADR.
- Ne pas affaiblir le scanner de secrets pour accepter des libellés risqués.
