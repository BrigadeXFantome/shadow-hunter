# Sprint 5 — Impact business, dashboard et rapport exécutif

**Branche :** `feat/s5-business-ux` depuis `feat/pentx-autonomy`
**Statut :** `done` (tâches et C1–C3) — S5-1 `done` et fusionné dans
`feat/s5-business-ux` via PR #54 (`15c7347`) ; S5-2 `done` et fusionné dans
`feat/s5-business-ux` via PR #55 (`f2bb154`) ; S5-3 `done` et fusionné dans
`feat/s5-business-ux` via PR #56 (`c351543`) ; S5-4 `done` et fusionné dans
`feat/s5-business-ux` via PR #57 (`ba21b61`) après CI verte ; S5-5 `done` et
fusionné dans `feat/s5-business-ux` via PR [#58](https://github.com/BrigadeXFantome/shadow-hunter/pull/58) (`eacdaf8`) ;
C1 `done` (PR #59, `206ee69`), C2 `done` (PR #60, `ca83cc1`) et C3 `done`
(PR #61, `63fd5af`) sont fusionnés dans `feat/s5-business-ux`. S5 incluant
C1–C3 est promu dans `main` via PR #62 (`66a2416`, tag `pentx-autonomy-s5`) ;
le tag S5 n'inclut pas `pentx command`. C4 (`pentx command`) est fusionné dans
`main` via PR #63 (`44c34cb`), D4 via PR #64 (`1819bca`), D6 (garde-fou
documentaire) via PR #65 (`c8c7869`), D1a (runner de compensation borné,
ADR-0014) via PR #66 (`517f34b`), D1b via PR #67 (`9f55d68`), clôture D1 via
PR #68 (`006f83b`), D2a (ADR-0015, docs-only) via PR #69 (`7746dad`), D2b-1
via PR #70 (`3e5eba3`) et D2b-2 (rotation ops, preuves, CLI `pentx storage`) via
PR #71 (`4136d0a`) ; D1 et D2 sont terminés (D2c différé). D3 est validé et
scindé en D3a–D3d : D3a est le contrat/audit docs-only
[`../dev/legacy-wrapper-harness.md`](../dev/legacy-wrapper-harness.md)
(fusionné PR #73), D3b (harnais hermétique et baseline) est fusionné (PR #74),
D3c (job/rapport de couverture dédié
[`../dev/d3c-coverage-report.md`](../dev/d3c-coverage-report.md)) est fusionné
(PR #75 `ba699e2`, réintégration progressive terminée :
`owscan_wrapper.py` fusionné PR #83 `0a31a83`, `tool_manager.py` fusionné PR #84 `61b8834`, `pentx_common.py` fusionné PR #85 `32f3015`, `phase_scan.py` fusionné via PR #86 `03f2fd7`, `phase_recon.py` fusionné via PR #87 `7485490`, `phase_exploit.py` fusionné via PR #88 `f3bdc93`, dernier module `phase_vuln.py` fusionné via PR #89 `5f1df3d`),
D3d (lab loopback/smoke/soak/runbook cible réelle
[`../dev/d3d-validation-runbook.md`](../dev/d3d-validation-runbook.md)) est
fusionné via PR #76 (`3414ded` ; 17 tests D3d, 1330 tests OK à la fusion). Les
quatre défauts préexistants D3b sont corrigés par PR #77 (`4a93593`, HTTP brut,
`--skip-nuclei`, isolation réseau opt-in `--offline`/`--loopback-only`),
PR #79 (`3a41b15`, gate), PR #80 (`78c80e8`, `portid` XML) et PR #81
(`b865414`, CSRF/BeautifulSoup) ; PR #78 (`4ef177e`) ajoute la validation
quasi-réelle loopback opt-in (`scripts/quasi_real_validation.py --opt-in` ou
`PENTX_QUASI_REAL_OPT_IN=1`, garde loopback interne, rapport JSON rédigé),
tandis que `--loopback-only` reste le mode réseau distinct de `pentx.py`
(PR #77). D3b et D3d sont clôturés ; D3c est clôturé avec les sept modules
legacy réintégrés et la modification finale `phase_vuln.py` fusionnée via PR #89 `5f1df3d`. D4 est fusionné (PR #64) et n'est plus une
proposition ;
D5/E1–E4 restent des propositions.
Dépend de S3, S4a et S4b.
**Effort :** 7–9 j-h
**Objectif :** rendre l'autonomie lisible pour l'opérateur et défendable pour le
commanditaire.

## Tâches

### S5-1 — Modèles de coût et impact — `done`

Fusionné dans `feat/s5-business-ux` via PR #54 (`15c7347`) ; validation locale
et CI effectuées.

- `scripts/lib/business_impact.py` et `config/cost_models.json` : catalogue
  local versionné (`schema_version` `1.0`, modèle
  `pentx-reference-criticality-v1`), validation fermée des champs
  (`model_id`, `version`, `source`, `source_date`, `region`, `currency`,
  `unit`, `low`, `high`, `confidence`, `assumptions`, `limitations`), rejet des
  secrets et chargement sans réseau.
- Résolution en lecture seule `BusinessImpactResolver` : priorité
  `Operator-Provided` sur contexte opérateur (par actif et scope), puis
  `Model-Based-Estimate` avec attribution du modèle, puis `Not-Quantified` sans
  valeur inventée ; seuls les nœuds `BusinessAsset` et `Data` portent l'impact.
- Unités préservées sans conversion : `score` donne une fourchette
  déterministe `[low, high]`, les autres unités restent explicites et non
  quantifiées (`score=None`) sans fabriquer de score.
- Cache invalidable sur changement de catalogue ou de contexte, empreinte de
  catalogue versionnée, critères et trace `ImpactWeightingTrace` validés.
- Intégration planner optionnelle : pondération d'impact en coût, repli
  dégradé `cost_unavailable` sans chemin incomplet ni contournement du gate, du
  scope, du budget ou des preuves, et rationale `DecisionRationale` version
  `1.2` (rétrocompatible `1.0`/`1.1`) avec champ `impact_weighting`.
- Tests : `scripts/tests/test_business_impact.py` et
  `scripts/tests/test_degraded_fallback.py` (override opérateur, fourchettes,
  absence de valeur inventée, unités non normalisées, invalidation de cache,
  absence d'appel réseau, pondération et fallback, roundtrip rationale).

### S5-2 — Rapport exécutif — `done`

Fusionné dans `feat/s5-business-ux` via PR #55 (`f2bb154`) ; validation locale
et CI effectuées.

- `report_gen.py` : `build_exec_summary()` et `build_exec_summary_html()`
  acceptent un contexte mission optionnel ; `run()` recharge
  `mission/state.json` lorsqu'il existe. HTML A4 une page (`@page`, `@media
  print`, CSS inline, sans JavaScript, ressource externe ni PDF requis) et miroir
  Markdown ; les appelants existants restent compatibles.
- Contenu : scope, exclusions/quarantaine/ports, autorisation et mandat,
  findings confirmés/suspectés et statuts d'action distincts, preuves
  rejouables, impact business labellisé (`Operator-Provided`,
  `Model-Based-Estimate`, `Not-Quantified`) avec fourchettes et métadonnées,
  incertitudes/conflits/confiance, mode dégradé, trous de données, hypothèses et
  limites. Aucune valeur inventée ; un `Confirmed` sans artefact rejouable est
  rendu `Suspected`.
- `mission_report.py` : `build_executive_context()` extrait le contexte de
  mission ; `write_summary()` continue d'ajouter la section Mission Control à
  `report.md`/`report.html` et écrit `mission/summary.md`, mais régénère
  désormais `exec-summary.md`/`exec-summary.html` à partir des findings et du
  contexte (sans dupliquer le rapport complet).
- Sécurité : échappement de tout contenu dynamique, rédaction avant rendu,
  rejet des métadonnées de rédaction non vérifiées et scan final fail-closed.
- Tests : `test_report_gen.py` (mise en page A4, labels/fourchettes/statuts,
  échappement/rédaction, absence de `Confirmed` sans preuve, chargement du
  contexte mission) et `test_mission_report.py` (contexte mission, outcomes,
  idempotence, mise en page, dégradation/coverage, échappement/rédaction).
- Validation locale : 1061 tests OK, couverture 89,1 % (`report_gen.py` 90,3 %,
  `mission_report.py` 89,4 %), `ruff`, `mypy` (58 fichiers), `bandit -lll`,
  `compileall`, benchmark planner et CLI skill-packs OK ; `git diff --check` OK.

### S5-3 — Dashboard — `done`

Fusionné dans `feat/s5-business-ux` via PR #56 (`c351543`) depuis
`feat/s5-3-observatory` (`f2bb154`) ; validation locale et CI effectuées.

- `lib/observation_service.py` : `ObservationService` et DTO déterministe en
  lecture seule (mission, mode sans invention d'Auto-Pilot, branches, plan
  courant/alternatives, coût/budget, DetectionScore, circuit breaker, graphe,
  findings avec preuve rejouable, heuristiques Phase 4 `Suspected`, file unifiée
  approbations/suspensions, rapports allowlistés, intégrité et issues) ; aucune
  mutation de la mission, aucun secret, aucune requête réseau.
- `observation_cli.py` et dispatch `pentx observe` : sortie texte lisible et
  JSON identique au service, options `--mission-dir`, `--json`, `--serve`,
  `--bind`, `--port`, `--rate-limit`, `--token-file` ; `--json` et `--serve`
  mutuellement exclusifs.
- `observation_server.py` et `observation_ui/` : console web locale loopback
  authentifiée par jeton Bearer rotatif (`approval_api`), `sessionStorage`,
  CSP/headers stricts, `Cache-Control: no-store`, rate limit, GET uniquement,
  rapports allowlistés sans traversée de répertoire, aucune fuite de jeton.
- Couleurs accessibles : bleu actif, jaune contextuel, rouge ephemeral/Tier 3,
  toujours accompagnées de texte/icône.
- Tests : `test_observation_service.py` (19), `test_observation_cli.py` (8),
  `test_observation_server.py` (9) ; validation locale : 1097 tests OK,
  couverture 89,1 % (`observation_service.py` 88,4 %), `ruff`/`mypy` (61
  fichiers)/`bandit -lll`/`compileall`/`node --check`, benchmark planner et CLI
  skill-packs OK.

### S5-4 — Modes et notifications — `done`

Fusionné dans `feat/s5-business-ux` via PR #57 (`ba21b61`) après CI verte :
source unique `co_pilot`/`auto_pilot`, ledger
`mode-transitions.jsonl` hash-chaîné, parcours opérateur
`prepare → analyze → commit` lié au hash et au mandat signé, rétrogradation
automatique de sécurité, notifications durables `notifications.jsonl` avec
accusés séparés et rédaction, intégration `RiskGate`/mission/observation/CLI
(`pentx mode`, `pentx notifications`).

- Bascule Co-Pilot/Auto-Pilot explicite et journalisée ; l'agent ne peut pas
  s'auto-promouvoir.
- Notifications : suspension, intégrité, échec de compensation, budget épuisé.
- Tests : mode, suspension, notification, audit.

### S5-5 — Honnêteté documentaire et release — `done`

Fusionné dans `feat/s5-business-ux` via PR [#58](https://github.com/BrigadeXFantome/shadow-hunter/pull/58) (`eacdaf8`) après CI verte.
Aucun changement de comportement runtime ; la revue sécurité, la démo contrôlée
et la promotion S5 sont terminées via PR #62 (`66a2416`, tag `pentx-autonomy-s5`).

- Revoir README, README skill, SKILL et `status.md` pour supprimer les promesses
  non implémentées : `--swarm`/`--obscura` indisponibles et rejetés, runtime
  mono-agent/mono-branche (`branch_id` par défaut `main`), heuristiques Phase 4
  toujours `Suspected`, `Confirmed` exigeant une preuve rejouable.
- Mettre à jour `docs/design/reporting.md`, CHANGELOG et notes de version.
- Compléter la checklist release avec commandes, résultats locaux Termux,
  limites connues, migration et étapes de promotion (réalisées via PR #62).
- Préparer la PR vers `feat/s5-business-ux` ; fusionnée via PR #58 (`eacdaf8`).
  Revue sécurité, démo contrôlée, PR programme → `main` (#62, `66a2416`) et
  tag `pentx-autonomy-s5` terminés.
- Suivi non bloquant : premier passage S5-5 en Python 3.12 : p95 load+plan froid 896,457 ms contre budget CI 750 ms, vert après relance.

### Lots C1–C3 — socle runtime — `done`

- C1 (PR #59, `206ee69`) : contrats d'exécution partagés ADR-0013, registre de
  commandes clos et `CommandService` avec leases durables, fencing, idempotence
  `request_id`, audit hash-chaîné et pilote `branch.resume` ; observation
  lecture seule `commands`/`leases` (schéma `1.1`).
- C2 (PR #60, `ca83cc1`) : `ModuleRegistry` immuable validant le catalogue local
  strict `config/modules.json`, cohérence avec `CommandRegistry`, projection
  lecture seule `modules`/`agents` (schéma `1.2`) ; aucun chargement dynamique.
- C3 (PR #61, `63fd5af`) : `ModuleBindingRegistry` immuable module →
  `CommandSpec`, rejet des bindings manquants/dupliqués/ambigus/inconnus,
  binding `mission-core` → `branch.resume`, projection `bindings` (schéma `1.3`) ;
  aucun import ni pouvoir supplémentaire.
- C1–C3 sont inclus dans S5, sans CLI `pentx command` dans le tag S5. La
  validation sécurité/démo et la promotion sont terminées via PR #62.

### C4 — CLI `pentx command` — fusionné (hors tag S5)

C4 est fusionné dans `main` via PR #63 (`44c34cb`) ; il n'est pas inclus dans
`pentx-autonomy-s5`. La régression d'aide `pentx.py` et l'instanciation
prématurée de `MissionController` (`command_cli.py:454`) sont corrigées.

### Hors périmètre S5 — D4, D6, D1 et propositions post-D4

D4 (stabilité benchmark et performance snapshot) est fusionné dans `main` via
PR #64 (`1819bca`) : 20 samples / 2 warm-ups par défaut, assertions JSON CI et
chemins rapides snapshot sans affaiblissement des validations/secrets. D6
(garde-fou documentaire) est fusionné via PR #65 (`c8c7869`) avec
`scripts/tests/test_docs_consistency.py` et l'alignement des statuts. D1
(isolation processus/compensations, ADR-0014) est terminé : D1a (runner borné,
worker subprocess, allowlist, traces) est fusionné via PR #66 (`517f34b`) et
D1b (câblage `CompensationController`, simulation `noop` subprocess, mapping
d'erreurs, tests) via PR #67 (`9f55d68`).
D5 et E1–E4 (architecture/ADR ; scope évolutif, proxy réseau obligatoire,
sandbox shell/Kali, outils dynamiques en deux étapes, planner
persistant/orchestration bornée) sont des propositions à valider, sans
engagement. D4 est fusionné (PR #64) ; D3a–D3d sont fusionnés, D3b/D3d sont
clôturés, les correctifs D3b (PR #77, #79, #80, #81) et la validation
quasi-réelle loopback (PR #78) sont fusionnés, et D3c est clôturé avec les sept
modules legacy réintégrés et la modification finale `phase_vuln.py` fusionnée via PR #89 `5f1df3d`.
Détails et adaptations D5 inspirées d'`artex-phantom`
(sans code AGPL) dans `status.md`, `backlog.md` et `implementation-plan.md`.

## Critères d'acceptation

- Aucune valeur business inventée ; labels et sources visibles.
- Le résumé exécutif distingue confirmé/suspecté/simulé/refusé/non quantifié.
- Le dashboard affiche les états sans exposer de secrets.
- L'agent ne peut pas passer en Auto-Pilot seul.
- README/SKILL conformes au runtime réel.
- C1–C3 inclus dans S5 : contrats, command service clos, registre et
  bindings immuables, sans chargement dynamique ni pouvoir supplémentaire ; le
  tag S5 ne comporte pas `pentx command`.
- S5 promu dans `main` via PR #62 (`66a2416`, tag `pentx-autonomy-s5`) ; C4
  (`pentx command`) fusionné séparément via PR #63 (`44c34cb`), D4 via PR #64
  (`1819bca`), D6 via PR #65 (`c8c7869`), D1a via PR #66 (`517f34b`), D1b
  via PR #67 (`9f55d68`), clôture D1 via PR #68 (`006f83b`), D2a (ADR-0015,
  docs-only) via PR #69 (`7746dad`), D2b-1 via PR #70 (`3e5eba3`) et D2b-2 via
  PR #71 (`4136d0a`) ; D1 et D2 sont terminés (D2c différé) ; D3 validé et
  scindé en D3a–D3d (D3a fusionné PR #73, D3b fusionné PR #74, D3c job/rapport
  dédié fusionné PR #75 `ba699e2` avec réintégration progressive terminée
  (`owscan_wrapper.py` fusionné PR #83 `0a31a83`, `tool_manager.py` fusionné PR #84 `61b8834`, `pentx_common.py` fusionné PR #85 `32f3015`, `phase_scan.py` fusionné via PR #86 `03f2fd7`, `phase_recon.py` fusionné via PR #87 `7485490`, `phase_exploit.py` fusionné via PR #88 `f3bdc93`, dernier module `phase_vuln.py` fusionné via PR #89 `5f1df3d`),
  D3d fusionné PR #76 `3414ded`) ; D3c clôturé ; correctifs D3b fusionnés
  (PR #77, #79, #80, #81), validation quasi-réelle loopback PR #78
  (`quasi_real_validation.py --opt-in` ou `PENTX_QUASI_REAL_OPT_IN=1`,
  `--loopback-only` restant le mode réseau distinct de `pentx.py`, PR #77) ;
  D3b et D3d sont clôturés ; D4 est fusionné (PR #64) et ne fait plus partie
  des propositions ; D5 et E1–E4 ne sont pas implémentées.

## Démo

Générer un rapport exécutif depuis une mission de test, montrer les labels et
fourchettes, le dashboard avec une suspension de branche et une approbation
authentifiée, puis démontrer les projections en lecture seule C1–C3. La démo C4
(`pentx command`) est livrée séparément via PR #63.
