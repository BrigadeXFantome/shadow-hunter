# Sprint 5 — Impact business, dashboard et rapport exécutif

**Branche :** `feat/s5-business-ux` depuis `feat/pentx-autonomy`
**Statut :** `done` (tâches) — S5-1 `done` et fusionné dans
`feat/s5-business-ux` via PR #54 (`15c7347`) ; S5-2 `done` et fusionné dans
`feat/s5-business-ux` via PR #55 (`f2bb154`) ; S5-3 `done` et fusionné dans
`feat/s5-business-ux` via PR #56 (`c351543`) ; S5-4 `done` et fusionné dans
`feat/s5-business-ux` via PR #57 (`ba21b61`) après CI verte ; S5-5 `done` et
fusionné dans `feat/s5-business-ux` via PR [#58](https://github.com/BrigadeXFantome/shadow-hunter/pull/58) (`eacdaf8`). La porte de
promotion S5 (revue sécurité, démo contrôlée, promotion et tag) reste à ouvrir.
Dépend de S3, S4a et S4b.
**Seule prochaine porte de promotion programme → `main`**, avec le tag
`pentx-autonomy-s5`.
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
Aucun changement de comportement runtime ; la porte S5 reste soumise à revue
sécurité, démo contrôlée et promotion.

- Revoir README, README skill, SKILL et `status.md` pour supprimer les promesses
  non implémentées : `--swarm`/`--obscura` indisponibles et rejetés, runtime
  mono-agent/mono-branche (`branch_id` par défaut `main`), heuristiques Phase 4
  toujours `Suspected`, `Confirmed` exigeant une preuve rejouable.
- Mettre à jour `docs/design/reporting.md`, CHANGELOG et notes de version.
- Compléter la checklist release avec commandes, résultats locaux Termux,
  limites connues, migration et étapes de promotion restantes.
- Préparer la PR vers `feat/s5-business-ux` ; fusionnée via PR #58 (`eacdaf8`).
  Revue sécurité, démo contrôlée, PR programme → `main` et tag
  `pentx-autonomy-s5` restent à faire.
- Suivi non bloquant : premier passage S5-5 en Python 3.12 : p95 load+plan froid 896,457 ms contre budget CI 750 ms, vert après relance.

## Critères d'acceptation

- Aucune valeur business inventée ; labels et sources visibles.
- Le résumé exécutif distingue confirmé/suspecté/simulé/refusé/non quantifié.
- Le dashboard affiche les états sans exposer de secrets.
- L'agent ne peut pas passer en Auto-Pilot seul.
- README/SKILL conformes au runtime réel.
- Seule prochaine porte `main` : PR programme → `main` avec le tag
  `pentx-autonomy-s5`.

## Démo

Générer un rapport exécutif depuis une mission de test, montrer les labels et
fourchettes, puis le dashboard avec une suspension de branche et une approbation
authentifiée.
