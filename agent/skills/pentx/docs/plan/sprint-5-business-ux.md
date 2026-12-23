# Sprint 5 — Impact business, dashboard et rapport exécutif

**Branche :** `feat/s5-business-ux` depuis `feat/pentx-autonomy`
**Statut :** `in-progress` — S5-1 `in-progress` sur
`feat/s5-1-business-impact` (implémentation et validation locales terminées,
revue en cours) ;
S5-2 à S5-5 `todo`. Dépend de S3, S4a et S4b. **Seule prochaine porte de
promotion programme → `main`**, avec le tag `pentx-autonomy-s5`.
**Effort :** 7–9 j-h
**Objectif :** rendre l'autonomie lisible pour l'opérateur et défendable pour le
commanditaire.

## Tâches

### S5-1 — Modèles de coût et impact — `in-progress`

Implémenté sur `feat/s5-1-business-impact` ; validation locale effectuée, revue
et PR à faire.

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

### S5-2 — Rapport exécutif

- `report_gen.py` / `mission_report.py` : résumé 1 page HTML print-ready.
- Contenu : scope, autorisation, findings confirmés, statuts, preuves, impact
  business labellisé, incertitudes, trous de données.
- PDF optionnel, non requis.
- Tests : labels, fourchettes, statuts, échappement HTML, absence de secrets.

### S5-3 — Dashboard

- CLI et Web local : mission/branches, action courante, alternatives, coût,
  budget, DetectionScore, confiance/conflits, approbations en attente, raison de
  suspension.
- Couleurs : bleu actif, jaune contextuel, rouge ephemeral/Tier 3 ; always
  accompagnées de texte/icône.
- Tests : état, couleurs accessibles, auth, pas de secret.

### S5-4 — Modes et notifications

- Bascule Co-Pilot/Auto-Pilot explicite et journalisée ; l'agent ne peut pas
  s'auto-promouvoir.
- Notifications : suspension, intégrité, échec de compensation, budget épuisé.
- Tests : mode, suspension, notification, audit.

### S5-5 — Honnêteté documentaire et release

- Revoir README et SKILL pour supprimer les promesses non implémentées.
- Mettre à jour `status.md`, ADR, CHANGELOG, notes de version.
- Tests de liens/docs et vérification des captures/claims.
- Préparer le tag `pentx-autonomy-s5` et la PR programme → `main`.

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
