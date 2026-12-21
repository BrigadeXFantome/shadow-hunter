# Sprint 5 — Impact business, dashboard et rapport exécutif

**Branche :** `feat/s5-business-ux` depuis `feat/pentx-autonomy`
**Statut :** `todo`, non démarré ; aucune tâche `in-progress`. Dépend de S3, S4a
et S4b. **Seule prochaine porte de promotion programme → `main`**, avec le tag
`pentx-autonomy-s5`.
**Effort :** 7–9 j-h
**Objectif :** rendre l'autonomie lisible pour l'opérateur et défendable pour le
commanditaire.

## Tâches

### S5-1 — Modèles de coût et impact

- `scripts/lib/business_impact.py` et `config/cost_models.json`.
- Champs : model_id, version, source, date, région, devise, unité, low/high,
  confiance, hypothèses, limites.
- Priorité aux valeurs `Operator-Provided` ; sinon `Model-Based-Estimate` ;
  sinon `Not-Quantified`.
- Tests : override opérateur, fourchettes, absence de valeur inventée,
  invalidation de cache.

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
