# Sprint 2 — Budget de risque et bruit adaptatif

**Branche :** `feat/pentx-autonomy` (branches par tâche ; S2-5 sur
`feat/s2-cost-planner`)
**Statut :** terminé et clôturé le 2026-12-19 ; S2-1 à S2-5 fusionnés puis
clôture via PR [#32](https://github.com/BrigadeXFantome/shadow-hunter/pull/32)
(`e958c27`) dans `feat/pentx-autonomy` ; inclus dans la promotion S3 vers `main`
(tag `pentx-autonomy-s3`). Pas de porte `main` distincte.
**Effort :** 6–8 j-h
**Objectif :** rendre le bruit et le risque explicites, bornés et adaptatifs.

## Tâches

### S2-1 — RiskBudget

- `scripts/lib/risk_budget.py` : réservations, règlements, soldes, limites de
  concurrence, budget destructif, TTL.
- Opérations atomiques et testées en concurrence.
- Intégration `risk_engine.py` et `risk_gate.py`.
- Tests : overspend impossible, libération des réservations, expiration.

### S2-2 — Calibration baseline

- Calibration `GET`/`HEAD` à bas débit, plafond 5 minutes configurable.
- Fallback 1 requête/seconde et concurrence 1 si la calibration échoue.
- Tests : plafond, méthodes autorisées, fallback, annulation.

### S2-3 — DetectionScore

- Signaux : `429`, `403`, `503`, WAF/challenge, latence, resets.
- Score normalisé `[0, 1]`, poids versionnés.
- Réduction immédiate du débit sur résistance ; augmentation progressive
  seulement après stabilité.
- Publication des signaux dans l'AssetGraph (S4a).
- Tests : burst 429, WAF, retours à la normale, poids/policy version.

### S2-4 — Circuit breaker et suspension

- Pause de branche sur score au plafond ou 429/503 soutenus.
- Cooldown et re-planification ; pas de retry aveugle.
- Suspension Co-Pilot à 80 % ; arrêt à 100 %.
- Tests : pause, reprise, notification, budget restant, autres branches
  continuent.

### S2-5 — Planner v1 orienté coût

- `planner.py` consomme le budget et le DetectionScore.
- Produit action, coût, valeur attendue, tier, alternatives rejetées.
- Tests : préférence pour l'action la moins risquée à valeur égale, coût plus
  élevé sous résistance.

## Critères d'acceptation

- Réservations concurrentes jamais au-delà des limites.
- Calibration bornée et fallback déterministe.
- Résistance → baisse immédiate du débit et score visible.
- 80 % → suspension Co-Pilot ; 100 % → arrêt.
- Le planner explique le choix et au moins une alternative.
- Mode dégradé : pas de contournement du budget.

## Démo

Simuler une cible résistante (`429`), montrer la baisse de débit, le score, la
pause de branche, puis la reprise après cooldown.

## Implémentation (S2-4)

- `scripts/lib/circuit_breaker.py` : politique versionnée (`cooldown_seconds`,
  codes `429`/`503` soutenus, seuils `suspension_ratio`/`stop_ratio`), états
  `closed`, `open`, `half_open`, `suspended`, `stopped`, persistance atomique
  `0600` par branche, restauration stricte fail-closed et audit des transitions.
- `RiskGate` : contournement du cache hors état `closed`, sonde de récupération
  unique en `half_open` sans lever les autres limites du budget
  (`RiskBudget.allow_detection_recovery`), suspension Co-Pilot à 80 %, arrêt à
  100 %, isolement par branche et reprise opérateur (`resume_branch`).
- `MissionController` : suspension/arrêt de la branche concernée, notification
  opérateur, reprise après re-planification ou reprise explicite, persistance de
  l'état et section `Circuit Breaker & Suspension` du rapport.
- Tests : ouverture/cooldown/sonde unique/reprise, résistance soutenue, 80 %/100 %
  Co-Pilot et Auto-Pilot, corruption et persistance, cache, isolation des
  branches, replay budgétaire et intégration mission/rapport.

## Implémentation (S2-5)

- `scripts/lib/planner.py` : politique versionnée `1.0`, estimation de coût
  déterministe (base, tier, requêtes, potentiel destructif et résistance
  `DetectionScore`), valeur attendue et seuil de confiance par action,
  filtrage applicabilité/capacité/confiance/budget/intégrité, tri par phase
  puis valeur décroissante, risque croissant et coût croissant, alternatives
  motivées et fallback `halt`.
- `Plan` expose action, cible, coût et valeur attendus, tier, confiance
  minimale, réservation, alternatives, rationale, `degraded`, version de
  politique et score de détection. Un budget absent/invalide ou un état
  d'intégrité non `ok` échoue fermé ; le mode dégradé (politique, détection ou
  valeur invalide) reste soumis à toutes les limites du budget.
- `MissionController` transmet l'état du budget et de la détection issus du
  `RiskGate` (hors `gate_absent`, exceptions converties en états fail-closed)
  et `MissionTrace` journalise le plan complet dans chaque événement
  `decision`. `Planner.next_action()` et `pending_core()` restent compatibles.
- Tests : déterminisme/sérialisation, valeur égale → risque moindre, résistance
  → coût supérieur, seuil de confiance, capacité, limites et intégrité du
  budget, plafond de détection, fallback dégradé sous budget, objets
  `RiskBudget`/`DetectionScore` réels, alternative `halt`, intégration
  mission/trace.

## Clôture (2026-12-19)

- S2-1 à S2-5 sont fusionnés dans `feat/pentx-autonomy`.
- S2-5 est fusionné via la PR
  [#31](https://github.com/BrigadeXFantome/shadow-hunter/pull/31) au commit
  `105a67c`. La clôture du sprint est fusionnée via la PR
  [#32](https://github.com/BrigadeXFantome/shadow-hunter/pull/32) (`e958c27`).
- S2 est inclus dans la promotion S3 vers `main` via la PR
  [#40](https://github.com/BrigadeXFantome/shadow-hunter/pull/40) (`d08bfbd`, tag
  `pentx-autonomy-s3`).
- Validation finale : 619 tests, couverture globale 87,3 %, modules de sûreté
  91,5 %, planner 89,0 %, mypy 43 fichiers, bandit HIGH, pyflakes, compileall,
  benchmark planner et CLI skill-packs verts.
- Les critères d'acceptation sont satisfaits : réservations concurrentes
  bornées, calibration déterministe, résistance visible et appliquée,
  suspension à 80 %/arrêt à 100 %, planner explicable avec au moins une
  alternative et fallback dégradé sans contournement du budget.
- Aucun blocage reporté. Le Sprint 3 a depuis été livré et promu
  (`pentx-autonomy-s3`). Prochaine étape : cadrage/ouverture de S4a
  ([`sprint-4a-asset-graph.md`](sprint-4a-asset-graph.md)), actuellement `todo`.
