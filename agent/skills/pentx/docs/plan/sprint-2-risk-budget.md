# Sprint 2 — Budget de risque et bruit adaptatif

**Branche :** `feat/s2-detection-score` depuis `feat/pentx-autonomy`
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
