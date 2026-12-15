# Résumé ADR-0003 — Budget de risque et bruit adaptatif

**ADR complet :** [0003-risk-budget-and-adaptive-noise.md](../adr/0003-risk-budget-and-adaptive-noise.md)

## Décision

- Chaque mission et branche possède un `RiskBudget` : requêtes, concurrence,
  score de détection, potentiel destructif, fenêtre.
- Calibration initiale bornée (`GET`/`HEAD`, 5 min max), fallback 1 req/s.
- `DetectionScore` à partir de 429/403/503, WAF, latence, resets ; réduction
  immédiate sur résistance, augmentation progressive sinon.
- Réservations atomiques avant action, règlement après.
- Circuit breaker et suspension Co-Pilot à 80 %, arrêt à 100 %.

## Pourquoi

Sans budget, l'agent peut augmenter le bruit, insister sur une cible qui se
défend, ou dépasser les limites du mandat. Un plafond statique ne reflète pas la
résistance observée.

## Impact opérateur

- Le dashboard montre budget restant, score de détection et état du breaker.
- Une cible résistante ralentit automatiquement l'agent.
- Les limites ne peuvent être augmentées que par mandat/événement signé.

## Points de vigilance

- La calibration ne doit pas être confondue avec un test actif.
- Le mode dégradé ne contourne jamais le budget.
- Les tests de concurrence sont obligatoires.
