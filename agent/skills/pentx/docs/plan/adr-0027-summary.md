# Résumé ADR-0027 — Monorepo modulaire en place pour Projet-Shadow

- **Statut :** Accepté
- **Date :** 2027-01-01
- **ADR complet :** [ADR-0027](../adr/0027-modular-monorepo-in-place.md)

## Décision

Projet-Shadow reste un **monorepo unique**. Le chemin physique
`agent/skills/pentx`, les tests, les workflows CI et `CODEOWNERS` ne sont pas
déplacés pendant le renommage et la première modularisation. Une extraction
physique ou un découpage en plusieurs dépôts exigera plus tard une décision
distincte, des contrats stables et, pour le multi-repo, une autonomie réelle de
publication.

Les frontières sont d'abord logiques :

1. **Contrats et plateforme** — contrats immuables, configuration, contexte
   d'exécution, capacités et contrats de backend.
2. **Sûreté et gouvernance** — mandat, scope, approbations, budget/risque/gate,
   destruction et fenêtres, circuit breaker, autonomie, politique de
   compensation.
3. **Exécution et orchestration** — contrôleur de mission, planner, exécuteur
   d'actions, service de commandes, backends local/conteneur, proxy/trafic et
   exécution de compensation.
4. **État, preuves et connaissance** — graphe d'actifs, événements/chargeurs,
   schéma et stockage des findings, observations, journaux, rétention et
   compaction.
5. **Rapport et UX opérateur** — rapports, impact métier, CLI/API et tableau de
   bord.
6. **Legacy, adaptateurs et tiers** — `phase_*`, `pentx_common`, `tool_manager`,
   `owscan_wrapper`, outils embarqués et compétences externes.

Règles de dépendance : la sûreté et les invariants de stockage ne sont pas
affaiblis par des imports d'exécution, de reporting ou de legacy ; le reporting
et l'UX lisent mais n'exécutent pas et n'accordent aucune autorité ; l'exécution
appelle les interfaces de sûreté, contrats et état sans les contourner ; le
legacy peut dépendre du cœur pendant la migration, mais le cœur n'acquiert pas
de nouvelle dépendance au legacy ; les composants tiers restent des feuilles
avec provenance explicite. Toute nouvelle dépendance inter-domaines exige une
interface explicite ou un ADR.

Le graphe actuel compte 83 modules, 261 arêtes internes et six cycles. Ces
cycles sont une dette enregistrée qui ne doit pas augmenter. Chaque lot de
refactoring doit préserver le comportement, les seuils de couverture (cœur
`>= 85 %`, sûreté `>= 90 %`), les contrats ADR existants et ajouter des shims de
compatibilité avant de déplacer un module. Aucun chargement dynamique, aucune
autorité implicite et aucune nouvelle dépendance runtime ne sont introduits par
la modularisation.

## Conséquences et risques

- **Positif :** les évolutions de sûreté et de preuves restent atomiques ; les
  frontières deviennent revues puis contrôlées ; Pi, CI et `dev-env` restent
  stables ; le legacy et le tiers deviennent visibles.
- **Négatif :** `scripts/lib` reste plat au départ ; les six cycles demandent
  des lots dédiés ; la souplesse multi-repo est différée.
- **Risques :** frontières restées documentaires, changement de comportement
  lors d'un déplacement, code tiers pris pour du cœur, casse des chemins Pi/CI.
  Mitigations : garde d'imports avec dette baseline, PR sans changement de
  comportement, provenance explicite, maintien des chemins physiques jusqu'à un
  lot de déplacement dédié.

## Vérifications de conformité

- Ajouter un test d'architecture/imports qui enregistre les six cycles de base
  comme dette et échoue sur toute nouvelle dépendance interdite ou nouveau
  cycle.
- Chaque PR d'extraction passe la suite complète et les portes qualité sans
  changer le comportement ni les seuils de couverture.
- Les tests de cohérence documentaire vérifient les liens vers cet ADR et son
  résumé.
- Vérifier que `agent/skills/pentx`, la découverte Pi, le `working-directory`
  CI et `CODEOWNERS` restent valides jusqu'à un déplacement explicitement
  approuvé.
