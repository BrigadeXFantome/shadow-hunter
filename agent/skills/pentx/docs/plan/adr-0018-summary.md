# Résumé ADR-0018 — Cadre D5, matrice décision/perf et portes E1–E4

- **Statut :** Accepté
- **Date :** 2026-12-30
- **ADR complet :** [ADR-0018](../adr/0018-d5-post-d4-architecture-decision-and-performance-matrix.md)

## Décision

L'ADR-0018 adopte un cadre **docs-only** pour les propositions post-D4 E1–E4.
Il ne réalise aucune implémentation et n'autorise pas à lui seul le code : les
ADR-0019 à ADR-0024 restent **Proposés** et devront être acceptés puis validés
dans des lots séparés. D2c (généralisation de la rotation d'autres chaînes
d'audit) reste **différé**.

## Matrice décisionnelle

- **E2a — scope évolutif versionné et `scope.propose` : GO prioritaire**,
  cible ADR-0019, risque R-22. Suivi hors chemin chaud ; le gate sans réseau
  conserve **p95 < 20 ms**.
- **E2b — proxy trafic obligatoire et preuves rejouables : GO conditionnel
  après E2a**, cible ADR-0020, risque R-23. Budget dédié au proxy dans
  ADR-0020 ; les budgets ADR-0012 restent inchangés (`750 ms` CI / `1 000 ms`
  Termux pour le graphe, `100 ms` planner, `20 ms` gate).
- **E3a — contrat d'exécution sandboxée shell/Kali : GO conditionnel**, cible
  ADR-0021, risques R-24 et R-28. Implémentation subordonnée à un runtime
  conteneur et à une revue de sécurité ; sans runtime, refus fail-closed sans
  repli sur l'hôte.
- **E3b — outils/skills/MCP dynamiques en deux temps : GO conditionnel après
  E3a et E2b**, cible ADR-0022, risque R-25. Prototypage en sandbox uniquement,
  puis analyse/validation/approbation avant promotion déclarative dans
  `ModuleRegistry`.
- **E1 — planificateur événementiel persistant : GO étude/ADR, implémentation
  dans un lot séparé après D5**, cible ADR-0023, risque R-26. Décision planner
  **p95 < 100 ms**, état/événements bornés, replay déterministe, rétention
  ADR-0015.
- **E4 — orchestration hiérarchique bornée : implémentation DIFFÉRÉE après
  E1**, cible ADR-0024, risques R-26 et R-18. Bornes de profondeur, fan-out,
  concurrence, timeouts et leases ; aucun swarm.

R-27 concerne des défauts C4 déjà corrigés dans `main` ; il reste hors D5 et ne
doit pas être rouvert.

## Garde-fous

- Mandat, scope, gate, budget, approbations, compensation, preuves, audit et
  `Integrity-Error` restent inchangés ; aucun mode dégradé ne contourne un
  contrôle.
- Réutilisation obligatoire des contrats ADR-0013 et des stockages/audits
  ADR-0011/0015/0017 ; pas de chaîne d'audit parallèle ni de rotation générique
  (D2c différé).
- Aucun code AGPL, aucune dépendance runtime nouvelle, aucun changement du
  runtime mono-agent/mono-branche actuel ; `--swarm` et `--obscura` restent
  indisponibles.
- Chaque implémentation future devra fournir des mesures avant/après si un
  chemin critique change et ne jamais relever les budgets ADR-0012.

## Preuves attendues

- `test_docs_consistency.py` vérifie les ADR-0018 à ADR-0024, leurs statuts,
  leurs résumés français et les références D5/R-22 à R-28.
- Chaque ADR cible définit ses propres tests d'invariants et mesures de
  performance à exécuter lors de son lot d'implémentation.
