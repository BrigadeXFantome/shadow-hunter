# Résumé ADR-0019 — Scope évolutif versionné et `scope.propose`

- **Statut :** Accepté
- **Date :** 2026-12-30
- **ADR complet :** [ADR-0019](../adr/0019-versioned-evolving-scope-and-scope-propose.md)

## Décision

E2a permet à l'agent de proposer de nouvelles cibles sans jamais modifier
lui-même le scope. Il soumet uniquement `scope.propose` avec cible canonique,
justification et preuve/observation vérifiable ; la proposition reste en attente
et ne donne aucun droit d'exécution.

Le scope actif est une version immuable et hachée, liée à l'historique de la
mission et aux décisions du gate. L'auto-inclusion n'est possible que pour une
cible déjà couverte par le mandat initial signé et autorisée par la politique ;
elle crée quand même une nouvelle version tracée. Tout élargissement exige une
approbation opérateur asynchrone liée au hash exact de la proposition et de la
version, avec compare-and-swap pour rejeter les approbations obsolètes.

Toute denylist ou zone interdite est refusée fail-closed ; seul un changement
signé explicite du mandat ou de la politique peut la modifier. Une version
active corrompue, ambiguë ou absente arrête l'exécution (`Integrity-Error`),
sans repli vers un scope plus large. Un retour arrière crée une nouvelle version
auditée sans effacer l'historique.

## Performance et risques

- Les propositions, preuves et approbations restent **hors du chemin chaud** du
  gate ; celui-ci ne fait aucun réseau et conserve **p95 < 20 ms**.
- Cache de version borné et invalidé sur changement de mandat, politique, scope
  ou mission.
- Risque principal : **R-22** (élargissement hors mandat, contournement de
  denylist, scope modifié sans preuve). Mitigation : propositions seules,
  approbation exacte, CAS, denylist inconditionnelle, tests de rejet.

## Tests de conformité futurs

- `scope.propose` ne modifie pas la version active et n'autorise jamais seul une
  action ; le gate complet reste obligatoire.
- Preuve/justification obligatoires ; entrées manquantes, périmées, ambiguës ou
  malformées rejetées.
- Auto-inclusion limitée au mandat initial ; tout élargissement exige
  l'approbation ; denylist/zones interdites toujours rejetées.
- Conflits CAS, approbations périmées/croisées/rejouées et transitions
  terminales rejetés ; reprise/corruption fail-closed ; rollback en nouvelle
  version ; audit sans secret et conforme à ADR-0015/0017.
