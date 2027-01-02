# Résumé ADR-0024 — Orchestration hiérarchique bornée

- **Statut :** Proposé — non implémenté / différé (étude ; implémentation différée après E1)
- **Date :** 2026-12-30
- **ADR complet :** [ADR-0024](../adr/0024-bounded-hierarchical-orchestration.md)

## Décision

E4 étudie une hiérarchie planner/workers bornée, sans jamais autoriser de swarm
ouvert ni de nouvelles primitives d'exécution. Aucune implémentation n'est
autorisée avant qu'E1 fournisse un état/événements durables, des leases sûrs, un
rejeu déterministe et un comportement fail-closed en cas de corruption.

Les plafonds de référence sont explicites : profondeur maximale **2** (racine
en profondeur 0), fan-out maximal **4** enfants par nœud, **21** nœuds au total
par mission, **4** workers actifs simultanément, bail par défaut **30 s** /
maximum **300 s**, timeout par tâche **60 s** / maximum **300 s**. Les limites
peuvent être abaissées par politique mais jamais dépassées sans ADR
remplaçant. Un worker ne se reproduit que si la politique l'autorise et que le
budget, la profondeur et le fan-out parent le permettent.

Chaque nœud/tâche porte un identifiant de travail dédupliqué, mission, branche,
`ActorRef`, requête, état planner racine, parent, profondeur, scope/politique et
bail/époque actifs. Le budget de chaque enfant est une subdivision explicite du
budget parent, réservée atomiquement ; la somme ne peut jamais dépasser le
budget parent. Chaque action conserve le gate complet, le mandat, le scope, le
budget, les approbations et les preuves ; aucun héritage ambiant d'autorité ni
de secrets.

Les leases/époques obsolètes et les résultats périmés sont rejetés ; les clés
de travail stables empêchent le double dispatch. Timeout, annulation, perte de
bail, suspension, erreur d'intégrité ou arrêt opérateur se propagent aux
descendants avec arrêt/nettoyage et récupération des orphelins. Le rejeu E1
reconstruit arbre, budgets, leases et statuts ; un état corrompu arrête
l'orchestration fail-closed.

## Risques et limites

- Risques principaux : **R-26** (fan-out non borné, travail dupliqué, état
  incomplet) et **R-18** (blocage/suspension collatérale de branches).
  Mitigation : plafonds durs, budgets explicites, déduplication, leases
  durables, cascade limitée à la branche concernée.
- Les actions shell/Kali, réseau et outils restent régis par ADR-0020/0021/0022 ;
  E4 n'ajoute aucun sandbox, proxy, outil ou pouvoir.
- Les budgets ADR-0012 restent inchangés ; surcoût par nœud et ressources
  maximales sur CI/Termux sont mesurés.

## Tests de conformité futurs

- Limites absentes/invalides ou dépassées (profondeur > 2, fan-out > 4, nœuds
  > 21, workers actifs > 4, bail/timeout > 300 s) rejetées avant démarrage ;
  spawn non autorisé refusé et signalé.
- Identité/corrélation complète obligatoire ; contexte manquant/incohérent/
  obsolète refusé ; aucun élargissement de privilèges ni autorité ambiante.
- Somme des budgets enfants ≤ budget parent sous réservations concurrentes ;
  dépassement/transfert non autorisé refusé ; chaque action passe le gate complet.
- Travail dupliqué dédupliqué sans double dispatch ; résultat avec bail/époque
  périmé rejeté ; reprise sans réexécution d'un travail terminé/ambigu.
- Timeout/annulation/bail perdu/suspension/erreur d'intégrité : cascade,
  stop/kill/reap, rejet des résultats tardifs, orphelins récupérés ; échec de
  nettoyage bloquant.
- Rejeu E1 déterministe de l'arbre ; corruption => `Integrity-Error` sans
  fallback ; résultats workers ingérés uniquement via graphe/preuves validés,
  sans secret ni approbation automatique ; budgets ADR-0012 inchangés.
