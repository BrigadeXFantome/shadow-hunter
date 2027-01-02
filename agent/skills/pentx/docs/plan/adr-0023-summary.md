# Résumé ADR-0023 — Planificateur événementiel persistant

- **Statut :** Proposé — non implémenté / différé (étude ; implémentation dans un lot séparé après D5)
- **Date :** 2026-12-30
- **ADR complet :** [ADR-0023](../adr/0023-persistent-event-driven-planner.md)

## Décision

E1 rend l'état de planification durable, versionné et rejouable au lieu de
dépendre uniquement de la mémoire du processus. Par mission/branche, le planner
persiste des événements immuables et des snapshots versionnés avec schéma,
version du planner/politique, identité mission/branche/acteur/requête, séquence,
hash précédent, hash canonique et hash d'état. Chaque plan est lié au mandat, à
la version de scope, à la politique, au budget de risque et au snapshot/version
du graphe utilisés.

Le rejeu hors ligne doit reproduire à l'identique le plan et le hash d'état à
partir des mêmes entrées versionnées et des horloges/identifiants enregistrés.
Il ne fait aucun réseau, n'exécute aucun outil et ne mute aucun état. Un État
corrompu, tronqué, réordonné, un hash incohérent ou un schéma inconnu/futur
déclenche `Integrity-Error` : arrêt de l'exécution active et inspection en
lecture seule, sans repli sur un plan en mémoire non vérifié.

L'intention de plan nécessaire à une action est écrite durablement avant la
soumission au gate/exécuteur. La récupération réconcilie les intentions avec le
journal d'actions : pas de double dispatch, travail ambigu marqué interrompu et
fail-closed. Un seul écrivain actif par flux, protégé par `BranchLease`/époque ;
un plan persisté ne donne jamais d'autorité différée et le gate complet est
réévalué avant chaque action.

## Performance et risques

- Budgets ADR-0012 inchangés : décision planner **p95 < 100 ms**, graphe
  **750 ms** CI / **1 000 ms** Termux, gate **20 ms**.
- Le lot d'implémentation mesurera avant/après les coûts d'append, snapshot,
  chargement et rejeu ; stockage/rétention via ADR-0015, sans seuils codés en
  dur ni chaîne d'audit générique (D2c différé).
- Risque principal : **R-26** (dérive d'état, reprise incomplète, travail
  dupliqué). Mitigation : rejeu déterministe, chaîne de hash, intention durable
  avant dispatch, idempotence, écrivain unique, corruption fail-closed.

## Tests de conformité futurs

- Événements/snapshots durables, ordonnés, chaînés et bornés ; échec d'écriture
  bloquant le dispatch.
- Rejeu identique sans réseau/outil/mutation ; versions inconnues, corruption,
  troncature, réordonnancement ou hash invalide => `Integrity-Error` sans
  fallback.
- Fenêtres de crash : actions terminées non rejouées, actions ambiguës non
  réexécutées et marquées interrompues, idempotence respectée.
- Bail/époque obsolètes, écrivain concurrent ou séquence dupliquée rejetés ;
  suspension bloque la reprise.
- Changement mandat/scope/politique/budget/graphe invalide le plan ; gate
  complet toujours requis ; compaction/rétention bornées via ADR-0015.
- Aucun secret/payload brut dans les événements ; benchmarks planner/graphe/gate
  inchangés et coûts de persistance/rejeu publiés.
