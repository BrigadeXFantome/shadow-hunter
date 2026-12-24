# Résumé ADR-0013 — Contrats d'exécution partagés

**ADR complet :** [0013-runtime-contracts.md](../adr/0013-runtime-contracts.md)

## Décision

- Vocabulaire unique et immuable dans `scripts/lib/runtime_contracts.py` :
  `ActorRef`, `ExecutionContext`, `BranchLease`, `AgentSpec`,
  `ModuleManifest`, `KnowledgeRef`.
- Enveloppes strictes `contract` + `schema_version` (`1.0`), champs inconnus ou
  manquants rejetés, JSON canonique et digest SHA-256 déterministes.
- Seul `ActorRef.kind == "operator"` accorde l'autorité opérateur ; un
  identifiant qui ressemble à un opérateur ne suffit pas.
- `ExecutionContext` porte explicitement mission, branche et acteur ; le
  handle de session est `session_ref` (et non `session_id`, réservé par le
  scanner de secrets des événements).
- `BranchLease` : un seul écrivain par branche, epoch de fencing strict,
  fenêtre active `[acquired_at, expires_at)`, rejet des leases libérés,
  expirés, futurs ou détenus par un autre acteur.
- `AgentSpec` et `ModuleManifest` sont déclaratifs : aucun pouvoir, aucun
  entrypoint, aucun chemin, aucune autorisation implicite.
- `KnowledgeRef` pointe un contenu par SHA-256, sans contenu brut, chemin ni
  secret, et vérifie l'appartenance à la mission.

## Pourquoi

Les dictionnaires et chaînes libres permettaient une identité implicite, des
écritures concurrentes ou obsolètes, des références inter-missions et
l'injection de secrets ou de chemins dans les métadonnées. Les contrats
partagés imposent un échec fermé avant tout effet de bord.

## Impact opérateur

- Aucun changement CLI ou de sortie d'observation dans cet incrément.
- Les futurs services `CommandService` et `ObservationService` adopteront ces
  contrats via des adaptateurs explicites.
- Toute valeur invalide, expirée ou porteuse de secret est refusée sans être
  persistée ni exécutée.

## Points de vigilance

- Les contrats ne remplacent ni mandat, ni scope, ni budget, ni gate, ni
  approbations.
- L'acquisition/liberation durable des leases et l'incrément d'epoch restent
  à implémenter dans le service de commandes selon ADR-0011.
- Toute évolution de schéma exige une nouvelle version et une mise à jour ADR.
- Ne pas affaiblir le scanner de secrets pour accepter des libellés risqués.
