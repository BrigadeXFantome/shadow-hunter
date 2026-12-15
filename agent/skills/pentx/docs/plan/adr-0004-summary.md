# Résumé ADR-0004 — Tiers de destruction et suspension de branche

**ADR complet :** [0004-destruction-tiers-and-branch-suspension.md](../adr/0004-destruction-tiers-and-branch-suspension.md)

## Décision

- Quatre tiers : 0 passif, 1 réversible, 2 état modifié avec compensation,
  3 destructif/irréversible.
- Tier 3 : soit deux signaux ephemeral, soit fenêtre signée (cible, thème,
  durée, nonce, usage unique).
- Tier 2/3 : plan de compensation obligatoire si l'état est restaurable.
- Les actions destructives sont groupées en `DestructiveBatchRequest`.
- Une branche suspend sur extension de scope, montée de tier, 80 % budget,
  batch destructif ou changement de mandat/politique ; les autres continuent.

## Pourquoi

Une approbation large ne doit pas autoriser une destruction irréversible. La
suspension locale évite d'arrêter toute la mission pour un risque ciblé.

## Impact opérateur

- Les batchs destructifs sont visibles avec leur blast radius.
- Une cible ephemeral attestée est labellisée `Auto-Approved-Ephemeral`.
- Une compensation échouée est notifiée immédiatement.

## Points de vigilance

- Un seul signal ne suffit pas.
- La simulation ne doit jamais invoquer un outil destructif.
- Le break-glass est signé, journalisé et jamais déclenché par l'agent.
