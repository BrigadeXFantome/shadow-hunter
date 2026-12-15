# Sprint 3 — Tiers de destruction et suspension de branche

**Branche :** `feat/s3-destruction` depuis `feat/pentx-autonomy`
**Effort :** 6–8 j-h
**Objectif :** rendre les actions destructives exceptionnelles, bornées et
compensées, et suspendre uniquement la branche concernée.

## Tâches

### S3-1 — Modèle de tiers

- `scripts/lib/destruction_policy.py` : mapping action → tier, blast radius,
  réversibilité, compensation requise.
- Profils d'action enrichis : tier, compensation, conditions d'autorisation.
- Tests : classification Tier 0–3, actions inconnues refusées par défaut.

### S3-2 — Fenêtres signées

- Fenêtre signée : cible(s), thème, début/fin, nonce du mandat, usage unique.
- Vérification à chaque action du batch ; replay refusé.
- Tests : hors fenêtre, mauvais thème, replay, expiration.

### S3-3 — Attestation ephemeral et batch

- `DestructiveBatchRequest` groupé par thème et cibles.
- Deux signaux pour l'ephemeral ; label `Auto-Approved-Ephemeral`.
- Simulation si un signal manque.
- Tests : batch, deux signaux, un signal, cible mixte.

### S3-4 — Compensation

- Plan de compensation obligatoire pour Tier 2/3 si l'état est restaurable.
- Vérification post-compensation ; échec → notification immédiate et statut
  `Compensation-Failed`.
- Tests : compensation réussie, échec, compensation non possible → Tier 3.

### S3-5 — Suspension de branche

- `mission.py` : état de branche `active`, `suspended`, `resuming`, `closed`.
- Déclencheurs : extension de scope, montée de tier, 80 % budget, batch
  destructif, changement de mandat/politique.
- Les autres branches continuent ; pas d'arrêt global.
- Tests : suspension locale, reprise, autres branches, journalisation.

## Critères d'acceptation

- Tier 3 sans deux signaux ou fenêtre signée refuse.
- Tier 3 avec deux signaux s'exécute et est labellisé.
- Tier 2 sans compensation refuse.
- Batch destructif suspend la branche, pas la mission.
- Échec de compensation visible et journalisé.
- Simulation n'invoque jamais un outil destructif.
- PR programme → `main` au jalon, tag `pentx-autonomy-s3`.

## Démo

Tenter un Tier 3 sans attestation, puis avec deux signaux sur une cible
ephemeral ; montrer le label, la compensation, et la suspension d'une branche
sans impact sur une autre.
