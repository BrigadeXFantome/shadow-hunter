# Résumé ADR-0011 — Stockage, persistance et recovery

**ADR complet :** [0011-storage-persistence-and-recovery.md](../adr/0011-storage-persistence-and-recovery.md)

## Décision

- WAL d'actions append-only, hash-chaîné, écrit avant exécution et réglé après.
- `fsync`, append atomique, verrou mono-écrivain, permissions `0600`.
- Rejeu idempotent ; un hash invalide produit `Integrity-Error` et arrête les
  actions.
- Graph events JSONL hash-chaînés + snapshot SQLite avec checksum.
- Ledger d'approbation hash-chaîné et versionné.
- Queue tronquée : dernier enregistrement incomplet ignoré, corruption au milieu
  refusée.
- Aucun secret dans les journaux, snapshots ou exports.

## Pourquoi

Un crash entre décision et action laisse un état ambigu. Sans journal ni
hash-chain, il est impossible de prouver ce qui a été décidé ou exécuté.

## Impact opérateur

- Une mission peut être reprise de façon déterministe.
- Une corruption est visible et bloque l'exécution au lieu d'être réparée
  silencieusement.
- Les artefacts sont locaux et restreints.

## Points de vigilance

- Croissance du journal : rotation, snapshots, rétention.
- Ne jamais masquer une erreur d'intégrité.
- Tester le crash et la corruption, pas seulement le cas nominal.
