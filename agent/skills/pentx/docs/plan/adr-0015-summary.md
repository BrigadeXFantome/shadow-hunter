# Résumé ADR-0015 — Rétention, compaction et contrat de configuration

**ADR complet :** [0015-storage-retention-compaction-and-config.md](../adr/0015-storage-retention-compaction-and-config.md)

## Décision

- Un contrat unique `StorageRetentionConfig` (module `scripts/lib/storage_retention.py`,
  D2b) centralise les seuils et politiques ; aucun seuil n'est codé en dur dans
  la logique métier.
- Valeurs par défaut : logs ops `8 MiB` par segment et `4` archives conservées ;
  compaction graphe à `64 MiB` ou sur commande explicite, sans suppression des
  archives ; conservation par défaut sans purge automatique pour l'audit, le
  graphe et les preuves.
- Champs : `ops_log_segment_bytes` (`8 388 608`), `ops_log_keep_archives` (`4`),
  `graph_compact_threshold_bytes` (`67 108 864`), `auto_purge_audit`,
  `auto_purge_graph_archives`, `auto_purge_evidence` (`false`, seules valeurs
  acceptées en D2b).
- Priorité de résolution : `CLI > env > config > défaut`. Chaque couche fournie
  est validée indépendamment ; toute valeur invalide, clé inconnue/dupliquée,
  type incorrect, booléen utilisé comme entier, valeur négative/hors borne ou
  flag de purge automatique à `true` échoue fail-closed sans repli silencieux.
- `pentx storage status` est en lecture seule et affiche les seuils actifs, leur
  valeur normalisée et leur source (`default`, `config`, `env`, `cli`) en texte
  et en JSON ; une configuration invalide sort en erreur sans afficher de
  valeurs par défaut.
- Classification : chaînes d'audit hash-chaînées (jamais éditées, pas de purge
  automatique en D2b), snapshots dérivés, logs ops bornés par rotation, preuves
  content-addressed immuables par défaut, propositions éphémères.
- `mission/retention.jsonl` : nouveau journal d'audit hash-chaîné pour les
  rotations/suppressions ops, compactions/checkpoints, migrations de snapshot
  et suppressions de preuves ; une écriture d'audit impossible bloque
  l'opération.
- Graphe : snapshot SQLite v2 avec `SNAPSHOT_SCHEMA_VERSION = 2` découplé de
  `GRAPH_SCHEMA_VERSION` ; migration v1 → v2 explicite hors ligne, backup
  `graph-snapshot.sqlite3.v1.bak`, aucun auto-migrate en lecture ; compaction
  avec segments scellés et checkpoints hash-chaînés, ordre crash-safe
  snapshot → archive → checkpoint → tail, archives jamais supprimées par la
  compaction.
- Preuves : purge uniquement explicite via `pentx storage prune --confirm`,
  vérification SHA-256, refus par défaut des preuves référencées, downgrade
  `Confirmed` → `Suspected` si suppression explicitement demandée, audit
  intent/result.
- Découpage : **D2a** (cet ADR et la documentation, sans code) est accepté ;
  **D2b-1** (config, snapshot v2/migration, compaction graphe) et **D2b-2**
  (rotation ops, preuves, CLI) restent à implémenter. La rotation segmentée
  générique des autres chaînes d'audit est différée (D2c éventuel).

## Pourquoi

Les journaux et preuves croissaient sans borne (R-11). Supprimer naïvement
casserait la chaîne d'audit et le replay ; coder les seuils en dur empêcherait
les tests à petite échelle, masquerait les valeurs actives et rendrait la
précédence et la validation incohérentes.

## Impact opérateur

- `pentx storage status` rend visibles les seuils actifs et leur provenance ;
  une configuration invalide bloque l'opération au lieu de retomber sur les
  défauts.
- Les logs ops sont bornés par rotation ; la compaction graphe scelle des
  archives et des checkpoints sans les supprimer.
- Toute suppression de preuve reste explicite, confirmée et auditée ; les
  findings confirmés sont dégradés si leur preuve référencée est supprimée.
- D2a n'introduit aucun changement runtime, CLI ou fichier de configuration ;
  D2b ajoutera la migration explicite du snapshot v1 et les commandes
  `pentx storage`.

## Points de vigilance

- Ne jamais activer une purge automatique sur audit, archives graphe ou
  preuves ; `true` doit être rejeté fail-closed.
- Ne pas introduire de littéraux `8 MiB`, `4` ou `64 MiB` dans la logique
  métier : seuls les champs résolus de `StorageRetentionConfig` font foi.
- Vérifier la précédence, les sources affichées et les pannes d'écriture d'audit
  dans les tests de conformité avant de déclarer D2b terminé.
- Préserver les budgets ADR-0012 et ne jamais migrer un snapshot v1
  silencieusement en lecture.
