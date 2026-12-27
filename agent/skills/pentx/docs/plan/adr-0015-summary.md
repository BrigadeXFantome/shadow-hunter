# Résumé ADR-0015 — Rétention, compaction et contrat de configuration

**ADR complet :** [0015-storage-retention-compaction-and-config.md](../adr/0015-storage-retention-compaction-and-config.md)

## Décision

- Un contrat unique `StorageRetentionConfig` (module `scripts/lib/storage_retention.py`,
  D2b-1) centralise les seuils et politiques ; aucun seuil n'est codé en dur dans
  la logique métier.
- Valeurs par défaut : logs ops `8 MiB` par segment et `4` archives conservées ;
  compaction graphe à `64 MiB` ou sur commande explicite, sans suppression des
  archives ; conservation par défaut sans purge automatique pour l'audit, le
  graphe et les preuves.
- Champs : `ops_log_segment_bytes` (`8 388 608`), `ops_log_keep_archives` (`4`),
  `graph_compact_threshold_bytes` (`67 108 864`), `auto_purge_audit`,
  `auto_purge_graph_archives`, `auto_purge_evidence` (`false`, seules valeurs
  acceptées).
- Priorité de résolution : `CLI > env > config > défaut`. Chaque couche fournie
  est validée indépendamment ; toute valeur invalide, clé inconnue/dupliquée,
  type incorrect, booléen utilisé comme entier, valeur négative/hors borne ou
  flag de purge automatique à `true` échoue fail-closed sans repli silencieux.
- `pentx storage status` est en lecture seule et affiche les seuils actifs,
  leur valeur normalisée et leur source (`default`, `config`, `env`, `cli`) en
  texte et en JSON ; une configuration invalide sort en erreur sans afficher de
  valeurs par défaut.
- Classification : chaînes d'audit hash-chaînées (jamais éditées, pas de purge
  automatique), snapshots dérivés, logs ops bornés par rotation, preuves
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
  vérification SHA-256, refus par défaut des preuves référencées (sauf
  `--include-referenced`), downgrade `Confirmed` → `Suspected` avant suppression
  explicitement demandée, audit intent/result ; nettoyage des propositions
  expirées non consommées.
- Découpage : **D2a** (cet ADR et la documentation, sans code) est `done` et
  fusionné via PR #69 (`7746dad`) ; **D2b-1** (config, snapshot v2/migration,
  compaction graphe) est `done` et fusionné via PR #70 (`3e5eba3`, squash de
  `d14a901` + `954eb4c`) ; **D2b-2** (rotation ops, preuves, CLI `pentx
  storage`) est `done` et fusionné via PR #71 (`4136d0a`, squash de `0e72d13` +
  `1b400a3`). D2 est terminé ; la rotation segmentée générique des autres
  chaînes d'audit est différée (D2c éventuel).

## État d'implémentation

- D2b-1 (`done`, PR #70 `3e5eba3`) : `StorageRetentionConfig` avec précédence
  `CLI > env > config > défaut`, validation fail-closed, rejet des variables
  d'environnement inconnues et permissions `0600`/`0700` ; ledger hash-chaîné
  `mission/retention.jsonl` avec verrou `fcntl` et écriture atomique ; snapshot
  SQLite v2 avec lecture v1 sans auto-migration, migration explicite et backup
  `.v1.bak` ; compaction graphe par seuil ou explicite avec archives immuables,
  checkpoints et reprise fail-closed.
- Validation D2b-1 : 1263 tests OK, couverture globale 87,8 %, `ruff`/`mypy`/
  `bandit -lll`/`compileall` et `git diff --check` OK, benchmarks graphe et
  planner pass, CI PR #70 7/7 verte.
- D2b-2 (`done`, PR #71 `4136d0a`) : rotation des logs ops
  `mission/trace.jsonl` et `output/gate-audit.jsonl` aux frontières
  d'enregistrement complet en archives `<stem>.segment-<seq:06d>.jsonl`
  vérifiées SHA-256 et auditées (`ops_rotation`), lecteurs agrégés avec échec
  fermé, purge explicite des preuves avec `--confirm` et audit, nettoyage des
  propositions expirées non consommées, commandes `pentx storage status`,
  `compact` et `prune`, tests de conformité. Validation à la fusion : 1280 tests
  OK, couverture globale 87,6 % (sûreté 93,4 %), `compileall`/`pyflakes` ciblé/
  `test_docs_consistency`/`git diff --check` OK, CI PR #71 7/7 verte
  (quality/mypy, CodeQL, analyze, Python 3.11–3.14) ; benchmark planner OK,
  benchmark graphe à reconfirmer sur appareil au repos (échec p95 load+plan
  sous throttling, reproduit sur `3e5eba3`) ; append actif sans fsync par
  enregistrement, archives/ledger fsyncés ; `ruff` indisponible et `mypy` en
  erreur d'environnement lors de la validation locale, mais la CI quality/mypy
  a validé les correctifs `1b400a3`.

## Pourquoi

Les journaux et preuves croissaient sans borne (R-11). Supprimer naïvement
casserait la chaîne d'audit et le replay ; coder les seuils en dur empêcherait
les tests à petite échelle, masquerait les valeurs actives et rendrait la
précédence et la validation incohérentes.

## Impact opérateur

- `pentx storage status` rend visibles les seuils actifs et leur provenance ;
  une configuration invalide bloque l'opération au lieu de retomber sur les
  défauts.
- Les logs ops sont bornés par rotation ; la compaction graphe de D2b-1 scelle
  des archives et des checkpoints sans les supprimer.
- Toute suppression de preuve reste explicite, confirmée et auditée ; les
  findings confirmés sont dégradés si leur preuve référencée est supprimée.
- D2a n'a introduit aucun changement runtime, CLI ou fichier de configuration ;
  D2b-1 ajoute la configuration runtime, le ledger d'audit, la migration
  explicite du snapshot v1 et la compaction graphe ; D2b-2 ajoute rotation ops,
  purge des preuves et CLI `pentx storage`.

## Points de vigilance

- Ne jamais activer une purge automatique sur audit, archives graphe ou
  preuves ; `true` doit être rejeté fail-closed.
- Ne pas introduire de littéraux `8 MiB`, `4` ou `64 MiB` dans la logique
  métier : seuls les champs résolus de `StorageRetentionConfig` font foi.
- Vérifier la précédence, les sources affichées et les pannes d'écriture d'audit
  dans les tests de conformité ; D2b-2 est fusionné via PR #71 (`4136d0a`).
- Préserver les budgets ADR-0012 et ne jamais migrer un snapshot v1
  silencieusement en lecture.
