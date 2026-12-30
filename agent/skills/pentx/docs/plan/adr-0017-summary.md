# Résumé ADR-0017 — Schéma de findings v3, propagation du mode d'engagement et journal d'audit des preuves

**ADR complet :** [0017-findings-schema-v3-engagement-mode-and-evidence-audit.md](../adr/0017-findings-schema-v3-engagement-mode-and-evidence-audit.md)

## Décision

- Le schéma des findings passe en version 3 : `SCHEMA_VERSION = 3`,
  `LEGACY_SCHEMA_VERSION = 2`, `SUPPORTED_SCHEMA_VERSIONS = (1, 2, 3)` et
  `ENGAGEMENT_MODES = ("client", "lab", "ctf")`.
- Les nouvelles écritures avec un mode utilisent `schema_version: 3` et
  portent un mode normalisé (`client`, `lab` ou `ctf`) sur le finding et sur
  l'artefact de preuve. Un mode manquant en v3, invalide ou divergent entre
  finding, artefact, argument ou contexte lève `EngagementModeError` ; aucun
  choix silencieux n'est effectué.
- Les findings et artefacts v1/v2 restent lisibles. Un enregistrement v2 sans
  mode reste valide et peut rester `Confirmed` ; la migration n'invente ni ne
  complète aucun mode. Un mode explicite sur une nouvelle écriture ou fusion
  promeut le résultat en v3 et le propage à l'artefact.
- Toute version de schéma supérieure à 3 échoue en mode fail-closed, y compris
  les booléens, non-entiers et valeurs `< 1`, dans la validation, la
  migration, la vérification d'artefact, la fusion et le chargement du store.
- `merge_findings()` propage un mode unique, rejette deux modes distincts
  (`engagement_mode conflict`), conserve le signal statut/sévérité le plus
  fort et reste en v2 quand aucun côté n'a de mode. Les fusions de répertoires
  appliquent les mêmes règles sans réécrire les sources.
- `run_context.py`, `action_executor.py`, `technique_actions.py` et
  `phase_exploit.py` propagent le mode validé du contexte ; un contexte
  invalide est refusé au lieu de devenir un mode valide par accident.
- Les artefacts n'acceptent aucun champ de chaînage ou de compaction
  (`previous_digest`, `previous_sha256`, `previous_hash`, `chain`,
  `chain_truncated`, `chain_hash`, `chain_index`, `pruned_count`).
- Le store écrit le cycle de vie des preuves dans `evidence_audit.jsonl` avec
  `audit_journal.SCHEMA_VERSION = 1`, `AUDIT_FILENAME = "evidence_audit.jsonl"`
  et `GENESIS_HASH = "0" * 64`. Chaque enregistrement JSONL canonique contient
  `schema_version`, `seq`, `event_type`, `timestamp`, `artifact_id`,
  `artifact_hash`, `artifact_sha256`, `engagement_mode`, `result`, `details`,
  `prev_hash` et `hash`.
- Le journal est append-only, hash-chaîné, verrouillé pour les écritures
  concurrentes, privé (`0600`/`0700`) et fsyncé avant de confirmer une
  mutation. Toute altération, suppression, réorganisation, troncature, trou de
  séquence, JSON invalide ou hash incorrect fait échouer la vérification et
  bloque les écritures et purges du store.
- Les événements sont `artifact_stored`, `artifact_refreshed`,
  `artifact_prune_intent`, `artifact_pruned`, `proposal_prune_intent` et
  `proposal_pruned`. Le journal refuse le contenu brut, les payloads PoC, les
  headers, cookies, tokens, mots de passe, secrets et sorties brutes ; profondeur,
  nombre d'éléments et longueur des chaînes sont bornés.
- Les opérations en lecture seule (`verify_evidence_audit()`,
  `verify_audit_chain()`, inventaire et initialisation du store) ne créent ni
  `evidence_audit.jsonl` ni `retention.jsonl`. `mission/retention.jsonl`
  conserve son rôle de ledger de rétention (ADR-0015) ; le journal des preuves
  est un ledger complémentaire dédié.

## Pourquoi

Les findings et preuves ne portaient aucun mode d'engagement exploitable, ce
qui permettait de fusionner des contextes `client`, `lab` et `ctf` sans
détection. Par ailleurs, les écritures, rafraîchissements et purges de preuves
n'avaient pas de journal dédié chaîné et vérifiable. Le lot 3 ajoute une
provenance explicite, un refus fail-closed des conflits et des schémas futurs,
une compatibilité legacy sans invention de mode et une piste d'audit
infalsifiable sans contenu sensible.

## Impact opérateur

- Les nouveaux enregistrements de preuve indiquent `schema_version: 3` et le
  mode d'engagement lorsqu'il est fourni ; les fichiers v2 existants restent
  valides et inchangés jusqu'à réécriture explicite.
- `evidence_audit.jsonl` n'apparaît qu'après une opération mutante sur les
  preuves ; les vérifications et lectures restent sans effet de bord.
- Un mode incohérent ou un journal corrompu empêche l'écriture ou la
  suppression au lieu de poursuivre avec une preuve non fiable.

## Points de vigilance

- Ne jamais inventer de mode pour un finding v2 legacy ni le promouvoir
  silencieusement en v3.
- Ne jamais résoudre un conflit de mode par priorité implicite : rejeter.
- Ne jamais journaliser `raw_output`, payload, en-tête, cookie, token ou secret.
- Ne jamais poursuivre une mutation si l'ajout ou la vérification d'audit
  échoue.
- Couvrir ces règles avec `test_findings_schema.py`,
  `test_engagement_mode_propagation.py`, `test_common_store.py`,
  `test_audit_journal.py` et `test_docs_consistency.py`.
