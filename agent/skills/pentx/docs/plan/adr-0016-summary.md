# Résumé ADR-0016 — Intégrité d'écriture des preuves et rafraîchissement idempotent des PoC

**ADR complet :** [0016-evidence-artifact-write-integrity-and-poc-refresh.md](../adr/0016-evidence-artifact-write-integrity-and-poc-refresh.md)

## Décision

- `FindingsStore._store_artifact()` recalcule le SHA-256 des octets avant toute
  création de répertoire ou écriture et vérifie chaque hash déclaré non vide
  (`artifact_sha256`, `sha256`, `hash`, normalisé avec préfixe `sha256:` et
  casse hexadécimale acceptés). Un hash malformé ou divergent lève
  `EvidenceArtifactError` sans mutation.
- Après écriture atomique et suppression de `raw_output`, l'artefact stocké
  porte les alias canoniques `artifact_sha256 = sha256:<digest>`,
  `sha256 = <digest>` et `artifact_path = evidence/<digest>.txt`. Les artefacts
  legacy à clé `hash` restent lisibles et validés par les mêmes règles.
- Le chemin public d'ingestion (`FindingsStore.add()`) conserve son contrat
  fail-closed : un artefact invalide, manquant ou dont le hash diverge ne peut
  pas rester `Confirmed` ; le finding passe `Suspected` avec
  `status_reason = artifact_invalid`, sans écriture de preuve ni réparation
  silencieuse du hash déclaré.
- `set_poc()` compare le digest réel du contenu stocké au digest du contenu
  canonique rafraîchi (après troncature par défaut à 8192 caractères et
  redaction) et compare les métadonnées non dérivées en ignorant hash, chemins,
  contenu brut et timestamps :
  - contenu et métadonnées identiques avec artefact valide : artefact,
    `timestamp` et `captured_at` conservés, aucun fichier de preuve réécrit,
    aucun `_save()` si aucun champ ne change ;
  - contenu identique mais métadonnées différentes : timestamps existants
    conservés (y compris leur absence), métadonnées canoniques mises à jour ;
  - contenu différent : un seul horodatage UTC courant est généré et affecté à
    `timestamp` et `captured_at`, les autres clés de timestamp obsolètes sont
    retirées, le nouvel artefact content-addressed est écrit sans supprimer les
    anciens fichiers ;
  - un candidat invalide rétrograde en `Suspected` (`artifact_invalid`) ; un
    artefact existant invalide ou absent n'est jamais considéré identique.
- Aucun champ de chaînage ou de compaction (`previous_digest`,
  `previous_sha256`, `chain`, `chain_truncated`, `pruned_count`) n'est ajouté ;
  `SCHEMA_VERSION` reste `2` et `engagement_mode` n'est pas requis dans les
  artefacts.
- `make_evidence_artifact()` applique la redaction centralisée au contenu brut,
  à `command` (chaîne ou éléments de liste/tuple) et à `target` avant hash et
  persistance ; `redaction.patterns` est l'union triée et dédupliquée des motifs
  appliqués, y compris les motifs supplémentaires configurés.
- Un marqueur `redaction.applied = false` existant est strictement préservé et
  n'est jamais promu à `true` ; les rapports/exports continuent d'échouer fermé
  (`ReportRedactionError`) si la redaction n'est pas vérifiée.

## Pourquoi

Le stockage pouvait persister des octets sous un hash déclaré divergent, et
`set_poc()` réécrivait systématiquement la preuve et ses timestamps même à
l'identique. Les métadonnées de redaction ne couvraient pas les motifs trouvés
dans `command` et `target`. Ces défauts affaiblissaient l'intégrité et la
reproductibilité sans nécessiter de changement de schéma ou de politique de
rétention.

## Impact opérateur

- Un hash déclaré incorrect échoue désormais explicitement à l'écriture directe
  ou provoque le downgrade `Suspected` attendu à l'ingestion.
- Les vérifications PoC inchangées ne modifient plus les preuves ni leurs
  horodatages ; un vrai changement de contenu produit un nouvel artefact
  horodaté en UTC.
- Les preuves legacy et les findings schéma v2 restent compatibles ; aucune
  migration n'est requise.

## Points de vigilance

- Ne jamais réparer silencieusement un hash déclaré divergent ni promouvoir un
  artefact invalide en `Confirmed`.
- Ne jamais transformer `redaction.applied = false` en `true`.
- Comparer l'égalité sur le digest du contenu stocké (après troncature), pas sur
  les chaînes PoC brutes.
- Couvrir ces règles dans `test_evidence_integrity.py` et
  `test_lot0_contracts.py`, et exécuter `test_docs_consistency.py`.
