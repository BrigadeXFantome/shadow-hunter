# Résumé ADR-0026 — Renommage de marque Projet-Shadow et identifiants runtime `pentx` stables

- **Statut :** Accepté
- **Date :** 2027-01-01
- **ADR complet :** [ADR-0026](../adr/0026-projet-shadow-rename-and-runtime-identifiers.md)

## Décision

Le nom affiché devient **Projet-Shadow** et le slug du dépôt et du dossier local
devient **`projet-shadow`**. Le dépôt Git local s'appelait `pentest-pi` et le
remote GitHub `shadow-hunter` ; ces trois couches ne doivent pas être
remplacées en bloc.

L'espace technique interne reste temporairement stable : `agent/skills/pentx`,
la CLI `pentx` et `scripts/pentx.py`, les variables `PENTX_*` et le répertoire
d'état `.pentx`. Un renommage de marque ne doit changer ni le nom, ni la
sémantique, ni la précédence de ces identifiants. Toute migration future de cet
espace exige un ADR distinct avec alias, double lecture, conservation des
permissions, tests de reprise et rollback.

`~/.pentest-pi` est un chemin obsolète présent dans la documentation et un
script : il ne doit pas être réintroduit comme nouveau défaut ni remplacé
aveuglément par `~/.projet-shadow`. La résolution des chemins et une éventuelle
migration de `.pentx` relèvent d'un lot séparé. De même, renommer
`pentest-pi.jsonc` ou `agentName` exige de vérifier la découverte Pi et la
persistance d'identité ; sinon une compatibilité est conservée.

La bascule GitHub, le renommage du dossier local et les changements
`dev-env` (wrapper, manifeste, état, venv) sont des opérations séparées,
explicitement autorisées et sauvegardées. Un venv doit être reconstruit, pas
déplacé. Les secrets et l'état doivent être conservés avant toute suppression
d'ancien chemin.

Les références historiques `shadow-hunter` restent inchangées. Les attributions
amont `yashas-13`, bannières, licences et provenances tierces ne sont pas
réécrites. Seules les URLs actives de clone/installation sont mises à jour
après le renommage GitHub.

## Conséquences et risques

- **Positif :** état, mandats, jetons, variables et découverte Pi restent
  stables ; les changements sont petits, revus et réversibles ; l'historique et
  les licences sont préservés.
- **Négatif :** deux noms coexistent temporairement (`Projet-Shadow` pour la
  marque, `pentx` pour le runtime) ; un renommage technique ultérieur restera un
  chantier séparé.
- **Risques :** confusion des noms, division de l'état si `.pentx` est renommé
  trop tôt, liens ou attributions cassés. Mitigations : documenter la
  frontière, ne pas migrer `.pentx` sans tests, vérifier les liens et mettre à
  jour uniquement les URLs actives.

## Vérifications de conformité

- Lors du lot de renommage de marque uniquement, `PENTX_*`, `.pentx`,
  `pentx.py` et `agent/skills/pentx` restent inchangés.
- `test_docs_consistency.py` passe ; l'index ADR et ce résumé sont liés ; aucun
  nouveau défaut `~/.pentest-pi` n'apparaît.
- Les tests existants de l'état par défaut et de la CLI restent verts avec
  `.pentx` ; Pi découvre toujours le dossier de compétence.
- Lors des bascules externes ultérieures : `doctor`, recherche de l'état,
  permissions et suite complète passent avant suppression des anciens chemins.
