# Résumé ADR-0010 — Intégrité des preuves et reporting

**ADR complet :** [0010-evidence-integrity-and-reporting.md](../adr/0010-evidence-integrity-and-reporting.md)

## Décision

- `Confirmed` exige un artefact rejouable : sortie/échange, hash SHA-256, outil
  et version, commande, cible, timestamp, mission/action ID.
- Statuts explicites : `Executed`, `Compensated`, `Simulated`, `Suspended`,
  `Denied`, `Suspected`, `Confirmed`.
- Les placeholders/démos ne peuvent pas produire `Confirmed`.
- Redaction centralisée avant persistance et rendu.
- Échappement HTML de tout contenu dynamique.
- Le résumé exécutif distingue les statuts et les données non quantifiées.

## Pourquoi

Des fonctions d'exploitation factices et un rapport qui peut surestimer une
preuve rendent l'autonomie dangereuse et non défendable. L'opérateur doit voir ce
qui a réellement été exécuté.

## Impact opérateur

- Un finding sans preuve reste `Suspected`.
- Une simulation est clairement indiquée.
- Les secrets sont absents des rapports ; l'artefact brut reste local et
  restreint.

## Points de vigilance

- Un hash altéré invalide le finding.
- La redaction doit être testée avec des patterns connus.
- Aucune interpolation de sortie brute dans le HTML.
