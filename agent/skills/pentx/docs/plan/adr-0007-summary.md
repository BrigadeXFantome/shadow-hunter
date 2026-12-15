# Résumé ADR-0007 — Modèle de confiance

**ADR complet :** [0007-confidence-model.md](../adr/0007-confidence-model.md)

## Décision

- Confiance dans `[0, 1]`, avec provenance et signaux.
- Combinaison noisy-OR des sources indépendantes, pondérée par la confiance de
  la source.
- Décroissance de fraîcheur déterministe et versionnée.
- Pénalité explicite en cas de conflit entre sources.
- `min_confidence` par action : `SCAN_PORT` 0.3, `HTTP_PROBE` 0.3,
  `EXPLOIT_SQLI` 0.8, `EXPLOIT_RCE` 0.9, `PERSISTENCE` 0.9.
- Sous le seuil : action de désambiguïsation ou suspension, jamais forcer.

## Pourquoi

Les scores ad hoc produisent des faux positifs, des faits périmés et des
décisions dangereuses. La confiance doit être explicable et conservatrice.

## Impact opérateur

- Le dashboard montre confiance, fraîcheur et conflits.
- Une action à fort impact peut être refusée faute de corroboration.
- Les preuves dupliquées n'augmentent pas la confiance.

## Points de vigilance

- Les sources corrélées ne sont pas indépendantes.
- La décroissance doit rester configurable et versionnée.
- La confiance n'est pas une probabilité d'impact business.
