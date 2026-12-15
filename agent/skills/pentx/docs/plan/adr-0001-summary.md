# Résumé ADR-0001 — Mandat et enveloppe d'autorisation

**ADR complet :** [0001-mandate-and-authorization.md](../adr/0001-mandate-and-authorization.md)

## Décision

- Chaque mission possède un **mandat signé HMAC-SHA256** (JSON canonique, clé
  locale `0600`), vérifié à chaque gate.
- Le mandat borne le scope, les tiers, le budget, l'expiration, le nonce et la
  version de politique.
- Les approbations vivent dans un **ledger versionné et hash-chaîné**, à usage
  unique, avec TTL et révocation.
- `plan_hash` sert à l'audit, pas à autoriser une action.

## Pourquoi

Une approbation de plan ne peut pas autoriser un flux d'actions illimité,
rejouable et hors scope. Le mandat rend l'autorisation vérifiable localement,
sans dépendre d'un service externe.

## Impact opérateur

- Il faut créer et sauvegarder une clé et un mandat (`pentx mandate init`).
- Les actions hors mandat sont refusées, même après approbation du plan.
- Le dashboard affiche l'état du mandat et les approbations en attente.

## Points de vigilance

- Perte de clé = mission bloquée ; pas de régénération silencieuse.
- Le chemin legacy `--approve-plan` doit être supprimé à la porte S1.
- Les tests doivent couvrir expiry, rejeu, altération et policy hash.
