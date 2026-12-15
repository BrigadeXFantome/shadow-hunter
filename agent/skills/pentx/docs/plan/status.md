# Statut du programme

Dernière mise à jour : 2026-12-15

## Phase courante

**Phase 0 — Documentation bootstrap.**

- Branche programme : `feat/pentx-autonomy` (créée depuis `main`).
- Branche docs : `docs/pentx-autonomy-bootstrap`.
- Documentation : rédigée et validée localement (liens et schémas JSON).
- Runtime : inchangé ; aucune fonction d'autonomie activée.
- `main` : baseline stable, non modifiée.
- Sprint 0 : prêt à démarrer après merge de la Phase 0.

## Décisions prises

| Date | Décision | Référence |
|---|---|---|
| 2026-12-15 | Doctrine Mandat + Risk Budget + Delta | ADR-0001, ADR-0003, ADR-0005 |
| 2026-12-15 | Co-Pilot par défaut, Auto-Pilot opt-in | ADR-0009 |
| 2026-12-15 | Scope fail-closed, CNAME/CDN vhost, deux signaux ephemeral | ADR-0002 |
| 2026-12-15 | Tiers 0–3, fenêtres signées, compensation, suspension de branche | ADR-0004 |
| 2026-12-15 | AssetGraph custom + event sourcing + SQLite | ADR-0005 |
| 2026-12-15 | Coût dynamique, goal selectors, alternatives | ADR-0006 |
| 2026-12-15 | Confiance noisy-OR + fraîcheur + conflits | ADR-0007 |
| 2026-12-15 | Impact business hybride, labels et fourchettes | ADR-0008 |
| 2026-12-15 | Preuves rejouables, statuts explicites, redaction | ADR-0010 |
| 2026-12-15 | WAL hash-chain, snapshots, recovery | ADR-0011 |
| 2026-12-15 | Performance CI/Termux et fallback dégradé | ADR-0012 |
| 2026-12-15 | Branche programme + branches sprint + portes S0/S3/S5 | Plan |
| 2026-12-15 | Docs sous `agent/skills/pentx/docs/`, méta-docs racine | Plan |
| 2026-12-15 | ADR/design EN, plan/résumés FR, méta-docs racine EN | Plan |

## Blocages

- **GitHub CLI non authentifié** : `gh auth status` indique « not logged in ».
  Le push SSH peut fonctionner si la clé est configurée ; sinon, l'ouverture de
  la PR devra être faite après `gh auth login` ou via l'URL de comparaison.
- Aucun blocage technique sur la rédaction ou le code.

## Prochaines actions

1. Valider les liens, les schémas JSON et l'absence de contradictions.
2. Commiter la Phase 0 en commits logiques.
3. Pousser `feat/pentx-autonomy` et `docs/pentx-autonomy-bootstrap`.
4. Ouvrir la PR docs → `feat/pentx-autonomy`.
5. Après merge : créer `feat/s0-fondations`.
6. Exécuter S0-7 (CI), puis S0-1, S0-4, S0-2, S0-3, S0-5, S0-6, S0-8.
7. Mettre à jour ce fichier à chaque fin de tâche.

## Journal

| Date | Événement |
|---|---|
| 2026-12-15 | Création des branches programme et docs |
| 2026-12-15 | Rédaction VISION, GLOSSARY, 12 ADR, plan, design, dev, ops |
| 2026-12-15 | Alignement AGENTS/README/SKILL et trigger CI |
| 2026-12-15 | Validation locale des liens et des schémas JSON |
