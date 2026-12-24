# Critères d'acceptation

## État d'avancement (2026-12-24)

- Phase 0 et Sprints S0 à S4b : terminés et fusionnés dans
  `feat/pentx-autonomy`. S0 (PR #20, `a1df4e7`, tag `pentx-autonomy-s0`) et S3
  (PR #40, `d08bfbd`, tag `pentx-autonomy-s3`) sont promus dans `main` ; S1
  (PR #26) et S2 (PR #27–#32) sont inclus dans la promotion S3. S4a a été
  clôturé via PR #47 (`1816fba`) ; S4b via PR #48 à #52 (`7f0b983`).
- Sprint 5 (tâches) : `done` ; S5-1 est `done` et fusionné via PR #54 (`15c7347`) ;
  S5-2 est `done` et fusionné via PR #55 (`f2bb154`) ; S5-3 est `done` et
  fusionné via PR #56 (`c351543`) ; S5-4 est `done` et fusionné via PR #57
  (`ba21b61`) ; S5-5 est `done` et fusionné dans `feat/s5-business-ux` via
  PR [#58](https://github.com/BrigadeXFantome/shadow-hunter/pull/58) (`eacdaf8`).
  Seule la porte S5 promeut le programme vers `main` avec le tag
  `pentx-autonomy-s5` ; revue sécurité, démo contrôlée et promotion restent à
  faire ; S4a et S4b ne sont pas des portes `main`.

## Definition of Done d'une tâche

- [ ] L'ADR et le design document liés sont respectés.
- [ ] Les tests de conformité de l'ADR existent et passent.
- [ ] Les tests existants contraires sont réécrits avec référence ADR.
- [ ] Aucun secret ni donnée sensible dans le code, les logs, le graphe, le
      journal ou le rapport.
- [ ] Les erreurs sont explicites et fail-closed.
- [ ] La performance est mesurée si le chemin critique change.
- [ ] `status.md` et le backlog sont à jour.
- [ ] La PR contient résumé, risque, rollback et checklist.
- [ ] CI verte sur Python 3.11–3.14.
- [ ] Revue sécurité effectuée pour les modules critiques.

## Invariants de sûreté

| Invariant | Test obligatoire |
|---|---|
| Aucune action active hors scope | Cible hors root refusée ; CNAME/CDN/IPv6/IDN |
| Aucun Tier 3 sans deux signaux ou fenêtre signée | Un signal → refus ; deux signaux → label |
| Aucun `Confirmed` sans artefact rejouable | Finding sans artefact → `Suspected` |
| Aucune mutation d'approbation sans auth | Requête sans token → 401 |
| Aucun secret dans les sorties | Patterns de secrets absents |
| Aucune continuation après `Integrity-Error` | Corruption WAL/ledger → arrêt |
| Aucun élargissement de scope silencieux | Événement opérateur requis |
| Aucun contournement du budget en mode dégradé | Fallback greedy avec contrôles |

## Performance

- Graph load + plan, 10k/50k : CI p95 < 750 ms ; Termux p95 < 1 000 ms.
- Gate sans réseau : p95 < 20 ms.
- Décision planner : p95 < 100 ms.
- Fallback `degraded` loggé et visible ; aucun bypass de sûreté.
- Caches bornés et invalidés par policy/scope/graph version.

## Sécurité et qualité

- `ruff`, typecheck, `bandit`, `pip-audit` verts.
- Couverture globale ≥ 85 % ; modules de sûreté ≥ 90 %.
- Tests hermétiques, sans réseau ni outils hôte.
- Tests de concurrence pour budget/ledger/WAL.
- Tests de corruption et de replay.
- Tests d'injection shell/HTML.
- Tests d'accessibilité du dashboard (texte + couleur).

## Documentation

- ADR accepté pour toute décision de sécurité/architecture/dépendance.
- Design document pour chaque nouveau module.
- Résumé FR pour chaque ADR.
- `status.md` mis à jour à chaque sprint.
- Liens relatifs valides.
- README/SKILL conformes au runtime réel.

## Revue et merge

- PR de tâche → branche de sprint → branche programme. Les PR de tâche S1/S2
  sont intégrées puis incluses dans la promotion S3 ; S4a et S4b restent dans le
  programme sans porte `main`.
- PR programme → `main` uniquement aux portes S0, S3, S5. S0 (PR #20) et S3
  (PR #40) sont fusionnées ; seule S5 reste à ouvrir.
- CI verte, pas de force-push, squash merge.
- Revue sécurité explicite pour `mandate`, `scope_resolver`, `risk_gate`,
  `destruction_policy`, `action_journal`, `approval_api`.
- Tag de jalon : `pentx-autonomy-s0`, `pentx-autonomy-s3` (créés),
  `pentx-autonomy-s5` (seule prochaine porte).

## Critères de sortie par jalon

### S0

**État : atteint (2026-12-16).** Porte programme PR #19 (`4149c25`), promotion
dans `main` PR #20 (`a1df4e7`), tag `pentx-autonomy-s0`.

- S0-1 à S0-8 et S0-T terminés.
- Anciens tests de doctrine réécrits.
- Aucune nouvelle autonomie activée.
- Baseline performance enregistrée.
- Merge `main` + tag.

### S3

**État : atteint (2026-12-21).** Clôture PR #39 (`399d35e`), durcissement CodeQL
PR #41 (`83dae0e`, 818 tests verts), synchronisation PR #42 (`88cacd0`), promotion
dans `main` PR #40 (`d08bfbd`), tag `pentx-autonomy-s3`.

- Profils de destruction autoritaires et versionnés : toute action inconnue est
  refusée par défaut et le tier d'autorisation ne peut pas être abaissé.
- Fenêtres signées bornées à cible/thème/action/période/nonce, à usage unique,
  avec rejeu, corruption et concurrence refusés.
- Tier 3 impossible sans deux signaux ephemeral ou fenêtre signée valide ;
  succès ephemeral labellisé `Auto-Approved-Ephemeral`.
- Tier 2/3 réversible sans plan de compensation refusé ; échec de compensation
  en `Compensation-Failed`, notifié, journalisé et bloquant pour la branche.
- `DestructiveBatchRequest` explicite, limité en taille, sans mélange de thèmes
  ou cibles hors autorisation ; suspension locale de la branche concernée.
- Les autres branches continuent ; la reprise exige une nouvelle évaluation du
  gate.
- Simulation n'invoque aucun outil destructif.
- Tests de conformité ADR-0004, couverture des nouveaux modules de sûreté ≥ 90 %,
  revue sécurité et CI verte.
- Merge `main` + tag `pentx-autonomy-s3`.

### S4a

**État : atteint côté programme (2026-12-23) ; aucune porte `main`.** S4a-1 à
S4a-5 fusionnés dans `feat/pentx-autonomy` via PR #44 à #47 (S4a-5 `1816fba`).
Critères complets dans
[`sprint-4a-asset-graph.md`](sprint-4a-asset-graph.md).

- Replay déterministe et snapshot valide.
- Corruption → arrêt de mutation et mode lecture seule/simulation.
- Corrélation multi-niveaux fonctionnelle sur un scénario de test.
- Confiance explicable et contradictoire.
- Benchmark 10k/50k dans les seuils CI/Termux ou fallback `degraded` loggé.
- Aucun secret dans le graphe.

### S4b

**État : atteint côté programme (2026-12-23) ; aucune porte `main`.** S4b-1 à
S4b-5 fusionnés dans `feat/pentx-autonomy` via PR #48 à #52 (S4b-5 `7f0b983`).
Critères complets dans
[`sprint-4b-dynamic-cost-planner.md`](sprint-4b-dynamic-cost-planner.md).

- Même graphe/policy/budget → même plan.
- Valeur égale → action la moins risquée.
- Résistance élevée → action plus discrète.
- Confiance insuffisante → action de désambiguïsation, pas d'action à fort
  impact.
- Outil absent → action retirée du set faisable.
- Fallback visible et sûr.

### S5

**État : tâches `done` ; porte de promotion S5 restante (revue sécurité, démo
contrôlée, promotion/tag).** S5-1 fusionné via PR #54 (`15c7347`), S5-2 via
PR #55 (`f2bb154`), S5-3 via PR #56 (`c351543`), S5-4 via PR #57 (`ba21b61`) et
S5-5 via PR [#58](https://github.com/BrigadeXFantome/shadow-hunter/pull/58) (`eacdaf8`).
Dépend de S3, S4a et S4b ; seule prochaine porte programme → `main` avec le tag
`pentx-autonomy-s5`.
Critères complets dans
[`sprint-5-business-ux.md`](sprint-5-business-ux.md).

- Impact business labellisé.
- Dashboard et résumé exécutif.
- README/SKILL honnêtes.
- Merge `main` + tag `pentx-autonomy-s5`.
