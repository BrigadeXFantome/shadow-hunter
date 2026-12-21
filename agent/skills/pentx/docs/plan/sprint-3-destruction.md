# Sprint 3 — Tiers de destruction et suspension de branche

**Branche d'intégration :** `feat/s3-destruction` depuis `feat/pentx-autonomy`
(`105a67c`)
**Statut :** terminé, clôturé le 2026-12-21 et promu dans `main` via la PR
[#40](https://github.com/BrigadeXFantome/shadow-hunter/pull/40) (`d08bfbd`, tag
`pentx-autonomy-s3`) — S3-1 à S3-5 fusionnés dans `feat/s3-destruction` (S3-5
via PR #38, `de08f9b`), clôture via PR
[#39](https://github.com/BrigadeXFantome/shadow-hunter/pull/39) (`399d35e`) dans
`feat/pentx-autonomy`, durcissement CodeQL via PR
[#41](https://github.com/BrigadeXFantome/shadow-hunter/pull/41) (`83dae0e`,
818 tests verts), synchronisation `main` via PR
[#42](https://github.com/BrigadeXFantome/shadow-hunter/pull/42) (`88cacd0`, arbre
inchangé) ; revue sécurité, démo contrôlée et 818 tests verts
**Effort :** 7–9 j-h (6–8 j-h nominal + 1 j-h de revue sécurité)
**Objectif :** rendre les actions destructives exceptionnelles, bornées,
explicites et compensées, et suspendre uniquement la branche concernée.

## 1. Point de départ

Sprint 3 ne part pas d'une page blanche. Les briques suivantes sont déjà
fusionnées et doivent être réutilisées, pas dupliquées :

| Brique existante | Usage pour S3 |
|---|---|
| `scope_resolver.py` + `ephemeral_attestation.py` (S1-3/S1-4) | Signal ephemeral, liaison au nonce, TTL, label `Auto-Approved-Ephemeral` |
| `mandate.py` (S1-1/S1-5) | `tier_limits.max_tier`, `tier_limits.destructive_window`, clé HMAC, amendements |
| `risk_gate.py` | Refus hard-deny, vérification du tier maximal, gate Tier 3 ephemeral, audit |
| `risk_budget.py` (S2-1) | Limite `destructive_potential`, réservations et règlements |
| `circuit_breaker.py` (S2-4) | Suspension/reprise par branche, persistance `0600`, états et audit |
| `action_executor.py` | Exécution, `dry_run`, statuts `Simulated`/`Executed`, journal |
| `action_journal.py` | Trace avant/après, règlement, preuve d'audit |

Manques à combler : profil de destruction autoritaire, fenêtres signées
opérationnelles, batch destructif, compensation vérifiée, taxonomie de
suspension autre que budget/bruit, CLI opérateur et statuts de rapport.

## 2. Décisions de conception à verrouiller

1. **Deux notions de tier distinctes.**
   - `authorization_tier` (0–3) : défini par le profil de destruction, il
     autorise ou refuse l'action selon ADR-0004.
   - `risk_tier` (Low à Catastrophic) : calcul dynamique du moteur de risque,
     il continue d'influencer le profil d'exécution.
   Le gate utilise le plus contraignant des deux, mais le tier d'autorisation
   ne peut jamais être abaissé par le score dynamique.
2. **Default-deny.** Une action sans profil de destruction valide est refusée.
   Aucun fallback implicite vers Tier 0/1.
3. **Le profil ne peut pas adoucir l'existant.** La migration initiale doit
   reproduire ou durcir le mapping actuel `impact_for_action` ; elle ne doit
   jamais transformer une action Tier 3 en Tier 2.
4. **Fenêtre signée = autorisation distincte.** Elle est signée avec la clé du
   mandat, liée au nonce, à la politique et à un ensemble cible/thème/actions,
   à usage unique et à durée bornée. Un plan approuvé ou un override ne la
   remplace pas.
5. **Pas de nouvel outil destructif dans ce sprint.** Les tests utilisent des
   adaptateurs factices et le mode simulation. Aucun payload réel de
   destruction n'est ajouté au runtime.
6. **Une seule machine d'état de branche.** S3 étend le circuit breaker S2-4
   avec des raisons de suspension supplémentaires ; il ne crée pas un second
   état parallèle dans `mission.py`.
7. **Statuts explicites.** Le rapport et le journal distinguent `Executed`,
   `Compensated`, `Simulated`, `Suspended`, `Denied` et
   `Compensation-Failed`.

## 3. Découpage détaillé

### S3-1 — Profil de destruction autoritaire

**But :** disposer d'une source unique pour le tier, la réversibilité, le blast
radius et l'exigence de compensation.

**Fichiers proposés :**

- `scripts/lib/destruction_policy.py` ;
- `config/destruction_policy.json` (versionné) ;
- extension de `action_registry.py`/`technique_card.py` pour exposer le profil
  sans casser les cartes existantes ;
- intégration `risk_gate.py`, `execution_policy.py`, `planner.py`.

**Modèle proposé :**

```text
ActionProfile:
  action_id, version, authorization_tier (0..3)
  reversible, destructive, blast_radius
  compensation_required, compensation_available
  allowed_themes, notes
```

**Règles :**

- validation stricte du JSON (version, champs inconnus, tier 0–3, cohérence
  `destructive`/tier) ;
- mapping de migration pour toutes les actions existantes ;
- action inconnue ou profil corrompu → refus fail-closed ;
- `authorization_tier` utilisé par le gate pour `max_tier`, le chemin Tier 3 et
  la sélection du profil d'exécution ;
- le tier dynamique du moteur de risque reste séparé et ne peut que durcir.

**Tests :** classification 0–3, unknown action refusée, profil corrompu,
migration sans régression, cohérence avec `max_tier`, non-régression planner.

### S3-2 — Fenêtres signées

**But :** permettre à l'opérateur d'autoriser un périmètre destructif borné
sans transformer une approbation de plan en autorisation générale.

**Fichiers proposés :**

- `scripts/lib/destructive_window.py` ;
- `config/destruction_policy.json` pour les limites de fenêtre ;
- `scripts/lib/mandate.py` pour le schéma `tier_limits.destructive_window` ;
- `scripts/pentx.py` et `scripts/lib/approval_cli.py` pour les commandes
  opérateur ;
- intégration `risk_gate.py`.

**Schéma de fenêtre proposé :**

```json
{
  "schema_version": 1,
  "window_id": "win_...",
  "mandate_id": "mnd_...",
  "mandate_nonce": "...",
  "policy_version": "0.1.0",
  "policy_hash": "sha256:...",
  "theme": "authorized-lab-validation",
  "targets": ["lab.example.test"],
  "actions": ["DATA_DESTRUCTION"],
  "tier": 3,
  "not_before": "2026-12-19T10:00:00Z",
  "expires_at": "2026-12-19T10:15:00Z",
  "use_limit": 1,
  "signature": "hmac-sha256:..."
}
```

**Règles :**

- JSON canonique et séparation de domaine explicite
  (`pentx.destructive-window.v1`) pour éviter la réutilisation d'une signature
  de mandat ou d'approbation ;
- signature HMAC-SHA256 avec la clé de mandat, chargée `0600` ; signature brute
  jamais journalisée ;
- vérification de la signature, du mandat, du nonce, de la politique, de la
  cible, du thème, de l'action, de la fenêtre temporelle et de l'intégrité ;
- consommation atomique et idempotente, stockage JSONL hash-chaîné `0600`,
  verrou et refus en cas de corruption ; le rejeu et le dépassement de
  `use_limit` sont refusés ;
- chemins par défaut sous `~/.pentx/windows/<mandate_id>/`, surchargeables pour
  les tests ;
- gate : vérification avant le refus hard-deny, label `Signed-Window`, aucun
  contournement du scope, du budget ou de l'intégrité ;
- CLI minimale : `pentx mandate window issue|status|revoke` (noms à valider).

**Tests :** signature altérée, mauvais mandat/nonce/policy, cible ou thème hors
fenêtre, action non listée, expiration, `not_before`, rejeu, corruption,
concurrence de consommation, cache invalidé, aucune signature dans les logs.

### S3-3 — Batch destructif et attestation ephemeral

**But :** grouper les actions destructives par thème et cible, exposer le blast
radius et éviter l'approbation action par action.

**Fichiers proposés :**

- `scripts/lib/destructive_gate.py` (nom retenu à la place de
  `destructive_batch.py`) ;
- extension `risk_gate.py`, `mission.py`, `approval_cli.py` ;
- éventuellement `docs/schemas/destructive-batch.schema.json`.

**Modèle proposé :**

```text
DestructiveBatchRequest:
  batch_id, mandate_id, branch_id, theme
  targets[], actions[{action_id,target,tier,params_hash}]
  blast_radius, compensation_plan_ref
  requested_window_id / attestation_ref
  policy_version, request_hash, status, operator_decision_ref
```

**Règles :**

- taille maximale d'actions et de cibles, pas de wildcard implicite, cibles
  canoniques et toutes résolues dans le scope ;
- pas de mélange de thèmes ou de cibles hors fenêtre/attestation ;
- réutilisation du ledger et de l'API d'approbation existants : la demande de
  batch porte `request_hash` et l'identifiant d'audit ;
- chaque action du batch est vérifiée individuellement par le gate avec le même
  batch, la même fenêtre et le même plan de compensation ;
- deux signaux ephemeral : le chemin S1-4 est réutilisé ; un signal manquant
  conduit à `Simulated` ou `Suspended`, jamais à l'exécution ;
- une demande de batch suspend la branche conformément à ADR-0004 ; la reprise
  exige une décision opérateur et une nouvelle évaluation du gate.

**Implémentation (2026-12-19) :** `scripts/lib/destructive_gate.py` fournit
`DestructiveBatchGate`, `DestructiveBatchRequest`, `BatchAction`, `BatchLimits`,
le hachage canonique `compute_batch_request_hash`, les erreurs typées et l'API
`create_request`, `request_batch`, `decide_batch`, `approve_batch`,
`deny_batch`, `revoke_batch`, `evaluate_batch`. Chaque demande porte une
approbation unique du ledger (`bth_<batch_id>`), suspend uniquement sa branche
via `BranchCircuitBreaker.suspend()` et exige une nouvelle évaluation après
décision opérateur. `evaluate_batch` vérifie chaque action, le scope résolu,
le thème, la politique, le mandat et l'intégrité de l'approbation, puis
consomme l'approbation et — pour le chemin `signed_window` — la fenêtre signée
une seule fois ; le chemin `ephemeral` exige deux signaux par action, et un
signal manquant produit `Simulated` ou `Suspended` sans reprise. La simulation
ne consomme rien et ne reprend jamais la branche.

**Tests :** `scripts/tests/test_destructive_gate.py` couvre le batch valide, le
thème mixte refusé, la cible hors scope, l'action hors fenêtre, les deux signaux
OK, un signal manquant (simulation/suspension), le dépassement de taille, le
request hash altéré, la suspension locale et les autres branches intactes, ainsi
que les chemins d'erreur fail-closed.

### S3-4 — Compensation vérifiée

**But :** rendre l'état modifié réversible lorsque possible et rendre l'échec
visible.

**Fichiers proposés :**

- `scripts/lib/compensation.py` ;
- extension `action_executor.py`, `risk_gate.py`, `action_journal.py` ;
- adaptateurs de test uniquement (aucun outil destructif réel).

**Modèle proposé :**

```text
CompensationPlan:
  compensation_id, action_id, strategy
  snapshot_ref, restore_ref, verify_ref
  timeout_seconds, expected_state_hash
  possible (bool), notes
```

**Règles :**

- Tier 2/3 réversible sans plan de compensation → refus ;
- Tier 2/3 non restaurable → Tier 3 avec le chemin le plus fort, pas de fausse
  promesse de compensation ;
- capture d'état avant exécution, exécution, vérification après exécution ;
- échec → statut `Compensation-Failed`, notification, suspension de la branche,
  blocage des actions destructives suivantes ;
- compensation idempotente, bornée par timeout, journalisée avant/après ;
- simulation : même chemin planner/gate, adaptateur no-op, aucun outil
  destructif invoqué.

**Tests :** plan absent, plan invalide, compensation réussie, échec de
vérification, timeout, double compensation, statut et notification, simulation
sans effet de bord.

### S3-5 — Suspension de branche et reprise

**But :** suspendre uniquement la branche affectée pour les déclencheurs
destructifs, sans arrêter les autres branches.

**Fichiers proposés :**

- extension `scripts/lib/circuit_breaker.py` et `scripts/lib/mission.py` ;
- extension `risk_gate.py` et `report_gen.py` ;
- tests multi-branches.

**Déclencheurs :**

- extension de scope ;
- montée de tier ;
- 80 % de budget (déjà S2-4) ;
- demande de batch destructif ;
- changement de mandat ou de politique ;
- `Compensation-Failed` ;
- fenêtre signée absente/invalide pour une action Tier 3.

**Règles :**

- réutiliser les états existants (`closed` = active, `suspended`, `half_open` =
  resuming, `stopped` = closed/terminal) et ajouter un `reason_code` typé ;
- persistance par branche, audit des transitions, notification opérateur ;
- reprise explicite avec nouvelle évaluation du gate ; pas de reprise
  automatique après destruction ;
- une branche suspendue ne bloque pas les autres `RiskGate`/missions ;
- section de rapport dédiée avec raison, portée, horodatage et action requise.

**Tests :** chaque déclencheur, suspension locale, reprise, refus de reprise
sans gate, deux branches indépendantes, persistance après redémarrage,
corruption fail-closed.

## 4. Ordre d'implémentation et PR

| Ordre | Tâche | Dépend de | PR proposée | Sortie attendue |
|---:|---|---|---|---|
| 1 | S3-1 Profil de destruction | S1/S2 fusionnés | `feat/s3-1-destruction-policy` | Policy + migration + gate tier |
| 2 | S3-2 Fenêtres signées | S3-1 | `feat/s3-2-signed-windows` | Module, store, CLI, gate |
| 3 | S3-3 Batch destructif | S3-1, S3-2 | `feat/s3-3-destructive-batch` | Batch, approbation, suspension |
| 4 | S3-4 Compensation | S3-1 | `feat/s3-4-compensation` | Plan, exécution, statuts |
| 5 | S3-5 Suspension étendue | S3-3, S3-4 | `feat/s3-5-branch-suspension` | Raisons, mission, rapport |
| 6 | Clôture S3 | Toutes | `feat/s3-destruction` → programme | Docs, CI, démo, gate |

S3-2 et S3-4 peuvent avancer en parallèle après S3-1. S3-3 et S3-5 doivent
rester séquentiels pour éviter deux sources de vérité sur la suspension.

**Stratégie de branches :** branche d'intégration `feat/s3-destruction` depuis
`feat/pentx-autonomy`, PR de tâche vers l'intégration, puis PR unique
d'intégration vers le programme si le diff reste relisible. Si le diff dépasse
environ 600 lignes, découper la PR finale par module. La CI couvre déjà
`feat/s*`.

## 5. Matrice de conformité ADR-0004

| Exigence ADR-0004 | Test obligatoire |
|---|---|
| Tier 3 sans deux signaux ni fenêtre refuse | Gate Tier 3 sans attestation → `tier_denied` |
| Tier 3 avec deux signaux exécute et labellise | `Auto-Approved-Ephemeral` + preuve |
| Fenêtre cible/thème/durée/usage unique | Hors fenêtre, rejeu et mauvais thème refusés |
| Tier 2 sans compensation refuse | Plan absent → refus |
| Batch destructif suspend la branche | Branche A suspendue, branche B continue |
| Compensation échouée visible et journalisée | `Compensation-Failed` + notification |
| Simulation n'invoque jamais un outil destructif | Adaptateur no-op, zéro appel outil |
| Unknown action refusée | Profil absent → deny fail-closed |
| Scope/budget/intégrité jamais contournés | Tests gate + budget + corruption |

## 6. Revue sécurité et risques

Points de revue obligatoires :

- séparation de domaine des signatures et canonicalisation ;
- consommation atomique de fenêtre et anti-rejeu multi-processus ;
- absence de secret/signature brute dans logs, journal, rapport et trace ;
- cohérence `authorization_tier` / `risk_tier` / `max_tier` ;
- impossibilité d'autoriser Tier 3 par plan, override ou cache ;
- isolation des branches et reprise fail-closed ;
- simulation sans effet de bord.

Risques spécifiques à ajouter au registre : rejeu de fenêtre, fatigue
d'approbation des batchs, interblocage de branche suspendue, compensation
partielle, invocation accidentelle d'un outil destructif en test/simulation.
Mitigations : usage unique hash-chaîné, blast radius explicite, reprise
opérateur, vérification post-compensation, adaptateurs no-op et tests
d'invariants.

### Revue de clôture (2026-12-21)

- Audit statique de `destruction_policy.py`, `destructive_window.py`,
  `destructive_gate.py`, `compensation.py`,
  `circuit_breaker.py` et des chemins de rapport : aucun `eval`, `exec`,
  `os.system`, `shell=True`, `subprocess`, `pickle`, `yaml.load` ni requête
  réseau dans ces modules ; `WindowStore` combine verrou threading et `fcntl`,
  chaîne de hachage et permissions `0600`.
- Écart corrigé : `MissionState.action_history` sérialisait le statut brut et le
  rapport ne distinguait pas les résultats d'action. `ActionResult.outcome`,
  `ActionResult.to_dict()["outcome"]`, la section `## Action Outcomes` et la
  timeline OODA exposent désormais `Executed`, `Compensated`, `Simulated`,
  `Suspended`, `Denied` et `Compensation-Failed`. Les statuts de findings
  (`Suspected`, `Confirmed`) restent inchangés ; les entrées persistées legacy
  sont dérivées de façon déterministe.
- Risque résiduel documenté (R-21) : `_call_with_timeout()` utilise un thread
  daemon et ne peut pas tuer un adaptateur bloqué après le timeout. Le timeout
  reste fail-closed (`Compensation-Failed`, suspension de branche) et les
  adaptateurs doivent respecter l'annulation ; un durcissement par processus
  isolé est renvoyé au backlog post-S3.
- Durcissement de la démo contrôlée : cinq scénarios hermétiques verts (deux
  signaux et signal manquant, compensation vérifiée, échec de compensation,
  isolation et persistance de suspension) ; aucun outil destructif réel.
- Validation : 816 tests verts en 57,017 s, `compileall`, benchmark planner,
  CLI skill-packs et `git diff --check` OK ; CI PR #39 verte (Python 3.11–3.14,
  quality, CodeQL), couverture globale 88,8 %, modules de sûreté 93,2 %, Ruff,
  mypy, bandit et pip-audit verts.

## 7. Critères d'acceptation et porte S3

- Toutes les tâches S3-1 à S3-5 terminées et revues.
- Tests de conformité ADR-0004 verts, y compris corruption, rejeu et
  concurrence.
- Couverture globale ≥ 85 %, nouveaux modules de sûreté ≥ 90 %.
- `ruff`, mypy, bandit, pip-audit, compileall, benchmark planner et CLI verts.
- CI verte Python 3.11–3.14.
- Documentation, `status.md`, backlog et rapport à jour.
- Démo : Tier 3 refusé sans attestation, puis autorisé par deux signaux sur une
  cible ephemeral ; compensation visible ; suspension d'une branche sans impact
  sur une autre.
- PR programme → `main` au jalon, tag `pentx-autonomy-s3`.

**Clôture (2026-12-21) :** S3-1 à S3-5 terminés et revus ; tests de conformité
ADR-0004 et démo contrôlée verts ; 816 tests locaux, benchmark planner, CLI et
`git diff --check` OK ; revue sécurité consignée dans
[`docs/dev/security-review.md`](../dev/security-review.md) ; documentation et
statut à jour ; PR de clôture
[#39](https://github.com/BrigadeXFantome/shadow-hunter/pull/39) (`399d35e`)
fusionnée dans `feat/pentx-autonomy` avec CI verte (Python 3.11–3.14, quality,
CodeQL). Le durcissement CodeQL a ensuite été fusionné via la PR
[#41](https://github.com/BrigadeXFantome/shadow-hunter/pull/41) (`83dae0e`) avec
2 tests ajoutés et 818 tests verts, puis `main` a été synchronisé via la PR
[#42](https://github.com/BrigadeXFantome/shadow-hunter/pull/42) (`88cacd0`,
arbre identique). La promotion programme → `main` a été fusionnée par squash via
la PR [#40](https://github.com/BrigadeXFantome/shadow-hunter/pull/40) (`d08bfbd`)
avec le tag `pentx-autonomy-s3` : la porte finale est satisfaite.

## 8. Hors périmètre

- Payloads destructifs réels ou automatisation d'exploitation destructrice.
- Break-glass complet et dashboard (S5) ; seule la CLI minimale de fenêtre est
  incluse.
- AssetGraph et goal selectors (S4a/S4b) — `todo`, non démarrés ; prochaine
  étape : cadrage/ouverture de S4a, seule la porte S5 reste à promouvoir vers
  `main` (`pentx-autonomy-s5`).
- Compensation réelle de fournisseurs externes ; S3 fournit le contrat, les
  adaptateurs de test et le chemin d'exécution sûr.
