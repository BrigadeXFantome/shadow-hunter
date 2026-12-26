# Registre des risques

Échelle : impact `faible/moyen/élevé/critique`, probabilité
`faible/moyenne/élevée`. Chaque risque a un déclencheur observable et une
mitigation testable.

| ID | Risque | Impact | Prob. | Mitigation | Déclencheur |
|---|---|---|---|---|---|
| R-01 | Les anciens tests encodent la doctrine opposée et masquent une régression | Élevé | Élevée | Branche `test/refactor-doctrine`; nouveaux tests d'invariants avant adaptation; revue dédiée | Un test de scope/approbation passe avec l'ancien comportement |
| R-02 | Le scope enforcement casse des missions légitimes | Moyen | Moyenne | Erreurs explicites; note de migration; roots explicites; pas de warn-only | Refus inattendu d'une cible autorisée |
| R-03 | L'auth API casse les clients existants | Moyen | Élevée | `pentx auth init`; token `~/.pentx/token` 0600; mise à jour CLI/dashboard; message actionnable | 401 au premier lancement |
| R-04 | Suppression de `shell=True` casse des wrappers | Moyen | Moyenne | Tests par outil; arguments en liste; fallback explicite | Commande outil échoue après refactor |
| R-05 | Attestation ephemeral spoofée | Critique | Faible | Deux signaux; binding au nonce; TTL; audit; label visible | Un seul signal suffit à autoriser Tier 3 |
| R-06 | Compensation échoue et laisse l'état modifié | Élevé | Moyenne | Vérification post-compensation; notification; statut `Compensation-Failed`; arrêt de branche | La vérification de compensation échoue |
| R-07 | Coût dynamique trop lent sur Termux | Élevé | Moyenne | Cache borné; lazy eval; fallback greedy loggé; benchmark ARM; D4 fusionné (PR #64) : 20 samples / 2 warm-ups par défaut, assertions JSON CI et chemins rapides snapshot sans dégrader la sûreté ; suivre la marge CI Python 3.12 | p95 > 1 000 ms ou budget CI 750 ms dépassé |
| R-08 | Dérive documentaire entre ADR, design et code | Moyen | Moyenne | ADR + PR template; `status.md`; revue docs; tests de conformité; D6 fusionné via PR #65 (`c8c7869`) : `test_docs_consistency.py` (liens, index ADR, docs canoniques, constantes runtime/benchmark, checklist PR) | Une PR change un comportement sans ADR/design |
| R-09 | Perte de clé de mandat | Élevé | Faible | Runbook; sauvegarde opérateur; pas de régénération silencieuse | `mandate.key` absent/illisible |
| R-10 | Fuite de token API dans les logs | Critique | Faible | Jamais de token en clair; relection; tests de logs | Pattern token détecté dans un log |
| R-11 | Croissance non bornée du journal/graphe | Moyen | Moyenne | Rotation par mission; snapshots; rétention; compaction; proposition D2 à valider | Taille de session au-delà du seuil |
| R-12 | Benchmark synthétique non représentatif | Moyen | Moyenne | Scénarios variés; traces réelles; mesure Termux; harnais et soak via la proposition D3 | Optimisation CI sans gain réel |
| R-13 | Mode dégradé contourne une garantie | Critique | Faible | Tests d'invariants en mode dégradé; revue sécurité | Un contrôle de sûreté est sauté en `degraded` |
| R-14 | Pression pour auto-approuver les batchs destructifs | Élevé | Moyenne | Blast radius explicite; batchs groupés; décisions journalisées; pas d'auto-approbation agent | Taux d'approbation anormalement élevé |
| R-15 | Dépendance à un service externe pour l'impact business | Moyen | Faible | Local-first; opt-in explicite; aucune donnée cible par défaut | Appel réseau non demandé |
| R-16 | Rejeu ou réutilisation d'une fenêtre signée sur une autre cible, un autre thème, un autre mandat ou après expiration | Critique | Faible | Signature canonique à séparation de domaine; binding mandat/nonce/policy/cible/thème/action; usage unique hash-chaîné et atomique; tests de rejeu/concurrence | Une même fenêtre autorise deux exécutions ou une cible hors liste |
| R-17 | Fatigue d'approbation et batch destructif trop large | Élevé | Moyenne | Batch groupé par thème/cibles, taille maximale, blast radius et plan de compensation visibles, aucune auto-approbation agent | Batch hors limite ou approbation sans blast radius |
| R-18 | Interblocage ou arrêt global après suspension d'une branche | Moyen | Moyenne | État par branche, autres branches indépendantes, reprise opérateur avec nouveau gate, tests multi-branches | Une branche suspendue bloque une branche sans risque |
| R-19 | Compensation partielle laissant un état modifié | Élevé | Moyenne | Snapshot avant action, vérification post-compensation, statut `Compensation-Failed`, notification et blocage de la branche | Vérification de compensation absente ou non bloquante |
| R-20 | Outil destructif réel invoqué pendant un test ou une simulation | Critique | Faible | Adaptateurs no-op/fakes uniquement, `dry_run` de bout en bout, aucun payload destructif ajouté en S3, tests d'invariants | Appel d'outil observé en mode simulation ou test |
| R-21 | Un adaptateur de compensation bloqué poursuit ses effets après le timeout (thread daemon non tuable) | Élevé | Faible | Timeout fail-closed (`Compensation-Failed`, suspension de branche), contrat d'adaptateur annulable, adaptateurs de test bornés, D1 en cours (ADR-0014) : D1a fusionné via PR #66 (`517f34b`) fournit le worker subprocess borné/allowlist ; D1b sur `feat/d1b-compensation-runner-wiring` câble le contrôleur et la simulation sans fallback silencieux | Effet de bord observé après un timeout de capture/restauration/vérification |
| R-22 | Un scope évolutif accepte une cible hors mandat initial, contourne une denylist ou modifie le scope sans preuve | Critique | Faible | Proposition D5/E2 : scope versionné, `scope.propose` avec preuve/justification uniquement, auto-inclusion stricte limitée au mandat initial, approbation opérateur asynchrone pour tout élargissement, rejet fail-closed des denylists/zones interdites, tests de rejet | Une version de scope s'élargit sans approbation ou une zone interdite est franchie |
| R-23 | Une action réseau contourne le proxy obligatoire ou produit des preuves non rejouables | Élevé | Moyenne | Proposition D5/E2 : proxy central de filtrage du scope actif et de rate limiting, échec fermé en cas de contournement/indisponibilité, preuves rejouables liées à `ObservationService` | Trafic actif hors proxy ou preuve non vérifiable |
| R-24 | Évasion de la sandbox shell/Kali ou action non tracée | Critique | Faible | Proposition D5/E3 : conteneur éphémère isolé, ressources bornées, aucun secret/hôte monté, corrélation `BranchLease`/`ActorRef`/`request_id`, refus fail-closed des contextes absents ou obsolètes | Action shell exécutée hors sandbox ou sans corrélation de lease/acteur/requête |
| R-25 | Promotion d'un outil/skill/MCP dynamique malveillant ou non analysé | Critique | Faible | Proposition D5/E3 : prototypage uniquement en sandbox via `tool.propose`, analyse statique/validation et approbation opérateur avant promotion dans `ModuleRegistry`, aucun chargement direct | Promotion sans analyse/approbation ou chargement hors registre |
| R-26 | Dérive d'état du planner persistant ou fan-out d'orchestration non borné | Élevé | Moyenne | Propositions D5/E1/E4 : état/événements durables et replay déterministe, orchestration hiérarchique bornée (profondeur, fan-out, timeouts, leases), étudiée après D1 et D2 | Workers/actions non bornés, travail dupliqué ou état de plan incomplet après reprise |
| R-27 | Fusion de C4 avec des défauts connus | Moyen | Faible | C4 fusionné dans `main` via PR #63 (`44c34cb`) ; régression d'aide `pentx.py` et instanciation prématurée `command_cli.py:454` corrigées ; tests ciblés CLI verts | Réintroduction d'instanciation prématurée ou de régression d'aide |
| R-28 | Adaptateur de compensation malveillant ou défaillant : la séparation en sous-processus n'est pas un sandbox OS complet | Élevé | Faible | D1/ADR-0014 : allowlist stricte (`noop` par défaut), adaptateurs de confiance uniquement, environnement assaini, limites de taille/JSON, scan de secrets, timeout/annulation/terminate/kill/reap, journalisation sans payload ni secret ; confinement OS renforcé étudié dans D5/E3 | Effet de bord hors allowlist, fuite de secret ou worker non récupéré |

## Suivi

- Revue des risques à chaque début de sprint.
- Un risque critique non mitigé bloque le merge vers `main`.
- Les risques fermés sont conservés avec la date et la preuve de mitigation.
- D4 est fusionné (PR #64), D6 via PR #65 (`c8c7869`), et D1 est en cours (D1a PR #66 `517f34b`, D1b sur `feat/d1b-compensation-runner-wiring`, ADR-0014) ; D2–D3, D5 et E1–E4 restent des propositions à valider, sans engagement d'implémentation. Les risques R-22 à R-26 décrivent des adaptations futures non implémentées dans S5.
