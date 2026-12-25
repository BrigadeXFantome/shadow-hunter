# Sprint 0 — Fondations de sûreté

**Branche :** `feat/s0-fondations` depuis `feat/pentx-autonomy`
**Statut :** terminé ; porte programme PR #19 (`4149c25`), promu dans `main`
via PR #20 (`a1df4e7`) avec le tag `pentx-autonomy-s0`
**Effort :** 6–8 j-h
**Objectif :** rendre le socle sûr et testable, sans activer de nouvelle
autonomie. Co-Pilot reste le défaut ; le comportement produit ne doit pas
s'élargir.

## Ordre d'exécution

1. **S0-7 CI** pour disposer des garde-fous.
2. **S0-1 WAL** pour tracer les décisions.
3. **S0-4 Scope baseline** pour empêcher les actions hors périmètre.
4. **S0-2 Ledger** pour empêcher le rejeu et l'altération.
5. **S0-3 Auth API** pour protéger les mutations d'approbation.
6. **S0-5 Preuves** pour empêcher les faux `Confirmed`.
7. **S0-6 Hygiène** pour supprimer les chemins d'injection et de secrets.
8. **S0-8 Cache de gate** pour éviter les autorisations périmées.
9. **S0-T Refactor de doctrine** pour verrouiller les invariants par des tests
   et retirer l'ancienne doctrine.

La branche de test `test/refactor-doctrine` part de `feat/s0-fondations`. Les
nouveaux tests de doctrine y sont écrits **avant** l'adaptation des anciens
tests, puis mergés dans `feat/s0-fondations`.

## S0-1 — WAL d'actions append-only

**Fichiers :** `scripts/lib/action_journal.py` (nouveau), `action_executor.py`,
`mission.py`, tests.

**État :** mergé dans le sprint via la PR #10 et dans le programme via la PR #11 ; inclus dans le jalon S0 et promu dans `main` via la PR #20.

Sous-tâches :

- Écrire chaque décision **avant** exécution : `event_id`, `mission_id`,
  `branch_id`, `action_id`, `decision`, `tier`, `target`, `status`, `timestamp`,
  `actor`, `prev_hash`, `hash`.
- Écrire un événement de règlement après exécution (`Executed`, `Simulated`,
  `Denied`, `Suspended`, `Compensated`, `Integrity-Error`).
- Chaîne de hash sur le JSON canonique ; `fsync` ; append atomique ; verrou
  mono-écrivain ; permissions `0600`.
- Rejeu idempotent : un `event_id` déjà appliqué n'est pas réappliqué.
- Politique de queue tronquée : ignorer un dernier enregistrement incomplet,
  mais refuser toute corruption au milieu de la chaîne.
- En cas de hash invalide : `Integrity-Error`, arrêt des actions, passage en
  lecture seule/simulation, notification opérateur.

Tests :

- Crash entre décision et règlement → reprise déterministe.
- Corruption d'un octet au milieu du fichier → `Integrity-Error`.
- Rejeu → même état, pas de doublon.
- Écritures concurrentes → pas de corruption.
- Permissions `0600`, aucun secret.

**Acceptation :** une action exécutée, simulée, refusée ou suspendue produit
exactement une trace cohérente et rejouable.

## S0-2 — Durcissement du ledger d'approbations

**Fichiers :** `approvals.py`, `risk_gate.py`, tests.

Sous-tâches :

- Vérifier TTL, `used_count`, révocation et hash-chain à chaque gate.
- Refuser le rejeu d'une approbation à usage unique.
- Refuser une approbation dont le `mandate_id` ou l'empreinte d'action ne
  correspond pas.
- Toute corruption ou incohérence → refus fail-closed, pas de réparation
  silencieuse.
- Journaliser chaque décision d'approbation.
- Ne pas introduire encore le mandat HMAC complet (S1) ; préparer le versioning.

Tests :

- Approbation expirée → refus.
- Approbation rejouée → refus.
- Ledger altéré → `Integrity-Error`.
- Approbation pour une autre action/cible → refus.
- Aucun chemin de contournement (`--override` inclus) ne doit autoriser une
  action hors mandat.

**Acceptation :** aucune approbation expirée, rejouée ou altérée ne peut
autoriser une action.

## S0-3 — Authentification de l'API d'approbation

**Fichiers :** `approval_api.py`, `approval_client.py`, `pentx.py`, tests.

Sous-tâches :

- Token local `~/.pentx/token` avec permissions `0600`.
- Commande `pentx auth init` (ou équivalent CLI) pour créer/renouveler le token.
- `Authorization: Bearer <token>` obligatoire sur toutes les routes de mutation
  et de lecture d'approbations.
- Comparaison à temps constant ; jamais de token dans les logs, les erreurs ou
  l'URL.
- Bind loopback uniquement ; refus si l'adresse n'est pas locale.
- Si le token manque, le CLI affiche la commande exacte à exécuter.
- Ne pas utiliser de variable d'environnement pour le token.

Tests :

- Requête sans token → 401.
- Token invalide → 401.
- Token valide → succès.
- Token absent → message CLI actionnable.
- Token jamais loggé.
- Bind non-loopback → refus.

**Acceptation :** aucune mutation d'approbation sans token valide.

## S0-4 — Scope baseline réel

**Fichiers :** `scope_context.py`, `run_context.py`, `risk_gate.py`, tests.

Sous-tâches :

- Corriger les chemins no-op : `allows()`, `allows_host()`,
  `_host_in_scope()` doivent appliquer la politique.
- Refuser par défaut ; une cible non résolue ou ambiguë est refusée.
- Normaliser les hostnames : IDNA 2008 (`idna`), lowercase, trailing dot.
- Utiliser `ipaddress` pour IPv4/IPv6 et les CIDR.
- Exclure loopback, link-local, metadata cloud, multicast, broadcast, adresses
  non spécifiées ; exclure les plages privées sauf autorisation explicite.
- CNAME/CDN : autoriser au niveau hostname/vhost avec adresse épinglée ; pas de
  scan de la plage IP partagée.
- Épingler les adresses résolues dans le contexte de décision et re-vérifier
  avant exécution ; un changement → refus/suspension.
- Journaliser la décision de scope avec root, mode, adresses, policy version,
  epoch.

Tests :

- `192.168.1.0/24` autorise `192.168.1.5` et refuse `192.168.2.1`.
- IPv6 CIDR, formes compressées/étendues.
- `exämple.com` → `xn--exmple-cua.com`.
- CNAME hors root → refus ; CNAME dans root → autorisé.
- CDN vhost + IP épinglée → autorisé ; scan IP partagée → refus.
- Metadata/link-local → refus.
- Changement d'adresse après pinning → refus/suspension.

**Acceptation :** plus aucune action active hors scope ; les anciens tests
permissifs sont réécrits avec référence ADR-0002.

## S0-5 — Intégrité des preuves

**Fichiers :** `pentx_common.py`, `findings_schema.py`, `report_gen.py`,
`mission_report.py`, tests.

Sous-tâches :

- `Confirmed` exige un artefact : sortie brute/échange HTTP, hash SHA-256, outil
  + version, commande, cible, timestamp UTC, mission/action ID.
- Statuts explicites : `Executed`, `Compensated`, `Simulated`, `Suspended`,
  `Denied`, `Suspected`, `Confirmed`.
- Les fonctions placeholder/démo ne peuvent pas produire `Confirmed`.
- Redaction centralisée avant persistance et rendu : credentials, tokens,
  cookies, en-têtes d'autorisation, clés privées, patterns configurables.
- Échappement HTML de tout contenu dynamique ; pas d'interpolation de sortie
  brute dans du markup exécutable.
- Le rapport final scanne les secrets et échoue fermé si la redaction ne peut
  pas être vérifiée.

Tests :

- Finding sans artefact → jamais `Confirmed`.
- Hash altéré → finding invalidé.
- Action simulée → `Simulated`, jamais `Executed`.
- Patterns de secrets → absents du rapport.
- Payload HTML/JS → échappé.
- Résumé exécutif → statuts et fourchettes préservés.

**Acceptation :** aucun `Confirmed` sans preuve rejouable ; aucun secret connu
dans le rapport.

## S0-6 — Hygiène sécurité

**Fichiers :** `pentx_common.py`, `agent/models.json`, `pentx.py`,
`report_gen.py`, tests.

**État :** mergé dans la branche sprint via la PR #16 ; inclus dans le jalon S0 et promu dans `main` via la PR #20.

Sous-tâches :

- Supprimer `shell=True` des chemins de production ; arguments en liste.
- Retirer la clé API en dur de `agent/models.json` ; utiliser un placeholder et
  un chemin de configuration locale non versionné.
- Neutraliser ou corriger les flags cassés (`--swarm`, `--obscura`) avec une
  erreur explicite, pas un crash silencieux.
- Vérifier les wrappers d'outils : nmap, nuclei, httpx, sqlmap, ffuf.
- Ajouter des tests d'injection de commande.

Tests :

- Métacaractères shell dans une cible → traités comme données.
- Aucune clé en dur dans le dépôt.
- Flags cassés → code retour explicite et message clair.
- Wrappers → commandes attendues, sans shell.

**Acceptation :** aucun `shell=True` dans les chemins de production ; aucun
secret en dur ; erreurs explicites.

## S0-7 — CI et qualité

**Fichiers :** `.github/workflows/tests.yml`, `pyproject.toml` ou
`requirements-dev.txt`, `.github/workflows/codeql.yml` (nouveau), tests.

**État :** mergé dans la branche programme via les PR #8 et #9.

Sous-tâches :

- Matrix Python 3.11–3.14 (déjà présente) conservée.
- Cache pip (`actions/setup-python` avec `cache: pip` et
  `cache-dependency-path`).
- `ruff`, typecheck (`mypy` ou `pyright`), `bandit`, `pip-audit`, coverage.
- Seuils de couverture : global 85 % sur le cœur (`lib/` hors wrappers legacy
  explicitement exclus jusqu'à S0-6), 90 % sur les modules de sûreté. Le seuil
  90 % s'applique aux modules de sûreté présents (à l'origine `approvals`,
  `execution_policy` et `risk_policy` ; la liste courante est tenue dans
  `status.md`).
- Benchmark planner + benchmark graphe (`scripts/benchmark_graph.py`, prévu et
  encore absent en S4a `todo`).
- CodeQL pour Python (analyse statique de sécurité).
- Déclencher les tests sur les PR vers `feat/pentx-autonomy` et sur les push de
  la branche programme.
- Conserver l'exécution hermétique (pas de nmap/nuclei en CI unitaire).

Tests :

- CI verte sur les quatre versions Python.
- Un échec de lint/type/security bloque la PR.
- Le cache pip fonctionne.
- CodeQL s'exécute sur les PR et la branche programme.

**Acceptation :** la CI est un garde-fou réel, pas seulement un lanceur de tests.

## S0-8 — Cache de gate par cible, politique et epoch

**Fichiers :** `risk_gate.py`, tests.

**État :** mergé dans le sprint via la PR #17.

Sous-tâches :

- Clé de cache : cible normalisée + empreinte d'action + `policy_version` +
  `epoch`.
- Invalider sur changement de politique, scope, mandat ou graphe.
- Ne jamais servir un `allow` après une invalidation.
- TTL court et taille bornée ; métriques hit/miss.
- Un cache indisponible ou corrompu → recalcul, pas d'allow par défaut.

Tests :

- Deux cibles différentes → pas de collision.
- Changement de politique → cache invalidé.
- Changement de scope → cache invalidé.
- Entrée corrompue → recalcul/refus.
- Aucun allow périmé après expiration.

**Acceptation :** aucune décision de gate périmée ne peut autoriser une action.

## S0-T — Refactor de doctrine par les tests

**Fichiers :** `risk_gate.py`, `execution_policy.py`, `risk_engine.py`,
`pentx.py`, tests.

**État :** mergé dans le sprint via la PR #18.

Sous-tâches :

- Écrire d'abord les tests d'invariants qui échouent contre l'ancienne doctrine.
- Refuser les actions hard-deny (`DOS`, `DATA_DESTRUCTION`, `SUPPLY_CHAIN`)
  avant toute résolution humaine, sans consommer d'approbation.
- Ne plus consulter les overrides manuels legacy pour autoriser une action.
- Faire échouer fermé un `OperatorGrant` sans scope.
- Réécrire les anciens tests contraires avec référence ADR-0001/0002/0004 et
  lègue `--override` comme option legacy inopérante.

Tests :

- Hard-deny avec plan, approbation d'action et override → `DENY`/`hard_deny`,
  aucune approbation consommée, `human_covers` faux.
- Approbation de plan expirée sur action non hard-deny → `approval_expired`.
- Scope hors périmètre prioritaire sur hard-deny et override → `scope_denied`.
- `OperatorGrant()` vide → `scope_allows` faux.
- CLI `--override` ne peut pas autoriser hard-deny.
- Ledger altéré → `integrity_error` prioritaire sur hard-deny.

**Acceptation :** suite verte, aucun test legacy contraire ne subsiste sans
justification ADR, et `--approve-plan`/`--override` ne peuvent pas autoriser une
classe hard-deny.

## Critères de sortie du Sprint 0

- S0-1 à S0-8 et S0-T terminés, tests verts sur Python 3.11–3.14.
- Anciens tests de doctrine réécrits ; aucun test ignoré pour faire passer la CI.
- Invariants de sûreté testés : scope, approbations, preuves, secrets, API,
  intégrité.
- Aucune nouvelle autonomie activée ; Co-Pilot reste le défaut.
- Baseline de performance enregistrée.
- `status.md`, ADR et backlog à jour.
- PR `feat/s0-fondations` → `feat/pentx-autonomy` (PR #19, `4149c25`), puis PR
  programme → `main` (PR #20, `a1df4e7`) et tag `pentx-autonomy-s0` : fusionnées.

## Démo de fin de sprint

1. Lancer une mission de test sur une cible autorisée et un fichier de mandate
   de test.
2. Tenter une cible hors scope → refus visible et journalisé.
3. Tenter une approbation expirée/rejouée → refus.
4. Tenter une mutation API sans token → 401.
5. Forcer une finding sans artefact → `Suspected`, pas `Confirmed`.
6. Corrompre un octet du WAL → `Integrity-Error`, arrêt fail-closed.
7. Vérifier que le rapport ne contient aucun secret et que le HTML est échappé.
