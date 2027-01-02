# Résumé ADR-0025 — Profils d'exécution adaptatifs et lancement local borné

- **Statut :** Accepté (E3a.0/E3a.1 fusionnés via PR #97 `ef78b36` ; E3a.2 fusionné via PR #98 `b4a6075` ; E3a.3 relais proxy/préflight/CI conteneur fusionné via PR #99 `72cc4c5` ; `remote` différé)
- **Date :** 2026-12-31
- **ADR complet :** [ADR-0025](../adr/0025-adaptive-execution-profiles.md)

## Décision

Pentx distingue quatre profils d'exécution : `isolated`, `local_constrained`,
`auto` et `remote`. Le backend local `local-process-group` fournit le profil
`local_constrained` avec l'assurance `non-sandboxed` ; il n'est pas un sandbox
et ne prétend jamais l'être. `auto` choisit un backend isolé uniquement s'il
est explicitement approuvé et vérifié, sinon il sélectionne `local_constrained`
avec une raison explicite. `isolated` échoue fermé si le runtime approuvé est
absent, non rootless, sans cgroup v2/seccomp ou sans AppArmor/SELinux
(rapporté par le runtime ou activé sur l'hôte), ou si l'image n'est pas
épinglée par digest, sans repli silencieux vers l'hôte ; `remote` reste
différé et indisponible en E3a.2.

Le choix est effectué une seule fois au démarrage de la mission, avant tout
effet de bord, puis persisté dans `state.metadata["execution"]` avec le profil
demandé, le profil sélectionné, le backend, l'assurance, l'indicateur
`sandboxed`, la raison et les capacités observées. Un resume doit répéter le
profil explicite et échoue fermé en cas de conflit ; un ancien état sans
métadonnées d'exécution peut adopter le choix courant une seule fois.

La détection des capacités est sans effet de bord et ne lance aucun processus.
Elle signale Termux, PRoot et un éventuel runtime de conteneur pour information,
sans activer l'isolation par simple détection : E3a.2 exige une approbation
explicite (`PENTX_ISOLATED_RUNTIME`, image épinglée
`PENTX_ISOLATED_IMAGE`), puis le backend vérifie le runtime racine sans
privilèges, cgroup v2, seccomp et AppArmor/SELinux avant toute création. Le LSM
est lu depuis les informations du runtime lorsqu'il est rapporté, sinon depuis
les faits noyau hôte (`/sys/module/apparmor/parameters/enabled`,
`/sys/fs/selinux/enforce`) : Podman/Docker rootless peuvent ne pas attacher de
profil LSM au conteneur, mais les user namespaces rootless, seccomp, capacités
abandonnées, `no-new-privileges`, racine lecture seule et `--network=none`
restent obligatoires. Un chemin de recherche vide ne fouille pas le répertoire
courant.

Le backend `isolated-container` exige un `ExecutionContext`, un `BranchLease`
actif au bon epoch, l'`ActorRef`, le `mission_id`, le `branch_id`,
`request_id`, `action_id` et les approbations mandat/scope/gate/budget
cohérents avant `create`, avant `start` et près de la complétion. Il crée un
conteneur éphémère étiqueté et corrélé, avec racine en lecture seule, réseau
désactivé (`--network=none`), capacités abandonnées, `no-new-privileges`,
limites CPU/mémoire/pids/fichiers ouverts/tmpfs/workspace/artefacts, workspace
temporaire borné en mode `0700` et artefacts d'entrée en lecture seule. Podman
utilise `--userns=keep-id` (utilisateur hôte propriétaire) ; rootless Docker
mappe l'uid 0 du conteneur vers l'utilisateur hôte non privilégié avec toutes
les capacités supprimées.
Aucun home hôte, socket runtime, secret ou chemin arbitraire n'est monté. Les
sorties et artefacts sont bornés, analysés et rédigés via le schéma findings,
avec empreinte SHA-256 et digest de preuve ; timeout, échec ou artefact
interdit déclenchent arrêt tué puis suppression. Un échec de nettoyage bloque
les nouveaux démarrages ; au démarrage, les conteneurs orphelins étiquetés
sont réconciliés.

Tous les lancements locaux passent par un contrat unifié de requête/résultat :
commande sans shell, environnement autorisé et surchargeable explicitement,
workspace temporaire privé, groupe de processus dédié, sortie stdout/stderr
bornée mais drainée, timeout mural, arrêt TERM puis KILL après délai de grâce,
reaping et nettoyage des descendants. Les codes d'échec sont explicites (`2`
requête invalide, `126` blocage politique réseau, `124` timeout, `1` erreur de
lancement). L'injection de variables proxy sert au routage et ne constitue pas
un contrôle OS d'egress ; elle ne dispense pas des contrôles de scope, mandat,
gate, approbation, preuve ou proxy trafic. Le profil local reste soumis à la
politique réseau et échoue fermé si les sous-processus sont interdits.

## Risques et limites

- Risque principal : confusion entre backend local et isolation réelle.
  Mitigation : champs backend et assurance séparés, `sandboxed` vrai uniquement
  pour `os-isolated`, messages explicites et refus fermé de `isolated`/`remote`.
- Risque de fuite d'environnement ou de secrets vers les outils enfants.
  Mitigation : allowlist, surcharges explicites, workspace privé et tests.
- Risque de processus orphelins après timeout. Mitigation : groupe de
  processus, escalade TERM/KILL, reaping et tests avec descendants ignorant
  TERM.
- E3a.3 fournit un relais proxy loopback épinglé par checksum, le préflight et
  la CI conteneur pour le trafic ADR-0020 dans un conteneur `--network=none` ;
  en l'absence de relais approuvé, le trafic proxy reste fail-closed.
- L'exécution distante reste différée et les hôtes Termux/PRoot sans runtime
  vérifié restent limités à `local_constrained` ; les budgets ADR-0012 et les
  contrats ADR-0020/0021/0022 restent inchangés.

## Tests de conformité futurs

- La sonde ne lance aucun sous-processus, détecte Termux/PRoot/runtime sans
  activer l'isolation et ne cherche pas dans le cwd avec un PATH vide.
- Les sélections explicites et `auto` respectent backend/assurance, échouent
  fermé pour `isolated`/`remote` indisponibles et rejettent les valeurs
  inconnues.
- La mission persiste la sélection complète, la expose dans les métadonnées,
  refuse les reprises conflictuelles ou altérées, adopte une fois un état
  legacy et valide le state fourni à `resume_branch`.
- Les commandes/requêtes invalides (vides, NUL, types, timeout, environnement)
  retournent `2` avant tout spawn ; le blocage réseau retourne `126` sans
  exécution.
- L'environnement enfant ne fuit pas les secrets hôte, les surcharges
  explicites gagnent, le workspace est nettoyé ou préservé selon le cas, et
  les sorties volumineuses restent bornées sans bloquer les pipes.
- Timeout POSIX : descendants ignorant TERM tués après grâce, récupérés et
  absents ; code `124` et marqueur de timeout.
- CLI : `--execution-profile` vaut `auto` par défaut, transmet les choix valides
  et rejette les valeurs inconnues avec le code `2`.
- E3a.2 : vérification rootless/cgroup v2/seccomp/LSM (repli sur les faits
  noyau hôte pour AppArmor/SELinux), approbation et image épinglée,
  autorité/lease avant création et près de la fin, drapeaux stricts,
  artefacts d'entrée en lecture seule, rédaction et bornes de sorties/artefacts,
  timeout stop/kill/rm, blocage après échec de nettoyage, réconciliation des
  orphelins, absence de repli local et tests d'intégration opt-in rootless en CI.
