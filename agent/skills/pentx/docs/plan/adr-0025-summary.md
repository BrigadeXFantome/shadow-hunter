# Résumé ADR-0025 — Profils d'exécution adaptatifs et lancement local borné

- **Statut :** Proposé (E3a.0 documentaire et E3a.1 backend local sur branche, en revue)
- **Date :** 2026-12-31
- **ADR complet :** [ADR-0025](../adr/0025-adaptive-execution-profiles.md)

## Décision

Pentx distingue quatre profils d'exécution : `isolated`, `local_constrained`,
`auto` et `remote`. Le backend local `local-process-group` fournit le profil
`local_constrained` avec l'assurance `non-sandboxed` ; il n'est pas un sandbox
et ne prétend jamais l'être. `auto` choisit un backend isolé uniquement s'il
est approuvé et disponible, sinon il sélectionne `local_constrained` avec une
raison explicite. `isolated` échoue fermé si le backend isolé est indisponible,
sans repli silencieux vers l'hôte ; `remote` reste différé et indisponible en
E3a.1.

Le choix est effectué une seule fois au démarrage de la mission, avant tout
effet de bord, puis persisté dans `state.metadata["execution"]` avec le profil
demandé, le profil sélectionné, le backend, l'assurance, l'indicateur
`sandboxed`, la raison et les capacités observées. Un resume doit répéter le
profil explicite et échoue fermé en cas de conflit ; un ancien état sans
métadonnées d'exécution peut adopter le choix courant une seule fois.

La détection des capacités est sans effet de bord et ne lance aucun processus.
Elle signale Termux, PRoot et un éventuel runtime de conteneur pour information,
sans activer l'isolation. Un chemin de recherche vide ne fouille pas le
répertoire courant.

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
- Le backend isolé ADR-0021 et l'exécution distante ne sont pas livrés par
  E3a.1 ; les budgets ADR-0012 et les contrats ADR-0020/0021/0022 restent
  inchangés.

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
