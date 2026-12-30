# Résumé ADR-0021 — Contrat d'exécution sandboxée shell et Kali

- **Statut :** Proposé
- **Date :** 2026-12-30
- **ADR complet :** [ADR-0021](../adr/0021-sandboxed-shell-kali-execution-contract.md)

## Décision

E3a est conditionnel : son implémentation exige un runtime conteneur capable
d'appliquer l'isolation et une revue de sécurité dédiée. Chaque action shell/
Kali s'exécute dans un conteneur éphémère isolé, puis est détruit. Le contrat
impose une racine en lecture seule, un espace de travail temporaire borné,
aucun montage de répertoire personnel, socket runtime, secret ou chemin hôte,
des capacités abandonnées, `no-new-privileges`, et des contrôles seccomp/
AppArmor ou équivalents.

Toute exécution doit être corrélée à un `BranchLease` actif et non expiré,
`ActorRef`, `mission_id`, `branch_id`, `request_id` et `action_id`. Un contexte
absent, obsolète, suspendu ou incohérent refuse le démarrage ; la perte de bail
ou la suspension tue et nettoie le conteneur. Les limites CPU, mémoire, pids,
temps, système de fichiers, fichiers ouverts, sorties et réseau sont explicites
et validées ; le réseau cible passe obligatoirement par le proxy ADR-0020.

Les images sont épinglées par digest et approuvées, sans pull pendant l'action.
Les sorties sont bornées, scannées et rédigées avant export ; aucun secret hôte
n'est hérité. Nettoyage, arrêt et récupération des orphelins sont vérifiés ; un
échec de nettoyage bloque les nouveaux départs. Le runner de compensation
ADR-0014 reste distinct et n'est pas transformé en sandbox OS (R-28).

## Risques et limites

- Sans runtime ou isolation applicable (notamment Termux simple), E3a est
  indisponible et refuse l'exécution : **aucun repli sur le shell hôte**.
- Risques principaux : **R-24** (évasion/trace manquante) et **R-28** (confusion
  avec le runner de compensation). Mitigation : isolation éphémère, contrôles
  runtime vérifiés, corrélation, nettoyage et tests d'évasion.
- Aucun budget ADR-0012 n'est modifié ; les surcoûts de démarrage/exécution et
  les ressources maximales sont mesurés et publiés dans le lot d'implémentation.

## Tests de conformité futurs

- Montages hôtes, secrets, sockets et réseau direct inaccessibles ; réseau cible
  uniquement via proxy ; protocole non supporté refusé.
- Bail absent/périmé/suspendu, acteur/branche/mission/requête incohérents ou
  corrélation manquante refusés avant démarrage ; perte de bail en cours =>
  arrêt et nettoyage.
- Limites minuscules de CPU/mémoire/pids/temps/FS/sorties vérifiées ; limites
  invalides ou excessives refusées ; dépassement => échec typé et sortie
  incomplète.
- Digest/tag d'image invalide refusé ; sorties rédigées et bornées ; preuves
  complètes et sans secret.
- Timeout/annulation/crash : stop/kill/reap, suppression des volumes/travaux,
  orphelins tués au redémarrage, échec de nettoyage bloquant.
- Hôte non compatible : refus fail-closed sans fallback ; tests ADR-0014
  inchangés ; budgets ADR-0012 inchangés avec mesures avant/après.
