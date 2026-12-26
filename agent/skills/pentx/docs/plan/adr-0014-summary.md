# Résumé ADR-0014 — Runner de compensation borné et fail-closed

**ADR complet :** [0014-compensation-runner-isolation.md](../adr/0014-compensation-runner-isolation.md)

## Décision

- Ajout de `scripts/lib/compensation_runner.py` : protocole JSON borné
  `pentx-compensation-runner/1`, un worker Python isolé par opération
  (`subprocess-spawn`), sans shell, avec limites de taille/profondeur, scan de
  secrets, allowlist d'adaptateurs et arrêt `terminate` → `kill` → reap.
- `SubprocessSpawnRunner` devient le runner par défaut de
  `CompensationController`. L'allowlist par défaut ne contient que `noop`.
- La simulation passe toujours par l'adaptateur `noop` allowlisté dans le
  runner, même si un vrai adaptateur est configuré ; aucun repli in-process
  silencieux n'est autorisé.
- Un runner indisponible, un adaptateur non listé, une configuration invalide,
  un timeout, une annulation, un crash worker, une erreur de protocole ou une
  valeur ressemblant à un secret échoue explicitement.
- Le mode `in-process-explicit` n'est accessible que par opt-in explicite
  (`allow_in_process=True`) ; il n'est jamais sélectionné comme fallback.
- Les objets adaptateurs injectés restent supportés pour compatibilité via le
  pont borné existant, tracé `in-process-explicit`, `explicit_opt_in=true`,
  `fallback_used=false`. `adapter` et `runner` sont mutuellement exclusifs.
- `CompensationResult` et les événements journal `after` exposent
  `execution_mode`, `explicit_opt_in` et `fallback_used`, sans payload,
  snapshot, cible sensible ni secret.
- Les erreurs runner sont mappées vers les erreurs de compensation existantes :
  timeout → `CompensationTimeoutError` ; annulation, indisponibilité, protocole,
  adaptateur ou worker → `CompensationExecutionError` avec conservation du code
  de raison.
- Une défaillance réelle de capture empêche l'action ; une défaillance réelle
  de restauration/vérification reste bloquante et suspend la branche selon
  ADR-0004. Une simulation en échec ne suspend pas la branche mais n'effectue
  aucun fallback.

## Pourquoi

Le timeout d'un thread daemon ne peut pas tuer un adaptateur bloqué : celui-ci
peut poursuivre ses effets de bord après l'échec de compensation (risque R-21).
Le runner isolé borne l'exécution, les échanges et le cycle de vie du worker,
tout en rendant le mode d'exécution et l'absence de fallback observables.

## Limites et impact opérateur

- Le worker n'est pas un conteneur ni un cgroup : il s'exécute avec les mêmes
  privilèges OS que le runtime. Seuls des adaptateurs revus doivent être ajoutés
  à l'allowlist ; l'isolation conteneur reste une proposition D5/E3.
- Chaque opération démarre un processus Python : latence accrue et dépendance à
  la capacité de spawn pour la simulation.
- Les champs de trace sont additifs ; les adaptateurs importables utilisent
  `adapter_name` + `adapter_allowlist` + `adapter_import_paths`. Aucun fichier
  de configuration sur disque n'est introduit dans cet incrément.
- D1a (runner) est fusionné via PR #66 (`517f34b`) ; D1b (câblage contrôleur,
  traces, simulation, tests) est implémenté sur
  `feat/d1b-compensation-runner-wiring`.

## Points de vigilance

- Ne pas autoriser d'adaptateur non revu dans l'allowlist.
- Ne pas contourner le runner avec un objet adaptateur en production sans
  justification ; la trace `in-process-explicit` doit rester visible.
- Ne jamais réintroduire de fallback automatique vers l'in-process ou vers un
  no-op pour une exécution réelle.
- Ne pas écrire de payload, snapshot, secret ou dump d'exception dans les
  résultats, journaux ou notifications.
