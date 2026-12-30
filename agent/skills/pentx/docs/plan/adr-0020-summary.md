# Résumé ADR-0020 — Proxy trafic obligatoire et preuves réseau rejouables

- **Statut :** Proposé
- **Date :** 2026-12-30
- **ADR complet :** [ADR-0020](../adr/0020-mandatory-traffic-proxy-and-replayable-evidence.md)

## Décision

E2b est conditionnel après E2a. Lorsqu'un profil E2b est actif, tout trafic
actif des exécuteurs, outils, shells et sandboxes vers les cibles doit passer
par un proxy central. Les exécuteurs n'ont pas de route directe ; un hôte qui ne
peut pas imposer cette frontière (par exemple Termux sans isolation réseau)
déclare E2b indisponible et refuse l'exécution réseau active, sans repli.

Le proxy vérifie la version de scope active (ADR-0019), la canonicalisation et
les IP épinglées (ADR-0002), le protocole/port, l'identité mission/branche/
acteur/requête et les budgets de débit/concurrence avant de transmettre. Il
bloque et signale tout contournement, redirection hors scope ou rebinding DNS ;
une atteinte à l'intégrité déclenche `Integrity-Error` et la suspension de la
branche. Le pare-feu TLS n'est pas découpé : E2b ne fait pas d'interception TLS
et refuse les protocoles non contrôlables.

Chaque tentative produit une preuve réseau immuable et ordonnée (décision,
cible, IP épinglée, versions, identité, volumes, résultat, hash). Les preuves
sont rejouables hors ligne sans trafic ni exécution d'outil ; elles ne stockent
par défaut aucun contenu, en-tête, cookie ni secret. L'échec d'écriture ou de
vérification des preuves refuse les nouvelles actions. Aucune chaîne d'audit
parallèle ni rotation générique n'est créée (D2c différé).

## Performance et risques

- Les budgets ADR-0012 restent inchangés : **750 ms** CI / **1 000 ms** Termux
  pour le graphe, **100 ms** planner, **20 ms** gate sans réseau.
- Budget dédié au proxy, mesuré sur fixture loopback (20 mesures après 2
  warm-ups) : **p95 < 50 ms** en CI et **p95 < 150 ms** sur Termux.
- Risque principal : **R-23** (contournement du proxy ou preuves non
  rejouables). Mitigation : routage obligatoire, refus fail-closed, preuves
  chaînées/vérifiables, tests de contournement et de crash.

## Tests de conformité futurs

- Trafic direct/contournement, politique ou scope absent/périmé, protocole non
  supporté et corrélation incorrecte refusés avant tout contact cible.
- Redirections hors scope, rebinding DNS et IP non épinglées refusés.
- Indisponibilité proxy, preuves corrompues/pleines ou échec d'écriture :
  refus des nouvelles requêtes et fermeture des flux actifs ; contournement
  répété => `Integrity-Error` et suspension.
- Rejeu hors ligne sans réseau ni mutation ; altération/réordonnancement/
  troncature détectés ; aucun secret dans les preuves.
- Benchmark proxy CI < 50 ms p95 et Termux < 150 ms ; budgets ADR-0012
  inchangés ; hôte sans isolation prouve le refus fail-closed.
