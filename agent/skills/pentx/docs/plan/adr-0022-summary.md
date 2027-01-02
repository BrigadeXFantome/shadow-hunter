# Résumé ADR-0022 — Outils, skills et MCP dynamiques en deux temps

- **Statut :** Proposé — non implémenté / différé
- **Date :** 2026-12-30
- **ADR complet :** [ADR-0022](../adr/0022-two-stage-dynamic-tools-skills-mcp-promotion.md)

## Décision

E3b est conditionnel après E3a et E2b. Aucun outil généré n'est chargé
directement dans le runtime. Le cycle comporte deux étapes obligatoires :

1. **Prototypage en sandbox via `tool.propose`.** Les artefacts sont bornés et
   adressés par contenu ; l'exécution n'a lieu que dans la sandbox ADR-0021.
   Le prototype ne peut pas être importé par le runtime, `ModuleRegistry`, le
   service de commandes ou la mission, ni lire l'hôte, les secrets ou la
   mémoire de mission. Le réseau cible reste interdit par défaut ; un test cible
   éventuel passe par le gate et le proxy ADR-0020.
2. **Analyse, validation et approbation avant promotion déclarative.** Le paquet
   est figé par hash, analysé hors ligne (schéma, opérations interdites,
   obfuscation, dépendances, licences/AGPL, provenance), puis validé en sandbox.
   L'opérateur approuve explicitement les hashes exacts du paquet, du manifeste
   et du rapport d'analyse. Toute modification invalide l'approbation.

La promotion se limite à une entrée déclarative immuable dans le catalogue
statique/`ModuleRegistry` ADR-0013, liée à un handler déjà revu et livré
statiquement ou au contrat sandbox approuvé. Aucun code, chemin arbitraire, URL
ou secret n'est chargé dynamiquement ; aucun plugin n'est introduit. Chaque
invocation reste soumise au mandat, au scope, au budget, au gate et aux
approbations. MCP reste déclaratif, sans lancement automatique, et un endpoint
distant approuvé passe par le proxy. Une révocation ou altération retire l'entrée
et s'arrête fail-closed.

## Risques et limites

- Risque principal : **R-25** (outil malveillant ou non analysé promu).
  Mitigation : sandbox seule en étape 1, analyse statique/supply-chain, tests
  sandbox, approbation explicite liée aux hashes, promotion déclarative et
  révocation.
- Les tailles de paquet, analyses, tests, sorties, entrées de catalogue et
  preuves sont bornées ; D2c reste différé.
- Analyse, tests et approbation sont hors chemin chaud ; les budgets ADR-0012
  ne changent pas.

## Tests de conformité futurs

- `tool.propose` ne s'exécute qu'en sandbox et ne peut être chargé par le
  runtime/registre/service de commandes/mission ; accès hôte, secrets et réseau
  cible non autorisé refusés.
- Entrées surdimensionnées, chemins illégaux, traversée d'archive et secrets
  rejetés ou bornés.
- Analyse statique : opérations hôte/conteneur/réseau/secrètes, imports
  dynamiques, obfuscation, dépendances inconnues/AGPL et schémas invalides
  rejetés ; MCP/injections de prompt traités comme contenu non fiable.
- Approbation liée aux hashes exacts ; mutation après approbation, réutilisation
  croisée, approbation périmée ou sortie d'agent/test ne peuvent promouvoir.
- Promotion uniquement déclarative via handler revu ; code/chemin/URL/secret
  arbitraire refusé ; révocation/altération arrêtent fail-closed.
- Preuves/audits bornés, sans secret, durables avant visibilité ; budgets
  ADR-0012 inchangés et mesures de tailles/délais publiées.
