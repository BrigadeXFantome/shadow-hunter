# Résumé ADR-0009 — Modes d'autonomie et UX opérateur

**ADR complet :** [0009-autonomy-modes-and-operator-ux.md](../adr/0009-autonomy-modes-and-operator-ux.md)

## Décision

- **Co-Pilot par défaut** : exécution tactique, suspension de la branche sur
  extension de scope, montée de tier, 80 % budget, batch destructif, changement
  de mandat/politique ou seuil de confiance irrésolu.
- **Auto-Pilot opt-in** : pas de confirmation par branche, mais arrêt à 100 %
  budget, sur erreur d'intégrité, et sur les conditions marquées humaines.
- L'agent ne peut pas s'auto-promouvoir en Auto-Pilot.
- Dashboard CLI/Web : état, action, alternatives, budget, DetectionScore,
  confiance, approbations en attente, raison de suspension.
- Couleurs bleu/jaune/rouge toujours accompagnées de texte.
- Rapport exécutif 1 page HTML print-ready ; PDF optionnel.
- API d'approbation avec token local `~/.pentx/token` 0600 et `pentx auth init`.

## Pourquoi

Le modèle `assisted/full` actuel ne décrit pas les suspensions locales et laisse
l'API non authentifiée. L'opérateur doit comprendre quand et pourquoi l'agent
s'arrête.

## Impact opérateur

- Une suspension locale ne bloque pas les autres branches.
- Le mode courant est toujours visible.
- Un token manquant produit un message actionnable, pas une API ouverte.

## Points de vigilance

- Fatigue de notification : grouper les batchs destructifs.
- Ne jamais exposer le token dans les logs ou l'environnement.
- Accessibilité : la couleur seule ne suffit pas.
