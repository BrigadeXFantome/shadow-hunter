# Résumé ADR-0002 — Scope, attestation ephemeral et DNS pinning

**ADR complet :** [0002-scope-resolver-dns-pinning.md](../adr/0002-scope-resolver-dns-pinning.md)

## Décision

- Quatre modes de scope : `active`, `passive`, `contextual`, `out`.
- Normalisation IDNA 2008, IPv4/IPv6 via `ipaddress`, CIDR stricts.
- CNAME autorisé seulement dans une root active ; CDN autorisé au niveau
  hostname/vhost avec adresse épinglée, jamais par scan de la plage IP partagée.
- Exclusions par défaut : loopback, link-local, metadata cloud, multicast,
  broadcast, privé non autorisé.
- Tier 3 sur cible ephemeral : **deux signaux** (mandat + label machine ou
  TXT/header) ; sinon simulation/suspension.

## Pourquoi

Le scope actuel peut être un no-op. Les CNAME, CDN, IDN et IPv6 rendent le
matching naïf dangereux. Le pinning empêche le rebinding entre approbation et
exécution.

## Impact opérateur

- Les cibles doivent être déclarées explicitement, avec le bon mode.
- Une cible CDN peut nécessiter une autorisation vhost/adresse.
- Une cible ephemeral non attestée ne peut pas recevoir de Tier 3.

## Points de vigilance

- Re-résoudre et vérifier avant exécution ; un changement d'adresse refuse.
- Un seul signal ne suffit jamais.
- Les tests permissifs existants doivent être réécrits.
