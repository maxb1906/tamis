# Tamis

**Français** · [English](README.en.md)

[![CI](https://github.com/maxb1906/tamis/actions/workflows/ci.yml/badge.svg)](https://github.com/maxb1906/tamis/actions/workflows/ci.yml)
[![Licence : GPL-3.0](https://img.shields.io/badge/licence-GPL--3.0-blue.svg)](LICENSE)

> **Suite [Casse](https://github.com/maxb1906/casse)** — suite de dépannage — impression, périphériques, écrans, connectivité, trafic, matériel, lenteurs (anciennement dans Géomètre). Piloté par la console `casse.exe` (profils « Réseau » (Casse) et « Incident » (Établi)) ; reste utilisable seul. Contrat commun des suites : [socle v2](https://github.com/maxb1906/socle/blob/main/CONTRACT.md).

Sniffer **léger** et analyseur de protocoles locaux pour **Windows**. Tamis écoute une interface réseau et ne garde que les métadonnées utiles au diagnostic et à la sécurité. Il répond à une question : *« Qu'est-ce que cette machine raconte sur le réseau, et qu'est-ce qui cloche ? »*

Ce n'est pas un Wireshark : pas d'arbre de dissection complet, pas de stockage de charge utile. C'est un tableau de bord dans un seul exécutable, avec une GUI native (WebView2), une CLI, et des exports texte.

## ⚖️ Cadre légal

N'écoutez que des réseaux que vous administrez ou pour lesquels vous avez une autorisation écrite. En Belgique, l'interception de communications de tiers est punie par l'article 314bis du Code pénal. Tamis **observe seulement** : il ne bloque rien, n'injecte rien et ne conserve **aucune charge utile** par défaut. Le mode promiscuous est décoché par défaut ; le cocher affiche ce rappel une fois par session.

## Ce que Tamis détecte

| Détecteur | Signal | Sévérité |
|---|---|---|
| **DNS en clair** | Requêtes UDP/TCP 53 sortantes, résolveur utilisé, taux de NXDOMAIN. DoT (853) et DoH (résolveurs publics connus) sont signalés comme information positive. | Info / Faible |
| **TLS obsolète** | ClientHello ou ServerHello en SSL 3, TLS 1.0 ou 1.1 (version réelle lue dans `supported_versions`), suites faibles (RC4, 3DES, NULL, EXPORT). Processus, SNI, IP serveur, empreinte JA4. | Élevée |
| **ARP suspect** | Changement IP↔MAC (passerelle surtout) par rapport à la table ARP système, MAC qui revendique plusieurs IP, réponses non sollicitées en rafale, ARP gratuit répété. VRRP/HSRP reconnus. | Critique si passerelle |
| **LLMNR / NBT-NS / mDNS** | Requêtes émises par le poste (à durcir, renvoi vers [Aplomb](https://github.com/maxb1906/aplomb) SYS-004/SYS-005) et réponses d'un tiers à `wpad`, à un nom inconnu du DNS, ou à beaucoup de noms : signature de Responder. | Moyenne / Critique |
| **IPv6 hostile** | RA d'un routeur inattendu, serveur DHCPv6 sur un réseau IPv4 seul, serveur qui se désigne comme DNS : signature de mitm6. | Critique |
| **Broadcasts bruyants** | Débit par source et par protocole (SSDP, mDNS, NetBIOS, DHCP, ARP…), classement des émetteurs. | Info |
| **Topologie par processus** | Flux (5-uplet) → PID → exe, éditeur, service → domaine/SNI → octets. | — |

Chaque alerte donne la preuve (champs décodés), une explication en une phrase et une piste de remédiation. Les paquets qui l'ont déclenchée peuvent être décodés champ par champ dans la GUI.

## Démarrage

1. Téléchargez `tamis.exe` (amd64 ou arm64) depuis les Releases.
2. Lancez-le : Windows demande l'élévation (UAC), nécessaire à la capture.
3. Choisissez l'interface, le backend et, si besoin, le mode promiscuous, puis **Démarrer**.

### Backends de capture

| Backend | Couche 2 (ARP, NDP) | Prérequis |
|---|---|---|
| **Npcap** | ✅ | [Npcap](https://npcap.com) installé (non redistribuable sans licence OEM) |
| **PktMon (ETW)** | ✅ | Windows 10 2004+ / Server 2022, aucun pilote tiers |
| **Raw socket** | ❌ (IP seulement, détecteur ARP désactivé) | aucun |

En mode automatique, Tamis prend Npcap s'il est installé, sinon PktMon, sinon le raw socket. Le backend actif reste affiché en permanence.

### Ligne de commande

Le même binaire fait aussi CLI :

```
tamis capture -i Ethernet --duration 5m --report rapport.html --ndjson events.ndjson
tamis capture --source pktmon --pcap-alerts preuves.pcapng --anonymize
tamis read capture.pcapng --local-ip 192.168.1.50 --gateway 192.168.1.1=66:77:88:99:aa:bb --ipv6 none
tamis interfaces
```

Sorties : **NDJSON** des événements (SIEM, `jq`), **rapport HTML** autonome, **pcapng** des seuls paquets d'alerte (à ouvrir dans Wireshark). `--anonymize` hache les IP et MAC tierces.

## Développement

Go sans cgo, Wails v2 + Svelte/Vite, GPL-3.0. Le décodage, les flux, les détecteurs et les sinks sont portables et testés sous Linux en rejouant le corpus `testdata/pcap`. Le code Windows est isolé dans des fichiers `_windows.go`.

```
make test        # tests (dont rejeu des scénarios d'attaque)
make fuzz        # un test de fuzzing par décodeur
make bench       # débit du pipeline
make corpus      # régénère testdata/pcap
make gui         # wails build -platform windows/amd64,windows/arm64
```

Architecture : `Source → anneau → décodage → flux → détecteurs → bus d'événements → sinks`. Les détails sont dans [docs/Structure projet.md](docs/Structure%20projet.md), l'état d'avancement dans [docs/AVANCEMENT.md](docs/AVANCEMENT.md), et les vérifications à faire sur un vrai Windows dans [docs/TESTS-WINDOWS.md](docs/TESTS-WINDOWS.md).

## Mode suite (console Géomètre)

`tamis suite info --json` et `tamis suite run --profile <id> --out <dossier> --data <dossier>` implémentent le [contrat suite v1](https://github.com/maxb1906/socle/blob/main/CONTRACT.md) : aucune fenêtre, événements NDJSON sur la sortie standard, rapports natifs et `result.json` dans `--out`, codes de sortie 0 à 4. C'est ainsi que la console [Géomètre](https://github.com/maxb1906/geometre) pilote l'outil, en local ou à distance. La conformité est vérifiée en CI par le kit du socle.

## Licence

GPL-3.0. Voir [LICENSE](LICENSE).
