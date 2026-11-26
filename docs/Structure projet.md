---
projet: Tamis
statut: cadrage terminé
date: 2026-11-26
depot: https://github.com/maxb1906/tamis
famille: [Arpent, Aplomb, Jalon, Rodage, Cadastre]
tags: [projet, réseau, sécurité, go, windows]
---

# Tamis — sniffer léger et analyseur de protocoles locaux

> **Pourquoi « Tamis »** : l'outil laisse passer le flot de paquets et ne garde que ce qui compte (DNS en clair, TLS obsolète, ARP suspect, broadcasts bavards). Le nom suit la logique de la famille : un mot d'artisan, court, en français.
> Nom retenu le 26/11/2026.

## 1. Le concept

Un exécutable Windows autonome qui écoute une interface réseau en temps réel et **n'extrait que des métadonnées utiles au diagnostic et à la sécurité**. Ce n'est pas un Wireshark : pas d'arbre de dissection complet, pas de stockage de charge utile. C'est un tableau de bord léger qui répond à une question : *« Qu'est-ce que cette machine raconte sur le réseau, et qu'est-ce qui cloche ? »*

### Objectifs
- Repérer en direct les **fuites et les mauvaises pratiques** : DNS en clair, TLS 1.0/1.1 (et SSL 3), résolutions LLMNR/NBT-NS/mDNS.
- Signaler les **attaques locales courantes** : ARP spoofing, réponses LLMNR/NBT-NS venues d'un tiers (type Responder), annonces IPv6 RA/DHCPv6 non sollicitées (type mitm6).
- Dresser la **carte des flux par processus** : quel exe parle à quelle IP, sous quel nom de domaine ou SNI, et combien.
- Rester **léger** : un binaire, une GUI native Wails (WebView2, déjà présent sur Windows 10/11), une CLI, des exports texte et pas de base de données.

### Hors périmètre (v1)
- Déchiffrement TLS et reconstruction de sessions applicatives.
- Mode moniteur Wi-Fi (802.11 brut).
- Capture distante ou agent multi-postes (c'est le rôle d'Arpent).
- Blocage ou remédiation active : Tamis observe seulement, il ne bloque rien.

## 2. Public et cas d'usage

| Cas | Ce que Tamis apporte |
|---|---|
| Technicien sur un poste suspect | « Ce poste fait des requêtes LLMNR vers `wpad` et un hôte inconnu y répond » |
| Audit rapide d'un poste ou d'un serveur | Liste des applis qui négocient encore du TLS 1.0 et des serveurs qui l'acceptent |
| Dépannage réseau | Qui sature le lien, quels processus, quelles destinations |
| Pédagogie | Voir le DNS, l'ARP et le ClientHello « en vrai », décodés champ par champ |

## 3. Capture : choix du backend

L'architecture accepte plusieurs backends derrière une même interface `Source`.

| Backend | Couche 2 (ARP, NDP) | Pilote requis | Remarques |
|---|---|---|---|
| **Npcap** (`wpcap.dll`) | ✅ | Npcap installé par l'utilisateur | Référence. Filtres BPF côté noyau, mode promiscuous. **Licence : on ne peut pas embarquer l'installeur Npcap sans licence OEM**, Tamis le détecte et renvoie vers npcap.com. |
| **Raw socket `SIO_RCVALL`** | ❌ (IP uniquement) | Aucun, admin requis | Repli sans dépendance. Pas d'ARP ni de NDP : ces détecteurs sont alors désactivés, et l'outil le dit clairement. |
| **PktMon via ETW** (piste) | ✅ | Aucun (intégré à Windows 10 2004+) | Capture couche 2 sans pilote tiers, via le provider `Microsoft-Windows-PktMon` en temps réel. À prototyper : ce serait le meilleur compromis « portable ». |

**Décision** : on investit dans **PktMon via ETW**.
- Ordre de sélection automatique : **Npcap** s'il est installé (meilleures perfs, filtres BPF), sinon **PktMon ETW** (couche 2 complète, zéro installation), sinon **raw socket** (dernier recours, détecteurs ARP/NDP désactivés).
- L'utilisateur peut forcer un backend (`--source npcap|pktmon|rawsock`) et le backend actif s'affiche en permanence dans la GUI.
- PktMon ETW : session temps réel sur le provider `Microsoft-Windows-PktMon`, filtres PktMon posés par interface et protocole pour limiter le volume, récupération des trames brutes dans les événements (en-tête PktMon à retirer avant de passer à `decode/ethernet`). Prérequis : admin et Windows 10 2004+ / Server 2022. Une seule session PktMon peut tourner à la fois sur la machine : il faut détecter et signaler une session déjà ouverte (`pktmon status`).
- Consommateur ETW en Go pur via `x/sys/windows` (`StartTrace`, `EnableTraceEx2`, `OpenTrace`/`ProcessTrace` avec callback). Une bibliothèque existante peut servir de base, à évaluer en phase 0. Ce consommateur sert aussi pour `Kernel-Network` et `DNS-Client` (§6) : on l'écrit une fois, on l'utilise trois fois.

**Côté Go** : charger `wpcap.dll` dynamiquement (`syscall`/`x/sys/windows`) **sans cgo**, pour garder une compilation croisée simple depuis le VPS. À vérifier : `gopacket/pcap` le fait déjà sous Windows. On peut l'utiliser pour la capture seule et écrire nos propres décodeurs.

## 4. Décodage des paquets (le cœur technique)

Les décodeurs sont **écrits à la main, sans allocation sur le chemin chaud**, et travaillent sur des `[]byte` avec des vues par offset. C'est l'intérêt du projet : comprendre chaque octet.

```
Ethernet II ─┬─ 802.1Q (VLAN, ignoré mais décodé)
             ├─ ARP
             ├─ IPv4 ─┬─ TCP ─┬─ TLS record → Handshake → ClientHello / ServerHello
             │        │       └─ DNS sur TCP (préfixe de longueur 2 octets)
             └─ IPv6 ─┤  UDP ─┬─ DNS (53), mDNS (5353), LLMNR (5355)
                      │       ├─ NBT-NS (137), SSDP (1900), DHCP (67/68), DHCPv6 (546/547)
                      │       └─ QUIC Initial (443) → v2
                      └─ ICMPv6 → NDP (RA, NS/NA)
```

Points d'attention :
- **IPv6** : parcourir la chaîne d'en-têtes d'extension (Hop-by-Hop, Routing, Fragment…) avant d'atteindre TCP/UDP.
- **DNS** : gérer la compression des noms (pointeurs `0xC0`), avec une protection contre les boucles et une profondeur maximale.
- **TLS** : le `legacy_version` du ClientHello vaut `0x0303` même en TLS 1.3. La version réellement proposée se lit dans l'extension `supported_versions`, et la version **négociée** dans le ServerHello. Il faut aussi extraire SNI, ALPN, suites et empreinte **JA4** (JA3 en option).
- **Réassemblage TCP minimal** : seulement ce qu'il faut pour un ClientHello ou ServerHello réparti sur plusieurs segments, avec un tampon borné par flux (par exemple 16 Ko) et un délai d'expiration.
- **Robustesse** : chaque décodeur est soumis au fuzzing (`go test -fuzz`). Un paquet malformé ne doit jamais faire planter l'outil.

## 5. Détecteurs

| Détecteur | Signal | Sévérité |
|---|---|---|
| **DNS en clair** | Requêtes UDP/TCP 53 sortantes : domaines, résolveur utilisé, taux de NXDOMAIN. DoH et DoT (853) sont détectés et signalés comme information positive. | Info / Faible |
| **TLS obsolète** | ClientHello ou ServerHello en SSL 3, TLS 1.0 ou 1.1 → processus, SNI, IP serveur. Suites faibles (RC4, 3DES, NULL, EXPORT). | Élevée |
| **ARP suspect** | Changement d'association IP↔MAC (surtout pour la **passerelle**), une MAC qui revendique plusieurs IP, réponses non sollicitées en rafale, ARP gratuit répété. La référence est la table ARP système (`GetIpNetTable2`) prise au démarrage. | Critique si passerelle |
| **LLMNR / NBT-NS / mDNS** | Requêtes émises par le poste (configuration à durcir, cf. Aplomb) et **réponses d'un hôte tiers** à un nom qui ne devrait pas exister (`wpad`, fautes de frappe) : signature de Responder. | Moyenne / Critique |
| **IPv6 hostile** | RA d'un routeur inattendu, serveur DHCPv6 qui répond sur un réseau censé être IPv4 uniquement (signature mitm6). | Critique |
| **Broadcasts bruyants** | Taux par source et par protocole (SSDP, mDNS, NetBIOS, DHCP), top des émetteurs, seuils configurables. | Info |
| **Topologie par processus** | Table des flux (5-uplet → PID → exe → domaine/SNI → octets/paquets). | — |

Chaque alerte contient : horodatage, détecteur, sévérité, preuve (champs décodés), **explication en une phrase** et piste de remédiation (renvoi vers Aplomb quand il s'agit d'un réglage Windows).

## 6. Corrélation avec les processus

Deux sources, combinées :
1. **`GetExtendedTcpTable` / `GetExtendedUdpTable`** (`*_OWNER_PID_ALL`) interrogés à intervalle court, avec un cache 5-uplet → PID. C'est simple, mais les connexions très brèves passent entre les mailles.
2. **ETW `Microsoft-Windows-Kernel-Network`** : événements d'envoi et de réception avec PID, en temps réel. Ils comblent les trous laissés par l'interrogation périodique. En bonus, **ETW `Microsoft-Windows-DNS-Client`** dit quel processus a demandé quel nom, y compris quand la réponse vient du cache.

Le PID est résolu en chemin d'exe, éditeur signé et service hôte (pour les `svchost`). Les flux sans PID retrouvé sont étiquetés « inconnu » plutôt qu'attribués au hasard.

## 7. Interface et sorties

- **GUI Wails** (WebView2, frontend Svelte + Vite) :
  - **Premier écran** : choix de l'interface (nom, IP, débit en direct), du backend de capture et du **mode promiscuous** (case à cocher visible, décochée par défaut, avec une phrase sur ce que ça change et sur le cadre légal). Bouton « Démarrer ».
  - Quatre onglets : *Alertes*, *Flux par processus*, *DNS*, *Bruit*. Filtres, recherche, pause/reprise, détail d'un paquet décodé champ par champ.
  - Le backend Go pousse des **lots agrégés** au frontend via les événements Wails (par exemple toutes les 250 ms), jamais un événement par paquet.
  - Élévation : manifeste `requireAdministrator` (UAC au lancement).
- **CLI** (même binaire, sans fenêtre) : `tamis capture -i Ethernet --duration 5m --report rapport.html`, pour les scripts et les serveurs sans bureau.
- **Exports** : NDJSON des événements (consommable par un SIEM ou par jq), **rapport HTML** autonome de fin de session, **pcapng filtré** optionnel des seuls paquets ayant déclenché une alerte, pour ouvrir la preuve dans Wireshark.
- **Langues** : FR + EN, comme le reste de la famille.

## 8. Vie privée et cadre légal

- Par défaut, **aucune charge utile n'est conservée** : seulement les métadonnées listées plus haut. Le pcapng d'alerte est optionnel et explicite.
- Option `--anonymize` : hachage des IP et MAC tierces dans les exports.
- Avertissement au premier lancement : n'écouter que des réseaux qu'on administre ou pour lesquels on a une autorisation. En Belgique, l'interception de communications de tiers est punie par le Code pénal (art. 314bis). Le mode promiscuous est **proposé dès le premier écran**, décoché par défaut. Le cocher affiche le rappel légal une fois par session.

## 9. Architecture

```
main.go / app.go     point d'entrée Wails (GUI) + bascule CLI si arguments
frontend/            Svelte + Vite (écrans GUI)
internal/etw         consommateur ETW générique (PktMon, Kernel-Network, DNS-Client)
internal/source      Npcap | PktMonETW | RawSocket  (interface Source)
internal/decode      ethernet, arp, ipv4, ipv6, tcp, udp, dns, tls, ndp, nbns, llmnr…
internal/flow        table de flux, réassemblage TCP borné, expiration
internal/proc        corrélation PID (iphlpapi + ETW), cache
internal/detect      un détecteur par fichier, interface Detector
internal/sink        gui (événements Wails), ndjson, html, pcapng
internal/i18n        FR / EN
testdata/pcap        captures de référence (une par scénario d'attaque)
```

Pipeline : `Source → ring buffer → décodage → flow → [détecteurs en parallèle] → bus d'événements → sinks`. La capture ne doit jamais attendre l'affichage : si la GUI rame, on agrège plutôt que de perdre des paquets.

Tout le code spécifique à Windows est isolé derrière des build tags (`_windows.go`). Le décodage, les flux et les détecteurs restent portables et testables sous Linux sur la devbox, en rejouant des pcap.

## 10. Stack et conventions

- **Go**, sans cgo, binaire unique `tamis.exe` (amd64 + arm64).
- **Wails v2** + Svelte/Vite pour la GUI, comme Cadastre. Compilation croisée Windows depuis la devbox : `wails build -platform windows/amd64,windows/arm64`.
- Licence **GPL-3.0**, dépôt public `maxb1906/tamis` (à créer).
- Développement et compilation croisée sur le VPS Oracle, tests de capture réels sur un poste Windows.
- Objectifs de performance : **100 000 paquets/s sans perte** sur un portable courant, moins de 50 Mo de RAM sur une session d'une heure, moins de 5 % d'un cœur au repos.

## 11. Stratégie de test

- **Corpus pcap** de référence : ARP spoofing (arpspoof/ettercap), Responder, mitm6, clients TLS 1.0, DNS volumineux, fragments IPv6. Chaque détecteur a un test qui rejoue un pcap et attend des alertes précises.
- **Fuzzing** de chaque décodeur.
- **Bancs de performance** (`go test -bench`) sur le pipeline complet avec un pcap de 1 Go.
- **Lab** : deux VM et un switch virtuel sur le homelab pour rejouer les attaques en conditions réelles.

## 12. Feuille de route

| Phase | Contenu | Critère de sortie |
|---|---|---|
| **0 — Squelette** | Projet Wails, CLI, interface `Source`, lecteur pcap/pcapng (source de test), CI | `wails build` Windows OK depuis la devbox |
| **1 — Socle** | Ethernet/IPv4/IPv6/TCP/UDP, table de flux, sortie NDJSON | Rejoue un pcap sans erreur, fuzzing propre |
| **1b — Capture** | Consommateur ETW générique, backend PktMon, backend Npcap sans cgo, raw socket | Capture live sur un poste Windows avec les trois backends, sélection automatique |
| **2 — Protocoles** | DNS, ARP, LLMNR/NBT-NS/mDNS, TLS ClientHello/ServerHello + JA4 | Tous les champs attendus extraits sur le corpus |
| **3 — Détecteurs** | Les 7 détecteurs, sévérités, explications FR/EN | Chaque pcap d'attaque déclenche la bonne alerte, zéro faux positif sur une capture « saine » de 30 min |
| **4 — Processus** | iphlpapi + ETW, résolution exe/service | Plus de 95 % des flux TCP attribués à un PID |
| **5 — GUI & rapport** | Premier écran (interface, backend, promiscuous), onglets, filtres, rapport HTML, pcapng d'alerte | Utilisable par un tiers sans lire la doc |
| **v2** | QUIC Initial (déchiffrement des clés dérivées du DCID, RFC 9001), SNI QUIC, ECH détecté, pont avec Arpent | — |

## 13. Risques

| Risque | Parade |
|---|---|
| Npcap absent ou licence bloquante pour la redistribution | Détection et lien d'installation, repli raw socket ou PktMon |
| Réseau commuté : on ne voit que son trafic et les broadcasts | Le dire dans l'interface. C'est suffisant pour l'ARP spoofing qui *vise* le poste et pour tout le trafic local |
| Faux positifs ARP (failover VRRP/HSRP, Wi-Fi qui change de point d'accès) | Liste blanche, seuil de répétition, sévérité réduite si la nouvelle MAC est stable |
| ETW verbeux et coûteux | Mots-clés filtrés au niveau de la session, désactivable |
| PktMon : format d'événement peu documenté, une seule session à la fois | Spike tôt (phase 1b), tests sur plusieurs builds Windows, message clair si une session PktMon est déjà active |
| Capture impossible à tester sur la devbox (Linux ARM) | Source « pcap rejoué » pour tout le pipeline, tests Windows manuels avec une checklist |
| Antivirus qui signale un « sniffer » | Binaire signé à terme, README clair, pas d'injection ni de comportement furtif |

## 14. Liens avec la famille

- **Aplomb** : quand Tamis voit LLMNR, NBT-NS ou TLS 1.0 actifs, il renvoie vers le contrôle Aplomb correspondant (désactivation par GPO ou registre).
- **Arpent** : Tamis fournit une vue « depuis l'intérieur d'un poste » qui complète le scan de sous-réseau. Plus tard, on pourra importer les découvertes passives (hôtes vus en ARP/mDNS) dans l'inventaire Arpent.
- **Jalon** : Tamis observe passivement, Jalon teste activement. Les deux partagent les décodeurs DNS et TLS, à mettre dans un module commun.

## 15. Décisions (26/11/2026)

1. **Nom** : Tamis.
2. **Repli sans Npcap** : investissement dans PktMon ETW. Ordre : Npcap → PktMon → raw socket.
3. **Interface** : GUI Wails (comme Cadastre) + CLI dans le même binaire.
4. **Mode promiscuous** : proposé dès le premier écran, décoché par défaut, avec un rappel légal.
