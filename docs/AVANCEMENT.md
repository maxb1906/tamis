# Avancement — Tamis

## État au 26/11/2026 : v1 complète côté code, phases 0 à 5

Toutes les phases de la feuille de route (§12) sont implémentées. Sur la devbox :
`go vet ./...` (Linux, windows/amd64, windows/arm64), `go test ./...`, `make fuzz` et
`wails build -platform windows/amd64,windows/arm64` passent.

Ce qui ne peut être validé que sur un vrai Windows (capture live, PktMon, ETW, UAC,
taux d'attribution des PID, performance réelle) est listé dans
[TESTS-WINDOWS.md](TESTS-WINDOWS.md) : **c'est la prochaine étape**.

| Phase | État | Critère de sortie |
|---|---|---|
| 0 — Squelette | ✅ | `wails build` Windows OK depuis la devbox |
| 1 — Socle | ✅ | rejeu sans erreur, fuzzing propre |
| 1b — Capture | ✅ code / ⏳ Windows | capture live avec les trois backends : à vérifier (TESTS-WINDOWS §2-5) |
| 2 — Protocoles | ✅ | champs extraits sur le corpus (tests `internal/decode`, `internal/engine`) |
| 3 — Détecteurs | ✅ | chaque pcap d'attaque déclenche la bonne alerte ; zéro alerte ≥ Moyenne sur la capture saine de 30 min |
| 4 — Processus | ✅ code / ⏳ Windows | > 95 % des flux TCP attribués : à mesurer (TESTS-WINDOWS §7) |
| 5 — GUI & rapport | ✅ code / ⏳ Windows | « utilisable par un tiers sans lire la doc » : à faire évaluer |

## Contenu
- `internal/source` : interface `Source`, lecteur/écrivain pcap et pcapng, backends Npcap (wpcap.dll sans cgo), PktMon (ETW), raw socket (SIO_RCVALL), sélection automatique.
- `internal/etw` : consommateur ETW temps réel générique en Go pur (StartTrace/EnableTraceEx2/OpenTrace/ProcessTrace), dispositions mémoire vérifiées à la compilation.
- `internal/decode` : Ethernet/802.1Q, ARP, IPv4, IPv6 (chaîne d'extensions bornée), TCP, UDP, ICMPv6/NDP, DNS (compression, anti-boucle), NBT-NS, TLS ClientHello/ServerHello (multi-records, SSLv2), JA4 (vecteur officiel vérifié), JA3, DHCP, DHCPv6, SSDP. Zéro allocation vérifiée par test.
- `internal/flow` : table de flux bornée (LRU), réassemblage TCP minimal (16 Ko, 10 s), défragmentation IP bornée.
- `internal/detect` : les 7 détecteurs.
- `internal/proc` : cache 5-uplet → PID, GetExtendedTcp/UdpTable toutes les 250 ms, ETW Kernel-Network et DNS-Client, exe/éditeur/services.
- `internal/netinfo`, `internal/winnet` : adresses, passerelles, table ARP système (GetIpNetTable2), mode IPv6.
- `internal/sink` : NDJSON, collecteur (lots GUI), rapport HTML, pcapng d'alerte, console ; `internal/anon` ; `internal/dissect` (vue champ par champ).
- `internal/cli` (capture, read, interfaces, version) ; `internal/gui` + `frontend/` (Svelte 5) ; `main_windows.go` (Wails + AttachConsole pour la CLI).
- Corpus `testdata/pcap` (8 scénarios) généré par `go run ./tools/genpcap`, vérifié à jour par un test.

## Mesures (devbox ARM64, 2 cœurs)
- Pipeline complet (décodage + flux + 7 détecteurs + collecteur) : ~825 000 paquets/s sur le corpus (objectif 100 000).
- Décodeurs : 0 allocation par paquet. Les allocations restantes (~3,7 par paquet sur un corpus où presque chaque paquet est DNS/TLS/ARP) viennent de la production d'événements (noms DNS, alertes), pas du décodage.
- Mémoire : anneau de 4096 paquets à tampons de 2 Ko extensibles (8 Mo), tables bornées (65 536 flux, 20 000 noms DNS, 5 000 alertes dans le collecteur).

## Décisions techniques prises en route
- **Détecteurs séquentiels** dans le goroutine de traitement plutôt qu'en parallèle (cadrage §9) : pas de copie des trames, pipeline déjà 8× au-dessus de l'objectif. Simple et réversible.
- **Horloge des détecteurs = horodatage des paquets** : le rejeu d'un pcap est déterministe.
- **Corpus synthétique** : pas d'outils d'attaque réels sur la devbox. Les scénarios reproduisent le comportement d'arpspoof, Responder et mitm6. À compléter par de vraies captures du lab (TESTS-WINDOWS §6).
- **« Faux positif » = alerte de sévérité ≥ Moyenne.** L'alerte Faible « DNS en clair » reste attendue sur une capture saine : c'est un constat, pas une erreur.
- **Topologie par processus** : c'est le détecteur qui associe domaine (réponses DNS), SNI, ALPN, version TLS et JA4 à chaque flux. Il ne lève pas d'alerte (sévérité « — » dans le cadrage).
- **Suites faibles proposées par un client** parmi des suites fortes : Faible (fréquent avec SChannel). N'offrir que des suites faibles : Élevée. Suite faible **choisie** par un serveur : Élevée.
- **ARP** : la sévérité baisse (Moyenne) si l'ancienne MAC s'est tue depuis plus d'une minute (remplacement de matériel probable) ; MAC VRRP/HSRP → Info.
- **mDNS** : seuls les enregistrements A/AAAA de la section Answer comptent pour la détection d'usurpation (les annonces de services des imprimantes sont normales).
- **IPv6** : réseau considéré « IPv4 seul » quand le poste n'a pas de route IPv6 par défaut. Dans ce cas, tout RA ou serveur DHCPv6 est suspect. En rejeu sans information (`--ipv6 unknown`), le premier routeur vu sert de référence.
- **PktMon** : pktmon.exe démarre le pilote (`--comp nics --log-mode memory`), Tamis lit les trames dans sa propre session ETW. Format de l'événement 160 décodé à la main, sans TDH (plus rapide). C'est l'hypothèse la plus fragile : à valider en priorité (TESTS-WINDOWS §3).
- **Éditeur des exécutables** : signature Authenticode intégrée seulement. Les binaires Windows signés par catalogue restent sans éditeur.
- **Fragments IP** : la couche 4 n'est décodée qu'après réassemblage (le premier fragment compris).
- **Dissecteur** : noms de champs en vocabulaire protocolaire anglais (comme Wireshark), identiques en FR/EN.
- **Bindings Wails** : le frontend appelle `window.go.gui.App.*` directement. Les fichiers `wailsjs` générés ne sont pas versionnés.
- **Rejeu dans la GUI** (« Ouvrir une capture ») : ajouté pour la pédagogie et l'analyse a posteriori, hors cadrage strict.

## Reste / pistes
- Dérouler TESTS-WINDOWS.md et corriger ce qui en sort (PktMon surtout).
- Remplacer le corpus synthétique par de vraies captures du lab, et ajouter un banc sur un pcap de 1 Go (§11).
- Release signée (GoReleaser + signature de code), dépôt public `maxb1906/tamis` à créer.
- v2 : QUIC Initial (RFC 9001), SNI QUIC, ECH, pont avec Arpent.

## 2026-11-30 — Mode suite (console Géomètre)

`tamis suite info --json` / `tamis suite run --profile capture` (contrat `github.com/maxb1906/socle/suite` v0.1.0) : capture PktMon par défaut (pas de dépendance à Npcap), durée bornée (5 min par défaut, 30 min au plus), sans promiscuous ni charge utile ; rapport HTML, alertes NDJSON et pcapng des paquets d'alerte dans `--out`. Paramètre `replay` pour rejouer un pcap (tests). À vérifier sous Windows : capture PktMon réelle lancée à distance par WinRM (voir le protocole de lab de Géomètre).

## Réorganisation des suites (2026-12-01)

Cahier des charges : `socle/docs/REORGANISATION.md` (branche `reorg`).
- **Tamis passe dans la suite de dépannage Casse** (dépôt inchangé).
- Contrat **suite v2** (`github.com/maxb1906/socle/v2`, `replace ../socle` jusqu'à la publication) : `result.json` v2, textes FR/NL/EN.
- **Néerlandais** : `internal/i18n/locales/nl.json` complet (interface, rapport, alertes, CLI).
- **Codes de sortie de la CLI** alignés sur le contrat v2 : 3 erreur d'exécution (au lieu de 1), 7 mauvaise utilisation (au lieu de 2).
