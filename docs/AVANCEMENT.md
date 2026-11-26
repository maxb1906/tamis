# Avancement — Tamis

## État au 26/11/2026 (session interrompue : limite d'usage atteinte)

### Fait (testé sous Linux, `go vet ./...` et `go test ./...` passent)
- **Source** : interface `Source`, lecteur pcap/pcapng (fuzzé), écrivains pcap/pcapng.
- **Décodeurs** (`internal/decode`, sans allocation vérifiée par test, un fuzz par décodeur, tous passés 15 s) :
  Ethernet/802.1Q, ARP, IPv4, IPv6 (chaîne d'extensions bornée), TCP, UDP, ICMPv6/NDP, DNS (compression, anti-boucle),
  NBT-NS, TLS ClientHello/ServerHello (multi-records, SSLv2), JA4 (vecteur officiel de la spec vérifié), JA3, DHCP, DHCPv6, SSDP.
- **Flux** : table bornée LRU, réassemblage TCP minimal (16 Ko, délai), défragmentation IP bornée.
- **Détecteurs** (7) : DNS en clair/NXDOMAIN/DoT/DoH, TLS obsolète + suites faibles, ARP, LLMNR/NBT-NS/mDNS (Responder),
  IPv6 hostile (RA, DHCPv6, mitm6), bruit, topologie.
- **Moteur** : pipeline anneau → décodage → flux → détecteurs → sinks, dédoublonnage des alertes, preuves pcapng.
- **Sinks** : NDJSON, collecteur (lots GUI), rapport HTML autonome, pcapng d'alerte, anonymisation (`internal/anon`), dissecteur champ par champ.
- **Corpus** `testdata/pcap` (généré par `go run ./tools/genpcap`) : arp-spoof, responder, mitm6, tls-legacy, dns-volume,
  ipv6-frag, noisy, healthy (30 min). Chaque scénario d'attaque déclenche les alertes attendues ; zéro alerte ≥ Moyenne sur la capture saine.

### Reste à faire
1. **Catalogues i18n** `internal/i18n/locales/{fr,en}.json` : actuellement vides (`{}`) — à remplir (clés `alert.<code>.title/explain/fix`,
   `field.*`, `value.*`, `severity.*`, `report.*`, `tab.*`, `col.*`, `proc.unknown`, `legal.short`) + test de complétude des clés.
2. **CLI** (`internal/cli`, `tamis capture|read|interfaces|version`, options `--source`, `--report`, `--ndjson`, `--pcap-alerts`, `--anonymize`, `--local-ip`, `--ipv4-only`).
3. **Windows** (`_windows.go`) : consommateur ETW générique, backends Npcap (wpcap.dll sans cgo), PktMon ETW, raw socket SIO_RCVALL,
   sélection auto, `netinfo` (GetIpNetTable2, passerelles), `proc` (GetExtendedTcp/UdpTable, ETW Kernel-Network, DNS-Client, exe/éditeur/services).
4. **GUI Wails** : `main_windows.go`, `wails.json`, manifeste `requireAdministrator`, frontend Svelte (premier écran, 4 onglets, détail paquet), lots toutes les 250 ms via `Collector.TakeBatch`.
5. Makefile, CI GitHub, README FR/EN, `docs/TESTS-WINDOWS.md`, bancs de performance du pipeline, `wails build -platform windows/amd64`.

## Décisions techniques
- Détecteurs exécutés séquentiellement dans le goroutine de traitement (pas de copie des trames ; plus simple, réversible).
- Horloge des détecteurs = horodatage des paquets : le rejeu d'un pcap est déterministe.
- Corpus pcap synthétique (pas d'outils d'attaque réels sur la devbox), généré de façon déterministe et vérifié à jour par un test.
- « Faux positif » = alerte de sévérité ≥ Moyenne ; « DNS en clair » (Faible) reste attendu sur une capture saine.
- Champs du dissecteur en vocabulaire protocolaire anglais (comme Wireshark), identiques en FR/EN.
- Un fragment IP (premier compris) n'est décodé en couche 4 qu'après réassemblage.
