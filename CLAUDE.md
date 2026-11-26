# Tamis — consignes pour Claude

Le cadrage complet est dans `docs/Structure projet.md`. Lis-le en entier avant de coder, et relis la section concernée avant chaque phase.

## Le projet en bref
Sniffer léger et analyseur de protocoles locaux pour Windows : capture (Npcap → PktMon ETW → raw socket), décodage binaire maison (Ethernet, ARP, IPv4/IPv6, TCP/UDP, DNS, TLS ClientHello/ServerHello, LLMNR, NBT-NS, mDNS, NDP, DHCPv6), détecteurs de sécurité, corrélation avec les processus, GUI Wails + CLI.

## Règles
- Go, **sans cgo**. Wails v2 + Svelte/Vite pour la GUI. Licence GPL-3.0. Textes de l'interface en FR + EN (`internal/i18n`).
- Code spécifique à Windows uniquement dans des fichiers `_windows.go`. Le reste (decode, flow, detect, sinks hors GUI) doit compiler et passer les tests sous Linux.
- La devbox est sous Linux ARM64 : pas de capture live ici. Tout le pipeline se teste en rejouant des pcap/pcapng depuis `testdata/pcap`.
- Décodeurs : sans allocation sur le chemin chaud, bornes vérifiées partout, **un test de fuzzing par décodeur**. Un paquet malformé ne doit jamais provoquer de panic.
- Aucune charge utile conservée par défaut. Mode promiscuous décoché par défaut.
- Suis la feuille de route (§12) phase par phase. À la fin de chaque phase : `go vet ./...`, `go test ./...`, `wails build -platform windows/amd64` doivent passer, puis un commit clair en français (`phase N : …`).
- Tiens à jour `docs/AVANCEMENT.md` : phase en cours, ce qui est fait, ce qui reste, décisions techniques prises en route et pourquoi.
- Ce qui ne peut être vérifié que sur un vrai Windows (PktMon, Npcap, ETW, UAC) va dans `docs/TESTS-WINDOWS.md` sous forme de checklist que Maxime déroulera.
- En cas de doute sur un choix qui contredit le cadrage, note-le dans `AVANCEMENT.md` et prends l'option la plus simple et réversible plutôt que de t'arrêter.
