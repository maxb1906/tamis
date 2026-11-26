# Tests à dérouler sur un vrai Windows

Ce qui suit ne peut pas être vérifié sur la devbox (Linux ARM64, pas de capture live). Binaires : `build/bin/tamis-amd64.exe` / `tamis-arm64.exe` (`make gui`). Pour chaque point, noter la build de Windows (`winver`) et le résultat dans la colonne de droite ou dans une issue.

## 0. Démarrage
- [ ] Double-clic sur `tamis.exe` → invite UAC (manifeste `requireAdministrator`), puis fenêtre Tamis.
- [ ] Sans WebView2 (Windows 10 ancien) : message d'installation de WebView2.
- [ ] Langue détectée (FR sur un Windows français, EN sinon) ; bascule FR/EN en haut à droite, alertes déjà affichées retraduites.
- [ ] `tamis.exe version` et `tamis.exe interfaces` dans une console (cmd / PowerShell) : la sortie s'affiche dans la console (AttachConsole) ; `tamis.exe interfaces > out.txt` écrit bien dans le fichier.

## 1. Premier écran
- [ ] La liste des interfaces montre nom, description, IP et un débit qui bouge chaque seconde.
- [ ] L'interface portant la route par défaut est présélectionnée.
- [ ] Backends : Npcap marqué indisponible avec le lien npcap.com quand il n'est pas installé ; disponible avec sa version sinon.
- [ ] Cocher « Mode promiscuous » ouvre le rappel légal ; « Annuler » laisse la case décochée ; « J'ai l'autorisation » la coche. Le rappel ne réapparaît plus dans la session.

## 2. Backend Npcap (Npcap installé)
- [ ] `tamis capture --source npcap -i Ethernet --duration 1m` : paquets comptés, alertes DNS en clair, flux.
- [ ] `--filter "udp port 53"` : seuls les flux DNS apparaissent ; un filtre invalide donne un message clair.
- [ ] ARP vu (onglet Bruit, protocole ARP) : couche 2 OK.
- [ ] Mode promiscuous coché : la pastille « Mode promiscuous » apparaît dans l'en-tête.
- [ ] Arrêt (bouton Arrêter / Ctrl+C) en moins d'une seconde, sans plantage.

## 3. Backend PktMon (sans Npcap, Windows 10 2004+)
- [ ] `tamis capture --source pktmon --duration 1m` démarre (`pktmon status` montre une capture pendant la session).
- [ ] Des trames Ethernet arrivent (ARP visible) — **point le plus incertain** : vérifier que les événements 160 « Frame » arrivent dans la session `Tamis-PktMon` alors que pktmon tourne en `--log-mode memory`. Sinon, essayer `pktmon start --capture --comp nics --pkt-size 0 -m real-time` dans une autre console et noter ce qui marche.
- [ ] Le format de l'événement 160 correspond à `ParsePktMonFrame` (en-tête de 34 octets, puis trame) : les adresses affichées sont cohérentes. Sinon, faire `pktmon etl2pcap` d'une capture courte et la joindre pour corriger le décodage.
- [ ] Pas de doublons (un même paquet compté une fois malgré plusieurs composants).
- [ ] À l'arrêt, `pktmon status` indique qu'aucune capture ne tourne ; `logman query -ets` ne liste plus `Tamis-PktMon`.
- [ ] Avec une session PktMon déjà lancée à la main (`pktmon start --capture`), Tamis affiche « une session PktMon est déjà active ».
- [ ] Remarque : PktMon capture sur toutes les cartes (`--comp nics`), l'interface choisie n'est pas filtrée. À confirmer / améliorer.

## 4. Backend raw socket
- [ ] `tamis capture --source rawsock --duration 1m` : trafic IPv4 (et IPv6 si l'interface a une adresse globale).
- [ ] Bandeau « sans couche 2 » et « Détecteurs désactivés : arp » dans l'interface et le rapport.
- [ ] Le pare-feu Windows ne bloque pas la réception (sinon noter la règle nécessaire).

## 5. Sélection automatique
- [ ] Npcap installé → `npcap` ; Npcap désinstallé → `pktmon` ; PktMon occupé → `rawsock`. Le backend actif s'affiche dans l'en-tête.

## 6. Référence réseau (iphlpapi)
- [ ] `GetIpNetTable2` : la passerelle et sa MAC sont dans la référence (forcer une alerte en lançant `arpspoof`/`ettercap` depuis une VM du lab → « La MAC de la passerelle a changé », Critique).
- [ ] Réseau sans IPv6 routé : mitm6 depuis une VM → « Attaque mitm6 », Critique. Réseau avec IPv6 : le RA du vrai routeur ne déclenche rien.
- [ ] Responder depuis une VM, puis `\\wpad` ou `\\fautedefrappe` depuis l'Explorateur → alertes LLMNR/NBT-NS + « Réponse LLMNR suspecte », Critique.
- [ ] Client TLS 1.0 (ex. PowerShell 5 `[Net.ServicePointManager]::SecurityProtocol='Tls'` vers un serveur qui l'accepte) → alertes TLS obsolète client et serveur avec le processus `powershell.exe`.

## 7. Corrélation processus
- [ ] Onglet « Flux par processus » : plus de 95 % des flux TCP attribués à un PID (navigation web pendant 5 min, compter les « inconnu »).
- [ ] Connexions brèves (`curl` en boucle) attribuées grâce à ETW Kernel-Network ; `--no-etw` fait baisser le taux (pour comparaison).
- [ ] Vérifier sur 2-3 événements que la disposition `PID, size, daddr, saddr, dport, sport` de Kernel-Network est correcte (sinon les PID seraient incohérents).
- [ ] `svchost.exe` affiche ses services ; un exécutable signé (navigateur) affiche son éditeur. Les binaires Windows signés par catalogue n'ont pas d'éditeur (limite connue).
- [ ] Onglet DNS : le processus demandeur (ETW DNS-Client) apparaît au lieu de svchost pour les résolutions d'un navigateur.

## 8. Exports
- [ ] « Rapport HTML… » : fichier autonome lisible hors ligne, en FR et EN.
- [ ] Option « Conserver les paquets d'alerte » + « Paquets d'alerte… » après l'arrêt : pcapng qui s'ouvre dans Wireshark, commentaires « Tamis alerte #… » visibles.
- [ ] `--ndjson -` | `jq .` fonctionne ; `--anonymize` remplace les IP/MAC tierces dans le NDJSON et le rapport.

## 9. Performance
- [ ] Session d'une heure en usage normal : mémoire < 50 Mo (Gestionnaire des tâches), CPU < 5 % au repos.
- [ ] Débit soutenu (iperf3 à 1 Gbit/s) : compteur « perdus » à 0 ou faible ; la GUI reste fluide (lots toutes les 250 ms).
- [ ] Antivirus / Defender : noter toute détection du binaire.
