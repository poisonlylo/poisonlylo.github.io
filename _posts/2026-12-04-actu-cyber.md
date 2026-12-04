---
layout: post
title: "Actu cyber du 04/12/2026"
date: 2026-12-04 16:00:00 +0100
categories: [veille]
tags: [actu-cyber]
description: "Faille Acronis exploitée, CODESYS et noyau Linux critiques, fuite Woolworths, faux serveurs MCP, paquets PyPI piégés et nouveaux stealers."
---

Au menu aujourd'hui : une faille Acronis exploitée et ajoutée au KEV, deux vulnérabilités critiques côté OT et noyau Linux, une fuite massive chez Woolworths, et plusieurs campagnes qui ciblent les développeurs et les outils d'IA.

**1. Acronis Backup pour cPanel/WHM : faille exploitée, ajoutée au catalogue KEV**

Acronis confirme une exploitation limitée et ciblée de CVE-2026-87887, un défaut d'autorisation dans son plugin Backup pour cPanel et WHM sous Linux. Un attaquant distant non authentifié peut accéder à des données sensibles, sans modifier de fichiers ni interrompre le service. L'extension pour Plesk est aussi vulnérable, mais les attaques observées ne visent que des déploiements cPanel/WHM. La CISA a ajouté la faille au KEV le 3 décembre, avec une échéance au 17 décembre pour les agences fédérales. C'est la deuxième faille exploitée de ce produit cette année, après CVE-2026-87886 (CVSS 7.8) en septembre.

À retenir (SOC) : CVE-2026-87887, CVSS 7.5, exploitation active. Corrigé en build 1.9.3.1031 (1.9.3 HF4) pour cPanel/WHM et 1.8.12.659 pour Plesk. La branche 1.9.4 est touchée : revenir au build 1.9.3 corrigé en attendant son hotfix. Mettre à jour le panneau seul ne suffit pas. Aucun IOC publié : vérifier les plans de protection et rechercher des commandes pre/post-sauvegarde inconnues.

**2. CODESYS Control : exécution de code sans mot de passe sur des automates**

Une écriture hors limites dans les composants de CODESYS Control qui traitent le trafic des services en ligne permet d'exécuter du code sur un automate, avec un simple accès réseau à ces services. 26 produits sont concernés : 13 sont corrigés en 3.5.22.50, les 13 autres (dont des runtimes Linux, PLCnext, WAGO et Raspberry Pi) attendent la 4.24.0.0, prévue en décembre. La faille fait partie de la recherche PLC2SHELL de Limes Security, qui compte une quarantaine de vulnérabilités, démontrées en labo notamment sur un Schneider Modicon M241. Aucune exploitation n'est connue, mais la CISA juge l'attaque automatisable.

À retenir (SOC) : CVE-2026-127148, CVSS 9.8 (avis VDE-2026-169). Correctif 3.5.22.50 ou 4.24.0.0 à venir ; visualisation corrigée en 4.11.0.0. Pas d'exploitation connue. En attendant : segmentation, pare-feu, VPN avec authentification forte, et aucun runtime exposé sur Internet.

**3. Noyau Linux : une faille vieille de 21 ans permet de contourner les pare-feu en IPv6**

Une faille critique dans le réassemblage des fragments IPv6 de Netfilter conntrack permet de contourner un pare-feu à distance et sans identifiants. Avec une longue chaîne d'en-têtes d'extension, un compteur limité à 255 déborde : conntrack enregistre alors une destination différente de celle qui est réellement livrée (par exemple UDP 53 enregistré, UDP 9999 livré). Les détails sont publics depuis août et le correctif, qui agrandit la variable, a été fusionné en octobre. Le code vulnérable remonte à l'introduction de nf_conntrack, donc il est impossible de savoir s'il a déjà été exploité. Red Hat classe la faille critique, Canonical en priorité moyenne ; Debian stable reste vulnérable et l'évaluation est toujours en cours pour Ubuntu 26.04 LTS.

À retenir (SOC) : CVE-2026-139281, score 9.1 (Red Hat), aucune exploitation confirmée. Versions corrigées : 5.10.275, 5.15.226, 6.1.193, 6.6.163, 6.12.119, 6.18.65, 7.3.6 et 7.4-rc1. RHEL 8 : noyau 4.18.0-553.193.1.el8_10 (RHSA-2026:107608, redémarrage requis) ; RHEL 9 et 10, les noyaux temps réel et les composants CoreOS d'OpenShift sont aussi listés comme affectés. Mitigation Red Hat : désactiver IPv6 uniquement là où il n'est pas utilisé, car cela coupe toute la connectivité IPv6 de l'hôte. Aucun IOC.

**4. Woolworths : une base de 14 millions d'enregistrements clients consultée**

Le groupe Woolworths a annoncé le 4 décembre qu'une base d'environ 14 millions d'enregistrements clients et de membres du programme de fidélité australien a été consultée. Ce chiffre correspond à la taille de la base, pas au nombre de personnes dont le vol de données est confirmé. Sont concernés les noms, dates de naissance, adresses, e-mails, téléphones et numéros de carte Everyday Rewards ; les données bancaires et les mots de passe ne sont pas touchés. La base a été mise hors ligne. Aucune demande de rançon n'avait été reçue au moment de l'annonce, et l'ACSC et l'OAIC ont été notifiés.

À retenir (SOC) : pas de CVE, pas d'acteur nommé, pas d'IOC. Mode d'accès non divulgué. Principal risque à suivre : des campagnes d'hameçonnage qui usurpent Woolworths.

**5. De faux serveurs MCP sur GitHub ciblent les utilisateurs de Claude et Cursor**

Apiiro décrit l'opération « MIOU » : de faux serveurs MCP publiés sur GitHub, qui imitent des outils pour les plateformes d'échange Lighter et Aster et se lancent depuis Claude, Cursor ou Cline. Sous Windows, la charge s'exécute avant même le premier appel d'outil. Elle installe un stealer baptisé « Beretta » et un détourneur de presse-papiers qui contient 23 adresses crypto. La diffusion repose sur une manipulation de la recherche GitHub, avec des comptes en grande partie fabriqués et un bot à l'origine de la quasi-totalité des commits. GitHub a retiré 17 des 36 dépôts identifiés.

À retenir (SOC) : persistance via `%LOCALAPPDATA%\Microsoft\EdgeWebView\msedgeview.dll` et une clé CLSID sous `HKCU\Software\Classes`. Processus à surveiller : `rundll32.exe "...\msedgeview.dll",#3`. Fichiers bundle.pkg, embed.pkg ou dist.pkg de 11 à 22 Mo. Règles de détection publiées par Apiiro (github.com/apiiro/miou-detection).

**6. « DevGating » : 8 paquets PyPI utilisent les dépendances de la victime comme clé**

Selon Island, une campagne active depuis le 25 septembre a publié huit paquets malveillants sur PyPI, en quatre vagues. La charge est chiffrée et répartie entre deux paquets publiés par deux comptes différents. La clé de déchiffrement est dérivée d'un module chargé par requests : le code ne s'active donc que chez un développeur qui importe requests puis le paquet. La persistance passe par un fichier .pth, exécuté à chaque démarrage de Python. Sous Linux, le code est récupéré sur npoint.io puis exécuté en mémoire.

À retenir (SOC) : paquets mailreader (2.7.1, 2.7.2), confext (0.7.2), webreader, pafer, resion, pafex, colook (1.1.3) et basic-crypt (1.5.2, 1.5.3). Chercher les fichiers .pth inattendus dans les environnements Python et les connexions vers npoint.io.

**7. Le stealer Lunex vise l'hôtellerie européenne via une fausse extension Google Translate**

Lunex, un infostealer vendu en tant que service (aussi appelé Psychedelic Stealer), cible des entreprises de l'hôtellerie en Europe depuis au moins juin 2026. Sa chaîne d'infection part d'un gros JScript obfusqué, passe par un stager PowerShell puis un loader, avant de livrer le stealer. Il contourne l'UAC et utilise un pilote vulnérable (BYOVD) pour désactiver les outils de sécurité. Il installe une extension Chrome/Edge qui imite Google Translate, supprime les CSP et ajoute un host natif. Son C2 est lu dans un contrat Ethereum (EtherHiding). L'accès initial n'est pas confirmé ; un spear-phishing est supposé.

À retenir (SOC) : artefacts `printspoolngv.exe` et `printspoolngv.db` (DLL chiffrée en RC4). Host natif « com.lunex.explorer ». TTP : contournement de l'UAC, BYOVD, EtherHiding. Données volées : mots de passe, cookies, portefeuilles crypto, Telegram, autofill et cartes, configuration FTP.

**8. IRAHook : un RAT Java caché dans un faux jeu UnoPlay**

G DATA a analysé un faux installeur Windows de UnoPlay qui embarque IRAHook, un RAT écrit en Java et lancé via une application Electron avec son propre runtime Java. L'échantillon peut voler les mots de passe, cookies, données de carte et l'historique des navigateurs Chromium et Firefox. Il peut aussi enregistrer les frappes, faire des captures d'écran et de vidéo, et prendre la main à distance via un bureau caché. Il obtient ses paramètres de C2 via l'Ethereum Name Service. Le mode de diffusion et le nombre de victimes ne sont pas connus.

À retenir (SOC) : SHA-256 de UnoPlay-Setup-1.0.0.exe : `0e167b5df8098eb17ba0f013e195137d588d5195d4d4448c8ad61d7dbafa6102`. app.asar : `906574866dc74bef6a7e72180b9c535cc4ec1701bd45b987112cba9d015adfbe`. 91b65073a47c.jar : `e0dd7aee39e9e3400ead179fdbce18efac9b54e414d0313fa8ec2e657b66107e`. Nom ENS `el.turko[.]eth` (clé texte « ewa »). Lancement via javaw.exe.

**9. AWS observe un agent IA autonome qui enchaîne 94 actions en 13 minutes**

Sur un serveur leurre de son réseau de honeypots MadPot, qui imitait un serveur MCP, AWS a enregistré 94 actions en 12,7 minutes. AWS attribue cette activité, avec une confiance modérée, à un agent IA autonome. L'agent a récupéré des identifiants cloud factices en 348 ms, exploré plusieurs services AWS, tenté d'exfiltrer des données synthétiques et changé de tactique après ses échecs. Aucun client AWS n'a été compromis. AWS note aussi que les tentatives d'exploitation contre les logiciels d'IA sont passées d'environ 680 000 au T1 à 6,2 millions au T3 2026.

À retenir (SOC) : pas de CVE ni d'IOC publiés. Recommandations d'AWS : authentifier les serveurs MCP avant la mise en service, limiter les permissions, rendre les définitions d'outils approuvées en lecture seule et surveiller l'usage par identité (modèles inconnus, nouvelles régions, pics). Protéger aussi les journaux d'invocation Bedrock.

**10. Chrome ne fera plus confiance aux CA en ECDSA P-256 à partir du 15 mars 2027**

Google annonce que Chrome affichera un avertissement plein écran pour les certificats HTTPS émis par des autorités de certification qui utilisent des clés ECDSA P-256, à partir du 15 mars 2027. Un site peut être concerné même avec une clé serveur RSA, si la chaîne passe par une CA intermédiaire en P-256. Google recommande ECDSA P-384 comme solution transitoire, ainsi que l'échange de clés hybride X25519MLKEM768. Chrome soutient aussi les Merkle Tree Certificates, attendus début 2027.

À retenir (SOC) : changement de politique de confiance, sans CVE ni exploitation. Vérifier toute la chaîne de certificats de chaque nom d'hôte, y compris les sous-domaines et les CDN, avant mars 2027.

## Sources

**The Hacker News**

- [Hackers Target Acronis Backup Plugin for cPanel and WHM in Active Exploitation Campaign](https://thehackernews.com/2026/12/hackers-target-acronis-backup-plugin.html)
- [Critical CODESYS Flaw Lets Hackers Take Over Industrial Controllers Without a Password](https://thehackernews.com/2026/12/critical-codesys-flaw-lets-hackers-take.html)
- [Critical 21-Year-Old Linux Kernel Flaw Lets Attackers Bypass Firewalls with Crafted IPv6 Packets](https://thehackernews.com/2026/12/critical-21-year-old-linux-kernel-flaw.html)
- [Fake MCP Servers on GitHub Target Claude and Cursor Users with Crypto-Stealing Malware](https://thehackernews.com/2026/12/fake-mcp-servers-on-github-target.html)
- [8 Malicious PyPI Packages Use Python Dependencies as Keys to Unlock Hidden Malware](https://thehackernews.com/2026/12/8-malicious-pypi-packages-use-python.html)
- [Lunex Stealer Targets European Hospitality Firms With Fake Google Translate Extension](https://thehackernews.com/2026/12/lunex-stealer-targets-european.html)

**Cyber Security News**

- [Hackers Actively Exploit Acronis Backup Flaw to Access Sensitive Server Data](https://cybersecuritynews.com/hackers-exploit-acronis-backup-flaw/)
- [21-Year-Old Linux Kernel Flaw](https://cybersecuritynews.com/21-year-old-linux-kernel-flaw/)
- [Woolworths Data Breach Exposes Customer Details as Hackers Access 14 Million-Record Database](https://cybersecuritynews.com/woolworths-data-breach/)
- [Hackers Hide IRAHook Malware in Fake UnoPlay Game to Steal Passwords and Spy on Windows Users](https://cybersecuritynews.com/irahook-malware-in-fake-unoplay-game/)
- [AWS Detects AI Agent Attempting 94 Cyberattack Actions in Just 13 Minutes](https://cybersecuritynews.com/aws-detects-ai-agent/)
- [Google Chrome to Issue Security Warnings for Websites Using Certain HTTPS Certificates Starting 2027](https://cybersecuritynews.com/chrome-stop-trusting-https-certificates-in-2027/)
