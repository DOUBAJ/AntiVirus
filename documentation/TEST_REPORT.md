# Rapport de tests — Phase 2 (intégration ClamAV)

* Date : 2026-12-10 — Environnement : Linux x86_64, Python 3.13.18, ClamAV 1.5.5, pytest
* Base de signatures : fichier local `.hdb` (format officiel ClamAV) contenant uniquement la signature EICAR
  (le serveur database.clamav.net est bloqué dans cet environnement).
* Résultat : **39 tests réussis / 39** (exécution en utilisateur non-root ; en root le test « fichier protégé » est ignoré car root contourne les permissions).

| Domaine | Tests | Résultat |
|---|---|---|
| Classification des noms de menaces (Trojan, Ransomware, Worm, Adware, Spyware, Heuristics, EICAR) | 9 | ✅ |
| clamscan : EICAR détecté, fichier sain, fichier absent = ERREUR, lot, EICAR dans ZIP, archives désactivables, chemins arabes/espaces | 8 | ✅ |
| clamd (TCP 127.0.0.1) : PING/VERSION, SCAN, INSTREAM, fichier absent, démon arrêté = ERREUR (jamais « sain ») | 7 | ✅ |
| Choix du moteur : base absente ⇒ erreur claire ; clamd préféré | 2 | ✅ |
| ScanJob : comptage réel, progression monotone, aucune modification/suppression des fichiers, annulation, pause/reprise, annulation pendant pause, gros fichier ignoré (pas « sain »), gros fichier 20 Mo analysé, exclusions, boucle de liens symboliques, fichier/dossier protégé = ERREUR, fichier supprimé pendant l'analyse, plantage moteur sans arrêt du scan | 12 | ✅ |
| CLI : scan d'un dossier avec EICAR | 1 | ✅ |

Non testé ici (nécessite Windows) : ACL, USB réelle, build EXE. Prévu phases 4, 6, 10.

# Rapport de tests — Phase 3 (YARA)

* yara-python 4.5.4 — 5 règles prudentes livrées dans `engines/yara-rules/doubaj_base.yar` (licence MIT).
* Résultat global après la phase 3 : **55 tests réussis / 55** (39 phase 2 + 16 phase 3), utilisateur non-root.
* Principe vérifié par les tests : une correspondance YARA donne **SUSPECT** (`confirmed=False`), jamais **INFECTÉ**.

| Test | Résultat |
|---|---|
| Chargement des 5 règles livrées | ✅ |
| EICAR détecté (catégorie « fichier de test », sévérité info) ; chaîne EICAR citée dans un texte = pas d'alerte | ✅ |
| Note de rançon (ASCII et UTF-16) détectée ; article de presse sur les rançongiciels = pas d'alerte | ✅ |
| PowerShell « download + IEX + caché/bypass » détecté ; Invoke-WebRequest légitime = pas d'alerte | ✅ |
| PowerShell caché avec commande Base64 détecté | ✅ |
| Double extension `facture.pdf.exe` (vrai en-tête MZ) détectée ; `setup.exe` et faux PE = pas d'alerte | ✅ |
| Fichiers sains (vide, zéros, texte arabe, petit PE) = aucune alerte | ✅ |
| Fichier de règles cassé ou utilisant `include` = rejeté seul, les autres règles restent actives | ✅ |
| Métadonnées catégorie/sévérité personnalisées ; valeurs inconnues ⇒ « suspect / moyen » | ✅ |
| Dossier de règles absent, fichier absent = ERREUR ; gros fichier = IGNORÉ | ✅ |
| Scan combiné ClamAV + YARA : EICAR = INFECTÉ (ClamAV), note de rançon = SUSPECT (YARA) | ✅ |

Limites : ces règles détectent des indices, pas des familles de malwares précises. Les règles communautaires
(ex. YARA-Forge) pourront être ajoutées en phase 7 via le système de mise à jour signé.

# Rapport de tests — Phase 4 (quarantaine)

* Résultat global après la phase 4 : **73 tests réussis / 73** (utilisateur non-root ; en root 3 tests de permissions sont ignorés).

| Test | Résultat |
|---|---|
| Isolation : original supprimé, SHA-256, taille, chemin d'origine, date UTC, menace et moteur enregistrés | ✅ |
| Copie stockée neutralisée : en-tête DOUBAJQ1, plus aucun octet EICAR, extension .dqf, non exécutable, droits 0600 / dossier 0700 | ✅ |
| ClamAV ne re-détecte pas le contenu du coffre | ✅ |
| Restauration et suppression refusées sans confirmation explicite | ✅ |
| Restauration identique octet par octet ; dossier d'origine recréé si supprimé | ✅ |
| Jamais d'écrasement d'un fichier existant ; restauration vers un autre emplacement possible | ✅ |
| Élément altéré (1 octet modifié) ⇒ restauration refusée, aucun fichier partiel laissé | ✅ |
| Identifiant avec `../` refusé | ✅ |
| Fichier absent, lien symbolique (la cible n'est jamais touchée) ⇒ erreur | ✅ |
| Fichier système (sous %WINDIR% / Program Files) refusé sans autorisation manuelle | ✅ |
| Fichier illisible ou original impossible à supprimer (verrouillé) ⇒ annulation complète, original intact, coffre vide | ✅ |
| Fichier de 5 Mo : aller-retour exact | ✅ |
| Métadonnée corrompue n'empêche pas l'affichage des autres éléments | ✅ |

Non testé ici : ACL Windows (`icacls`) du dossier de quarantaine — code écrit, test prévu sur Windows (GitHub Actions).

# Rapport de tests — Phase 5 (protection en temps réel)

* watchdog (ReadDirectoryChangesW sous Windows, inotify sous Linux) + clamd réel.
* Résultat global après la phase 5 : **86 tests réussis / 86** ; les 13 tests temps réel ont été relancés 3 fois sans échec (stabilité).

| Test | Résultat |
|---|---|
| Nouveau fichier EICAR ⇒ alerte ; politique par défaut : fichier conservé, aucune action automatique ; une seule alerte malgré plusieurs événements | ✅ |
| Politique « quarantaine auto » activée ⇒ fichier (sous-dossier) isolé avec son chemin d'origine | ✅ |
| Fichiers sains analysés, aucune alerte, aucun fichier touché | ✅ |
| Fichier sain modifié en EICAR ⇒ ré-analysé et détecté | ✅ |
| Téléchargement navigateur (`.crdownload` puis renommage) ⇒ seul le fichier final est analysé | ✅ |
| Fichier en cours d'écriture ⇒ analysé une seule fois, après la fin de l'écriture | ✅ |
| Résultat YARA seul (suspect) ⇒ alerte, jamais de quarantaine automatique | ✅ |
| Coffre de quarantaine dans un dossier surveillé ⇒ ignoré (pas de boucle) | ✅ |
| Exclusions respectées | ✅ |
| Plantage du moteur sur un fichier ⇒ la protection continue | ✅ |
| Fichier temporaire supprimé avant l'analyse ⇒ ni erreur ni alerte | ✅ |
| Démarrage/arrêt propres ; dossier inexistant ⇒ erreur claire | ✅ |
| Rafale de 103 fichiers (3 infectés) ⇒ tous analysés, 3 mis en quarantaine, 100 sains intacts | ✅ |

Limite : analyse *après* écriture, pas de blocage avant exécution (voir LIMITATIONS.md).

# Rapport de tests — Phase 6 (protection USB)

* Résultat global : **96 réussis + 1 ignoré (test Win32, exécuté sur la CI Windows)** sous Linux.
* Détection Windows : GetLogicalDrives, GetDriveTypeW, GetVolumeInformationW, GetDiskFreeSpaceExW,
  IOCTL_STORAGE_QUERY_PROPERTY (reconnaît aussi les disques durs USB). Surveillance par interrogation toutes les 2 s,
  plus réaction immédiate quand l'interface reçoit WM_DEVICECHANGE.

| Test | Résultat |
|---|---|
| Taille lisible et nom affiché (« KINGSTON (E:) », « 16.0 Go ») | ✅ |
| Branchement / retrait détectés ; clé déjà présente au démarrage non signalée comme nouvelle | ✅ |
| Notification WM_DEVICECHANGE ⇒ détection immédiate | ✅ |
| Erreur d'énumération des lecteurs ⇒ pas de plantage | ✅ |
| autorun.inf lançant un exécutable ⇒ SUSPECT ; autorun.inf bénin, absent ou corrompu ⇒ rien | ✅ |
| Aucun processus n'est lancé depuis la clé pendant l'analyse (espion sur subprocess/startfile) | ✅ |
| Analyse réelle d'une clé (12 fichiers, EICAR + autorun) ; rien n'est supprimé ; quarantaine proposée puis appliquée | ✅ |
| API Win32 réelle (Windows CI) : aucune boîte de dialogue, C: jamais listé comme amovible | CI Windows |

À tester manuellement : une vraie clé USB sur un PC Windows 10/11.

# Rapport de tests — Phase 7 (base de données, mises à jour, rapports)

* Résultat global (Linux, non-root) : **118 réussis, 2 ignorés** (téléchargement freshclam réel : activé seulement sur la CI Windows ; API Win32 USB).

| Domaine | Tests | Résultat |
|---|---|---|
| SQLite : historique d'une vraie analyse (EICAR, nom de fichier arabe), seuls les résultats non sains stockés, statistiques du tableau de bord | ✅ |
| Statut des menaces (quarantaine, restauration…), journal des actions avec confirmation utilisateur, statut invalide refusé | ✅ |
| Persistance des mises à jour, erreurs, paramètres ; contrôle d'intégrité SQLite | ✅ |
| 8 threads écrivant en parallèle (400 lignes) ; injection SQL sans effet | ✅ |
| freshclam : analyse de la sortie (succès, « Bad CVD signature »), configuration HTTPS uniquement, miroir http:// refusé | ✅ |
| Téléchargement réel de la base officielle ClamAV | CI Windows (job `windows-official-db`) |
| Règles YARA via **vrai serveur HTTPS local** : installation signée Ed25519 puis utilisée par le moteur, sauvegarde de l'ancienne version | ✅ |
| Refus : mauvaise clé, fichier modifié après signature (anciennes règles intactes), manifeste modifié, retour à une version antérieure, règle invalide, certificat TLS non fiable, URL http://, nom `../../evil.yar` | ✅ |
| CSV : UTF-8 avec BOM (arabe dans Excel), 5 fichiers, neutralisation des formules (`=HYPERLINK`) | ✅ |
| PDF français et arabe (police DejaVu intégrée, texte arabe mis en forme RTL), graphique par catégorie | ✅ |

Clé de signature des règles YARA : la clé publique est intégrée au programme ; la clé privée est livrée séparément
(dossier `secrets/` du projet, **jamais dans Git**).

# Rapport de tests — Phase 8 (interface graphique)

* PySide6 6.12, tests pilotant la vraie fenêtre (Qt offscreen) avec le vrai moteur clamd.
* Résultat global (Linux, non-root) : **131 réussis, 2 ignorés**. Captures d'écran FR/AR : `documentation/screenshots/`
  (la CI Windows produit aussi les captures rendues sous Windows, artefact `screenshots-windows`).

| Test | Résultat |
|---|---|
| Statut du moteur (clamd, version, 5 règles YARA) ; ClamdManager démarre un vrai clamd et détecte EICAR ; base absente ⇒ erreur claire | ✅ |
| Les 9 pages s'ouvrent en français (LTR) et en arabe (RTL) | ✅ |
| Accueil sans analyse : compteurs à 0, graphiques vides (« aucune donnée »), aucun chiffre fictif | ✅ |
| Parcours complet : analyse (14 fichiers, 1 menace confirmée + 1 suspecte), progression 100 %, notification ; refus de confirmation ⇒ rien n'est déplacé ; quarantaine ; tableau de bord et graphiques mis à jour ; restauration identique ; historique ; export CSV et PDF | ✅ |
| Faux positif (fichier conservé) ; suppression définitive refusée puis confirmée | ✅ |
| Pause / reprise / annulation depuis l'interface, analyse enregistrée « annulée » | ✅ |
| Temps réel depuis l'interface : EICAR créé ⇒ alerte, quarantaine auto (menace confirmée), notification | ✅ |
| USB : clé détectée ⇒ notification avec nom et taille ; analyse ; fichier infecté non supprimé | ✅ |
| Paramètres enregistrés (taille max, exclusions, langue) ; passage immédiat en arabe | ✅ |
| Mise à jour YARA avec URL http:// ⇒ échec affiché et enregistré | ✅ |

# Rapport de tests — Phase 9 (sécurité, Windows réel)

Tests exécutés sur `windows-latest` (Windows Server 2025, GitHub Actions) avec ClamAV 1.5.5 officiel :

| Test | Résultat |
|---|---|
| ACL du coffre : héritage supprimé, utilisateur + SYSTEM (+ Administrateurs), ni « Everyone » ni « Users » ; fichiers stockés héritent de cette ACL | ✅ |
| Fichier verrouillé (ouvert sans partage) ⇒ ERREUR (jamais « sain ») | ✅ |
| Quarantaine d'un fichier verrouillé ou impossible à supprimer ⇒ annulation complète, original intact, coffre vide | ✅ |
| Lecture refusée par ACL ⇒ ERREUR ; fichier intact | ✅ |
| Restauration vers un dossier système (métadonnée falsifiée) ou chemin relatif ⇒ refusée | ✅ (tous OS) |
| Détection des chemins système (%WINDIR%, Program Files) ; cibles de l'analyse rapide ; données par utilisateur (%LOCALAPPDATA%) | ✅ |
| Base officielle ClamAV téléchargée par freshclam (main 63, daily 28207, bytecode 339, ~3,6 M signatures) puis tests du scanner avec cette base | ✅ |

Revue de sécurité du code : `documentation/REVUE_SECURITE.md` (1 problème trouvé et corrigé).

# Rapport de tests — Phase 10 (EXE, Setup.exe, portable)

Workflow `build-windows`, exécution réussie (10/12/2026) :

| Étape | Résultat |
|---|---|
| ClamAV 1.5.5 officiel téléchargé en HTTPS, SHA-256 épinglé vérifié | ✅ |
| PyInstaller (dossier, **sans UPX**, informations de version, icône), `DOUBAJ_Antivirus.exe` | ✅ |
| Autotest de l'EXE construit : ClamAV intégré détecte EICAR, 5 règles YARA, quarantaine aller-retour | ✅ |
| Inno Setup : `DOUBAJ_Antivirus_Setup_0.9.0.exe` (FR/AR, Windows 10+ x64) | ✅ |
| Installation silencieuse dans Program Files, autotest de la copie installée | ✅ |
| Désinstallation silencieuse : **aucun fichier restant** dans Program Files ; les données utilisateur ne sont supprimées qu'avec confirmation | ✅ |
| Version portable (`portable.flag`, données dans `data\`) + archive finale avec `SHA256SUMS.txt` | ✅ |

Non vérifié automatiquement : interface sur un écran réel (les captures sont rendues hors écran), vraie clé USB,
avertissement SmartScreen (dépend de la réputation / signature).
