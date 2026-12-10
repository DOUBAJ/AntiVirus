# DOUBAJ ANTIVIRUS — Guide d'utilisation

*Protection intelligente et analyse de sécurité pour Windows — DOUBAJ AHMED*

## 1. Installation
1. Lancez `DOUBAJ_Antivirus_Setup_x.y.z.exe` (Windows 10/11 64 bits). Les droits administrateur sont demandés
   uniquement pour copier le programme dans *Program Files*. Le programme, lui, fonctionne sans droits administrateur.
2. **Version portable** : décompressez `DOUBAJ_Antivirus_Portable_x.y.z.zip` où vous voulez (clé USB comprise)
   et lancez `DOUBAJ_Antivirus.exe`. Les données sont enregistrées dans le sous-dossier `data`.
3. Au premier lancement, ouvrez **Mise à jour** et cliquez sur **Mettre à jour ClamAV** (environ 300 Mo à télécharger).
   Sans base de signatures, aucune analyse n'est possible et l'accueil l'indique en rouge.
4. Windows SmartScreen ou un autre antivirus peut avertir car l'exécutable n'est pas signé : voir
   `FAUX_POSITIFS_EXE.md`.

## 2. Accueil
État de la protection, date de la dernière mise à jour des signatures, nombre de fichiers analysés, de menaces,
de fichiers en quarantaine, état du temps réel, et graphiques construits à partir de vos analyses réelles.

## 3. Analyse
* **Rapide** : Téléchargements, Bureau, Documents, dossiers temporaires, dossiers de démarrage, AppData.
* **Complète** : tous les disques fixes (peut durer plusieurs heures).
* **Personnalisée** : un fichier ou un dossier choisi.

Pendant l'analyse : barre de progression, fichier en cours, compteurs, temps écoulé, **Pause/Reprendre** et **Annuler**.

Résultats :
| Résultat | Signification |
|---|---|
| **Menace confirmée** | Signature ClamAV reconnue. Mettez en quarantaine. |
| **Fichier suspect** | Règle YARA (indice). Ce n'est pas une preuve : vérifiez avant d'agir. |
| **Erreur** | Fichier verrouillé ou accès refusé : il n'a **pas** été analysé. |
| **Non analysé** | Plus gros que la taille limite (Paramètres). |

Boutons : **Mettre en quarantaine** (confirmation demandée), **Faux positif**, **Ignorer**. Rien n'est supprimé automatiquement.

## 4. Protection en temps réel
Choisissez les dossiers surveillés puis **Activer**. Chaque fichier créé, téléchargé ou modifié est analysé dès la fin
de son écriture. Une notification apparaît en cas de menace. Option : quarantaine automatique des menaces **confirmées**
uniquement (jamais des fichiers suspects ni des fichiers système).
**Limite** : l'analyse a lieu après l'écriture ; l'exécution n'est pas bloquée au niveau du noyau. Gardez Windows Defender actif.

## 5. Protection USB
Une clé ou un disque externe branché apparaît avec son nom et sa taille, et une notification propose l'analyse.
DOUBAJ n'ouvre et n'exécute jamais les fichiers de la clé ; `autorun.inf` est seulement lu et signalé s'il lance un programme.

## 6. Quarantaine
Les fichiers isolés sont chiffrés, sans extension, dans un dossier accessible seulement à votre compte, SYSTEM et
Administrateurs. Pour chacun : menace, emplacement d'origine, date, moteur, SHA-256.
* **Restaurer** : confirmation demandée ; jamais d'écrasement d'un fichier existant ; refus si le fichier a été modifié.
* **Supprimer définitivement** : confirmation demandée.

## 7. Historique et rapports
Analyses, menaces, actions, mises à jour, erreurs. **Exporter CSV** (5 fichiers, compatibles Excel) ou **Exporter PDF**
(dans la langue de l'interface).

## 8. Mise à jour
* **ClamAV** : freshclam télécharge les signatures officielles en HTTPS ; Cisco Talos signe chaque fichier et freshclam
  refuse un fichier dont la signature est invalide.
* **Règles YARA** : seulement depuis une adresse HTTPS et signées par la clé de l'éditeur DOUBAJ. Une mise à jour
  non signée, modifiée ou plus ancienne est refusée.

## 9. Paramètres
Langue (français / arabe), taille maximale analysée, analyse des archives, proposition d'analyse USB, exclusions
(un chemin par ligne).

## 10. Fichiers du programme
| Élément | Emplacement |
|---|---|
| Programme | `C:\Program Files\DOUBAJ Antivirus\` (ou dossier portable) |
| Moteur ClamAV | `…\_internal\engines\clamav\` |
| Données, historique (SQLite), paramètres (`settings.json`) | `%LOCALAPPDATA%\DOUBAJ Antivirus\` |
| Journal des erreurs | `%LOCALAPPDATA%\DOUBAJ Antivirus\logs\doubaj.log` |
| Quarantaine | `%LOCALAPPDATA%\DOUBAJ Antivirus\quarantine\` |

## 11. Désinstallation
*Paramètres Windows → Applications → DOUBAJ ANTIVIRUS → Désinstaller*. Le programme est entièrement supprimé ;
le désinstalleur demande s'il faut aussi supprimer l'historique et la quarantaine.

## 12. Vérifier l'installation
`DOUBAJ_Antivirus.exe --selftest resultat.json` : vérifie que le moteur ClamAV détecte le fichier de test EICAR,
que les règles YARA se chargent et que la quarantaine fonctionne.
