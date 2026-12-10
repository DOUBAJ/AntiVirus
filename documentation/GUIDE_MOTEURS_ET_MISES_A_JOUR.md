# Guide d'installation et de mise à jour des moteurs de détection

## ClamAV
* **Inclus** dans l'installateur et la version portable (`_internal\engines\clamav`) : clamd.exe, clamscan.exe,
  freshclam.exe et DLL, version officielle Cisco Talos. Le script de construction `installer/fetch_clamav.ps1`
  télécharge l'archive officielle depuis GitHub (HTTPS) et la **refuse** si son empreinte SHA-256 ne correspond pas
  à celle épinglée dans le script (les exécutables ClamAV pour Windows ne sont pas signés Authenticode par Cisco).
* **Signatures** : non incluses (elles changent plusieurs fois par jour). Page *Mise à jour → Mettre à jour ClamAV*.
  DOUBAJ génère `freshclam.conf` (miroir officiel `database.clamav.net`, HTTPS, `TestDatabases yes`) puis lance
  freshclam. Résultat et versions (main, daily, bytecode) enregistrés dans l'historique.
* **Proxy d'entreprise** : ajouter dans `%LOCALAPPDATA%\DOUBAJ Antivirus\freshclam.conf` les lignes
  `HTTPProxyServer` / `HTTPProxyPort` (le fichier est régénéré : à terme, option dans Paramètres).
* **Hors ligne** : copier `main.cvd`, `daily.cvd`, `bytecode.cvd` (obtenus sur un autre PC avec freshclam) dans
  `%LOCALAPPDATA%\DOUBAJ Antivirus\clamav-db\`.
* **Mettre à jour le moteur lui-même** : changer la version dans `fetch_clamav.ps1 -Version x.y.z` et reconstruire.
* Fonctionnement : DOUBAJ démarre `clamd.exe` sur 127.0.0.1:3310 (base gardée en mémoire, ~1 Go de RAM). Si clamd ne
  peut pas démarrer, clamscan est utilisé (beaucoup plus lent).

## YARA
* Règles livrées : `engines/yara-rules/doubaj_base.yar` (5 règles prudentes).
* Règles personnelles : déposer des fichiers `.yar` dans `%LOCALAPPDATA%\DOUBAJ Antivirus\yara-rules\`
  (un fichier invalide est ignoré, les autres restent actifs). Métadonnées reconnues : `description`, `category`,
  `severity`.
* **Publier une mise à jour signée** :
  ```
  python tools/sign_rules.py sign doubaj-yara-signing.key DOSSIER_REGLES SORTIE 2
  ```
  puis copier le contenu de `SORTIE` (manifest.json, manifest.json.sig, *.yar) sur un serveur HTTPS et saisir l'adresse
  dans *Mise à jour → Source des règles YARA*. La clé publique correspondante est intégrée dans
  `doubaj/updater/yara_rules.py` ; **la clé privée ne doit jamais être publiée** (elle n'est pas dans Git).
* Règles communautaires (ex. YARA-Forge) : les vérifier, puis les publier signées par la procédure ci-dessus.

## Construire le programme (Windows)
```
pip install -r requirements-dev.txt pillow
powershell -File installer\fetch_clamav.ps1
python installer\make_icon.py
pyinstaller --noconfirm installer\doubaj.spec
"C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer\doubaj_setup.iss
```
Ou automatiquement : workflow GitHub Actions **build-windows** (onglet Actions → build-windows → Run workflow), qui
produit l'archive `DOUBAJ_ANTIVIRUS_x.y.z.zip` (Setup.exe + portable + documentation + SHA256SUMS).

## Signature du code (recommandée)
Avec un certificat de signature de code (idéalement EV) :
```
signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /a "dist\DOUBAJ Antivirus\DOUBAJ_Antivirus.exe"
signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /a dist\DOUBAJ_Antivirus_Setup_*.exe
```
