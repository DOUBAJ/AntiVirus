# DOUBAJ ANTIVIRUS

Protection intelligente et analyse de sécurité pour Windows — Développeur : DOUBAJ AHMED

> État : **phases 1 à 10 terminées** — ClamAV réel, YARA, quarantaine, temps réel, USB, SQLite, mises à jour signées,
> rapports CSV/PDF, interface AR/FR, Setup.exe + portable construits et testés sur Windows (GitHub Actions).
> Documentation : `documentation/` (guides FR/AR, moteurs, limites, revue de sécurité, rapport de tests).

## Démarrage (développement)

```bash
pip install -r requirements-dev.txt
# ClamAV doit être installé (Windows : copier clamd.exe/clamscan.exe/freshclam.exe dans engines/clamav)
python -m pytest -v tests
python -m doubaj            # interface graphique
python -m doubaj.cli --database <dossier-signatures> scan C:\Users\Moi\Downloads
```

Tester avec la base officielle ClamAV : `set DOUBAJ_CLAMAV_DB=C:\ProgramData\DOUBAJ Antivirus\clamav-db` puis `pytest`.

## Télécharger / construire l'installateur
Onglet **Actions → build-windows → Run workflow** : l'artefact `DOUBAJ_ANTIVIRUS_x.y.z` contient
`DOUBAJ_Antivirus_Setup_x.y.z.exe`, `DOUBAJ_Antivirus_Portable_x.y.z.zip`, la documentation et `SHA256SUMS.txt`.
