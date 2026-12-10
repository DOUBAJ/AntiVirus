# DOUBAJ ANTIVIRUS

Protection intelligente et analyse de sécurité pour Windows — Développeur : DOUBAJ AHMED

> État : **phases 1 à 8 terminées** (ClamAV réel, YARA, quarantaine, temps réel, USB, SQLite, mises à jour signées, rapports CSV/PDF, interface graphique AR/FR ; 133 tests automatisés, CI Windows + Linux).
> Voir `documentation/ARCHITECTURE.md` (plan complet) et `documentation/TEST_REPORT.md`.

## Démarrage (développement)

```bash
pip install -r requirements-dev.txt
# ClamAV doit être installé (Windows : copier clamd.exe/clamscan.exe/freshclam.exe dans engines/clamav)
python -m pytest -v tests
python -m doubaj            # interface graphique
python -m doubaj.cli --database <dossier-signatures> scan C:\Users\Moi\Downloads
```

Tester avec la base officielle ClamAV : `set DOUBAJ_CLAMAV_DB=C:\ProgramData\DOUBAJ Antivirus\clamav-db` puis `pytest`.
