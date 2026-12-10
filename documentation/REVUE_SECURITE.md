# Revue de sécurité (phase 9)

| Point vérifié | Constat | Action |
|---|---|---|
| Commandes envoyées à clamd | Protocole `z...\0`, chemin absolu ; un chemin ne peut pas contenir NUL | OK |
| Appels de processus | Listes d'arguments (pas de `shell=True`), `CREATE_NO_WINDOW` | OK |
| Restauration de quarantaine | Les métadonnées JSON pouvaient être modifiées pour restaurer vers `C:\Windows\…` | **Corrigé** : chemins système et relatifs refusés + test |
| Identifiants de quarantaine | `../` refusé (alphanumérique uniquement) | OK (test) |
| Intégrité de la quarantaine | SHA-256 vérifié avant suppression de l'original et avant restauration | OK (tests) |
| ACL du coffre (Windows) | Héritage supprimé ; utilisateur + SYSTEM + Administrateurs | OK (tests CI Windows) |
| Liens symboliques / jonctions | Jamais suivis à l'analyse ; refus de mettre en quarantaine un lien | OK. Risque résiduel TOCTOU (lien créé entre la vérification et l'ouverture), faible : créer un lien sous Windows demande un privilège |
| Fichiers système | Pas de quarantaine automatique ni sans autorisation explicite | OK |
| Mises à jour YARA | HTTPS + certificat vérifié, Ed25519 avec clé épinglée, anti-retour arrière, SHA-256 et taille, noms sûrs, compilation avant installation, `include` interdit | OK (tests serveur HTTPS réel) |
| Mises à jour ClamAV | freshclam vérifie la signature Talos des CVD ; miroir http:// refusé | OK |
| Injection SQL | Requêtes paramétrées | OK (test) |
| Injection de formules CSV | Cellules `= + - @` préfixées | OK (test) |
| Exécution de fichiers de clés USB | Aucun appel d'exécution ; vérifié par espion sur subprocess/startfile | OK (test) |
| Droits | Programme `asInvoker` ; admin seulement pour l'installation | OK |
| Données personnelles | Aucun envoi de fichiers vers l'extérieur ; seul trafic : mises à jour | OK |
| Clé privée de signature YARA | Hors du dépôt (`*.key` ignoré par Git) | OK |
| Base SQLite / paramètres | Dans le profil de l'utilisateur ; non chiffrés (un processus du même utilisateur peut les lire) | Documenté |
