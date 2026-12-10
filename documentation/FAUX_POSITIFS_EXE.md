# Pourquoi un antivirus peut signaler DOUBAJ ANTIVIRUS (faux positif) — لماذا قد يُنذر برنامج حماية آخر خطأً

**FR.** Les exécutables produits par PyInstaller **non signés** sont parfois signalés par Windows SmartScreen ou
d'autres antivirus, car des logiciels malveillants utilisent aussi PyInstaller, et un programme nouveau n'a pas encore de
« réputation ». DOUBAJ réduit ce risque : pas de compression UPX, pas d'obfuscation, pas d'exécutable unique
auto-extractible, informations de version renseignées, moteur ClamAV officiel (archive vérifiée par SHA-256), empreintes SHA-256
publiées (`SHA256SUMS.txt`). Cela **ne garantit pas** l'absence de faux positifs.
Que faire : vérifier l'empreinte SHA-256 ; analyser le fichier sur VirusTotal si vous le souhaitez ; signaler le faux
positif à l'éditeur concerné (ex. Microsoft : https://www.microsoft.com/wdsi/filesubmission) ; la solution durable est
de **signer** l'installateur et l'exécutable avec un certificat de signature de code.
De plus, DOUBAJ contient des règles de détection (YARA) et manipule des fichiers de test EICAR : certains outils
peuvent réagir à ces chaînes. Les tests n'enregistrent jamais EICAR en clair dans le code.

**AR.** البرامج المبنية بـ PyInstaller وغير الموقّعة رقمياً قد يحذّر منها Windows SmartScreen أو برامج حماية أخرى، لأن بعض البرمجيات الخبيثة تستعمل الأداة نفسها، ولأن البرنامج الجديد لا يملك «سمعة» بعد. قلّلنا هذا الاحتمال: لا ضغط UPX، ولا تشويش للكود، ولا ملف تنفيذي واحد يفك نفسه، مع معلومات الإصدار، ومحرك ClamAV الرسمي (أرشيف متحقق منه ببصمة SHA-256)، ونشر بصمات SHA-256. ومع ذلك **لا نضمن** غياب الإنذارات الكاذبة. الحل الدائم هو توقيع البرنامج بشهادة Code Signing.
