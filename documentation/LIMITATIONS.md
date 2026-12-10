# حدود الحماية — Limites de la protection (mise à jour : phase 10)

## العربية
1. **الكشف يعتمد على التواقيع والقواعد.** ClamAV يكتشف البرمجيات المعروفة في قاعدته فقط. البرمجيات الجديدة جداً (Zero-day) قد لا تُكتشف.
2. **YARA = مؤشر وليس دليلاً.** أي تطابق YARA يظهر «مشبوهاً» ويحتاج قرارك.
3. **الحماية الفورية (المرحلة 5) تعمل في وضع المستخدم:** تفحص الملف بعد إنشائه أو تعديله، ولا تمنع تشغيله قبل الفحص. المنع المسبق يتطلب برنامج تشغيل Minifilter موقّعاً من Microsoft، وهو غير مطوّر.
4. **فحص USB عند التوصيل** لا يمنع بالضرورة وصول تهديد قبل انتهاء الفحص.
5. **الحجر الصحي:** الملف المعزول مشفّر ومحمي بصلاحيات (المستخدم الحالي + SYSTEM + Administrators فقط). لكن برنامجاً يعمل بحساب المستخدم نفسه يمكنه نظرياً الوصول إلى المجلد. العزل الكامل يتطلب خدمة Windows تعمل بحساب SYSTEM (تطوير مستقبلي).
6. **DOUBAJ لا يحل محل Windows Defender** ولا يعطّله. يُنصح بإبقائه مفعلاً.
7. **الملفات الكبيرة** فوق الحد المضبوط (افتراضياً 200 ميغابايت) تُسجَّل «لم تُفحص» ولا تُعتبر نظيفة.
8. **الملفات المحمية أو المقفلة** تُسجَّل «خطأ» في التقرير.

## Français
1. Détection par signatures (ClamAV) et règles (YARA) : les menaces inconnues (zero-day) peuvent échapper.
2. Une correspondance YARA = fichier **suspect**, pas une infection confirmée.
3. Protection en temps réel en mode utilisateur : analyse *après* création/modification, sans blocage préalable de l'exécution (nécessiterait un pilote minifilter signé, non développé).
4. L'analyse USB à l'insertion n'empêche pas forcément une menace d'atteindre le système.
5. Quarantaine chiffrée et protégée par ACL (utilisateur courant, SYSTEM, Administrateurs). Un processus du même utilisateur peut théoriquement y accéder ; l'isolation complète demande un service Windows SYSTEM (évolution future).
6. DOUBAJ ne remplace ni ne désactive Windows Defender.
7. Les fichiers au-delà de la taille limite sont signalés « non analysés », jamais « sains ».
8. Les fichiers verrouillés/protégés sont signalés « erreur ».

## USB (phase 6)
* AR: لا يقوم البرنامج أبداً بفتح أو تشغيل أي ملف من الذاكرة. ملف autorun.inf يُقرأ كنص فقط. الفحص بعد التوصيل لا يمنع وصول تهديد إذا فتح المستخدم ملفاً قبل انتهاء الفحص.
* FR : aucun fichier de la clé n'est ouvert ni exécuté ; autorun.inf est lu comme texte. L'analyse après insertion n'empêche pas une menace ouverte par l'utilisateur avant la fin de l'analyse.

## Fonctions à développer / À développer
* AR: خدمة Windows تعمل بحساب SYSTEM لحماية مجلد العزل وقاعدة البيانات من برامج المستخدم نفسه، وتشغيل الحماية الفورية قبل تسجيل الدخول.
* AR: برنامج تشغيل Minifilter موقّع من Microsoft لمنع تشغيل الملفات قبل فحصها (مشروع كبير يتطلب شهادة EV واعتماد Microsoft).
* AR: الفحص المجدول، وفحص الذاكرة والعمليات الجارية، ووضع «اللعب».
* AR: التوقيع الرقمي للبرنامج (يتطلب شهادة يملكها المطوّر).
* AR: خادم لنشر قواعد YARA الموقّعة (الكود جاهز، والخادم غير موجود بعد).
* FR : service Windows (compte SYSTEM) protégeant la quarantaine et la base ; pilote minifilter signé pour bloquer
  avant exécution ; analyses planifiées ; analyse mémoire/processus ; signature du code ; serveur de règles YARA signées.
* Test manuel restant : vraie clé USB sur Windows 10/11, interface sur écran réel (les captures sont faites hors écran).
* La qualité de détection dépend entièrement de ClamAV ; elle est inférieure à celle des antivirus commerciaux
  (les tests indépendants le montrent). Gardez Windows Defender activé.
