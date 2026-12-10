"""French (LTR) and Arabic (RTL) user-interface strings."""
from __future__ import annotations

STRINGS: dict[str, tuple[str, str]] = {
    # key: (français, العربية)
    "app_desc": ("Protection intelligente et analyse de sécurité pour Windows",
                 "حماية ذكية وتحليل أمني لنظام Windows"),
    "nav_home": ("Accueil", "الرئيسية"),
    "nav_scan": ("Analyse", "الفحص"),
    "nav_realtime": ("Protection en temps réel", "الحماية الفورية"),
    "nav_usb": ("Protection USB", "حماية USB"),
    "nav_quarantine": ("Quarantaine", "الحجر الصحي"),
    "nav_history": ("Historique", "السجل والتقارير"),
    "nav_update": ("Mise à jour", "التحديثات"),
    "nav_settings": ("Paramètres", "الإعدادات"),
    "nav_about": ("À propos", "حول البرنامج"),
    "status_ok": ("Votre ordinateur est protégé", "جهازك محمي"),
    "status_warn": ("Attention requise", "يتطلب انتباهك"),
    "status_bad": ("Moteur d'analyse indisponible", "محرك الفحص غير متوفر"),
    "threats_open": ("menace(s) en attente de décision", "تهديد بانتظار قرارك"),
    "rt_off_hint": ("La protection en temps réel est désactivée", "الحماية الفورية متوقفة"),
    "last_update": ("Dernière mise à jour des signatures", "آخر تحديث لقاعدة الفيروسات"),
    "files_scanned": ("Fichiers analysés", "الملفات المفحوصة"),
    "threats_found": ("Menaces détectées", "التهديدات المكتشفة"),
    "quarantined": ("Fichiers en quarantaine", "الملفات المعزولة"),
    "realtime": ("Temps réel", "الحماية الفورية"),
    "on": ("Activée", "مفعّلة"),
    "off": ("Désactivée", "متوقفة"),
    "never": ("Jamais", "أبداً"),
    "engine": ("Moteur", "المحرك"),
    "signatures": ("Signatures", "التواقيع"),
    "yara_rules": ("Règles YARA", "قواعد YARA"),
    "by_category": ("Menaces par catégorie", "التهديدات حسب النوع"),
    "recent_scans": ("Fichiers analysés par analyse (récentes)", "الملفات المفحوصة في آخر العمليات"),
    "no_data": ("Aucune donnée pour le moment", "لا توجد بيانات بعد"),
    "quick_scan": ("Analyse rapide", "فحص سريع"),
    "full_scan": ("Analyse complète", "فحص كامل"),
    "custom_scan": ("Analyse personnalisée", "فحص مخصص"),
    "quick_desc": ("Emplacements les plus exposés (Téléchargements, Bureau, Temp, Démarrage...)",
                   "المواقع الأكثر عرضة للإصابة (التنزيلات، سطح المكتب، Temp، بدء التشغيل...)"),
    "full_desc": ("Tous les disques fixes de l'ordinateur", "جميع أقراص الحاسوب"),
    "custom_desc": ("Un fichier, un dossier ou un disque choisi", "ملف أو مجلد أو قرص تختاره"),
    "choose_folder": ("Choisir un dossier", "اختيار مجلد"),
    "choose_file": ("Choisir un fichier", "اختيار ملف"),
    "start": ("Démarrer", "ابدأ"),
    "pause": ("Pause", "إيقاف مؤقت"),
    "resume": ("Reprendre", "استئناف"),
    "cancel": ("Annuler", "إلغاء"),
    "current_file": ("Fichier en cours", "الملف الجاري فحصه"),
    "elapsed": ("Temps écoulé", "الوقت المنقضي"),
    "errors": ("Erreurs", "أخطاء"),
    "skipped": ("Ignorés", "متجاوزة"),
    "state_running": ("Analyse en cours…", "جارٍ الفحص…"),
    "state_paused": ("En pause", "متوقف مؤقتاً"),
    "state_finished": ("Analyse terminée", "انتهى الفحص"),
    "state_cancelled": ("Analyse annulée", "أُلغي الفحص"),
    "state_failed": ("Échec de l'analyse", "فشل الفحص"),
    "counting": ("Recensement des fichiers…", "جارٍ حصر الملفات…"),
    "results": ("Résultats", "النتائج"),
    "col_name": ("Menace", "التهديد"),
    "col_path": ("Chemin", "المسار"),
    "col_type": ("Type", "النوع"),
    "col_engine": ("Moteur", "المحرك"),
    "col_severity": ("Gravité", "الخطورة"),
    "col_result": ("Résultat", "النتيجة"),
    "col_date": ("Date", "التاريخ"),
    "col_status": ("Statut", "الحالة"),
    "col_sha": ("SHA-256", "SHA-256"),
    "col_origin": ("Emplacement d'origine", "المسار الأصلي"),
    "confirmed": ("Menace confirmée", "تهديد مؤكد"),
    "suspicious": ("Fichier suspect", "ملف مشبوه"),
    "quarantine_sel": ("Mettre en quarantaine", "عزل الملفات المحددة"),
    "false_positive": ("Faux positif", "إنذار كاذب"),
    "ignore": ("Ignorer", "تجاهل"),
    "restore": ("Restaurer", "استرجاع"),
    "delete": ("Supprimer définitivement", "حذف نهائي"),
    "refresh": ("Actualiser", "تحديث"),
    "confirm_title": ("Confirmation", "تأكيد"),
    "confirm_quarantine": ("Déplacer {n} fichier(s) en quarantaine ?\nIls ne seront pas supprimés et pourront être restaurés.",
                           "نقل {n} ملف إلى الحجر الصحي؟\nلن تُحذف ويمكن استرجاعها لاحقاً."),
    "confirm_restore": ("Restaurer ce fichier à son emplacement d'origine ?\nIl a été détecté comme dangereux.",
                        "استرجاع هذا الملف إلى مكانه الأصلي؟\nلقد اكتُشف كملف خطير."),
    "confirm_delete": ("Supprimer définitivement ce fichier ? Cette action est irréversible.",
                       "حذف هذا الملف نهائياً؟ لا يمكن التراجع عن هذا الإجراء."),
    "rt_title": ("Protection en temps réel", "الحماية الفورية"),
    "rt_desc": ("Analyse automatiquement les fichiers créés, téléchargés ou modifiés dans les dossiers surveillés.",
                "تفحص تلقائياً الملفات التي تُنشأ أو تُحمّل أو تُعدّل في المجلدات المراقَبة."),
    "rt_limit": ("Limite : l'analyse a lieu juste après l'écriture du fichier ; elle ne bloque pas son exécution "
                 "au niveau du noyau Windows. Windows Defender reste votre protection principale.",
                 "تنبيه: يتم الفحص بعد كتابة الملف مباشرة، ولا يمنع تشغيله على مستوى نواة Windows. "
                 "يبقى Windows Defender حمايتك الأساسية."),
    "rt_enable": ("Activer", "تفعيل"),
    "rt_disable": ("Désactiver", "إيقاف"),
    "rt_folders": ("Dossiers surveillés", "المجلدات المراقَبة"),
    "add_folder": ("Ajouter un dossier", "إضافة مجلد"),
    "remove": ("Retirer", "إزالة"),
    "auto_quarantine": ("Mettre automatiquement en quarantaine les menaces confirmées (jamais les fichiers suspects)",
                        "عزل التهديدات المؤكدة تلقائياً (وليس الملفات المشبوهة)"),
    "rt_events": ("Alertes récentes", "آخر التنبيهات"),
    "usb_title": ("Protection USB", "حماية USB"),
    "usb_desc": ("Les clés USB et disques externes branchés apparaissent ici. Aucun fichier de la clé n'est exécuté.",
                 "تظهر هنا ذواكر USB والأقراص الخارجية الموصولة. لا يتم تشغيل أي ملف منها."),
    "usb_limit": ("L'analyse après branchement ne garantit pas qu'une menace ne puisse pas atteindre le système avant la fin de l'analyse.",
                  "الفحص بعد التوصيل لا يضمن منع كل تهديد قبل انتهاء الفحص."),
    "usb_none": ("Aucun périphérique amovible détecté", "لا توجد وحدات تخزين قابلة للإزالة"),
    "usb_scan": ("Analyser", "افحص"),
    "usb_inserted": ("Périphérique USB détecté", "تم اكتشاف وحدة USB"),
    "q_title": ("Fichiers isolés", "الملفات المعزولة"),
    "q_desc": ("Les fichiers en quarantaine sont chiffrés et ne peuvent pas s'exécuter.",
               "الملفات المعزولة مشفّرة ولا يمكن تشغيلها."),
    "hist_title": ("Historique et rapports", "السجل والتقارير"),
    "export_csv": ("Exporter CSV", "تصدير CSV"),
    "export_pdf": ("Exporter PDF", "تصدير PDF"),
    "tab_scans": ("Analyses", "عمليات الفحص"),
    "tab_threats": ("Menaces", "التهديدات"),
    "tab_actions": ("Actions", "الإجراءات"),
    "tab_updates": ("Mises à jour", "التحديثات"),
    "tab_errors": ("Erreurs", "الأخطاء"),
    "upd_title": ("Mise à jour des bases de détection", "تحديث قواعد الكشف"),
    "upd_clamav": ("Mettre à jour ClamAV", "تحديث ClamAV"),
    "upd_yara": ("Mettre à jour les règles YARA", "تحديث قواعد YARA"),
    "upd_desc": ("Signatures ClamAV officielles (HTTPS, signées par Cisco Talos) et règles YARA signées DOUBAJ.",
                 "تواقيع ClamAV الرسمية (HTTPS، موقعة من Cisco Talos) وقواعد YARA موقعة من DOUBAJ."),
    "upd_running": ("Mise à jour en cours…", "جارٍ التحديث…"),
    "upd_url": ("Source des règles YARA (HTTPS)", "مصدر قواعد YARA (HTTPS)"),
    "set_language": ("Langue", "اللغة"),
    "set_max_size": ("Taille maximale analysée (Mo)", "الحجم الأقصى للفحص (ميغابايت)"),
    "set_archives": ("Analyser le contenu des archives (ZIP, RAR…)", "فحص محتوى الملفات المضغوطة"),
    "set_exclusions": ("Exclusions", "الاستثناءات"),
    "set_usb_prompt": ("Proposer l'analyse au branchement d'une clé USB", "اقتراح الفحص عند توصيل ذاكرة USB"),
    "save": ("Enregistrer", "حفظ"),
    "saved": ("Paramètres enregistrés", "تم حفظ الإعدادات"),
    "about_components": ("Composants et licences", "المكونات وتراخيصها"),
    "developer": ("Développeur", "المطوّر"),
    "version": ("Version", "الإصدار"),
    "alert_title": ("Menace détectée", "تم اكتشاف تهديد"),
    "alert_quarantined": ("Le fichier a été mis en quarantaine.", "تم عزل الملف."),
    "alert_review": ("Ouvrez DOUBAJ pour décider de l'action.", "افتح DOUBAJ لاختيار الإجراء."),
    "done": ("Terminé", "تم"),
    "failed": ("Échec", "فشل"),
}

_lang = "fr"


def set_language(lang: str) -> None:
    global _lang
    _lang = "ar" if lang == "ar" else "fr"


def language() -> str:
    return _lang


def is_rtl() -> bool:
    return _lang == "ar"


def tr(key: str, **kw) -> str:
    fr, ar = STRINGS.get(key, (key, key))
    s = ar if _lang == "ar" else fr
    return s.format(**kw) if kw else s


VERDICT = {"infected": ("Infecté (confirmé)", "مصاب (مؤكد)"), "suspicious": ("Suspect", "مشبوه"),
           "error": ("Erreur", "خطأ"), "skipped": ("Non analysé", "لم يُفحص"), "clean": ("Sain", "سليم")}
SEVERITY = {"info": ("Info", "معلومة"), "low": ("Faible", "منخفضة"), "medium": ("Moyenne", "متوسطة"),
            "high": ("Élevée", "عالية"), "critical": ("Critique", "حرجة")}
STATUS = {"detected": ("Détecté", "مكتشف"), "quarantined": ("En quarantaine", "معزول"),
          "restored": ("Restauré", "مسترجع"), "deleted": ("Supprimé", "محذوف"),
          "ignored": ("Ignoré", "متجاهل"), "false_positive": ("Faux positif", "إنذار كاذب")}
CATEGORY = {"virus": ("Virus", "فيروس"), "trojan": ("Trojan", "حصان طروادة"),
            "ransomware": ("Ransomware", "برنامج فدية"), "spyware": ("Spyware", "برنامج تجسس"),
            "adware": ("Adware", "برنامج إعلاني"), "worm": ("Ver", "دودة"), "pua": ("PUA", "برنامج غير مرغوب"),
            "exploit": ("Exploit", "استغلال ثغرة"), "test_file": ("Fichier de test", "ملف اختبار"),
            "malware": ("Malware", "برنامج خبيث"), "suspicious": ("Suspect", "مشبوه"),
            "unknown": ("Inconnu", "غير معروف")}


SCAN_TYPE = {"quick": ("Rapide", "سريع"), "full": ("Complète", "كامل"), "custom": ("Personnalisée", "مخصص"),
             "usb": ("USB", "USB"), "realtime": ("Temps réel", "فوري")}


def label(table: dict, key: str) -> str:
    fr, ar = table.get(key, (key, key))
    return ar if _lang == "ar" else fr
