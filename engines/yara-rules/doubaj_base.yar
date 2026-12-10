/*
   DOUBAJ ANTIVIRUS - règles YARA de base (prudentes).
   Une correspondance = fichier SUSPECT à vérifier, jamais une infection confirmée.
   Licence : MIT - Auteur : DOUBAJ AHMED
*/

rule EICAR_Test_File
{
    meta:
        description = "Fichier de test antivirus EICAR (inoffensif)"
        category = "test_file"
        severity = "info"
        author = "DOUBAJ"
        reference = "https://www.eicar.org"
    strings:
        $a = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!" ascii
    condition:
        filesize < 256 and $a at 28
}

rule Ransomware_Note_Generic
{
    meta:
        description = "Texte typique d'une note de rançon (chiffrement + paiement + contact anonyme)"
        category = "ransomware"
        severity = "high"
        author = "DOUBAJ"
    strings:
        $enc1 = "your files have been encrypted" nocase ascii wide
        $enc2 = "all your files are encrypted" nocase ascii wide
        $enc3 = "vos fichiers ont été chiffrés" nocase ascii wide
        $pay1 = "bitcoin" nocase ascii wide
        $pay2 = "decryption key" nocase ascii wide
        $pay3 = "decrypt your files" nocase ascii wide
        $tor  = /[a-z2-7]{16,56}\.onion/ nocase ascii wide
        $tox  = "tox id" nocase ascii wide
    condition:
        filesize < 200KB and 1 of ($enc*) and 1 of ($pay*) and ($tor or $tox)
}

rule PowerShell_Download_Execute
{
    meta:
        description = "Script PowerShell qui télécharge puis exécute du code (cradle)"
        category = "trojan"
        severity = "medium"
        author = "DOUBAJ"
    strings:
        $dl1 = "DownloadString" nocase ascii wide
        $dl2 = "DownloadData" nocase ascii wide
        $dl3 = "Invoke-WebRequest" nocase ascii wide
        $dl4 = "Net.WebClient" nocase ascii wide
        $ex1 = "IEX" ascii wide
        $ex2 = "Invoke-Expression" nocase ascii wide
        $hid = "-w hidden" nocase ascii wide
        $hid2 = "-WindowStyle Hidden" nocase ascii wide
        $bp  = "-ExecutionPolicy Bypass" nocase ascii wide
        $bp2 = "-ep bypass" nocase ascii wide
    condition:
        filesize < 1MB and 1 of ($dl*) and 1 of ($ex*) and 1 of ($hid*, $bp*)
}

rule PowerShell_Encoded_Hidden_Launcher
{
    meta:
        description = "Lancement PowerShell caché avec commande encodée en Base64"
        category = "suspicious"
        severity = "medium"
        author = "DOUBAJ"
    strings:
        $ps = "powershell" nocase ascii wide
        $enc = /\s-(e|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+\/=]{40,}/ nocase ascii wide
        $hid = /\s-(w|win|window|windowstyle)\s+(hidden|1)\b/ nocase ascii wide
        $nop = "-nop" nocase ascii wide
    condition:
        filesize < 2MB and $ps and $enc and ($hid or $nop)
}

rule Executable_Double_Extension
{
    meta:
        description = "Exécutable déguisé en document (double extension, ex. facture.pdf.exe)"
        category = "suspicious"
        severity = "medium"
        author = "DOUBAJ"
    condition:
        uint16(0) == 0x5A4D and
        filename matches /\.(pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|mp3|mp4|zip|rar)\.(exe|scr|com|pif|bat|cmd)$/
}
