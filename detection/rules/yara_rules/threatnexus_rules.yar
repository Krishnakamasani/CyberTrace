rule rule_glassbeacon_c2_tls
{
    meta:
        description = "Detects synthetic GlassBeacon C2 configuration markers"
        severity = "CRITICAL"
        mitre = "T1071.001"
    strings:
        $a = "185.234.72.19" nocase
        $b = "glassharbor" nocase
        $c = "GlassBeacon" nocase
    condition:
        any of them
}

rule rule_harbordropper_ps
{
    meta:
        description = "Detects encoded PowerShell stage-2 downloader patterns"
        severity = "HIGH"
        mitre = "T1059.001"
    strings:
        $ps = "powershell" nocase
        $enc = "-EncodedCommand" nocase
        $dl = "DownloadString" nocase
    condition:
        any of them
}

rule rule_vaultcrypt_sim
{
    meta:
        description = "Detects synthetic VaultCrypt ransomware shadow-copy inhibition"
        severity = "CRITICAL"
        mitre = "T1486"
    strings:
        $s1 = "VaultCrypt" nocase
        $s2 = "vssadmin delete shadows" nocase
    condition:
        any of them
}
