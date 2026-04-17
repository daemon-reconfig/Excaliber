
rule Suspicious_PowerShell_Dropper
{
    meta:
        description = "Detects PE with PowerShell execution capabilities"
        author = "ITIMAP"
        severity = "high"
    strings:
        $ps1 = "powershell" nocase
        $enc = "Exec Bypass" nocase
        $nop = "NonI" nocase
    condition:
        uint16(0) == 0x5A4D and $ps1 and ($enc or $nop)
}

rule Process_Injection_API
{
    meta:
        description = "Detects process injection API sequences"
        author = "ITIMAP"
        severity = "critical"
    strings:
        $crt = "CreateRemoteThread"
        $vax = "VirtualAllocEx"
        $wpm = "WriteProcessMemory"
    condition:
        uint16(0) == 0x5A4D and ($crt or ($vax and $wpm))
}

rule C2_HTTP_Indicators
{
    meta:
        description = "Detects HTTP-based C2 communication"
        author = "ITIMAP"
        severity = "high"
    strings:
        $a = "URLDownloadToFile"
        $b = "InternetOpen"
        $c = "http://"
    condition:
        uint16(0) == 0x5A4D and ($a or $b) and $c
}

rule Registry_RunKey_Persistence
{
    meta:
        description = "Detects registry Run key persistence"
        author = "ITIMAP"
        severity = "high"
    strings:
        $run = "CurrentVersion"
        $rsv = "RegSetValue"
    condition:
        uint16(0) == 0x5A4D and $run and $rsv
}

rule Service_Creation_Persistence
{
    meta:
        description = "Detects service creation for persistence"
        author = "ITIMAP"
        severity = "medium"
    strings:
        $cs  = "CreateService"
        $wsh = "WScript.Shell"
    condition:
        uint16(0) == 0x5A4D and ($cs or $wsh)
}
