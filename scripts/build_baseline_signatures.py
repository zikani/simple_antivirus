"""Regenerate data/signatures.json baseline definition set (idempotent).

Merges the curated Sentinel rule collection and contextual indicator lists into
the shipped JSON baseline. Existing entries are preserved; new entries are only
appended when absent, so the script is safe to re-run.

Rules must satisfy sentinel.engine.intelligence.validator requirements:
  * meta block with double-quoted source / family / rationale / severity
  * severity in {test_artifact, malicious, high, suspicious}
  * every quoted string literal >= 4 characters
  * no external variables (filepath/filename/extension/filetype/filesize)

Usage:
    python scripts/build_baseline_signatures.py
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SIGNATURES_PATH = PROJECT_ROOT / "data" / "signatures.json"
NEW_VERSION = "1.2.0"

# ---------------------------------------------------------------------------
# Curated YARA rules (raw strings; '\n' handled by json.dump)
# ---------------------------------------------------------------------------

NEW_YARA_RULES: list[str] = [
    # -- Ransomware & anti-recovery -----------------------------------------
    r"""
rule Ransom_Note_Marker_Cluster {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Ransom.Generic.NoteMarker"
        rationale = "Detects ransomware recovery-note filenames combined with extortion or cryptocurrency payment language"
        review_status = "verified"
        severity = "malicious"
    strings:
        $m1 = "README_DECRYPT" nocase
        $m2 = "HOW_TO_DECRYPT" nocase
        $m3 = "RESTORE_FILES" nocase
        $m4 = "DECRYPT_INSTRUCTIONS" nocase
        $p1 = "bitcoin" nocase
        $p2 = "monero" nocase
        $p3 = ".onion" nocase
        $p4 = "private key" nocase
    condition:
        any of ($m*) and any of ($p*)
}
""",
    r"""
rule Anti_Forensics_Chain {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "AntiForensics.LogWipe"
        rationale = "Detects co-occurring event log, USN journal, and shadow copy destruction commands used by ransomware and wipers"
        review_status = "verified"
        severity = "malicious"
    strings:
        $w1 = "wevtutil cl" nocase
        $w2 = "wevtutil clear-log" nocase
        $w3 = "fsutil usn deletejournal" nocase
        $w4 = "cipher /w" nocase
        $w5 = "vssadmin delete shadows" nocase
    condition:
        2 of them
}
""",
    r"""
rule Data_Wiper_Tool_Artifacts {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Wiper.DiskErase"
        rationale = "Detects combinations of disk sanitizing tools and partition wipe commands"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $d1 = "sdelete" nocase
        $d2 = "cipher /w" nocase
        $d3 = "fillrand" nocase
        $d4 = "diskpart" nocase
        $d5 = "clean all" nocase
    condition:
        ($d1 or $d2) and ($d3 or $d4 or $d5)
}
""",
    r"""
rule WannaCry_Ransomware_Artifacts {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Ransom.WannaCry"
        rationale = "Detects WannaCry ransomware service name, mutex, and kill-switch artifacts"
        review_status = "verified"
        severity = "malicious"
    strings:
        $w1 = "WannaCrypt" nocase
        $w2 = "WNcry" nocase
        $w3 = "tasksche.exe" nocase
        $w4 = "iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea" nocase
    condition:
        any of them
}
""",
    r"""
rule Ransomware_Encrypt_API_Markers {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Ransom.EncryptAPI"
        rationale = "Detects crypto-encrypt API usage combined with ransom or anti-recovery indicators"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $c1 = "CryptEncrypt" ascii wide
        $c2 = "BCryptEncrypt" ascii wide
        $c3 = "vssadmin" nocase
        $c4 = ".onion" nocase
        $c5 = "bitcoin" nocase
    condition:
        any of ($c1, $c2) and any of ($c3, $c4, $c5)
}
""",
    # -- Script droppers & LOLBins -------------------------------------------
    r"""
rule Script_AMSI_Bypass_Cluster {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "DefenseEvasion.AMSI"
        rationale = "Detects AMSI bypass primitives combined with in-memory protection modification APIs"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $a1 = "amsiInitFailed" nocase
        $a2 = "AmsiScanBuffer" nocase
        $a3 = "amsi.dll" nocase
        $b1 = "VirtualProtect" nocase
        $b2 = "NtProtectVirtualMemory" nocase
    condition:
        any of ($a*) and any of ($b*)
}
""",
    r"""
rule Script_Base64_Exec_Cradle {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Dropper.Script.Base64Exec"
        rationale = "Detects base64 decode-and-execute cradles across PowerShell, Python, and JavaScript"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $e1 = "[Convert]::FromBase64String" nocase
        $e2 = "base64.b64decode" nocase
        $e3 = "atob(" nocase
        $x1 = "Invoke-Expression" nocase
        $x2 = "eval(" nocase
        $x3 = /iex[\s(]/ nocase
    condition:
        any of ($e*) and any of ($x*)
}
""",
    r"""
rule PS_Download_Exec_Cradle {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "TrojanDropper.PowerShell.Cradle"
        rationale = "Detects PowerShell download APIs combined with expression or process execution"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $d1 = "DownloadString" nocase
        $d2 = "DownloadFile" nocase
        $d3 = "Net.WebClient" nocase
        $d4 = "Invoke-WebRequest" nocase
        $d5 = "Invoke-RestMethod" nocase
        $e1 = "Invoke-Expression" nocase
        $e2 = "Start-Process" nocase
        $e3 = /iex[\s(]/ nocase
    condition:
        any of ($d*) and any of ($e*)
}
""",
    r"""
rule LOLBin_Download_Exec_Pairs {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "LivingOffTheLand.Downloader"
        rationale = "Detects LOLBin download-and-execute argument pairs (certutil, bitsadmin, mshta, rundll32, regsvr32, msiexec)"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $a1 = "certutil" nocase
        $a2 = "-urlcache" nocase
        $b1 = "bitsadmin" nocase
        $b2 = "/transfer" nocase
        $c1 = "mshta" nocase
        $c2 = "vbscript:" nocase
        $d1 = "rundll32" nocase
        $d2 = "javascript:" nocase
        $e1 = "regsvr32" nocase
        $e2 = "/i:http" nocase
        $f1 = "msiexec" nocase
        $f2 = "/quiet" nocase
    condition:
        ($a1 and $a2) or ($b1 and $b2) or ($c1 and $c2) or ($d1 and $d2) or ($e1 and $e2) or ($f1 and $f2)
}
""",
    r"""
rule WMI_Volume_Shadow_Copy {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "VssControl.WMI"
        rationale = "Detects WMI/VSS shadow copy enumeration or manipulation used for backup deletion and credential dumping"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $w1 = "win32_shadowcopy" nocase
        $w2 = "shadowcopy" nocase
        $w3 = "vssadmin" nocase
        $c1 = "delete shadows" nocase
        $c2 = "create shadow" nocase
    condition:
        any of ($w*) and any of ($c*)
}
""",
    r"""
rule VBScript_WScript_Dropper {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "TrojanDropper.VBScript"
        rationale = "Detects WScript.Shell droppers invoking shells, scripting hosts, or downloaders"
        review_status = "verified"
        severity = "malicious"
    strings:
        $v1 = "WScript.Shell" nocase
        $v2 = "WScript.CreateObject" nocase
        $run1 = ".Run " nocase
        $run2 = ".Run(" nocase
        $e1 = "powershell" nocase
        $e2 = "cmd.exe" nocase
        $e3 = "mshta" nocase
        $e4 = "cscript" nocase
    condition:
        ($v1 or $v2) and ($run1 or $run2) and any of ($e*)
}
""",
    r"""
rule JS_ActiveX_Shell_Exec {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "TrojanDropper.JScript"
        rationale = "Detects JScript ActiveX shell objects chained to script hosts or command interpreters"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $j1 = "ActiveXObject" nocase
        $j2 = "WScript.CreateObject" nocase
        $j3 = "WScript.Shell" nocase
        $j4 = "Shell.Application" nocase
        $e1 = "powershell" nocase
        $e2 = "cmd.exe" nocase
    condition:
        ($j1 or $j2) and ($j3 or $j4) and any of ($e*)
}
""",
    r"""
rule Python_Stager_Subprocess_Download {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "TrojanDropper.Python"
        rationale = "Detects Python stagers combining subprocess execution, HTTP fetch, and base64 payload decoding"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $p1 = "subprocess.call" nocase
        $p2 = "subprocess.Popen" nocase
        $p3 = "os.system" nocase
        $d1 = "urllib.request" nocase
        $d2 = "requests.get" nocase
        $d3 = "urlopen" nocase
        $b = "base64.b64decode" nocase
    condition:
        any of ($p*) and any of ($d*) and $b
}
""",
    r"""
rule Bash_Reverse_Shell_Classic {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Backdoor.ReverseShell"
        rationale = "Detects classic bash/nc/python reverse-shell construction idioms"
        review_status = "verified"
        severity = "malicious"
    strings:
        $b1 = "/dev/tcp/" nocase
        $b2 = "bash -i" nocase
        $b3 = "nc -e" nocase
        $b4 = "mkfifo" nocase
        $b5 = "socket.connect" nocase
    condition:
        $b1 or $b2 or ($b3 and $b4) or ($b4 and $b5)
}
""",
    r"""
rule Macro_DDE_Server_Exec {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Exploit.Office.DDE"
        rationale = "Detects Office DDE server formulas chained to command interpreters"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $d1 = "=cmd|" nocase
        $d2 = "=dde(" nocase
        $d3 = "ddeauto" nocase
        $e1 = "powershell" nocase
        $e2 = "cmd.exe" nocase
    condition:
        any of ($d*) and any of ($e*)
}
""",
    r"""
rule Office_VBA_Obfuscated_AutoExec {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "TrojanDownloader.MacroVBA.Obfuscated"
        rationale = "Detects Office VBA auto-execution triggers combined with string obfuscation primitives"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $a1 = "AutoOpen" nocase
        $a2 = "Document_Open" nocase
        $a3 = "Workbook_Open" nocase
        $o1 = "FromBase64String" nocase
        $o2 = "StrReverse" nocase
        $o3 = "Chr(" nocase
        $o4 = "String.fromCharCode" nocase
    condition:
        any of ($a*) and any of ($o*)
}
""",
    r"""
rule HTA_Mshta_Payload_Exec {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "TrojanDropper.HTA"
        rationale = "Detects HTA/mshta payloads invoking script hosts, shell objects, or command interpreters"
        review_status = "verified"
        severity = "malicious"
    strings:
        $h1 = "mshta" nocase
        $h2 = "vbscript:" nocase
        $h3 = "<hta:application" nocase
        $e1 = "powershell" nocase
        $e2 = "WScript.Shell" nocase
        $e3 = "Shell.Application" nocase
        $e4 = "cmd.exe" nocase
    condition:
        $h1 and ($h2 or $h3) and any of ($e*)
}
""",
    r"""
rule Temp_Dropper_Exec_Pattern {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "TrojanDropper.TempExec"
        rationale = "Detects scripts staging payloads into temp directories and immediately executing them"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $t1 = "\\AppData\\Local\\Temp\\" nocase
        $t2 = "\\Temp\\" nocase
        $e1 = "cmd /c" nocase
        $e2 = "start " nocase
        $e3 = "copy " nocase
    condition:
        any of ($t*) and $e1 and any of ($e2, $e3)
}
""",
    # -- Native binary / PE -----------------------------------------------
    r"""
rule PE_Classic_Injection_APIs {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "HackTool.PE.Injection"
        rationale = "Detects co-occurrence of classic remote process injection Win32 APIs in executable content"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $wpm = "WriteProcessMemory"
        $vex = "VirtualAllocEx"
        $crt = "CreateRemoteThread"
        $stc = "SetThreadContext"
        $rt = "ResumeThread"
        $qua = "QueueUserAPC"
        $nct = "NtCreateThreadEx"
    condition:
        3 of them
}
""",
    r"""
rule PE_Packer_Injection_Combo {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Trojan.PE.PackedInjection"
        rationale = "Detects packed/protected executables (UPX, VMProtect, Themida, ASPack, MPRESS) combined with injection APIs"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $u1 = "UPX0"
        $u2 = "UPX1"
        $u3 = "UPX!"
        $p1 = ".vmp0"
        $p2 = ".vmp1"
        $p3 = ".themida"
        $p4 = "ASPack"
        $p5 = "MPRESS"
        $inj1 = "WriteProcessMemory"
        $inj2 = "VirtualAllocEx"
        $inj3 = "CreateRemoteThread"
        $inj4 = "NtUnmapViewOfSection"
    condition:
        (any of ($u*) or any of ($p*)) and 2 of ($inj*)
}
""",
    r"""
rule PE_Process_Hollowing_NT_Chain {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Trojan.Loader.ProcessHollowing"
        rationale = "Detects NT-level process hollowing chain: section unmap/create plus context manipulation"
        review_status = "verified"
        severity = "malicious"
    strings:
        $u1 = "NtUnmapViewOfSection" ascii wide
        $u2 = "ZwUnmapViewOfSection" ascii wide
        $s1 = "NtCreateSection" ascii wide
        $s2 = "ZwCreateSection" ascii wide
        $wpm = "WriteProcessMemory" ascii wide
        $stc = "SetThreadContext" ascii wide
        $rt = "ResumeThread" ascii wide
    condition:
        ($u1 or $u2) and ($s1 or $s2) and 2 of ($wpm, $stc, $rt)
}
""",
    r"""
rule Anti_Debugging_API_Cluster {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Trojan.AntiAnalysis"
        rationale = "Detects co-occurring debugger and analysis detection APIs used for anti-analysis"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $d1 = "IsDebuggerPresent"
        $d2 = "CheckRemoteDebuggerPresent"
        $d3 = "NtQueryInformationProcess"
        $d4 = "OutputDebugString"
        $d5 = "FindWindow" nocase
    condition:
        3 of them
}
""",
    r"""
rule VM_Sandbox_Evasion_Artifacts {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Trojan.AntiVM"
        rationale = "Detects virtual machine artifact checks combined with sandbox analysis tool references"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $v1 = "VBoxService" nocase
        $v2 = "vmtoolsd" nocase
        $v3 = "qemu-ga" nocase
        $v4 = "vboxtray" nocase
        $v5 = "VMware" nocase
        $e1 = "wireshark" nocase
        $e2 = "procmon" nocase
        $e3 = "sandboxie" nocase
    condition:
        any of ($v*) and any of ($e*)
}
""",
    r"""
rule Kernelmode_Rootkit_Artifacts {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Rootkit.KernelMode"
        rationale = "Detects kernel driver loading and physical disk access primitives associated with rootkits"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $k1 = "\\\\.\\PhysicalDrive"
        $k2 = "NtLoadDriver"
        $k3 = "PsSetCreateProcessNotifyRoutine"
        $k4 = "IoCreateDevice"
        $k5 = "MmMapIoSpace"
    condition:
        3 of them
}
""",
    r"""
rule ELF_Linux_Stager_Dropper {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Trojan.Linux.Stager"
        rationale = "Detects ELF binaries combining shared-memory staging, chmod execution, and persistence mechanisms"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $e1 = "/dev/shm" nocase
        $e2 = "chmod +x" nocase
        $e3 = "nohup" nocase
        $e4 = "busybox" nocase
        $e5 = "crontab" nocase
    condition:
        uint16(0) == 0x457f and 2 of them
}
""",
    # -- Infostealers -------------------------------------------------------
    r"""
rule Infostealer_Browser_Wallet_Extended {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Infostealer.BrowserWallet"
        rationale = "Detects targeting of additional browser credential stores (Edge, Brave, Opera, Firefox) and crypto wallets"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $b1 = "\\Microsoft\\Edge\\User Data\\" nocase
        $b2 = "\\BraveSoftware\\Brave-Browser\\" nocase
        $b3 = "\\Opera Software\\" nocase
        $b4 = "logins.json" nocase
        $b5 = "key4.db" nocase
        $w1 = "electrum" nocase
        $w2 = "exodus" nocase
        $w3 = "atomic wallet" nocase
        $w4 = "Guarda" nocase
    condition:
        2 of ($b*) and any of ($w*)
}
""",
    r"""
rule Infostealer_Discord_Telegram_Tokens {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Infostealer.MessagingTokens"
        rationale = "Detects Discord token theft patterns and Telegram bot API exfiltration endpoints"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $d1 = "discord" nocase
        $d2 = "token" nocase
        $d3 = "leveldb" nocase
        $t1 = "api.telegram.org" nocase
        $t2 = "sendmessage" nocase
        $t3 = "/bot" nocase
    condition:
        ($d1 and $d2 and $d3) or ($t1 and $t2 and $t3)
}
""",
    # -- C2, families, botnets ----------------------------------------------
    r"""
rule CobaltStrike_Beacon_Artifacts {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Trojan.CobaltStrike"
        rationale = "Detects Cobalt Strike beacon malleable-profile and staging artifacts"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $c1 = "spawnto" nocase
        $c2 = "post-ex" nocase
        $c3 = "tasks.dll" nocase
        $c4 = "%COMSPEC%" nocase
        $c5 = "wininet.dll" nocase
        $c6 = "beacon" nocase
    condition:
        any of ($c1, $c2, $c3) and any of ($c4, $c5, $c6)
}
""",
    r"""
rule Meterpreter_Implant_Artifacts {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Trojan.Meterpreter"
        rationale = "Detects Meterpreter implant extension and transport artifact strings"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $m1 = "metsvc" nocase
        $m2 = "meterpreter" nocase
        $m3 = "stdapi" nocase
        $m4 = "kiom" nocase
        $m5 = "incognito" nocase
    condition:
        any of ($m1, $m2) or 2 of ($m3, $m4, $m5)
}
""",
    r"""
rule Mirai_Gafgyt_IoT_Botnet {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Worm.IoT.Botnet"
        rationale = "Detects Mirai/Gafgyt IoT botnet markers: busybox telnet scanning, MTD block access, and self-replication"
        review_status = "verified"
        severity = "malicious"
    strings:
        $b1 = "/bin/busybox" nocase
        $b2 = "telnetscan" nocase
        $b3 = "/dev/mtdblock" nocase
        $b4 = "echobot" nocase
        $b5 = "gafgyt" nocase
        $b6 = "selfrep" nocase
    condition:
        any of ($b2, $b3, $b4, $b5, $b6) or ($b1 and $b2)
}
""",
    r"""
rule Cryptominer_Stratum_Pool {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "PUA.Cryptominer"
        rationale = "Detects stratum mining pool endpoints and miner binaries combined with mining algorithm identifiers"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $s1 = "stratum+tcp" nocase
        $s2 = "stratum+ssl" nocase
        $s3 = "xmrig" nocase
        $s4 = "nanopool" nocase
        $s5 = "supportxmr" nocase
        $s6 = "minergate" nocase
        $s7 = "cryptonight" nocase
    condition:
        any of ($s1, $s2) or 2 of ($s3, $s4, $s5, $s6, $s7)
}
""",
    r"""
rule TOR_Hidden_Service_C2 {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Trojan.TOR.C2"
        rationale = "Detects .onion addresses combined with Tor client or hidden-service configuration artifacts"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $t1 = ".onion" nocase
        $t2 = "torsocks" nocase
        $t3 = "tor.exe" nocase
        $t4 = "hidden service" nocase
        $t5 = "torrc" nocase
    condition:
        $t1 and any of ($t2, $t3, $t4, $t5)
}
""",
    # -- Webshells ------------------------------------------------------------
    r"""
rule Backdoor_Webshell_ASP_ASPX {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Backdoor.Webshell.ASPX"
        rationale = "Detects ASP/PHP webshell eval-and-request patterns with encoded payload execution"
        review_status = "verified"
        severity = "malicious"
    strings:
        $w1 = "eval(request" nocase
        $w2 = "eval($_" nocase
        $w3 = "shell_exec($_" nocase
        $w4 = "passthru($_" nocase
        $w5 = "eval(gzinflate" nocase
        $w6 = "assert($_" nocase
    condition:
        any of them
}
""",
    # -- Persistence ----------------------------------------------------------
    r"""
rule Persistence_Registry_Run_Keys {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Persistence.RegistryRun"
        rationale = "Detects scripts writing to registry Run/RunOnce, Winlogon, IFEO, or service persistence locations"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $k1 = "CurrentVersion\\Run" nocase
        $k2 = "CurrentVersion\\RunOnce" nocase
        $k3 = "Winlogon\\Shell" nocase
        $k4 = "Winlogon\\Userinit" nocase
        $k5 = "reg add" nocase
        $k6 = "Image File Execution Options" nocase
    condition:
        $k5 and any of ($k1, $k2, $k3, $k4, $k6)
}
""",
    r"""
rule Persistence_Scheduled_Task_Service {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Persistence.TaskService"
        rationale = "Detects scheduled task creation at logon/startup and service install command pairs"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $t1 = "schtasks /create" nocase
        $t2 = "/sc onlogon" nocase
        $t3 = "/sc onstart" nocase
        $t4 = "sc create" nocase
        $t5 = "binpath" nocase
        $t6 = "new-service" nocase
        $t7 = "start-service" nocase
    condition:
        ($t1 and ($t2 or $t3)) or ($t4 and $t5) or ($t6 and $t7)
}
""",
    # -- Lateral movement -----------------------------------------------------
    r"""
rule RAT_Lateral_Movement_Commands {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Worm.LateralMovement"
        rationale = "Detects account creation, remote execution, and scheduled task lateral movement command chains"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $r1 = "net user" nocase
        $r2 = "/add" nocase
        $r3 = "net localgroup" nocase
        $r4 = "administrators" nocase
        $r5 = "psexec" nocase
        $r6 = "wmic process call create" nocase
        $r7 = "schtasks /create" nocase
    condition:
        ($r1 and $r2 and ($r3 or $r4)) or ($r5 and $r6) or ($r6 and $r7)
}
""",
    # -- Known malware family tags -------------------------------------------
    r"""
rule Infostealer_RAT_Family_Tags {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Infostealer.Generic.FamilyTag"
        rationale = "Detects distinctive self-identifying strings of commodity RATs and infostealers"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $f1 = "AgentTesla" nocase
        $f2 = "Remcos" nocase
        $f3 = "LimeRAT" nocase
        $f4 = "AsyncRAT" nocase
        $f5 = "njRAT" nocase
        $f6 = "QuasarRAT" nocase
        $f7 = "XWorm" nocase
        $f8 = "VenomRAT" nocase
        $f9 = "Nanocore" nocase
        $f10 = "PoisonIvy" nocase
        $f11 = "DarkComet" nocase
        $f12 = "NetWire" nocase
        $f13 = "LummaC2" nocase
        $f14 = "StealC" nocase
        $f15 = "RisePro" nocase
        $f16 = "MetaStealer" nocase
        $f17 = "Rhadamanthys" nocase
        $f18 = "Meduza" nocase fullword
        $f19 = "MassLogger" nocase
        $f20 = "Havex" nocase
        $f21 = "Formbook" nocase
        $f22 = "Lokibot" nocase
    condition:
        any of them
}
""",
    r"""
rule Ransomware_Family_Tags {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Ransom.FamilyTag"
        rationale = "Detects self-identifying family markers of major ransomware families"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $r1 = "LockBit" nocase
        $r2 = ".lockbit" nocase
        $r3 = "Sodinokibi" nocase
        $r5 = ".phobos" nocase
        $r6 = "STOP/Djvu" nocase
        $r7 = ".djvu" nocase
        $r8 = "ALPHV" nocase
        $r9 = ".alphv" nocase
        $r10 = "Conti" nocase fullword
        $r11 = "Ryuk" nocase fullword
        $r12 = ".ryuk" nocase
        $r13 = ".hive" nocase
        $r14 = "Black Basta" nocase
        $r15 = "Akira" nocase fullword
        $r18 = ".maze" nocase
    condition:
        any of ($r1, $r2, $r3, $r5, $r6, $r7, $r8, $r9, $r10, $r11, $r12, $r13, $r14, $r15, $r18)
}
""",
    # -- Defense evasion ------------------------------------------------------
    r"""
rule Defender_Tampering_Commands {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "DefenseEvasion.DefenderTamper"
        rationale = "Detects scripts disabling Defender protections, adding exclusions, or stopping security services"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $d1 = "Set-MpPreference" nocase
        $d2 = "Add-MpPreference" nocase
        $d3 = "-DisableRealtimeMonitoring" nocase
        $d4 = "MpCmdRun" nocase
        $d5 = "net stop windefend" nocase
        $d6 = "DisableAntiSpyware" nocase
        $d7 = "ExclusionPath" nocase
    condition:
        any of ($d*)
}
""",
    r"""
rule ETW_AMSI_Patch_Cluster {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "DefenseEvasion.ETWAMSI"
        rationale = "Detects telemetry and AMSI patching primitives used to blind endpoint detection"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $e1 = "EtwEventWrite" ascii wide
        $e2 = "EtwEventRegister" ascii wide
        $e3 = "NtTraceEvent" ascii wide
        $a1 = "AmsiScanBuffer" nocase
        $a2 = "AmsiUtils" nocase
        $p1 = "VirtualProtect" nocase
    condition:
        (2 of ($e*) and $p1) or (any of ($a*) and $p1)
}
""",
    r"""
rule Direct_Syscall_Injection_Cluster {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "HackTool.DirectSyscall"
        rationale = "Detects direct NT syscall wrappers for memory allocation, write, and thread creation"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $s1 = "NtAllocateVirtualMemory" ascii wide
        $s2 = "NtWriteVirtualMemory" ascii wide
        $s3 = "NtCreateThreadEx" ascii wide
        $s4 = "NtProtectVirtualMemory" ascii wide
        $s5 = "NtQueueApcThread" ascii wide
    condition:
        3 of them
}
""",
    r"""
rule Process_Doppelganging_Chain {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Trojan.ProcessDoppelganging"
        rationale = "Detects NT API chain used for process doppelgänging and transacted hollowing"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $p1 = "NtCreateProcessEx" ascii wide
        $p2 = "NtCreateSection" ascii wide
        $p3 = "NtWriteVirtualMemory" ascii wide
        $p4 = "NtResumeProcess" ascii wide
        $p5 = "NtRollbackTransaction" ascii wide
    condition:
        3 of them
}
""",
    r"""
rule BYOVD_Vulnerable_Driver_Names {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Rootkit.BYOVD"
        rationale = "Detects binaries of known-abused vulnerable drivers used in bring-your-own-vulnerable-driver attacks"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $v1 = "RTCore64.sys" nocase
        $v2 = "DBUtil_2_3.sys" nocase
        $v3 = "gdrv.sys" nocase
        $v4 = "ene.sys" nocase
        $v5 = "mhyprot2.sys" nocase
        $v6 = "iqvw64e.sys" nocase
        $v7 = "WinRing0" nocase
        $v8 = "AsIO3.sys" nocase
        $v9 = "GLCKIO2.sys" nocase
        $v10 = "inpoutx64.sys" nocase
    condition:
        any of them
}
""",
    # -- UAC bypass / credential & key theft ----------------------------------
    r"""
rule UAC_Bypass_Fodhelper_Pattern {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "DefenseEvasion.UACBypass"
        rationale = "Detects fodhelper/computerdefaults UAC bypass registry hijack patterns"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $u1 = "fodhelper" nocase
        $u2 = "computerdefaults" nocase
        $u3 = "eventvbs" nocase
        $u4 = "sdclt" nocase
        $k1 = "mscfile\\shell\\open\\command" nocase
        $k2 = "exefile\\shell\\open\\command" nocase
        $k3 = "HKCU\\Software\\Classes\\" nocase
    condition:
        any of ($u*) and $k3 and any of ($k1, $k2)
}
""",
    r"""
rule Keylogger_Artifact_Cluster {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Spyware.Keylogger"
        rationale = "Detects co-occurring keyboard hook, foreground window, and clipboard surveillance APIs"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $k1 = "GetAsyncKeyState" ascii wide
        $k2 = "SetWindowsHookEx" ascii wide
        $k3 = "WH_KEYBOARD_LL" ascii wide
        $k4 = "GetForegroundWindow" ascii wide
        $k5 = "GetClipboardData" ascii wide
        $k6 = "SetClipboardData" ascii wide
    condition:
        3 of them
}
""",
    r"""
rule Clipboard_Crypto_Hijack {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Trojan.ClipboardHijack"
        rationale = "Detects clipboard monitoring APIs combined with cryptocurrency address formats"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $c1 = "GetClipboardData" ascii wide
        $c2 = "SetClipboardData" ascii wide
        $c3 = "OpenClipboard" ascii wide
        $btc = /[13][a-km-zA-HJ-NP-Z1-9]{25,34}/
        $eth = /0x[a-fA-F0-9]{40}/
        $xmr = /4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}/
    condition:
        any of ($c*) and any of ($btc, $eth, $xmr)
}
""",
    r"""
rule SSH_Cloud_Credential_Theft {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Infostealer.SSHCloud"
        rationale = "Detects targeting of SSH keys, cloud credential files, and Docker socket access by stealers"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $s1 = "id_rsa" nocase
        $s1b = "id_ed25519" nocase
        $s2 = ".ssh" nocase
        $s3 = "authorized_keys" nocase
        $a1 = ".aws/credentials" nocase
        $a2 = "aws_secret_access_key" nocase
        $d1 = "docker.sock" nocase
        $d2 = "/var/run/docker.sock" nocase
    condition:
        (any of ($s*) and any of ($a*, $d*)) or ($s3 and $s2)
}
""",
    # -- Phishing / social engineering lures -----------------------------------
    r"""
rule ClickFix_Social_Engineering_Lure {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Phish.ClickFix"
        rationale = "Detects fake CAPTCHA/verification lures instructing users to paste and run PowerShell commands"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $l1 = "verify you are human" nocase
        $l2 = "verify that you are human" nocase
        $l3 = "press windows + r" nocase
        $l4 = "windows key + r" nocase
        $l5 = "ctrl + v" nocase
        $p1 = "powershell" nocase
        $p2 = /iex[\s(]/ nocase
        $p3 = "mshta" nocase
    condition:
        any of ($l*) and any of ($p*)
}
""",
    r"""
rule Fake_Browser_Update_Lure {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Phish.FakeUpdate"
        rationale = "Detects fake browser/plugin update pages chaining to script execution"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $u1 = "your browser is out of date" nocase
        $u2 = "update your browser" nocase
        $u3 = "flash player is out of date" nocase
        $u4 = "browser update required" nocase
        $p1 = "powershell" nocase
        $p2 = "mshta" nocase
        $p3 = /irm[\s|]/ nocase
        $p4 = /iwr[\s|]/ nocase
    condition:
        any of ($u*) and any of ($p*)
}
""",
    r"""
rule Credential_Phishing_Form_Lure {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Phish.CredentialHarvest"
        rationale = "Detects credential-harvesting page language combined with password fields and form actions"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $l1 = "your password will expire" nocase
        $l2 = "verify your account" nocase
        $l3 = "unusual sign-in activity" nocase
        $l4 = "confirm your password" nocase
        $f1 = "type=\"password\"" nocase
        $f2 = "action=" nocase
    condition:
        any of ($l*) and $f1 and $f2
}
""",
    # -- Web3 / crypto drainers -----------------------------------------------
    r"""
rule Web3_Drainer_Script_Artifacts {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "CryptoDrainer.Web3"
        rationale = "Detects Web3 drainer script patterns: wallet providers, approval calls, and transaction signing"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $w1 = "window.ethereum" nocase
        $w2 = "eth_sendTransaction" nocase
        $w3 = "setApprovalForAll" nocase
        $w4 = "eth_sign" nocase
        $w5 = "drain" nocase
        $w6 = "approve(" nocase
    condition:
        any of ($w1, $w2, $w3, $w4) and any of ($w5, $w6)
}
""",
    # -- macOS / cross-platform -----------------------------------------------
    r"""
rule MacOS_Osascript_Dropper {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "TrojanDropper.macOS"
        rationale = "Detects AppleScript do-shell-script droppers chaining to downloaders"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $a1 = "do shell script" nocase
        $d1 = "curl " nocase
        $d2 = "wget " nocase
        $d3 = "bash -c" nocase
        $d4 = "nc -lvnp" nocase
    condition:
        $a1 and any of ($d*)
}
""",
    # -- Office / document vectors --------------------------------------------
    r"""
rule Office_XLM_Excel4_Macro {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "TrojanDownloader.Excel4"
        rationale = "Detects Excel 4.0/XLM macro execution primitives (CALL/REGISTER) used by modern droppers"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $x1 = "Excel 4.0" nocase
        $x2 = "CALL(" nocase
        $x3 = "REGISTER(" nocase
        $x4 = "EXEC(" nocase
    condition:
        $x1 and any of ($x2, $x3, $x4)
}
""",
    r"""
rule Office_Field_Code_Remote_Exec {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Exploit.Office.FieldCode"
        rationale = "Detects remote field codes (INCLUDEPICTURE/linked templates) chained to script execution"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $f1 = "INCLUDEPICTURE" nocase
        $f2 = "INCLUDETEXT" nocase
        $u = /https?:\/\//
        $e1 = "powershell" nocase
        $e2 = "cmd.exe" nocase
        $e3 = "mshta" nocase
    condition:
        any of ($f*) and $u and any of ($e*)
}
""",
    r"""
rule CHM_HH_Malware_Lolbin {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "TrojanDropper.CHM"
        rationale = "Detects hh.exe/ms-its help-file stagers combined with script or remote payload references"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $h1 = "hh.exe" nocase
        $h2 = "ms-its:" nocase
        $h3 = "javascript:" nocase
        $h4 = ".chm" nocase
        $e1 = "powershell" nocase
        $e2 = "wscript" nocase
    condition:
        ($h1 or $h2) and any of ($h3, $h4) and any of ($e*)
}
""",
    # -- More LOLBins -----------------------------------------------------------
    r"""
rule MSBuild_InstallUtil_LOLBins {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "LivingOffTheLand.CompileExec"
        rationale = "Detects MSBuild inline tasks and .NET utility LOLBins (InstallUtil, regasm, regsvcs) abused for execution"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $m1 = "<InlineTask" nocase
        $m2 = "<UsingTask" nocase
        $m3 = "msbuild" nocase
        $m4 = "installutil" nocase
        $m5 = "regasm" nocase
        $m6 = "regsvcs" nocase
        $m7 = "certoc" nocase
        $e1 = "powershell" nocase
        $e2 = "cmd.exe" nocase
        $e3 = /\/u[\s]/ nocase
        $e4 = "javascript:" nocase
    condition:
        (any of ($m*) and any of ($e1, $e2)) or (any of ($m4, $m5, $m6, $m7) and any of ($e3, $e4))
}
""",
    r"""
rule PowerShell_Reflection_Load {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "DefenseEvasion.DotNetLoad"
        rationale = "Detects in-memory .NET assembly loading and reflection invocation used for fileless execution"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $r1 = "[Reflection.Assembly]::Load" nocase
        $r2 = "[System.Reflection.Assembly]::Load" nocase
        $i1 = "GetType(" nocase
        $i2 = "InvokeMember" nocase
        $i3 = "GetMethod(" nocase
    condition:
        any of ($r*) and 2 of ($i*)
}
""",
    # -- WMI / IFEO / screensaver persistence ----------------------------------
    r"""
rule WMI_Event_Subscription_Persistence {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Persistence.WMI"
        rationale = "Detects WMI permanent event subscription artifacts used for fileless persistence"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $w1 = "__EventFilter" nocase
        $w2 = "__EventConsumer" nocase
        $w3 = "__FilterToConsumerBinding" nocase
        $w4 = "CommandLineEventConsumer" nocase
        $w5 = "ActiveScriptEventConsumer" nocase
    condition:
        3 of them
}
""",
    r"""
rule IFEO_Debugger_Persistence {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Persistence.IFEODebugger"
        rationale = "Detects Image File Execution Options debugger hijack persistence patterns"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $i1 = "Image File Execution Options" nocase
        $i2 = "Debugger" nocase
        $k1 = "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options" nocase
    condition:
        $k1 or ($i1 and $i2)
}
""",
    r"""
rule Screensaver_SCR_Persistence {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Persistence.Screensaver"
        rationale = "Detects screensaver-based persistence via ScreenSaveActive and scrnsave.exe configuration"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $s1 = "ScreenSaveActive" nocase
        $s2 = "scrnsave.exe" nocase
        $s3 = "ScreenSaverIsSecure" nocase
        $s4 = ".scr" nocase
    condition:
        ($s1 and $s2) or ($s3 and $s4)
}
""",
    r"""
rule Netsh_Helper_DLL_Persistence {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Persistence.NetshHelper"
        rationale = "Detects netsh helper DLL persistence installation commands"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $n1 = "netsh helper" nocase
        $d1 = ".dll" nocase
        $a1 = "add helper" nocase
    condition:
        ($n1 or $a1) and $d1
}
""",
    # -- DDoS / wiper extras -----------------------------------------------------
    r"""
rule DDoS_Bot_Artifacts {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Trojan.DDoS"
        rationale = "Detects LOIC/TS3-style DDoS bot flood commands and C2 tasking strings"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $d1 = "loic" nocase
        $d2 = "udp flood" nocase
        $d3 = "tcp flood" nocase
        $d4 = "http flood" nocase
        $d5 = "ts3-" nocase
        $d6 = "HOIC" nocase
    condition:
        ($d1 or $d6) and any of ($d2, $d3, $d4) or ($d5 and any of ($d2, $d3, $d4))
}
""",
    r"""
rule Linux_Cron_Persistence_Dropper {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Persistence.LinuxCron"
        rationale = "Detects Linux cron persistence combined with download-and-execute stagers"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $c1 = "crontab" nocase
        $c2 = "/etc/cron" nocase
        $c3 = "(reboot)" nocase
        $d1 = "curl " nocase
        $d2 = "wget " nocase
        $d3 = "chmod +x" nocase
    condition:
        any of ($c*) and any of ($d*)
}
""",
]

# ---------------------------------------------------------------------------
# Contextual indicator list expansions
# ---------------------------------------------------------------------------

NEW_SUSPICIOUS_EXTENSIONS = [
    ".ade", ".adp", ".apk", ".appx", ".appxbundle", ".application",
    ".appref-ms", ".arj", ".asax", ".ascx", ".ashx", ".asmx", ".aspx",
    ".axd", ".bas", ".cab", ".cdx", ".cmd", ".diagcab", ".dif",
    ".dot", ".eml", ".gadget", ".hlp", ".hpj", ".ins", ".iqy",
    ".isp", ".its", ".job", ".js", ".library-ms", ".lzh", ".mcl",
    ".mcu", ".msc", ".msix", ".msixbundle", ".msp", ".mst", ".msu",
    ".one", ".prf", ".prg", ".prn", ".rar", ".scf", ".searchconnector-ms",
    ".setting", ".sh", ".bash", ".shb", ".shs", ".slk", ".themepack",
    ".theme", ".url", ".website", ".ws", ".wsc", ".xll", ".z",
    ".zip", ".7z", ".001", ".scpt", ".applescript", ".command",
    ".workflow", ".scptd",
]

NEW_DOUBLE_EXTENSION_PATTERNS = [
    ".pdf.scr", ".pdf.com", ".pdf.bat", ".pdf.cmd", ".pdf.pif",
    ".pdf.hta", ".pdf.lnk", ".pdf.vbs", ".pdf.js", ".pdf.jar",
    ".doc.vbs", ".doc.scr", ".doc.pif", ".doc.bat", ".doc.cmd",
    ".xls.exe", ".xls.vbs", ".xlsx.scr", ".xlsx.vbs",
    ".ppt.exe", ".ppt.vbs", ".jpg.js", ".jpg.vbs", ".png.js",
    ".mp3.vbs", ".mp4.js", ".mp4.scr", ".txt.vbs", ".txt.js",
    ".docm.exe", ".xlsm.exe", ".zip.vbs", ".rar.js", ".iso.exe",
    ".img.exe", ".pdf.exe.js", ".pdf.scpt", ".doc.scpt", ".jpg.scpt",
]

NEW_HEURISTIC_FOLDERS = [
    "$Recycle.Bin",
    "Windows\\Temp",
    "Windows\\System32\\Tasks",
    "AppData\\Local\\Microsoft\\Windows\\INetCookies",
    "AppData\\Local\\Microsoft\\Windows\\WebCache",
    "AppData\\Local\\Microsoft\\Windows\\Explorer",
    "AppData\\Roaming\\Microsoft\\Windows\\Recent",
    "AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
    "ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp",
]

NEW_HEURISTIC_EXTENSIONS = [
    ".pif", ".hta", ".cpl", ".wsf", ".wsh", ".jse", ".vbe", ".msh",
    ".msh1", ".msh2", ".reg", ".inf", ".scf", ".url", ".lnk",
    ".setting", ".searchconnector-ms", ".library-ms", ".application",
    ".appref-ms", ".theme", ".themepack", ".ws", ".wsc", ".xll",
    ".iqy", ".slk", ".prn", ".ins", ".isp", ".its", ".job",
    ".scpt", ".applescript", ".command",
]

NEW_FILE_TYPE_PRIORITIES = {
    "high": [
        ".ade", ".adp", ".apk", ".appx", ".appxbundle", ".application",
        ".appref-ms", ".asax", ".ascx", ".ashx", ".asmx", ".aspx",
        ".axd", ".bas", ".cab", ".chm", ".cmd", ".cpl", ".diagcab",
        ".gadget", ".hlp", ".hpj", ".ins", ".isp", ".its", ".job",
        ".library-ms", ".msc", ".msix", ".msixbundle", ".msp",
        ".mst", ".msu", ".reg", ".scf", ".searchconnector-ms",
        ".setting", ".shb", ".shs", ".themepack", ".theme", ".url",
        ".ws", ".wsc", ".xll", ".iqy", ".dif", ".one",
    ],
    "medium": [
        ".arj", ".lzh", ".z", ".eml", ".msg", ".vsd", ".vsdx",
        ".pub", ".iqy", ".slk", ".prn", ".xps", ".oxps", ".mpp",
        ".one", ".dwg", ".epub", ".mobi", ".azw3",
    ],
    "low": [
        ".xps", ".oxps", ".epub", ".mobi", ".azw3", ".wmv", ".flv",
        ".webm", ".woff", ".woff2", ".ttf", ".otf",
    ],
}

NEW_BEHAVIORAL = {
    "suspicious_registry_keys": [
        "HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
        "HKCU\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
        "HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options",
        "HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows\\AppInit_DLLs",
        "HKLM\\SYSTEM\\CurrentControlSet\\Services",
        "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
        "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ShellIconOverlayIdentifiers",
        "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
    ],
    "suspicious_network_ports": [
        5900, 6000, 8080, 8443, 9001, 9050, 9051, 9999,
    ],
    "suspicious_process_names": [],
}

_RULE_NAME_RE = re.compile(r"^\s*rule\s+([A-Za-z0-9_]+)", re.MULTILINE)


def _merge_unique(existing: list, additions: list) -> list:
    seen = {str(x).lower() for x in existing}
    merged = list(existing)
    for item in additions:
        key = str(item).lower()
        if key not in seen:
            seen.add(key)
            merged.append(item)
    return merged


def _extract_rule_names(rules: list[str]) -> set[str]:
    names = set()
    for rule_text in rules:
        m = _RULE_NAME_RE.search(str(rule_text))
        if m:
            names.add(m.group(1))
    return names


def main() -> int:
    if not SIGNATURES_PATH.exists():
        print(f"Baseline file not found: {SIGNATURES_PATH}", file=sys.stderr)
        return 1

    data = json.loads(SIGNATURES_PATH.read_text(encoding="utf-8"))

    data["version"] = NEW_VERSION
    data["description"] = (
        "Sentinel verified local definition baseline "
        f"(v{NEW_VERSION} — curated multi-family YARA collection, expanded "
        "contextual indicators, and verified hash provenance)."
    )

    # YARA rules: preserve existing order, replace content for known names,
    # append genuinely new rules (idempotent regeneration).
    existing_rules = [str(r) for r in data.get("yara_rules", [])]
    name_to_index = {}
    for idx, rule_text in enumerate(existing_rules):
        m = _RULE_NAME_RE.search(rule_text)
        if m:
            name_to_index[m.group(1)] = idx
    added_rules = 0
    for rule_text in NEW_YARA_RULES:
        rule_text = rule_text.strip("\n")
        name_match = _RULE_NAME_RE.search(rule_text)
        name = name_match.group(1) if name_match else ""
        if name and name in name_to_index:
            if existing_rules[name_to_index[name]] != rule_text:
                existing_rules[name_to_index[name]] = rule_text
                added_rules += 1
            continue
        existing_rules.append(rule_text)
        if name:
            name_to_index[name] = len(existing_rules) - 1
        added_rules += 1
    data["yara_rules"] = existing_rules

    # Contextual indicator lists
    for key, additions in (
        ("suspicious_extensions", NEW_SUSPICIOUS_EXTENSIONS),
        ("double_extension_patterns", NEW_DOUBLE_EXTENSION_PATTERNS),
        ("heuristic_folders", NEW_HEURISTIC_FOLDERS),
        ("heuristic_extensions", NEW_HEURISTIC_EXTENSIONS),
    ):
        data[key] = _merge_unique(data.get(key, []), additions)

    # File type priorities: union per tier
    priorities = data.get("file_type_priorities", {})
    for tier, exts in NEW_FILE_TYPE_PRIORITIES.items():
        priorities[tier] = _merge_unique(priorities.get(tier, []), exts)
    data["file_type_priorities"] = priorities

    # Behavioral signatures
    behavioral = data.get("behavioral_signatures", {})
    for kind, values in NEW_BEHAVIORAL.items():
        behavioral[kind] = _merge_unique(behavioral.get(kind, []), values)
    data["behavioral_signatures"] = behavioral

    SIGNATURES_PATH.write_text(
        json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    print(f"Wrote {SIGNATURES_PATH}")
    print(f"  version: {data['version']}")
    print(f"  yara_rules: {len(existing_rules)} (+{added_rules} new)")
    print(f"  suspicious_extensions: {len(data['suspicious_extensions'])}")
    print(f"  double_extension_patterns: {len(data['double_extension_patterns'])}")
    print(f"  heuristic_folders: {len(data['heuristic_folders'])}")
    print(f"  heuristic_extensions: {len(data['heuristic_extensions'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
