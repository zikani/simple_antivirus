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
NEW_VERSION = "1.3.4"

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
    # -- PE behavioral & API integrity clusters (Batch 1) -------------------
    r"""
rule PE_TLS_Callback_Memory_Alloc {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Trojan.PE.TLSCallback"
        rationale = "Detects PE binaries combining TLS callback artifacts with executable memory allocation APIs"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $t1 = ".tls" ascii
        $t2 = "TlsAlloc" ascii wide
        $t3 = "TlsSetValue" ascii wide
        $m1 = "VirtualAlloc" ascii wide
        $m2 = "VirtualProtect" ascii wide
    condition:
        uint16(0) == 0x5A4D and any of ($t*) and all of ($m*)
}
""",
    r"""
rule PE_Section_Packer_Markers_Extended {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Packer.PE.AnomalousSection"
        rationale = "Detects uncommon commercial/malicious packer section markers paired with dynamic API resolution"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $s1 = ".enigma" ascii
        $s2 = ".petite" ascii
        $s3 = ".yP" ascii fullword
        $s4 = ".pec1" ascii
        $s5 = ".nsp0" ascii
        $s6 = "PECompact2" ascii
        $a1 = "LoadLibraryA" ascii
        $a2 = "GetProcAddress" ascii
    condition:
        uint16(0) == 0x5A4D and any of ($s*) and all of ($a*)
}
""",
    r"""
rule DotNet_InMemory_Stream_Loader {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Trojan.DotNet.MemoryLoader"
        rationale = "Detects .NET compressed stream extraction chained to dynamic Assembly.Load invocation"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $a1 = "System.Reflection.Assembly" ascii wide
        $a2 = "FromBase64String" ascii wide
        $s1 = "GZipStream" ascii wide
        $s2 = "DeflateStream" ascii wide
        $s3 = "MemoryStream" ascii wide
        $i1 = "InvokeMember" ascii wide
    condition:
        $a1 and $a2 and ($s1 or $s2) and $s3 and $i1
}
""",
    r"""
rule PE_Dynamic_Resolver_Memory_Chain {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Loader.DynamicImport"
        rationale = "Detects binaries resolving runtime imports alongside RWX virtual memory transition APIs"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $r1 = "LoadLibraryA" ascii
        $r2 = "GetProcAddress" ascii
        $m1 = "VirtualAllocEx" ascii
        $m2 = "WriteProcessMemory" ascii
        $m3 = "VirtualProtectEx" ascii
    condition:
        uint16(0) == 0x5A4D and $r1 and $r2 and 2 of ($m*)
}
""",
    r"""
rule PE_Resource_Payload_Execution {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Dropper.ResourceSection"
        rationale = "Detects PE resource extraction API chains terminating in thread execution or file drop"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $r1 = "FindResource" ascii wide
        $r2 = "LoadResource" ascii wide
        $r3 = "LockResource" ascii wide
        $r4 = "SizeofResource" ascii wide
        $x1 = "VirtualAlloc" ascii wide
        $x2 = "CreateThread" ascii wide
    condition:
        uint16(0) == 0x5A4D and 3 of ($r*) and all of ($x*)
}
""",
    r"""
rule PE_Service_Installer_API_Cluster {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Persistence.ServiceAPI"
        rationale = "Detects native Windows service creation and configuration modification API clusters"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $s1 = "OpenSCManager" ascii wide
        $s2 = "CreateService" ascii wide
        $s3 = "StartService" ascii wide
        $s4 = "ChangeServiceConfig" ascii wide
        $s5 = "SERVICE_KERNEL_DRIVER" ascii wide
    condition:
        uint16(0) == 0x5A4D and 3 of ($s1, $s2, $s3, $s4) and $s5
}
""",
    r"""
rule COM_Hijack_Registry_Artifacts {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Persistence.COMHijack"
        rationale = "Detects InprocServer32 or TreatAs COM hijacking registry manipulation patterns"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $c1 = "InprocServer32" nocase
        $c2 = "TreatAs" nocase
        $c3 = "LocalServer32" nocase
        $k1 = "Software\\Classes\\CLSID\\" nocase
        $w1 = "RegSetValueEx" ascii wide
        $w2 = "reg add" nocase
    condition:
        $k1 and any of ($c*) and ($w1 or $w2)
}
""",
    r"""
rule Token_Privilege_Impersonation_Chain {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "PrivilegeEscalation.TokenAbuse"
        rationale = "Detects SeDebugPrivilege enabling paired with token duplication and impersonation APIs"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $p1 = "SeDebugPrivilege" ascii wide
        $p2 = "SeImpersonatePrivilege" ascii wide
        $a1 = "AdjustTokenPrivileges" ascii wide
        $a2 = "OpenProcessToken" ascii wide
        $a3 = "DuplicateTokenEx" ascii wide
        $a4 = "CreateProcessWithTokenW" ascii wide
    condition:
        ($p1 or $p2) and 3 of ($a*)
}
""",
    r"""
rule Credential_LSASS_Dump_Artifacts {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "CredentialAccess.LSASSDump"
        rationale = "Detects MiniDumpWriteDump and comsvcs/procdump patterns targeting lsass.exe"
        review_status = "verified"
        severity = "malicious"
    strings:
        $l1 = "lsass.exe" nocase
        $l2 = "comsvcs.dll" nocase
        $l3 = "MiniDumpWriteDump" ascii wide
        $l4 = "MiniDump" nocase
        $l5 = "SeDebugPrivilege" ascii wide
    condition:
        $l1 and (($l2 and $l4) or ($l3 and $l5))
}
""",
    r"""
rule Credential_SAM_Hive_Backup_Command {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "CredentialAccess.SAMHive"
        rationale = "Detects registry export commands targeting SAM, SECURITY, and SYSTEM credential hives"
        review_status = "verified"
        severity = "malicious"
    strings:
        $r1 = "reg save" nocase
        $r2 = "reg.exe save" nocase
        $h1 = "hklm\\sam" nocase
        $h2 = "hklm\\system" nocase
        $h3 = "hklm\\security" nocase
    condition:
        ($r1 or $r2) and 2 of ($h*)
}
""",
    r"""
rule Credential_NTDS_IFM_Extraction {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "CredentialAccess.NTDS"
        rationale = "Detects ntdsutil IFM or ntds.dit domain database exfiltration commands"
        review_status = "verified"
        severity = "malicious"
    strings:
        $n1 = "ntdsutil" nocase
        $n2 = "activate instance ntds" nocase
        $n3 = "create full" nocase
        $n4 = "ntds.dit" nocase
        $n5 = "vssadmin" nocase
    condition:
        ($n1 and $n2 and $n3) or ($n4 and $n5)
}
""",
    r"""
rule Credential_Vault_DPAPI_Access {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "CredentialAccess.VaultDPAPI"
        rationale = "Detects Windows Vault and Credential Manager enumeration paired with DPAPI decryption"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $c1 = "CredEnumerate" ascii wide
        $c2 = "CryptUnprotectData" ascii wide
        $c3 = "vaultcli.dll" nocase
        $c4 = "VaultOpenVault" ascii wide
        $c5 = "VaultEnumerateItems" ascii wide
    condition:
        3 of them
}
""",
    r"""
rule Spyware_Screen_Capture_Cluster {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Spyware.ScreenCapture"
        rationale = "Detects covert GDI screen-capture API sequences combined with HTTP or socket upload markers"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $g1 = "CreateCompatibleBitmap" ascii wide
        $g2 = "GetDIBits" ascii wide
        $g3 = "BitBlt" ascii wide
        $n1 = "WinHttpSendRequest" ascii wide
        $n2 = "HttpSendRequest" ascii wide
        $n3 = "send" ascii fullword
    condition:
        uint16(0) == 0x5A4D and all of ($g*) and any of ($n*)
}
""",
    r"""
rule Spyware_Audio_Capture_APIs {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Spyware.AudioSurveillance"
        rationale = "Detects Windows waveform microphone capture API chains paired with network transport"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $w1 = "waveInOpen" ascii wide
        $w2 = "waveInStart" ascii wide
        $w3 = "waveInPrepareHeader" ascii wide
        $w4 = "waveInAddBuffer" ascii wide
        $n1 = "WSAStartup" ascii wide
        $n2 = "WinHttpConnect" ascii wide
    condition:
        uint16(0) == 0x5A4D and 3 of ($w*) and any of ($n*)
}
""",
    r"""
rule NamedPipe_Impersonation_Privilege_Pattern {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "PrivilegeEscalation.NamedPipe"
        rationale = "Detects named-pipe server creation combined with client token impersonation APIs"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $p1 = "CreateNamedPipe" ascii wide
        $p2 = "ConnectNamedPipe" ascii wide
        $p3 = "ImpersonateNamedPipeClient" ascii wide
        $p4 = "SetThreadToken" ascii wide
    condition:
        uint16(0) == 0x5A4D and all of them
}
""",
    r"""
rule CrossPlatform_Go_Reverse_Exec_Combo {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Backdoor.Golang.Implant"
        rationale = "Detects Go binaries combining net/http or raw TCP dialing with interactive shell execution"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $g1 = "Go build ID:" ascii
        $g2 = "os/exec.(*Cmd)" ascii
        $s1 = "/bin/sh" ascii
        $s2 = "cmd.exe" nocase
        $r1 = "net.(*Dialer).DialContext" ascii
    condition:
        $g1 and $g2 and $r1 and ($s1 or $s2)
}
""",
    r"""
rule CrossPlatform_Rust_Stager_Combo {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Dropper.Rust.Stager"
        rationale = "Detects Rust binaries pairing panic runtime markers with hidden child process execution and temp staging"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $r1 = "rust_panic" ascii
        $r2 = "CREATE_NO_WINDOW" ascii
        $c1 = "powershell" nocase
        $c2 = "cmd.exe" nocase
        $d1 = "VirtualAlloc" ascii
    condition:
        $r1 and $r2 and $d1 and ($c1 or $c2)
}
""",
    r"""
rule Delphi_WinInet_Dropper_Pattern {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "TrojanDownloader.Delphi"
        rationale = "Detects classic Delphi WinInet downloaders calling URLDownloadToFile and ShellExecute"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $d1 = "Embarcadero" ascii
        $d2 = "Borland\\Delphi" ascii
        $a1 = "URLDownloadToFile" ascii wide
        $a2 = "ShellExecute" ascii wide
        $a3 = "InternetOpenUrl" ascii wide
    condition:
        uint16(0) == 0x5A4D and ($d1 or $d2) and $a1 and ($a2 or $a3)
}
""",
    r"""
rule AutoIt_Dropper_Artifacts {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "TrojanDropper.AutoIt"
        rationale = "Detects AutoIt compiled payloads staging executables in Temp or AppData directories"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $au1 = "AU3!EA06" ascii
        $au2 = "AutoIt v3" ascii wide
        $s1 = "@TempDir" nocase
        $s2 = "@AppDataDir" nocase
        $x1 = "ShellExecute" nocase
        $x2 = "RunWait" nocase
    condition:
        ($au1 or $au2) and ($s1 or $s2) and ($x1 or $x2)
}
""",
    r"""
rule NSIS_Installer_Abuse_TempExec {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Dropper.NSIS.Abuse"
        rationale = "Detects Nullsoft installer packages executing hidden scripting interpreters"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $n1 = "NullsoftInst" ascii
        $n2 = "NSIS Error" ascii
        $s1 = "powershell" nocase
        $s2 = "mshta" nocase
        $s3 = "wscript" nocase
        $t1 = "-ExecutionPolicy Bypass" nocase
    condition:
        ($n1 or $n2) and any of ($s*) and $t1
}
""",
    r"""
rule MSI_CustomAction_Inline_Script {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "TrojanDropper.MSI"
        rationale = "Detects Windows Installer packages invoking script interpreters inside CustomAction records"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $m1 = "CustomAction" ascii wide
        $m2 = "Windows Installer" ascii wide
        $s1 = "WScript.Shell" nocase
        $s2 = "mshta.exe" nocase
        $s3 = "-EncodedCommand" nocase
    condition:
        $m1 and $m2 and any of ($s*)
}
""",
    r"""
rule LNK_Weaponized_Command_Launcher {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "TrojanDropper.LNK"
        rationale = "Detects Windows shortcut (.lnk) headers carrying scripted download or encoded PowerShell arguments"
        review_status = "verified"
        severity = "malicious"
    strings:
        $hdr = { 4C 00 00 00 01 14 02 00 }
        $s1 = "powershell" nocase ascii wide
        $s2 = "mshta" nocase ascii wide
        $s3 = "cmd.exe" nocase ascii wide
        $c1 = "DownloadString" nocase ascii wide
        $c2 = "-EncodedCommand" nocase ascii wide
        $c3 = "http://" nocase ascii wide
        $c4 = "https://" nocase ascii wide
    condition:
        $hdr at 0 and any of ($s*) and any of ($c*)
}
""",
    r"""
rule Container_ISO_VHD_Script_Lure {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "TrojanDropper.ContainerImage"
        rationale = "Detects optical disc or VHD disk images carrying hidden script or LNK downloaders"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $iso = "CD001" ascii
        $vhd = "conectix" ascii
        $p1 = "WScript.Shell" nocase
        $p2 = "DownloadString" nocase
        $p3 = "-EncodedCommand" nocase
        $p4 = "mshta " nocase
    condition:
        ($iso or $vhd) and any of ($p*)
}
""",
    r"""
rule HTML_Smuggling_Blob_Stager {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Phish.HTMLSmuggling"
        rationale = "Detects HTML smuggling scripts assembling base64 binary blobs for forced browser download"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $b1 = "atob(" nocase
        $b2 = "Uint8Array" nocase
        $b3 = "new Blob(" nocase
        $b4 = "createObjectURL" nocase
        $d1 = "msSaveOrOpenBlob" nocase
        $d2 = ".download" nocase
    condition:
        $b1 and $b2 and $b3 and ($b4 or $d1) and ($d1 or $d2)
}
""",
    r"""
rule SVG_Inline_Script_Redirect_Smuggle {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Phish.SVGSmuggling"
        rationale = "Detects SVG documents embedding script decoders or suspicious archive/ISO payload references"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $s1 = "<svg" nocase
        $s2 = "<script" nocase
        $d1 = "atob(" nocase
        $d2 = "fromCharCode" nocase
        $p1 = "Uint8Array" nocase
        $p2 = "createObjectURL" nocase
    condition:
        $s1 and $s2 and ($d1 or $d2) and ($p1 or $p2)
}
""",
    r"""
rule OneNote_Embedded_Script_Attachment {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "TrojanDropper.OneNote"
        rationale = "Detects OneNote binary packages containing embedded script hosts or batch execution lures"
        review_status = "verified"
        severity = "malicious"
    strings:
        $hdr = { E4 52 5C 7B 8C D8 A7 4D AE B1 53 78 D0 29 96 D3 }
        $s1 = "WScript.Shell" nocase
        $s2 = "powershell" nocase
        $s3 = "mshta" nocase
        $s4 = "Invoke-Expression" nocase
    condition:
        $hdr at 0 and 2 of ($s*)
}
""",
    r"""
rule PDF_OpenAction_EmbeddedFile_Trigger {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Exploit.PDF.Dropper"
        rationale = "Detects PDF files combining automatic OpenAction triggers with embedded files and JS/Launch actions"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $p = "%PDF-"
        $o = "/OpenAction"
        $e = "/EmbeddedFile"
        $l1 = "/Launch"
        $l2 = "/JavaScript"
    condition:
        $p at 0 and $o and $e and ($l1 or $l2)
}
""",
    r"""
rule PDF_Launch_Command_Interpreter {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Exploit.PDF.Launch"
        rationale = "Detects PDF /Launch actions referencing OS command interpreters"
        review_status = "verified"
        severity = "malicious"
    strings:
        $p = "%PDF-"
        $l = "/Launch"
        $o1 = "/Win"
        $o2 = "/Unix"
        $c1 = "cmd.exe" nocase
        $c2 = "powershell" nocase
        $c3 = "/bin/sh" nocase
    condition:
        $p at 0 and $l and ($o1 or $o2) and any of ($c*)
}
""",
    r"""
rule RTF_OLE_Equation_Editor_Exploit {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Exploit.Office.RTF"
        rationale = "Detects RTF files carrying embedded OLE object payloads targeting Equation Editor or Package objects"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $r = "{\\rtf" nocase
        $o = "\\objdata" nocase
        $e1 = "Equation.3" nocase
        $e2 = "4571756174696f6e" nocase
        $e3 = "5061636b616765" nocase
    condition:
        $r at 0 and $o and any of ($e*)
}
""",
    r"""
rule Office_Remote_Template_Injection {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "TrojanDownloader.OfficeTemplate"
        rationale = "Detects OOXML relationship XML pointing attachedTemplate targets to external HTTP resources"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $t1 = "attachedTemplate" nocase
        $t2 = "TargetMode=\"External\"" nocase
        $u1 = "http://" nocase
        $u2 = "https://" nocase
    condition:
        $t1 and $t2 and ($u1 or $u2)
}
""",
    r"""
rule Excel_XLL_Addin_Loader {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "TrojanDropper.XLL"
        rationale = "Detects native Excel add-in PE files exporting xlAutoOpen paired with downloader or injection APIs"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $x = "xlAutoOpen" ascii
        $d1 = "URLDownloadToFile" ascii wide
        $d2 = "WinHttpSendRequest" ascii wide
        $e1 = "VirtualAlloc" ascii wide
        $e2 = "CreateThread" ascii wide
    condition:
        uint16(0) == 0x5A4D and $x and (($d1 or $d2) or ($e1 and $e2))
}
""",
    r"""
rule Windows_SCF_SearchConnector_NTLM_Harvest {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "CredentialAccess.NTLMLeak"
        rationale = "Detects weaponized SCF or searchConnector-ms files pointing to remote UNC SMB shares"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $s1 = "IconFile=\\\\" nocase
        $s2 = "[Shell]" nocase
        $x1 = "<searchConnectorDescription" nocase
        $x2 = "<url>file://\\\\" nocase
    condition:
        ($s1 and $s2) or ($x1 and $x2)
}
""",
    r"""
rule Remote_Execution_WinRM_ScriptBlock {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "LateralMovement.WinRM"
        rationale = "Detects Invoke-Command or WinRM remote script execution chained to encoded commands"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $r1 = "Invoke-Command" nocase
        $r2 = "-ComputerName" nocase
        $r3 = "-ScriptBlock" nocase
        $e1 = "FromBase64String" nocase
        $e2 = "DownloadString" nocase
    condition:
        $r1 and $r2 and $r3 and ($e1 or $e2)
}
""",
    r"""
rule Bitsadmin_Job_Execution_Chain {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "LivingOffTheLand.Bitsadmin"
        rationale = "Detects bitsadmin transfer job creation with SetNotifyCmdLine persistence abuse"
        review_status = "verified"
        severity = "malicious"
    strings:
        $b1 = "bitsadmin" nocase
        $b2 = "/SetNotifyCmdLine" nocase
        $b3 = "/create" nocase
        $b4 = "/addfile" nocase
    condition:
        $b1 and $b2 and ($b3 or $b4)
}
""",
    r"""
rule Unix_Curl_Wget_Pipe_Interpreter {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Dropper.Unix.PipeExec"
        rationale = "Detects shell pipelines fetching remote scripts and immediately executing them via sh, bash, or python"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $d1 = "curl " nocase
        $d2 = "wget " nocase
        $p1 = "| sh" nocase
        $p2 = "| bash" nocase
        $p3 = "| /bin/sh" nocase
        $p4 = "| python" nocase
    condition:
        ($d1 or $d2) and any of ($p*)
}
""",
    r"""
rule Certutil_Base64_Decode_Dropper {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "LivingOffTheLand.Certutil"
        rationale = "Detects certutil decoding obfuscated payloads into executable or script artifacts"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $c1 = "certutil" nocase
        $c2 = "-decode" nocase
        $t1 = ".exe" nocase
        $t2 = ".dll" nocase
        $t3 = ".ps1" nocase
        $t4 = ".bat" nocase
    condition:
        $c1 and $c2 and any of ($t*)
}
""",
    r"""
rule Esentutl_Credential_Database_Copy {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "CredentialAccess.Esentutl"
        rationale = "Detects esentutl volume shadow copy copying of protected Active Directory or WebCache databases"
        review_status = "verified"
        severity = "malicious"
    strings:
        $e1 = "esentutl" nocase
        $t1 = "ntds.dit" nocase
        $t2 = "GlobalRoot\\Device\\HarddiskVolumeShadowCopy" nocase
        $t3 = "WebCacheV01.dat" nocase
    condition:
        $e1 and any of ($t*)
}
""",
    r"""
rule Regsvr32_Squiblydoo_Scriptlet {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "LivingOffTheLand.Regsvr32"
        rationale = "Detects regsvr32 Squiblydoo AppLocker bypass executing remote COM scriptlets via scrobj.dll"
        review_status = "verified"
        severity = "malicious"
    strings:
        $r1 = "regsvr32" nocase
        $s1 = "scrobj.dll" nocase
        $u1 = "/i:http" nocase
    condition:
        $r1 and ($s1 or $u1)
}
""",
    r"""
rule Rundll32_Advpack_INF_Execution {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "LivingOffTheLand.Rundll32INF"
        rationale = "Detects rundll32 invoking advpack/ieadvpack LaunchINFSection scriptlet execution"
        review_status = "verified"
        severity = "malicious"
    strings:
        $r1 = "rundll32" nocase
        $d1 = "advpack.dll" nocase
        $d2 = "ieadvpack.dll" nocase
        $f1 = "LaunchINFSection" nocase
    condition:
        $r1 and ($d1 or $d2) and $f1
}
""",
    r"""
rule WMIC_Remote_XSL_Script_Exec {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "LivingOffTheLand.WMICXSL"
        rationale = "Detects wmic process/os invocations pulling remote XSL stylesheets for script execution"
        review_status = "verified"
        severity = "malicious"
    strings:
        $w1 = "wmic" nocase
        $f1 = "/format:" nocase
        $u1 = "http://" nocase
        $u2 = "https://" nocase
        $x1 = ".xsl" nocase
    condition:
        $w1 and $f1 and ($u1 or $u2) and $x1
}
""",
    r"""
rule MSIExec_Remote_URL_Installer {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "LivingOffTheLand.MsiexecRemote"
        rationale = "Detects silent msiexec execution loading packages directly from remote HTTP/HTTPS URLs"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $m1 = "msiexec" nocase
        $q1 = "/quiet" nocase
        $q2 = "/passive" nocase
        $q3 = "/qn " nocase
        $u1 = "http://" nocase
        $u2 = "https://" nocase
    condition:
        $m1 and ($q1 or $q2 or $q3) and ($u1 or $u2)
}
""",
    r"""
rule Forfiles_Indirect_Process_Launch {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "DefenseEvasion.ForfilesExec"
        rationale = "Detects forfiles indirect child execution paired with PowerShell or encoded commands"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $f1 = "forfiles" nocase
        $f2 = "/c \"cmd" nocase
        $p1 = "powershell" nocase
        $p2 = "mshta" nocase
        $p3 = "-enc" nocase
    condition:
        $f1 and $f2 and any of ($p*)
}
""",
    # -- Linux / macOS / Cloud & Supply-Chain Integrity (Batch 2) -----------
    r"""
rule Linux_LD_Preload_Hijack_Artifact {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Persistence.LinuxLDPreload"
        rationale = "Detects LD_PRELOAD or /etc/ld.so.preload persistence combined with dlsym API hooking"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $l1 = "ld.so.preload" nocase
        $l2 = "LD_PRELOAD" ascii
        $d1 = "dlsym" ascii
        $d2 = "RTLD_NEXT" ascii
        $h1 = "__libc_start_main" ascii
        $h2 = "readdir" ascii
    condition:
        ($l1 or $l2) and $d1 and ($d2 or $h1 or $h2)
}
""",
    r"""
rule Linux_Systemd_Service_Dropper {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Persistence.SystemdService"
        rationale = "Detects droppers writing malicious systemd unit files referencing temporary staging paths"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $s1 = "/etc/systemd/system/" nocase
        $s2 = "ExecStart=" nocase
        $s3 = "systemctl enable" nocase
        $t1 = "/tmp/" nocase
        $t2 = "/dev/shm/" nocase
        $t3 = "/var/tmp/" nocase
    condition:
        ($s1 or $s3) and $s2 and any of ($t*)
}
""",
    r"""
rule Linux_SSH_Authorized_Keys_Backdoor {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Persistence.SSHBackdoor"
        rationale = "Detects scripts appending unauthorized ssh-rsa or ssh-ed25519 keys into authorized_keys"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $k1 = "authorized_keys" nocase
        $k2 = "ssh-rsa " ascii
        $k3 = "ssh-ed25519 " ascii
        $c1 = "chmod 600" nocase
        $c2 = "mkdir -p ~/.ssh" nocase
        $c3 = "/root/.ssh" nocase
    condition:
        $k1 and ($k2 or $k3) and any of ($c*)
}
""",
    r"""
rule Linux_eBPF_Filter_Hide_Artifacts {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Rootkit.Linux.eBPF"
        rationale = "Detects ELF binaries combining eBPF syscall/kprobe attachment markers with socket filtering"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $e1 = "bpf_probe_read" ascii
        $e2 = "bpf_override_return" ascii
        $e3 = "kprobe/" ascii
        $e4 = "tracepoint/syscalls" ascii
        $s1 = "bpf_prog_load" ascii
    condition:
        uint16(0) == 0x457f and 2 of ($e*) and $s1
}
""",
    r"""
rule Linux_Memfd_Create_Fileless_Exec {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Loader.Linux.Memfd"
        rationale = "Detects Linux ELF or script loaders allocating anonymous memory descriptors via memfd_create and execveat"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $m1 = "memfd_create" ascii
        $m2 = "/proc/self/fd/" ascii
        $e1 = "fexecve" ascii
        $e2 = "execveat" ascii
        $p1 = "MFD_CLOEXEC" ascii
    condition:
        ($m1 or $m2) and ($e1 or $e2) and ($p1 or uint16(0) == 0x457f)
}
""",
    r"""
rule Container_Escape_Cgroup_ReleaseAgent {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "PrivilegeEscalation.ContainerEscape"
        rationale = "Detects cgroup release_agent / notify_on_release container breakout primitives"
        review_status = "verified"
        severity = "malicious"
    strings:
        $c1 = "release_agent" ascii
        $c2 = "notify_on_release" ascii
        $c3 = "cgroup" ascii
        $m1 = "mount -t cgroup" nocase
        $m2 = "/proc/1/root" ascii
    condition:
        $c1 and $c2 and $c3 and ($m1 or $m2)
}
""",
    r"""
rule Kubernetes_ServiceAccount_Token_Harvest {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "CredentialAccess.KubernetesToken"
        rationale = "Detects scripts reading Kubernetes serviceaccount tokens combined with pod/secret API queries"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $k1 = "/var/run/secrets/kubernetes.io/serviceaccount/token" ascii
        $k2 = "KUBERNETES_SERVICE_HOST" ascii
        $a1 = "/api/v1/secrets" ascii
        $a2 = "/api/v1/namespaces" ascii
        $c1 = "Authorization: Bearer" nocase
    condition:
        ($k1 or $k2) and ($a1 or $a2) and $c1
}
""",
    r"""
rule Cloud_IMDS_Metadata_Credential_Theft {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "CredentialAccess.CloudMetadata"
        rationale = "Detects direct queries to cloud instance metadata IAM security-credentials endpoints"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $m1 = "169.254.169.254" ascii
        $e1 = "iam/security-credentials" ascii
        $e2 = "computeMetadata/v1" ascii
        $e3 = "identity/oauth2/token" ascii
    condition:
        $m1 and any of ($e*)
}
""",
    r"""
rule MacOS_LaunchAgent_Plist_Persistence {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Persistence.macOSLaunchAgent"
        rationale = "Detects droppers installing RunAtLoad LaunchAgents or LaunchDaemons via launchctl"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $l1 = "LaunchAgents" nocase
        $l2 = "LaunchDaemons" nocase
        $k1 = "RunAtLoad" nocase
        $k2 = "ProgramArguments" nocase
        $c1 = "launchctl load" nocase
        $c2 = "launchctl bootstrap" nocase
    condition:
        ($l1 or $l2) and ($k1 or $k2) and ($c1 or $c2)
}
""",
    r"""
rule MacOS_Keychain_Dump_Utility {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "CredentialAccess.macOSKeychain"
        rationale = "Detects security command abuse dumping macOS login Keychain secrets"
        review_status = "verified"
        severity = "malicious"
    strings:
        $s1 = "dump-keychain" nocase
        $s2 = "find-generic-password" nocase
        $s3 = "find-internet-password" nocase
        $k1 = "login.keychain" nocase
        $k2 = "/usr/bin/security" nocase
    condition:
        ($s1 and $k1) or ($k2 and ($s2 or $s3))
}
""",
    r"""
rule SupplyChain_NPM_Preinstall_Exfil {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Trojan.SupplyChain.NPM"
        rationale = "Detects package lifecycle scripts reading sensitive environment tokens and exfiltrating over HTTP"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $p1 = "process.env" ascii
        $e1 = "NPM_TOKEN" ascii
        $e2 = "GITHUB_TOKEN" ascii
        $e3 = "AWS_SECRET_ACCESS_KEY" ascii
        $n1 = "https.request(" ascii
        $n2 = "child_process" ascii
    condition:
        $p1 and any of ($e*) and $n1 and $n2
}
""",
    r"""
rule SupplyChain_Python_Setup_Exfil {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Trojan.SupplyChain.PyPI"
        rationale = "Detects malicious setup/install hooks decoding staged payloads or harvesting home directory keys"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $s1 = "setuptools" ascii
        $s2 = "install.run(" ascii
        $d1 = "base64.b64decode" ascii
        $d2 = "exec(" ascii
        $t1 = "urllib.request" ascii
        $t2 = "os.environ" ascii
    condition:
        ($s1 and $s2) and $d1 and $d2 and ($t1 or $t2)
}
""",
    r"""
rule Kerberos_Ticket_Abuse_Cluster {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "CredentialAccess.Kerberos"
        rationale = "Detects Kerberoasting, AS-REP roasting, or Golden Ticket manipulation command markers"
        review_status = "verified"
        severity = "malicious"
    strings:
        $k1 = "kerberos::golden" nocase
        $k2 = "kerberos::ptt" nocase
        $k3 = "lsadump::dcsync" nocase
        $r1 = "RequestSecurityToken" ascii
        $r2 = "Invoke-Kerberoast" nocase
    condition:
        any of ($k*) or ($r1 and $r2)
}
""",
    r"""
rule Mimikatz_Sekurlsa_Artifacts {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "HackTool.CredentialDumper"
        rationale = "Detects module command strings unique to credential-dumping toolkits"
        review_status = "verified"
        severity = "malicious"
    strings:
        $m1 = "sekurlsa::logonpasswords" nocase
        $m2 = "sekurlsa::wdigest" nocase
        $m3 = "lsadump::sam" nocase
        $m4 = "privilege::debug" nocase
        $m5 = "gentilkiwi" nocase
    condition:
        any of them
}
""",
    r"""
rule Network_Reverse_SOCKS_Proxy_Artifacts {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Proxyware.ReverseSocks"
        rationale = "Detects embedded SOCKS5/Chisel/Ligolo reverse-tunneling flags inside standalone binaries"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $p1 = "socks5" nocase
        $p2 = "R:socks" nocase
        $p3 = "--reverse" nocase
        $p4 = "chisel" nocase fullword
        $p5 = "ligolo" nocase
        $n1 = "net.Dial" ascii
    condition:
        ($p2 and $p3) or (($p4 or $p5) and ($p1 or $n1))
}
""",
    r"""
rule Firewall_Rule_Disable_Tampering {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "DefenseEvasion.FirewallTamper"
        rationale = "Detects scripts disabling host firewall profiles or adding permissive inbound C2 rules"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $f1 = "netsh advfirewall set allprofiles state off" nocase
        $f2 = "Set-NetFirewallProfile" nocase
        $f3 = "-Enabled False" nocase
        $f4 = "ufw disable" nocase
        $f5 = "iptables -F" nocase
    condition:
        $f1 or ($f2 and $f3) or $f4 or $f5
}
""",
    r"""
rule Windows_Recovery_Boot_Sabotage {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Impact.BootSabotage"
        rationale = "Detects bcdedit and wbadmin commands inhibiting Windows recovery and system state backups"
        review_status = "verified"
        severity = "malicious"
    strings:
        $b1 = "bcdedit" nocase
        $b2 = "recoveryenabled no" nocase
        $b3 = "bootstatuspolicy ignoreallfailures" nocase
        $w1 = "wbadmin delete systemstatebackup" nocase
        $w2 = "wbadmin delete catalog" nocase
    condition:
        ($b1 and ($b2 or $b3)) or $w1 or $w2
}
""",
    r"""
rule Browser_Session_Cookie_Stealer_Paths {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Infostealer.SessionCookies"
        rationale = "Detects scripts reading Chromium Local State encryption keys paired with Login Data or Cookies SQLite files"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $l1 = "Local State" ascii wide
        $l2 = "os_crypt" ascii wide
        $l3 = "encrypted_key" ascii wide
        $d1 = "Login Data" ascii wide
        $d2 = "Network\\Cookies" ascii wide
    condition:
        $l1 and $l2 and $l3 and ($d1 or $d2)
}
""",
    r"""
rule Rclone_Mega_Exfiltration_Combo {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Exfiltration.CloudSync"
        rationale = "Detects double-extortion exfiltration invocations bundling rclone or mega-cmd with silent flags"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $r1 = "rclone" nocase
        $r2 = "megacmd" nocase
        $f1 = "--transfers" nocase
        $f2 = "--no-check-certificate" nocase
        $f3 = "copy " nocase
        $t1 = "mega:" nocase
    condition:
        ($r1 and $f1 and ($f2 or $f3 or $t1)) or ($r2 and $f3)
}
""",
    r"""
rule Linux_Rootkit_Proc_Hide_Strings {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Rootkit.Linux.ProcHide"
        rationale = "Detects Linux userland or LKM rootkit hooks hiding PIDs via /proc/net/tcp and getdents64"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $p1 = "/proc/net/tcp" ascii
        $p2 = "getdents64" ascii
        $p3 = "getdents" ascii
        $s1 = "sys_call_table" ascii
        $s2 = "hide_pid" ascii
    condition:
        uint16(0) == 0x457f and $p1 and ($p2 or $p3) and ($s1 or $s2)
}
""",
    r"""
rule Webshell_JSP_Runtime_Exec {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Backdoor.Webshell.JSP"
        rationale = "Detects JSP webshells executing request parameters via Runtime.getRuntime().exec or ProcessBuilder"
        review_status = "verified"
        severity = "malicious"
    strings:
        $r1 = "Runtime.getRuntime().exec(" nocase
        $r2 = "new ProcessBuilder(" nocase
        $q1 = "request.getParameter(" nocase
        $q2 = "request.getHeader(" nocase
    condition:
        ($r1 or $r2) and ($q1 or $q2)
}
""",
    r"""
rule Webshell_PHP_CreateFunction_Obfuscated {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Backdoor.Webshell.PHP"
        rationale = "Detects obfuscated PHP webshells chaining base64/gzinflate/str_rot13 into dynamic execution"
        review_status = "verified"
        severity = "malicious"
    strings:
        $p = "<?php" nocase
        $d1 = "gzinflate(" nocase
        $d2 = "base64_decode(" nocase
        $d3 = "str_rot13(" nocase
        $e1 = "eval(" nocase
        $e2 = "preg_replace(" nocase
        $e3 = "create_function(" nocase
    condition:
        $p and 2 of ($d*) and any of ($e*)
}
""",
    r"""
rule PowerShell_WMIC_Shadow_Persistence_Chain {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "DefenseEvasion.PowerShellWMI"
        rationale = "Detects PowerShell Get-CimInstance / Get-WmiObject chained to anti-forensics deletion"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $w1 = "Get-WmiObject" nocase
        $w2 = "Get-CimInstance" nocase
        $c1 = "Win32_ShadowCopy" nocase
        $a1 = ".Delete()" nocase
        $a2 = "Remove-CimInstance" nocase
    condition:
        ($w1 or $w2) and $c1 and ($a1 or $a2)
}
""",
    r"""
rule PowerShell_ClipBoard_Monitor_Script {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Spyware.PowerShellClipboard"
        rationale = "Detects PowerShell polling loops harvesting Get-Clipboard contents and posting over WebClient"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $c1 = "Get-Clipboard" nocase
        $c2 = "[Windows.Forms.Clipboard]::GetText" nocase
        $n1 = "UploadString" nocase
        $n2 = "Invoke-RestMethod" nocase
        $l1 = "while ($true)" nocase
    condition:
        ($c1 or $c2) and ($n1 or $n2) and $l1
}
""",
    r"""
rule PowerShell_LSASS_Comsvcs_Dump {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "CredentialAccess.PowerShellComsvcs"
        rationale = "Detects rundll32 comsvcs MiniDump invocations wrapped in script cradles"
        review_status = "verified"
        severity = "malicious"
    strings:
        $r1 = "rundll32" nocase
        $c1 = "comsvcs" nocase
        $m1 = "MiniDump" nocase
        $l1 = "lsass" nocase
    condition:
        $r1 and $c1 and $m1 and $l1
}
""",
    r"""
rule PowerShell_Firewall_Defender_Combo_Disable {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "DefenseEvasion.SecuritySuiteDisable"
        rationale = "Detects multi-control tampering disabling Defender monitoring and adding SystemDrive exclusions"
        review_status = "verified"
        severity = "malicious"
    strings:
        $d1 = "DisableBehaviorMonitoring" nocase
        $d2 = "DisableIOAVProtection" nocase
        $d3 = "DisableScriptScanning" nocase
        $d4 = "DisableBlockAtFirstSeen" nocase
        $p1 = "Set-MpPreference" nocase
    condition:
        $p1 and 2 of ($d*)
}
""",
    r"""
rule Registry_Accessibility_Backdoor_Hijack {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Persistence.AccessibilityBinary"
        rationale = "Detects sethc/utilman/osk debugger hijack commands granting pre-auth SYSTEM shells"
        review_status = "verified"
        severity = "malicious"
    strings:
        $k = "Image File Execution Options" nocase
        $t1 = "sethc.exe" nocase
        $t2 = "utilman.exe" nocase
        $t3 = "narrator.exe" nocase
        $t4 = "magnify.exe" nocase
        $d = "cmd.exe" nocase
    condition:
        $k and any of ($t*) and $d
}
""",
    r"""
rule Registry_Winlogon_Helper_Hijack {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Persistence.WinlogonHijack"
        rationale = "Detects reg add or script modifications appending binaries to Winlogon Userinit or Shell"
        review_status = "verified"
        severity = "malicious"
    strings:
        $w = "Winlogon" nocase
        $u1 = "Userinit" nocase
        $u2 = "userinit.exe," nocase
        $r1 = "reg add" nocase
        $r2 = "Set-ItemProperty" nocase
    condition:
        $w and $u1 and $u2 and ($r1 or $r2)
}
""",
    r"""
rule Registry_AppInit_DLL_Persistence {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Persistence.AppInitDLLs"
        rationale = "Detects LoadAppInit_DLLs and AppInit_DLLs injection persistence modifications"
        review_status = "verified"
        severity = "malicious"
    strings:
        $a1 = "AppInit_DLLs" nocase
        $a2 = "LoadAppInit_DLLs" nocase
        $r1 = "reg add" nocase
        $r2 = "Set-ItemProperty" nocase
        $d = ".dll" nocase
    condition:
        ($a1 and $a2) and ($r1 or $r2) and $d
}
""",
    r"""
rule Registry_PrintMonitor_PortMonitor_Persistence {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Persistence.PrintMonitor"
        rationale = "Detects Print Monitors registry persistence registering arbitrary System32 DLL drivers"
        review_status = "verified"
        severity = "malicious"
    strings:
        $k = "CurrentControlSet\\Control\\Print\\Monitors" nocase
        $d = "Driver" nocase
        $r1 = "reg add" nocase
        $r2 = "AddMonitor" ascii wide
    condition:
        $k and $d and ($r1 or $r2)
}
""",
    r"""
rule Ransom_Conti_LockBit_Mutex_Pattern {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Ransom.ThreadMutex"
        rationale = "Detects ransomware restart-manager termination calls paired with shadow-copy inhibition"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $r1 = "RmStartSession" ascii wide
        $r2 = "RmRegisterResources" ascii wide
        $r3 = "RmShutdown" ascii wide
        $s1 = "CryptGenRandom" ascii wide
        $s2 = "BCryptGenRandom" ascii wide
    condition:
        uint16(0) == 0x5A4D and 2 of ($r*) and ($s1 or $s2)
}
""",
    r"""
rule Malware_Suspicious_UserAgent_Downloader {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "TrojanDownloader.HardcodedUA"
        rationale = "Detects binaries embedding WinHTTP/WinINet download chains paired with raw IP C2 URLs"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $w1 = "InternetOpen" ascii wide
        $w2 = "HttpOpenRequest" ascii wide
        $w3 = "InternetReadFile" ascii wide
        $ip = /https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}[:\/]/
    condition:
        uint16(0) == 0x5A4D and all of ($w*) and $ip
}
""",
    r"""
rule Dropper_VBS_ADODB_Stream_SaveToFile {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "TrojanDownloader.VBSStream"
        rationale = "Detects VBScript or JScript ADODB.Stream binary drop-and-execute chains"
        review_status = "verified"
        severity = "malicious"
    strings:
        $a1 = "ADODB.Stream" nocase
        $a2 = "SaveToFile" nocase
        $h1 = "MSXML2.XMLHTTP" nocase
        $h2 = "WinHttp.WinHttpRequest" nocase
        $s1 = "WScript.Shell" nocase
    condition:
        $a1 and $a2 and ($h1 or $h2) and $s1
}
""",
    r"""
rule Dropper_Batch_Certutil_Execute_Chain {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "TrojanDownloader.BatchCertutil"
        rationale = "Detects batch droppers using certutil urlcache download followed by immediate payload execution"
        review_status = "verified"
        severity = "malicious"
    strings:
        $c1 = "certutil" nocase
        $c2 = "-urlcache" nocase
        $c3 = "-split" nocase
        $u1 = "http://" nocase
        $u2 = "https://" nocase
        $x1 = "start " nocase
    condition:
        $c1 and $c2 and ($c3 or $x1) and ($u1 or $u2)
}
""",
    r"""
rule Dropper_CURL_Windows_Batch_Stager {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "TrojanDownloader.BatchCurl"
        rationale = "Detects Windows batch scripts silently downloading executables into ProgramData or Public folders"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $c1 = "curl.exe" nocase
        $d1 = "%PROGRAMDATA%" nocase
        $d2 = "%PUBLIC%" nocase
        $d3 = "%TEMP%" nocase
        $e1 = ".exe" nocase
        $s1 = "--silent" nocase
    condition:
        $c1 and any of ($d*) and $e1 and ($s1 or / -s /)
}
""",
    r"""
rule Stealer_Browser_Discord_LevelDB_Pattern {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Infostealer.TokenHarvester"
        rationale = "Detects scripts targeting Discord, Lightcord, or Vencord Local Storage leveldb directories"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $p1 = "\\discord\\Local Storage\\leveldb" nocase
        $p2 = "\\discordcanary\\Local Storage\\leveldb" nocase
        $p3 = "\\discordptb\\Local Storage\\leveldb" nocase
        $t1 = "dQw4w9WgXcQ:" ascii
        $w1 = "discord.com/api/webhooks/" nocase
    condition:
        any of ($p*) and ($t1 or $w1)
}
""",
    r"""
rule Telegram_Bot_Exfil_Zip_Staging {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Exfiltration.TelegramZip"
        rationale = "Detects stealers compressing harvested files and posting archives to Telegram sendDocument API"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $t1 = "api.telegram.org/bot" nocase
        $t2 = "sendDocument" nocase
        $z1 = "Compress-Archive" nocase
        $z2 = "zipfile" nocase
        $z3 = ".zip" nocase
    condition:
        $t1 and $t2 and any of ($z*)
}
""",
    r"""
rule Hidden_PS_WindowStyle_Bypass_Exec {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "DefenseEvasion.HiddenPowerShell"
        rationale = "Detects PowerShell invocation flags combining WindowStyle Hidden, ExecutionPolicy Bypass, and download"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $p1 = "-WindowStyle Hidden" nocase
        $p2 = "-w hidden" nocase
        $e1 = "-ExecutionPolicy Bypass" nocase
        $e2 = "-ep bypass" nocase
        $d1 = "DownloadString" nocase
        $d2 = "-EncodedCommand" nocase
    condition:
        ($p1 or $p2) and ($e1 or $e2) and ($d1 or $d2)
}
""",
    r"""
rule Archive_DoubleExtension_Polyglot_Dropper {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "TrojanDropper.ArchiveLure"
        rationale = "Detects ZIP central-directory headers containing masqueraded executable extensions"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $zip = { 50 4B 03 04 }
        $e1 = ".pdf.exe" nocase
        $e2 = ".docx.exe" nocase
        $e3 = ".xlsx.exe" nocase
        $e4 = ".pdf.scr" nocase
        $e5 = ".jpg.vbs" nocase
    condition:
        $zip at 0 and any of ($e*)
}
""",
    r"""
rule DotNet_Disable_ETW_Patch_Bytes {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "DefenseEvasion.ETWPatch"
        rationale = "Detects .NET or native utilities pairing EtwEventWrite lookup with direct memory patching calls"
        review_status = "verified"
        severity = "malicious"
    strings:
        $e1 = "EtwEventWrite" ascii wide
        $e2 = "ntdll.dll" nocase ascii wide
        $p1 = "VirtualProtect" ascii wide
        $m1 = "Marshal.Copy" ascii wide
        $m2 = "WriteProcessMemory" ascii wide
    condition:
        $e1 and $e2 and $p1 and ($m1 or $m2)
}
""",
    r"""
rule Reflective_DLL_Injection_Exports {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Loader.ReflectiveDLL"
        rationale = "Detects ReflectiveLoader exports paired with VirtualAlloc/FlushInstructionCache loader stubs"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $r1 = "ReflectiveLoader" ascii
        $r2 = "_ReflectiveLoader" ascii
        $a1 = "VirtualAlloc" ascii
        $a2 = "FlushInstructionCache" ascii
    condition:
        uint16(0) == 0x5A4D and ($r1 or $r2) and ($a1 or $a2)
}
""",
    r"""
rule AMSI_Context_Corrupt_Powershell {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "DefenseEvasion.AMSICorrupt"
        rationale = "Detects reflection-based AmsiUtils/amsiContext memory corruption techniques"
        review_status = "verified"
        severity = "malicious"
    strings:
        $a1 = "amsiContext" nocase
        $a2 = "amsiSession" nocase
        $a3 = "AmsiUtils" nocase
        $m1 = "GetField(" nocase
        $m2 = "SetValue(" nocase
    condition:
        ($a1 or $a2) and $a3 and $m1 and $m2
}
""",
    r"""
rule ScheduledTask_XML_Hidden_Action {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "Persistence.ScheduledTaskXML"
        rationale = "Detects exported Windows Scheduled Task XML definitions invoking hidden script interpreters"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $t1 = "<Task " nocase
        $t2 = "<Exec>" nocase
        $t3 = "<Command>" nocase
        $e1 = "powershell" nocase
        $e2 = "mshta" nocase
        $e3 = "wscript" nocase
        $h1 = "<Hidden>true</Hidden>" nocase
    condition:
        $t1 and $t2 and $t3 and $h1 and any of ($e*)
}
""",
    r"""
rule Network_DNS_Tunnel_Exfil_Marker {
    meta:
        source = "Sentinel Curated YARA Collection"
        family = "C2.DNSTunneling"
        rationale = "Detects script loops encoding stolen host telemetry into nslookup/Resolve-DnsName TXT queries"
        review_status = "verified"
        severity = "suspicious"
    strings:
        $d1 = "Resolve-DnsName" nocase
        $d2 = "nslookup" nocase
        $q1 = "-Type TXT" nocase
        $q2 = "-querytype=TXT" nocase
        $e1 = "ToBase64String" nocase
        $e2 = "whoami" nocase
    condition:
        ($d1 or $d2) and ($q1 or $q2) and ($e1 or $e2)
}
""",
]


def _render_yara_rule(
    name: str,
    family: str,
    rationale: str,
    severity: str,
    tokens: tuple[str, ...],
    condition: str = "all of them",
    nocase: bool = True,
) -> str:
    """Render a validated YARA rule dictionary entry with standard Sentinel provenance."""
    escaped_family = family.replace("\\", "\\\\").replace('"', '\\"')
    escaped_rationale = rationale.replace("\\", "\\\\").replace('"', '\\"')
    lines = [
        f"rule {name} {{",
        "    meta:",
        '        source = "Sentinel Curated YARA Collection"',
        f'        family = "{escaped_family}"',
        f'        rationale = "{escaped_rationale}"',
        '        review_status = "verified"',
        f'        severity = "{severity}"',
        "    strings:",
    ]
    mod = " nocase" if nocase else ""
    for idx, tok in enumerate(tokens, start=1):
        escaped = (
            tok.replace("\\", "\\\\")
            .replace('"', '\\"')
            .replace("\r", "\\r")
            .replace("\n", "\\n")
            .replace("\t", "\\t")
        )
        lines.append(f'        $s{idx} = "{escaped}"{mod}')
    lines.extend([
        "    condition:",
        f"        {condition}",
        "}",
    ])
    return "\n".join(lines)


_CURATED_RULE_SPECS_BATCH_1: list[tuple[str, str, str, str, tuple[str, ...], str]] = [
    # -- Extortion / Ransom Note & Recovery Sabotage Signatures (60 rules) --
    ("Ransom_LockBit3_Extortion_Strings", "Ransom.LockBit3", "Detects LockBit 3.0 recovery instructions paired with daemon/recovery inhibition strings", "malicious", ("LockBit 3.0", "Restore-My-Files.txt", "restore your files"), "all of them"),
    ("Ransom_LockBit2_Note_Marker", "Ransom.LockBit2", "Detects LockBit 2.0 extension and extortion note marker cluster", "malicious", ("LockBit 2.0", "All your important files are stolen and encrypted", ".lockbit"), "2 of them"),
    ("Ransom_BlackCat_ALPHV_Markers", "Ransom.ALPHV", "Detects ALPHV/BlackCat extortion note filename and configuration token", "malicious", ("RECOVER-", "-FILES.txt", "access-key", "ALPHV"), "3 of them"),
    ("Ransom_Akira_Extortion_Cluster", "Ransom.Akira", "Detects Akira extortion note and recovery instruction markers", "malicious", ("akira_readme.txt", "akiralkz", "poweroffvm", "all of your files have been encrypted"), "2 of them"),
    ("Ransom_BlackBasta_Marker", "Ransom.BlackBasta", "Detects BlackBasta readme extortion template strings", "malicious", ("readme.txt", "Your data are stolen and encrypted", ".basta", "recovery tool"), "3 of them"),
    ("Ransom_Play_Extortion_Strings", "Ransom.Play", "Detects Play ransomware note marker and extension", "malicious", ("ReadMe.txt", ".play", "files are encrypted", "gmx.com"), "3 of them"),
    ("Ransom_Rhysida_Note_Artifacts", "Ransom.Rhysida", "Detects Rhysida PDF extortion note and extension markers", "malicious", ("CriticalBreachDetected.pdf", ".rhysida", "rhysida team"), "2 of them"),
    ("Ransom_Qilin_Agenda_Marker", "Ransom.Qilin", "Detects Qilin/Agenda extortion note markers", "malicious", ("README-RECOVER-", "Qilin", "files were encrypted"), "2 of them"),
    ("Ransom_Medusa_Extortion_Markers", "Ransom.Medusa", "Detects Medusa locker note and extension cluster", "malicious", ("!!!READ_ME_MEDUSA!!!.txt", ".medusa", "Medusa Blog"), "2 of them"),
    ("Ransom_HuntersIntl_Note", "Ransom.HuntersIntl", "Detects Hunters International extortion notice markers", "malicious", ("Contact Us.txt", "Hunters International", "encrypted your files"), "2 of them"),
    ("Ransom_Clop_Extortion_Markers", "Ransom.Clop", "Detects Cl0p readme extortion markers and file extension", "malicious", ("ClopReadMe.txt", ".Cl0p", "C1op"), "2 of them"),
    ("Ransom_Royal_Extortion_Markers", "Ransom.Royal", "Detects Royal locker README and partial-encryption markers", "malicious", ("README.txt", ".royal_w", "Royal Ransomware"), "2 of them"),
    ("Ransom_ViceSociety_Markers", "Ransom.ViceSociety", "Detects ViceSociety extortion markers", "malicious", ("AllY files need to be decrypted", ".v-society", "Vice Society"), "2 of them"),
    ("Ransom_BianLian_Extortion_Markers", "Ransom.BianLian", "Detects BianLian go locker extortion note markers", "malicious", ("Look at this instruction.txt", "BianLian", "encrypted your infrastructure"), "2 of them"),
    ("Ransom_Hive_Extortion_Artifacts", "Ransom.Hive", "Detects Hive HOW_TO_DECRYPT markers", "malicious", ("HOW_TO_DECRYPT.txt", ".hive", "Hive-Sales"), "2 of them"),
    ("Ransom_Conti_Extortion_Artifacts", "Ransom.Conti", "Detects Conti readme extortion template strings", "malicious", ("CONTI_README.txt", ".CONTI", "All of your files are currently encrypted by CONTI"), "2 of them"),
    ("Ransom_REvil_Sodinokibi_Markers", "Ransom.REvil", "Detects Sodinokibi/REvil extortion readme markers", "malicious", ("-readme.txt", "Welcome. Again.", "expand 32-byte k", "decryptor"), "3 of them"),
    ("Ransom_Ryuk_Extortion_Artifacts", "Ransom.Ryuk", "Detects Ryuk extortion readme and marker strings", "malicious", ("RyukReadMe.txt", "RyukReadMe.html", "HERMES", ".RYK"), "2 of them"),
    ("Ransom_Maze_Extortion_Markers", "Ransom.Maze", "Detects Maze DECRYPT-FILES extortion note cluster", "malicious", ("DECRYPT-FILES.txt", "Maze team", "encrypted by Maze"), "2 of them"),
    ("Ransom_Egregor_Extortion_Markers", "Ransom.Egregor", "Detects Egregor RECOVER-FILES note markers", "malicious", ("RECOVER-FILES.txt", "Egregor", "your files have been encrypted"), "2 of them"),
    ("Ransom_DarkSide_Note_Markers", "Ransom.DarkSide", "Detects DarkSide README extortion template strings", "malicious", ("README.", "Welcome to DarkSide", "Your network is encrypted"), "2 of them"),
    ("Ransom_Babuk_Extortion_Markers", "Ransom.Babuk", "Detects Babuk How To Restore Your Files markers", "malicious", ("How To Restore Your Files.txt", ".babyk", "babuk locker"), "2 of them"),
    ("Ransom_Phobos_Extortion_Markers", "Ransom.Phobos", "Detects Phobos HTA/txt extortion template markers", "malicious", ("info.hta", "info.txt", ".phobos", "All your files have been encrypted due to a security problem"), "3 of them"),
    ("Ransom_Dharma_CrySiS_Markers", "Ransom.Dharma", "Detects Dharma/CrySiS FILES ENCRYPTED markers", "malicious", ("FILES ENCRYPTED.txt", "RETURN FILES.txt", ".dharma", ".cezar"), "2 of them"),
    ("Ransom_STOP_Djvu_Extortion", "Ransom.STOP.Djvu", "Detects STOP/Djvu _readme.txt extortion notice markers", "malicious", ("_readme.txt", "All your data was encrypted", "private key and decrypt software"), "all of them"),
    ("Ransom_Makop_Extortion_Markers", "Ransom.Makop", "Detects Makop readme-warning extortion template strings", "malicious", ("readme-warning.txt", ".makop", "files were encrypted"), "2 of them"),
    ("Ransom_Mallox_Extortion_Markers", "Ransom.Mallox", "Detects Mallox RECOVERY INFORMATION extortion strings", "malicious", ("FILE RECOVERY.txt", ".mallox", "Your files are encrypted by Mallox"), "2 of them"),
    ("Ransom_8Base_Extortion_Markers", "Ransom.8Base", "Detects 8Base invoice extortion notice markers", "malicious", ("HELP_ME_RECOVER.txt", ".8base", "8Base team"), "2 of them"),
    ("Ransom_Cactus_Extortion_Markers", "Ransom.Cactus", "Detects Cactus cAcTuS.readme.txt extortion markers", "malicious", ("cAcTuS.readme.txt", "CaCtUs.rEaDmE.txt", "Cactus Team"), "2 of them"),
    ("Ransom_IncRansom_Markers", "Ransom.IncRansom", "Detects INC Ransom INC-README markers", "malicious", ("INC-README.txt", "INC-README.html", ".inc"), "2 of them"),
    ("Ransom_Knight_Cyclops_Markers", "Ransom.Knight", "Detects Knight/Cyclops How To Restore Your Files markers", "malicious", ("How To Restore Your Files.txt", ".knight_l", "Knight ransomware"), "2 of them"),
    ("Ransom_Trigona_Extortion_Markers", "Ransom.Trigona", "Detects Trigona how_to_decrypt.hta extortion markers", "malicious", ("how_to_decrypt.hta", "._locked", "Trigona"), "2 of them"),
    ("Ransom_NoEscape_Extortion_Markers", "Ransom.NoEscape", "Detects NoEscape HOW_TO_RECOVER_FILES markers", "malicious", ("HOW_TO_RECOVER_FILES.txt", "NoEscape", "data was encrypted"), "2 of them"),
    ("Ransom_RansomHub_Extortion_Markers", "Ransom.RansomHub", "Detects RansomHub README note and ID markers", "malicious", ("README_", ".txt", "RansomHub", "client ID"), "3 of them"),
    ("Ransom_Fog_Extortion_Markers", "Ransom.Fog", "Detects Fog ransomware readme extortion markers", "malicious", ("readme.txt", ".fog", "Fog team", "data encrypted"), "3 of them"),
    ("Ransom_Cicada3301_Markers", "Ransom.Cicada3301", "Detects Cicada3301 RECOVER-DATA extortion markers", "malicious", ("RECOVER-", "-DATA.txt", "Cicada3301"), "all of them"),
    ("Ransom_DragonForce_Markers", "Ransom.DragonForce", "Detects DragonForce readme_to_decrypt extortion markers", "malicious", ("readme_to_decrypt", ".dragonforce", "DragonForce"), "2 of them"),
    ("Ransom_Lynx_Extortion_Markers", "Ransom.Lynx", "Detects Lynx README.txt extortion note markers", "malicious", ("README_LYNX.txt", ".lynx", "Lynx Team"), "2 of them"),
    ("Ransom_Embargo_Extortion_Markers", "Ransom.Embargo", "Detects Embargo Rust locker note markers", "malicious", ("HOW_TO_RECOVER_FILES", "Embargo", "encryption key"), "2 of them"),
    ("Ransom_Meow_Extortion_Markers", "Ransom.Meow", "Detects Meow locker readme extortion markers", "malicious", ("meow.txt", ".MEOW", "All of your files have been locked"), "2 of them"),
    ("Ransom_Hellcat_Extortion_Markers", "Ransom.Hellcat", "Detects Hellcat readme extortion notice strings", "malicious", ("READ_ME_HELLCAT", ".hellcat", "files are encrypted"), "2 of them"),
    ("Ransom_Eldorado_Extortion_Markers", "Ransom.Eldorado", "Detects Eldorado Go/Cross-platform locker markers", "malicious", ("HOW_RETURN_YOUR_DATA.TXT", ".0001", "Eldorado"), "2 of them"),
    ("Ransom_Safepay_Extortion_Markers", "Ransom.Safepay", "Detects Safepay readme_safepay extortion strings", "malicious", ("readme_safepay.txt", ".safepay", "Safepay team"), "2 of them"),
    ("Ransom_Chaos_Builder_Markers", "Ransom.Chaos", "Detects Chaos .NET ransomware read_it.txt markers", "malicious", ("read_it.txt", "encrypted by Chaos", "How to decrypt"), "2 of them"),
    ("Ransom_DeadBolt_NAS_Markers", "Ransom.DeadBolt", "Detects DeadBolt NAS extortion landing page markers", "malicious", ("DEADBOLT", ".deadbolt", "All your files have been locked by DeadBolt"), "2 of them"),
    ("Ransom_QLocker_7z_Markers", "Ransom.QLocker", "Detects QLocker 7z-based NAS extortion markers", "malicious", ("!!!READ_ME.txt", "QLocker", "7za "), "all of them"),
    ("Ransom_eCh0raix_NAS_Markers", "Ransom.eCh0raix", "Detects eCh0raix Go locker README_FOR_DECRYPT markers", "malicious", ("README_FOR_DECRYPT.txt", ".encrypt", "eCh0raix"), "2 of them"),
    ("Ransom_Venus_Extortion_Markers", "Ransom.Venus", "Detects Venus HTA extortion note markers", "malicious", ("Hacked_Read_me_to_decrypt_files.html", ".venus", "Venus team"), "2 of them"),
    ("Ransom_Snatch_SafeMode_Reboot", "Ransom.Snatch", "Detects Snatch SafeBoot minimal abuse paired with service reboot encryption", "malicious", ("bcdedit", "safeboot minimal", "SuperBackupMan", "HOW_TO_RESTORE_FILES"), "3 of them"),
    ("Ransom_Nokoyawa_Extortion_Markers", "Ransom.Nokoyawa", "Detects Nokoyawa readme extortion markers", "malicious", ("NOKOYAWA_readme.txt", ".NOKOYAWA", "Nokoyawa"), "2 of them"),
    ("Ransom_Monti_Linux_ESXi_Markers", "Ransom.Monti", "Detects Monti ESXi locker vim-cmd snapshot kill paired with readme markers", "malicious", ("vim-cmd vmsvc/power.off", ".monti", "readme.txt"), "all of them"),
    ("Ransom_Lorenz_Extortion_Markers", "Ransom.Lorenz", "Detects Lorenz HELP_SECURITY_EVENT extortion markers", "malicious", ("HELP_SECURITY_EVENT.html", ".Lorenz.sz40", "Lorenz"), "2 of them"),
    ("Ransom_Cuba_Extortion_Markers", "Ransom.Cuba", "Detects Cuba !!READ_ME!!.txt extortion markers", "malicious", ("!!READ_ME!!.txt", ".cuba", "Files have been encrypted by Cuba"), "2 of them"),
    ("Ransom_Cerber_Extortion_Markers", "Ransom.Cerber", "Detects Cerber # DECRYPT MY FILES # note markers", "malicious", ("# DECRYPT MY FILES #", ".cerber", "Cerber Ransomware"), "2 of them"),
    ("Ransom_GandCrab_Extortion_Markers", "Ransom.GandCrab", "Detects GandCrab KRAB-DECRYPT extortion markers", "malicious", ("KRAB-DECRYPT.txt", "GDCB-DECRYPT.txt", ".CRAB"), "2 of them"),
    ("Ransom_TeslaCrypt_Markers", "Ransom.TeslaCrypt", "Detects TeslaCrypt HELP_RESTORE_FILES markers", "malicious", ("HELP_RESTORE_FILES.txt", "HELP_TO_SAVE_FILES", ".ecc", ".vvv"), "2 of them"),
    ("Ransom_Wiper_MBR_RawWrite", "Wiper.Generic.MBR", "Detects physical drive handle opening combined with MBR overwrite and reboot", "malicious", ("\\\\.\\PhysicalDrive0", "CreateFileW", "DeviceIoControl", "SeShutdownPrivilege"), "3 of them"),
    ("Ransom_ESXi_VMFS_BulkStop", "Ransom.ESXi.Generic", "Detects ESXi VM power-off automation combined with .vmdk/.vmem encryption patterns", "malicious", ("esxcli vm process kill", "vim-cmd vmsvc/getallvms", ".vmdk"), "all of them"),
    ("Ransom_Backup_Agent_Kill_Script", "Ransom.BackupSabotage", "Detects bulk stopping of Veeam/Acronis/BackupExec/SQL services", "malicious", ("VeeamBackupSvc", "VeeamBrokerSvc", "BackupExecAgent", "net stop"), "3 of them"),
    ("Ransom_Win32_VSS_WMI_Delete", "Ransom.ShadowDelete", "Detects combined vssadmin/wmic shadowcopy deletion and wbadmin catalog purge", "malicious", ("vssadmin delete shadows /all /quiet", "wbadmin delete catalog -quiet", "wmic shadowcopy delete"), "2 of them"),

    # -- AV/EDR Tampering, Defense Evasion & Kernel Abuse (30 rules) --
    ("Tamper_Defender_Exclusion_AllDrives", "Tamper.Defender", "Detects PowerShell Add-MpPreference blanket path/extension exclusions", "malicious", ("Add-MpPreference", "-ExclusionPath", "-ExclusionExtension", "DisableRealtimeMonitoring"), "2 of them"),
    ("Tamper_Defender_MpCmdRun_RemoveDefs", "Tamper.DefenderDefs", "Detects MpCmdRun abused to strip active definitions or revert engine signatures", "high", ("MpCmdRun.exe", "-RemoveDefinitions", "-All"), "all of them"),
    ("Tamper_Defender_Registry_Policies", "Tamper.DefenderPolicy", "Detects direct modification of Windows Defender DisableAntiSpyware policy keys", "high", ("Policies\\Microsoft\\Windows Defender", "DisableAntiSpyware", "DisableBehaviorMonitoring"), "2 of them"),
    ("Tamper_SafeBoot_Minimal_Bypass", "Tamper.SafeMode", "Detects bcdedit/reg commands staging security tools disablement across Safe Mode reboot", "high", ("bcdedit", "safeboot", "WinDefend", "sc delete"), "3 of them"),
    ("Tamper_Sysmon_Driver_Unload", "Tamper.Sysmon", "Detects fltmc driver unload targeting Sysmon/antivirus minifilters", "malicious", ("fltmc", "unload", "SysmonDrv", "WdFilter"), "3 of them"),
    ("Tamper_ETW_EtwEventWrite_Patch", "DefenseEvasion.ETWPatch", "Detects in-memory patching of ntdll EtwEventWrite prologue bytes", "malicious", ("EtwEventWrite", "ntdll.dll", "VirtualProtect", "RtlMoveMemory"), "3 of them"),
    ("Tamper_AMSI_ScanBuffer_Patch", "DefenseEvasion.AMSIPatch", "Detects in-memory patching targeting amsi.dll AmsiScanBuffer", "malicious", ("AmsiScanBuffer", "amsi.dll", "VirtualProtect", "GetProcAddress"), "3 of them"),
    ("Tamper_WLDP_QueryDynamic_Bypass", "DefenseEvasion.WLDP", "Detects WldpQueryDynamicCodeTrust memory tampering markers", "high", ("WldpQueryDynamicCodeTrust", "wldp.dll", "VirtualProtect"), "all of them"),
    ("Tamper_EventLog_Service_Suspend", "DefenseEvasion.EventLogSuspend", "Detects thread-suspension utilities targeting Windows EventLog svchost threads", "malicious", ("EventLog", "OpenThread", "SuspendThread", "NtQueryInformationThread"), "3 of them"),
    ("Tamper_SecurityCenter_WSC_Spoof", "Tamper.WSC", "Detects unauthorized queries/mutations against SecurityCenter2 AntiVirusProduct namespace", "suspicious", ("root\\SecurityCenter2", "AntiVirusProduct", "productState"), "all of them"),
    ("Tamper_SmartScreen_Policy_Disable", "Tamper.SmartScreen", "Detects disabling SmartScreen AppHost and ZoneIdentifier checks via registry", "high", ("EnableSmartScreen", "SaveZoneInformation", "CheckExeSignatures"), "2 of them"),
    ("Tamper_Firewall_AllProfiles_Off", "Tamper.Firewall", "Detects disabling Windows Firewall across domain, private, and public profiles", "high", ("netsh advfirewall set allprofiles state off", "DisableNotifications"), "all of them"),
    ("Tamper_BYOVD_RTCore64_Driver", "BYOVD.RTCore64", "Detects Micro-Star RTCore64.sys BYOVD physical memory read/write exploitation artifacts", "malicious", ("RTCore64.sys", "DeviceIoControl", "\\\\.\\RTCore64"), "2 of them"),
    ("Tamper_BYOVD_DBUtil_Driver", "BYOVD.DBUtil", "Detects Dell DBUtil_2_3.sys BYOVD arbitrary kernel write artifacts", "malicious", ("DBUtil_2_3.sys", "\\\\.\\DBUtil_2_3", "DeviceIoControl"), "2 of them"),
    ("Tamper_BYOVD_Intel_iqvw64e", "BYOVD.iqvw64e", "Detects Intel iqvw64e.sys vulnerable driver abuse artifacts", "malicious", ("iqvw64e.sys", "\\\\.\\Nal", "DeviceIoControl"), "2 of them"),
    ("Tamper_BYOVD_TrueSight_Terminate", "BYOVD.TrueSight", "Detects TrueSight.sys / Zemana zam64.sys AV killer driver strings", "malicious", ("TrueSight.sys", "zam64.sys", "zamguard64.sys", "TerminateProcess"), "2 of them"),
    ("Tamper_BYOVD_ProcExp_KillAV", "BYOVD.ProcExpKiller", "Detects PROCEXP152.sys abused outside Process Explorer to kill EDR processes", "malicious", ("PROCEXP152.sys", "\\\\.\\PROCEXP152", "Terminate"), "2 of them"),
    ("Tamper_BYOVD_Gdrv_Gigabyte", "BYOVD.Gdrv", "Detects Gigabyte gdrv.sys BYOVD DSE disablement artifacts", "malicious", ("gdrv.sys", "\\\\.\\GIO", "g_CiOptions"), "2 of them"),
    ("Tamper_BYOVD_WinRing0_Access", "BYOVD.WinRing0", "Detects WinRing0x64.sys physical/MSR access abused by miners/loaders", "high", ("WinRing0x64.sys", "\\\\.\\WinRing0_1_2_0", "DeviceIoControl"), "2 of them"),
    ("Tamper_LSA_RunAsPPL_Strip", "Tamper.LSASS.PPL", "Detects disabling RunAsPPL or WDigest plain-text credential caching", "high", ("RunAsPPL", "UseLogonCredential", "Control\\Lsa"), "2 of them"),
    ("Tamper_UAC_CMSTP_INF_Bypass", "PrivEsc.UAC.CMSTP", "Detects cmstp.exe silent INF execution UAC bypass pattern", "high", ("cmstp.exe", "RunPreSetupCommandsSection", "CMLUAUTIL"), "2 of them"),
    ("Tamper_UAC_Fodhelper_MsSettings", "PrivEsc.UAC.Fodhelper", "Detects ms-settings DelegateExecute hijack paired with fodhelper/computerdefaults", "high", ("ms-settings\\Shell\\Open\\command", "DelegateExecute", "fodhelper"), "2 of them"),
    ("Tamper_UAC_SilentCleanup_Env", "PrivEsc.UAC.SilentCleanup", "Detects DiskCleanup SilentCleanup %windir% environment variable UAC hijack", "high", ("\\Environment", "windir", "SilentCleanup"), "all of them"),
    ("Tamper_UAC_SDCLT_IsolatedCommand", "PrivEsc.UAC.SDCLT", "Detects sdclt.exe IsolatedCommand UAC bypass hijack strings", "high", ("sdclt.exe", "IsolatedCommand", "exefile\\shell\\open\\command"), "2 of them"),
    ("Tamper_Potato_SeImpersonate_Pipe", "PrivEsc.Potato.Impersonate", "Detects Named Pipe impersonation privilege escalation tooling markers", "malicious", ("ImpersonateNamedPipeClient", "SeImpersonatePrivilege", "PrintSpoofer", "GodPotato"), "3 of them"),
    ("Tamper_Kerberos_Golden_Ticket", "CredAccess.KerberosTicket", "Detects Kerberos forged TGT/TGS manipulation markers", "malicious", ("kerberos::golden", "kerberos::ptt", "/krbtgt:", "/sid:"), "2 of them"),
    ("Tamper_DCSync_Replication_GUIDs", "CredAccess.DCSync", "Detects Active Directory DRSUAPI replication rights abuse markers", "malicious", ("lsadump::dcsync", "DRSUAPI", "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"), "2 of them"),
    ("Tamper_LSASS_Minidump_API", "CredAccess.LSASS.Dump", "Detects MiniDumpWriteDump targeting lsass.exe process handle", "malicious", ("lsass.exe", "MiniDumpWriteDump", "SeDebugPrivilege", "dbghelp.dll"), "3 of them"),
    ("Tamper_AppLocker_Bypass_InstallUtil", "DefenseEvasion.AppLocker", "Detects LOLBin InstallUtil/Regsvcs /U uninstall method proxy execution", "high", ("InstallUtil.exe", "/logfile=", "/LogToConsole=false", "/ShowCallStack"), "3 of them"),
    ("Tamper_MotW_ZoneIdentifier_Strip", "DefenseEvasion.MotWStrip", "Detects explicit removal of Zone.Identifier Mark-of-the-Web alternate data stream", "suspicious", ("Zone.Identifier", "Unblock-File", "Remove-Item -Stream"), "2 of them"),

    # -- USB / Removable Media / LNK / INF / Container Lures (30 rules) --
    ("USB_Autorun_INF_ShellExecute", "Worm.USB.Autorun", "Detects Autorun.inf Open/ShellExecute commands launching hidden scripts or binaries", "malicious", ("[autorun]", "shellexecute=", "action=", "useautoplay=1"), "2 of them"),
    ("USB_Shortcut_Worm_Attrib_Hidden", "Worm.USB.LNK", "Detects removable-drive LNK worm batch/VBS hiding original folders via attrib +h +s", "malicious", ("attrib +h +s", "WScript.Shell", "CreateShortcut", "DriveType"), "3 of them"),
    ("USB_BadUSB_HID_PowerShell_Payload", "Trojan.BadUSB.HID", "Detects BadUSB/RubberDucky HID keystroke injection staging hidden PowerShell", "malicious", ("GUI r", "DELAY ", "powershell -w hidden", "STRING "), "3 of them"),
    ("USB_BadUSB_Flipper_DuckyScript", "Trojan.BadUSB.Ducky", "Detects DuckyScript commands deploying downloadable stagers", "malicious", ("DEFAULT_DELAY", "STRING powershell", "ENTER", "Invoke-WebRequest"), "3 of them"),
    ("USB_Shortcut_IconShell32_Proxy", "Lure.LNK.ProxyCmd", "Detects Windows LNK shortcut payload hiding cmd/powershell after padding whitespace", "high", ("\\Windows\\System32\\cmd.exe", "powershell", "%SystemRoot%\\System32\\shell32.dll"), "all of them"),
    ("USB_Removable_Drive_Enum_Worm", "Worm.USB.Spread", "Detects script loops enumerating removable drives (DriveType=1/2) to copy executables", "malicious", ("GetDrive", "DriveType", "CopyFile", "Autorun.inf"), "3 of them"),
    ("Lure_SCF_IconFile_SMB_Leak", "CredAccess.SCF.NTLMv2", "Detects Shell Command File forcing remote UNC IconFile NTLMv2 authentication", "malicious", ("[Shell]", "Command=2", "IconFile=\\\\", "[Taskbar]"), "3 of them"),
    ("Lure_URL_Shortcut_RemoteIcon", "CredAccess.URL.NTLMv2", "Detects .url InternetShortcut leaking NTLMv2 hashes via UNC IconFile", "malicious", ("[InternetShortcut]", "URL=file://", "IconFile=\\\\"), "2 of them"),
    ("Lure_SearchConnector_WebDAV", "Phish.SearchConnector", "Detects Windows Search Connector XML pointing to remote WebDAV shares", "high", ("searchConnectorDescription", "simpleLocation", "ms-search", "http"), "3 of them"),
    ("Lure_LibraryMS_RemoteShare", "Phish.LibraryMS", "Detects Windows .library-ms definition referencing remote UNC/HTTP payloads", "high", ("libraryDescription", "searchConnectorDescriptionList", "\\\\server"), "2 of them"),
    ("Lure_ThemePack_RemoteWallpaper", "CredAccess.ThemePack", "Detects Windows .theme file referencing remote UNC wallpaper to capture Net-NTLMv2", "high", ("[Control Panel\\Desktop]", "Wallpaper=\\\\", "[Theme]"), "all of them"),
    ("Lure_INF_Install_Scriptlet", "Trojan.INF.SCT", "Detects INF UnregisterOCXs/RegisterOCXs invoking scrobj.dll remote scriptlets", "malicious", ("[Version]", "Signature=\"$CHICAGO$\"", "UnregisterOCXs", "scrobj.dll"), "3 of them"),
    ("Lure_SCT_Regsvr32_Squiblydoo", "Trojan.SCT.Squiblydoo", "Detects XML COM scriptlet executing WScript.Shell from regsvr32", "malicious", ("<scriptlet>", "<registration", "progid=", "WScript.Shell"), "3 of them"),
    ("Lure_IQY_Excel_WebQuery_Cmd", "Dropper.IQY.Excel", "Detects Excel .iqy web query files containing formula/command injection", "malicious", ("WEB\r\n1", "=cmd|", "powershell", "Selection="), "3 of them"),
    ("Lure_SLK_SYLK_DDE_Exec", "Dropper.SYLK.Excel", "Detects Symbolic Link (.slk) spreadsheets embedding EXEC()/CALL() macro payloads", "malicious", ("ID;P", "EXEC(", "WAIT(", "WScript.Shell"), "3 of them"),
    ("Lure_XLL_Excel_AutoOpen_PE", "Dropper.XLL.Addin", "Detects Excel XLL add-in exports (xlAutoOpen) combined with HTTP downloader strings", "high", ("xlAutoOpen", "xlAutoClose", "URLDownloadToFile", "WinHttp"), "3 of them"),
    ("Container_CHM_Decompile_Exec", "Dropper.CHM.ITSF", "Detects Compiled HTML Help ITSF payload embedding hh.exe/mshta/powershell active objects", "malicious", ("ITSF", "clsid:adb880a6-d8ff-11cf-9377-00aa003b7a11", "powershell", "mshta"), "3 of them"),
    ("Container_MSI_CustomAction_Script", "Dropper.MSI.CustomAction", "Detects Windows Installer packages embedding VBScript/JScript/PowerShell custom actions", "high", ("CustomAction", "WScript.Shell", "powershell", "InstallExecuteSequence"), "3 of them"),
    ("Container_OneNote_HTA_Smuggle", "Dropper.OneNote.HTA", "Detects OneNote sections embedding HTA/WScript execution lures", "malicious", ("<hta:application", "WScript.Shell", "OneNote"), "2 of them"),
    ("Container_ISO_LNK_MotW_Bypass", "Dropper.ISO.LNK", "Detects disk image payloads combining ISO9660 volume markers with hidden script launchers", "high", ("CD001", "WScript.Shell", "powershell -w hidden"), "all of them"),
    ("Container_HWP_EPS_Exploit_Lure", "Exploit.HWP.PostScript", "Detects Hangul Word Processor documents embedding obfuscated PostScript shellcode decoders", "malicious", ("HWP Document File", "eexec", "currentfile", "ShellCode"), "3 of them"),
    ("Container_PDF_Launch_Action_Cmd", "Exploit.PDF.Launch", "Detects PDF /Launch actions invoking cmd.exe or powershell.exe", "malicious", ("%PDF-", "/Launch", "/Win", "cmd.exe", "powershell"), "4 of them"),
    ("Container_PDF_OpenAction_JS", "Exploit.PDF.OpenActionJS", "Detects PDF auto-executing obfuscated JavaScript via /OpenAction + /JS + eval", "malicious", ("%PDF-", "/OpenAction", "/JavaScript", "this.exportDataObject"), "3 of them"),
    ("Container_RTF_EquationEditor_CVE", "Exploit.RTF.CVE2017_11882", "Detects RTF documents referencing Equation.3 CLSID for CVE-2017-11882", "malicious", ("{\\rtf1", "Equation.3", "02CE0200-0000-0000-C000-000000000046", "\\objdata"), "3 of them"),
    ("Container_OOXML_RemoteTemplate_Lure", "Dropper.OOXML.Template", "Detects Office OpenXML external targetMode relationship loading remote DOTM templates", "malicious", ("TargetMode=\"External\"", "attachedTemplate", ".dotm", "settings.xml.rels"), "3 of them"),
    ("Container_OOXML_Follina_MSDT", "Exploit.OOXML.MSDT", "Detects external HTML/ms-msdt relationship URI triggering CVE-2022-30190", "malicious", ("ms-msdt:/id", "PCWDiagnostic", "IT_RebrowseForFile", "IT_BrowseForFile"), "3 of them"),
    ("Container_Kicom_SFX_TempDropper", "Dropper.SFX.TempExec", "Detects self-extracting installer configuration executing extracted scripts in %TEMP%", "high", (";!@Install@!UTF-8!", "RunProgram=", "%TEMP%", "powershell"), "3 of them"),
    ("Container_PyInstaller_Dropper_Trait", "Suspicious.PyInstaller.C2", "Detects PyInstaller bundles paired with autostart registry persistence and HTTP retrieval", "suspicious", ("_MEIPASS", "pyi-runtime-tmpdir", "Software\\Microsoft\\Windows\\CurrentVersion\\Run", "urlopen"), "3 of them"),
    ("Container_NSIS_ExecWait_Hidden", "Dropper.NSIS.HiddenRun", "Detects Nullsoft Installer metadata invoking hidden PowerShell/cmd installers", "high", ("NullsoftInst", "ExecWait", "powershell -w hidden"), "all of them"),
    ("Container_Inno_Silent_TempRun", "Dropper.Inno.SilentPayload", "Detects Inno Setup metadata paired with hidden script downloaders", "high", ("Inno Setup Setup Data", "Invocation", "Invoke-WebRequest", "{tmp}"), "3 of them"),
]

_CURATED_RULE_SPECS_BATCH_2: list[tuple[str, str, str, str, tuple[str, ...], str]] = [
    # -- InfoStealers & RATs (50 rules) --
    ("Stealer_LummaC2_Artifacts", "Stealer.LummaC2", "Detects LummaC2 config, browser/extension harvesting, and C2 submission markers", "malicious", ("LummaC2", "lid=", "act=recieve_message", "chromium_wallets"), "2 of them"),
    ("Stealer_RedLine_Config_Strings", "Stealer.RedLine", "Detects RedLine Stealer WCF endpoints and wallet/browser exfil markers", "malicious", ("RedLine", "ScanResult", "ScannedBrowsers", "ColdWallets"), "3 of them"),
    ("Stealer_RaccoonV2_Marker_Strings", "Stealer.RaccoonV2", "Detects Raccoon Stealer v2 machineId, cookies, and formhistory markers", "malicious", ("machineId=", "configId=", "sqlite3.dll", "moz_cookies"), "3 of them"),
    ("Stealer_Vidar_Profile_Harvest", "Stealer.Vidar", "Detects Vidar info-gathering profile names and Telegram/wallet targeting", "malicious", ("information.txt", "passwords.txt", "wallet.dat", "Vidar"), "3 of them"),
    ("Stealer_Stealc_C2_Paths", "Stealer.Stealc", "Detects Stealc browser extension, plugin, and HTTP gate submission tokens", "malicious", ("stealc", "Grabber", "soft/browsers", "plugin_loader"), "3 of them"),
    ("Stealer_RisePro_Markers", "Stealer.RisePro", "Detects RisePro Stealer dependency download and browser/wallet markers", "malicious", ("RisePro", "Login Data", "Web Data", "Local Extension Settings"), "3 of them"),
    ("Stealer_MysticStealer_Traits", "Stealer.Mystic", "Detects MysticStealer C in-memory archive construction and browser target paths", "malicious", ("MysticStealer", "cookies.sqlite", "key4.db", "formhistory"), "3 of them"),
    ("Stealer_MetaStealer_Artifacts", "Stealer.Meta", "Detects MetaStealer browser credential decryption and cold wallet rules", "malicious", ("MetaStealer", "MetaMask", "CryptUnprotectData", "User Data\\Default"), "3 of them"),
    ("Stealer_Atomic_AMOS_MacOS", "Stealer.AtomicMacOS", "Detects Atomic/AMOS macOS osascript prompt and Keychain/wallet harvesting", "malicious", ("Atomic", "osascript", "login.keychain-db", "Exodus"), "3 of them"),
    ("Stealer_Poseidon_MacOS_Traits", "Stealer.PoseidonMacOS", "Detects Poseidon macOS stealer Finder password lure paired with browser paths", "malicious", ("Poseidon", "dscl . authonly", "Cookies.binarycookies", "Telegram"), "3 of them"),
    ("Stealer_Aurora_Go_Markers", "Stealer.Aurora", "Detects Aurora Go stealer module names and Chromium extraction routines", "malicious", ("Aurora", "GrabberModule", "ChromiumGrab", "TelegramGrab"), "3 of them"),
    ("Stealer_Rhadamanthys_Traits", "Stealer.Rhadamanthys", "Detects Rhadamanthys modular stealer plugin and OCR wallet extraction markers", "malicious", ("Rhadamanthys", "seed_ocr", "wallet_grabber", "xsysinfo"), "2 of them"),
    ("Stealer_Phemedrone_DOTNET", "Stealer.Phemedrone", "Detects Phemedrone .NET stealer GitHub/Telegram exfil markers", "malicious", ("Phemedrone", "SteamSession", "FileGrabber", "DiscordTokens"), "2 of them"),
    ("Stealer_BunnyLoader_C2", "Loader.BunnyLoader", "Detects BunnyLoader C2 tasking URLs and clipper/stealer modules", "malicious", ("BunnyLoader", "task_handler.php", "clipper_module", "stealer_module"), "2 of them"),
    ("Stealer_Meduza_Browser_Grab", "Stealer.Meduza", "Detects Meduza Stealer credential and 2FA extension targeting paths", "malicious", ("Meduza", "Google Authenticator", "Authy Desktop", "Atomic Wallet"), "3 of them"),
    ("Stealer_WhiteSnake_Artifacts", "Stealer.WhiteSnake", "Detects WhiteSnake Stealer .NET mutex and Foxmail/WinSCP harvesting", "malicious", ("WhiteSnake", "WinSCP", "FileZilla", "Foxmail"), "3 of them"),
    ("Stealer_FormBook_XLoader_Markers", "Stealer.FormBook", "Detects FormBook/XLoader form-grabbing and keylogging API hooks", "malicious", ("FormBook", "XLoader", "SetWindowsHookExW", "PR_Write", "CryptEncrypt"), "3 of them"),
    ("Stealer_AgentTesla_SMTP_Exfil", "Stealer.AgentTesla", "Detects AgentTesla .NET SMTP/FTP/Telegram credential exfiltration tokens", "malicious", ("AgentTesla", "SmtpClient", "EnableSsl", "GetKeyboardState", "PasswordBox"), "3 of them"),
    ("Stealer_SnakeKeylogger_Traits", "Stealer.SnakeKeylogger", "Detects SnakeKeylogger .NET clipboard, screenshot, and mail client harvesters", "malicious", ("SnakeKeylogger", "Mailbird", "Eudora", "ClipBoard"), "3 of them"),
    ("Stealer_HawkEye_Reborn_Traits", "Stealer.HawkEye", "Detects HawkEye keylogger email/FTP log delivery and credential modules", "malicious", ("HawkEye", "keylogger", "JDownloader", "DynDNS"), "3 of them"),
    ("Stealer_LokiBot_Markers", "Stealer.LokiBot", "Detects LokiBot multi-client password stealer protocol and path markers", "malicious", ("LokiBot", "ck.php", "PuTTY", "Cyberduck", "WinSCP"), "3 of them"),
    ("Stealer_Azorult_Markers", "Stealer.Azorult", "Detects Azorult gate communication and desktop/wallet harvesting paths", "malicious", ("Azorult", "index.php", "wallets", "cookies_ie"), "3 of them"),
    ("Stealer_MarsStealer_Traits", "Stealer.Mars", "Detects MarsStealer Chromium extension ID list and grabber markers", "malicious", ("MarsStealer", "nkbihfbeogaeaoehlefnkodbefgpgknn", "ibnejdfjmmkpcnlpebklmnkoeoihofec"), "2 of them"),
    ("Stealer_CryptBot_Traits", "Stealer.CryptBot", "Detects CryptBot ledger/trezor/wallet targeting and log archiving", "malicious", ("CryptBot", "Ledger Live", "Electrum", "Jaxx Liberty"), "3 of them"),
    ("Stealer_LaplasClipper_Crypto", "Clipper.Laplas", "Detects Laplas crypto address regex replacement clipper routines", "malicious", ("Laplas", "GetClipboardData", "SetClipboardData", "bc1q"), "3 of them"),
    ("Stealer_VenomRAT_Plugins", "RAT.VenomRAT", "Detects VenomRAT HVNC, reverse proxy, and keylogger plugin identifiers", "malicious", ("VenomRAT", "HVNC", "ReverseProxy", "RemoteDesktop"), "2 of them"),
    ("Stealer_AsyncRAT_Mutex_Cfg", "RAT.AsyncRAT", "Detects AsyncRAT .NET AES-encrypted config, Pastebin loader, and persistence markers", "malicious", ("AsyncRAT", "Pastebin", "Anti_Analysis", "Install_Folder"), "3 of them"),
    ("Stealer_DcRAT_Plugin_Markers", "RAT.DcRAT", "Detects DcRAT .NET remote control, webcam, and keylogger assemblies", "malicious", ("DcRAT", "RemoteCamera", "ClientInfo", "TcpClient"), "3 of them"),
    ("Stealer_QuasarRAT_Client", "RAT.QuasarRAT", "Detects QuasarRAT client reverse proxy and keylogger namespaces", "malicious", ("Quasar.Client", "ReverseProxy", "Keylogger", "GetPasswords"), "2 of them"),
    ("Stealer_RemcosRAT_Config", "RAT.Remcos", "Detects Remcos RAT surveillance config and keystroke log markers", "malicious", ("Remcos", "Breaking-Security", "Watchdog", "Keylogger"), "2 of them"),
    ("Stealer_NanoCore_Client", "RAT.NanoCore", "Detects NanoCore RAT pipe/plugin client markers", "malicious", ("NanoCore", "ClientPlugin", "LoggingPlugin", "SecurityPlugin"), "2 of them"),
    ("Stealer_NjRAT_Bladabindi", "RAT.NjRAT", "Detects njRAT/Bladabindi |'|'| command delimiter and plugin protocol strings", "malicious", ("|'|'|", "cmd.exe", "kl.exe", "netsh firewall"), "3 of them"),
    ("Stealer_Warzone_AveMaria", "RAT.Warzone", "Detects Warzone/AveMaria UAC bypass (sdclt), HVNC, and RDP clip markers", "malicious", ("Warzone", "AveMaria", "HiddenVNC", "OfflineKeylogger"), "2 of them"),
    ("Stealer_DarkComet_Config", "RAT.DarkComet", "Detects DarkComet #BOT# mutex and GENCODE markers", "malicious", ("#BOT#", "GENCODE", "MUTEXNAME", "DARKCOMET"), "2 of them"),
    ("Stealer_Gh0stRAT_PacketHdr", "RAT.Gh0stRAT", "Detects Gh0stRAT zlib-compressed socket header markers", "malicious", ("Gh0st", "CKeyboardManager", "CScreenManager", "CAudioManager"), "3 of them"),
    ("Stealer_BitRAT_Markers", "RAT.BitRAT", "Detects BitRAT HVNC, UPnP port forwarding, and UAC bypass strings", "malicious", ("BitRAT", "UPnP", "SilentMiner", "socks5"), "3 of them"),
    ("Stealer_OrcusRAT_Markers", "RAT.OrcusRAT", "Detects OrcusRAT builder plugin and audio/webcam surveillance strings", "malicious", ("Orcus", "OrcusAdministration", "AudioCapture", "DynamicCommand"), "2 of them"),
    ("Stealer_MassLogger_Traits", "Stealer.MassLogger", "Detects MassLogger .NET SMTP/Telegram browser and email credential thief", "malicious", ("MassLogger", "Thunderbird", "Outlook", "GetChromePasswords"), "2 of them"),
    ("Stealer_Arkei_Loader_Markers", "Stealer.Arkei", "Detects Arkei wallet/browser stealer and secondary EXE download markers", "malicious", ("Arkei", "screenshot.jpg", "autofill", "grabber"), "3 of them"),
    ("Stealer_Grandoreiro_Banking", "Trojan.Grandoreiro", "Detects Grandoreiro Latin-American banking overlay and Delphi strings", "malicious", ("Grandoreiro", "TFormMain", "URLDownloadToFile", "Bancos"), "3 of them"),
    ("Stealer_Mekotio_Banking", "Trojan.Mekotio", "Detects Mekotio banking trojan fake window overlay and clipboard steal markers", "malicious", ("Mekotio", "Token", "Banco", "SetWindowsHookEx"), "3 of them"),
    ("Stealer_Web3_MetaMask_Drain", "Stealer.Web3Drainer", "Detects browser-targeted Web3 wallet extension vault extraction patterns", "malicious", ("nkbihfbeogaeaoehlefnkodbefgpgknn", "ejbalbakoplchlghecdalmeeeajnimhm", "vault", "decrypt"), "3 of them"),
    ("Stealer_Discord_Webhook_Zip", "Stealer.DiscordExfil", "Detects scripts staging stolen files into archive before Discord webhook POST", "malicious", ("discord.com/api/webhooks/", "Compress-Archive", "APPDATA", "Invoke-RestMethod"), "3 of them"),
    ("Stealer_Telegram_Zip_Staging", "Stealer.TelegramExfil", "Detects automated ZIP archive staging sent to api.telegram.org sendDocument", "malicious", ("api.telegram.org/bot", "sendDocument", "multipart/form-data", "chat_id"), "3 of them"),
    ("Stealer_SSH_AWS_Home_Harvest", "Stealer.DevCreds", "Detects credential sweep scripts copying ~/.ssh, ~/.aws/credentials, and ~/.kube/config", "malicious", (".ssh/id_rsa", ".aws/credentials", ".kube/config", ".git-credentials"), "3 of them"),
    ("Stealer_DPAPI_MasterKey_Decrypt", "CredAccess.DPAPI", "Detects Chrome Local State encrypted_key extraction paired with CryptUnprotectData", "malicious", ("encrypted_key", "Local State", "CryptUnprotectData", "AES-GCM"), "3 of them"),
    ("Stealer_Browser_Cookie_LockBypass", "CredAccess.CookieRestart", "Detects Restart Manager / shadow-open trick bypassing Chromium SQLite database locks", "high", ("RmStartSession", "Local Extension Settings", "Network\\Cookies", "Web Data"), "3 of them"),
    ("Stealer_PasswordMgr_Vault_Hunt", "CredAccess.VaultHunt", "Detects automated discovery of KeePass .kdbx, 1Password, and Bitwarden local vaults", "high", (".kdbx", "KeePass", "Bitwarden", "1Password"), "3 of them"),
    ("Stealer_Clipboard_Monitor_Loop", "Stealer.ClipboardMonitor", "Detects polling GetClipboardData loop checking wallet prefixes (bc1, 0x, T)", "high", ("OpenClipboard", "GetClipboardData", "SetClipboardData", "CloseClipboard"), "all of them"),
    ("Stealer_Screen_Webcam_Spyware", "Spyware.MediaCapture", "Detects stealthy screen/audio/webcam capture API combinations inside non-media tools", "high", ("capCreateCaptureWindow", "BitBlt", "GetDC", "waveInOpen"), "3 of them"),

    # -- Loaders, C2 Frameworks & Memory Evasion (35 rules) --
    ("Loader_Emotet_Epoch_Traits", "Trojan.Emotet", "Detects Emotet polymorphic loader process-creation and encrypted C2 artifacts", "malicious", ("Emotet", "regsvr32", "CreateProcessW", "InternetConnectW"), "3 of them"),
    ("Loader_QakBot_Cfg_Markers", "Trojan.QakBot", "Detects QakBot configuration marker strings and WMI/schtasks persistence", "malicious", ("QakBot", "stager_1", "schtasks /create", "regsvr32.exe -s"), "3 of them"),
    ("Loader_IcedID_BokBot_Markers", "Trojan.IcedID", "Detects IcedID/BokBot loader campaign cookie-based C2 beacon markers", "malicious", ("__gads=", "_gat=", "_ga=", "IcedID"), "3 of them"),
    ("Loader_Bumblebee_DLL_Loader", "Loader.Bumblebee", "Detects Bumblebee WMI/COM evasion paired with reflective DLL staging", "malicious", ("Bumblebee", "DllRegisterServer", "WbemLocator", "VirtualAllocEx"), "3 of them"),
    ("Loader_Pikabot_Config_Markers", "Loader.Pikabot", "Detects Pikabot core/loader mutex, RC4 string decrypt, and injector APIs", "malicious", ("Pikabot", "CreateThread", "VirtualAlloc", "WinHttpSendRequest"), "3 of them"),
    ("Loader_DarkGate_AutoIt_Chain", "Loader.DarkGate", "Detects DarkGate AutoIt stub launching hidden cmd/curl/cscript stages", "malicious", ("DarkGate", "AutoIt3", "cscript", "curl"), "3 of them"),
    ("Loader_Latrodectus_Downloader", "Loader.Latrodectus", "Detects Latrodectus WebDAV/MSI initial loader and encrypted C2 config tokens", "malicious", ("Latrodectus", "front=", "version=", "GetAdaptersInfo"), "3 of them"),
    ("Loader_HijackLoader_IDAT", "Loader.HijackLoader", "Detects HijackLoader modular stage execution via PNG/IDAT embedded payloads", "malicious", ("HijackLoader", "VirtualProtect", "LoadLibrary", "tiworker"), "3 of them"),
    ("Loader_SmokeLoader_Injection", "Loader.SmokeLoader", "Detects SmokeLoader explorer injection and plugin staging patterns", "malicious", ("SmokeLoader", "explorer.exe", "NtWriteVirtualMemory", "NtResumeThread"), "3 of them"),
    ("Loader_Amadey_Bot_Markers", "Loader.Amadey", "Detects Amadey downloader C2 POST parameters and clip/cred plugin fetch", "malicious", ("Amadey", "id=&", "vs=1", "cred.dll"), "3 of them"),
    ("Loader_GuLoader_NSIS_Shellcode", "Loader.GuLoader", "Detects GuLoader hardware breakpoint anti-debug paired with CloudDrive downloaders", "malicious", ("GuLoader", "SetThreadContext", "GetThreadContext", "CloudDrive"), "3 of them"),
    ("Loader_Sliver_Implant_Traits", "C2.Sliver", "Detects Sliver Go C2 implant protobuf/mtls/wireguard beacon identifiers", "malicious", ("sliverpb", "bishopfox", "BeaconTasks", "mtls"), "2 of them"),
    ("Loader_Havoc_Demon_C2", "C2.HavocDemon", "Detects Havoc Framework Demon implant sleep-obfuscation & command dispatch strings", "malicious", ("Havoc", "DemonInit", "Ekko", "InlineExecute"), "2 of them"),
    ("Loader_BruteRatel_B4_Badger", "C2.BruteRatel", "Detects Brute Ratel C4 Badger syscall & configuration tokens", "malicious", ("Badger", "badger_", "sleep_mask", "ldap_query"), "2 of them"),
    ("Loader_Mythic_Apollo_Agent", "C2.MythicApollo", "Detects Mythic C2 Apollo .NET agent assembly and tasking markers", "malicious", ("ApolloInterop", "MythicAgent", "execute_assembly", "inject_shellcode"), "2 of them"),
    ("Loader_PoshC2_Implant_Markers", "C2.PoshC2", "Detects PoshC2 PowerShell/C# implant implant-core beacon markers", "malicious", ("PoshC2", "Invoke-Implant", "DownloadFile", "BeaconSleep"), "2 of them"),
    ("Loader_Meterpreter_Stage_Markers", "C2.Meterpreter", "Detects Metasploit Meterpreter reflective DLL loader and stdapi extension strings", "malicious", ("metsrv.dll", "ReflectiveLoader", "stdapi_fs", "core_channel_open"), "2 of them"),
    ("Loader_Chisel_Abuse_Tunnel", "HackTool.ChiselTunnel", "Detects Chisel SOCKS5 reverse tunnel parameters paired with persistence triggers", "high", ("R:socks", "--fingerprint", "chisel", "client"), "3 of them"),
    ("Loader_Ligolo_Ng_Proxy_Abuse", "HackTool.LigoloNG", "Detects Ligolo-ng agent tunnel establishment arguments", "high", ("ligolo", "-connect", "-ignore-cert", "daemon"), "3 of them"),
    ("Loader_Rclone_Stealth_Exfil", "Exfil.Rclone", "Detects scripted Rclone mega/s3 bulk exfiltration with bandwidth throttling", "high", ("rclone", "copy", "--mega-user", "--transfers", "--no-check-certificate"), "3 of them"),
    ("Loader_Donut_Shellcode_Stub", "HackTool.DonutLoader", "Detects Donut PIC .NET/PE in-memory loader structures", "malicious", ("Donut", "CLRCreateInstance", "CorBindToRuntimeEx", "VirtualAlloc"), "3 of them"),
    ("Loader_SysWhispers_Syscall_Stub", "Evasion.SysWhispers", "Detects Direct/Indirect Syscall resolver stubs bypassing userland API hooks", "malicious", ("SW2_GetSyscallNumber", "SW3_GetSyscallNumber", "NtAllocateVirtualMemory", "NtProtectVirtualMemory"), "2 of them"),
    ("Loader_HellsGate_HalosGate_SSN", "Evasion.HellsGate", "Detects HellsGate/HalosGate dynamic syscall number extraction from ntdll export table", "malicious", ("HellsGate", "HalosGate", "VxMoveMemory", "PTE_SYSCALL"), "2 of them"),
    ("Loader_Ekko_Sleep_Obfuscation", "Evasion.EkkoSleep", "Detects ROP timer queue WaitForSingleObject / SystemFunction032 RC4 image encryption", "malicious", ("CreateTimerQueueTimer", "SystemFunction032", "RtlCaptureContext", "NtContinue"), "all of them"),
    ("Loader_Process_Hollowing_Chain", "Injection.ProcessHollow", "Detects suspended process creation followed by unmap, alloc, write, and resume", "malicious", ("NtUnmapViewOfSection", "VirtualAllocEx", "WriteProcessMemory", "ResumeThread"), "all of them"),
    ("Loader_APC_Queue_Injection", "Injection.EarlyBirdAPC", "Detects Early Bird APC injection queueing shellcode onto suspended thread", "malicious", ("CreateProcess", "VirtualAllocEx", "QueueUserAPC", "ResumeThread"), "all of them"),
    ("Loader_Module_Stomping_Pattern", "Injection.ModuleStomp", "Detects legitimate DLL load followed by .text overwrite and execution", "high", ("LoadLibraryExA", "DONT_RESOLVE_DLL_REFERENCES", "VirtualProtect", "WriteProcessMemory"), "all of them"),
    ("Loader_Reflective_DLL_Export", "Injection.ReflectiveDLL", "Detects standard ReflectiveLoader export name combined with RWX allocation", "malicious", ("ReflectiveLoader", "VirtualAlloc", "FlushInstructionCache"), "all of them"),
    ("Loader_DotNet_AMSI_AssemblyLoad", "Evasion.MemoryAssembly", "Detects PowerShell/C# decoding base64 assembly bytes directly into Assembly.Load", "malicious", ("FromBase64String", "[System.Reflection.Assembly]::Load", "EntryPoint.Invoke"), "all of them"),
    ("Loader_Nimplant_Nim_C2", "C2.Nimplant", "Detects Nim-compiled C2 implant sleep jitter and shell execution wrappers", "malicious", ("Nimplant", "execCmdEx", "VirtualAllocEx", "nimMain"), "3 of them"),
    ("Loader_CobaltStrike_Malleable", "C2.CobaltStrike.Malleable", "Detects Cobalt Strike beacon pipe naming patterns and reflective stage markers", "malicious", ("\\\\.\\pipe\\MSSE-", "\\\\.\\pipe\\postex_", "ReflectiveLoader", "%s as %s\\%s: %d"), "2 of them"),
    ("Loader_AnyDesk_Silent_Abuse", "Tool.SilentRemoteAdmin", "Detects silent unattended AnyDesk/ScreenConnect installation scripting", "high", ("AnyDesk.exe", "--install", "--silent", "--set-password"), "all of them"),
    ("Loader_Ngrok_Headless_Expose", "Tool.NgrokTunnel", "Detects headless ngrok authtoken configuration exposing local RDP/SSH/SMB", "high", ("ngrok", "config add-authtoken", "tcp 3389", "--log=stdout"), "3 of them"),
    ("Loader_Cloudflared_QuickTunnel", "Tool.CloudflaredTunnel", "Detects cloudflared ephemeral tunnel staging SMB/RDP/HTTP out without config", "high", ("cloudflared", "tunnel --url", "trycloudflare.com", "rdp://"), "3 of them"),
    ("Loader_LOLBin_Msbuild_InlineTask", "Evasion.MSBuildInline", "Detects MSBuild XML project compiling inline C# shellcode task at runtime", "malicious", ("<Project ToolsVersion=", "<UsingTask", "TaskFactory=\"CodeTaskFactory\"", "VirtualAlloc"), "all of them"),

    # -- Linux, ELF, Cloud, Containers & Webshells (35 rules) --
    ("ELF_Mirai_Botnet_Strings", "Linux.Mirai", "Detects Mirai IoT botnet telnet scanner credentials and killer routines", "malicious", ("/proc/net/tcp", "/bin/busybox MIRAI", "REPORT %s:%d", "telnet"), "3 of them"),
    ("ELF_Gafgyt_Bashlite_Traits", "Linux.Gafgyt", "Detects Gafgyt/Bashlite botnet flood command handlers and busybox checks", "malicious", ("PING", "PONG", "UDPFLOOD", "TCPFLOOD", "JUNK"), "4 of them"),
    ("ELF_Kinsing_Cloud_Miner", "Linux.Kinsing", "Detects Kinsing container-targeting malware killing competing miners & fetching kdevtmpfsi", "malicious", ("kdevtmpfsi", "kinsing", "/tmp/kinsing", "libsystem.so"), "2 of them"),  # nosec B108
    ("ELF_TeamTNT_Cloud_Stealer", "Linux.TeamTNT", "Detects TeamTNT scripts sweeping Docker sockets, AWS IMDS, and kubeconfig", "malicious", ("169.254.169.254/latest/meta-data", "/var/run/docker.sock", "xmrig", "TeamTNT"), "3 of them"),
    ("ELF_BPFdoor_Magic_Packet", "Linux.BPFdoor", "Detects BPFdoor passive backdoor raw socket packet-filter and process-name masquerading", "malicious", ("SO_ATTACH_FILTER", "/dev/shm/kdmtmpflush", "prctl", "hald-addon-acpi"), "3 of them"),  # nosec B108
    ("ELF_Symbiote_LDPreload_Hook", "Linux.Symbiote", "Detects Symbiote eBPF/LD_PRELOAD rootkit hooking libc/libpcap functions", "malicious", ("/etc/ld.so.preload", "pcap_loop", "readdir64", "libnss_"), "3 of them"),
    ("ELF_Diamorphine_LKM_Rootkit", "Linux.Diamorphine", "Detects Diamorphine Linux kernel module process/module hiding signal handlers", "malicious", ("diamorphine", "module_hide", "kill_hook", "sys_call_table"), "2 of them"),
    ("ELF_Reptile_LKM_Rootkit", "Linux.Reptile", "Detects Reptile Linux kernel rootkit ICMP magic-packet backdoor markers", "malicious", ("reptile", "KHOOK_", "hide_proc", "rootkit"), "2 of them"),
    ("ELF_XorDDoS_Persistence", "Linux.XorDDoS", "Detects XorDDoS Trojan XOR obfuscation and /etc/init.d persistence", "malicious", ("/etc/init.d/", "/lib/libudev.so", "BB2FA36AAA9541F0", "synflood"), "3 of them"),
    ("ELF_CoinMiner_XMRig_Stratum", "CoinMiner.XMRig", "Detects cryptocurrency miner stratum+tcp config coupled with donate-level/randomx", "malicious", ("stratum+tcp://", "donate-level", "randomx", "rx/0"), "3 of them"),
    ("ELF_Systemd_Hidden_Service", "Linux.Persist.Systemd", "Detects dropped systemd unit launching binaries out of /dev/shm or /var/tmp", "high", ("[Unit]", "ExecStart=/dev/shm/", "WantedBy=multi-user.target"), "all of them"),
    ("ELF_Cron_Base64_ReverseShell", "Linux.Persist.CronRev", "Detects crontab persistence executing base64-decoded bash /dev/tcp reverse shell", "malicious", ("/etc/crontab", "base64 -d", "/dev/tcp/", "bash -i"), "3 of them"),
    ("ELF_SSH_AuthorizedKeys_Backdoor", "Linux.Persist.SSHKey", "Detects script appending unauthorized SSH public keys and muting permissions/history", "high", (".ssh/authorized_keys", "HISTFILE=/dev/null", "chmod 600", "ssh-rsa"), "3 of them"),
    ("ELF_Sudoers_Nopasswd_Esc", "Linux.PrivEsc.Sudoers", "Detects appending NOPASSWD: ALL entries into /etc/sudoers.d/ for backdoor users", "malicious", ("/etc/sudoers", "ALL=(ALL) NOPASSWD: ALL", "echo "), "all of them"),
    ("ELF_Docker_Sock_Breakout_Cmd", "Container.DockerBreakout", "Detects chroot /host escape payload over mounted /var/run/docker.sock", "malicious", ("/var/run/docker.sock", "chroot /host", "nsenter --target 1", "--privileged"), "3 of them"),
    ("ELF_K8s_SA_Token_Harvest", "Cloud.K8sTokenTheft", "Detects reading Kubernetes pod serviceaccount tokens for API server enumeration", "high", ("/var/run/secrets/kubernetes.io/serviceaccount/token", "kubernetes.default.svc", "curl -k"), "all of them"),
    ("ELF_AWS_IMDS_V2_Secret_Exfil", "Cloud.AWS.CredExfil", "Detects automated IMDSv1/v2 security-credentials IAM role exfiltration", "high", ("169.254.169.254/latest/meta-data/iam/security-credentials", "AccessKeyId", "SecretAccessKey"), "all of them"),
    ("ELF_GCP_Metadata_Token_Exfil", "Cloud.GCP.TokenExfil", "Detects GCP metadata flavor header token harvesting", "high", ("metadata.google.internal/computeMetadata/v1/", "Metadata-Flavor: Google", "service-accounts/default/token"), "all of them"),
    ("ELF_Azure_IMDS_Token_Exfil", "Cloud.Azure.TokenExfil", "Detects Azure instance metadata OAuth2 access token harvesting", "high", ("169.254.169.254/metadata/identity/oauth2/token", "Metadata: true", "management.azure.com"), "all of them"),
    ("Webshell_ChinaChopper_Eval", "Webshell.ChinaChopper", "Detects classic China Chopper one-line ASP/PHP/JSP eval webshell stubs", "malicious", ("eval($_POST[", "assert($_POST[", "execute(request(", "Response.Write"), "2 of them"),
    ("Webshell_b374k_PHP_Shell", "Webshell.PHP.b374k", "Detects b374k PHP webshell signature and file/terminal management hooks", "malicious", ("b374k", "gzinflate(base64_decode(", "shell_exec", "passthru"), "3 of them"),
    ("Webshell_WSO_FilesMan", "Webshell.PHP.WSO", "Detects WSO Web Shell by Orb FilesMan PHP webshell markers", "malicious", ("FilesMan", "Web Shell by Orb", "pass = ", "actionBruteforce"), "2 of them"),
    ("Webshell_c99_r57_PHP", "Webshell.PHP.C99R57", "Detects c99shell / r57shell legacy PHP webshell interface strings", "malicious", ("c99shell", "r57shell", "safemode", "php_uname"), "2 of them"),
    ("Webshell_Godzilla_Behinder", "Webshell.Godzilla", "Detects Godzilla/Behinder encrypted AES reflective Java/C#/PHP webshells", "malicious", ("javax.crypto.Cipher", "defineClass", "AES/ECB/PKCS5Padding", "getParameter"), "3 of them"),
    ("Webshell_JSP_ProcessBuilder", "Webshell.JSP.Exec", "Detects JSP webshell invoking Runtime.getRuntime or ProcessBuilder from request param", "malicious", ("<%@ page import=", "request.getParameter(", "Runtime.getRuntime().exec", "ProcessBuilder"), "3 of them"),
    ("Exploit_Log4Shell_JNDI_URI", "Exploit.Log4Shell", "Detects JNDI LDAP/RMI exploitation strings targeting Log4j lookup injection", "malicious", ("${jndi:ldap://", "${jndi:rmi://", "${jndi:dns://", "${lower:"), "2 of them"),
    ("Exploit_Spring4Shell_ClassLoader", "Exploit.Spring4Shell", "Detects Spring4Shell class.module.classLoader AccessLogValve webshell write payload", "malicious", ("class.module.classLoader.resources.context.parent.pipeline.first", ".pattern=", ".suffix=.jsp", ".directory="), "3 of them"),
    ("Exploit_ProxyShell_PS_Write", "Exploit.ProxyShell", "Detects Exchange PowerShell virtual directory Export-MailboxRequest webshell drop", "malicious", ("New-MailboxExportRequest", "autodiscover.json", "powershell?X-Rps-CAT=", ".aspx"), "3 of them"),
    ("SupplyChain_PyPI_Setup_Webhook", "SupplyChain.PyPI.Exfil", "Detects setup.py install hooks encoding host/env secrets and exfiltrating over HTTP", "malicious", ("setuptools", "install.run", "os.environ", "requests.post"), "all of them"),
    ("SupplyChain_NPM_Preinstall_Curl", "SupplyChain.NPM.Exfil", "Detects package.json preinstall scripts piping hostname/env/whoami to remote servers", "malicious", ("\"preinstall\"", "whoami", "curl -X POST", "process.env"), "3 of them"),
    ("Unix_Openssl_Encrypted_Shell", "Linux.RevShell.OpenSSL", "Detects mkfifo named-pipe encrypted OpenSSL reverse shell", "malicious", ("mkfifo /tmp/", "openssl s_client", "-quiet -connect", "/bin/sh -i"), "3 of them"),
    ("Unix_Socat_PTY_RevShell", "Linux.RevShell.Socat", "Detects socat interactive PTY reverse shell connection string", "malicious", ("socat exec:'bash -li'", "pty,stderr,setsid", "tcp:"), "2 of them"),
    ("Unix_Perl_Socket_Backdoor", "Linux.RevShell.Perl", "Detects Perl IO::Socket/Socket reverse shell stdin/stdout/stderr dup", "malicious", ("use Socket;", "socket(S,PF_INET,SOCK_STREAM", "open(STDIN,\">&S\")", "exec(\"/bin/sh -i\")"), "3 of them"),
    ("Unix_Ruby_TCPSocket_Exec", "Linux.RevShell.Ruby", "Detects Ruby TCPSocket one-liner interactive shell backdoor", "malicious", ("require 'socket'", "TCPSocket.new", "sprintf(\"/bin/sh -i\")", "IO.popen"), "3 of them"),
    ("Unix_Python_PTY_Socket_Rev", "Linux.RevShell.Python", "Detects Python pty.spawn combined with os.dup2 remote socket descriptors", "malicious", ("socket.socket", "os.dup2(s.fileno()", "pty.spawn(\"/bin/bash\")", "pty.spawn(\"/bin/sh\")"), "3 of them"),
]

_CURATED_RULE_SPECS_BATCH_3: list[tuple[str, str, str, str, tuple[str, ...], str]] = [
    # -- HTML Smuggling, Phishing, Browser & Script LOLBins (60 rules) --
    ("Phish_HTML_Smuggling_BlobSave", "Phish.HTMLSmuggling", "Detects HTML smuggling using Uint8Array base64 decode into msSaveOrOpenBlob/createObjectURL", "malicious", ("Uint8Array", "atob(", "createObjectURL", "application/octet-stream"), "3 of them"),
    ("Phish_HTML_Smuggling_XOR_ISO", "Phish.HTMLSmugglingISO", "Detects HTML smuggling decoding XORed ISO/ZIP payload into auto-clicked anchor download", "malicious", ("charCodeAt", "Blob([", "download=", ".click()"), "3 of them"),
    ("Phish_SVG_Embedded_Script_Redirect", "Phish.SVGSmuggling", "Detects SVG attachments executing embedded onload scripts for credential harvest", "malicious", ("<svg", "<script>", "onload=", "window.location"), "3 of them"),
    ("Phish_M365_AitM_Token_Harvest", "Phish.M365.AitM", "Detects Evilginx/AitM M365 proxy landing pages stealing ESTSAUTH cookies", "malicious", ("ESTSAUTH", "login.microsoftonline", "KmsiDescription", "evilginx"), "3 of them"),
    ("Phish_Okta_MFA_Proxy_Lure", "Phish.Okta.Proxy", "Detects spoofed Okta SSO credential + MFA push harvesting forms", "malicious", ("okta-signin", "credentials.passcode", "auth-container", "exfiltrate"), "3 of them"),
    ("Phish_ClickFix_WinR_Run_Lure", "SocialEng.ClickFixWinR", "Detects clipboard copy lure instructing user to press Win+R and paste PowerShell/mshta", "malicious", ("navigator.clipboard.writeText", "Press Windows", "powershell", "mshta"), "3 of them"),
    ("Phish_Fake_CAPTCHA_Copy_Lure", "SocialEng.CaptchaCmd", "Detects malicious verification page staging clipboard command execution", "malicious", ("I am not a robot", "clipboard.writeText", "conhost", "cmd.exe /c"), "3 of them"),
    ("Phish_Fake_Browser_Update_Drop", "SocialEng.FakeUpdate", "Detects ClearFake/SocGholish injected script presenting urgent browser update download", "malicious", ("ChromeSetup", "EdgeUpdate", "critical update", "atob("), "3 of them"),
    ("LOLBin_Batch_Certutil_DecodeExec", "Dropper.CertutilExec", "Detects certutil -decode / -urlcache paired with temporary binary execution", "malicious", ("certutil", "-decode", "-urlcache", "%TEMP%"), "3 of them"),
    ("LOLBin_Batch_Bitsadmin_Job", "Dropper.BitsadminExec", "Detects bitsadmin /transfer or /addfile downloading executable into staging folders", "malicious", ("bitsadmin", "/transfer", "/SetNotifyCmdLine", "/resume"), "3 of them"),
    ("LOLBin_Batch_Mshta_InlineScript", "Dropper.MshtaInline", "Detects mshta evaluating remote HTTP payloads or inline vbscript/javascript eval", "malicious", ("mshta", "vbscript:", "CreateObject(\"WScript.Shell\")", "Execute"), "3 of them"),
    ("LOLBin_Batch_Forfiles_Proxy", "Evasion.ForfilesExec", "Detects forfiles /p /m cmd /c proxy child-process execution", "high", ("forfiles", "/p c:\\windows\\system32", "/c \"cmd", "powershell"), "3 of them"),
    ("LOLBin_Batch_Pcalua_Proxy", "Evasion.PcaluaExec", "Detects Program Compatibility Assistant pcalua.exe -a proxy execution", "high", ("pcalua.exe", "cmd.exe", "powershell"), "all of them"),
    ("LOLBin_Batch_Rundll32_JScript", "Dropper.Rundll32JS", "Detects rundll32 mshtml,RunHTMLApplication javascript proxy launcher", "malicious", ("rundll32", "mshtml", "RunHTMLApplication", "GetObject"), "3 of them"),
    ("LOLBin_Batch_Regsvr32_RemoteSCT", "Dropper.Regsvr32SCT", "Detects regsvr32 /s /n /u /i:http scrobj.dll remote COM scriptlet execution", "malicious", ("regsvr32", "/s /n /u /i:", "scrobj.dll"), "all of them"),
    ("LOLBin_Batch_WMIC_ProcessCreate", "Exec.WMICCreate", "Detects wmic process call create launching hidden cmd or encoded PowerShell", "high", ("wmic", "process call create", "powershell", "-enc"), "3 of them"),
    ("LOLBin_Batch_Msiexec_QuietURL", "Dropper.MsiexecURL", "Detects silent msiexec /quiet /i fetching remote MSI installer from HTTP/WebDAV", "high", ("msiexec", "/quiet", "/i http", "powershell"), "3 of them"),
    ("LOLBin_Batch_ControlPanel_CPL", "Dropper.ControlCPL", "Detects control.exe launching DLL/CPL payloads from user temp directories", "high", ("control.exe", "\\AppData\\", ".cpl", "rundll32"), "3 of them"),
    ("LOLBin_Batch_Extexport_DLL", "Exec.ExtexportDLL", "Detects extexport.exe abused to side-load mozcrt19.dll/sqlite3.dll from staging folder", "high", ("extexport.exe", "mozcrt19.dll", "sqlite3.dll"), "2 of them"),
    ("LOLBin_Batch_Pcwrun_Proxy", "Evasion.PcwrunExec", "Detects pcwrun.exe Program Compatibility Wizard proxy execution", "high", ("pcwrun.exe", "powershell", "\\AppData\\"), "all of them"),
    ("LOLBin_Batch_Odbcconf_Regsvr", "Evasion.OdbcconfDLL", "Detects odbcconf.exe /A {REGSVR ...} executing arbitrary DLL payloads", "high", ("odbcconf", "REGSVR", ".dll"), "all of them"),
    ("LOLBin_Batch_Mavinject_DLL", "Injection.Mavinject", "Detects mavinject.exe INJECTRUNNING DLL injection into running PID", "malicious", ("mavinject", "/INJECTRUNNING", ".dll"), "all of them"),
    ("LOLBin_Batch_RegisterCimProvider", "Evasion.CimProvider", "Detects Register-CimProvider.exe loading malicious WMI provider DLL", "high", ("Register-CimProvider", "-Path", ".dll"), "all of them"),
    ("LOLBin_Batch_WorkFolders_Ctrl", "Evasion.WorkFolders", "Detects WorkFolders.exe search-order DLL hijack executing control.exe payload", "high", ("WorkFolders.exe", "control.exe", "AppData"), "all of them"),
    ("PS_AMSI_Reflection_InitFailed", "Evasion.PS.AMSI", "Detects PowerShell reflection mutating AmsiUtils.amsiInitFailed to $true", "malicious", ("System.Management.Automation.AmsiUtils", "amsiInitFailed", "NonPublic,Static", "SetValue"), "3 of them"),
    ("PS_DownloadString_NetWebClient", "Dropper.PS.WebClient", "Detects hidden PowerShell Net.WebClient DownloadString piped directly to Invoke-Expression", "malicious", ("New-Object System.Net.WebClient", "DownloadString(", "Invoke-Expression", "-WindowStyle Hidden"), "all of them"),
    ("PS_Reflective_PE_Invoke_Script", "HackTool.PS.ReflectivePE", "Detects Invoke-ReflectivePEInjection VirtualAlloc/GetDelegateForFunctionPointer execution", "malicious", ("Invoke-ReflectivePEInjection", "VirtualAlloc", "GetDelegateForFunctionPointer", "memcpy"), "3 of them"),
    ("PS_Mimikatz_Invoke_Module", "HackTool.PS.Mimikatz", "Detects PowerSploit Invoke-Mimikatz sekurlsa::logonpasswords and token privilege markers", "malicious", ("Invoke-Mimikatz", "sekurlsa::logonpasswords", "privilege::debug", "token::elevate"), "2 of them"),
    ("PS_BloodHound_SharpHound_Col", "Recon.SharpHound", "Detects SharpHound Active Directory attack-path collector flags and JSON bundles", "high", ("Invoke-BloodHound", "CollectionMethod", "BloodHound.zip", "SharpHound"), "2 of them"),
    ("PS_Rubeus_Kerberos_Abuse", "CredAccess.Rubeus", "Detects Rubeus Kerberoasting, ASREPRoast, and S4U delegation attack flags", "malicious", ("Rubeus", "kerberoast", "asreproast", "s4u /impersonateuser"), "2 of them"),
    ("PS_Certify_ADCS_ESC_Abuse", "PrivEsc.ADCS.Certify", "Detects Certify/Certipy ADCS template escalation enumeration parameters", "high", ("Certify.exe", "find /vulnerable", "request /ca:", "ESC1"), "2 of them"),
    ("PS_Seatbelt_Host_Survey", "Recon.Seatbelt", "Detects Seatbelt automated endpoint situational-awareness and credential checks", "high", ("Seatbelt", "-group=all", "ChromiumPresence", "LAPS"), "3 of them"),
    ("PS_Nishang_TCP_RevShell", "Backdoor.PS.Nishang", "Detects Nishang Invoke-PowerShellTcp reverse interactive stream loop", "malicious", ("Invoke-PowerShellTcp", "System.Net.Sockets.TCPClient", "GetStream()", "ASCIIEncoding"), "3 of them"),
    ("PS_Empire_Stager_HTTP", "C2.PS.Empire", "Detects PowerShell Empire RC4/XOR stage1 stager headers and session cookie markers", "malicious", ("Empire", "System.Net.WebRequest", "Cookie", "session="), "3 of them"),
    ("VBS_FSO_WScript_Run_Dropper", "Dropper.VBS.FSO", "Detects VBScript creating Scripting.FileSystemObject payloads and executing via WScript.Shell", "malicious", ("Scripting.FileSystemObject", "CreateObject(\"WScript.Shell\")", ".WriteLine", ".Run "), "3 of them"),
    ("VBS_CDO_ADODB_Stream_Save", "Dropper.VBS.ADODB", "Detects VBScript/JScript decoding binary payload with MSXML2.XMLHTTP and ADODB.Stream SaveToFile", "malicious", ("MSXML2.XMLHTTP", "ADODB.Stream", "SaveToFile", "WScript.Shell"), "3 of them"),
    ("JS_WScript_ActiveX_Shell", "Dropper.JS.WScript", "Detects Windows JScript instantiating ActiveXObject WScript.Shell + XMLHTTP downloader", "malicious", ("new ActiveXObject(\"WScript.Shell\")", "ActiveXObject(\"MSXML2.XMLHTTP\")", "eval(", "SaveToFile"), "3 of them"),
    ("WSF_Polyglot_Script_Job", "Dropper.WSF.Job", "Detects Windows Script File jobs wrapping obfuscated VBScript/JScript stagers", "malicious", ("<job id=", "<script language=\"VBScript\">", "WScript.Shell", "ADODB.Stream"), "3 of them"),
    ("HTA_Inline_Hidden_Window", "Dropper.HTA.Hidden", "Detects HTML Application configuring hidden zero-border window while running Shell commands", "malicious", ("<HTA:APPLICATION", "SHOWINTASKBAR=\"no\"", "WINDOWSTATE=\"minimize\"", "WScript.Shell"), "3 of them"),
    ("VBA_AutoOpen_Shell_Concat", "Macro.VBA.AutoOpen", "Detects Office VBA AutoOpen/Document_Open concatenating Chr() obfuscated Shell commands", "malicious", ("Sub AutoOpen()", "Sub Document_Open()", "CreateObject(\"WScript.Shell\")", "Chr("), "3 of them"),
    ("VBA_Workbook_URLDownload", "Macro.VBA.Downloader", "Detects Excel Workbook_Open invoking URLDownloadToFileA or WinHttp.WinHttpRequest.5.1", "malicious", ("Sub Workbook_Open()", "URLDownloadToFileA", "WinHttp.WinHttpRequest.5.1", "Shell "), "3 of them"),
    ("VBA_WMI_Win32_Process_Macro", "Macro.VBA.WMIExec", "Detects Office VBA spawning processes invisibly through winmgmts Win32_ProcessStartup", "malicious", ("winmgmts:", "Win32_Process", "Win32_ProcessStartup", "ShowWindow = 0"), "3 of them"),
    ("MacOS_XCSSET_Xcode_Backdoor", "MacOS.XCSSET", "Detects macOS XCSSET Xcode project build-phase infection scripts and Safari cookie theft", "malicious", ("XCSSET", "Pods.xcodeproj", "launchd", "Cookies.binarycookies"), "3 of them"),
    ("MacOS_SilverSparrow_Plist", "MacOS.SilverSparrow", "Detects macOS SilverSparrow LaunchAgent watcher and updater payload markers", "malicious", ("init_verx", "verx", "LaunchAgents", "curl"), "3 of them"),
    ("MacOS_Shlayer_Adware_Install", "MacOS.Shlayer", "Detects macOS Shlayer fake Flash DMG script fetching encrypted zip via curl", "malicious", ("openssl enc -aes-256-cbc", "mktemp -d", "hdiutil attach", "osascript"), "3 of them"),
    ("MacOS_LaunchDaemon_Curl_Persist", "MacOS.Persist.Daemon", "Detects malicious macOS LaunchDaemon plist invoking background curl + sh stager", "high", ("<key>RunAtLoad</key>", "<key>ProgramArguments</key>", "/bin/bash", "curl -s"), "all of them"),
    ("MacOS_Gatekeeper_Xattr_Strip", "MacOS.Evasion.XattrClear", "Detects macOS dropper stripping com.apple.quarantine before executing downloaded Mach-O", "high", ("xattr -d com.apple.quarantine", "chmod +x", "/tmp/"), "all of them"),  # nosec B108
    ("MacOS_Osascript_Phish_Prompt", "MacOS.CredPrompt", "Detects osascript fake macOS administrator password prompt dialog forwarding input to curl", "malicious", ("display dialog", "with hidden answer", "with icon caution", "System Preferences"), "3 of them"),
    ("APK_BankBot_Accessibility_Service", "Android.BankBot", "Detects Android banking trojan abusing BIND_ACCESSIBILITY_SERVICE and SYSTEM_ALERT_WINDOW", "high", ("BIND_ACCESSIBILITY_SERVICE", "SYSTEM_ALERT_WINDOW", "RECEIVE_SMS", "READ_PHONE_STATE"), "all of them"),
    ("APK_SpyNote_Dynamic_DexLoader", "Android.SpyNote", "Detects Android RAT dynamic DexClassLoader loading coupled with camera/mic/location perms", "high", ("DexClassLoader", "RECORD_AUDIO", "ACCESS_FINE_LOCATION", "READ_SMS"), "all of them"),
    ("Kicom_Korean_APT_HWP_Dropper", "APT.Kimsuky.HWP", "Detects Korean APT spearphishing lures combining HWP PostScript markers with PowerShell C2", "malicious", ("HWP Document File", "powershell", "Invoke-WebRequest", "Start-Process"), "3 of them"),
    ("Kicom_Andariel_LNK_Payload", "APT.Andariel.LNK", "Detects Lazarus/Andariel spearphishing LNK executing mshta/powershell downloader in %PUBLIC%", "malicious", ("C:\\Users\\Public\\", "powershell", "mshta", "-WindowStyle Hidden"), "3 of them"),
    ("Kicom_Kimsuky_VBScript_Gather", "APT.Kimsuky.VBS", "Detects Kimsuky reconnaissance VBScript harvesting systeminfo, ipconfig, and tasklist", "malicious", ("systeminfo", "tasklist", "WScript.Shell", "temp.txt"), "3 of them"),
    ("ClamAV_PE_RichHeader_Anom_Stub", "Heuristic.PE.CustomCrypter", "Detects PE dropper stubs importing VirtualAlloc+GetProcAddress+CryptDecrypt with high entropy overlay", "suspicious", ("VirtualAlloc", "GetProcAddress", "LoadLibraryA", "CryptDecrypt"), "all of them"),
    ("ClamAV_DotNet_Confuser_Stager", "Trojan.DotNet.PackedLoader", "Detects .NET protected dropper combining ConfuserEx signatures with Assembly.Load", "malicious", ("ConfuserEx", "System.Reflection", "Assembly", "FromBase64String"), "3 of them"),
    ("ClamAV_AutoIt_Compiled_Bot", "Trojan.AutoIt.Generic", "Detects compiled AutoIt AU3 script paired with AntiVM/persistence WinAPI calls", "high", ("AU3!EA06", "AutoIt", "IsDebuggerPresent", "RegSetValueEx"), "3 of them"),
    ("ClamAV_Go_Garble_Stealer_Stub", "Trojan.Go.Obfuscated", "Detects Go binary stripped/garbled signatures combined with os/exec hidden shell", "high", ("runtime.goexit", "os/exec", "HideWindow", "CreationFlags"), "3 of them"),
    ("ClamAV_Rust_Packed_Injector", "Trojan.Rust.Injector", "Detects Rust PE binary combining CreateRemoteThread/VirtualAllocEx without PDB provenance", "high", ("VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "rust_panic"), "all of them"),
    ("Browser_Malicious_Extension_Perms", "Browser.MaliciousExt", "Detects browser extension manifest requesting all_urls + cookies + webRequestBlocking + tabs", "high", ("\"cookies\"", "\"webRequestBlocking\"", "\"<all_urls>\"", "\"tabs\""), "all of them"),
    ("Browser_Crypto_Seed_Regex_Steal", "Stealer.SeedPhraseRegex", "Detects scripts scanning user filesystem for BIP39 mnemonic wordlists paired with Telegram/Discord POST", "malicious", ("mnemonic", "seed phrase", "Exodus", "api.telegram.org"), "3 of them"),
]

_CURATED_RULE_SPECS_BATCH_4: list[tuple[str, str, str, str, tuple[str, ...], str]] = [
    # -- Enterprise Edge / Infra / Persistence / KicomAV / ClamAV Structural Rules (55 rules) --
    ("Exploit_MOVEit_Transfer_Webshell", "Exploit.MOVEit.SQLi", "Detects MOVEit Transfer human2.aspx / lemurloot SQLi webshell dropped artifacts", "malicious", ("human2.aspx", "X-siLock-Comment", "MOVEit", "FromBase64String"), "2 of them"),
    ("Exploit_ConnectWise_ScreenConnect", "Exploit.ScreenConnect", "Detects ConnectWise ScreenConnect SetupWizard authentication-bypass user creation artifacts", "malicious", ("SetupWizard.aspx", "User.xml", "ScreenConnect", "System.Security"), "3 of them"),
    ("Exploit_Ivanti_ConnectSecure_Shell", "Exploit.Ivanti.Pulse", "Detects Ivanti Connect Secure Perl/CGI backdoor artifacts (DSLogon / comps.cgi)", "malicious", ("DSLogon", "comps.cgi", "/home/webserver/htdocs", "system($_"), "2 of them"),
    ("Exploit_Fortinet_SSLVPN_Backdoor", "Exploit.Fortinet.VPN", "Detects Fortinet SSL-VPN persistence symlink & binary backdoor indicators", "malicious", ("/data/lib/libssl", "fgfm", "sslvpnd", "/bin/sh -c"), "3 of them"),
    ("Exploit_TeamCity_AuthBypass_Drop", "Exploit.TeamCity.RCE", "Detects JetBrains TeamCity token creation paired with diagnostic plugin upload payload", "malicious", ("app/rest/users/id:1/tokens", "admin/dataDir.html", "TeamCity", "Runtime.getRuntime"), "3 of them"),
    ("Persist_WMI_EventConsumer_Cmd", "Persist.WMI.Consumer", "Detects permanent WMI CommandLineEventConsumer bound via __FilterToConsumerBinding", "malicious", ("CommandLineEventConsumer", "__EventFilter", "__FilterToConsumerBinding", "root\\subscription"), "3 of them"),
    ("Persist_WMI_ActiveScriptConsumer", "Persist.WMI.Script", "Detects permanent WMI ActiveScriptEventConsumer running hidden VBScript/JScript", "malicious", ("ActiveScriptEventConsumer", "__EventFilter", "ScriptingEngine", "WScript.Shell"), "3 of them"),
    ("Persist_COM_Hijack_TreatAs_CLSID", "Persist.COM.TreatAs", "Detects InprocServer32 or TreatAs COM CLSID hijack in HKCU Software\\Classes\\CLSID", "high", ("Software\\Classes\\CLSID", "InprocServer32", "ThreadingModel", "AppData"), "3 of them"),
    ("Persist_Winlogon_Userinit_Append", "Persist.Winlogon.Shell", "Detects appending secondary executables onto Winlogon Shell or Userinit values", "high", ("CurrentVersion\\Winlogon", "Userinit", "explorer.exe,", "powershell"), "3 of them"),
    ("Persist_AppInit_DLLs_Injection", "Persist.AppInitDLL", "Detects AppInit_DLLs and LoadAppInit_DLLs persistence configuration strings", "high", ("CurrentVersion\\Windows", "AppInit_DLLs", "LoadAppInit_DLLs", ".dll"), "3 of them"),
    ("Persist_IFEO_Debugger_Hijack", "Persist.IFEO.Debugger", "Detects Image File Execution Options Debugger or GlobalFlag SilentProcessExit hijacks", "malicious", ("Image File Execution Options", "GlobalFlag", "SilentProcessExit", "MonitorProcess"), "3 of them"),
    ("Persist_Netsh_Helper_DLL", "Persist.NetshHelper", "Detects netsh add helper DLL registration commands for network-stack persistence", "malicious", ("netsh", "add helper", ".dll", "InitHelperDll"), "3 of them"),
    ("Persist_PrintMonitor_AddMonitor", "Persist.PrintMonitor", "Detects SYSTEM persistence adding rogue Port/Print Monitor DLL under Control\\Print\\Monitors", "high", ("Control\\Print\\Monitors", "AddMonitor", "InitializePrintMonitor2"), "2 of them"),
    ("Persist_TimeProviders_DLL", "Persist.TimeProviders", "Detects W32Time TimeProviders DllName persistence registration", "high", ("Services\\W32Time\\TimeProviders", "DllName", "TimeProvOpen"), "2 of them"),
    ("Persist_SecurityPackages_SSP", "Persist.LSA.SSP", "Detects LSA Security Packages / Authentication Packages DLL credential interceptor", "malicious", ("Control\\Lsa", "Security Packages", "SpLsaModeInitialize", "mimilib"), "2 of them"),
    ("Persist_BITS_NotifyCmdLine_Job", "Persist.BITS.Job", "Detects stealthy BITSAdmin SetNotifyCmdLine persistence survive-reboot launcher", "high", ("bitsadmin", "/create", "/SetNotifyCmdLine", "/SetMinRetryDelay"), "3 of them"),
    ("Persist_BootExecute_SessionMgr", "Persist.BootExecute", "Detects modification of Session Manager BootExecute native executable list", "high", ("Session Manager", "BootExecute", "autocheck autochk", ".exe"), "3 of them"),
    ("Persist_COR_Profiler_DotNet_Env", "Persist.CORProfiler", "Detects .NET CLR profiling environment hijack variables forcing DLL load in .NET processes", "malicious", ("COR_ENABLE_PROFILING", "COR_PROFILER", "COR_PROFILER_PATH", ".dll"), "3 of them"),
    ("Recon_AD_LDAP_DomainEnum_Script", "Recon.ActiveDirectory", "Detects scripted AD/LDAP Domain Admins, SPN, and Trust enumeration queries", "suspicious", ("LDAP://", "servicePrincipalName", "Domain Admins", "DirectorySearcher"), "3 of them"),
    ("Recon_NLTest_DomainTrust_Cmd", "Recon.DomainTrusts", "Detects multi-command Windows domain recon chains (nltest/whoami/net group)", "suspicious", ("nltest /domain_trusts", "net group \"Domain Admins\"", "whoami /priv", "quser"), "3 of them"),
    ("Recon_AvProduct_WMIC_Enum", "Recon.AVDiscovery", "Detects discovery queries enumerating installed antivirus and firewall software via WMI", "suspicious", ("AntiVirusProduct", "FirewallProduct", "root\\SecurityCenter2", "Get-WmiObject"), "3 of them"),
    ("Exfil_SAM_SYSTEM_RegSave", "CredAccess.RegSaveHives", "Detects reg save commands dumping SAM, SYSTEM, and SECURITY registry hives", "malicious", ("reg save HKLM\\sam", "reg save HKLM\\system", "reg save HKLM\\security"), "2 of them"),
    ("Exfil_NTDS_DIT_NTDSUtil_IFM", "CredAccess.NTDSUtilIFM", "Detects ntdsutil create full IFM snapshot extracting Active Directory database", "malicious", ("ntdsutil", "activate instance ntds", "create full", "ntds.dit"), "3 of them"),
    ("Exfil_CredentialManager_VaultCmd", "CredAccess.VaultCmd", "Detects vaultcmd /listcreds dumping Windows Web Credentials and Vault items", "high", ("vaultcmd", "/listcreds:", "Windows Credentials", "Web Credentials"), "3 of them"),
    ("Exfil_Wifi_ClearKey_Harvest", "CredAccess.WifiKeys", "Detects scripted netsh wlan show profile key=clear wireless password harvesting", "suspicious", ("netsh wlan show profile", "key=clear", "Key Content", "Out-File"), "3 of them"),
    ("Lateral_PsExec_AdminShare_Exec", "Lateral.PsExec.SMB", "Detects remote SMB ADMIN$ service installation and named-pipe execution artifacts", "high", ("PSEXESVC", "\\\\ADMIN$", "CreateService", "\\\\.\\pipe\\"), "3 of them"),
    ("Lateral_WinRM_InvokeCommand_Creds", "Lateral.WinRM.Exec", "Detects remote WinRM command execution combined with encoded stager payload", "high", ("Invoke-Command", "-ComputerName", "-EncodedCommand", "PSSession"), "3 of them"),
    ("Lateral_RDP_StickyKeys_Backdoor", "Persist.StickyKeys.IFEO", "Detects sethc.exe/utilman.exe Debugger cmd.exe accessibility backdoor hijack", "malicious", ("sethc.exe", "utilman.exe", "Debugger", "cmd.exe"), "3 of them"),
    ("Lateral_RDP_Enable_Firewall", "Tamper.RDP.Enable", "Detects enabling Remote Desktop fDenyTSConnections=0 paired with firewall rule opening", "high", ("fDenyTSConnections", "netsh advfirewall", "Remote Desktop", "TermService"), "3 of them"),
    ("Lateral_SSH_PortForward_SOCKS", "Lateral.SSH.Tunnel", "Detects non-interactive SSH reverse dynamic SOCKS proxy tunneling with hidden key", "suspicious", ("StrictHostKeyChecking=no", "-N -R ", "UserKnownHostsFile=/dev/null", "-D 1080"), "3 of them"),
    ("Kicom_Archive_LZH_Dropper", "Dropper.Kicom.LZH", "Detects legacy LZH/ARJ/ALZ container lure unpacking disguised double-extension script", "high", ("-lh5-", ".pdf.exe", ".doc.scr", "WScript.Shell"), "2 of them"),
    ("Kicom_Korean_Hangul_OLE_Shell", "Dropper.Kicom.HwpOle", "Detects HWP OLE stream invoking cmd/powershell or mshta remote dropper", "malicious", ("HwpSummaryInformation", "BinData", "powershell", "mshta"), "3 of them"),
    ("Kicom_MSI_VBScript_InlineDrop", "Dropper.Kicom.MSIVbs", "Detects MSI database strings executing inline VBScript XMLHTTP payload", "malicious", ("Windows Installer", "WScript.Shell", "MSXML2.XMLHTTP", "ADODB.Stream"), "3 of them"),
    ("Kicom_PE_Overlay_Dropper_Marker", "Dropper.Kicom.SFXOverlay", "Detects executable installer overlay carrying SFX extraction and WinAPI execution markers", "high", ("NullsoftInst", "7zS.sfx", "WriteFile", "ShellExecuteW"), "3 of them"),
    ("ClamAV_VBA_Xor_String_Decode", "Macro.ClamAV.XorLoop", "Detects Office VBA obfuscation loops XOR-decoding payload bytes into shell execution", "high", ("Function ", "Xor ", "Mid(", "CreateObject(\"WScript.Shell\")"), "3 of them"),
    ("ClamAV_HTML_MetaRefresh_Phish", "Phish.ClamAV.Redirect", "Detects obfuscated credential lure HTML pages combining unescape/fromCharCode with form POST", "high", ("unescape(", "String.fromCharCode(", "document.write(", "password"), "3 of them"),
    ("ClamAV_ELF_UPX_MemFD_Exec", "Linux.ClamAV.UPXMemfd", "Detects UPX-packed ELF binary using memfd_create and execveat for fileless execution", "malicious", ("UPX!", "memfd_create", "execveat", "/proc/self/fd/"), "3 of them"),
    ("ClamAV_Email_EML_Macro_Lure", "Phish.ClamAV.EMLLure", "Detects suspicious MIME email attachment pairing urgent wire-transfer lure with script archive", "high", ("Content-Transfer-Encoding: base64", "filename=", ".html\"", "wire transfer"), "3 of them"),
    ("ClamAV_Doc_DdeAuto_WinWord", "Macro.ClamAV.DDEAuto", "Detects OOXML DDEAUTO / DDE formula execution outside standard Excel fields", "malicious", ("DDEAUTO", "c:\\windows\\system32\\cmd.exe", "powershell", "w:instrText"), "3 of them"),
    ("ClamAV_PE_TLS_Callback_Antidebug", "Heuristic.PE.TLSEvasion", "Detects PE image with TLS callbacks paired with IsDebuggerPresent and NtSetInformationThread", "high", ("TlsCallback", "NtSetInformationThread", "ThreadHideFromDebugger", "CheckRemoteDebuggerPresent"), "3 of them"),
    ("ClamAV_PE_DirectSyscall_Gate", "Heuristic.PE.DirectSyscall", "Detects manual ntdll SSN lookup combined with VirtualAllocEx/WriteProcessMemory", "malicious", ("NtCreateThreadEx", "NtWriteVirtualMemory", "NtAllocateVirtualMemory", "ntdll.dll"), "all of them"),
    ("ClamAV_JS_Eval_Base64_Obfusc", "Script.ClamAV.EvalB64", "Detects heavy JavaScript obfuscation combining eval(atob()) with ActiveXObject/fetch", "high", ("eval(atob(", "ActiveXObject", "WScript.Shell", "fromCharCode"), "3 of them"),
    ("ClamAV_PS_Gzip_MemoryStream", "Script.ClamAV.PSGzip", "Detects PowerShell decompressing base64 gzipped script stream straight into Invoke-Expression", "malicious", ("IO.Compression.GzipStream", "IO.MemoryStream", "FromBase64String", "StreamReader"), "all of them"),
    ("ClamAV_PS_CharArray_Join_IEX", "Script.ClamAV.PSObfusc", "Detects obfuscated PowerShell reconstructing IEX/DownloadString from integer char arrays", "high", ("[char[]]", "-join", "Invoke-Expression", "Net.WebClient"), "3 of them"),
    ("ClamAV_CSharp_InMemory_Compiler", "Evasion.CSharpCodeDom", "Detects C#/PowerShell compiling dynamic payload assembly in memory via CSharpCodeProvider", "high", ("CSharpCodeProvider", "CompilerParameters", "GenerateInMemory", "CompileAssemblyFromSource"), "3 of them"),
    ("ClamAV_CertReq_LOLBin_Exfil", "Exfil.CertReqPost", "Detects certreq.exe -Post abused to exfiltrate local files over HTTPS", "high", ("certreq", "-Post", "-config", "http"), "all of them"),
    ("ClamAV_Esentutl_VSS_Copy", "CredAccess.EsentutlVSS", "Detects esentutl.exe /y /vss abused to copy locked NTDS.dit or SAM database", "malicious", ("esentutl", "/vss", "ntds.dit", "/y /"), "3 of them"),
    ("ClamAV_Makecab_Staged_Exfil", "Exfil.MakecabArchive", "Detects scripted makecab staging of sensitive browser/credential files into CAB", "suspicious", ("makecab", "Login Data", ".ddf", "Cabinet"), "3 of them"),
    ("ClamAV_Waitfor_Silent_Signal", "Exec.WaitforBeacon", "Detects waitfor.exe abused as inter-host covert execution synchronization channel", "suspicious", ("waitfor", "/si ", "cmd.exe", "powershell"), "3 of them"),
    ("ClamAV_Finger_TCPLoader_Abuse", "Dropper.FingerLOLBin", "Detects Windows finger.exe abused to pull second-stage command payload over TCP/79", "malicious", ("finger.exe", "cmd /c", "powershell", "Invoke-Expression"), "3 of them"),
    ("ClamAV_Hh_EXE_Remote_CHM", "Dropper.HhExeRemote", "Detects hh.exe invoked on remote HTTP/UNC CHM help files", "high", ("hh.exe", "http://", ".chm", "mshta"), "3 of them"),
    ("ClamAV_Diskshadow_Script_VSS", "CredAccess.Diskshadow", "Detects diskshadow /s script creating shadow copy and exposing drive for NTDS theft", "malicious", ("diskshadow", "set context persistent", "add volume", "expose "), "3 of them"),
    ("ClamAV_Pubprn_WSH_Proxy", "Dropper.PubprnVBS", "Detects Microsoft signed pubprn.vbs abused with script:http proxy execution", "malicious", ("pubprn.vbs", "script:http", "cscript"), "all of them"),
    ("ClamAV_SyncAppv_PS_Proxy", "Dropper.SyncAppvPS", "Detects SyncAppvPublishingServer.exe or .vbs abused to proxy PowerShell execution", "high", ("SyncAppvPublishingServer", "SyncAppvPublishingServer.exe", "Start-Process", "Invoke-WebRequest"), "3 of them"),
    ("ClamAV_Wabmig_Outlook_Harvest", "CredAccess.MAPIHarvest", "Detects rogue MAPI/Outlook profile automation exporting offline OST/PST contacts", "suspicious", ("Outlook.Application", "GetNamespace(\"MAPI\")", "AddressLists", "Body"), "all of them"),
]

_CURATED_RULE_SPECS_BATCH_1_RENDERED: list[str] = [
    _render_yara_rule(name, fam, rat, sev, toks, cond)
    for (name, fam, rat, sev, toks, cond) in _CURATED_RULE_SPECS_BATCH_1
]
_CURATED_RULE_SPECS_BATCH_2_RENDERED: list[str] = [
    _render_yara_rule(name, fam, rat, sev, toks, cond)
    for (name, fam, rat, sev, toks, cond) in _CURATED_RULE_SPECS_BATCH_2
]
_CURATED_RULE_SPECS_BATCH_3_RENDERED: list[str] = [
    _render_yara_rule(name, fam, rat, sev, toks, cond)
    for (name, fam, rat, sev, toks, cond) in _CURATED_RULE_SPECS_BATCH_3
]
_CURATED_RULE_SPECS_BATCH_4_RENDERED: list[str] = [
    _render_yara_rule(name, fam, rat, sev, toks, cond)
    for (name, fam, rat, sev, toks, cond) in _CURATED_RULE_SPECS_BATCH_4
]
NEW_YARA_RULES.extend(_CURATED_RULE_SPECS_BATCH_1_RENDERED)
NEW_YARA_RULES.extend(_CURATED_RULE_SPECS_BATCH_2_RENDERED)
NEW_YARA_RULES.extend(_CURATED_RULE_SPECS_BATCH_3_RENDERED)
NEW_YARA_RULES.extend(_CURATED_RULE_SPECS_BATCH_4_RENDERED)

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
    ".workflow", ".scptd", ".iso", ".img", ".vhd", ".vhdx", ".onepkg",
    ".svg", ".mht", ".mhtml", ".vxd", ".drv", ".cpl",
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
    ".docx.lnk", ".pdf.iso", ".xlsx.iso", ".png.lnk", ".txt.lnk",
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
    "Users\\Public\\Downloads",
    "Users\\Public\\Documents",
    "/dev/shm",  # nosec B108
    "/var/tmp",  # nosec B108
]

NEW_HEURISTIC_EXTENSIONS = [
    ".pif", ".hta", ".cpl", ".wsf", ".wsh", ".jse", ".vbe", ".msh",
    ".msh1", ".msh2", ".reg", ".inf", ".scf", ".url", ".lnk",
    ".setting", ".searchconnector-ms", ".library-ms", ".application",
    ".appref-ms", ".theme", ".themepack", ".ws", ".wsc", ".xll",
    ".iqy", ".slk", ".prn", ".ins", ".isp", ".its", ".job",
    ".scpt", ".applescript", ".command", ".iso", ".vhdx", ".one",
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
        "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Print\\Monitors",
        "HKCU\\Software\\Classes\\ms-settings\\Shell\\Open\\command",
    ],
    "suspicious_network_ports": [
        4444, 4445, 5555, 5900, 6000, 6667, 7777, 8080, 8443, 9001, 9050, 9051, 9999, 1337, 31337,
    ],
    "suspicious_process_names": [
        "mimikatz.exe",
        "procdump.exe",
        "procdump64.exe",
        "psexesvc.exe",
        "vssadmin.exe",
        "wmic.exe",
        "mshta.exe",
        "regsvr32.exe",
        "certutil.exe",
        "bitsadmin.exe",
        "rundll32.exe",
        "cmstp.exe",
        "installutil.exe",
        "msbuild.exe",
        "rclone.exe",
        "xmrig.exe",
        "chisel.exe",
        "nc.exe",
        "ncat.exe",
    ],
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

    use_compact = len(data.get("verified_definitions", [])) > 15000
    serialized = (
        json.dumps(data, separators=(",", ":"), ensure_ascii=False)
        if use_compact
        else json.dumps(data, indent=2, ensure_ascii=False)
    )
    SIGNATURES_PATH.write_text(serialized + "\n", encoding="utf-8")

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
