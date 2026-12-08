---
layout: post
title: "Detection Engineering Friday #2: Catching an LSASS Dump in Splunk"
date: 2026-12-04 00:01:00 +0100
categories: [Detection Engineering & SOC]
tags: [splunk, spl, sysmon, lsass, credential-dumping, mitre-attack, t1003.001, detection-friday]
description: "How attackers dump LSASS to steal credentials, the logs that give them away, and three SPL rules to catch it, plus how to investigate and respond."
---

> Every Friday I pull one detection apart: how the attack works, which logs you need, the SPL to catch it, and what to do when it fires.
{: .prompt-tip }

## TL;DR

- **Attack:** an attacker copies the memory of the LSASS process, then reads passwords and hashes out of it offline.
- **MITRE ATT&CK:** [OS Credential Dumping: LSASS Memory (T1003.001)](https://attack.mitre.org/techniques/T1003/001/)
- **Key log:** Sysmon event 10 (process access) targeting `lsass.exe`, backed by process creation events.
- **Main signal:** a process opening `lsass.exe` with a suspicious access mask, or `rundll32` calling `comsvcs.dll MiniDump`.

## 1. The attack, step by step

### The idea in one sentence

LSASS (`lsass.exe`) is the Windows process that holds credential material in memory: NTLM hashes, Kerberos tickets, and sometimes cleartext passwords. If an attacker already has local admin on a machine, they copy that memory and carry the secrets away to crack or replay them. The copy is quick and the reading happens offline, so your window is the moment they touch the process.

### Step 1. Dump the process memory

A few classic ways, from the most common to the loudest.

```powershell
# comsvcs.dll, living off the land, no tool dropped
rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump <lsass_pid> C:\temp\lsass.dmp full

# ProcDump from Sysinternals (often allowed because it is a Microsoft binary)
procdump.exe -accepteula -ma lsass.exe C:\temp\lsass.dmp
```

Task Manager also works: right-click `lsass.exe`, "Create dump file". Same result, fully graphical.

### Step 2. Read the secrets out of the dump

```
# Mimikatz, offline, on the attacker's own machine
sekurlsa::minidump lsass.dmp
sekurlsa::logonPasswords full
```

Mimikatz can also read LSASS live with `sekurlsa::logonpasswords`, without writing a file. That path skips the dump on disk but still opens the process, so step 1's detection still applies.

### Step 3. Use the credentials

Out of the dump come NTLM hashes for pass-the-hash, Kerberos tickets for pass-the-ticket, and now and then a cleartext password. From there the attacker moves to the next machine, and the one after that.

Common tools: `comsvcs.dll`, `procdump.exe`, `Mimikatz`, `nanodump`, and plenty of EDR-evasion variants.

## 2. Detection

### The logs you need

| Item | Detail |
|---|---|
| Source | Endpoints and servers, mainly **Sysmon** |
| Main event | Sysmon **10** (*ProcessAccess*), with `lsass.exe` as the target |
| Backup events | Sysmon **1** or Security **4688** (process creation), Sysmon **11** (file create) for the dump file |
| Splunk collection | Universal Forwarder + Splunk Add-on for Sysmon |

> This detection leans on Sysmon, not the default Windows audit policy. Without Sysmon event 10 you lose the strongest signal, so confirm your endpoints ship it before you trust the rules below. Your EDR (Trend Micro, Defender) usually has the same telemetry if Sysmon is not in place.
{: .prompt-warning }

### Rule #1: a process opening LSASS with a dumping access mask

```spl
index=sysmon source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=10
    TargetImage="C:\\Windows\\System32\\lsass.exe"
| where GrantedAccess IN ("0x1010","0x1410","0x1438","0x143a","0x1fffff")
| stats count values(GrantedAccess) AS granted_access values(CallTrace) AS call_trace
        BY SourceImage SourceProcessGUID Computer
| sort - count
```

- `TargetImage` is `lsass.exe`, so we only look at who opens the credential process.
- `GrantedAccess` is the key. Dumping needs read rights like `0x1010` and `0x1410` (Mimikatz) or `0x1fffff` (full access, ProcDump). Normal callers ask for far less.
- `CallTrace` tells you whether the access came from a real module or from unbacked memory, which is a strong sign of an injected tool.

### Rule #2: comsvcs.dll MiniDump through rundll32

```spl
index=sysmon source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
    Image="C:\\Windows\\System32\\rundll32.exe"
| where like(CommandLine, "%comsvcs%") AND like(lower(CommandLine), "%minidump%")
| table _time Computer User Image CommandLine ParentImage
```

Nothing legitimate runs `comsvcs.dll MiniDump` by hand, so this one is close to a true positive every time. Watch for the `#24` ordinal too, which calls the same function without the `MiniDump` word.

### Rule #3: ProcDump or a dump file aimed at LSASS

```spl
index=sysmon source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| where like(lower(CommandLine), "%procdump%") AND like(lower(CommandLine), "%lsass%")
| table _time Computer User Image CommandLine ParentImage
```

ProcDump is a signed Microsoft tool, so it slips past a lot of controls. Seeing it with `lsass` on the command line is the tell. You can widen this with Sysmon event 11 to catch `.dmp` files written in odd places.

## 3. Investigation

- **The source process** (`SourceImage`): is it a known admin or security tool, or something like `rundll32`, `powershell`, or a binary running from a user folder?
- **The access mask**: a dumping mask (`0x1010`, `0x1410`, `0x1fffff`) on `lsass.exe` from a non-security process is rarely innocent.
- **The call trace**: an access coming from unbacked or unknown memory usually means an injected tool rather than a real Windows component.
- **A file on disk**: look for a fresh `.dmp` near the event, and for the account that created it.
- **What came next**: logons from this machine to others right after the dump, which would mean the stolen credentials are already in use.
- **The usual false positives**: AV and EDR agents, backup software, and crash-reporting tools legitimately touch LSASS. Baseline them, then allowlist by process and path.

## 4. Incident response

- Treat every credential that lived on that machine as burned: reset the passwords of the logged-on users and any service accounts, privileged ones first.
- Isolate the host and pull the dump file if it is still there, for evidence.
- Hunt for reuse: pass-the-hash and pass-the-ticket logons from this machine, new sessions on other hosts.
- Rotate the `krbtgt` password if a domain controller or a Domain Admin session was exposed.
- Harden so it is harder next time: turn on LSA Protection (RunAsPPL), enable Credential Guard where you can, and limit who holds local admin.
