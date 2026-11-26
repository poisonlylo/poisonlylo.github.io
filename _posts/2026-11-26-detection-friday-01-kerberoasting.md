---
layout: post
title: "Detection Engineering Friday #1 — Detecting Kerberoasting in Splunk"
date: 2026-11-26 00:01:00 +0100
categories: [Detection Engineering & SOC]
tags: [splunk, spl, kerberos, active-directory, mitre-attack, t1558.003, detection-friday]
description: "Kerberoasting explained: the attack chain command by command, three SPL rules to detect it, then investigation and incident response."
---

> **Detection Engineering Friday** is a detection rule broken down every Friday: the attack, the logs you need, the SPL query line by line, and how to respond.
{: .prompt-tip }

## TL;DR

- **Attack:** a domain user requests Kerberos tickets for service accounts, then cracks their password offline.
- **MITRE ATT&CK:** [T1558.003 — Steal or Forge Kerberos Tickets: Kerberoasting](https://attack.mitre.org/techniques/T1558/003/)
- **Key log:** Windows Security **4769** on domain controllers.
- **Main signal:** tickets encrypted with **RC4 (0x17)**, requested for **multiple services in a short window** by the same account.

---

## 1. Exploitation — the attack chain step by step

### The idea in one sentence

In Active Directory, a service account is identified by an **SPN** (Service Principal Name). Any authenticated user can request a service ticket (TGS) for any SPN — that's how Kerberos normally works. But part of that ticket is encrypted with a key derived from the **service account's password**. The attacker grabs the ticket and cracks that password **offline**, with no privileges and leaving no trace on the network. The only detection window is **the ticket request itself**.

### Step 1 — Enumerate accounts that have an SPN

The attacker looks for **user** accounts with an SPN (machine accounts, ending in `$`, have uncrackable passwords).

```bash
# Impacket (from Linux), with valid domain credentials
GetUserSPNs.py corp.local/jdupont:'Passw0rd!' -dc-ip 10.0.0.10
```

```powershell
# PowerView (from a domain-joined machine)
Get-DomainUser -SPN | select samaccountname, serviceprincipalname

# Or with the native AD module, no third-party tool
Get-ADUser -Filter {ServicePrincipalName -like "*"} -Properties ServicePrincipalName
```

### Step 2 — Request the TGS tickets

```bash
# Impacket: enumerate, request the tickets and output hashes in Hashcat format
GetUserSPNs.py corp.local/jdupont:'Passw0rd!' -dc-ip 10.0.0.10 -request -outputfile hashes.txt
```

```powershell
# Rubeus (in memory, on a domain-joined machine)
Rubeus.exe kerberoast /outfile:hashes.txt

# Variant: force an RC4 downgrade, much faster to crack
Rubeus.exe kerberoast /rc4opsec /outfile:hashes.txt
```

**This** is the step that generates the 4769 events on the DC. Everything else is invisible on the network.

### Step 3 — Crack the password offline

```bash
# RC4 ticket → mode 13100
hashcat -m 13100 hashes.txt rockyou.txt

# AES256 ticket (if no downgrade) → mode 19700, much slower
hashcat -m 19700 hashes.txt rockyou.txt
```

### Step 4 — Use the account

Cleartext password recovered → the attacker authenticates as the service account, often over-privileged and with a password that hasn't changed in years. From there: lateral movement, data access, sometimes escalation to Domain Admin.

**Typical tools:** `Rubeus`, `GetUserSPNs.py` (Impacket), `Invoke-Kerberoast` (PowerView).

---

## 2. Detection

### The logs you need

| Item | Detail |
|---|---|
| Source | Domain controllers, **Security** log |
| Event | **4769** — *A Kerberos service ticket was requested* |
| Audit policy | *Account Logon → Audit Kerberos Service Ticket Operations*: **Success** |
| Splunk collection | Universal Forwarder + Splunk Add-on for Microsoft Windows |

Useful 4769 fields (`XmlWinEventLog` format):

| Field | Content |
|---|---|
| `TargetUserName` | The account **requesting** the ticket |
| `ServiceName` | The targeted service account |
| `TicketEncryptionType` | `0x17` = RC4-HMAC, `0x12` = AES256, `0x11` = AES128 |
| `IpAddress` | Source machine (often `::ffff:10.0.0.5`) |
| `Status` | `0x0` = success |

> With classic `WinEventLog` collection (not XML), the fields are `Service_Name`, `Ticket_Encryption_Type`, `Account_Name`, `Client_Address`. Adjust the queries.
{: .prompt-warning }

### Rule #1 — RC4 tickets to service accounts (hunting)

```spl
index=wineventlog source="XmlWinEventLog:Security" EventCode=4769 Status=0x0 TicketEncryptionType=0x17
| where NOT like(ServiceName, "%$") AND ServiceName!="krbtgt"
| eval src_ip=replace(IpAddress, "^::ffff:", "")
| stats count AS nb_tickets dc(ServiceName) AS nb_services values(ServiceName) AS services
        min(_time) AS first_seen max(_time) AS last_seen
        BY TargetUserName src_ip
| convert ctime(first_seen) ctime(last_seen)
| sort - nb_services
```

- `TicketEncryptionType=0x17`: RC4. In a modern domain, AES should be the norm; RC4 is suspicious by default.
- `NOT like(ServiceName, "%$")`: excludes machine accounts, which can't be cracked.
- `stats ... BY TargetUserName src_ip`: groups by **who** is requesting and **from where**. Use it to build your allowlist.

### Rule #2 — Burst of multi-service requests (the one to alert on)

```spl
index=wineventlog source="XmlWinEventLog:Security" EventCode=4769 Status=0x0
    (TicketEncryptionType=0x17 OR TicketEncryptionType=0x18)
| where NOT like(ServiceName, "%$") AND ServiceName!="krbtgt"
| eval src_ip=replace(IpAddress, "^::ffff:", "")
| bin _time span=10m
| stats dc(ServiceName) AS nb_services values(ServiceName) AS services count AS nb_tickets
        BY _time TargetUserName src_ip
| where nb_services >= 5
| sort - nb_services
```

- `bin _time span=10m`: splits time into 10-minute windows.
- `dc(ServiceName)`: number of **distinct services** per window — the key indicator.
- `where nb_services >= 5`: a starting threshold, **to be tuned** after a few days of watching rule #1.

**As a scheduled alert:** every 15 min over the last 15 min. In Splunk ES, as a *correlation search* with `TargetUserName` → `user` and `src_ip` → `src`.

### Rule #3 — Honeypot account (zero false positives)

Create a **decoy** service account (`svc_sqlbackup`), give it a believable SPN, a long random password, no rights, and **never use it**. Any ticket request for this account is necessarily enumeration — and it also catches attackers who request **AES** to stay quiet.

```spl
index=wineventlog source="XmlWinEventLog:Security" EventCode=4769 ServiceName="svc_sqlbackup"
| eval src_ip=replace(IpAddress, "^::ffff:", "")
| table _time TargetUserName src_ip ServiceName TicketEncryptionType Status
```

No threshold, no allowlist: **a single event = high-severity alert**.

---

## 3. Analysis and investigation

- **The requesting account** (`TargetUserName`): a normal user or a technical account? Any reason to query that many services?
- **The source machine** (`src_ip`): workstation or server? Check the EDR for processes at the time of the alert — `Rubeus.exe`, `powershell.exe` with suspicious arguments, a Python interpreter.
- **The targeted accounts**: which ones are privileged (admin, sensitive groups)? Those are your priorities.
- **The encryption type**: RC4 on an account that should do AES = likely downgrade.
- **The sign the password fell**: logons (4624) with a targeted service account from an unusual machine, after the alert.
- **False positives to rule out**: legacy apps stuck on RC4, AD audit scanners (PingCastle…), legitimately busy application servers.

---

## 4. Incident response

- **Confirmed?** Immediately reset the targeted service accounts' passwords — privileged ones first.
- **Isolate** the source machine and hunt for the initial access (how the attacker got domain credentials).
- **Hunt lateral movement**: recent logons with the compromised accounts, scheduled tasks, new services.
- **Check for persistence**: created accounts, membership in sensitive groups, ACL changes.
- **Harden for next time**: move to **gMSA** (managed passwords), **force AES** and disable RC4, apply **least privilege** to service accounts, inventory SPN accounts regularly.
