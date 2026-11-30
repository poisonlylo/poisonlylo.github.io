---
layout: post
title: "Detection Engineering Friday #1: Detecting Kerberoasting in Splunk"
date: 2026-11-26 00:01:00 +0100
categories: [Detection Engineering & SOC]
tags: [splunk, spl, kerberos, active-directory, mitre-attack, t1558.003, detection-friday]
description: "How Kerberoasting works, the logs it leaves behind, and three SPL rules to catch it, plus how to investigate and respond."
---

> Every Friday I pull one detection apart: how the attack works, which logs you need, the SPL to catch it, and what to do when it fires.
{: .prompt-tip }

## TL;DR

- **Attack:** a domain user asks for Kerberos tickets tied to service accounts, then cracks their passwords offline.
- **MITRE ATT&CK:** [Kerberoasting (T1558.003)](https://attack.mitre.org/techniques/T1558/003/)
- **Key log:** Windows Security event 4769 on your domain controllers.
- **Main signal:** tickets encrypted with RC4 (0x17), asked for across many services in a short window by one account.

## 1. The attack, step by step

### The idea in one sentence

In Active Directory, every service account is identified by an SPN (Service Principal Name). Any authenticated user is allowed to request a service ticket (a TGS) for any SPN. That is simply how Kerberos works. The catch is that part of that ticket is encrypted with a key derived from the service account's password. So the attacker asks for the ticket, takes it away, and cracks the password offline, with no special rights and nothing noisy on the network. The only moment you can catch them is when they request the tickets.

### Step 1. Find the accounts that have an SPN

The attacker is after **user** accounts with an SPN. Machine accounts end in `$` and carry random 120-character passwords, so nobody is cracking those.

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

### Step 2. Request the TGS tickets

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

This is the step that writes the 4769 events on the DC. Everything after it is invisible from the network.

### Step 3. Crack the password offline

```bash
# RC4 ticket, Hashcat mode 13100
hashcat -m 13100 hashes.txt rockyou.txt

# AES256 ticket (no downgrade), mode 19700, much slower
hashcat -m 19700 hashes.txt rockyou.txt
```

### Step 4. Use the account

Once the password falls, the attacker logs in as the service account. These accounts tend to be over-privileged, and their password often hasn't changed in years. From there it is lateral movement, access to data, and sometimes a short path to Domain Admin.

Common tools: `Rubeus`, `GetUserSPNs.py` (Impacket), `Invoke-Kerberoast` (PowerView).

## 2. Detection

### The logs you need

| Item | Detail |
|---|---|
| Source | Domain controllers, the Security log |
| Event | 4769 (*A Kerberos service ticket was requested*) |
| Audit policy | *Account Logon, Audit Kerberos Service Ticket Operations*: Success |
| Splunk collection | Universal Forwarder + Splunk Add-on for Microsoft Windows |

Useful 4769 fields (`XmlWinEventLog` format):

| Field | Content |
|---|---|
| `TargetUserName` | The account requesting the ticket |
| `ServiceName` | The targeted service account |
| `TicketEncryptionType` | `0x17` is RC4-HMAC, `0x12` is AES256, `0x11` is AES128 |
| `IpAddress` | Source machine (often `::ffff:10.0.0.5`) |
| `Status` | `0x0` is success |

> If you collect with the classic `WinEventLog` source instead of XML, the fields are named `Service_Name`, `Ticket_Encryption_Type`, `Account_Name` and `Client_Address`. Adjust the queries.
{: .prompt-warning }

### Rule #1: RC4 tickets to service accounts (hunting)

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

- `TicketEncryptionType=0x17` keeps only RC4. In a modern domain AES should be the default, so RC4 already stands out.
- `NOT like(ServiceName, "%$")` drops machine accounts, which you cannot crack anyway.
- Grouping `BY TargetUserName src_ip` tells you who is asking and from where. It is also how you build your allowlist.

### Rule #2: a burst of requests across services (the one to alert on)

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

- `bin _time span=10m` cuts the timeline into 10-minute windows.
- `dc(ServiceName)` counts how many distinct services one account asked for in that window. That is the number that matters.
- `where nb_services >= 5` is a starting point. Tune it once you have watched rule #1 for a few days.

As a scheduled alert, run it every 15 minutes over the last 15. In Splunk ES, turn it into a correlation search that maps `TargetUserName` to `user` and `src_ip` to `src`.

### Rule #3: a honeypot account (no false positives)

Create a decoy service account, say `svc_sqlbackup`, give it a believable SPN, a long random password and no rights, and never use it. Since nothing legitimate ever asks for its ticket, any request you see is enumeration. This one also catches the quieter attackers who stick to AES to avoid the RC4 signal.

```spl
index=wineventlog source="XmlWinEventLog:Security" EventCode=4769 ServiceName="svc_sqlbackup"
| eval src_ip=replace(IpAddress, "^::ffff:", "")
| table _time TargetUserName src_ip ServiceName TicketEncryptionType Status
```

No threshold and no allowlist here. One event is enough to raise a high-severity alert.

## 3. Investigation

- **Who asked** (`TargetUserName`): a real person or a service account? Would they have any reason to touch that many services?
- **Where from** (`src_ip`): a workstation or a server? Pull the EDR for what was running on it at that moment, such as `Rubeus.exe`, a `powershell.exe` with odd arguments, or a Python interpreter.
- **What was targeted**: any privileged accounts in there (admins, sensitive groups)? Start with those.
- **Encryption type**: RC4 on an account that normally does AES usually means someone forced a downgrade.
- **Did the password fall?** Watch for logons (4624) with a targeted service account coming from a machine it never uses. That is your tell.
- **The usual false positives**: legacy apps stuck on RC4, AD audit scanners like PingCastle, and busy application servers that legitimately hit a lot of services.

## 4. Incident response

- Reset the targeted service accounts' passwords right away, privileged ones first.
- Isolate the source machine and work backwards to the initial access: how did they get domain credentials in the first place?
- Hunt the lateral movement: recent logons with the compromised accounts, new scheduled tasks, new services.
- Check for persistence: new accounts, changes to sensitive group membership, tweaked ACLs.
- Then harden so it does not happen again: move to gMSA where you can, force AES and turn off RC4, trim the service accounts' privileges, and inventory your SPN accounts on a schedule.
