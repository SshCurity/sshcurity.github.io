---
title: "Systematic Service Enumeration Playbook — Per-Protocol Checklists for SMB, LDAP, SNMP, MSSQL, and NFS"
description: "A service enumeration checklist that checks anonymous access, exposed information, permissions, and transport protection for SMB, LDAP, SNMP, MSSQL, and NFS, protocol by protocol."
tags:
  - Pentesting
  - Service Enumeration
  - Network Security
  - Vulnerability Assessment
  - Checklist
---

> [!summary] ⏱️ 5-Second Key Summary
> - **One-line analogy**: If a port scan is **pulling the handles of a building's doors to see which ones are open**, service enumeration is **examining the notice boards, guest books, and key cabinets inside the open doors to confirm how far each person is allowed to go in**.
> - **Core principle**: Instead of stopping at the open port number alone, you verify, protocol by protocol, **① whether anonymous/default authentication is allowed → ② the scope of exposed listings and metadata → ③ actual read/write and command-execution permissions → ④ transport protection settings (signing, encryption)**, using timeboxes and hypotheses.
> - **Key check point**: Perform all enumeration in a **non-destructive way (read-only first) within a pre-approved scope and RoE**, and strictly separate and record "connection succeeded" from "actually able to access sensitive resources."

Finishing a port scan does not mean you have seen the entire attack surface. You have to check what information and permissions each service behind an open port gives up before you can decide the next assessment order. This post is a playbook for not missing the initial enumeration of SMB, LDAP, SNMP, MSSQL, and NFS, and every check is performed **only within pre-approved targets and rules of engagement (RoE)**.

```mermaid
flowchart LR
    A["① Port scan complete<br/>(open ports and banners identified)"] --> B["② Form a hypothesis per service<br/>(e.g., anonymous share or bind possible?)"]
    B --> C["③ Set a timebox<br/>(first pass: 10–15 minutes per service)"]
    C --> D["④ Least-privilege, non-destructive checks<br/>(anonymous query → read-only verification)"]
    D --> E{"⑤ Judge the hypothesis"}
    E -->|"Confirmed"| F["Record exposure scope, permissions, and evidence<br/>→ raise priority for follow-up verification"]
    E -->|"Rejected"| G["Record the denial response and protection settings as evidence"]
    E -->|"Unverified"| H["Record limiting conditions (firewall, timeout) and<br/>items needing re-verification"]
    F --> I["Move to the next protocol's enumeration"]
    G --> I
    H --> I
```

---

## A Comparison Table of the 5 Major Network Protocols at a Glance

| Protocol (main ports) | One-line analogy | First-pass key hypothesis | Common misjudgments (caution) | Key protection/defense settings |
|---|---|---|---|---|
| **SMB** (`445/tcp`, `139/tcp`) | Checking the lock on the office shared document box | Whether Null session is allowed, share folder listing and read/write permissions | Assuming share browsing works just because a session connected; confusing "signing supported" with "signing required" | Disable SMBv1, **SMB Signing Required**, block anonymous access |
| **LDAP** (`389/tcp`, `636/tcp`, `3268/tcp`) | Browsing the internal phone directory and org chart | Whether anonymous bind is allowed, `rootDSE` and the search scope of subordinate objects (accounts, groups, descriptions) | Overstating that the whole directory tree is exposed based only on a `rootDSE` metadata response | Block anonymous bind, enforce LDAPS/StartTLS and LDAP signing/channel binding |
| **SNMP** (`161/udp`) | Checking the shared password for the equipment management room | Responses to default community strings like `public`/`private` and the scope of exposed MIB information | Underestimating read-only (RO) as "no impact" (routing, processes, and installed software can be exposed in bulk) | Stop SNMPv1/v2c and migrate to **SNMPv3 (AuthPriv: authentication + encryption)**, management network ACLs |
| **MSSQL** (`1433/tcp`, `1434/udp`) | Checking the vault's front-door key (`sa`) and the direct switch to the management room (`xp_cmdshell`) | Whether SQL authentication is enabled, checking default accounts within the approved scope, configuration state of extended features like `xp_cmdshell` | Causing account lockout with reckless brute force; enabling `xp_cmdshell` or running OS commands without approval | Prefer Windows integrated authentication, disable `sa`/use a strong password, **keep `xp_cmdshell` disabled**, least privilege for the service account |
| **NFS** (`2049/tcp·udp`, `111/tcp·udp`) | The remote share window opened to the outside and the visitor identity conversion rules | The published `exports` list, allowed ranges, whether `no_root_squash` is set | Early rejection of the NFSv4 pseudo-filesystem mount possibility just because `showmount -e` returned empty | Strictly limit allowed client IPs, **apply `root_squash` by default**, remove unnecessary write (`rw`) access |

---

## 1. How to Start Enumeration After the Scan

**💡 One-line analogy**: If a port scan is **knocking on each door of the building to check whether it is open**, enumeration is **reading the nameplate and the lobby directory next to the open door to figure out how far you can go in**.

### Core principles
- **Difference between web reconnaissance and network service enumeration**: If this blog's web vulnerability assessment "recon" post covers the web attack surface such as domains, subdomains, and HTTP headers, this post covers the network/host-level services you meet after a port scan: **SMB, LDAP, SNMP, MSSQL, and NFS**. The two are complementary, but the observation targets and checklists differ.
- **Timeboxing**: Before starting enumeration, set a timebox per protocol. For example, if you allocate **10–15 minutes of first-pass check time** per service and extend the time only when there is meaningful exposure or a permission clue, you can reduce the problem of sticking to one service and missing the rest.
- **Hypothesis-based recording**: Don't just blindly copy and collect tool output; record verifiable hypotheses. When time expires, you should leave the current state judged as one of **"Confirmed," "Rejected," or "Unverified"** so that the basis for the next step is clear.

### Example of a practical enumeration log

| Time | Target and service | Verification hypothesis | Observation | Judgment | Next action |
|---|---|---|---|---|---|
| 10:10 | `10.20.30.11:445` (SMB) | Share list can be queried without authentication (Null session) | Session connected, but the share list query was denied with `STATUS_ACCESS_DENIED` | **Rejected** | Re-check with the pre-provided Grey Box test account |
| 10:18 | `10.20.30.12:389` (LDAP) | Directory objects can be searched after anonymous bind | Only `rootDSE` (namingContexts, etc.) could be read; the search of the subordinate tree was denied | **Partially confirmed** | Record the domain name (`DC=corp,DC=example`) and stop |

### Check points
- Did you connect services to expected protocols from the scan results without **assuming a service from the port number alone**? (Check non-standard ports and banners)
- Did you decide in advance the **first-pass check timebox and time-extension conditions** for each protocol?
- For each hypothesis, did you clearly record the observation and the **confirmed/rejected/unverified judgment**?
- Did you avoid unconditionally over-interpreting connection failures or access denials as "not vulnerable," and **record them together with the test conditions at the time (e.g., no authentication)**?
- References: [Nmap — NSE Documentation](https://nmap.org/book/nse.html), [HackTricks — Pentesting Services](https://hacktricks.wiki/en/generic-methodologies-and-resources/pentesting-methodology.html#5--pentesting-services)

---

## 2. SMB — Anonymous Access, Share Permissions, Protocol Protection

**💡 One-line analogy**: SMB enumeration is checking, in order, the **lobby door of the office shared document box (session connection), the drawer list (share query), the permission to read and write the documents inside the drawers (read/write), and the delivery-man identity verification stamp (SMB signing)**.

### Step-by-step verification procedure and command examples
1. **Check anonymous access (Null session / Guest) and the share list**:
   - Check whether a Null session that connects without a username and password is established, or whether a Guest account is enabled.
   - *Caution*: **Even if the session connection itself succeeds, share list queries or file access permissions are not automatically granted.**
   ```bash
   # Try to query the share list anonymously (Null session)
   smbclient -N -L //10.20.30.11/

   # Non-destructively check the SMB version and signing status with Nmap NSE
   nmap -p 445 --script smb-protocols,smb2-security-mode 10.20.30.11
   ```
2. **Verify permissions per share separately (list vs read vs write)**:
   - For each share (`IPC$`, `ADMIN$`, `C$`, custom shares, etc.), judge separately whether the list can be queried and the actual file read/write permissions.
   - **Write permission verification principle**: Verify only in the dedicated test location allowed by the RoE, using a harmless empty temporary file, and clean up immediately. **Never modify or overwrite operational files.**
3. **Check the protocol version and SMB signing**:
   - Record whether **SMBv1** is enabled as exposure of an old vulnerable protocol.
   - For **SMB signing**, distinguish exactly which state it is: **required (`Message signing enabled and required`)**, **supported but optional (`enabled but not required`)**, or **disabled (`disabled`)**. If you write "signing supported (optional)" with the same meaning as "signing required," you will misjudge resistance to man-in-the-middle attacks such as NTLM relay.

### Check points
- Did you separate and record whether the Null session connection succeeded from **the scope in which the actual share list and files can be enumerated**?
- Did you check the **list, read, and write permissions** for each share separately?
- Was write verification limited to **an approved temporary path and a harmless file**?
- Did you check **whether SMBv1 is enabled** and the latest negotiable version (SMBv2/v3)?
- Did you clearly distinguish whether SMB signing is **required, optional, or disabled**?
- References: [Microsoft — SMB security enhancements](https://learn.microsoft.com/windows-server/storage/file-server/smb-security), [HackTricks — SMB](https://book.hacktricks.xyz/network-services-pentesting/pentesting-smb)

---

## 3. LDAP — Anonymous Bind and Directory Exposure Scope

**💡 One-line analogy**: LDAP is like the organization's internal phone directory: **being able to speak at the lobby information desk (`rootDSE` query) does not mean you can browse the entire personnel record card of every employee (the subordinate directory tree)**.

### Step-by-step verification procedure and command examples
1. **Distinguish the `rootDSE` metadata query from anonymous bind**:
   - Check whether a bind is allowed without credentials (`-x -D "" -w ""`), and whether the default server metadata `rootDSE` responds.
   - First grasp `defaultNamingContext` (e.g., `DC=corp,DC=example,DC=com`), the supported controls, and the scope of server capabilities from `rootDSE`.
   ```bash
   # Step 1: Minimal query of the rootDSE default metadata (base scope)
   ldapsearch -x -H ldap://10.20.30.12 -b "" -s base "(objectClass=*)" namingContexts supportedLDAPVersion

   # Step 2: Check whether anonymous subordinate search is possible against the identified Base DN (limit the result count with -z 5)
   ldapsearch -x -H ldap://10.20.30.12 -b "DC=corp,DC=example,DC=com" -z 5 "(objectClass=user)" sAMAccountName description
   ```
2. **Directory tree exposure scope and the principle of minimal collection**:
   - Even if anonymous bind fails, part of `rootDSE` may be public, and conversely you cannot conclude from a bind success message alone that meaningful directory information has been exposed.
   - If search is allowed, classify whether attributes that suggest follow-up attack paths are visible, such as account names (`sAMAccountName`, `uid`), group composition, **description fields (`description` — initial passwords or role memos are often exposed)**, email, and host information.
   - **Minimal collection of personal information**: Don't indiscriminately pull a full dump (limit it with the `-z` option, etc.); preserve only the types of exposed attributes and a minimal representative evidence.
3. **Record the transport protection state**:
   - Record together whether plaintext `LDAP(389)`, `LDAPS(636)`, and `StartTLS` are supported, and the state of the LDAP signing/channel binding requirements.

### Check points
- Did you check **whether anonymous bind is allowed** and **whether actual anonymous directory search is allowed** separately?
- Did you record the `namingContexts` and server capability scope visible from `rootDSE`?
- Did you check the searchable Base DN and object/attribute scope with a **minimal query (result count limit)**?
- Did you classify the degree of exposure of sensitive structural information such as users, groups, hosts, and `description` fields?
- Did you record together the observed transport protection state such as `LDAP`, `LDAPS`, and `StartTLS`?
- References: [Microsoft — Anonymous LDAP operations](https://learn.microsoft.com/troubleshoot/windows-server/active-directory/anonymous-ldap-operations-active-directory-disabled), [HackTricks — LDAP](https://book.hacktricks.xyz/network-services-pentesting/pentesting-ldap)

---

## 4. SNMP — Community Strings and Plaintext Management Information

**💡 One-line analogy**: The community string of SNMP v1/v2c is like a **plaintext shared password** you use when entering the network equipment management room. If default passwords like `public` or `private` remain as they are, anyone can read the map inside the equipment and the list of running programs.

### Step-by-step verification procedure and command examples
1. **Check responses to limited community strings**:
   - SNMP v1/v2c **transmits the community string and response data in plaintext, without encryption**.
   - Check for responses using only a few pre-approved default values (`public`, `private`) or organization-designated candidates, and do not perform brute force without separate permission and rate limiting.
   ```bash
   # Lightly check only whether a read response comes back, using a single default OID (sysDescr: 1.3.6.1.2.1.1.1.0)
   snmpget -v2c -c public 10.20.30.13 1.3.6.1.2.1.1.1.0

   # If a response comes back, check the scope of the system default information tree (system MIB)
   snmpwalk -v2c -c public 10.20.30.13 1.3.6.1.2.1.1
   ```
2. **Evaluate the exposure value of read-only (RO) and safely check write (RW)**:
   - **Even read-only permission has a large impact**: Core operational information such as the system description (`sysDescr`), network interfaces, IPs, routing tables, the list of running processes (`hrSWRunName` — passwords can be exposed in command-line arguments), and installed software versions can be exposed in bulk. Therefore, **don't write "configuration cannot be changed (RO)" as "no security impact"**; assess the risk based on the scope of management information actually read.
   - **Caution for write permission verification**: Don't change the configuration of operational equipment with actual `snmpset` requests; check only through review of the equipment configuration file or approved safe methods.
3. **Check whether SNMPv3 is used**:
   - Also check whether **SNMPv3**, which provides user-based authentication and encryption (`authPriv`), is used.

### Check points
- Did you check the use of default or guessable community strings such as `public` and `private` with a **limited number of attempts**?
- Did you record as risk context that SNMP v1/v2c **transmits community strings and response data in plaintext**?
- Did you distinguish the read/write permissions of the community that responded without **actually changing (SET) the configuration of operational equipment**?
- Did you classify the **scope of MIB information actually exposed**, such as system, interface, routing, and process lists?
- Did you check **whether SNMPv3, which supports authentication and encryption, is used**?
- References: [CISA — Reducing the Risk of SNMP Abuse](https://www.cisa.gov/news-events/alerts/2017/06/15/reducing-risk-snmp-abuse), [HackTricks — SNMP](https://book.hacktricks.xyz/network-services-pentesting/pentesting-snmp)

---

## 5. MSSQL — Default Accounts, Authentication Policy, Extended Features

**💡 One-line analogy**: MSSQL enumeration is checking together the **management state of the database's front-door master key (the `sa` account)** and **whether the direct secret passage to the building's entire control room inside the vault (extended features such as `xp_cmdshell`) is open**.

### Step-by-step verification procedure and query examples
1. **Check the authentication mode and the default account (`sa`) policy**:
   - First check whether SQL Server authentication (mixed mode) is enabled, whether the default system administrator account `sa` is enabled, and the account lockout policy.
   - *Caution*: Password brute force that generates a large number of login failures can cause account lockout or operational failure, so it must be performed **only within the accounts, attempt counts, and rates allowed by the RoE**.
2. **Check the current account's permissions and the state of extended stored procedures (`xp_cmdshell`, etc.) (non-destructive metadata query)**:
   - If there is an account that successfully logged in, **safely check the database server role (whether `sysadmin`, etc.) and the activation state of extended features with only a catalog view (`sys.configurations`) query**.
   - `xp_cmdshell` is disabled by default in recent MSSQL, but when it is on, it becomes a passage that runs OS commands with the privileges of the SQL Server service account (or proxy account) beyond the DB boundary.
   - **Absolute caution**: In the initial enumeration stage, check only the activation state and access permissions from the configuration metadata, and **do not arbitrarily turn on features with `sp_configure` or run actual operating system commands.** Also record only the configuration state of OLE Automation, CLR integration, Linked Server, etc.
   ```sql
   -- 1. Minimal check of the current login account and sysadmin role membership
   SELECT SYSTEM_USER AS CurrentLogin, IS_SRVROLEMEMBER('sysadmin') AS IsSysAdmin;

   -- 2. Read-only query of the activation state of xp_cmdshell, Ole Automation Procedures, and clr enabled only
   SELECT name, value, value_in_use
   FROM sys.configurations
   WHERE name IN ('xp_cmdshell', 'Ole Automation Procedures', 'clr enabled');
   ```

### Check points
- Did you check whether the `sa` account is enabled and **whether SQL Server authentication (mixed mode) is used**?
- Did weak authentication checks strictly follow the **RoE's account, attempt count, and rate limits**?
- Did you check the server and database roles of the successfully logged-in account with a **minimal read query**?
- Did you check **only the activation state (`value_in_use`) of `xp_cmdshell` and the like**, without arbitrarily turning on features or running OS commands?
- Did you record together as risk context the extended features that lead outside the database (OLE, CLR, Linked Server) and **the privileges of the SQL Server service execution account**?
- References: [Microsoft — xp_cmdshell server configuration option](https://learn.microsoft.com/sql/database-engine/configure-windows/xp-cmdshell-server-configuration-option), [HackTricks — MSSQL](https://book.hacktricks.xyz/network-services-pentesting/pentesting-mssql-microsoft-sql-server)

---

## 6. NFS — Export Scope and Safe Mount Checks

**💡 One-line analogy**: An NFS export is an **external share window** that opens a specific folder of the server to the network. What determines the scale of damage is not only whether the window is **open to anyone (`*`)**, but also whether **the safety device (`root_squash`) that demotes the rank of the remote administrator (`root`) who came through the window to an ordinary visitor (`nobody`) is turned on**.

### Step-by-step verification procedure and command examples
1. **Check the export list and allowed ranges**:
   - Check the published export paths and the allowed client IP/CIDR ranges. Exports open to all hosts (`*` or `everyone`) or excessively wide ranges are signs of insufficient access control.
   ```bash
   # Query the export paths published on the NFS server and the list of allowed hosts
   showmount -e 10.20.30.15

   # Check the export list and mount-related detailed options with Nmap NSE
   nmap -p 111,2049 --script nfs-showmount,nfs-ls 10.20.30.15
   ```
2. **User mapping (`root_squash` vs `no_root_squash`) and safe read-only mount**:
   - **`root_squash` (recommended default)**: Protects by mapping the `root(UID 0)` requests of remote clients to a low-privilege account on the server (`nfsnobody`/`nobody`).
   - **`no_root_squash` (very dangerous)**: The privileges of the remote `root` are reflected as-is in the server's filesystem. Combined with a writable (`rw`) export, an attacker can take over the entire server's privileges by creating SUID binaries or tampering with core configuration.
   - **Safe mount principle**: Whether mounting is possible must first be checked **read-only (`-o ro,nosuid,nodev`) on an approved test host**, and record only the permissions (UID/GID) of the visible directories and representative files.
   ```bash
   # Verify mounting read-only (ro) and with safe options on an approved test host
   mkdir -p /mnt/nfs_ro_test
   mount -t nfs -o ro,nosuid,nodev 10.20.30.15:/srv/shared /mnt/nfs_ro_test
   ls -lan /mnt/nfs_ro_test
   umount /mnt/nfs_ro_test
   ```
3. **Caution for the NFSv4 pseudo-filesystem**:
   - Because **NFSv4** uses the root pseudo-filesystem (`/`) structure, the result of `showmount -e`, which is based on the traditional `MOUNT` protocol, may be empty or time out. Therefore, don't immediately reject the service based on one tool's empty result; interpret it together with the characteristics of the NFS version (v3 vs v4) and port (whether `2049` is operated alone).

### Check points
- Did you check that the export paths and **allowed hosts/network ranges** are not wider than necessary (`*`, etc.)?
- Did you distinguish between the configured read-only (`ro`)/read-write (`rw`) display and **the actual mountability**?
- Did you check user UID mapping settings such as `root_squash`, **`no_root_squash`**, and `all_squash`?
- Did you perform the first mount **read-only (`-o ro`)** without modifying operational files?
- Did you avoid early rejection (misjudgment) based on an empty `showmount` result by considering the **NFS version and the characteristics of the NFSv4 pseudo-filesystem**?
- References: [Red Hat — NFS server configuration](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/managing_file_systems/exporting-nfs-shares_managing-file-systems), [HackTricks — NFS](https://book.hacktricks.xyz/network-services-pentesting/nfs-service-pentesting)

---

## Wrap-Up

The goal of service enumeration is not to blindly execute every possible attack command, but to **verify or reject hypotheses non-destructively within a limited timebox and leave the basis for the next step's judgment**. If you record, for each protocol, in a consistent order **① whether unauthenticated access is possible → ② exposure scope → ③ actual permissions → ④ protection settings (signing, encryption, permission mapping)**, you get a reproducible playbook that doesn't waver even when the tools you use change.