---
title: "AD Architecture Basics Before the Attack Chain — Kerberos, NTLM, DACL/ACE, GPO/SYSVOL, and Domain Trusts"
description: "This post covers the AD fundamentals needed to understand AD attacks: Forest and Domain structure, Kerberos and NTLM authentication, DACL and ACE, GPO and SYSVOL, and domain trusts."
tags:
  - ActiveDirectory
  - Kerberos
  - Access Control
  - Domain Trust
  - OSCP
---

> [!summary] ⏱️ 5-Second Key Summary
> - **One-line analogy**: Before memorizing Active Directory (AD) attack techniques, this is **the process of first reading the building blueprint to see how the company-wide 'org-chart boundaries (Forest, Domain, OU)', 'employee badge issuance office (Kerberos, NTLM)', 'per-drawer access lists (DACL, ACE)', 'internal document distribution network (GPO, SYSVOL)', and 'inter-subsidiary ID agreements (Trust)' were originally designed to run**.
> - **Core principle**: Most AD intrusion chains are not bugs but **Abuse by Design** of normal functionality. ① Map the structure with an ordinary user's default LDAP read rights, ② target Kerberos SPN and ticket structures or NTLM fallback, ③ ride per-object ACEs wrongly delegated (`GenericAll`, `WriteDACL`) or GPO and Trust paths to expand privileges.
> - **Key distinctions**: **The security boundary is the `Forest`, not a Domain or OU**; **the trust direction and the actual access direction are opposite**; and **authentication success and resource authorization (ACL) must always be verified separately**.

[[AD Kerberos Chain Attacks - Taking Over the DC via Delegation Abuse and Token Impersonation|AD Kerberos Chain Attacks — Taking Over the DC via Delegation Abuse and Token Impersonation]] and [[Windows AD Penetration - Three Credential Pivoting and Privilege Escalation Techniques|Windows AD Penetration — Three Credential Pivoting and Privilege Escalation Techniques]] already assume you know the AD background knowledge needed to understand why attack chains work. As the prerequisite architecture-basics post for those two, this article does not simply list attack commands; instead, it explains the "why" — under what conditions the normally intended authentication, permission, and policy-distribution models get interpreted as attack paths.

*(Note: the explanations below are based on the Windows Server 2016–2025 AD DS concepts documented by Microsoft Learn. Actual effective permissions and authentication choices vary with the domain functional level, schema, security policies, per-object ACLs, and application implementations, so enumeration results must not be equated with the defaults described in documentation.)*

```mermaid
flowchart TD
    Arch["🏛️ The 6 architectural pillars of Active Directory"] --> P1 & P2 & P3
    P1["① Logical layers and boundaries<br/>Forest (security boundary) > Domain (authentication, replication) > OU (delegation, GPO)"]
    P2["② Authentication protocols<br/>Kerberos (TGT, TGS, SPN) vs NTLM (Challenge-Response fallback)"]
    P3["③ Default directory readability<br/>LDAP read by Authenticated Users → BloodHound graph collection"]
    P1 & P2 & P3 --> P4 & P5 & P6
    P4["④ Per-object permission control (DACL, ACE)<br/>GenericAll, GenericWrite, WriteDACL, ForceChangePassword"]
    P5["⑤ Policy distribution and protection (GPO, AdminSDHolder)<br/>GPC (AD) + GPT (SYSVOL), SDProp inheritance blocking"]
    P6["⑥ Domain and forest trusts<br/>Trust direction (A→B) vs access-request direction (B→A) separated"]
```

---

## The 6 core AD components at a glance and what they mean for security

| Component | Purpose in normal design | Key meaning in security and penetration assessment (watch for misconceptions) |
|---|---|---|
| **1. Forest / Domain / OU** | Partitioning the organization's directory and delegating administration | **The true security boundary is the `Forest`, not a Domain or OU.** Once one Domain inside the same Forest is breached, the entire Forest becomes at risk |
| **2. Kerberos vs NTLM** | Ticket-based SSO authentication (Kerberos) and legacy compatibility (NTLM) | When an SPN is missing or you connect directly by IP, **authentication can automatically fall back from Kerberos to NTLM**, and the SPN structure itself is the basis of Kerberoasting |
| **3. Default LDAP readability** | Directory browsing for everyday collaboration such as looking up employees and resources | With just one ordinary domain account, you can **legitimately collect the organization's entire group, permission, and delegation relationships via BloodHound/LDAP** |
| **4. DACL / ACE** | Fine-grained delegation of administrative rights per user, group, and computer object | Even without being a global admin, a single `GenericAll`, `WriteDACL`, or `ForceChangePassword` ACE on a specific object becomes a privilege-escalation ladder |
| **5. GPO / SYSVOL / AdminSDHolder** | Central distribution of settings and scripts (GPO) and protection of high-privilege group ACLs (SDProp) | GPO edit rights or SYSVOL script tampering become mass code-execution paths, and protected accounts (`adminCount=1`) ignore normal OU inheritance |
| **6. Domain / Forest Trust** | Providing cross-authentication paths to users in other domains and forests | **"A trusts B (A→B)" means "users of B can request access to A's resources (B→A)"**, and what is actually allowed is decided by the ACLs on A's resources |

---

## 1. Forest, Domain, OU: distinguish the layers and boundaries first

**💡 One-line analogy**: The **Forest** is the **entire corporate group**, legally and physically fully separated; a **Domain** is an **individual branch office** within the group that shares the same HR and access rules; and an **OU** is a **cabinet divider** that sorts file folders by department inside a branch. A divider (OU) or a branch (Domain) alone cannot be the firewall (security boundary) that fully stops an intruder.

```mermaid
flowchart TD
    F["🌳 Forest (the true top-level security boundary)<br/>Common schema, configuration partition, global catalog"]
    F --> D1["🏢 Domain A<br/>Authentication and replication partition"]
    F --> D2["🏢 Domain B<br/>Authentication and replication partition (default two-way transitive trust)"]
    D1 --> O1["📁 OU: Servers<br/>Management delegation, GPO scope"]
    D1 --> O2["📁 OU: Users<br/>Management delegation, GPO scope"]
    O1 --> C["🖥️ Computer object"]
    O2 --> U["👤 User object"]
```

### Core principle: the exact role of each layer and how the boundaries differ

| Layer unit | Definition and sharing scope | Is it a security boundary? | Key judgment criteria during assessment |
|---|---|---|---|
| **Forest** | The top-level logical structure in which one or more Domains share a common schema, the Configuration partition, and the global catalog | ✅ **Yes (the core security boundary)** | Domains in the same Forest are bound by default with two-way transitive trusts, so compromising `Enterprise Admins` or a DC in one Domain can spread to full Forest takeover |
| **Domain** | A directory partition inside a Forest, and the unit of authentication (DC), replication, and password policy | ❌ **No (an administration and replication unit)** | It has its own `Domain Admins`, but it shares the configuration partition with parent and adjacent Domains in the same Forest, so it is not a complete breach-isolation boundary |
| **OU (Organizational Unit)** | A management container that groups user and computer objects inside a Domain | ❌ **No (a delegation and GPO container)** | Its main purpose is **delegating administrative rights and scoping GPO links**. Do not look only at which OU an object is in — look at the object's actual effective ACL |

### Check points
- Did you assess with **Forest as the security boundary**, **Domain as the authentication and replication partition**, and **OU as the management-delegation and GPO scope** clearly separated?
- Did you check the OU an object belongs to separately from the effective ACL actually applied to that object?
- Did you consider the default two-way transitive trusts inside the same Forest and the scope of Forest-level service administrators?
- References: [Active Directory logical model](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/understanding-the-active-directory-logical-model), [Service Administrator scope of authority](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/service-administrator-scope-of-authority), [Active Directory Security Groups](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups)

---

## 2. Kerberos and NTLM: the preferred protocol and fallback conditions

**💡 One-line analogy**: **Kerberos** is like having your ID checked at the amusement park's main ticket booth (the KDC), putting on an **all-access wristband (the TGT)**, and then getting a **ride ticket (TGS)** for each specific ride (SPN); **NTLM** is the older method you use when you cannot reach the ticket booth — the ride operator directly poses a **password riddle (Challenge-Response)** that you solve to get through.

```mermaid
sequenceDiagram
    participant C as Client
    participant K as KDC (Domain Controller)
    participant S as Service Server
    C->>K: 1. Get a TGT (admission ticket) via AS-REQ / AS-REP,<br/>then request a service ticket (TGS) for the target SPN
    K-->>C: 2. Issue the service ticket, encrypted with the service account key
    C->>S: 3. Present the service ticket (AP-REQ)
    S-->>C: 4. Kerberos authentication complete
    Note over C,S: ⚠️ Connecting by IP instead of hostname, an unregistered SPN, or<br/>no route to the DC can make Negotiate fall back to NTLM automatically (or fail)
```

### Core principle: Kerberos vs NTLM comparison and fallback conditions
- **Kerberos (AD's default preferred protocol)**:
  - It works when domain-joined clients and services support Kerberos and **DNS name resolution, time synchronization (within 5 minutes by default), correct SPN registration, and network reachability to the KDC (DC)** are all satisfied.
  - An **SPN (Service Principal Name)** is a unique identifier that links a service instance (e.g., `MSSQLSvc/db01.corp.local:1433`) to the AD account that runs that service.
- **NTLM (Challenge-Response authentication)**:
  - Without a ticket-issuing authority (KDC), the server sends a random number (Challenge) and the client returns a Response computed from its password hash. It exists for local accounts, Workgroup environments, and legacy system compatibility.
- **When does it fall back from Kerberos to NTLM (Fallback)?**: When using Windows integrated authentication (`Negotiate`), hitting any one of the conditions below means Kerberos cannot be used: negotiation moves to NTLM (or authentication fails if an NTLM blocking policy is in place), and the attack surface changes.
  1. The client accesses the target directly by **IP address (e.g., `\\10.10.10.5\share`) instead of a hostname (FQDN)**, so it cannot form an SPN
  2. The target service account has **no SPN registered, or has duplicate or wrongly registered SPNs**
  3. The client cannot communicate with the DC (KDC port 88) or is blocked by a firewall

### Check points
- Is a unique and correct **SPN** registered for the target service?
- Is the user accessing by a **hostname (DNS)** that matches the SPN, rather than by IP address?
- Instead of guessing the protocol just because "login worked", did you confirm the **authentication protocol actually used (Kerberos vs NTLM)** with `klist`, event logs (the `Authentication Package` in event 4624), or packet captures?
- References: [Kerberos Authentication Overview](https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview), [NTLM Overview](https://learn.microsoft.com/en-us/windows-server/security/kerberos/ntlm-overview), [Service Principal Names](https://learn.microsoft.com/en-us/windows/win32/ad/service-principal-names)

---

## 3. Default readability: why an ordinary domain user can collect relationships

**💡 One-line analogy**: Just as work only flows when even a new hire can look up **who belongs to which department and who has approval authority** in the company intranet directory, AD allows domain users to browse the org chart (LDAP) by default — which is why an attacker can collect that directory and draw an intrusion map (BloodHound).

### Core principle
- **Default read rights as a feature**: AD is designed by default so that `Authenticated Users` (or `Pre-Windows 2000 Compatible Access`, etc.) can read many objects in the directory (users, computers, groups, group memberships, SPNs, DACLs, etc.). So **BloodHound (SharpHound/bloodhound-python)** and `ldapsearch` do not use any special hacking exploit — they **legitimately collect the LDAP query results allowed for a single ordinary domain account and visualize them as a graph**.
- **"AD can be read" ≠ "everything can be read without limit"**:
  - Each object has a security descriptor and DACL, and items with sensitive properties such as password hashes or the `CONFIDENTIAL` flag (e.g., LAPS passwords, BitLocker recovery keys), explicit `Deny` ACEs, or `List Object` mode cannot be read with an ordinary account.
  - **LDAP collection vs remote host collection**: Among the data BloodHound collects, group memberships, ACLs, and Trusts come from **LDAP queries against the DC** alone, but "who is logged on to which server right now (Sessions)" or "who is in a specific server's local Administrators group" requires **direct SMB/RPC access to each individual host**.
  - So **"no lines showing in the BloodHound graph" does not mean the permission relationships do not exist — it can be a signal that the current account's collection scope or permissions are insufficient**.

### Check points
- Did you separate the objects and properties readable with the current account from the items not readable due to insufficient rights (`CONFIDENTIAL`, `Deny` ACEs, etc.)?
- Did you interpret directory (DC LDAP) collection results separately from individual endpoint (host sessions, local groups) collection results?
- Did you verify the directory relationships read from LDAP separately from the local policies and resource access rights on the actual target servers?
- References: [Active Directory Account Database](https://learn.microsoft.com/en-us/windows/win32/secauthn/account-database), [DACLs and ACEs](https://learn.microsoft.com/en-us/windows/win32/secauthz/dacls-and-aces), [BloodHound Documentation](https://bloodhound.specterops.io/)

---

## 4. DACL and ACE: not roles, but per-object permission lists

**💡 One-line analogy**: Every person, group, and computer in AD is its own unique **locker (object)**, and in front of each locker door hangs an **access list (`DACL`) stating "who can open this locker or change its nameplate", with one-line rules (`ACEs`) inside it**.

### Core principle
- **'Per-object' access rights, not global roles**: Names like `GenericAll` or `WriteDACL` are not global titles granted to an entire account — they are **permissions that a single ACE written in the DACL of a specific target object grants to a specific principal (Principal SID)**.
- **DACL evaluation structure**:
  ```text
  Object: CN=<target>,OU=<scope>,DC=<domain>
  DACL (order and inheritance reflected):
    ACE 1: DENY  <principal-A>  <specific-right>               (explicit deny takes priority)
    ACE 2: ALLOW <group-B>      <inherited-right>              (allow inherited from a parent OU)
    ACE 3: ALLOW <principal-C>  <object-specific-right-GUID>   (allow access to a specific property/control right)
  ```

### Comparison of the 4 core permissions (ACEs) that frequently appear in attack chains

| ACE permission name | Normal management purpose | Technical scope actually allowed | How it is abused in attack chains |
|---|---|---|---|
| **`GenericAll`** | Full delegated management of the target object | Read and write properties, create and delete child objects, **change the DACL and owner**, exercise all Extended Rights | If the target is a user: force a password change or Shadow Credentials; if a group: add yourself as a member; if a computer: configure RBCD |
| **`WriteDACL`** | Delegated management of the target object's security descriptor (DACL) | Not the right to edit properties directly, but you can **add a new `Allow` ACE to that object's DACL** | Write a new `GenericAll` ACE for yourself into the DACL (step 2), then take over the target object exactly as above |
| **`GenericWrite`** | Delegated modification of the target object's general properties | Allows **all property writes except DACL changes, plus Validated Writes** | Overwrite a user's/computer's `msDS-KeyCredentialLink` (Shadow Credentials) or `servicePrincipalName` (Targeted Kerberoasting) property |
| **`ForceChangePassword`** (`User-Force-Change-Password`) | Help desk support for resetting user passwords | An Extended Right GUID that **forces the target account's password to a new value without knowing the existing password** | Arbitrarily swap the password of a higher-privileged user or service account for immediate account takeover |

### Check points
- Instead of writing only the permission name (`GenericAll`, etc.), did you record it as a pair: **which principal (SID) has which right → against which target object (DN)**?
- Did you check directly granted ACEs, inherited ACEs coming down from parent OUs, and `Deny` priority?
- Did you distinguish the technical differences between `GenericAll`, `GenericWrite`, `WriteDACL`, and `ForceChangePassword` (Extended Right GUID), and the constraints per target object class (User/Group/Computer)?
- References: [MS-ADTS Access Rights](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/990fb975-ab31-4bc1-8b75-5da132cd4584), [DACLs and ACEs](https://learn.microsoft.com/en-us/windows/win32/secauthz/dacls-and-aces), [User-Force-Change-Password](https://learn.microsoft.com/en-us/windows/win32/adschema/r-user-force-change-password)

---

## 5. GPO, SYSVOL, and AdminSDHolder: policy distribution and protection ACLs

**💡 One-line analogy**: **GPOs** run on a pair — the head office's ledger (**`GPC`**) and the set of actual instruction files that every branch downloads from the shared bulletin board (**the `GPT` in `SYSVOL`**) — and **AdminSDHolder** is an **automatic guard system that, even if someone secretly swaps the locker lock of an executive (`Domain Admins`, etc.), force-resets it to the head office's standard lock every hour (`SDProp`)**.

### Core principle
- **The two halves of a GPO (`GPC` + `GPT`)**:
  - **GPC (Group Policy Container)**: an object stored inside the AD database that holds version numbers, state, and link metadata, and propagates through **AD replication**.
  - **GPT (Group Policy Template)**: the bundle of actual policy files, startup scripts, and Group Policy Preferences (GPP) files stored in each DC's `\\<domain>\SYSVOL\<domain>\Policies\{GUID}` share folder; in modern AD it replicates mainly via **DFSR** (FRS in legacy environments).
  - **Application conditions**: finding the GPO folder in SYSVOL does not mean the policy runs on every server. The client actually executes the policy only when **the Site, Domain, and OU links, enabled state, Security Filtering, WMI filters, and inheritance blocking** all line up.
- **The AdminSDHolder and SDProp mechanism**:
  - **Protected Groups** such as `Domain Admins`, `Enterprise Admins`, and `Administrators`, and their member objects (`adminCount=1`), have **normal OU permission inheritance automatically disabled** even when placed in child OUs.
  - The **SDProp** process on the DC holding the PDC Emulator role runs every 60 minutes by default and overwrites the DACLs of protected objects to be exactly the same as the DACL of the `CN=AdminSDHolder,CN=System,DC=...` template object.
  - So even with a `GenericAll` delegation in a child OU, you cannot touch the protected admin accounts inside it — a defensive effect. Conversely, if an attacker adds their own account to the DACL of the `AdminSDHolder` object itself, control over every admin account in the domain automatically propagates one hour later, becoming a persistence path.

### Check points
- When analyzing a GPO, did you connect the **GPC** in AD with the **GPT** in SYSVOL, and compute the **linked OUs, security filters, inheritance, and precedence** to identify the computers and users it actually applies to?
- Did you check the environment's AD DS version and SYSVOL replication method (DFSR vs legacy FRS)?
- Did you check whether the target account belongs to a protected group (`adminCount=1`) and thus has OU permission inheritance blocked by **AdminSDHolder / SDProp**?
- References: [Group Policy Overview](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-overview), [Group Policy Storage](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/policy/group-policy-storage), [AdminSDHolder: Protected Accounts and Groups](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)

---

## 6. Domain and Forest Trust: read the trust direction and access direction in reverse

**💡 One-line analogy**: **"Company A trusts Company B's employee badge issuance office (`A trusts B`)"** means — opposite to the arrow's direction — that **Company B's employees can wear their own badges and request to enter Company A's building (`B accesses A`)**. But whether Company A's vault door actually opens is decided separately by **the access list (ACL) in front of Company A's vault door**.

```mermaid
flowchart LR
    A["🏢 Domain A<br/>(Trusting / Resource Domain)"]
    B["🏢 Domain B<br/>(Trusted / Account Domain)"]
    A -->|"① Trust direction (A trusts B)<br/>A believes B's DC identity checks"| B
    B -->|"② Access-request direction (B → A)<br/>B's principals request access to A's resources"| R["🗄️ Domain A's resources"]
    R -->|"③ Does A's resource DACL have<br/>an allow ACE for B's principals?"| X{"Final Allow or Deny"}
```

### Core principle: 4 steps to read Trust without confusion
1. **The trust direction and the access direction are opposite**:
   - **Fixed sentence**: **"When A (the trusting domain) trusts B (the trusted domain), users of B can request access to A's resources."**
   - When looking at `Inbound` / `Outbound` labels in management tools or BloodHound, always fix the reference domain clearly and translate as **"who believes whose identity guarantees?"** to avoid mistakes.
2. **Trust (authentication path) ≠ automatic authorization**:
   - A Trust is merely an **authentication bridge** meaning "Domain A accepts the tickets and authentication issued by Domain B's DC". Actual access only works if there is an ACE allowing Domain B users/groups (or `Authenticated Users` / `Everyone`) in the ACLs of Domain A's servers or share folders.
3. **One-way/two-way vs transitivity**:
   - **Direction**: distinguish whether it is one-way or two-way (two one-way trusts combined).
   - **Transitivity**: whether A automatically trusts C when A trusts B and B trusts C. Tree-Root / Parent-Child Trusts inside the same Forest are **two-way transitive by default**, but External Trusts with outside domains are **non-transitive**.
4. **Check the defense filters (SID Filtering & Selective Authentication)**:
   - External and Forest Trusts have **SID Filtering (Quarantine)** applied by default, so even if a compromised Domain B secretly inserts Domain A's `Domain Admins` SID into a ticket's `SIDHistory`, it is filtered at the boundary. (However, SID Filtering is not applied by default between Domains inside the same Forest, so `ExtraSids` attacks can work.)
   - On Trusts with **Selective Authentication** enabled, only principals explicitly granted the `Allowed to Authenticate` right can cross over to Domain A's resources.

### Check points
- Did you fix the direction of every Trust relationship exactly with the sentence **"A trusts B → therefore principals of B can request access to A's resources"**?
- Did you verify the existence of the Trust (authentication possibility) separately from the actual DACL allow rules on the destination resources?
- Did you check **one-way/two-way (Direction)** and **transitive/non-transitive (Transitivity)** as separate properties, and also inspect **SID Filtering, Selective Authentication, DNS conditional forwarders, and firewalls**?
- References: [Windows Authentication Concepts](https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/windows-authentication-concepts), [MS-ADTS trustDirection](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/5026a939-44ba-47b2-99cf-386a9e674b04), [Active Directory logical model](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/understanding-the-active-directory-logical-model)

---

## Closing: from architecture basics to real attack chains

When reading an AD attack chain, restore the normal design before the tool names. If you check in order — **which boundary (Forest/Domain/OU) the principal is in → which protocol (Kerberos/NTLM) it authenticated with → which ACE on which object creates the permission → how far GPOs and Trusts propagate that relationship** — you can precisely separate real attack paths from mere directory relationships. To see how real attack chains actually run next, read the two posts below in order.
- [[Windows AD Penetration - Three Credential Pivoting and Privilege Escalation Techniques|Windows AD Penetration — Three Credential Pivoting and Privilege Escalation Techniques]]
- [[AD Kerberos Chain Attacks - Taking Over the DC via Delegation Abuse and Token Impersonation|AD Kerberos Chain Attacks — Taking Over the DC via Delegation Abuse and Token Impersonation]]