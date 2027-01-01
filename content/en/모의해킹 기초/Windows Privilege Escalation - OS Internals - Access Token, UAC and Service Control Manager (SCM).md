---
title: "Windows Privilege Escalation — OS Internals: Access Token, UAC, and Service Control Manager (SCM)"
description: "Explains the OS internals needed to judge Windows local privilege escalation — Access Token, UAC, Integrity Level, and the Service Control Manager (SCM)."
tags:
  - Windows Security
  - Privilege Escalation
  - Access Token
  - UAC
  - Service Security
---

> [!summary] ⏱️ 5-Second Key Summary
> - **One-line analogy**: Windows local privilege escalation is not just about checking **"whether the account belongs to the Administrators group"** — it is the process of checking whether the **Access Token** your current process carries is in a **locked state inside a wallet (UAC Filtered Token)** or **ready to use (Elevated Token)**, what **handling-grade labels (Integrity Level / MIC)** are attached to the card and the door, and whether you can modify and restart the background services that the **building manager (SCM)** runs with high privileges.
> - **Core principle**: When accessing an object, Windows **① evaluates the MIC (Integrity Level such as `NoWriteUp`) first**, then checks the **② DACL (matching the token's User/Group SIDs against the object's ACEs)**, and for system-level privileged operations it separately checks **③ whether the Privileges in the token are enabled**.
> - **Core check points**: An `Unquoted Service Path` (a path with spaces and no quotes) or a red warning from `WinPEAS` is not a vulnerability based on string shape alone; you must cross-verify that **① actual write permission on the intermediate path/target + ② the high-privilege service's run account + ③ a service restart (or reboot) trigger** are all satisfied.

If account, permission, and terminal concepts are still unfamiliar, read [[IT Basics Before Pentesting - Operating Systems, Files and Permissions, Terminal|IT Basics Before Pentesting — Operating Systems, Files and Permissions, Terminal]] first. To understand Windows local privilege escalation, you need to know the structure Windows uses to decide "what it allows whom" before looking at the results tools show. This post pairs with the [[Linux Privilege Escalation - OS Internals - SUID, Capabilities, PATH, cron and systemd|Linux Privilege Escalation — OS Internals: SUID, Capabilities, PATH, cron, and systemd]] post on a per-OS basis, connecting Access Token, UAC, and Service Control Manager (SCM) in one flow. While the existing OSCP posts cover attacks targeting domain accounts, this post covers how privileges change from a single account on a local machine. For domain authentication and permission structure, see [[AD Architecture Basics Before the Attack Chain - Kerberos, NTLM, DACL-ACE, GPO-SYSVOL and Domain Trusts|AD Architecture Basics Before the Attack Chain — Kerberos, NTLM, DACL/ACE, GPO/SYSVOL, and Domain Trusts]], and the checks below apply only to targets you have **explicitly been authorized** to test.

```mermaid
flowchart LR
    P["🖥️ Process or thread<br/>(Primary / Impersonation Token)"] --> T["🪪 Access Token (security context)"]
    T --> U["User SID & Group SIDs<br/>(identity and group memberships)"]
    T --> V["Privileges list<br/>(whether SeDebugPrivilege etc. is enabled)"]
    T --> I["Integrity SID<br/>(Low / Medium / High / System)"]

    O["🔒 Securable objects (files, registry, services)"] --> L["Mandatory Label in the SACL<br/>(object integrity level)"]
    O --> D["ACE list in the DACL<br/>(allow/deny access control entries)"]

    I --> M{"Step 1: MIC check<br/>(default NoWriteUp policy)"}
    L --> M
    M -->|"Pass"| A{"Step 2: DACL check<br/>(SID vs ACE matching)"}
    U --> A
    D --> A
    A -->|"For privileged operations"| Q{"Step 3: Privilege check<br/>(is it Enabled?)"}
    V --> Q
```

---

## Windows Privilege Escalation at a Glance — Comparison of the Core Internal Structures

| Internal structure element | One-line analogy | Core information it holds / role | Common misjudgments (false-positive causes) | Key check commands |
|---|---|---|---|---|
| **1. Access Token** | A real-time access card the process carries around its neck | Security context such as `User SID`, `Group SIDs`, `Privileges`, `Integrity SID` (Primary vs Impersonation) | Judging the current process token's actual active privileges from only the group memberships seen with `net user` | `whoami /all`, `whoami /user`, `whoami /groups`, `whoami /priv` |
| **2. UAC (User Account Control)** | Keeping the admin card in a locked wallet (Filtered) normally and taking it out only upon approval (Elevated) | In Admin Approval Mode, logon creates **two tokens — Filtered Token (Medium) and Elevated Token (High)** — and runs them separately | Assuming the current shell holds an Elevated Token just because you logged in with an administrator account | `whoami /groups` (check `Enabled` vs `Use for deny only` for `BUILTIN\Administrators`) |
| **3. Integrity Level & MIC** | A separate 'handling integrity grade label' attached to the access card and the door | Works before the DACL check, blocking lower-grade subjects from modifying higher-grade objects (`NoWriteUp`) | Equating `Integrity Level` with the `Privilege` list, or judging writability from the DACL alone | `whoami /groups` (check the Mandatory Label), `icacls <path>` |
| **4. SCM and the service database** | The building manager overseeing registration, start, and stop of all background programs | Manages the service run account (`ObjectName`) and path (`ImagePath`) based on `HKLM\SYSTEM\CurrentControlSet\Services` | Blurring the three separate ACLs — service DACL, registry ACL, and the executable's on-disk ACL — into one judgment | `sc.exe qc <service-name>`, `sc.exe sdshow <service-name>`, `Get-CimInstance Win32_Service` |
| **5. Unquoted Service Path** | A notation that writes an address with spaces without quotes, making the lookup stop at each earlier word in turn | `CreateProcess` searches earlier candidates (`C:\Program.exe` etc.) in order, splitting on spaces | Reporting it as a high-risk vulnerability **just because quotes are missing, even without write permission on intermediate folders or service restart permission** | Verify write permission on intermediate paths with `wmic service get name,pathname,startmode` / `icacls` |

---

## 1. Access Token — The Access Card a Process Carries Around

**💡 One-line analogy**: An Access Token is a **real-time access card** the process carries around its neck inside the building. The card lists **your employee number (`User SID`), your department memberships (`Group SIDs`), and special work permits (`Privileges`)**, and every time you open a door, the security system reads this card to decide whether you pass.

### Core principles
- **Primary Token vs Impersonation Token**:
  - When a user logs on successfully, Windows (LSASS) creates a token holding the user's security context. The processes that user runs carry the **Primary Token** by default.
  - A thread normally runs under the process's primary token, but while it temporarily performs work on behalf of a client that sent a pipe, RPC, or web request, it can attach and use an **Impersonation Token** on that thread.
  - Therefore, do not judge from the static account information shown by `net user` alone; you must check **the contents of the token actually attached to your current process/thread**.
- **The difference between DACL access checks and Privileges**:
  - When accessing a **Securable Object** such as a file, registry key, or service, the token's `User SID` and `Group SIDs` are matched against the **ACEs (Access Control Entries)** inside the object's **DACL (Discretionary Access Control List)**.
  - By contrast, system-level privileged operations such as shutting down the system, loading a driver, debugging another process (`SeDebugPrivilege`), and token impersonation (`SeImpersonatePrivilege`) are checked separately from SID-based DACL checks: whether the privilege is present in the **token's `Privileges` list**.
  - *Note*: If a privilege already present in the token is `Disabled`, the process can call the `AdjustTokenPrivileges()` API to enable it. A privilege that has been **Removed** from the token entirely cannot be turned on by the process itself.

```powershell
# Check the current process token's User SID, Group SIDs (and Integrity Label), and Privileges all at once
whoami /all
```

### Check points
- Have you checked the current process's security context piece by piece with `whoami /user`, `whoami /groups`, and `whoami /priv`?
- Have you distinguished the account's static group memberships (`net user`) from the **SID and Privileges actually included and enabled in the current process token**?
- When checking service or network daemon processes, did you also consider the context in which threads handle **Impersonation Tokens** (`SeImpersonatePrivilege`, etc.)?
- References: [Microsoft Learn — Access Tokens](https://learn.microsoft.com/windows/win32/secauthz/access-tokens), [Microsoft Learn — Access Control Model](https://learn.microsoft.com/windows/win32/secauthz/access-control-model)

---

## 2. UAC — The Device That Keeps the Admin Token Locked Away Normally

**💡 One-line analogy**: UAC (User Account Control) is a **double safety device: it keeps the admin master card in a locked wallet (Filtered Token) for everyday use like an ordinary employee badge, and only at the moments that truly require it does it let you take out and use the master card (Elevated Token) after verifying your identity (a consent or credential prompt)**.

```mermaid
flowchart TD
    Login["👤 Logon by a user in the local Administrators group<br/>(Admin Approval Mode enabled)"] --> Split["LSASS creates two linked tokens (Linked Tokens)"]
    Split --> Filtered["🪪 Filtered Token (restricted token)<br/>• BUILTIN\\Administrators SID: Use for deny only<br/>• Most admin Privileges removed<br/>• Integrity Level: Medium<br/>👉 Assigned to the default desktop (explorer.exe) and ordinary shells"]
    Split --> Elevated["👑 Elevated Token (full elevated token)<br/>• BUILTIN\\Administrators SID: Enabled<br/>• Admin privileges such as SeDebugPrivilege kept<br/>• Integrity Level: High<br/>👉 Assigned to admin processes that went through the UAC approval flow"]
```

### Core principles: Filtered Token vs Elevated Token compared
When you log on with an account in the Administrators group under Admin Approval Mode, Windows creates **two linked tokens (Linked Tokens)**.

| Aspect | **Filtered Token (ordinary execution)** | **Elevated Token (run with admin privileges)** |
|---|---|---|
| **`BUILTIN\Administrators` SID state** | `Use for deny only` (not used for allow conditions, only for matching deny ACEs) | `Enabled, Enabled by default, Group owner` (full Administrators group privileges enabled) |
| **Privileges list** | Only minimal default privileges such as `SeChangeNotifyPrivilege` and `SeShutdownPrivilege` remain; admin privileges are removed | Includes admin privileges such as `SeDebugPrivilege`, `SeTakeOwnershipPrivilege`, and `SeBackupPrivilege` |
| **Integrity Level** | **Medium** Integrity (`S-1-16-8192`) | **High** Integrity (`S-1-16-12288`) |

- **Credential prompt vs consent prompt**:
  - The **Credential Prompt (`Over the Shoulder`)** shown to a **Standard User** asks for a separate administrator ID/password and launches the new process under that administrator's security context.
  - The **Consent Prompt** shown to an **Administrator** approves the use of the already-created linked **Elevated Token**.

### Check points
- Have you recorded separately the fact that the target account belongs to the Administrators group and **whether the currently running shell process actually uses an Elevated Token**?
- Since tokens are inherited from parent to child processes, have you checked **which token state the shell that ran the assessment tool was in**?
- Did you consider that UAC policy registry settings (`EnableLUA`, `ConsentPromptBehaviorAdmin`, `FilterAdministratorToken`) change prompt behavior and whether tokens are split?
- References: [Microsoft Learn — How User Account Control works](https://learn.microsoft.com/windows/security/application-security/application-control/user-account-control/how-it-works), [Microsoft Learn — User Account Control](https://learn.microsoft.com/windows/security/application-security/application-control/user-account-control/)

---

## 3. Integrity Level and MIC — A Protection Property Separate from the Privilege List

**💡 One-line analogy**: If the Access Token is the **access card** listing your identity and permits, the Integrity Level is a **'handling grade sticker (Low, Medium, High, System)'** attached separately to the card and the security door. A door with a sticker graded higher than yours cannot be modified at will even if your name is on the list (DACL) — that is `NoWriteUp`.

### Core principles
- **MIC (Mandatory Integrity Control) is evaluated first**:
  - The subject's Integrity SID is inside the Access Token, and the object's (file, process, registry) integrity label is stored in the **Mandatory Label ACE of the SACL (System Access Control List)** (if there is no explicit label, it is treated as Medium by default).
  - The Windows kernel (Security Reference Monitor) **evaluates the MIC policy before performing the ordinary DACL allow/deny checks**.
  - Because of the default **`NoWriteUp`** policy, a process with a lower Integrity Level (e.g., `Low` or `Medium`) **cannot write, modify, or terminate (`WRITE_DAC`, `PROCESS_VM_WRITE`, etc.) processes or files carrying a higher Integrity Level (e.g., `High` or `System`)**. Even if the DACL allows that user to write, the MIC blocks it first.
- **Do not confuse the Access Token with the Integrity Level**:
  - Because UAC-elevated processes run at `High Integrity` and standard user processes run at `Medium Integrity`, people often mistake the two for the same concept.
  - However, the **Access Token is the full security context holding identity (SID) and privileges (Privileges)**, while the **Integrity Level is a single security property attached to that token and to objects, used for MIC (mainly write-blocking) decisions**.

```powershell
# Check the current token's Mandatory Label (Integrity Level) (bottom of the whoami /groups output)
whoami /groups | findstr /i "Mandatory Label"

# Check a specific file/folder's DACL and its configured Integrity Label
icacls "C:\Program Files\Vendor App"
```

### Check points
- In your report or notes, did you avoid blurring `Integrity Level` into the `Privilege` level and instead state it precisely as a **MIC (Mandatory Integrity Control) property**?
- Even when the object's DACL permissions look sufficient, did you check the **object's integrity label (Mandatory Label) together with the current token's Integrity Level (the `NoWriteUp` constraint)**?
- While understanding the correlation between `High Integrity` and admin privileges, did you **interpret the token's SID/Privilege checks and the MIC decision separately**?
- References: [Microsoft Learn — Mandatory Integrity Control](https://learn.microsoft.com/windows/win32/secauthz/mandatory-integrity-control), [Microsoft Learn — Integrity Levels](https://learn.microsoft.com/windows/win32/secauthz/integrity-levels)

---

## 4. SCM and the Service Database — The Manager of Background Programs

**💡 One-line analogy**: The Service Control Manager (**SCM**, `services.exe`) is the **building manager** that keeps the registry of every piece of background equipment (service) in the building and starts them running. If a piece of equipment runs with high privileges (`LocalSystem`), you must check three places separately: **① the permission to ask the manager to change its settings (service DACL), ② the management ledger drawer permission (registry ACL), and ③ the lock on the equipment room door (executable/folder ACL)**.

### Core principles: separating the 3 access-control points around services
The service database managed by the SCM is stored under the registry key `HKLM\SYSTEM\CurrentControlSet\Services\<service-name>`. When looking for privilege escalation potential, never mix the **3 control points (ACLs)** below into one — check each separately.

| Check point | Where it is stored/managed | Key registry values / permission meaning | Privilege escalation scenario when vulnerable | Example check commands |
|---|---|---|---|---|
| **① The service's own DACL** | SCM security descriptor | `SERVICE_CHANGE_CONFIG`, `WRITE_DAC`, `SERVICE_START`/`STOP` | An ordinary user can swap the executable path with `sc.exe config <name> binpath= ...` and restart the service | `sc.exe sdshow <service-name>` / PowerShell `Get-Acl` |
| **② The service registry key ACL** | `HKLM\SYSTEM\CurrentControlSet\Services\<service-name>` | `ImagePath` (run path), `ObjectName` (run account: `LocalSystem`, etc.), `Start` (start type) | An ordinary user edits the `ImagePath` value in the registry directly, then high-privilege code runs at reboot/restart | `Get-Acl "HKLM:\SYSTEM\CurrentControlSet\Services\<service-name>" \| Format-List` |
| **③ The executable binary and parent-folder ACLs** | File system (the path `ImagePath` points to) | Overwriting the file (`W`/`M`/`F`) or file-creation permission on parent/intermediate folders | Replacing the `.exe` that `ImagePath` points to or a loaded `.dll`, or creating a file at an intermediate path of an Unquoted Path | `icacls "C:\Program Files\Vendor App\service.exe"` |

### Check points
- Have you checked the target service's **`ImagePath` (run path), `Start` (start type), and `ObjectName` (run account: `LocalSystem`, etc.)** together?
- Have you checked the three separately — **the service DACL (configuration-change permission), the registry key ACL, and the executable/directory file-system ACL**?
- Have you evaluated whether the current user has **permission to start/stop the service (`SERVICE_START`/`SERVICE_STOP`)**, or how the `AUTO_START` setting and reboot conditions work?
- References: [Microsoft Learn — Database of Installed Services](https://learn.microsoft.com/windows/win32/services/database-of-installed-services), [Microsoft Learn — Service Control Manager](https://learn.microsoft.com/windows/win32/services/service-control-manager)

---

## 5. Unquoted Service Path — Judge by Exploitation Conditions, Not by String Shape

**💡 One-line analogy**: It is like a courier who, seeing the unquoted address `C:\Program Files\Vendor App\Sub Folder\service.exe`, stops at every space and **checks in order: 'Is there a `C:\Program.exe`? → Is there a `C:\Program Files\Vendor.exe`?'** But if **you cannot place a fake parcel box (write a file) at any of those stops, and you have no way to send the delivery truck out again (restart the service)**, no real accident happens.

```mermaid
flowchart TD
    Path["ImagePath: C:\\Program Files\\Vendor App\\Sub Folder\\service.exe<br/>(contains spaces + no quotes applied)"] --> Try1["1st search: C:\\Program.exe<br/>(does an ordinary user have write permission at the C:\\ root?)"]
    Try1 -- "No (default protection)" --> Try2["2nd search: C:\\Program Files\\Vendor.exe<br/>(does an ordinary user have write permission in C:\\Program Files\\?)"]
    Try2 -- "No (default protection)" --> Try3["3rd search: C:\\Program Files\\Vendor App\\Sub.exe<br/>(is there write permission in C:\\Program Files\\Vendor App\\?)"]
    Try3 --> Cond{"Verify the 3 essential conditions for real privilege escalation"}
    Cond --> C1["Condition 1: The service runs with high privileges (LocalSystem, etc.)"]
    Cond --> C2["Condition 2: The current account has write (file-creation) permission at at least 1 of the intermediate candidate paths above"]
    Cond --> C3["Condition 3: There is permission to restart the service (Start/Stop), or a reboot + AutoStart condition exists"]
```

### Core principles: telling a plain string pattern apart from a real privilege escalation vulnerability
When the SCM passes an `ImagePath` containing spaces to `CreateProcessW` without quotes (`"..."`), Windows can interpret the spaces as separators between the executable path and arguments, so — as in the diagram above — it searches the earlier candidates in turn.

However, **a path with spaces and missing quotes alone is never a real privilege escalation vulnerability.** To count it as actually exploitable, all of the conditions below must be met.
1. **High-privilege execution context**: the service must run with higher privileges than the current user (e.g., `LocalSystem`).
2. **Write permission on an intermediate path**: among the intermediate directories where the path gets cut at a space — `C:\`, `C:\Program Files\`, or `C:\Program Files\Vendor App\` — the current ordinary user must have **write permission (`W`, `M`, `F`, `AD`/`WD`) to create an executable (`Program.exe`, `Vendor.exe`, `Sub.exe`) in at least one of them**. *(Under Windows default settings, creating files at the `C:\` root and writing to `C:\Program Files\` are often not allowed for ordinary users.)*
3. **Execution trigger (restart or reboot)**: after planting the file, you must have **service start/stop permission** to make the service start again, or the start type must be `Auto` with a realistic system reboot opportunity.

```powershell
# 1. List non-default service paths (excluding C:\Windows\) that have no quotes and contain spaces
Get-CimInstance Win32_Service | Where-Object {
    $_.PathName -and $_.PathName -notmatch '^"' -and $_.PathName -notmatch '^C:\\Windows\\' -and $_.PathName -match ' '
} | Select-Object Name, StartName, StartMode, State, PathName

# 2. Manually verify actual write permission (icacls) on each parent/intermediate directory of the identified paths
icacls "C:\"
icacls "C:\Program Files"
icacls "C:\Program Files\Vendor App"
```

### Check points
- Have you checked whether the `ImagePath` contains spaces and the executable path is not wrapped in quotes?
- Have you verified the **current user's actual file-creation/write permission** in the ACL (`icacls`) of each intermediate directory candidate?
- Have you checked whether there is **service restart permission (`SERVICE_STOP`/`SERVICE_START`) or a system reboot + `AUTO_START` opportunity**?
- Even when the essential exploitation conditions above (especially write permission on intermediate directories) are missing, did you avoid **overstating a simple missing quote as a high-risk privilege escalation vulnerability?** (Without write permission, classify it as a 'defensive coding/configuration improvement recommendation (Informational/Low)'.)
- References: [Microsoft Learn — CreateProcessW](https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw), [Microsoft Learn — Service Security and Access Rights](https://learn.microsoft.com/windows/win32/services/service-security-and-access-rights)

---

## 6. Reading WinPEAS Results as Clues, Not as Evidence

**💡 One-line analogy**: An automation tool like `WinPEAS` is an **initial inspection assistant** that quickly walks the whole building and writes down every suspicious door handle and access card. The assistant marking things in red highlighter does not mean those doors actually open, so you must check the handles yourself against the **token, MIC, and SCM 3-step criteria**.

### Manual verification matrix by main WinPEAS output area

| WinPEAS output section | Key columns to record separately by hand | Decisive questions that filter out false positives |
|---|---|---|
| **Token / Privileges information** | ① User/Group SID enabled state<br/>② UAC Filtered vs Elevated<br/>③ Integrity Level (`Medium`/`High`/`System`)<br/>④ Privileges that can be enabled (`SeImpersonate`, `SeDebug`, etc.) | Is the account in the Administrators group but currently tied to a **Filtered Token (`Medium`)**? |
| **Services Information** | ① Service run account (`ObjectName`)<br/>② Separation of service DACL / registry ACL / file and folder ACL<br/>③ Start type (`StartMode`) and the current user's start/stop permission | Can the **current token (and Medium Integrity) actually write a file or change settings at the flagged path?** And **can you restart the service?** |

### Check points
- When organizing token-related findings, did you record **the token's SID/Privileges, UAC elevation state, and Integrity Level** in separate columns?
- For each service-related candidate, did you cross-verify the **run account, the exact writable location, configuration-change permission, and restart possibility**?
- Did you use the automation tool's red/yellow highlighted items as a **priority list for manual verification**, not as final conclusions?
- References: [PEASS-ng — Windows Local Privilege Escalation checks](https://github.com/peass-ng/PEASS-ng/tree/master/winPEAS), [Microsoft Learn — GetTokenInformation](https://learn.microsoft.com/windows/win32/api/securitybaseapi/nf-securitybaseapi-gettokeninformation)

---

## Wrap-up

Windows local privilege escalation cannot be explained by a single 'is it an administrator account?' question.
1. The **Access Token (User/Group SIDs and Privileges)** the current process carries
2. The **Filtered Token vs Elevated Token** that **UAC** splits apart
3. The **MIC Integrity Level (`NoWriteUp`)** that controls writes before the DACL
4. The **SCM's 3 ACLs (service, registry, file system) and the restart trigger** that manage background services

When you read these four internal structures separately in order, even the vast output of `WinPEAS` turns into a clear hypothesis-verification table, and you can precisely separate truly exploitable high-risk paths from mere configuration traces.