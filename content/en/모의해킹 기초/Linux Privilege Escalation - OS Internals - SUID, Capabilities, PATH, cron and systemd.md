---
title: "Linux Privilege Escalation — OS Internals: SUID, Capabilities, PATH, cron, and systemd"
description: "Explains the OS internals that make Linux local privilege escalation possible — SUID, Capabilities, PATH, cron, and systemd — along with the protection conditions that filter out false positives."
tags:
  - Linux Security
  - Privilege Escalation
  - Operating System
  - Process Privileges
  - Security Assessment
---

> [!summary] ⏱️ 5-Second Key Summary
> - **One-line analogy**: Linux local privilege escalation is not about memorizing magic-wand commands, but a tracking game that finds the chain of connections showing **how a process with high privileges (EUID=0 or a privileged Capability) reads and executes a file you can modify (a writable point) through some errand runner (PATH, the loader, cron, or systemd)**.
> - **Core principle**: For privilege escalation to actually succeed, three elements must stay unbroken: **① a high-privilege execution subject (SUID/Capabilities/root services) + ② a path/file the attacker can control (write/hijack) + ③ a trigger that actually executes and applies the change (a call, a scheduled time, or a restart)**.
> - **Core check points**: The red and yellow highlights from `linPEAS` are not confirmed vulnerabilities but **a list of hypotheses to verify**, and you can filter out false positives only by cross-checking kernel/loader protection conditions such as `nosuid`, `no_new_privs`, `secure-execution mode (LD_PRELOAD ignored)`, and `hidepid` alongside them.

If account, permission, and terminal concepts are still unfamiliar, read [[IT Basics Before Pentesting - Operating Systems, Files and Permissions, Terminal|IT Basics Before Pentesting — Operating Systems, Files and Permissions, Terminal]] first. Linux local privilege escalation is not about blindly running whatever a tool flags, but about tracing **what the kernel and service managers look up and execute, and with whose privileges**. The existing posts in the `OSCP` folder focus on Windows Active Directory (AD) and domain account attacks, and this blog had no post explaining the OS internals of Linux local privilege escalation as one flow. This post connects SUID, Capabilities, execution paths, `/proc`, cron, and systemd to lay out the criteria for reading automation output. All checks and verification apply only to targets you own or have explicitly been **authorized** to test.

```mermaid
flowchart TD
    Start["🔍 Three-step chain for verifying Linux local privilege escalation hypotheses"] --> Step1["① Identify the high-privilege execution subject (Who)<br/>• SUID (switches to EUID=0)<br/>• File Capabilities (CAP_SETUID, etc.)<br/>• root-owned cron / systemd units"]
    Step1 --> Step2["② Check name resolution and file reference boundaries (What & Where)<br/>• Relative-path commands ($PATH hijacking)<br/>• Shared libraries (RPATH / RUNPATH / LD_*)<br/>• Write permission on called scripts, configs, and parent directories"]
    Step2 --> Step3["③ Verify kernel/loader restrictions and execution triggers (When & Guardrails)<br/>• nosuid / no_new_privs / secure-execution blocking<br/>• Whether a scheduled run actually comes due or the service can be restarted"]
    Step3 --> Result["🎯 Confirm a reproducible real privilege escalation path (remove false positives)"]
```

---

## Linux Privilege Escalation at a Glance — Comparison of the 6 Internal Structures

| Internal structure element | One-line analogy | Core operating principle | Common misjudgments (false-positive causes) | Key check commands |
|---|---|---|---|---|
| **1. RUID / EUID & SUID** | Swapping to the file owner's master pass only when passing through a specific door | At `execve()`, switches the process's **EUID (effective UID)** to the file owner (e.g., `root=0`) and performs permission checks | Overlooking SUID on shell scripts (ignored by the Linux kernel), `nosuid` mounts, and environments with `no_new_privs` set | `id`, `grep Uid /proc/$$/status`, `find / -perm -4000 -type f` |
| **2. Capabilities** | Splitting a master key ring into individual keys per function and handing out only what is needed | Even when `EUID!=0`, allows the privileged fragments granted in the file/process's Permitted and Effective sets | Overstating plain `cap_net_raw` etc. as outright root takeover, or not checking `nosuid` or input controls | `getcap -r / 2>/dev/null`, `getpcaps <PID>`, `grep Cap /proc/$$/status` |
| **3. `PATH` / `LD_*` / `RPATH`** | Reading a name-only errand note and searching lockers from the front in order | Commands without a slash (`/`) are searched in `$PATH` order; libraries in `RPATH` → `LD_LIBRARY_PATH` → `RUNPATH` order | Overlooking that **secure-execution mode turns on for SUID/Capabilities executions and ignores `LD_PRELOAD` and `LD_LIBRARY_PATH`** | `echo $PATH`, `type -a`, `readelf -d <bin>`, `ldd <bin>` |
| **4. `/proc` filesystem** | A real-time glass window looking into running processes | The kernel exposes each PID's `cmdline` (arguments), `environ` (initial environment), `fd` (open files), and `status` as virtual files | Getting stuck on permission errors without knowing about `hidepid=1/2` mount options or ptrace/LSM restrictions, and overlooking that runtime environment variable changes are not reflected | `tr '\0' ' ' < /proc/<PID>/cmdline`, `ls -l /proc/<PID>/fd` |
| **5. `cron` scheduler** | Stamping the designated person's seal and executing work orders at set times | Runs commands/scripts periodically in the user context written in `/etc/crontab`, `/etc/cron.d/*`, etc. | Finding a writable script but missing that it is commented out or inactive, or ignoring cron's restricted default `$PATH` | `cat /etc/crontab`, `ls -la /etc/cron*`, `crontab -l` |
| **6. `systemd` services** | The official operating instruction sheet defining a service's run account, command, and environment | Merges the unit file and drop-ins and runs `ExecStart` etc. with `User=` (default `root`) privileges | Editing the unit file on disk but having no way to trigger `daemon-reload` or a service restart as an unprivileged user | `systemctl cat <unit>`, `systemctl show <unit> -p User,FragmentPath,DropInPaths` |

---

## 1. RUID and EUID — The Execution Identity That setuid Changes

**💡 One-line analogy**: Normally you wear your own ordinary employee badge (**RUID**) around your neck, but only while running a special vault program (**a SUID binary**) do you temporarily switch to the vault owner's administrator pass (**EUID=0**).

```mermaid
flowchart LR
    A["Ordinary user execution<br/>(RUID=1000, EUID=1000)"] --> B{"Does the root-owned binary<br/>have the setuid(4000) bit?"}
    B -- "No" --> C["Keep the existing identity<br/>(RUID=1000, EUID=1000)"]
    B -- "Yes" --> D{"Are there restrictions such as a nosuid mount / no_new_privs /<br/>script files?"}
    D -- "Yes (switch ignored)" --> C
    D -- "No" --> E["Apply the file owner's identity<br/>(RUID=1000, EUID=0, SUID=0)"]
    E --> F["The kernel checks most file/process<br/>permissions against EUID(0)"]
```

### Core principles
- **The roles of the 4 UIDs (the `Uid:` lines in `/proc/$$/status`)**:
  - **RUID (Real UID)**: Shows which original user actually started this process.
  - **EUID (Effective UID)**: The key criterion that decides under which identity the kernel checks file/process access permissions right now. (For filesystem access, FSUID is strictly used, but it usually follows EUID.)
  - **SUID (Saved set-user-ID)**: A value kept so that a program can temporarily lower its effective privileges (EUID) and then restore them to the original privileges.
- **`execve()` and the EUID switch**: When an ordinary user (`UID=1000`) runs a set-user-ID executable file owned by `root(UID=0)`, during the `execve()` system call the process's **EUID is set to `0`, the file owner**. The RUID stays `1000`, but because the EUID — the main criterion for permission checks — becomes `0`, the process can perform root-privileged operations.
- **4 representative conditions where privilege escalation fails even with the SUID bit set**:
  1. **Shell scripts (`#!`)**: For security reasons such as race conditions, the Linux kernel ignores the setuid bit on script files.
  2. **`nosuid` mount option**: If the filesystem where the target file resides (e.g., `/tmp`, `/home`, NFS mounts) is mounted with the `nosuid` option, the privilege switch does not happen.
  3. **`PR_SET_NO_NEW_PRIVS` (`no_new_privs`)**: If `no_new_privs` is turned on for the parent process by containers, sandboxes, systemd security settings, etc., the SUID switch is blocked.
  4. **Safely written binaries**: A well-behaved binary that strictly controls input, calls external commands only by absolute path, and fully drops privileges right after privileged work (e.g., with `setresuid()`) has no abuse path even with SUID set.

```bash
# 1. Check the current process's Real / Effective / Saved / Filesystem UID
id
grep -E '^Uid:|^Gid:|^NoNewPrivs:' /proc/$$/status

# 2. Search for SUID(4000) regular files on the system and cross-check mount options (whether nosuid is set)
find / -perm -4000 -type f -exec ls -ld {} + 2>/dev/null
findmnt -no TARGET,OPTIONS
```

### Check points
- Have you precisely distinguished the current process's **Real / Effective / Saved / Filesystem UID** using `id` and the four `Uid:` values in `/proc/$$/status`?
- In the results of `find / -perm -4000 -type f 2>/dev/null`, have you checked the file owner, whether it is a distribution default package, and whether it is in a non-standard path (`/opt`, `/usr/local`, etc.)?
- Have you checked the **`nosuid` mount status** of the filesystem where the target binary resides with `findmnt -no TARGET,OPTIONS`?
- Have you traced not only the SUID binary itself but also the **write permissions of the commands, configuration files, and shared libraries that the binary internally calls**?
- References: [Linux man-pages — execve(2)](https://man7.org/linux/man-pages/man2/execve.2.html), [Linux man-pages — credentials(7)](https://man7.org/linux/man-pages/man7/credentials.7.html), [GTFOBins — SUID context](https://gtfobins.github.io/#+suid)

---

## 2. Capabilities — Dividing root Privileges into the Fragments You Need

**💡 One-line analogy**: If the traditional Unix `root` is a **master key ring** that opens every door in the building, Linux Capabilities **split that ring into individual keys per function — a 'network socket key (`cap_net_raw`)', an 'identity-change key (`cap_setuid`)' — and hand out only the fragments you need**.

### Core principles
- **Privileged fragments that work without EUID=0**: Thanks to Capabilities, even when a process's EUID is not `0(root)`, it can perform specific privileged operations according to the capabilities granted in the executable's extended attribute (`security.capability`) and the process sets (**Permitted, Effective, Inheritable, Bounding, Ambient**) computed at `execve()` time.
- **The combination of general-purpose binaries and dangerous Capabilities**:
  - It is normal for a single-purpose tool to carry minimal privileges, such as the `cap_net_raw=ep` granted to `ping`.
  - On the other hand, if powerful capabilities like those below are granted to **interpreters or general-purpose file-handling tools such as `python3`, `perl`, `node`, `tar`, `vim`, or `openssl`**, it effectively leads to full root takeover.

| Key Capabilities to watch | Privileged actions they allow | Impact when granted to a general-purpose binary (e.g., `python3`, `tar`) |
|---|---|---|
| **`CAP_SETUID`** | Change the process UID arbitrarily (can call `setuid(0)`) | Instantly obtain a `root` shell via `python3 -c 'import os; os.setuid(0); os.system("/bin/sh")'` etc. |
| **`CAP_DAC_OVERRIDE`** | Fully bypass the DAC permission checks (rwx) for file read/write/execute | Arbitrarily read and overwrite `/etc/shadow`, `/etc/sudoers`, root's SSH keys, or cron files |
| **`CAP_DAC_READ_SEARCH`** | Bypass file-read and directory-search permission checks | Read every sensitive file on the system, including `/etc/shadow`, backup archives, and private keys |
| **`CAP_SYS_ADMIN`** | Wide-ranging system administration tasks such as mounting and namespace manipulation | Can create various privilege escalation paths equivalent to root |

```bash
# 1. Search the entire filesystem for binaries with file Capabilities set
getcap -r / 2>/dev/null

# 2. Check the current Capability set bitmask and its decoding for a specific process (PID)
grep -E '^Cap(Inh|Prm|Eff|Bnd|Amb):' /proc/$$/status
capsh --decode=00000000a80425fb
```

### Check points
- Have you collected the list of all binaries with file capabilities set using `getcap -r / 2>/dev/null`?
- Have you checked the sets actually active in the process via **`CapInh`, `CapPrm`, `CapEff`, `CapBnd`, `CapAmb`** in `getpcaps <PID>` or `/proc/<PID>/status`?
- Have you checked whether high-impact privileges like `CAP_SETUID`, `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`, or `CAP_SYS_ADMIN` are granted to **interpreters or general-purpose binaries**?
- Have you distinguished whether it is a normal distribution package default (e.g., `cap_net_raw=ep` on `/usr/bin/ping`) or a setting an administrator wrongly granted with `setcap` for convenience?
- References: [Linux man-pages — capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html), [Linux man-pages — getcap(8)](https://man7.org/linux/man-pages/man8/getcap.8.html), [GTFOBins — Capabilities context](https://gtfobins.github.io/#+capabilities)

---

## 3. PATH, LD_PRELOAD, RPATH, and RUNPATH — The Order That Turns Names into Real Files

**💡 One-line analogy**: If a high-privilege administrator hands an errand runner **a note with only a name and no full address — "Go fetch the `backup` program (or the `libhelper.so` part)!"** — the errand runner searches the fixed list of lockers **from the front compartment in order**. If an attacker has placed a fake file with the same name in a front locker, that fake file runs with administrator privileges.

### 1) `$PATH` and relative-path command hijacking
- **Conditions for it to work**: When a script running as `root` or a SUID program calls `backup` without a slash (`/`) instead of the absolute path `/usr/local/bin/backup` (e.g., `system("backup")`, `execvp("backup", ...)`), the hijacking conditions are met if there is a directory writable by an ordinary user (e.g., `/tmp`, `/home/user/bin`, or `.` meaning the current directory, or an empty entry `::`) at the front of `$PATH` at that moment.

### 2) Shared library search order and the decisive difference of `secure-execution mode`
When a dynamically linked binary needs a shared library whose name has no slash (`/`), **the exact order in which the glibc dynamic loader (`ld.so`) finds the file** is as follows.

```mermaid
flowchart TD
    Start["Dynamic loader (ld.so): searching a shared library without a slash (e.g., libcustom.so)"] --> R1{"① Does the binary have DT_RPATH<br/>and not DT_RUNPATH?"}
    R1 -- "Yes" --> CheckRPATH["Search the DT_RPATH-specified path<br/>(propagates to downstream dependencies too)"]
    R1 -- "No" --> R2{"② Is it in secure-execution mode?<br/>(SUID / SGID / file Capabilities, etc.)"}
    CheckRPATH --> R2
    R2 -- "Yes (privilege-switched state)" --> IgnoreLD["⚠️ LD_PRELOAD and LD_LIBRARY_PATH ignored/removed!"]
    R2 -- "No (normal execution / sudo env_keep exception)" --> UseLD["Search LD_LIBRARY_PATH"]
    IgnoreLD --> R3["③ Search the DT_RUNPATH-specified path<br/>(applies only to direct dependencies)"]
    UseLD --> R3
    R3 --> R4["④ Search /etc/ld.so.cache and the default system paths<br/>(/lib, /usr/lib, etc.)"]
```

- **Why simply setting `LD_PRELOAD` on a SUID binary does not work**:
  - When RUID and EUID differ at `execve()` time (SUID), or privileges arise from file Capabilities, the glibc loader automatically enters **`secure-execution mode`**. In this mode, the loader ignores and removes dangerous `LD_*` variables such as `LD_PRELOAD` and `LD_LIBRARY_PATH` that an attacker passes via environment variables. (Exception: when `sudo -l` explicitly allows `env_keep+=LD_PRELOAD`, it works exceptionally because `sudo` switches to root and then hands over the environment.)
- **Why `DT_RPATH` / `DT_RUNPATH` are dangerous instead**:
  - `DT_RPATH` or `DT_RUNPATH` (e.g., `/opt/app/lib`, `./lib`, `$ORIGIN/lib`) baked into the ELF header at binary compile time are properties of the binary itself, not environment variables, so they are searched as-is even in the SUID state. If an ordinary user has write permission on that directory or library file, shared library hijacking succeeds.

```bash
# 1. Check which path a relative-path command is actually selected from
echo "$PATH"
type -a backup

# 2. Check NEEDED (dependent libraries) and RPATH / RUNPATH in the ELF binary's dynamic section
readelf -d /usr/local/bin/custom_suid | grep -E 'NEEDED|RPATH|RUNPATH'
ldd /usr/local/bin/custom_suid
```

### Check points
- Have you checked the **external command calls without a slash (`/`)** in privileged scripts/binaries and the `$PATH` configuration at execution time?
- Have you checked the file actually selected with `type -a <command>` and `command -v <command>`, and traced the **write permissions of the earlier search directories**?
- In the **`NEEDED`, `RPATH`, `RUNPATH`** from `readelf -d <binary>` and the `ldd` results, have you checked for writable directories or missing (`not found`) libraries?
- Before judging the exploitability of `LD_PRELOAD`/`LD_LIBRARY_PATH`, have you first checked **whether `secure-execution mode` applies due to setuid/capabilities** (or the `sudo env_keep` setting)?
- References: [Linux man-pages — exec(3)](https://man7.org/linux/man-pages/man3/exec.3.html), [Linux man-pages — ld.so(8)](https://man7.org/linux/man-pages/man8/ld.so.8.html), [GNU C Library — Dynamic Linker](https://sourceware.org/glibc/manual/latest/html_node/Dynamic-Linker.html)

---

## 4. /proc — The Observation Window onto Running Processes

**💡 One-line analogy**: `/proc` is not an ordinary document warehouse stored on the hard disk, but **the kernel's glass window that shows in real time the work orders held in the hands of every process working inside the building right now (`cmdline`), the initial notes in their pockets (`environ`), and the drawers they currently have open (`fd`)**.

### Core principles and observation points
- **Meaning of the main `/proc/<PID>/` entries**:
  - `cmdline`: The full command-line arguments passed when the process started (separated by NUL characters `\0`)
  - `environ`: The **initial environment variable list** passed at the time of the `execve()` call (separated by NUL characters. *Note: values the process changes in memory during execution via `setenv()` etc. are not always reflected in real time*)
  - `fd/`: A symbolic link directory pointing to the file, pipe, and socket descriptors the process currently has open
  - `exe`, `cwd`, `maps`, `status`: The actual running binary path, the current working directory, the memory mappings of loaded shared libraries, and UID and Capabilities state
- **Why `/proc` is sometimes not visible? (Distinguishing the protection controls)**:
  1. **`hidepid` mount option**: If `/proc` is mounted with `hidepid=1` (or `invisible`) or `hidepid=2` (or `noaccess`), you cannot access other users' PID directories, or they are hidden from the listing entirely.
  2. **`ptrace` access checks and LSMs**: Sensitive entries such as `environ`, `fd`, `exe`, and `cwd` are blocked from being read for processes owned by others (especially `root`) by the kernel's `ptrace_may_access()` check and by Yama (`kernel.yama.ptrace_scope`) and AppArmor/SELinux policies.

```bash
# 1. First check the /proc mount options (whether hidepid is applied)
findmnt -no TARGET,OPTIONS /proc

# 2. Read the NUL-separated cmdline and initial environ of an accessible process
tr '\0' ' ' < /proc/<PID>/cmdline; echo
tr '\0' '\n' < /proc/<PID>/environ

# 3. Check the running binary, working directory, and open file descriptor (fd) symbolic links
readlink -f /proc/<PID>/exe /proc/<PID>/cwd
ls -l /proc/<PID>/fd 2>/dev/null
```

### Check points
- Using `ps -eo user,pid,ppid,cmd`, did you find high-privilege processes and non-destructively check only the **`/proc/<PID>` entries accessible with your current account**?
- With `tr '\0' ' ' < /proc/<PID>/cmdline` and `tr '\0' '\n' < /proc/<PID>/environ`, did you **interpret the NUL (`\0`) separated data without corruption**?
- With `ls -l /proc/<PID>/fd` and `readlink /proc/<PID>/{exe,cwd}`, did you check the configuration files, logs, and script paths the process references?
- When access is denied (`Permission denied`), did you use `findmnt -no OPTIONS /proc` to distinguish between the **`hidepid` option, ownership/ptrace checks, and LSM restrictions**?
- References: [Linux man-pages — proc_pid(5)](https://man7.org/linux/man-pages/man5/proc_pid.5.html), [Linux man-pages — proc_pid_environ(5)](https://man7.org/linux/man-pages/man5/proc_pid_environ.5.html), [Linux man-pages — proc_pid_fd(5)](https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html)

---

## 5. cron — Whose Commands Run at the Scheduled Time

**💡 One-line analogy**: `cron` is a **night-shift attendant** that takes out and executes sealed work orders at set times. If the order sheet says **'execute with the boss's (`root`) seal'**, but an ordinary employee **can modify the errand script or the storage drawer written inside the order sheet**, then at the next top of the hour the ordinary employee's commands run with the boss's privileges.

### Core principle: comparing user crontabs vs system cron format
1. **How the running user is determined**:
   - **Per-user crontab (`crontab -l`)**: There is no separate user field, and it runs with the privileges of the crontab's owner.
   - **System cron (`/etc/crontab`, `/etc/cron.d/*`)**: Immediately after the 5 time fields there is a **6th field that specifies the user to run as (`root`, etc.)**. The scripts inside `/etc/cron.{hourly,daily,weekly,monthly}/` directories are called via `run-parts` by the user (usually `root`) specified in `/etc/crontab` (or `anacron`).
2. **The specialness of the cron environment and the Writable Chain**:
   - cron's environment differs from an ordinary interactive shell. Without a separate declaration at the top, it uses a restricted default `PATH` (e.g., `/usr/bin:/bin`) and the default `SHELL` (`sh`).
   - Therefore, beyond the write permission of the called script file itself, you must read as one chain: **① the write permission of the parent directory where the script sits (whether you can delete the file and recreate it)**, **② the write permission of the earlier directories in the `PATH` declared at the top of the crontab**, **③ commands called by relative path inside the script or configuration files loaded via `source`**, and **④ dangerous wildcards (`*` — e.g., option injection in `tar czf backup.tgz *`)**.

```text
# [Example of a vulnerable /etc/cron.d/backup configuration]
SHELL=/bin/bash
PATH=/opt/custom/bin:/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin

# Runs every 10 minutes with root privileges:
# 1) If /opt/custom/bin is writable by ordinary users, relative-path command hijacking is possible
# 2) If the /usr/local/bin/cleanup.sh file or its parent folder is writable, root code execution is possible
*/10 * * * * root /usr/local/bin/cleanup.sh
```

### Check points
- For each of the user crontab, `/etc/crontab`, `/etc/cron.d/`, and `/etc/cron.{hourly,daily,weekly,monthly}/`, did you distinguish **whose privileges (User) it runs with**?
- For the **script file itself called by a `root` entry, the parent directory, and the ownership and write permissions of the configuration/temporary files it `source`s or reads internally**, did you check all of them?
- In the `PATH` defined in the crontab, did you check that **relative-path commands are not searched after directories the attacker can write to**?
- Using system logs or file modification timestamps, did you non-destructively confirm that **the scheduled job is actually active and running periodically**?
- References: [cronie — crontab(5)](https://man7.org/linux/man-pages/man5/crontab.5.html), [Debian manpages — cron(8)](https://manpages.debian.org/stable/cron/cron.8.en.html)

---

## 6. systemd — The Trust Boundary Between Unit Configuration and Executable Files

**💡 One-line analogy**: A `systemd` unit file is the **operating instruction sheet** for a background service. If an ordinary user can modify the instruction sheet (`*.service` or a drop-in) or the engine file the sheet starts (`ExecStart`), and **there is a chance to start the car again (service restart, boot, or timer)**, then that car will run the attacker's commands with the privileges of the configured user (default `root`).

### Core principles
- **Distinguishing system units vs user units**:
  - **System services (`systemctl ...`)**: If there is no `User=` specification in the unit's `[Service]` section, it runs with **`root` privileges by default**.
  - **Per-user services (`systemctl --user ...`)**: These run only inside that ordinary user's context, so they do not grant root privileges by themselves.
- **Checking the final merged configuration (`systemctl cat`)**:
  - systemd creates the final configuration by layering **drop-in override files** in the form `*.service.d/*.conf` on top of the base unit file (`/lib/systemd/system/*.service` or `/etc/systemd/system/*.service`). Therefore, do not read just one file — you must look at the full merged configuration with `systemctl cat <unit>`.
- **The importance of separating the time of effect (Trigger)**:
  - Editing a `.service` unit file on disk **does not immediately change the service currently running in memory.**
  - Changes to the unit file itself usually require a service restart (or system reboot) after `systemctl daemon-reload`, and changes to the script/binary file pointed to by `ExecStart=` are reflected when a re-execution event occurs — a service restart, `.timer` or socket activation, or `Restart=always`. Therefore, you must **evaluate "the file is writable" and "can an unprivileged user create a re-execution/effect moment (e.g., whether `sudo systemctl restart ...` is allowed)" separately**.

```bash
# 1. Check the service's run account (User/Group) and the paths of the actually loaded unit and Drop-in files
systemctl show <unit>.service -p User,Group,FragmentPath,DropInPaths

# 2. Check the final configuration with the base unit and all Drop-ins merged
systemctl cat <unit>.service

# 3. Check the permissions of the unit file, Drop-ins, the ExecStart target binary/script, and the parent directory
namei -l /etc/systemd/system/<unit>.service
```

### Check points
- With `systemctl show <unit> -p User -p Group -p FragmentPath -p DropInPaths`, did you check the **run user and the exact source of the configuration files**?
- With `systemctl cat <unit>`, did you check the **final configuration combining the base unit and the drop-in overrides**?
- Did you trace the **ownership and write permissions of the full path chain (`namei -l`)** pointed to by `ExecStart*`, `ExecReload`, `EnvironmentFile`, and `WorkingDirectory`?
- For changes to actually take effect, did you distinguish **which of `daemon-reload`, a service restart, a boot, or a `.timer` cycle coming due** is needed, and whether an ordinary user can trigger it?
- References: [systemd — systemd.service](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html), [systemd — systemd.exec](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html), [systemd — systemd.unit](https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html)

---

## 7. Reading linPEAS Output as a Hypothesis List, Not as Vulnerabilities

**💡 One-line analogy**: An automation script like `linPEAS` is an **early fire alarm** that flags every spot in the building where smoke might rise — it is **not a forensic lab's fire appraisal report** that confirms a real fire has started.

### A 3-step filter that turns automation tool results into manual verification

| `linPEAS` highlighted item | Step 1: Confirm the privileged subject (Who) | Step 2: Check writability/controllability (How) | Step 3: Check protection restrictions and triggers (When/Guard) |
|---|---|---|---|
| **SUID binary** | Is the owner `root` or another higher privilege? | Is there a controllable point among input arguments, environment, child commands called, or `RPATH`? (Cross-check with `GTFOBins`) | Does it avoid the filesystem `nosuid`, process `no_new_privs`, and script-ignore conditions? |
| **Capabilities** | Do the privileged fragments actually appear in `CapEff`/`CapPrm`? | Does the binary have the functionality (interpreter, file writing, etc.) to abuse that Capability (`cap_setuid`, `cap_dac_override`, etc.)? | Are mount options or AppArmor/SELinux policies blocking that action? |
| **cron / systemd** | Is the run user (`User=`) `root` or another privileged account? | Does the current account have write permission on the unit, crontab, called script, parent directory, or the front of `$PATH`? | Is the job actually active and running periodically, or do the service restart/reload conditions hold? |

- **Using GTFOBins correctly**: [GTFOBins](https://gtfobins.github.io/) is a dictionary of how the legitimate functions of normal Unix binaries (file reading, shell execution, library loading, etc.) can cross security boundaries when they meet **misconfigured privileges (SUID, `sudo`, Capabilities)**. The fact that "a program listed in GTFOBins is installed" is not itself a vulnerability, and you must cross-check the **granted privilege context and version/build options** on the current target.

### Check points
- Instead of copying the items `linPEAS` highlighted straight into the report, did you **re-verify them with the original OS commands (`find`, `getcap`, `systemctl`, `readelf`, `namei -l`)**?
- Instead of looking at a single file, did you record it as a **Writable Chain extending to the owner, parent directory, symbolic links, and call targets**?
- Did you remove false positives by checking the current EUID, Capability sets, run user, and the **`nosuid`, `no_new_privs`, `hidepid`, and LSM (AppArmor/SELinux) restrictions** together?
- Did you start all verification **from read-only observation**, and perform verification involving changes to production files or service restarts only after separate approval and a recovery plan?
- References: [linPEAS — PEASS-ng](https://github.com/peass-ng/PEASS-ng/tree/master/linPEAS), [GTFOBins](https://gtfobins.github.io/), [Linux man-pages — capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html)

---

## Wrap-up

The key to seeing through Linux local privilege escalation is not memorizing rare exploit commands, but connecting in one line: **① the process's effective identity (EUID) and privilege fragments (Capabilities), ② name resolution and file search order (`PATH`, `RPATH`, `ld.so`), ③ the scheduled/service execution subject (`cron`, `systemd`), and ④ the trust boundaries the attacker can use (Writable Chain)**. Once these 4 connection points become visible, you can instantly separate the truly dangerous paths from simple false positives even in thousands of lines of automation tool output.