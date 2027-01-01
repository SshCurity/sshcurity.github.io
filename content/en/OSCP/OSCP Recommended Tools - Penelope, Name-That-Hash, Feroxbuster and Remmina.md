---
title: "OSCP Recommended Tools — Penelope, Name-That-Hash, Feroxbuster, and Remmina"
description: "An introduction to the uses and practical usage of four tools — Penelope, Name-That-Hash, Feroxbuster, and Remmina — that cut down OSCP exam time."
tags:
  - OSCP
  - Pentesting
  - Tools
---

> [!summary] ⏱️ 5-Second Key Summary
> - **One-line analogy**: In the OSCP exam lab, where you must break into multiple machines within a 24-hour time limit, this is a **set of 4 power tools that cut your time in half instead of hand tools (`nc`, manual hash lookup, one-shot `gobuster`)**.
> - **Core lineup**: ① **Penelope** (automatic PTY upgrade and multi-session reverse shell handler), ② **Name-That-Hash (`nth`)** (instant hash format and Hashcat/John mode identification), ③ **Feroxbuster** (Rust-based ultra-fast recursive web directory enumeration), ④ **Remmina** (a stable RDP/VNC/SSH unified GUI remote client).
> - **Exam-lab practical points**: These tools prevent accidents like losing a shell to a stray `Ctrl+C` or wasting time on the wrong Hashcat mode during the exam, and all of them should be pre-installed on your Kali Linux before the exam, with the shortcut options drilled into muscle memory.

The OSCP exam is a race against time: within a limited 23 hours and 45 minutes you must compromise one AD set (3 machines) and 3 standalone machines, then submit a reproducible report ([[Writing OSCP Reports with SysReptor - Installation and Template Setup|Writing OSCP Reports with SysReptor — Installation and Template Setup]]) within another 24 hours. Rather than flashy automation frameworks, this post covers 4 practical tools that eliminate small mistakes in repetitive tasks and dramatically save time, along with how they differ from the default tools and their practical options.

```mermaid
flowchart LR
    Recon["🔍 1. Web path recon<br/>Feroxbuster<br/>(ultra-fast automatic recursive enumeration)"] --> Shell["🐚 2. Initial access and shell capture<br/>Penelope<br/>(automatic PTY upgrade · session logging)"]
    Shell --> Hash["🔑 3. Credential and hash identification<br/>Name-That-Hash (nth)<br/>(instant Hashcat · John mode mapping)"]
    Hash --> Pivot["🖥️ 4. Windows GUI pivot and follow-on work<br/>Remmina<br/>(RDP · folder sharing · clipboard integration)"]
```

---

## Default Tools vs OSCP Recommended Tools at a Glance

| Task area | Pain points of the default tools (`nc`, `gobuster`, etc.) | Recommended tool | Key value it saves you in the exam lab |
|---|---|---|---|
| **Reverse shell handling** | With `nc -lvnp` you have to manually type `python3 -c 'import pty...'` + `stty raw -echo; fg` every time you catch a shell, and one stray `Ctrl+C` press kills the shell instantly | **Penelope** | **Automatically upgrades to a fully interactive PTY shell** the moment you connect, multi-session switching, and **automatic file logging of all input/output** (a lifesaver when writing the report) |
| **Hash type identification** | Every time you see an unfamiliar hash string you end up Googling it, or `hashid` doesn't tell you the Hashcat mode number directly, wasting time searching docs | **Name-That-Hash (`nth`)** | Based on hash length and pattern, it prints the **most likely hash name + `Hashcat (-m)` number + `John (--format)` name** in 1 second |
| **Web directory enumeration** | `dirb` is slow, and with `gobuster`/`ffuf` you have to re-run manually when you find subfolders or carefully manage recursion options | **Feroxbuster** | Overwhelming speed on Rust multithreading + **automatic recursion by default** + real-time thread/filter adjustment during a scan and scan state save/resume |
| **Remote GUI access** | Typing long `xfreerdp` command-line options every time, or fiddling with resolution, clipboard, and drive mount settings is a hassle | **Remmina** | Intuitive GUI profile saving, **dynamic resolution adjustment, two-way clipboard copy, and local Kali folder sharing** solved with a few clicks |

---

## 1. Penelope — Reverse Shell Handler

**💡 One-line analogy**: If plain `netcat` (`nc`) is a **fishing line with no safety net at all** — one wrong move (`Ctrl+C`) and the fish (the shell) gets away — then **Penelope is an automatic fishing rig that scoops the fish up with a net the moment it bites, drops it into a tank (a full TTY session), and even starts recording**.

### Why use it instead of `nc -lvnp`?
1. **Automatic PTY upgrade**: The moment a reverse shell connects, it automatically detects the Python/script installed on the target and instantly turns it into a **fully functional TTY shell with tab completion, arrow-key history, and proper `Ctrl+C` signal handling** — no manual `stty` work needed.
2. **Multi-session & multi-target management**: Catch shells from multiple hosts on a single port, move between sessions to manage them, or split each session into its own terminal tab/window.
3. **Automatic session logging (`~/.penelope/sessions/`)**: Every command you run on each target and its output are recorded automatically with timestamps, saving you from the heart-stopping moment when you are writing the report after the exam and realize "I never captured that command's output!"

### Installation and key practical commands
```bash
# Installation (Kali Linux / pipx recommended)
pipx install penelope-shell-handler
# Or download and run as a single script:
wget https://raw.githubusercontent.com/brightio/penelope/main/penelope.py && chmod +x penelope.py

# 1. Run the default listener (port 4444)
penelope 4444

# 2. Listen on multiple ports at once
penelope 4444 8080 9001

# 3. When connecting to a bind shell on a specific target, as you would with SSH
penelope -c <target-ip> 4444
```

### Must-know shortcuts & menu tips for the exam lab
- Inside a shell, pressing **`F12`** drops you out to the **Penelope main menu prompt** at any time without killing the target shell.
- From the main menu, use `sessions` to view the list of connected sessions, `interact <ID>` to enter the shell you want, and `spawn` to duplicate a new session in a separate terminal window.

---

## 2. Name-That-Hash (`nth`) — Hash Type Identification

**💡 One-line analogy**: Before you try to break a lock (the hash value), this is a **lock-appraisal magnifier that reads out in 1 second which standard it follows (the Hashcat mode number)**.

### Why is it useful in the exam lab?
- When you pick up a hash string from a DB dump or config file, if you can't tell whether it's `MD5`, `NTLM`, `bcrypt`, or `NetNTLMv2`, cracking never even starts.
- Unlike the legacy `hash-identifier`, it supports the latest hash formats, and above all it **prints the `Hashcat` mode number (e.g., `1000`, `1800`, `3200`) and the `John the Ripper` format name right away, ordered by most likely (`Most Likely`) first.**

### Installation and key practical commands
```bash
# Installation (Kali default repository or pipx)
sudo apt install name-that-hash
# Or: pipx install name-that-hash

# 1. Identify a single hash string instantly (-t / --text)
nth -t '5f4dcc3b5aa765d61d8327deb882cf99'

# 2. Batch-identify a file of multiple hashes (-f / --file)
nth -f hashes.txt

# 3. See just the key results cleanly, without the banner (--no-banner)
nth --no-banner -t '$2a$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW'
```

### Cheat sheet: chaining straight into cracking after identification
```bash
# Run the crack right away with the mode confirmed from nth output
# Example: NTLM (Hashcat mode 1000 / John format NT)
hashcat -m 1000 hash.txt /usr/share/wordlists/rockyou.txt -r /usr/share/hashcat/rules/best64.rule
john --format=NT hash.txt --wordlist=/usr/share/wordlists/rockyou.txt
```

---

## 3. Feroxbuster — Directory/Content Enumeration

**💡 One-line analogy**: If ordinary tools are a **patrol that only knocks on the ground-floor doors of a building and moves on**, Feroxbuster is an **ultra-fast search team that, the moment it finds an open door, automatically digs all the way into the back rooms and attics of that room**.

### Why make it your primary tool instead of `dirb`/`gobuster`?
1. **Automatic recursion**: When it finds `/admin`, it automatically digs down to `/admin/backup` and `/admin/backup/db` without you typing another command. This is especially powerful because OSCP machines often hide the decisive hint 2–3 levels down in subdirectories.
2. **Runtime interactive control**: Even while a scan is running, you can press **`Enter`** to cancel a specific subdirectory scan mid-flight or add filters in real time, so you don't waste time stuck on useless paths (e.g., `/assets/img/...`).
3. **Automatic wildcard and error-page filtering (`--auto-bail`, `--auto-tune`)**: When you hit a web server that returns `200 OK` for every nonexistent path, it analyzes response size and word count on its own and filters out the fake responses.

### Key practical commands (OSCP-tailored options)
```bash
# 1. The most basic quick enumeration
feroxbuster -u http://<target> -w /usr/share/wordlists/dirb/common.txt

# 2. [Recommended in practice] Include PHP/TXT/BAK extensions + exclude 404/403 + ignore certificate errors (-k)
feroxbuster -u http://<target> \
  -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt \
  -x php,txt,bak,zip,conf \
  -C 404,403 \
  -k

# 3. Limit recursion depth to 2 levels (--depth 2) and quickly sweep for backup files
feroxbuster -u http://<target> -w /usr/share/wordlists/dirb/common.txt -d 2 --collect-backups
```

---

## 4. Remmina — Remote Desktop Client

**💡 One-line analogy**: Once you have the key (credentials) to the target Windows server, this is an **all-in-one remote control panel that lets you plug your Kali Linux folder into the remote server like an external hard drive and operate it comfortably, without wrestling with complicated command-line options**.

### Why you should know it
- In OSCP and real-world AD penetration tests, you often need to connect via RDP (3389) or VNC (5900) after capturing Windows credentials. It is essential especially when you have to touch an internal web browser, management console (MMC), or GUI-only application that is only accessible from inside the target.
- `xfreerdp` is great too, but with Remmina, **saving connection profiles, dynamic resolution changes matched to the window size, two-way clipboard copy/paste, and mounting your local Kali folder as a Windows network drive (file transfer)** all come down to a single UI checkbox — no mistakes.

### Installation and practical usage tips
```bash
# Included by default in Kali Linux; install if missing:
sudo apt update && sudo apt install -y remmina remmina-plugin-rdp remmina-plugin-vnc
```

### Three key things to check when using Remmina in the exam lab
1. **Bring tools in via folder sharing (`Share folder`)**: When creating a new connection profile, turn on **`Share folder`** at the bottom of the `Basic` tab and point it at Kali's `/home/kali/tools` folder, and a shared drive immediately appears inside `My PC` in Windows Explorer, so you can run and copy `PrintSpoofer.exe`, `SharpHound.exe`, and `Mimikatz` right away — no `certutil` or web server needed.
2. **When TLS security negotiation fails (`Security protocol negotiation`)**: If RDP won't connect to an older Windows server, try switching **`Security protocol negotiation`** in the profile settings from `Automatic` to **`RDP` or `TLS`/`NLA`** and test each.
3. **(Bonus) Connecting to RDP with an NTLM hash instead of a password (Restricted Admin Mode)**: Remmina is centered on plaintext passwords, so if you ever have to break into RDP with only an uncracked NTLM hash, pair it with `xfreerdp /v:<target> /u:<user> /pth:<ntlm-hash> /cert:ignore` and you're set.

---

## References
- [Penelope official GitHub (brightio)](https://github.com/brightio/penelope)
- [Name-That-Hash official GitHub (HashPals)](https://github.com/HashPals/Name-That-Hash)
- [Feroxbuster official documentation (epi052)](https://epi052.github.io/feroxbuster-docs/)
- [Remmina official site](https://remmina.org/)
- For turning the machine access and captures you earn into a report without losing points, continue with [[Writing OSCP Reports with SysReptor - Installation and Template Setup|Writing OSCP Reports with SysReptor — Installation and Template Setup]].