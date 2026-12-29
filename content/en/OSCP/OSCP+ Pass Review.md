---
title: "OSCP+ Pass Review — Preparing with PG Practice, HTB Notes, and a Master Cheatsheet"
description: "How I prepared for and passed OSCP+ over roughly six months using TJnull's PG Practice list, HTB review notes focused on mistakes, and a unified master cheatsheet."
tags:
  - OSCP
  - OSCP+
  - Review
  - Pentesting
  - HTB
---

![OSCP+ Certificate (earned Dec 28, 2026)](/ko/OSCP/images/oscp-plus-cert.jpg)

> [!note] Notice
> In accordance with the OffSec Exam Guide, this post contains zero exam spoilers (no machine names, vulnerabilities, or solutions). It focuses strictly on preparation workflow, review habits, and practical exam-day takeaways.

On December 28, 2026, I passed **OSCP+ (OffSec Certified Professional Plus)**. The overall preparation took about six months. What helped the most was not chasing a raw count of boxes, but **recording every mistake and dead end in a review notebook and folding verified commands into a single master cheatsheet**.

---

## 1. Preparation Strategy: Repeating Reliable Patterns

I kept my study rules simple:

- **Finish initial enumeration within 20 minutes:** Run `nmap -p- --min-rate 5000` to find all open ports first, follow up with `-sCV` on open ports only, and immediately walk through a per-service checklist (FTP, SMB, Web, MSSQL, WinRM, etc.).
- **90–120 minute rule:** If I had no foothold after ~2 hours, I checked a writeup instead of burning an entire evening. Rather than copying commands blindly, I extracted **the missed enumeration point, the exact command, and the reasoning** into my master cheatsheet.
- **Not done until I can explain why:** Understanding why a command worked mattered more than clearing multiple boxes a day. For Active Directory, my completion bar was being able to explain the attack path from BloodHound graphs out loud.

---

## 2. Practice Flow and Core Review-Note Patterns

Overall, I spent **June–July working through most of the Proving Grounds (PG Practice) machines on TJnull's list** to build enumeration reflexes and endurance, then **late October through early December reviewing HTB standalone and Active Directory machines** in depth. Even though I don't remember every individual PG box name anymore, that volume built the muscle memory that let me focus on documenting **specific mistakes** during the HTB phase.

| Track | Representative HTB Machines Reviewed | Core Patterns Captured |
|---|---|---|
| **Web & Linux Standalone** | Soccer, Editorial, BoardLight, Pilgrimage | WebSocket Blind SQLi (local HTTP↔WS proxy), SSRF & internal APIs, `.git` exposure, CMS/tool CVEs, `pspy`/`inotifywait`, `doas`/`dstat` custom plugins |
| **Windows Standalone** | Access, Jeeves | Anonymous FTP/SMB & file analysis (`.mdb`, KeePass), credential reuse, cached RunAs credentials, Jenkins Script Console, NT hash PtH, ADS |
| **Active Directory** | Active, Forest, Sauna, Escape, Timelapse | Anonymous SMB/LDAP enumeration, GPP `cpassword`, AS-REP / Kerberoasting, MSSQL `xp_dirtree` NetNTLMv2, AD CS ESC1, PFX→PEM WinRM, PSReadLine history, LAPS, SAM vs NTDS hash distinction |

### Four Repeated Mistakes I Fixed Before the Exam
1. **Guessing instead of verifying:** After wasting hours assuming a database was SQLite when it was MySQL, I made it a rule to check engine-specific functions (`@@version`, `sqlite_version()`, `@@servername`) first.
2. **Oracle contamination in Boolean-blind SQLi:** Using an existing record ID as the baseline breaks true/false detection. Always baseline with a non-existent ID (`id=0`, etc.).
3. **Cracking before checking for reused credentials:** Before throwing `rockyou` at a password-protected archive or hash, check config files, local databases, error logs, and PowerShell history — reused plaintext credentials show up far more often than crackable hashes.
4. **Mixing up flags and hash scopes:** Keeping a short failure-branch note for easy traps—like `doas -C` being a syntax-check-only flag or confusing local SAM hashes with domain NTDS hashes—stopped me from repeating them.

---

## 3. Exam Tooling and Reporting

- **Reduce small mistakes with familiar tooling:** Set up and practice your shell handler, hash identifier, fast directory scanner, and remote GUI client ahead of time so nothing surprises you during the exam.
- **Prepare the report workflow early:** Having a clean reporting template ready and logging commands, outputs, and screenshots as you go saves massive time during the 24-hour reporting window.

---

## 4. Exam-Day Takeaways

Without touching any exam specifics, two habits made the biggest difference on exam day:

- **Test password reuse everywhere:** I relied heavily on password reuse during the exam. Whenever you recover a username, password, or hash, never assume it belongs to only one service—test it systematically across every discovered account, service, and host.
- **Never skip "no way it's that simple" clues:** On exam day, plenty of things that made me think *"no way this actually works"* turned out to be the real path. Instead of overthinking complex exploit chains right away, check every small file, config, and permission that shows up during basic enumeration.

---

## 5. Next Step

The cheatsheet and review habits built for OSCP+ carry straight into day-to-day assessments and bug bounty work. Next up, I plan to pursue OffSec's **OSAI (AI-300)** to build hands-on red-teaming experience across LLM, agent, RAG, and MCP environments.
