---
title: "Writing OSCP Reports with SysReptor — Installation and Template Setup"
description: "A guide to writing OSCP reports in Markdown with the official OffSec template on SysReptor, an open-source reporting platform, including self-hosted installation."
tags:
  - OSCP
  - Pentesting
  - Report Writing
  - Tools
---

> [!summary] ⏱️ 5-Second Key Summary
> - **One-line analogy**: Instead of wrestling overnight with Word (MS Word) as screenshots break line breaks and table formatting every time you paste them in, this is a **"publishing press built specifically for pentest reports"**: you just throw in your text and photos in **Markdown**, and it automatically typesets them into the official OffSec grading-format PDF.
> - **Core principle**: Import the official OffSec report design (`offsec-designs.tar.gz`) into **SysReptor**, an open-source reporting platform, and your Markdown body is rendered immediately into a **PDF 100% identical to the official OSCP+ format** through an HTML/CSS template.
> - **Key choice**: If you want to use it right away without installing anything, use the **free OffSec-dedicated cloud ([offsec.sysreptor.com](https://offsec.sysreptor.com/oscp/signup/))**; if you want to keep sensitive data inside your own PC and use it as a lifetime practice notebook, follow the guide below and build **WSL2 + Docker self-hosting** in 5 minutes.

OSCP does not end just because your exploits succeed. After the exam ends, **your score only counts if you submit a report in the prescribed format within 24 hours**. Formatting dozens of screenshots and code blocks in Word or Google Docs while exhausted from popping shells all night grinds down both your time and your sanity.

[SysReptor](https://docs.sysreptor.com/) is an open-source platform specialized for writing pentest reports. Because you write content in Markdown and it goes through an HTML design before being rendered to PDF, **you can just bring in the official report format provided by OffSec as-is and fill in the content**. This post summarizes the process of building it yourself with self-hosting and a practical workflow for writing OSCP reports.

![Cover of the OSCP+ Exam Report PDF rendered in SysReptor with the OffSec format](/ko/OSCP/images/sysreptor-pdf.png)

Just by filling in the content, you get everything from the PDF cover to the body matched to the official OffSec format in one go, like this. The screen above is the final result this post will produce.

```mermaid
flowchart LR
    Env["🐳 1. Environment setup<br/>Start WSL2 (Ubuntu) + Docker"] --> Install["⚙️ 2. Install SysReptor<br/>One-click run of install.sh<br/>+ Back up the app.env key"]
    Install --> Design["🎨 3. Import official formats<br/>offsec-designs.tar.gz<br/>(OSCP+ · OSEP · OSWE, etc.)"]
    Design --> Write["✍️ 4. Write in Markdown<br/>Drag-and-drop capture attachment<br/>+ Real-time Split Preview"]
    Write --> PDF["📄 5. Output for final submission<br/>One-click PDF rendering<br/>(Fully compliant with OffSec grading specs)"]
```

---

## Report Writing Methods at a Glance (Word vs SysReptor Cloud vs Self-Hosting)

| Comparison item | MS Word / LibreOffice | SysReptor free cloud (OffSec-dedicated) | SysReptor local self-hosting (the method in this post) |
|---|---|---|---|
| **Formatting and code block management** | ❌ Every time you copy and paste, fonts, line breaks, and page breaks break, wasting time on manual editing | ✅ When you type Markdown, **the official design is automatically typeset** | ✅ When you type Markdown, **the official design is automatically typeset** |
| **Initial setup time** | Immediately after downloading the template | **Usable immediately** after signing up ([signup link](https://offsec.sysreptor.com/oscp/signup/)) | Docker-based, **about 5–10 minutes** (one-line script) |
| **Data storage and lifespan** | Local files on your own PC | External cloud server (may be limited by a certain period and exam use) | **Permanent local storage on your own PC** (best for regular HTB/PG practice records) |
| **Recommended for** | If you are not at all familiar with Markdown | **If you just want to quickly take the exam once and be done** | **If you want to keep the data in your own hands and manage everything from practice machines to the exam** |

---

## 1. Prerequisites (WSL2 & Docker)

**💡 One-line analogy**: Before bringing in the press (SysReptor), this is the **foundation work of leveling the workshop floor and connecting the power outlet (Ubuntu + Docker engine)**.

### System requirements
- **OS**: Ubuntu (on Windows, **WSL2 Ubuntu**; it works the same on Kali Linux and macOS)
- **RAM**: 8GB minimum recommended
- **Required engines**: Docker and Docker Compose

### Required packages and Docker installation commands
```bash
# 1. Install required utility packages
sudo apt update
sudo apt install -y sed curl openssl uuid-runtime coreutils

# 2. One-click Docker installation with the official script
curl -fsSL https://get.docker.com | sudo bash

# 3. Add the current user to the docker group (run docker without sudo every time)
sudo groupadd docker 2>/dev/null
sudo usermod -aG docker $USER
newgrp -
```

### WSL2 troubleshooting tips
- **Checking that `dockerd` is running**: On WSL2, either turn on the Windows Docker Desktop WSL integration, or the Docker engine must be running inside WSL. Before moving to the next step, make sure `docker ps` works without errors.
- **When the `Command 'newgrp' not found` error appears**: The minimal WSL image may not include `newgrp`. This command is just a convenience to immediately apply the newly added `docker` group permissions to the current terminal, so if it errors, **just close and reopen the terminal window**, or to be sure, run `wsl --shutdown` in Windows PowerShell, restart, and check whether `docker ps` works without `sudo`. *(To install it directly, run `sudo apt install -y util-linux-extra` and then `newgrp docker`.)*

---

## 2. One-click SysReptor installation and `app.env` backup

**💡 One-line analogy**: Run the automated assembly kit (`install.sh`) to set up the press, and **copy the one and only master key file (`app.env`) that opens the safe to a secure place**.

### Running the one-click installation
With one line of the installation script, everything is handled automatically: downloading the source, generating configuration, setting up volumes/secrets, downloading images, and starting the containers.

```bash
bash <(curl -s https://docs.sysreptor.com/install.sh)
```

### Guide to the interactive questions during installation

| Installation script question | What it means | Recommended choice for local personal use |
|---|---|---|
| `License key` | If left empty, it installs the free Community Edition (you can switch to Pro later) | **Just press `Enter`** (Community is 100% enough for OSCP reports) |
| `Encrypt files and database?` | Whether to encrypt uploaded images and the DB at rest (unrecoverable if the key is lost) | **`n`** (simple and safe) or **`y`** (stronger security, but backing up `app.env` below is a must!) |
| `Did you understand ... lose all data if app.env is gone?` | A reconfirmation that if you choose encryption and the `app.env` file is lost, all reports are locked forever | **`y`** |
| `Setup a webserver (Caddy)?` | Whether to run a web server for external network exposure (by default it only binds to local `127.0.0.1:8000`) | **`n`** (unnecessary when accessing only from your own PC) |

- **Mandatory caution (`app.env` backup)**: If you chose encryption (`y`), the encryption key is stored in `sysreptor/deploy/app.env`. **If you lose this file, you can never open the reports you wrote again**, so be sure to back it up right after installation.
  ```bash
  cp sysreptor/deploy/app.env ~/sysreptor-app.env.backup
  ```
- **Checking access**: Even if you leave Caddy as `n`, WSL2 handles `localhost` forwarding automatically, so you can access the address below directly from a Windows web browser.
  ```text
  http://127.0.0.1:8000/
  ```

When you log in, you see a project list screen like the one below. On the left, the `Projects` · `Templates` · `Designs` · `Notes` menus, along with `Administration` (`Users` · `Settings` · `License`), are neatly organized.

![SysReptor Community Edition project list screen after logging in](/ko/OSCP/images/sysreptor-projects.png)

*(Note: An initial admin account is created during installation. To create more accounts later, run `cd sysreptor/deploy && docker compose run --rm app python3 manage.py createsuperuser`.)*

---

## 3. Importing the official OffSec report designs

**💡 One-line analogy**: This is the key step of **installing the entire 'official exam paper typesetting frame (OSCP+, OSEP, OSWE, etc.)' required by OffSec graders into the press**.

### Official design bundle import command
Running the command below brings all of OffSec's certification exam formats (**OSCP+, OSEP, OSWP, OSWA, OSWE, OSED, OSMR, OSEE, OSDA, OSIR, OSTH**) into SysReptor at once.

```bash
cd sysreptor/deploy
url="https://docs.sysreptor.com/assets/offsec-designs.tar.gz"
curl -s "$url" | docker compose exec --no-TTY app python3 manage.py importdemodata --type=design
```

When the import finishes, the official formats including **`OSCP Exam Report`** appear in the `Designs` menu of the web UI. Without touching HTML/CSS yourself, you can use exactly the table of contents and style OffSec expects in grading as your starting point.

---

## 4. OSCP report writing workflow and rules to avoid point deductions

**💡 One-line analogy**: Follow the empty slots in the table of contents on the left and just snap in terminal commands and screenshots like LEGO blocks, and the finished official report is built in real time in the preview pane on the right.

### The 4-step writing flow
1. **Create a new project**: Click `Projects` → `Create`, then select **`OSCP Exam Report`** as the Design
2. **Write the Markdown body**: Record in Markdown the `High-Level Summary` in the left tree, the initial access and privilege escalation process for each target machine (AD Set & Standalones), and the commands you used
3. **Attach screenshots by drag and drop**: Paste a capture image copied to the clipboard directly into the editor (`Ctrl+V`) or drag and drop it, and it is automatically uploaded and inserted as a Markdown link
4. **One-click PDF rendering**: One click of the `Preview` / `Publish` button at the top generates the final PDF matching the submission specs

![SysReptor screen writing the per-target attack process in Markdown with the OffSec OSCP+ Exam Report design](/ko/OSCP/images/sysreptor-editor.png)

As in the screen above, the sections of the OSCP format (`Student`, `High-Level Summary`, `Methodologies`, `Appendix`) and per-target items are laid out on the left, and you just write down port scanning, enumeration, and initial access in the Markdown editor in the middle. With the `Write` / `Split` / `Preview` tabs, you can check the PDF typesetting result at the same time as you write.

### The 4 golden rules of OSCP reports that protect your pass rate
- **Reproducibility is everything**: The grader must be able to reproduce the exploit 100% identically from start to finish by copy-pasting, looking only at your report.
- **Commands as text code blocks, not images**: If you cover long commands or modified exploit code parts only with screenshots, the grader has to type them by hand, which becomes a reason for point deductions or failure. Be sure to **write them in the body as copyable Markdown code blocks (` ``` `), and pair them with screenshots only for the key execution result screens**.
- **Strictly follow the `local.txt` / `proof.txt` capture spec**: When capturing the flag file contents (`type proof.txt` or `cat proof.txt`), you must **capture so that `whoami`, `hostname`, `ipconfig` (or `ip a`), and the entire flag value are all visible at once, uncut, within one terminal screen**.
- **Explicitly note changes in modified exploit code**: If you modified a public PoC code, you must clearly leave, together with the original URL, which lines (port, IP, payload, etc.) you changed how, in a code block or `diff`.

---

## 5. Everyday practice habits and starting/stopping the server (operations cheatsheet)

**💡 One-line analogy**: Tools you fire up for the first time on exam day invite mistakes. **If you build the habit of recording in SysReptor from the time you work through practice machines (PG Practice, HTB), the 24-hour reporting in the actual exam shrinks to 2–3 hours.**

### Why you should use it from your everyday practice
- If you wait until after you have fully pwned a machine and then try to take screenshots in bulk, disasters happen: the VPN session drops or the machine resets, and you have to exploit it all over again from the start.
- Keeping **Penelope (automatic session logging)** and **SysReptor**, introduced in [[OSCP Recommended Tools - Penelope, Name-That-Hash, Feroxbuster and Remmina|OSCP Recommended Tools — Penelope, Name-That-Hash, Feroxbuster, and Remmina]], running side by side, and **the habit of pasting commands and captures into the corresponding SysReptor section the moment each step succeeds**, saves you the most time in the exam.

### Everyday server start/stop commands
SysReptor runs as a Docker container, so it stops together when you reboot your PC or WSL shuts down. When you start it again the next day, use the sequence below.

```bash
# 1. Check whether the Docker daemon is running (on error, run sudo service docker start or launch Docker Desktop)
docker ps

# 2. Start the SysReptor containers in the background
cd sysreptor/deploy
docker compose up -d

# 3. Check the status, then visit http://127.0.0.1:8000 in your browser
docker compose ps
```

| Task | Command |
|---|---|
| **Start the server** | `cd sysreptor/deploy && docker compose up -d` |
| **Stop the server** | `cd sysreptor/deploy && docker compose stop` |
| **Check container status** | `cd sysreptor/deploy && docker compose ps` |
| **Check real-time error logs** | `cd sysreptor/deploy && docker compose logs -f app` |

*(Note: The container restart policy is set to `unless-stopped`, so they come back up automatically as soon as the Docker daemon starts. However, WSL2 may not start automatically on Windows boot, so you only need to build the habit of opening a terminal once and checking with `docker ps`.)*

---

## References
- [SysReptor official documentation](https://docs.sysreptor.com/)
- [OffSec Reporting with SysReptor](https://docs.sysreptor.com/offsec-reporting-with-sysreptor/)
- [Syslifters/OffSec-Reporting (GitHub)](https://github.com/Syslifters/OffSec-Reporting)
- [OSCP Exam Report demo PDF](https://docs.sysreptor.com/assets/reports/OSCP-Exam-Report.pdf)