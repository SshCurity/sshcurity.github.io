---
title: "Building a Security Issue Tracker — A Serverless Static Tool with psv and build.mjs"
description: "A write-up of the process and design decisions behind a single-HTML security issue tracker that runs without a server, built with PSV data and a build.mjs that uses only Node.js built-in modules."
tags:
  - Vibe Coding
  - MITRE-ATT&CK
  - Security News
  - Static Site
  - Assessment Tool
---

> [!summary] ⏱️ 5-Second Key Summary
> - **One-line analogy**: Spinning up a heavy database and a cloud server to organize the security news that pours in every day is **like driving a large container truck to the neighborhood mart just to go grocery shopping**. Instead, I built **a 'single-page interactive encyclopedia (`index.html`)' that opens with nothing but a double-click, anytime and anywhere, using a notepad (`PSV`) delimited by pipes (`|`) and one assembly manual (`build.mjs`)**.
> - **Core principle**: Incident bodies (`*.md`) and ATT&CK mappings (`*.psv`) are parsed and reference-integrity-checked using only Node.js built-in modules (`fs`, `path`), then CSS and JS are all inlined and merged into **a single 320KB static file that runs without a server**.
> - **Key design lesson**: Instead of the commas (`,`) that routinely appear in Korean sentences, I used pipes (`|`) to avoid escaping hell, and embedded **incident-ID and technique-ID cross-validation** — which became essential once the data passed 50 entries — into the build script to block manual typos at the source.

There is no time to read every security incident article carefully every day. The reality is that you skim the title and the rough content and move on, and once you read and move past it like that, **"which MITRE ATT&CK technique this incident was"** and **"whether a similar incident happened before"** quickly slip out of memory. The tool I built to make the flow visible at a glance from just the titles, and to make the skimming itself easier, is [Security Issues · MITRE ATT&CK Overview](/security-issues/).

```mermaid
flowchart LR
    subgraph Source["① Raw text data (managed in Git)"]
        direction TB
        MD["일일/*.md · 과거3년/*.md<br/>(plain language / cause / intrusion path / response)"]
        PSV1["ATTACK/매핑.psv<br/>(incidentID|tactic|technique|evidence|description)"]
        PSV2["ATTACK/_catalog.psv<br/>(official ATT&CK technique catalog)"]
        PSV3["국내뉴스.psv · 분류.psv · 용어집.psv"]
    end
    subgraph Build["② Dependency-free build & validation (node build.mjs)"]
        Parse["PSV/MD parsing<br/>(uses only Node.js built-in fs · path)"]
        Check["🔍 Reference integrity validation<br/>(warns on nonexistent incident IDs · typo'd technique IDs)"]
        Inline["📦 Template substitution & inline packaging<br/>(combining data + CSS + JS)"]
        Parse --> Check --> Inline
    end
    subgraph Output["③ Deployment artifact"]
        HTML["📄 Single index.html (~320KB)<br/>Double-click to run without a server & deployed at /security-issues/"]
    end
    Source --> Build --> Output
```

---

## Security Issue Tracker Architecture Choices at a Glance — Comparison Table

**💡 One-line analogy**: When building a tool you record in and search a few lines a day, these are **four technical trade-offs made to drive the 'number of parts to manage' down to zero**.

| Design decision point | Heavy alternative commonly chosen | ✅ **This project's choice** | Practical gains and trade-offs accepted |
|---|---|---|---|
| **1. Runtime & hosting** | DB + backend API server, or Notion/external SaaS | **Serverless single `index.html` (~320KB)** | **Gain**: 0 cost for login and hosting, works immediately even when put on a USB and double-clicked, deployment done by copying a folder<br/>**Trade-off**: the HTML file grows as the data grows |
| **2. Data storage format** | CSV (comma-separated) or complex nested JSON | **PSV (`|` pipe-separated text)** + Markdown | **Gain**: complete avoidance of the comma (`,`) and quote escaping hell that routinely appears in Korean summary text, maximized Git diff readability |
| **3. Build dependencies** | Webpack/Vite + a pile of `npm` packages | **Node.js built-ins (`fs`, `path`) single `build.mjs`** | **Gain**: build instantly anywhere with one line, `node build.mjs`, with no worry about `node_modules` installation or version breakage |
| **4. Data quality management** | Comparing with your own eyes (manual review) | **Automatic reference integrity validation at build time** | **Gain**: even past 50 incidents, typo'd incident IDs in `매핑.psv` or nonexistent ATT&CK technique IDs are caught immediately at build time |

---

## 1. Why Files Alone Without a Server — Three Design Constraints

**💡 One-line analogy**: If the daily notebook you use every day demands a login window or an internet connection every time it opens, you end up not using it at all, so I set **three iron rules: 'runs instantly on double-click · edit directly in a text editor · copy one file and distribution is done'**.

### The Three Constraints Nailed Down from the Start
1. **It must open immediately on double-click without a server**: it has to work as-is on a local file system, without a separate web server or DB daemon.
2. **The data must be directly editable as text files**: instead of building a dedicated admin UI, you must be able to open it in an editor, add a few lines, and manage the history with Git.
3. **The result must be a single file**: deployment and sharing must end with copying one `index.html` file.

```text
일일/*.md, 과거3년/*.md   — incident bodies (plain language / cause / intrusion path / response)
ATTACK/매핑.psv               — incidentID|tactic|technique|evidence|description
ATTACK/_catalog.psv              — official ATT&CK technique list
국내뉴스.psv, 분류.psv, 용어집.psv
        │  node build.mjs
        ▼
index.html (single file that opens without a server, ~320KB)
```

---

## 2. Core Implementation Details — PSV Format and Build-Time Integrity Validation

**💡 One-line analogy**: Wrapping every comma (`,`) in an incident summary in quotes is **as tiring as having to ask permission every time you breathe**, so I switched the delimiter to a pipe (`|`) and attached a **'part-number cross-check sensor'** to the assembly machine (`build.mjs`) so that an alarm sounds the moment a defective part (a typo'd ID) slips in.

### 1) Why PSV (Pipe-Separated Values) Instead of CSV?
- Security incident descriptions and one-line summaries routinely contain commas (`,`).
- With CSV, every time a comma appears you have to wrap the field in double quotes (`"..."`) and escape the internal quotes as well, so mistakes are frequent when editing the text file directly.
- The pipe character (`|`), on the other hand, almost never appears in general article summaries, so the parsing and escaping rules become extremely simple.

### 2) 'Reference Integrity Validation' That Became Essential Past 50 Entries
`build.mjs` does not simply merge files into one — it also **doubles as foreign key constraints in a database**.
- It checks whether the `incidentID` written in `매핑.psv` actually exists in the `일일/*.md` or `과거3년/*.md` incident documents.
- It checks whether the mapped `techniqueID` (e.g., `T1190`) actually exists in the official MITRE ATT&CK technique list in `_catalog.psv`.
- If anything is missing or typo'd, it immediately prints a warning to the build console.

```python
# Defense: validation logic from the actual build script — reference integrity check (conceptual example)
nonexistent_incident_IDs = IDs_referenced_in_mapping - actual_incident_doc_IDs
if nonexistent_incident_IDs:
    warn(f"매핑.psv references nonexistent incidents: {nonexistent_incident_IDs}")
```

### 3) The Bright and Dark Sides of Single-HTML Inline Packaging, and Operational Issues
- **Advantage (ultra-simple deployment)**: since routing, data, rendering logic, and styles are all inlined into a single `index.html`, the file size grew to about **320KB**, but deployment is done just by copying one file into the blog's subpath (`/security-issues/`).
- **Cross-issue 1 (Quartz SPA router conflict)**: because standalone HTML that Quartz does not know about was inserted into a subpath, clicking internal blog links got intercepted by the SPA router and broke the screen; this was solved with the `data-router-ignore` attribute (see [[Blog Infrastructure Automation - Quartz, GitHub Actions, and No More Forgotten Local Builds|Blog Infrastructure Automation — Quartz, GitHub Actions, and No More Forgotten Local Builds]]).
- **Cross-issue 2 (build timestamp diff)**: `build.mjs` bakes the build-time date into `index.html`, so even with identical source data, rebuilding adds one line to the Git diff because of the date line. This is the part where unnecessary changes get caught when combined with CI automation, so there are plans to improve it to a source-hash basis later.

---

## 3. How It Was Built and Retrospective — AI Pair Programming and Cross-Validation

**💡 One-line analogy**: The coding work (PSV parser, mapping of 15 ATT&CK tactics, single-HTML template substitution) was **handled quickly by Claude Code**, **the human directed the domain rules for 'which typos and omissions to filter out'**, and finally **Codex swept the build script's edge cases one more time** — that is how this three-way formation completed it.

- **Division of roles**:
  - **Claude Code**: wrote the PSV parsing and validation logic in `build.mjs`, built the UI mapping 15 ATT&CK tactics, and implemented single-HTML inline bundling
  - **Author (human)**: entered the real data daily and defined the cases the validation logic must catch (typo'd incident IDs, references to deprecated or nonexistent techniques), and provided usability feedback
  - **Codex cross-validation**: following the approach in [[Cross-Checking Claude's Work with Codex - Connecting Two AIs over MCP|Cross-Checking Claude's Work with Codex — Connecting Two AIs over MCP]], after modifying the build script, had Codex do a second review to check parsing edge cases
- **Conclusion**: even without a grand framework or DB, for the purpose of **"writing a few lines daily, searching, and reviewing again"**, the combination of `PSV + dependency-free build script + single HTML` was the most maintainable and powerful answer.