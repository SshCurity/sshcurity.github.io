---
title: "Blog Infrastructure Automation — Quartz, GitHub Actions, and No More Forgotten Local Builds"
description: "A record of solving a Quartz blog's missing local builds, SPA router conflicts, CDN cache illusions, and a dead sync script with GitHub Actions and more."
tags:
  - Quartz
  - GitHubActions
  - Automation
  - Blog Operations
---

> [!summary] ⏱️ 5-Second Key Summary
> - **One-line analogy**: Blog operations automation is **the process of letting go of the vague belief that "someone must be handling it," tying the things people forget (local builds) to a factory conveyor belt (GitHub Actions CI), and replacing a night watchman dozing off alone (an always-on monitoring script) with a one-time lock (`sync.ps1`) that you firmly lock up when leaving work**.
> - **Four core problems solved**: ① `build.mjs` local build forgotten → **GitHub Actions CI build integration**, ② Quartz SPA router breaking external static pages → **applying `data-router-ignore`**, ③ illusion of CSS changes not taking effect → **identifying the Fastly CDN `max-age=600` cache as the cause**, ④ dead `auto-sync.ps1` always-on process → **switching to a one-shot `sync.ps1` saved with UTF-8 BOM**.
> - **Collaboration style**: The user only reported symptoms like "I can't see it" or "clicking doesn't work," and Claude performed all the root-cause tracing (`spa.inline.ts` analysis, cache-bypass fetch comparison, process inspection) and code fixes — a real-world AI debugging record.

This blog is built with [Quartz](https://quartz.jzhao.xyz/) and deployed to GitHub Pages. The structure is: write markdown in `content/`, push, and GitHub Actions builds and deploys it. But in operation, problems kept recurring outside this basic structure. They were **problems caused by inserting standalone static pages that Quartz doesn't know about into subpaths**, like the [Security Issues · MITRE ATT&CK Overview](/security-issues/).

This article is not a record of me digging through the code and debugging myself. I only reported symptoms like "I can't see it" or "clicking doesn't work" to Claude (AI), and Claude performed the root-cause tracing and code fixes directly within the session.

```mermaid
flowchart TD
    Edit["✍️ Local edits<br/>content/*.md · 보안이슈/*.psv, *.md"] -->|"Run one-shot sync.ps1 (UTF-8 BOM)<br/>or git push"| CI["⚙️ GitHub Actions (deploy.yml)"]
    subgraph CIPipeline["CI single build pipeline<br/>(no more forgotten local builds)"]
        direction LR
        Q["① npx quartz build"] --> B["② node 보안이슈/build.mjs"]
        B --> C["③ cp 보안이슈/index.html → public/security-issues/"]
    end
    CI --> CIPipeline --> Pages["🌐 GitHub Pages deploy (Fastly CDN)"]
    Pages -->|"attach data-router-ignore to internal links"| SPA["✅ Bypasses the Quartz SPA router<br/>and loads the standalone /security-issues/ HTML normally"]
```

---

## Blog Infrastructure Troubleshooting at a Glance — Summary Table of Four Issues

**💡 One-line analogy**: A table contrasting the **four frustrating symptoms** the user experienced with the **real culprits and prescriptions** that AI (Claude) found by opening the hood.

| No. | Symptom the user experienced | Root cause Claude found | Final solution (applied code/config) |
|---|---|---|---|
| **Problem 1** | Fixed the security-issues source and pushed, but the site still shows the old content | `node build.mjs` only runs locally, so forgetting the local build and pushing only the source deploys the old `index.html` | GitHub Actions **`deploy.yml` with `node "보안이슈/build.mjs"` and a copy step built in** |
| **Problem 2** | Typing `/security-issues/` in the address bar opens it, but clicking links within the blog breaks it | Quartz's `enableSPA: true` router (`spa.inline.ts`) intercepts link clicks and tries to swap only the DOM via fetch, colliding with the standalone HTML | Adding the **`data-router-ignore`** attribute to `<a>` tags to force a full browser page navigation |
| **Problem 3** | Fixing the sidebar CSS many times doesn't change the screen | Quartz adds content hashes to JS but **`index.css` has a fixed file name**, so it gets caught by the GitHub Pages (Fastly CDN) `max-age=600` (10 minutes) cache | Verify server-side reflection with `?bust=Date.now()` (`cache: 'no-store'`), then guide a hard refresh (later task: hashing CSS file names) |
| **Problem 4** | Auto-sync (`auto-sync.ps1`) stopped running, and the newly written `.ps1` had Korean parsing errors and `git push` errors | ① The 30-second-interval always-on monitoring window had quietly died<br/>② Windows PowerShell 5.1 breaks **Korean scripts without UTF-8 BOM**<br/>③ `git push 2>&1` redirection misreads normal stderr progress logs as `NativeCommandError` | Abandon the always-on daemon and **switch to a one-shot `sync.ps1` (saved as UTF-8 with BOM + `2>&1` removed)** |

---

## 1. Problem 1: Forget to Build Locally and the Site Stays on Old Content

**💡 One-line analogy**: The mistake of fixing only the dough (`*.psv`, `*.md`) at home, **forgetting to bake it in the oven (`node build.mjs`)**, and putting yesterday's cold bread (`index.html`) straight onto the shop's display shelf was solved by **automating it so that it always bakes fresh right before the shop's display (GitHub Actions CI)**.

### Symptoms and Cause
- The security-issues tracker has a structure where `psv` and markdown sources are run through `node build.mjs` to generate a single `index.html` (see [[Building a Security Issue Tracker - A Serverless Static Tool with psv and build.mjs|Building a Security Issue Tracker — A Serverless Static Tool with psv and build.mjs]]).
- If you only fix the source files (`일일/*.md`, `*.psv`) and push while forgetting to run `node build.mjs` locally, the new source goes into the repository, but the `index.html` that actually gets deployed remains in its pre-update state.

### Solution: Move Build Responsibility from Local (Humans) to CI (GitHub Actions)
Claude added the build and copy steps directly to `.github/workflows/deploy.yml`.

```yaml
- name: Build Quartz
  run: npx quartz build
- name: Build security-issues page from source
  run: node "보안이슈/build.mjs"
- name: Copy security-issues static page
  run: |
    mkdir -p public/security-issues
    cp "보안이슈/index.html" public/security-issues/index.html
```
- **Effect**: Now, just pushing the source files makes CI run `build.mjs` directly every time and produce the latest `index.html`. **The key is "not relying on committed build artifacts, but regenerating them from the original source at deploy time."**

---

## 2. Problem 2: Quartz's SPA Router Breaks External Static Pages

**💡 One-line analogy**: The apartment complex shuttle bus (Quartz SPA router) tried to handle all movement only by the complex's internal broadcast standards, so **it tried to forcibly load passengers going to the standalone building outside the complex (`/security-issues/`) onto its own bus and caused an accident**. Writing **"Please walk out this road yourself (`data-router-ignore`)"** on the sign solved it.

### Symptoms and Cause (Analyzing `spa.inline.ts`)
- Typing `/security-issues/` directly into the address bar opened it fine, but clicking links within the blog broke the screen or failed to enter — that was the symptom.
- Claude read Quartz's router source code (`spa.inline.ts`) directly and found the cause. When Quartz has `enableSPA: true`, it intercepts internal link clicks, fetches them, and swaps only the DOM without a full page reload — but `/security-issues/` is not a page Quartz made; it's a standalone HTML with a completely different structure, so they collided.

```ts
const getOpts = ({ target }: Event) => {
  if (!isElement(target)) return
  if (target.attributes.getNamedItem("target")?.value === "_blank") return
  const a = target.closest("a")
  if (!a) return
  if ("routerIgnore" in a.dataset) return  // The key escape hatch!
  ...
}
```

### Solution: Add One Line — the `data-router-ignore` Attribute
After confirming that the router code already has the `"routerIgnore" in a.dataset` condition, I added the **`data-router-ignore`** attribute to the link tag.

```html
<a href="/security-issues/" data-router-ignore>Security Issues · MITRE ATT&CK Overview</a>
```
Every link pointing to a standalone static page outside Quartz should carry this attribute, and then the SPA router will skip it and the browser will perform its default full navigation.

---

## 3. Problem 3: I Fixed the CSS but Can't See It — Turns Out It Was a 10-Minute Cache

**💡 One-line analogy**: The kitchen (server) was already serving the new menu, but **the floor manager (CDN/browser cache) kept showing customers the old menu board (`index.css`) it had taken a picture of 10 minutes ago** — that was the situation.

### Verifying Symptoms and Cause
- While fixing the sidebar link design many times, I asked "It didn't change?" every time, and Claude answered "The server is already up to date" — at first that was suspicious.
- In response, Claude proved it with a script that forcibly bypassed the cache, fetched the server's actual CSS, and compared it.

```js
// How Claude verified it — ignore the cache, re-fetch only the server's latest CSS, and compare
const r = await fetch('https://.../index.css?bust=' + Date.now(), { cache: 'no-store' })
```

- **Root cause**: Quartz automatically invalidates the cache for JS files by appending content hashes, but **`index.css` has a fixed file name**. Combined with GitHub Pages (Fastly CDN)'s default `max-age=600` (10 minutes) and the browser cache, the old CSS was displayed for 10 minutes right after the push.
- **Response**: For now, verify with a hard refresh (`Ctrl+Shift+R`), and as a fundamental fix, leave it as a task to improve the Quartz build pipeline so that content hashes are also appended to CSS file names.

---

## 4. Problem 4: The Betrayal of the Always-On Monitoring Script and Two PowerShell 5.1 Traps

**💡 One-line analogy**: The security robot (`auto-sync.ps1`) set to stand a 24-hour watch was found to have quietly shut down when the window closed, so **we switched to a one-time clock-out switch (`sync.ps1`) that finishes locking up with a single button press when work ends — and this time, the old Windows translator (PowerShell 5.1's encoding/stderr) became the obstacle**.

### 1) Switching from Always-On Monitoring (`auto-sync.ps1`) to One-Shot Execution (`sync.ps1`)
- At first, I believed that `auto-sync.ps1`, which checked `git status` every 30 seconds and auto-committed and pushed, was running — but when Claude checked the running process list, **it had quietly died** when the window closed or the session changed.
- Restarting it, I confirmed that due to the nature of the session environment it would terminate quickly, so instead of an unstable always-on process, I restructured it into **a one-shot script that runs exactly once when the work routine ends** (`build.mjs → git add (only the 보안이슈 folder) → commit → push`).

```powershell
D:\98. blog\보안이슈\sync.ps1
```

### 2) Two Traps of Windows PowerShell 5.1 and Their Solutions
Two traps specific to the Windows environment that Claude found in the parsing/execution errors that occurred when first running the newly created `sync.ps1`.

1. **Trap A — Korean Scripts and Missing UTF-8 BOM**:
   - Saving a `.ps1` file containing Korean as **UTF-8 (without BOM)** causes Windows PowerShell 5.1 to misread it as the system default code page (CP949), breaking the strings and causing syntax parsing errors. It must be saved as **UTF-8 with BOM (`$true`)**.
   ```powershell
   [System.IO.File]::WriteAllText($path, $content, [System.Text.UTF8Encoding]::new($true))
   ```
2. **Trap B — `git push 2>&1` Redirection and `NativeCommandError`**:
   - Git also outputs normal progress messages (`To github.com:...`) to the standard error (`stderr`) stream.
   - When PowerShell captures this with `2>&1`, even normal progress output is treated as an `ErrorRecord` (`NativeCommandError`), which can halt the script, so it's safer not to unnecessarily redirect native Git command output.

---

## 5. Wrap-Up — The Solid Deployment Structure That Remains Now

**💡 One-line analogy**: **The current blog infrastructure, where all the implicit beliefs of "it must be running automatically" have been swept away, leaving only deterministic pipelines verified by eye.**

```text
content/*.md, 보안이슈/*  (edited directly by humans)
        │ push (or one-shot sync.ps1)
        ▼
GitHub Actions: npx quartz build + node 보안이슈/build.mjs
        │
        ▼
GitHub Pages deploy (1–2 minutes)
```

1. **Not trusting local build artifacts** — making CI rebuild from the original source on every commit
2. **For pages the SPA router doesn't know about** — not delegating routing to it, using `data-router-ignore`
3. **When the screen doesn't change** — suspecting the cache and directly cross-checking with `cache: 'no-store'`
4. **Instead of a dead always-on process** — switching to a one-shot script with BOM encoding

All four ultimately converge on one principle: **"Don't believe something is happening automatically — verify it actually is."**