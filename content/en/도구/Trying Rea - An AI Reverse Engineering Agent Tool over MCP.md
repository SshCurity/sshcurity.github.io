---
title: "Trying Rea — An AI Reverse Engineering Agent Tool over MCP"
description: "A hands-on review of Rea, an AI reverse-engineering MCP server distributed as the npm package rea-agents, run directly to check its JS static analysis results and permission-related cautions."
tags:
  - Tools
  - MCP
  - Reverse Engineering
  - AI Agent
---

> [!summary] ⏱️ 5-Second Key Summary
> - **One-line analogy**: Rea (`rea-agents`) is not a surgeon performing the surgery directly, but **an 'all-purpose surgical instrument tray' that bundles the scalpels and endoscopes (Ghidra, IDA, Hopper, jadx, adb, tshark) already laid out in the operating room so an AI agent can wield them all from one place** (though one scalpel for JS/Electron static analysis is built in).
> - **Core verification result**: Without installing any external tools, `npx rea-agents` alone was confirmed to actually run **JS application AST-based static analysis (`analyze-javascript-application`) and hardcoded secret / reference graph extraction**, and I felt firsthand the 'AI-agent-consumption-only' design that pours out a structured graph of **35,808 tokens (4,943 lines)** from a 3-file toy app.
> - **Core caution**: Native/mobile reverse engineering still depends on the user's existing tool installations and licenses (`GHIDRA_INSTALL_DIR`, IDA, etc.), and because it is a giant MCP server holding process execution, file writing, and network access permissions, **source verification and client approval controls** are essential.

[Rea](https://github.com/morluto/rea) is an **MCP server + CLI** distributed as the npm package `rea-agents`. According to the README, it covers native binaries (Ghidra/IDA/Hopper orchestration), JS/Electron apps (static analysis without execution), .NET/Go/Rust/WASM/EVM bytecode, Android (JADX/apktool/adb), game engine files, website/network captures (HAR/pcap), firmware, SQLite, and even observation of running processes — **a tool that aims to bundle nearly every reverse-engineering target under a single MCP interface** (TypeScript monorepo, MIT license, requires Node `>=22.19` / `24.11` / `26`).

In [[Adding MCP to Vulnerability Analysis Tools - Connecting Ghidra, Burp, and jadx to Claude|Adding MCP to Vulnerability Analysis Tools — Connecting Ghidra, Burp, and jadx to Claude]], I attached Ghidra, Burp, and jadx each separately via MCP bridges, and Rea looks like an attempt to absorb that role into a single package, so I installed it directly and verified what actually works and what doesn't.

```mermaid
flowchart TD
    CLI["🤖 AI agent / CLI call<br/>(npx --yes rea-agents ...)"] --> Rea["📦 Rea (rea-agents 6.7.0)<br/>100+ commands unified MCP orchestrator"]
    Rea -->|"① Built-in own engine (no external tools needed)"| Builtin["✅ JS / Electron AST static analysis<br/>(analyze-javascript-application)<br/>Generates a 4,943-line · 35,808-token Evidence graph"]
    Rea -->|"② External engine orchestration (env vars / installation needed)"| Ext["⚠️ Native · mobile · packet tools<br/>Ghidra · IDA · Hopper · jadx · adb · tshark · GDB"]
    Ext -.->|"doctor reports immediately if not installed"| Doctor["🩺 rea doctor<br/>Classifies missing_analysis_engine and guides to solutions"]
```

---

## Rea Verification Results at a Glance and Comparison Table with Hera

| Item | **Rea (`rea-agents 6.7.0`)** | **Hera (self-built Frida workbench)** |
|---|---|---|
| **Orientation (philosophy)** | **Broad and shallow (general-purpose orchestration)**: unifies every reverse-engineering target and existing tool under one MCP surface (100+ commands) | **Narrow and deep (dedicated dynamic instrumentation)**: solves raw TCP + native encryption hooking/replay problems directly at the memory layer |
| **Own analysis capability** | JS/Electron static AST analysis (`analyze-javascript-application`) confirmed to work immediately without external tools | Frida `agent.js` plaintext buffer hooking, automatic Length-prefix recalculation, self-implemented Protocol/Mutation Lab |
| **External tool dependency** | Native/APK analysis requires the user's own Ghidra/IDA/jadx/Hopper installations and licenses (check status with `doctor`) | Runtime instrumentation uses `frida` (pinned to 16.5.1), packet capture only integrates `tshark`/`Npcap` |
| **Output form and consumer** | Based on a 3-file toy app, a giant Evidence graph of **4,943 lines / 35,808 tokens** → not for humans to read but **designed for AI agents to cut and use with `--token-limit`/`--filter-output`** | PySide6 (Qt) GUI tables and Hex Diff for analysts + lightweight MCP status snapshots for AI assistance |
| **Verification scope of this test** | ✅ `npx` execution, `--help`, `doctor`, `capabilities`, `setup --dry-run`, `analyze-javascript-application`<br/>⏸️ Native engine integration (not installed), overwriting actual MCP settings (intentionally skipped) | Still being developed and verified in-house, up to real target process hooking, packet replay, and MCP integration |

---

## 1. Environment Check and `npx` Immediate Execution Test

**💡 One-line analogy**: Before permanently installing a heavy all-in-one toolbox in the room, **this is the stage of using a one-time rental (`npx`) to first open the catalog (`--help`) and check whether the 100 dishes written on the menu are actually on the list**.

### Node.js Requirements and Registry Check
```bash
node --version
# v24.14.0

npm ping
# npm notice PING https://registry.npmjs.org/
# npm notice PONG 198ms
```
It meets the required version (`>=24.11`) and registry access is also normal. Assuming heavy external tools like Ghidra/IDA/JADX are not installed in this environment, I tested from the path that needs no external tools first.

### `npx --yes rea-agents --help` Execution Result
```bash
npx --yes rea-agents --help
```
- I fetched the package with `npx` and ran it immediately without a local global install (test version: **`rea-agents 6.7.0`**).
- It ran without errors except for one `prebuild-install@7.1.3` deprecation warning line, and the `--help` output lists **more than 100 commands including `inspect-macho`, `decompile-jeb-item`, `capture-adb-screen`, `inspect-sqlite-database`, `inspect-pcap-capture`, `analyze-javascript-application`**.
- However, this only confirms that "the commands exist on the menu"; the analysis actually verified through to the end of execution is `analyze-javascript-application` in Section 3 below.

---

## 2. `doctor` and `setup --dry-run` — Checking What's Missing and Where It Attaches

**💡 One-line analogy**: Before starting the car's engine, **this is the process of running a dashboard self-check (`doctor`) to get an honest report on which parts (Ghidra, IDA, jadx) are missing, and just previewing the navigation settings change (`setup --dry-run`) without applying it**.

### `rea doctor` Execution: Clearly Pointing Out Missing Analysis Engines
```bash
npx --yes rea-agents doctor
```

```yaml
healthy: false
environment_healthy: false
scope_checks[14]:
  - name: node
    ok: true
    detail: 24.14.0
  - name: host
    ok: true
    detail: win32 x64
  - name: hopper
    ok: false
    classification: missing_analysis_engine
    remediation: "Run rea setup to install Hopper, or set HOPPER_LAUNCHER_PATH."
  - name: ghidra
    ok: false
    classification: missing_analysis_engine
    detail: GHIDRA_INSTALL_DIR is not set
  - name: ida-registration
    ok: false
    classification: missing_analysis_engine
    detail: IDA MCP registration is not configured.
  - name: jadx
    ok: false
    classification: missing_analysis_engine
    detail: Set REA_JADX_MCP_JAR to the absolute path of a caller-supplied jadx-headless-mcp 0.7.1 JAR. REA does not download or install it.
  ...
```

- **Observation points**:
  - This environment is missing all five — Hopper, Ghidra, IDA, jadx, and Kuna — and all were classified as `missing_analysis_engine`.
  - The interesting difference is in the **`remediation` guidance style**. Ghidra and jadx explicitly tell you to pass the installation path you already have as an environment variable, like `GHIDRA_INSTALL_DIR` or `REA_JADX_MCP_JAR` (`REA does not download or install it`), while **Hopper can be installed all the way through `rea setup`** (the `--install-hopper` option exists).

### `rea setup --dry-run`: Checking Path Detection While Protecting Existing Agent Settings
`rea setup` automatically registers the MCP server in agent configuration files like Claude Code, Codex, Cursor, and Gemini CLI. I didn't want to overwrite the AI client settings used in the current work session for experimentation, so I ran only `--dry-run` without `--client` or `--all-detected`.

```bash
npx --yes rea-agents setup --dry-run
```

```yaml
status: planned
plannedActions: []
appliedActions: []
...
registrations[6]:
  - client: antigravity
    config_path: "C:\\Users\\<user>\\.gemini\\config\\mcp_config.json"
    command: []
```
- Since it was `--dry-run` and no `--client` was specified, it didn't touch any actual configuration files at all (`plannedActions: []`), and it accurately detected and showed the configuration file path (`%USERPROFILE%\.gemini\config\mcp_config.json`) of the agentic CLI installed on the current system (here, `antigravity`/`agy`).

---

## 3. `analyze-javascript-application` — Verifying the Static JS Analysis That Actually Worked

**💡 One-line analogy**: Without running the program directly, **this is the work of thoroughly dissecting just the blueprint (AST syntax tree) and taking an X-ray photo (Evidence graph) of the secret key strings hidden deep in the code and the connection lines between parts**.

To verify the built-in path that needs no external tools, I created a mini JS "fake license check" app consisting of 3 files and tested it.

```javascript
// index.js
const crypto = require("crypto");
const { checkLicense } = require("./license");

function main() {
  const key = "hardcoded-super-secret-key-123";
  ...
  if (checkLicense(key)) { ... }
  const hash = crypto.createHash("sha256").update(key).digest("hex");
  return hash;
}
main();

// license.js
function checkLicense(key) {
  return key.length > 10 && key.startsWith("hardcoded");
}
module.exports = { checkLicense };
```

### Execution and Pipeline Progress Log
```bash
npx --yes rea-agents analyze-javascript-application "/tmp/rea-test-app"
```
*(Because it's a Git Bash environment, `/tmp` is actually mapped to `%LOCALAPPDATA%\Temp`.)*

When you run it, the steps **`parse_javascript_source` → application graph construction → `build_javascript_semantic_graph` → sealing → hashing** are printed in order and it completes.

```yaml
{"rea_progress":{"phase":"parse_javascript_source","message":"Parsing and projecting index.js (1/3)",...}}
{"rea_progress":{"phase":"parse_javascript_source","message":"Parsing and projecting license.js (2/3)",...}}
{"rea_progress":{"phase":"build_javascript_semantic_graph",...}}
{"rea_progress":{"phase":"analyze_javascript_application","terminal":true,...}}
evidence_id: ev_c88e17739f84701a75b926890fbc818ac0cebfb8ae0d400ccebe6cbee99a4d66
subject:
  name: rea-test-app
  digest:
    sha256: 354a14f9700ae33147f27688234788d97002702afcac51018a9a2facb873362d
```

### Result Analysis: The Identity of the 35,808-Token Evidence Graph and Its Honest Limitations
- **Overwhelming output size**: For a mere 3-file toy app, the result was a giant evidence graph of **4,943 lines, 35,808 tokens by `--token-count`**. You can feel why the `--filter-output` and `--token-limit` options exist separately — it's not a report for a human to read through with their eyes, but **a structure designed for an AI agent to query only the pieces it needs and cut them out to consume**.
- **Confirmed accurate static tracing**: When you grep the results, the hardcoded secrets and module relationships are restored exactly as graph nodes.
  ```yaml
  role_key: "literal:scope:function:82:409:binding:key:binding:\"hardcoded-super-secret-key-123\""
  value: hardcoded-super-secret-key-123
  ```
  The CommonJS relationship where `index.js` brings in `checkLicense` via `require("./license")`, the reference points, and even the `.startsWith` property access were all captured by AST static analysis alone, without execution.
- **Honest limitation (caveat) display**: Cautions like `"Call target checkLicense has ambiguous or unsupported assignments."` and `"Own property checkLicense is unknown-coverage."` are recorded alongside the results, so it distinguishes without exaggeration between facts confirmed by dynamic execution and the limits of static inference.

---

## 4. Overall Evaluation and Implications from the MCP Supply Chain Security Perspective

**💡 One-line analogy**: When bringing the all-purpose Swiss Army knife (Rea) onto the workbench, **you must first check not only how well the blade cuts (functionality) but also whether a safety lock (source verification, MCP approval policy) is engaged so the robotic arm (AI agent) holding the knife doesn't accidentally cut your hand**.

### What Was Confirmed and When Is It Worth Using?
- **Immediately usable area**: When you want to statically and quickly scan a JS/Electron app without running it and extract hash, location, and binding graphs, you can use it right away with one line of `npx` without any external license.
- **Its character as an orchestration layer**: For the remaining paths like native binaries, Android, and WASM, Rea is not magic that "does the analysis for you" but **"a unified adapter that lets AI wield the tools you already own (free Ghidra or paid IDA, Hopper, JEB)"**. If [[Hera - Building a Frida-Based Dynamic Security Analysis Workbench|Hera — Building a Frida-Based Dynamic Security Analysis Workbench]] is a dedicated tool that digs deep into a specific problem (native encryption hooking), Rea is a general-purpose platform that broadly bundles every target.

### Security Perspective: The Weight of Installing an MCP Server Itself
The README emphasizes that you must install only through the official repository (`github.com/morluto/rea`), `rea.tools`, and the npm package `rea-agents`. Actually checking the output of `npx --yes rea-agents capabilities` shows this warning is no exaggeration.
- **Exposure of powerful side effects (Effects)**: The operations Rea exposes carry the `launches_process`, `may_write_filesystem`, `may_access_network`, and `may_show_ui` properties, and high-risk commands like `adb push/install` and `GDB console command execution` exist as-is on both the CLI and MCP surfaces.
- **Control points**: In this test, only safe static analysis was run, so no actual process launch or network transmission occurred, but connecting this to an AI client via MCP opens **a channel through which the agent can request such high-risk operations** (see Section 6 of [[LLM Intro - LLM, Agent, and RAG Concepts|LLM Intro — LLM, Agent, and RAG Concepts]] and Path 7 of [[LLM Services and Cloud Attack Paths - Practical Assessment Checklist|LLM Services and Cloud Attack Paths — Practical Assessment Checklist]]). Therefore, along with verifying the package source, you must strictly enforce the client's **MCP tool execution approval policy**.
