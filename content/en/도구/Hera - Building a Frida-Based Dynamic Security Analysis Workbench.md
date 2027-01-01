---
title: "Hera — Building a Frida-Based Dynamic Security Analysis Workbench"
description: "This post covers the process of building Hera, a PySide6-based dynamic analysis tool that uses Frida to tamper with plaintext right before encryption, for assessing apps that use raw TCP and their own custom encryption."
tags:
  - Frida
  - Dynamic Analysis
  - Mobile Security Assessment
  - Protocol Analysis
  - MCP
  - Assessment Tools
  - Hera
---

> [!summary] ⏱️ 5-Second Key Summary
> - **One-line analogy**: While a general web proxy (Burp Suite) struggles just staring at the **sealed, encrypted letter envelopes (wire packets)** traveling through the post office, **Hera** is **a special agent who reads and swaps out the original letter right on the desk — at the in-memory encryption function call point — before the sender seals it into the envelope and locks it**.
> - **Core principle**: When assessing `raw TCP + native custom encryption` apps, instead of reverse-engineering and reproducing every session key, sequence, and framing detail, it **uses Frida (`Interceptor.attach`) to tamper with the plaintext buffer right before encryption in-place**, and integrates a TCP Repeater with automatic Length-prefix recalculation and AI (MCP) connectivity into a single PySide6 GUI.
> - **Architectural strength**: By thoroughly separating framework-independent pure logic (`core/`) from the Frida-version-dependent instrumentation layer (`frida/adapter.py`), it could respond to rolling the pin back to `frida 16.5.1` over an Anti-Frida issue with a single-file fix.

> [!warning] Development Status and Usage Cautions
> - 🚧 **Work in Progress**: It is in the testing phase and still needs usability improvements and bug verification. This is not a stable release.
> - ⚠️ **Use only on authorized assets**: Use it only on your own apps or assessment targets you have been explicitly permitted to test. This is a tool for security research and assessment.

Sooner or later, every assessment runs into a target that Burp Suite-style proxies cannot reach: **an app that layers a custom protocol over raw TCP and applies its own encryption at the native layer before transmission**. Without knowing the session key, sequence, and framing, the data you catch on the wire (network packets) is just a blob of ciphertext.

That is why I started building **Hera**: a dynamic security analysis workbench that bundles **Frida-based runtime instrumentation, packet capture, protocol replay, and AI agent (MCP) integration** into a single GUI.

```mermaid
flowchart LR
    Target["🎯 Target process<br/>(raw TCP + native encryption)"] <-->|"agent.js injection<br/>Interceptor.attach() plaintext hook & replace"| Frida["⚡ hera/frida/<br/>(FridaManager · FridaAdapter)"]
    Target <-->|"packet capture · replay"| Net["🌐 hera/net/<br/>(TCP Repeater · MITM · tshark)"]
    Frida & Net -->|"QTimer event drain · Correlate"| Core["🧠 hera/core/ & ui/<br/>(PySide6, 10 workspaces)"]
    Core <-->|"local HTTP snapshot ↔ hera_mcp.py"| MCP["🤖 AI agents (Claude / Codex)<br/>real-time hook & Trace lookup and assistance"]
```

---

## Hera's 10 Workspaces at a Glance — Feature Summary Table

**💡 One-line analogy**: In the old days, you would fill your monitors with a separate Frida terminal window, Wireshark packet window, hex editor, notepad, and AI chat window, and cross-reference them until your eyes spun. Hera is a **workbench that consolidates every one of those instrument panels into a single cockpit**.

| Workspace | Core responsibilities | Role in real-world assessments (why it matters) |
|---|---|---|
| **1. TARGET** | Process selection, function-name glob hooking, `module+offset` address hooking (IDA/Ghidra RVA), Replace rules (plaintext tampering + length change allowed) | Applies immediate hooking and plaintext replacement not only to functions with live symbols but also to offset addresses in stripped native binaries |
| **2. FRIDA / Trace** | Real-time event stream, unified regex search across `Type/Module/Function/Preview`, **Backtrace** (call stack + argument origin tracking) | Traces the upper call stack to find who called the encryption function and pinpoint where in the business logic it happens |
| **3. FRIDA / Intercept** | Brings the Burp Intercept concept to Frida hooking — real-time pause and modification in both request and response directions | Freezes memory right before encryption, lets you edit the values directly, then resumes transmission |
| **4. HEX** | 16-bytes-per-row aligned hex editor + synchronized Offset·ASCII scrolling | Precise editing of binary structures and packet bytes |
| **5. REPLAY** | Web/TCP Repeater (**automatic Length-prefix recalculation**, Hex Diff), **Protocol Lab** (automatic detection of fixed/variable fields), **Mutation Lab** (per-field tampered-response Diff) | Automatically corrects the length headers of custom TCP protocols that break whenever a byte length changes, then performs fuzzing and replay |
| **6. NET** | HTTP/HTTPS MITM proxy, built-in browser integration | Observe general web/API traffic and native socket communication together inside one tool |
| **7. CAPTURE** | `tshark`/Npcap real-time packet capture, regex filters, simultaneous `.pcapng` saving | Secure raw packet evidence from the actual network interface |
| **8. TIMELINE** | Unified chronological view of Frida Trace + packets + proxy flows, **Correlate** (match plaintext bytes to actual packets) | Connects the cause and effect: which network packet did the plaintext caught in memory actually go out as, and when |
| **9. ASSESSMENT** | CWE/CVSS-based structured Findings + evidence linkage (original bytes, SHA-256, and timestamps preserved), Markdown+JSON report Export | Packages the vulnerabilities found during an assessment and their integrity evidence into a report immediately |
| **10. MCP** | Exposes Hera's real-time state as MCP tools (`hera_mcp.py`) | AI agents like Claude directly query the current hooking state and Traces to assist the analysis |

---

## 1. Core Principle — Why Memory, Not the Wire

**💡 One-line analogy**: Once cargo is loaded onto the armored truck (the network socket), you have to break through the bulletproof glass and locks (session keys, sequences, framing). But **if you stand inside the bank teller's window — the encryption function entry point — where the clerk counts the money and puts it into the bag, you can see and swap the plaintext bills exactly as they are.**

### The Memory-Layer Hooking Pipeline
Hera's core idea is simple: **intercept the plaintext buffer in memory right before encryption happens**.

```text
TARGET Start
  → FridaManager → FridaAdapter → inject agent.js into the target process via frida
  → agent.js: hook the encryption function with Interceptor.attach()
    right before the call, replace the plaintext buffer in-place (Replace) → deliver the event via send()
  → the GUI drains events with QTimer and reflects them in the Trace table
```

- **No session key or sequence reproduction needed**: Because it captures at the encryption function call point rather than the socket (wire) level, there is no need to reverse-engineer and reimplement complex key exchange, sequence numbers, or framing.
- **In-place plaintext replacement**: Once you swap out only the plaintext in memory, the app's own original logic takes care of the encryption and packet transmission that follow.

![Hera TARGET workspace — process selection and hooking rule configuration screen](/ko/도구/images/hera-target.png)

![Hera Trace workspace — real-time event stream captured by Frida hooking](/ko/도구/images/hera-trace.png)

### The Savior for Custom Protocol Assessment: TCP Repeater with Automatic Length-Prefix Recalculation
The TCP Repeater sends and receives directly over raw sockets while **automatically recalculating the length-prefix field**. In custom binary protocols where the entire length field breaks and the server drops the connection the moment a single byte grows, it eliminates the pain of manually punching hex calculations every time.

![Hera TCP Repeater — hex editing with automatic length-prefix recalculation and diff against the original](/ko/도구/images/hera-tcp-repeater.png)

---

## 2. MCP Integration — AI Looks Directly into the Assessment Session

**💡 One-line analogy**: Instead of the analyst screenshotting the screen and explaining it to the AI, this is **a structure where you plug an auxiliary instrument monitor (`hera_mcp.py`) into the AI (Claude) sitting in the co-pilot seat and simply say, "From the Traces you just caught, pick out only the calls with abnormal argument lengths."**

- Hera communicates with **`hera_mcp.py`**, a separate process, through a local HTTP status snapshot, and exposes it as an MCP (Model Context Protocol) standard tool.
- AI clients like Claude directly query which functions are currently hooked and which plaintext buffers landed in the Trace table, and assist the analysis.
- This is the result of embedding, into a self-built tool, the **"AI directly operates the assessment tools"** pattern covered in [[Adding MCP to Vulnerability Analysis Tools - Connecting Ghidra, Burp, and jadx to Claude|Adding MCP to Vulnerability Analysis Tools — Connecting Ghidra, Burp, and jadx to Claude]].

![Hera MCP workspace — AI agent integration status screen](/ko/도구/images/hera-mcp.png)

---

## 3. Architecture Design and Module Isolation (`core` · `frida` · `net` · `ui`)

**💡 One-line analogy**: This is a structure that **separates the car's engine control logic (`core`), the instrument panel screens (`ui`), and the tire adapter (`frida/adapter.py`) that can be swapped out at any time**, so that even when the tire spec (the Frida version) changes, you do not have to rebuild the car body.

```text
hera/
├── core/     — framework-independent pure logic
│               event models, hexdump, length-field, Correlate, Protocol Lab, Mutation Lab,
│               structured Finding+Evidence — all unit-testable with zero Qt dependency
├── frida/    — instrumentation engine (adapter = frida API isolation, agent.js = JS inside the target, manager = orchestration)
├── net/      — network I/O (raw HTTP client, tshark capture, MITM proxy, CA)
└── ui/       — PySide6(Qt) panels, 1:1 with the workspaces

hera_mcp.py   — MCP stdio server entry point (separate process)
run.py        — GUI entry point
```

### Where the Architecture Separation Paid Off: The Frida Version Rollback
- **Independence of `core/`**: All core logic — event models, Hexdump, Length-field calculation, Correlate, Protocol/Mutation Lab, structured Finding+Evidence — has zero Qt (GUI) dependency, so fast unit testing is possible.
- **Single-point isolation in `frida/adapter.py`**: The only code that calls the `frida` library directly lives in the single file `frida/adapter.py`. So when we actually hit **a phenomenon where attach stalls on certain Anti-Frida-protected targets under `frida 17.x`**, **pinning and rolling back to `16.5.1` was cleanly finished with a single-file fix**.

---

## 4. Development Approach and Roadmap

**💡 One-line analogy**: The architecture design and validation against real targets were done with **a person (the analyst) gripping the wheel directly**, while the massive implementation and code cross-verification ran with **Claude Code (driving assist) and Codex (adversarial auditor) riding along on both sides** — that is how this project was driven.

### How It Was Built — An Honest Retrospective
- **Division of roles**: I personally handled the design, feature prioritization, and validation against real targets. For implementation, I pair-programmed with Claude Code and, following the workflow introduced in [[Cross-Checking Claude's Work with Codex - Connecting Two AIs over MCP|Cross-Checking Claude's Work with Codex — Connecting Two AIs over MCP]], ran Codex cross-review and a multi-agent code review with an adversarial perspective before each commit.
- **Why it is still WIP**: Not because "we built it with AI, so it must be perfect." Whether the design is right is still being validated as we keep colliding with genuinely tricky targets, and we are at the stage of catching UI usability issues and edge-case bugs one by one through real-world use.

### Runtime Requirements and Remaining Tasks
- **System requirements**: `Windows` + `Python 3.12+` (using the `CAPTURE` workspace requires a separate `Wireshark` [`tshark` + `Npcap`] installation)
- **Roadmap**:
  1. **Protocol Lab enhancements**: TLV (Type-Length-Value) recursive parsing and automatic CRC algorithm inference
  2. **Mutation Lab expansion**: Built-in dictionary of known injection payloads
  3. **Evidence & reporting**: Automatic sensitive-information masking (Redaction) rules and HTML/PDF report Export support