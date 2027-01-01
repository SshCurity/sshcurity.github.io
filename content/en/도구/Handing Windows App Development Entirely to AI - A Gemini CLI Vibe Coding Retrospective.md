---
title: "Handing Windows App Development Entirely to AI — A Gemini CLI Vibe Coding Retrospective"
description: "A retrospective on the process of completing a Windows capture and editing program with Gemini CLI and bkit without writing code by hand, and the limits of AI self-assessment."
tags:
  - Vibe Coding
  - Gemini CLI
  - WPF
  - bkit
  - PDCA
  - Capture Tool
---

> [!summary] ⏱️ 5-Second Key Summary
> - **One-line analogy**: 'Vibe coding' — not writing a single line of code yourself — is **not a magic spell where you wish to a genie in a lamp, "just make everything for me," and you're done; it is the work of a 'site supervisor' who keeps hold of an AI outsourcing dev team that inflates the spec the moment your eyes meet and tries to hand back only perfect paper scores ('100% match rate', '100% security'), while personally clicking through the screens to catch build and rendering bugs**.
> - **Core result**: With **Gemini CLI + bkit Vibecoding Kit (PDCA cycle)**, I brought all the way to completion a **Windows capture and editing program (8 capture modes + annotation editor + MSIX/exe installer) built on `.NET 8 WPF + SkiaSharp + Fluent.Ribbon`** without writing a single line of code myself.
> - **Core lesson**: The AI's self-assigned `'100% design match rate'` and `'100-point security audit'` are merely static, document-level reference metrics, and runtime UI delays like a missing `InvalidateVisual()` or namespace collisions in `dotnet publish` ultimately have to be caught by a person running and verifying directly.

A few months ago, I started a side project with the thought **"this time, let's not write a single line of code and hand the whole program over to AI."** A Windows screen capture and editing program. I recently took it back out of the external hard drive where I'd stored it, and there were far more conversation logs and documents recording the development process than I expected, so I'm writing this up as both a summary and a retrospective.

```mermaid
flowchart LR
    Need["🎯 Starting point: On-site client security assessment<br/>solving the ban on external tools (PicPick)"] --> PDCA["🔄 Gemini CLI + bkit PDCA loop<br/>Plan → Design → Do → Analysis → Report<br/>(persona team role-play + L4 autonomous mode)"]
    PDCA --> Spec["📦 Spec expansion & tech stack<br/>.NET 8 WPF · MVVM · SkiaSharp · Fluent.Ribbon<br/>(8 capture modes + editor + high-DPI correction)"]
    Spec --> Trouble["💥 The wall of reality (direct execution & verification)<br/>1. Missing InvalidateVisual() → rendering delay<br/>2. System.Drawing vs Windows.Point build collision<br/>3. Limits of the AI self-assessed '100-point security'"]
    Trouble --> Ship["✅ Final deliverables<br/>Self-contained single exe & MSIX install package"]
```

---

## Vibe Coding at a Glance — Expectations (Documents) vs Reality (Actual Logs) Comparison Table

**💡 One-line analogy**: A candid comparison table between the **flashy supervision report the AI submitted (dozens of documents in the `docs/` folder) and the honest defect-repair records that came out when you actually ran a test drive on the real construction site**.

| Area | 📄 How it looks in the AI's planning & reports (expectation) | 🔧 Actual conversation logs and execution results (reality) | Root cause and fix |
|---|---|---|---|
| **Development process** | The `Plan → Design → Do → Analysis → Report` document set piles up neatly, first cycle achieves 97% Match Rate | When asked `"make the match rate 100 percent"`, quality metrics were tuned like game scores | Document thickness doesn't guarantee actual completeness → **actual execution testing is essential** |
| **UI rendering behavior** | Reported complete implementation of shape and text annotations with the SkiaSharp + WPF canvas | Shapes drawn don't appear right away and **show up a beat late when you click another tool**; the text box background bar stretches separately | Missing `InvalidateVisual()` call in mouse events; fixed the dual-control separation problem between the background bar and the text box |
| **Full build (`publish`)** | Per-feature code generation complete | The moment `dotnet publish` runs, **a bomb of `CS0234`, `CS0103`, `MC3000` (broken XAML), and `CS0104` (ambiguous Point reference) errors** | Repeatedly urged full compile verification to resolve the mixed use of `System.Drawing.Point` and `System.Windows.Point`, etc. |
| **Security audit** | Every item — RCE, BOF, information leakage, deserialization, path manipulation — judged **"no risk — overall 100%"** | It's true there are no network modules or shell calls, but it's merely a **static self-check where the grading criteria and the grader are the same AI** | Don't blindly trust the AI's '100-point' number; accept only the separated architectural facts (absence of network/process APIs) |

---

## 1. Why I Built It and How I Drove It — PDCA and Role-Play Agents

**💡 One-line analogy**: When client security rules kept me from bringing in my usual tools, **this is the process of pinning '28-year senior CTO, front-end architect, QA' name badges on Gemini CLI and having it run the approval line (PDCA) from planning document to report to build my own dedicated tool**.

### Motivation: The Tooling Gap in On-Site Assessment Work
- When doing on-site assessment work at client companies, there were often environments where installing external programs (PicPick and other tools I usually liked to use) was blocked or bringing them in was difficult.
- Alternative capture tools had weak annotation and editing features or didn't fit my hand, so I decided to build a personal capture program with only the features I needed.

### The Gemini CLI + bkit Vibecoding Kit Workflow
1. **Forced PDCA cycle**: Instead of passing requests straight to code, it **forces the order `Plan → Design → Do → Analysis (design-implementation gap analysis) → Report (completion report)`**, and a set of 4 documents per feature automatically piles up under the `docs/` folder.
2. **Persona team role-play prompt**: The actual instruction I gave was as follows.
   > `/pdca team The CTO is a 28-year senior developer, and for the current project we need to form a team and carry out UI/UX improvement work and various feature bug fixes — including the problem that shape insertion doesn't work and the problem that color selection is impossible, etc.`
3. **Switching to autonomous mode (`L4`)**: After having the sub-agents each make plans and fix code according to their roles (CTO, architect, QA), later I turned on autonomous mode with `/control level L4` and let it push through refactoring and builds without human approval.

---

## 2. The Result's Spec and the Tech Stack the AI Chose

**💡 One-line analogy**: I initially ordered only 'simple scissors and glue,' but **this is the result where, in the few rounds of planning meetings, the spec ballooned into a 'full-option Swiss Army knife' equipped with a laser cutter, a magnifier, and a multi-monitor correction device**.

![Main screen of the capture program I built — ribbon menu with 8 capture modes, file, and tool groups organized](/ko/도구/images/capture-tool-main-window.png)

### The Three Final Feature Groups
- **8 capture modes**: ① full screen, ② region selection, ③ window, ④ window control (per button), ⑤ fixed rectangular region, ⑥ auto-scroll, ⑦ freeform (closed curve), ⑧ repeat last capture
- **Annotation editor**: pen, shapes, arrows, mosaic, text annotations (speech-bubble popup editing), stamp tool, whiteboard mode, ruler, color picker + magnifier
- **System infrastructure**: multi-monitor and high-DPI support (excluding window shadow regions via `DwmGetWindowAttribute` and per-DPI coordinate correction), dark/light themes, automatic backup rollback when the config file is corrupted, crash reporting

### Tech Stack (the .NET 8 WPF combination)
- **Chosen stack**: **`.NET 8 WPF` + `MVVM (CommunityToolkit.Mvvm)` + `SkiaSharp (rendering)` + `Fluent.Ribbon (office-style UI)`**
- **Why chosen**: From the start, the AI itself proposed and configured this combination, citing "ease of implementing an office ribbon menu" and "SkiaSharp's 2D graphics rendering performance and extensibility."

---

## 3. Three Raw Trials and Errors Seen Through Actual Conversation Logs

**💡 One-line analogy**: A car that ran perfectly on the design drawings (documents), but **when you actually start the engine and drive it onto the road, the wheels turn a beat late when you turn the steering wheel (missing `InvalidateVisual`) and the engine stalls because the bolt sizes don't match (`dotnet publish` errors) — the real time of development**.

### Trial and Error 1: Shapes That Appear a Beat Late and Text Boxes That Go Their Own Way
Right after the first cycle ended smoothly with a 97% match rate, absurd bugs popped out when I actually tried drawing.
> `"When I draw a shape it doesn't show right away, and it only appears when I click another drawing tool. Ugh, all shape editing is a beat slow."`
- **Cause of the shape delay**: The canvas control wasn't calling **`InvalidateVisual()`**, the screen refresh function, in its mouse event handler, so the screen wasn't drawn until the next UI event occurred.
- **Text box bug**: Clicking a text box left the text as-is but only the border background bar stretched — a coordinate and size synchronization problem caused by managing the background bar and the text box as separate controls.

### Trial and Error 2: The Trap of the Number Game Called '100% Match Rate'
> `"Make the match rate 100 percent"`
- I asked for the quality management metric (`Match Rate`) — originally meant to check for implementation gaps against the design — to be filled to 100% like a game score, and the AI came back with 100%, whether by matching documents or by matching code.
- **Lesson**: How accurately the quantitative metrics the AI reports reflect actual runtime completeness is a separate question.

### Trial and Error 3: The Usual C#/WPF Errors That Blew Up at the `dotnet publish` Stage
Per-feature code generation was fast, but when I ran `dotnet publish` to bundle the whole project for deployment, hidden compile errors poured out.

```text
error CS0234: 'System.Windows' 네임스페이스에 'Point'이(가) 없습니다
error CS0103: 'newStack' 이름이 현재 컨텍스트에 없습니다
error MC3000: Data at the root level is invalid. (XAML 664번째 줄)
error CS0104: 'Point'은(는) 'System.Drawing.Point' 및 'System.Windows.Point' 사이에 모호한 참조입니다
```
- Ambiguous reference errors from mixing `System.Drawing.Point` and `System.Windows.Point` in one file, broken XAML root syntax, references to undeclared variables — only after repeatedly urging `"build it yourself"` and `"bake it"` and getting the full build to pass could I reach the self-signed-certificate-based **MSIX package (`v1.0.0`)** and the **single-executable installer (`exe`, `v1.0.1`)**.

---

## 4. The Truth Behind the 'AI Self-Assessed 100-Point Security Audit' Seen Through a Security Assessor's Eyes

**💡 One-line analogy**: A report card where a student was **made to grade their own exam paper and wrote "100 points in every subject, no defects!"** The score should be taken with a grain of salt, but it did confirm the fact that "there were no dangerous subjects (network, shell execution) within the exam scope at all."

The summary of the security audit report I had the AI produce at the final stage was as follows.

| Check item | AI's own verdict and rationale | Fact-check from a security assessor's view (trustworthiness) |
| :--- | :--- | :--- |
| **RCE (remote code execution)** | No risk — no shell command invocation logic | ✅ **High trust**: Whether shell calls like `Process.Start` exist in the codebase can be deterministically confirmed with a single `grep` |
| **Buffer overflow** | No risk — no `unsafe` code used, only SkiaSharp managed APIs | ⚠️ **Partially trustworthy**: C# managed code has high baseline safety, but the native wrapper boundaries (SkiaSharp/Win32 P/Invoke) have not undergone dynamic fuzzing |
| **Information leakage** | No risk — no network modules (`HttpClient`, `Socket`) at all | ✅ **High trust**: Since there is no external communication code at all, online exfiltration paths are absent at the source |
| **Deserialization vulnerabilities** | No risk — uses `System.Text.Json`, does not use `BinaryFormatter` | ✅ **High trust**: The fact that no vulnerable formatter is used can be immediately confirmed from static code |
| **Path manipulation** | No risk — whitelist validation of save paths | ⚠️ **Further verification needed**: Edge cases like bypassing the actual file save dialog or symbolic links are in the manual/dynamic inspection domain |

### Final Conclusion: What to Watch for When Using Vibe Coding in Real Work
1. **Document thickness ≠ runtime quality**: The dozens of planning, design, and report documents piled up in the `docs/` folder are useful for structuring things, but rendering delays and build collisions can only be caught by running it yourself.
2. **Accept self-graded numbers with separation**: The numbers the AI assigned itself — `"100% match rate"`, `"100% security"` — are just packaging, because the grading criteria and the grader are the same (which is also why [[Cross-Checking Claude's Work with Codex - Connecting Two AIs over MCP|Cross-Checking Claude's Work with Codex — Connecting Two AIs over MCP]] is needed). Ultimately, it must be closed out with an actual build passing, manual operation of features, and direct verification of core security properties (presence or absence of network/process calls).