---
title: "Mobile Pentesting Intro — Environment Setup and the MASVS Checklist"
description: "The first post in the mobile app pentesting series, covering how to obtain the APK/IPA to analyze, building a jadx·apktool·Frida environment, and organizing the OWASP MASVS criteria."
tags:
  - Mobile Security
  - Vulnerability Assessment
  - Android
  - iOS
  - MASVS
---

> [!summary] ⏱️ 5-Second Key Summary
> - **One-line analogy**: Mobile app pentesting is **the work of placing the safe (APK/IPA) delivered to your own hands on the workbench, reading the blueprints (static analysis), and then pressing a stethoscope (Frida dynamic analysis) against it at the moment the safe operates**.
> - **Core principle**: The assessment pipeline proceeds in the order **`obtain a binary with verified original integrity (Split APK·decrypted IPA)` → `build a static/dynamic analysis environment (jadx·apktool·Frida)` → `map against the OWASP MASVS v2.1.0 (8 categories) criteria`**.
> - **Key checks and cautions**: Instead of downloading APKs from third-party sites, extract them directly from the device (check every path with `pm path`), and write the report based on **`MASVS-category-number` control IDs** rather than the Mobile Top 10 (`M1`~`M10`).

This is the first post in the mobile app pentesting series. Rather than digging deep into a specific vulnerability, this post serves as a map that organizes all at once the **obtaining the analysis target → building the analysis environment → understanding the assessment criteria (OWASP MASVS)** you need before reading the later posts. As with the web, perform mobile assessments only on **devices/apps you own yourself, or targets you have received written permission for**.

```mermaid
flowchart LR
    A["📦 1. Obtain the app binary<br/>Android: adb pull (including Split APKs)<br/>iOS: decrypted IPA (frida-ios-dump)"] --> B["🔍 2. Static analysis environment<br/>jadx (restore Java/Kotlin code)<br/>apktool (resources·smali patching)"]
    B --> C["⚡ 3. Dynamic analysis environment<br/>Frida (runtime function hooking)<br/>physical device (rooted/jailbroken) vs emulator"]
    C --> D["📋 4. OWASP MASVS mapping<br/>8 categories (v2.1.0 basis)<br/>MASVS-category-number reporting"]
```

---

## Android vs iOS assessment environments at a glance

| Category | Android | iOS | Key practical cautions |
|---|---|---|---|
| **Package format** | APK (ZIP-based, `classes*.dex`, `AndroidManifest.xml`) | IPA (ZIP-based, `Payload/*.app/`, Mach-O, `Info.plist`) | For Android, **watch out for missing Split APKs**; for iOS, **checking FairPlay DRM encryption (`cryptid`) is essential** |
| **Binary extraction** | `adb shell pm path <pkg>` → `adb pull` | On a jailbroken device, memory dump with `frida-ios-dump` etc. (or an unencrypted distribution build) | Files from third-party sites (APKPure etc.) carry repackaging risk, so cross-check with `apksigner verify --print-certs` |
| **Static analysis tools** | `jadx` (Java decompilation), `apktool` / [`APKToolGUI`](https://github.com/AndnixSH/APKToolGUI) (resource·smali reassembly and a Windows GUI wrapper), `Ghidra` / `IDA Home·Pro` for native (`.so`) analysis | `otool`, `nm`, `class-dump`, `Ghidra` / `Hopper` / `IDA Home·Pro` | Depending on obfuscation (R8/ProGuard) and Swift symbol stripping, combine with dynamic analysis. **`IDA Free` is x86/x64-only and does not support mobile ARM64 binaries**, so for free environments use `Ghidra` (or `Cutter`/`Rizin`), and for paid environments use `IDA Home·Pro` or `Hopper` |
| **Dynamic instrumentation tools** | `Frida` (inject `frida-server` or `frida-gadget`) | `Frida` (`frida-server`, or `frida-gadget` with re-signing) | Bypassing device integrity verdicts (**Play Integrity** / **App Attest**) and root/jailbreak detection must come first |

---

## 1. Obtaining Android/iOS apps

**💡 One-line analogy**: To appraise an authentic watch, you must open **the watch brought straight from the official store (the original package extracted directly from the device)** — you must not bring in a watch from an unknown-source flea market (third-party APK sites) where who knows whose hands replaced the parts.

### Core principle
To perform static and dynamic analysis, you must first get your hands on the target binary (APK/IPA). On Android, `adb` can pull packages installed on the device as they are; on iOS, because of the sandbox, code signing, and DRM, there is no way to "just copy" an installed app, so a jailbroken device or a dedicated extraction tool is required.

### Binary extraction methods and cautions per platform

1. **Extracting Android APKs (obtaining every Split APK is essential)**
   - The most trustworthy method is to **install the target app on a real device (or emulator)** and then check the paths and pull the files.
   - Apps distributed through Google Play often install **split APKs** per screen density, ABI (including the native `.so`), and language alongside `base.apk`, so you must check **every** path `pm path` returns and pull them all to reproduce the app without missing resources or native libraries.
   ```bash
   # 1. Check all APK paths of the installed package (base.apk + split APKs)
   adb shell pm path com.example.app
   # package:/data/app/~~xxxx==/com.example.app-xxxx==/base.apk
   # package:/data/app/~~xxxx==/com.example.app-xxxx==/split_config.arm64_v8a.apk

   # 2. Pull the entire directory
   adb pull /data/app/~~xxxx==/com.example.app-xxxx==/

   # 3. For externally obtained APKs, verify signature validity and cross-check the certificate fingerprint
   apksigner verify --print-certs base.apk
   ```
2. **Risks of using third-party download sites (APKPure-like)**
   - They sometimes host files that were re-signed (repackaged) rather than originally signed, and the code may differ from the actually distributed version, so **the integrity of the assessment target cannot be guaranteed**.
   - `apksigner verify` only checks whether the signature is valid (whether it was not tampered with) and **does not prove that the signature belongs to the original developer**, so for suspicious sources you should extract the certificate fingerprint with `--print-certs` and compare it directly against the official distribution build.
3. **Obtaining iOS IPAs and decrypting FairPlay DRM**
   - Because the executable files of apps distributed through the App Store are stored encrypted with **FairPlay DRM**, simply copying the app bundle will not give you a decrypted binary usable for static analysis.
   - In practice, you install the app on a jailbroken device and then reconstruct the decrypted IPA from the memory of the running process with a tool like `frida-ios-dump`. (However, unencrypted IPAs received through development/enterprise distribution, or simulator builds of your own app, can be analyzed without jailbreaking.)
   - **Legal/contractual check**: How the act of extracting an app formally purchased from the App Store conflicts with the Apple Developer Program license agreement or the anti-circumvention provisions on technical protection measures under copyright law depends on the jurisdiction and the contract terms, so even for assessment purposes you must first confirm the scope of the app owner's (or the client's) written permission and the applicable law.

### Checkpoints
- Confirm that you extracted every APK (including splits) that `pm path` returned, without omission.
- If it is a third-party distribution file, confirm that you compared the certificate fingerprint extracted with `apksigner verify --print-certs` against a trusted official distribution build.
- Confirm whether the iOS analysis target is a dump from a jailbroken device or an unencrypted distribution build, and whether it is within the contractually permitted scope.
- References: [OWASP MASTG — Android App Extraction](https://mas.owasp.org/MASTG/techniques/android/MASTG-TECH-0003/), [OWASP MASTG — iOS App Binary Extraction](https://mas.owasp.org/MASTG/techniques/ios/MASTG-TECH-0054/), [Android — apksigner](https://developer.android.com/tools/apksigner)

---

## 2. Building the analysis environment

**💡 One-line analogy**: If **static analysis (`jadx`·`apktool`)** is the work of spreading out a building's completed blueprints and looking for secret passages and locks, then **dynamic analysis (`Frida`)** is the work of standing next to the doorman while the building is actually in operation, intercepting and swapping out in real time the keys being exchanged and the conversations around them.

### Core principle
Mobile assessment performs both static analysis, which "reads the code", and dynamic analysis, which "touches the running app". On the Android side, a decompiler that turns the APK into a human-readable form is the core, and for both platforms in common you need a dynamic instrumentation tool that intercepts function calls at runtime.

### Main tools and criteria for choosing an environment

| Category | Tool / environment | Core role | Limits and cautions |
|---|---|---|---|
| **Static analysis** | **jadx** | Reverse-compiles the APK's DEX bytecode into source code close to Java to explore logic, hardcoded values, and vulnerable APIs | Readability drops when ProGuard/R8 or commercial obfuscation is applied, and the restored code may not be 100% identical to the original |
| **Static analysis / patching** | **apktool** / [**APKToolGUI**](https://github.com/AndnixSH/APKToolGUI) | Decomposes and reassembles the APK into resources (manifest, XML) and **smali** (the DEX intermediate representation) with `apktool`. On Windows, the GUI wrapper `APKToolGUI`, which handles `apktool`·`baksmali`·`zipalign`·`signapk` on one screen, is available | After adding `android:debuggable="true"` or applying a pinning smali patch, you **must re-sign (`apksigner`)** before the app can be installed |
| **Native static analysis** | **Ghidra** / **IDA Home·Pro** / **Hopper** | Disassembly and decompilation analysis of Android native (`.so`) libraries and iOS Mach-O (ARM64) binaries | **`IDA Free` is x86/x64-only and does not support analyzing mobile ARM64 binaries**. For free environments use `Ghidra` (or `Cutter`/`Rizin`), and for paid environments use `IDA Home·Pro` or `Hopper` |
| **Dynamic instrumentation** | **Frida** | Injects a JS engine into a running process to hook Java/ObjC/Swift/Native functions in real time | On rooted/jailbroken devices, run `frida-server`; on non-rooted/non-jailbroken devices, insert `frida-gadget` into the APK/IPA and repackage |
| **Runtime environment** | **Emulator vs physical device** | Emulators are advantageous for snapshot restoration and cost; physical devices are advantageous for reproducing the real environment | Some apps check signals from `build.prop` or **Play Integrity** (the former SafetyNet Attestation was phased out in 2025) and restrict behavior |

### The relationship between `frida-server` and root detection
- Placing `frida-server` on a physical device usually requires root privileges, so **there are many cases where the same app implements both root detection** (checking the `su` binary, Magisk traces, etc.) **and Frida detection** (default port `27042`, process list, checking strings in memory, etc.) **together**.
- However, there is no guarantee that both are implemented, and some apps only check different signals, so you cannot conclude that analysis becomes immediately possible just because you bypassed one side. Specific bypass techniques (Zygisk modules, renaming `frida-server`, `objection`) are covered in [[Mobile Vulnerability Assessment - Frida Dynamic Analysis and Network|Mobile Vulnerability Assessment — Frida Dynamic Analysis and Network]].

### Checkpoints
- Check whether you can grasp the logic from the `jadx` output alone even when the analysis target is obfuscated.
- Check whether the APK reassembled with `apktool` installs and runs after being properly signed.
- Check whether the `frida-server` version exactly matches the host's `frida-tools` version and the target device architecture (`arm64`, etc.).
- Check whether the app's core functions work normally on the emulator, and if they are restricted, consider switching to a physical device.
- References: [jadx (GitHub)](https://github.com/skylot/jadx), [Apktool official site](https://apktool.org/), [APKToolGUI (GitHub)](https://github.com/AndnixSH/APKToolGUI), [Ghidra](https://ghidra-sre.org/), [Frida — Modes of operation](https://frida.re/docs/modes/), [OWASP MASTG — Root Detection](https://mas.owasp.org/MASTG/knowledge/android/MASVS-RESILIENCE/MASTG-KNOW-0027/), [Android — Play Integrity verdict types](https://developer.android.com/google/play/integrity/verdicts)

---

## 3. Introduction to the OWASP MASVS structure

**💡 One-line analogy**: If the **OWASP Mobile Top 10** is a poster of "the 10 most common incident types of the year" that appears in the news, then the **OWASP MASVS** is the **official precision inspection checklist (8 areas)** that a building safety inspector checks one by one on site and stamps with a pass seal.

### Core principle
- **Difference from the Mobile Top 10**: OWASP has a separate **Mobile Top 10** (`M1`~`M10`, based on the 2024 edition) in the "top-10 risks list" format, but this is not an old version of MASVS — it is **a separate project maintained on its own**.
- **MASVS (Mobile Application Security Verification Standard)**: Rather than a ranking, it is a standard that defines **verifiable security requirements** an app must meet. The requirements are currently managed grouped into **8 categories** (`MASVS-PRIVACY` is a category added in v2.1.0 — the 8-category structure was not fixed from the beginning).
- **Relationship with MASTG**: Inside each category are individual verifiable requirements (control IDs with numbers, like `MASVS-STORAGE-1`), and **MASTG (Mobile Application Security Testing Guide)** provides the concrete procedures for how to actually test those requirements.

### The 8 OWASP MASVS categories and their mapping to this series (based on the official YAML definitions)

| Category code | Area name | Core verification content | Corresponding post in this series |
|---|---|---|---|
| **MASVS-STORAGE** | Storage | Protection of sensitive data in the local filesystem, DB, Keystore, Keychain, and backups | [[Mobile Vulnerability Assessment - Local Storage Forensics|Mobile Vulnerability Assessment — Local Storage Forensics]] |
| **MASVS-CRYPTO** | Cryptography | Elimination of hardcoded keys, use of safe algorithms and modes, and key management APIs | [[Mobile Vulnerability Assessment - Android Static Analysis|Mobile Vulnerability Assessment — Android Static Analysis]], [[Mobile Vulnerability Assessment - iOS Static Analysis|Mobile Vulnerability Assessment — iOS Static Analysis]] |
| **MASVS-AUTH** | Authentication & Authorization | Native OAuth/PKCE, token refresh and revocation, device binding, state verification | [[Mobile Vulnerability Assessment - OAuth and PKCE Native Flow Attacks|Mobile Vulnerability Assessment — OAuth and PKCE Native Flow Attacks]], [[Mobile Vulnerability Assessment - Backend API Token Refresh and Device Binding|Mobile Vulnerability Assessment — Backend API Token Refresh and Device Binding]] |
| **MASVS-NETWORK** | Network Communication | TLS configuration (ATS/Network Security Config), certificate pinning, and plaintext blocking | [[Mobile Vulnerability Assessment - Frida Dynamic Analysis and Network|Mobile Vulnerability Assessment — Frida Dynamic Analysis and Network]] |
| **MASVS-PLATFORM** | Platform Interaction | IPC component exposure, deep links/app links, WebView file access, and JS bridges | [[Mobile Vulnerability Assessment - Android IPC Attack Surface|Mobile Vulnerability Assessment — Android IPC Attack Surface]], [[Mobile Vulnerability Assessment - Deep Link and App Link Attack Surface|Mobile Vulnerability Assessment — Deep Link and App Link Attack Surface]], [[Mobile Vulnerability Assessment - WebView and File Access Vulnerabilities|Mobile Vulnerability Assessment — WebView and File Access Vulnerabilities]] |
| **MASVS-CODE** | Code Quality | Removal of debug flags, binary protection techniques, client-server API contract verification | [[Mobile Vulnerability Assessment - Android Static Analysis|Mobile Vulnerability Assessment — Android Static Analysis]], [[Mobile Vulnerability Assessment - iOS Static Analysis|Mobile Vulnerability Assessment — iOS Static Analysis]], [[Mobile Vulnerability Assessment - Extracting API Contracts from App Binaries|Mobile Vulnerability Assessment — Extracting API Contracts from App Binaries]] |
| **MASVS-RESILIENCE** | Resilience | Root/jailbreak and Frida detection, and hardware-based device trust attestation | [[Mobile Vulnerability Assessment - Frida Dynamic Analysis and Network|Mobile Vulnerability Assessment — Frida Dynamic Analysis and Network]], [[Mobile Vulnerability Assessment - Device Trust Attacks (Device Attestation Bypass)|Mobile Vulnerability Assessment — Device Trust Attacks (Device Attestation Bypass)]] |
| **MASVS-PRIVACY** | Privacy | Exposure of personal identifiers on the device, and control of clipboard and log leakage | [[Mobile Vulnerability Assessment - Local Storage Forensics|Mobile Vulnerability Assessment — Local Storage Forensics]] (from the personal-data storage perspective) |

### Domestic practical criteria (critical information and communications infrastructure, electronic finance) and OWASP MASVS

In mobile app assessments of domestic critical information and communications infrastructure or electronic financial infrastructure, the inspection criteria set by institutions and supervisory authorities are followed, but when you unfold the actual technical verification items, most of them correspond to the 8 areas of OWASP MASVS. In particular, domestic financial and public-sector practice strictly requires, as basic controls, app tamper prevention, root/jailbreak and debugging detection, obfuscation, and blocking of screen capture and keyboard cache — items that overseas criteria classify under deep defense (`MASVS-RESILIENCE`). On the other hand, input validation and access control of the backend APIs the app calls cannot be judged from client analysis alone, so server-side verification must be performed together. Therefore, in practice, follow the domestic classification system the client requires, but cross-check the technical verification procedures and evidence against the MASVS/MASTG criteria to reduce missed inspection items.

| Domestic practical inspection axis | Corresponding OWASP MASVS categories | Practical verification perspective (general security principles) |
|---|---|---|
| **Encryption of important information at rest and in transit** | `MASVS-STORAGE`, `MASVS-CRYPTO`, `MASVS-NETWORK` | Whether plaintext sensitive information is stored on the device, whether safe cryptographic algorithms and key management are applied, TLS encryption in transit, and the strength of certificate validation |
| **Authentication and session management** | `MASVS-AUTH` | Control of login, token refresh, and session expiration, the possibility of client authentication bypass, and verification of device/user binding |
| **Tamper, root/jailbreak, and debugging prevention** | `MASVS-RESILIENCE`, `MASVS-CODE` | Detection of app repackaging and binary tampering, blocking of root/jailbreak, dynamic hooking, and debugger attachment, and removal of release debug flags |
| **Source code obfuscation** | `MASVS-RESILIENCE` | Minimize exposure of core logic and symbols on decompilation (check the level of R8/ProGuard and commercial obfuscation, and the limits of string protection) |
| **Blocking screen capture, keyboard cache, and log exposure** | `MASVS-STORAGE`, `MASVS-PLATFORM`, `MASVS-PRIVACY` | Control of sensitive information leakage through background snapshots, screen capture (`FLAG_SECURE`, etc.), autocomplete/clipboard cache, and system logs |
| **Server-side input and permission validation** | `MASVS-AUTH`, `MASVS-CODE`, `MASVS-PLATFORM` | Server-side input and parameter validation that does not rely on client validation, object-level access control (IDOR prevention), and IPC/WebView boundary input validation |

### Checkpoints
- When writing vulnerabilities in the assessment report, check that they are mapped in the `MASVS-category-number` format (e.g., `MASVS-STORAGE-1`) rather than the Mobile Top 10 `M-number` format.
- Check that reference materials do not confuse the Mobile Top 10 — a separate project from the current MASVS (8 categories) — with MASVS itself.
- References: [OWASP MASVS official site](https://mas.owasp.org/MASVS/), [OWASP MASVS-PRIVACY addition announcement (v2.1.0)](https://mas.owasp.org/news/2024/01/18/masvs-v210-release--masvs-privacy/), [OWASP Mobile Top 10 (separate project)](https://owasp.org/www-project-mobile-top-10/), [OWASP MASTG (testing guide)](https://mas.owasp.org/MASTG/)

---

## 4. Assessment coverage checklist

**💡 One-line analogy**: Before setting out on an expedition, this is the step of pre-coloring on the map **the areas we will walk into ourselves (the scope of this series) and the areas that require other specialized equipment (out of scope)**.

This series organizes in a table what it covers and what it does not cover among the 8 MASVS categories. Use it as a reference to check "where this post fits in the overall picture" when reading the later posts.

| MASVS category | Core scope covered in this series | Out of scope (separate areas) |
|---|---|---|
| **MASVS-STORAGE** | Forensic collection and analysis of data stored in local DB / SharedPreferences / plist / Keychain / Keystore | — |
| **MASVS-CRYPTO** | The level of **discovering** in the code whether hardcoded keys or weak algorithms (ECB mode, etc.) are used | Analysis of mathematical weaknesses in the cryptographic algorithm/protocol implementations themselves (advanced cryptography such as padding oracle design flaws) |
| **MASVS-AUTH** | Token storage location, bypassing client-side authentication logic, verifying native OAuth/PKCE and token rotation/binding | Flaws in web-browser-only session/SSO implementations (that is the territory of the web vulnerability series) |
| **MASVS-NETWORK** | Checking proxy trust settings, bypassing within the permitted scope when pinning blocks analysis and observing traffic, checking for plaintext communication | — |
| **MASVS-PLATFORM** | Android IPC (Intent, Content Provider, Broadcast Receiver) attack surface, deep links/app links, WebView configuration errors and file access | — |
| **MASVS-CODE** | Debug build settings, sensitive information exposure in logs, extracting API data models (Mass Assignment candidates) from the app binary | Compiler/build chain vulnerabilities, in-depth auditing of third-party SDK code itself |
| **MASVS-RESILIENCE** | Root/jailbreak detection and Frida detection bypass, analyzing the verification structure of device trust attestation (Play Integrity, App Attest) | Reverse engineering of binary protection itself, such as commercial obfuscation/packer reverse engineering and in-depth anti-debugging analysis |
| **MASVS-PRIVACY** | Identifying personal information left locally and clipboard/log exposure (only the part covered in the storage post applies) | The category as a whole — collection minimization, user control, transparency — and legal compliance evaluation under the Personal Information Protection Act, GDPR, etc. |

---

## Posts to come

The following posts continue from this one.

- [[Mobile Vulnerability Assessment - Android Static Analysis|Mobile Vulnerability Assessment — Android Static Analysis]]
- [[Mobile Vulnerability Assessment - iOS Static Analysis|Mobile Vulnerability Assessment — iOS Static Analysis]]
- [[Mobile Vulnerability Assessment - Frida Dynamic Analysis and Network|Mobile Vulnerability Assessment — Frida Dynamic Analysis and Network]]
- [[Mobile Vulnerability Assessment - Local Storage Forensics|Mobile Vulnerability Assessment — Local Storage Forensics]]
- [[Mobile Vulnerability Assessment - Android IPC Attack Surface|Mobile Vulnerability Assessment — Android IPC Attack Surface]]
- [[Mobile Vulnerability Assessment - WebView and File Access Vulnerabilities|Mobile Vulnerability Assessment — WebView and File Access Vulnerabilities]]
- [[Mobile Vulnerability Assessment - Deep Link and App Link Attack Surface|Mobile Vulnerability Assessment — Deep Link and App Link Attack Surface]]
- [[Mobile Vulnerability Assessment - OAuth and PKCE Native Flow Attacks|Mobile Vulnerability Assessment — OAuth and PKCE Native Flow Attacks]]
- [[Mobile Vulnerability Assessment - Backend API Token Refresh and Device Binding|Mobile Vulnerability Assessment — Backend API Token Refresh and Device Binding]]
- [[Mobile Vulnerability Assessment - Device Trust Attacks (Device Attestation Bypass)|Mobile Vulnerability Assessment — Device Trust Attacks (Device Attestation Bypass)]]
- [[Mobile Vulnerability Assessment - Extracting API Contracts from App Binaries|Mobile Vulnerability Assessment — Extracting API Contracts from App Binaries]]