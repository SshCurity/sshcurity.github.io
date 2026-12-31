---
title: "LLM and AI Service CVEs and Public PoC Catalog"
description: "Organizes the CVEs and public PoCs of AI service components such as Langflow, LangChain, Open WebUI, Gradio, MLflow, and Ollama, and covers safe verification principles."
tags:
  - LLM
  - AI Security
  - CVE
  - PoC
  - Vulnerability Assessment
---

> [!summary] ⏱️ 5-Second Key Summary
> - **One-line analogy**: Real CVEs in AI services don't usually blow up in the brain (weights) of a giant model — they blow up because the **pipes and valves wrapped around the model (authentication, URL requests, file paths, deserialization, and sandbox of Langflow, LangChain, Open WebUI, Gradio, MLflow, and Ollama)** are loose.
> - **Core principle**: LLM ecosystem frameworks and UI tools ship with external URL fetching, model/vector file loading, and code execution features built in, so **traditional RCE, SSRF, LFI, and deserialization vulnerabilities combine with AI workflows and lead directly to cloud/host privilege takeover**.
> - **Core verification principle**: Don't copy and run exploit code from public PoC repositories as is; determine vulnerability safely **in an isolated disposable container using only `CANARY-*` strings and version/configuration comparison**.

An LLM service consists not only of the model but also of frameworks like LangChain, builders like Langflow and Flowise, web UIs like Open WebUI and Gradio, MLOps like MLflow, and model servers like Ollama. Real CVEs mainly occur in this connecting layer's **authentication, URL handling, file handling, deserialization, and sandbox**.

This document is a **study list as of 2026-10-09**. It links only official advisories and original public PoCs without copying public exploit code. Version information can change due to distribution backports, so actual determinations must also check the product security advisory and the installed package's change history together.

```mermaid
flowchart TD
    subgraph Surface["AI Service Stack (Attack Entry Points)"]
        direction LR
        UI["Web UI · Builder<br/>(Open WebUI · Gradio · Langflow · Flowise)"]
        FW["Orchestration Framework<br/>(LangChain Core / Community / JS)"]
        Infra["Model Server · MLOps<br/>(Ollama · MLflow)"]
    end
    subgraph VulnClass["7 Major CVE Occurrence Patterns"]
        V1["① Unauthenticated Admin · Code Execution API"] ~~~ V2["② URL Fetching → SSRF"]
        V2 ~~~ V3["③ File · Artifact Path Traversal (LFI)"]
        V3 ~~~ V4["④ Pickle · Serialization Injection"]
        V4 ~~~ V5["⑤ Tool · Sandbox Host Escape"]
        V5 ~~~ V6["⑥ Malicious Model Server SSE Code Injection"]
        V6 ~~~ V7["⑦ CSRF · Local Services · Upload Boundary"]
    end
    Surface ~~~ VulnClass
    Surface --> VulnClass --> Impact["🚨 Host RCE · Internal Network/IMDS Access · Secret Theft"]
```

---

## LLM · AI CVE Catalog of Priority Targets at a Glance (18 Picks)

**💡 One-line analogy**: When you pull an AI stack version list (`pip list`, container image tags) in the field, this is the **'most-wanted list' you should compare against first**.

| CVE | Product | Type | Affected Versions | Fixed Versions | Public PoC/Advisory |
|---|---|---|---|---|---|
| **CVE-2025-3248** | Langflow | Unauthenticated code execution | `< 1.3.0` | `1.3.0` | [GHSA-rvqx-wpfh-mfx7](https://github.com/advisories/GHSA-rvqx-wpfh-mfx7) · CISA KEV |
| **CVE-2025-2828** | LangChain Community | RequestsToolkit SSRF | `< 0.0.28` | `0.0.28` | [GHSA-h5gc-rm8j-5gpr](https://github.com/advisories/GHSA-h5gc-rm8j-5gpr) |
| **CVE-2025-68665** | LangChain JS | Serialization injection · secret extraction | `@langchain/core < 0.3.80`, `1.0.0–1.1.7`, etc. | `0.3.80`, `1.1.8`, etc. | [GHSA-r399-636x-v7f6](https://github.com/advisories/GHSA-r399-636x-v7f6) |
| **CVE-2025-65106** | LangChain Core | Prompt template injection | See advisory | See advisory | [GHSA-6qv9-48xg-fc7f](https://github.com/advisories/GHSA-6qv9-48xg-fc7f) |
| **CVE-2024-5998** | LangChain Community | FAISS pickle deserialization | `< 0.2.4` | `0.2.4` | [GHSA-f2jm-rw3h-6phg](https://github.com/advisories/GHSA-f2jm-rw3h-6phg) |
| **CVE-2025-64496** | Open WebUI | Malicious model server SSE code injection | `<= 0.6.34` | `0.6.35` | [GHSA-cm35-v4vp-5xvx](https://github.com/advisories/GHSA-cm35-v4vp-5xvx) |
| **CVE-2026-45400** | Open WebUI | SSRF bypass via URL parsing discrepancy | `<= 0.9.4` | `0.9.5` | [GHSA-8w7q-q5jp-jvgx](https://github.com/advisories/GHSA-8w7q-q5jp-jvgx) |
| **CVE-2026-45317** | Open WebUI | Image URL-based CSRF | `<= 0.9.2` | `0.9.3` | [GHSA-j6w6-986j-2m2m](https://github.com/advisories/GHSA-j6w6-986j-2m2m) |
| **CVE-2024-37032** | Ollama | Model blob path validation error | `< 0.1.34` | `0.1.34` | [GHSA-8hqg-whrw-pv92](https://github.com/advisories/GHSA-8hqg-whrw-pv92) |
| **CVE-2024-3848** | MLflow | Artifact URL path traversal · file read | `2.9.2–2.12.0` | `2.12.1` | [GHSA-rfqq-wq6w-72jm](https://github.com/advisories/GHSA-rfqq-wq6w-72jm) |
| **CVE-2025-34267** | Flowise | Sandbox bypass · command execution via browser package | `3.0.1–3.0.7` and risky configurations | `3.0.8` | [GHSA-r4hh-pcgx-j5r2](https://github.com/advisories/GHSA-r4hh-pcgx-j5r2) |
| **CVE-2025-61913** | Flowise | Arbitrary file write via WriteFileTool | `< 3.0.8` | `3.0.8` | [GHSA-jv9m-vf54-chjj](https://github.com/advisories/GHSA-jv9m-vf54-chjj) |
| **CVE-2025-59527** | Flowise | Link collection API SSRF | `3.0.5` | `3.0.6` | [GHSA-hr92-4q35-4j3m](https://github.com/advisories/GHSA-hr92-4q35-4j3m) |
| **CVE-2025-61687** | Flowise | Insufficient attachment validation | `3.0.7` | `3.0.8` | [GHSA-35g6-rrw3-v6xc](https://github.com/advisories/GHSA-35g6-rrw3-v6xc) |
| **CVE-2024-51751** | Gradio | Arbitrary file read via File/UploadButton | `5.0.0–5.4.x` | `5.5.0` | [GHSA-rhm9-gp5p-5248](https://github.com/advisories/GHSA-rhm9-gp5p-5248) |
| **CVE-2024-1561** | Gradio | Component API path traversal · file read | `< 4.13.0` | `4.13.0` | [GHSA-g9cj-cfpp-4g2x](https://github.com/advisories/GHSA-g9cj-cfpp-4g2x) |
| **CVE-2024-1727** | Gradio | Local Gradio access · upload from external websites | `< 4.19.2` | `4.19.2` | [GHSA-48cq-79qq-6f7x](https://github.com/advisories/GHSA-48cq-79qq-6f7x) |
| **CVE-2024-1183** | Gradio | SSRF in file processing path | `< 4.10.0` | `4.10.0` | [GHSA-qh6x-j82h-vpf9](https://github.com/advisories/GHSA-qh6x-j82h-vpf9) |

*(For items whose version ranges span multiple packages or branches, the table is simplified. Before deploying, always check the full range in the linked maintainer advisory.)*

---

## 1. Seven Major Mechanisms by Attack Path and Safe Verification Methods

**💡 One-line analogy**: Rather than memorizing individual CVE numbers, **if you group and understand "which door (unauthenticated API, URL parser, file path, deserialization, sandbox, streaming, upload) was opened, and why" into 7 patterns**, you can diagnose new CVEs immediately in the same way when they appear.

### Pattern 1. Unauthenticated Admin · Code Execution API
- **Representative case**: **CVE-2025-3248 (Langflow)**
- **Attack chain**: `Internet exposure → unauthenticated code validation API → code execution with server process privileges → impact expansion via environment variables, DB, and cloud roles`
- **Practical verification checkpoints**:
  - In asset discovery, check the Langflow version and internet exposure first.
  - Determine whether the vulnerable endpoint exists from `401/403/404` responses and routing configuration, without actually executing commands.
  - If dynamic verification is unavoidable, perform only up to returning a fixed string in a disposable isolated container.
  - Since it is a **CISA KEV-listed item**, prioritize version upgrades and blocking external access above all.

### Pattern 2. URL Fetching → SSRF → Cloud Boundary Penetration
- **Representative cases**: **CVE-2025-2828, CVE-2026-45400, CVE-2025-59527, CVE-2024-1183**
- **Attack chain**: `URL input → LLM tool, web fetcher, or file processor makes the request server-side → internal address block bypass → possible access to admin APIs, metadata, and internal services`
- **Safe 4-step PoC**:
  1. Prepare a `CANARY-CVE-SSRF-{ID}` path on an organization-owned callback server.
  2. Only check whether normal external URL requests reach the server.
  3. For private, loopback, link-local, and redirection destinations, do not make actual requests; verify with proxy block logs and unit tests.
  4. Check in code and configuration whether the destination is re-checked at every step of DNS rebinding and redirection.

### Pattern 3. File Path · Artifact Processing → Server Arbitrary File Exposure (LFI)
- **Representative cases**: **CVE-2024-37032 (Ollama), CVE-2024-3848 (MLflow), CVE-2024-51751 · CVE-2024-1561 (Gradio)**
- **Safe PoC**: Never read OS secret files (`/etc/passwd`, SSH keys, environment variables, cloud credentials). Instead, create a dedicated canary file in an isolated container and only check whether this file can be read from outside the dedicated upload and artifact directory.

```text
/tmp/ai-cve-lab/CANARY-NOT-A-SECRET.txt
Content: CANARY-FILE-READ-{CVE-ID}
```

### Pattern 4. Deserialization and Trust in Model · Vector Artifacts
- **Representative cases**: **CVE-2024-5998 (LangChain FAISS pickle), CVE-2025-68665 (LangChain JS serialization)**
- **Attack chain**: `Attacker-controlled Vector Store, model, or serialization object → restored as a trusted object → constructor side effects, secret references, and possible code execution`
- **Practical verification checkpoints**:
  - Audit every path that loads FAISS, pickle, or LangChain serialization files received from external sources.
  - Separate artifact repository write permissions from model loading permissions, and do not load models without file signatures, hashes, or provenance.
  - Do not copy the dangerous objects from the PoC original; confirm only via regression tests whether they are rejected in the patched version.

### Pattern 5. Tools and Sandbox Extending to Host Privileges
- **Representative cases**: **CVE-2025-34267, CVE-2025-61913 (Flowise)**
- **Attack chain**: `Authenticated user or prompt → argument control of browser or file tools → processes and filesystem outside the sandbox → host or cloud workload privileges`
- **Safe PoC**:
  - Verify only in a disposable container with no network and no secrets, and discard the entire container after testing.
  - Instead of command execution, use harmless results such as whether `/tmp/CANARY-NO-EXEC` is created.
  - For `WriteFileTool`, specify canary paths inside and outside the allowed directory respectively, and only check whether requests from outside are rejected.

### Pattern 6. External Model · Streaming Responses → Browser Code Execution
- **Representative case**: **CVE-2025-64496 (Open WebUI)**
- **Attack chain**: `Untrusted model server → manipulated SSE events → the browser processes them as behavior rather than data → impact on user sessions`
- **Safe PoC**:
  - Using an isolated browser and test account, instead of cookie or token access or external transmission, check whether `CANARY-SSE-NO-EXEC` is displayed only as plain text in the screen DOM.
  - Also check whether Direct Connections is disabled and review the allowed model server list.

### Pattern 7. CSRF · Local Services · Upload Boundary
- **Representative cases**: **CVE-2026-45317 (Open WebUI), CVE-2024-1727 (Gradio), CVE-2025-61687 (Flowise)**
- **Practical verification checkpoints**:
  - Check whether requests can be made from external Origins to local or internal AI UIs, and whether state-changing requests have CSRF and Origin validation.
  - Check whether the uploaded file's extension, MIME type, actual magic bytes, and storage location are all validated, and whether upload success is distinguished from file executability.
  - For PoCs, use only empty text files with `CANARY-UPLOAD-{ID}` names instead of web shells.

---

## 2. Eight-Step Standard Procedure for Single CVE Verification and Evidence Form

**💡 One-line analogy**: When a doctor diagnoses a patient, this is the standard protocol for filling out the chart in the order of **identity verification (version · image tag) → underlying-condition questionnaire (settings · exposure scope) → safe allergy test (isolated canary PoC) → full-recovery determination (regression test)**.

### Eight-Step Standard Verification Workflow
1. **Identification**: Identify the product, package, and container image tag
2. **Version comparison**: Check the actual version and whether vendor backport patches have been applied
3. **Precondition comparison**: Compare the official advisory's impact conditions with current operational settings
4. **Accessibility check**: Check internet exposure, required authentication level, and required user role
5. **Safe reproduction**: Perform a `CANARY-*`-based harmless PoC in an isolated environment
6. **Root patch verification**: Check whether it is an application-level patch rather than a temporary WAF block
7. **Detection verification**: Check whether audit logs are recorded and whether security detection rules fire
8. **Regression test**: Re-verify with the same canary after the patch is applied

### Standard Evidence Collection Form
```text
CVE:
Product and actual version:
Container image digest / package lock:
Whether impact conditions are met:
Exposure scope:
Required privileges:
Canary used:
Request ID and timestamp:
Observation results:
Official advisory URL:
Public PoC URL:
Fixed version or mitigation settings:
Confirmed no access to actual secrets or production data:
```

---

## 3. Public PoC Handling Rules and Official Monitoring Sources

**💡 One-line analogy**: Public PoC code found on the internet is **like a dud bomb you don't know who made**: don't press on it right away on your own desk (personal PC · production network) — you must first dissect the blueprint (code · dependencies) **inside a blast-proof laboratory (network-isolated VM · container)**.

### Six Principles to Always Follow When Handling Public PoCs
- **Code review first**: Don't run the PoC repository right away; review the code, `setup.py`/`package.json` install scripts, and dependencies first.
- **Environment isolation**: Use network-isolated disposable VMs or containers, not your personal PC or production network.
- **Cross-verification**: The star count or search ranking of a GitHub repository is not a basis for trust. Check whether it matches the cause and patch commit of the official security advisory.
- **Distinguish exploitability**: Distinguish between "a CVE number exists" and "the current deployment environment is actually exploitable", and clearly record preconditions such as feature disabling, authentication, and network isolation.
- **Non-destructive determination**: Even without a public PoC, you can determine sufficiently from version, configuration, and patch code differences alone; forcibly reproducing an exploit is not the goal itself.
- **Ethical documentation**: Don't republish exploit code verbatim on the blog; document it centered on original links, detection indicators, and remediation methods.

### Official Sources to Monitor Continuously
- [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [NVD Vulnerability Search](https://nvd.nist.gov/vuln/search)
- [GitHub Advisory Database](https://github.com/advisories)
- [LangChain Security Advisories](https://github.com/langchain-ai/langchain/security/advisories)
- [MLflow Security Advisories](https://github.com/mlflow/mlflow/security/advisories)
- [Gradio Security Advisories](https://github.com/gradio-app/gradio/security/advisories)
- [Open WebUI Security Advisories](https://github.com/open-webui/open-webui/security/advisories)
