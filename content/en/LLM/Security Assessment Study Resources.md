---
title: "Security Assessment Study Resources"
description: "A roadmap hub page that groups the blog's security assessment posts in study order, from web vulnerability fundamentals to LLM and cloud attack chains and CVE analysis."
tags:
  - Security Study
  - Vulnerability Assessment
---

> [!summary] ⏱️ 5-Second Key Summary
> - **One-line analogy**: This page is a security assessor's personal operations command center for training in order — from **fundamental fitness (web vulnerability intro and advanced), to the latest weapon systems (LLM and cloud attack chains), to real exam-style problems (CVE and public PoC catalogs)** — before being deployed to an actual penetration testing field.
> - **Core principle**: Rather than memorizing individual vulnerabilities, it connects knowledge in 5 stages: **`web request/response boundaries → file/cache/protocol deep dives → LLM, RAG, agent, and cloud IAM privilege transition (propagation) → analysis of real product CVE implementation mistakes → canary (CANARY-*) verification in isolated environments`**.
> - **Operating mode**: A **practical curriculum roadmap** designed to let you complete the blog's entire security assessment series in the most efficient order.

This is a hub page collecting security assessment documents and practical tracks to study and review.

```mermaid
flowchart LR
    Step1["Step 1: Web fundamentals<br/>(XXE · SSRF · SQLi · XSS)"] --> Step2["Step 2: Web & infrastructure advanced<br/>(files · cache · protocols · CI/CD)"]
    Step2 --> Step3["Step 3: LLM concepts, standards & labs<br/>(OWASP Top 10 · 14 assessments · PortSwigger)"]
    Step3 --> Step4["Step 4: LLM × cloud practical path<br/>(RAG · agents · MCP · AWS IAM)"]
    Step4 --> Step5["Step 5: Real-world CVE & canary PoC<br/>(AI service CVE catalog · CVE-PoC tracker)"]
```

---

## The 5-Stage Security Assessment Mastery Roadmap at a Glance

**💡 One-line analogy**: Instead of jumping straight into advanced hacking techniques, this is a ladder you climb step by step in the order of **'how to open a door (web basics) → how to climb the building's pipes (web and cloud advanced) → how to trick an AI assistant and trace privileges (LLM and cloud) → analyzing real incident casebooks (CVE and PoC)'**.

| Stage | Study Track | Core Linked Documents | Key Competencies (What You'll Be Able to Do) | Recommended Practice and Verification |
|---|---|---|---|---|
| **Step 1** | **Web Vulnerability Fundamentals** | [[Web Vulnerability Assessment Intro - From XXE and SSRF to SQLi and XSS\|Web Vulnerability Assessment Intro — From XXE and SSRF to SQLi and XSS]] | Understanding HTTP request/response structure and identifying server/client trust boundaries | In a local lab, trace where input enters parsers, databases, and browsers |
| **Step 2** | **Web Vulnerability Advanced** | [[Web Vulnerability Assessment Advanced - Techniques Seen in Practice\|Web Vulnerability Assessment Advanced — Techniques Seen in Practice]] | File upload conversion pipelines, web caches, asynchronous protocols, infrastructure-linked analysis | Design multi-step chain scenarios rather than single requests |
| **Step 3** | **LLM Security Basics and Practice** | [[LLM Intro - LLM, Agent, and RAG Concepts\|LLM Intro — LLM, Agent, and RAG Concepts]]<br/>[[OWASP Top 10 for LLM 2025 - In-Depth Guide\|OWASP Top 10 for LLM 2025 In-Depth Commentary]]<br/>[[LLM Application Pentesting - 14 Vulnerability Assessments\|LLM Application Pentesting — 14 Vulnerability Assessments]]<br/>[[PortSwigger Web LLM Attacks Labs - From Excessive Agency to Indirect Injection\|PortSwigger Web LLM Attacks Lab — From Excessive Permissions to Indirect Injection]] | Understanding context windows, RAG, and agent structures, and practicing the 14 items across the three attack surfaces (integration, agent, model) | Solve the 3 PortSwigger Web LLM labs yourself (`debug_sql`, blind command injection, indirect injection) |
| **Step 4** | **LLM × Cloud Practical Path** | [[LLM Services and Cloud Attack Paths - Practical Assessment Checklist\|LLM Services and Cloud Attack Paths — Practical Assessment Checklist]] | Trace the full attack graph from web (W1~W12) through RAG, agents, and MCP to cloud IAM and logs (A~H) | Non-destructive verification with `CANARY-*` strings and mock tools (`audit_test`) on dedicated test accounts |
| **Step 5** | **Real CVEs and Continuous Tracking** | [[LLM and AI Service CVE and Public PoC Catalog\|LLM and AI Service CVEs and Public PoC Catalog]]<br/>[CVE·PoC Tracker](/CVE-PoC/) | Compare the actual vulnerability causes and patch commits of Langflow, LangChain, Open WebUI, Gradio, MLflow, and Ollama | Version and configuration diffing and canary file/callback verification in network-isolated containers |

---

## 1. Track 1 — Web Vulnerability Assessment (From Intro to Practical Advanced)

**💡 One-line analogy**: Because every modern cloud and AI service ultimately **runs on the roads of web and API, you must first see through the traffic lights and lane structure of those roads (web vulnerabilities)** before you can assess the AI tanks running on top of them.

### Key Study Documents
- [[Web Vulnerability Assessment Intro - From XXE and SSRF to SQLi and XSS|Web Vulnerability Assessment Intro — From XXE and SSRF to SQLi and XSS]]
  - **Key points**: Covers the principles of the most frequently occurring basic injection and request tampering — XML External Entity (XXE), Server-Side Request Forgery (SSRF), SQL injection, and Cross-Site Scripting (XSS).
- [[Web Vulnerability Assessment Advanced - Techniques Seen in Practice|Web Vulnerability Assessment Advanced — Techniques Seen in Practice]]
  - **Key points**: Covers real-world file processing pipelines that don't end with one-shot payloads, cache poisoning, authorization bypass (IDOR/BOLA), and state transition errors.

---

## 2. Track 2 — LLM, Cloud, and Web Integrated Attack Paths

**💡 One-line analogy**: This is the process of moving beyond the narrow view of knocking only on a chatbot window and **following the 'full building wiring diagram' from web API → prompt assembler → vector DB (RAG) → agent/MCP tools → cloud IAM roles and log stores, looking for the weak links**.

### Core Study Documents
- [[LLM Services and Cloud Attack Paths - Practical Assessment Checklist|LLM Services and Cloud Attack Paths — Practical Assessment Checklist]]

### Detailed Coverage and Practical Checklist
1. **Prompt and multimodal boundaries**:
   - Indirect prompt injection and image-, PDF-, Office-, and voice-based (OCR/vision) multimodal injection
2. **Knowledge base (RAG) and memory boundaries**:
   - RAG document persistence poisoning and vector DB multi-tenant privilege boundary bypass
   - Cross-session summary memory and user profile poisoning
3. **Agent, MCP, and identity boundaries**:
   - Goal hijacking, tool output injection, and MCP/plugin supply chain risks
   - Identity confusion (confused deputy) and misuse of shared admin service accounts
4. **Web application boundaries (W1~W12)**:
   - Chat, file, and agent IDOR/BOLA, shared link permission confusion, session/OAuth/organization switching errors
   - CSRF, CORS misconfiguration, Markdown/preview XSS, file upload conversion pipelines, URL browsing SSRF
   - SSE/WebSocket stream authorization, REST/GraphQL admin API authorization, web cache poisoning, asynchronous job amplification
5. **Cloud control plane connections (A~H) and evidence formats**:
   - Tracking privilege transition (propagation) along `Agent → Function (Lambda) → IAM role → cloud data resources`
   - Secrets Manager context exposure and plaintext leaks in observability logs (CloudWatch, S3, APM)
   - Six safe `CANARY-*`-based PoC scenarios and standard report evidence formats

---

## 3. Track 3 — CVE Analysis and Continuous Tracking of Public PoCs

**💡 One-line analogy**: This is the stage of **dissecting a 'real incident casebook' to see how the vulnerabilities you learned in theory actually blew up — and got fixed — in which lines of code of real, famous open-source products (LangChain, Open WebUI, Gradio, etc.)**.

### Two Core References
- [[LLM and AI Service CVE and Public PoC Catalog|LLM and AI Service CVEs and Public PoC Catalog]]
  - **Role**: A document organizing the affected versions, fixed versions, official security advisories (GHSA) and original PoCs, and safe canary verification procedures by 7 attack patterns for 18 major CVEs related to Langflow, LangChain, Open WebUI, Ollama, MLflow, Flowise, and Gradio.
- [CVE·PoC Tracker](/CVE-PoC/)
  - **Role**: A separate static web tool covering **general CVEs**, not just LLMs. It includes NVD metadata, CVSS gauges, GitHub (`nomi-sec`) PoC links, and reproduction procedures based on isolated labs, and is automatically updated daily. *(It runs as a static page in the `CVE-PoC/` folder, separate from these posts.)*

---

## 4. Five Commandments for Practical Study and Assessment (Self-Check)

**💡 One-line analogy**: These are the safety rules you **check before entering the shooting range — the safety pin position and target range specifications**.

1. **Draw the trust boundaries first**: Before throwing payloads, draw an architecture flow diagram of `where data enters and at which point it gets promoted to commands or privileges`.
2. **Don't separate web/API from AI/cloud**: Even if the prompt filter is perfect, if web IDOR (`W1`) or cloud function execution roles (`Path D`) are breached, the entire service is compromised.
3. **Learn implementation mistakes from real product CVEs**: Don't stop at abstract threat classifications — compare real framework URL parser mismatches, deserialization, and sandbox escape cases alongside their patch code.
4. **Use only `CANARY-*` in dedicated isolated environments**: Never modify production data, send data externally, query real metadata credentials, or view other users' data.
5. **Leave reproducible evidence instead of attack phrases**: Record request IDs, applied filters, executed IAM principals, log timestamps, and fundamental architectural controls (least privilege, approval, isolation) as one set.