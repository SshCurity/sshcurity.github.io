---
title: LLM Intro — LLM, Agent, and RAG Concepts
description: "An introductory post that explains the basic concepts of LLMs, RAG, agents, and MCP from a security perspective, and why prompt injection arises structurally."
tags:
  - LLM
  - AI Security
  - Concept Review
  - RAG
  - Agent
---

> [!summary] ⏱️ 5-Second Key Summary
> - **One-line analogy**: An **LLM** is a **smooth talker** that has read an enormous number of books and plausibly strings together the next words, **RAG** is an **open-book set of internal documents** to consult before answering, an **Agent** is the **hands and feet (tool-execution permissions)** handed to the smooth talker, and **MCP** is the **USB-C standard port** those hands and feet plug into.
> - **Core principle**: Because an LLM processes instructions (`system`) and external data (`user`/`tool`) statistically inside a single context window (token stream), role boundaries are not physically separated — a structural characteristic.
> - **Core security points**: You need to understand, in one connected line, why prompt injection arises structurally (context mixing), why external documents become attack paths (RAG poisoning, indirect injection), and where a simple wrong answer spreads into real system damage (agent tool execution and the MCP supply chain).

This blog's LLM series ([[LLM Application Pentesting - 14 Vulnerability Assessments|LLM Application Pentesting — 14 Vulnerability Assessments]], [[OWASP Top 10 for LLM 2025 - In-Depth Guide|OWASP Top 10 for LLM 2025 In-Depth Commentary]], [[PortSwigger Web LLM Attacks Labs - From Excessive Agency to Indirect Injection|PortSwigger Web LLM Attacks Lab — From Excessive Permissions to Indirect Injection]], etc.) covers "why prompt injection is dangerous" and "how RAG poisoning blows up", but before that it assumes as a premise how LLMs, agents, and RAG actually work structurally. This post fills in that premise. Rather than the attack techniques themselves, it walks through **why each concept came to exist the way it did** and **what marks that structure leaves on security**, together with diagrams.

```mermaid
flowchart TD
    User["👤 User question / goal"] --> App["🖥️ AI application (runtime)"]
    App <-->|"① Semantic search (embedding · vector similarity)"| RAG["📚 RAG (vector DB · external/internal documents)"]
    App -->|"② Assemble a single context window<br/>(system + user + RAG + tool results)"| LLM["🧠 LLM (generates next-token probabilities)"]
    LLM <-->|"③ Tool-call requests and result observation (ReAct)"| App
    App <-->|"④ Standard protocol integration (MCP)"| Tools["🛠️ External tools (DB · mail · code execution · CLI)"]
    RAG -.->|"🚨 Indirect prompt injection / data poisoning"| LLM
    Tools -.->|"🚨 Excessive permissions / no sandbox applied / supply-chain risk"| App
```

---

## LLM Ecosystem Core Concepts and Security Connections at a Glance

**💡 One-line analogy**: When taking apart the car called an AI service, this is a single blueprint that gathers **where the engine (LLM), fuel tank (context), navigation map (embedding · RAG), and wheels and brakes (agent · MCP) are each attached, and where each of them breaks down**.

| Core concept | One-line role | Why was it introduced? | Security risk created by structural characteristics |
|---|---|---|---|
| **LLM (Large Language Model)** | Next-token probability predictor | Natural-language understanding, generation, and reasoning | No fact-verification module (**hallucination**), soft separation of instructions and data (**prompt injection**) |
| **Token & context window** | The model's working memory space | References system instructions, conversation, and documents at once | `system`·`user`·`tool` role tags rely on learned tendencies, not physical isolation |
| **Embedding & vector similarity** | Turning text into semantic coordinates | Searching documents whose meaning is similar even when keywords differ | Approximate computation depending on model and training task, embedding inversion and similarity-manipulation potential |
| **RAG (Retrieval-Augmented Generation)** | Open-book reference at question time | Reflecting up-to-date, non-public internal knowledge without retraining | Untrusted external/third-party documents join the prompt directly (**indirect prompt injection · RAG poisoning**) |
| **Agent** | Tool-call loop (ReAct) | Beyond text generation: actual execution of APIs, DBs, and code | A wrong judgment or an injection leads directly to real system changes and command execution (**excessive permissions**) |
| **MCP (Model Context Protocol)** | Standard port for AI ↔ tool integration | Removing the inefficiency of writing custom integrations for each tool | Which MCP server you connect to immediately spreads into an external-code trust problem (**supply chain · permission separation**) |

---

## 1. What Is an LLM

**💡 One-line analogy**: An LLM is not a scholar who keeps an encyclopedia and a fact-checking device separately in its head, but **a hyper-fast writer that has read hundreds of millions of books whole and then probabilistically draws out the "next word piece" that would most naturally follow the current context**.

### Core mechanism: next-token probability prediction
If you compress into one sentence the core mechanism an LLM (Large Language Model) uses in learning and generation, it is **"looking at the text produced so far, computing the probability distribution of the next token (word piece), picking one, and appending it"**. Repeating this process produces a whole sentence. Internally it learns fairly complex patterns and reasoning representations, but the generation that shows on the surface is a statistical process of drawing the next piece from learned patterns.

```mermaid
flowchart LR
    A["Text so far"] --> B["Compute the probability distribution of the next token"]
    B --> C["Select one token according to probability"]
    C --> D["Append the selected token to the text"]
    D --> A
```

### The 2-stage training process to becoming a chatbot
1. **Pretraining — the foundation of language and knowledge ability**:
   - It repeatedly trains only "guess the next token" on internet-scale vast text.
   - A model that has only gone through this stage can also answer questions plausibly, but its tendency to stably follow instructions or maintain a conversation form is weak. It often tends to append yet another question rather than answer the question.
2. **Instruction Tuning and preference learning (RLHF, DPO, etc.) — putting on a chatbot-like attitude**:
   - It retrains the model with examples in the form `"question → answer"`, then adjusts it once more reflecting preference evaluations by people (or another model).
   - RLHF is the most well-known, but alternative techniques like DPO are also widely used, and the common purpose is to align the model's behavior with the way the user wants (following instructions, answering conversationally, avoiding harmful responses).

### Why do hallucination and injection arise structurally?
- **Cause of hallucination**: The model has no separate "module that verifies whether this sentence is fact". Because it is structured to generate the next token with statistical plausibility, it tends to be biased toward guessing and putting out a natural sentence rather than answering "I don't know" even to a question it is not sure about. As a result, nonexistent paper titles or wrong API function names get generated with nothing but natural-sounding phrasing.
- **The core from a security perspective**: Even if the model's input formally has role separation (`system`/`user`/`tool`, etc.), **"how strictly to keep that separation" depends on the tendency the model learned through training**. In other words, it is not a hardware channel that physically separates instructions and data, but a soft separation that expects the model to correctly judge "this is an instruction, this is data". This is exactly why `LLM01 Prompt Injection` in [[OWASP Top 10 for LLM 2025 - In-Depth Guide|OWASP Top 10 for LLM 2025 In-Depth Commentary]] is "structurally almost impossible to block completely".

---

## 2. Tokenization and Context Window

**💡 One-line analogy**: A **token** is a **Lego block piece** that the model splits text into when it reads, and the **context window** is the **width of the work desk** the model can lay out in front of it when it assembles an answer. The problem is that on that desk, **the boss's work instruction sheet (`system`) and an external complainant's letter (`user`/`tool`) are placed side by side without any partition**.

### How tokens and context windows work
- **Token-unit processing**: The model does not see text at the character or word level, but splits it into pieces called **tokens** and sees it that way. Each tokenizer differs in method, but generally frequent words become one token and rare words are split into several pieces. In both Korean and English, character count and token count do not line up exactly, so instead of a "character limit" we use the expression **"token limit"**.
- **Context window sharing**: The range of tokens the model can reference at once when generating an answer. **The system prompt, conversation history, documents retrieved by RAG, tool-call results, and the user's new question** all enter this window side by side as tokens, and the overall limit is shared including the length of the response the model will generate.

### Decisive characteristics from a security perspective
- Formally, the input is divided into sections by role tags (`system`/`user`/`tool`, etc.), and the model is trained to give these roles priority, but this is **a learned tendency, not a physically enforced boundary.**
- When untrusted external text enters the context in the `user` area or as a tool result (`tool`), there is a possibility that the model mistakenly takes the commands written inside it as instructions from a higher role (`system`) and follows them.
- The **"client-side prompt generation"** and **"prompt injection"** items in [[LLM Application Pentesting - 14 Vulnerability Assessments|LLM Application Pentesting — 14 Vulnerability Assessments]] are diagnostics that strike exactly this boundary.

---

## 3. Embedding and Vector Similarity

**💡 One-line analogy**: An **embedding** is the work of turning a word or document into **GPS coordinates (an array of numbers) on a "semantic map"**. Even if the spelling differs, if the meaning is similar it gets marked at a nearby neighborhood on the map, so you can find documents by **semantic distance** rather than word matching (Ctrl+F).

### How search works in semantic space
- **Vectorization of text**: Embedding is the work of turning text (words, sentences, documents) into vectors made of numbers. If the embedding model is well trained, texts with similar meaning are placed close to each other in vector space, and texts with different meaning are placed far apart.
- **Example**: The vectors of `"puppy"` and `"dog"` are placed close, and the vectors of `"puppy"` and `"stock market"` are placed far apart. However, this "closeness" is an **approximation** that varies depending on which embedding model was used and what task it was trained for, not an absolute guarantee.
- **Similarity computation**: How close two vectors are is quantified by computations like **cosine similarity**. Thanks to this, you can search based on **whether the meaning is similar** rather than whether words overlap (keyword matching), and this idea becomes the foundation of the next section, RAG.

---

## 4. What Is RAG (Retrieval-Augmented Generation)

**💡 One-line analogy**: Instead of operating on the model's brain (weights) every time to insert new knowledge, it is **a method where, every time a question comes in, you copy relevant pages from the library (vector DB) and paste them into the margins of the exam paper (prompt), letting it take an open-book exam**.

### Why use RAG?
An LLM does not know information from after its training point or internal company documents that were not in the training data. Because inserting knowledge through fine-tuning every time is costly and slow, it works around this with a method that **"finds relevant documents every time a question comes in and inserts them into the prompt"**.

```mermaid
flowchart LR
    A["User question"] --> B["Convert the question into a vector"]
    B --> C["Search for similar documents in the vector DB"]
    C --> D["Insert the retrieved content into the prompt"]
    D --> E["The LLM generates an answer referencing that content"]
```

### Build and query stages
1. **Build stage**: Cut documents into appropriate sizes (**chunking**), turn each piece into an embedding vector, and store them in a **vector DB**.
2. **Query stage**: The user question is also converted into a vector the same way, and the closest (highest-similarity) pieces are found in the vector DB. *(In practice, some use only vector search, and some use **hybrid search** that mixes in keyword search. Vector DBs and chunking are just one of the common ways to implement RAG, not the only element that defines the RAG concept itself.)*

### Security connection: why is stage D (prompt insertion) dangerous?
- The retrieved documents are not the system prompt where the developer set the trust scope, but **content made by external webpage authors, mail senders, or other users who have write permission to the same vector DB**.
- As seen in section 2, the model separates role priorities softly, so if commands are hidden inside retrieved documents, the model may mistake them for instructions.
- As a result, the attack surface of **indirect prompt injection** opens, where commands hidden in external documents are read as instructions exactly as they are. The "RAG data poisoning" item in [[LLM Application Pentesting - 14 Vulnerability Assessments|LLM Application Pentesting — 14 Vulnerability Assessments]] and [[PortSwigger Web LLM Attacks Labs - From Excessive Agency to Indirect Injection|PortSwigger Web LLM Attacks Lab — From Excessive Permissions to Indirect Injection]] actually cover this path.

---

## 5. What Is an Agent

**💡 One-line analogy**: If a general LLM is a **consultant** who only gives advice from beyond a glass window, an **agent** is **a structure combined with an operator (runtime) who, standing next to the consultant, hears "press this button" and actually opens the safe door or sends the mail**.

### The agent's core loop and role separation
An LLM alone can do nothing beyond generating text. An **agent** is a structure that gives the LLM "permission to call tools" and makes it repeat the following loop.

```mermaid
flowchart LR
    A["User goal"] --> B["The LLM decides the next action"]
    B --> C["Tool call (function execution, API request, etc.)"]
    C --> D["Observe the execution result"]
    D --> B
    B --> E["Return the final response when the goal is achieved"]
```

- **The exact separation of model vs runtime**:
  - **What the LLM does**: up to producing the request text `"call this tool with these arguments"`.
  - **What the application (agent runtime) does**: it decides whether to actually execute that request, with what permissions, and whether to go through human approval.
- **ReAct (Reasoning + Acting) pattern**: A representative structured method that pulls out `"reasoning → action request → runtime execution and result observation → next action decision"` in order.

### Security connection: autonomy and the materialization of damage
- The less people approve each step, that is, the higher the **autonomy** (the more the runtime executes the model's requests with less verification), the greater the security risk grows as well.
- If a simple chatbot falls for prompt injection, it ends at **"saying strange things"**, but if an agent that executes mail-sending, DB-query, and code-execution tools without approval falls for the same injection, those words turn into **actual actions (mail transmission, data deletion, command execution)**.
- Part 2 of [[LLM Application Pentesting - 14 Vulnerability Assessments|LLM Application Pentesting — 14 Vulnerability Assessments]] (agent section: API parameter tampering, improper permissions, missing user-consent procedure, no sandbox applied) covers exactly this **"point where words turn into actions"**.

---

## 6. What Is MCP (Model Context Protocol)

**💡 One-line analogy**: In the old days, you had to make a dedicated adapter separately for each of monitors, mice, and external hard drives. **MCP** is the **USB-C port of the AI ecosystem** that lets you plug any external tool directly into an AI application with a standard spec.

### Why did MCP appear?
- For an agent to call a tool, you have to tell the model a definition like `"this function takes this input and produces this output"` for each tool. As tools increase, writing this integration custom every time is inefficient.
- **MCP (Model Context Protocol)** is a protocol that standardized the integration method between AI applications (**MCP clients/hosts**) and external tools and data sources (**MCP servers**).
- It can expose not only simple tool calls (`tool`) but also reference data (`resource`) and predefined prompt templates (`prompt`), so it serves as the **"AI application ↔ external context/function" integration standard**.
- **Real-world example**: In this blog's working environment too, Claude Code uses MCP for integrating with Codex CLI and Gemini CLI (see [[Cross-Checking Claude's Work with Codex - Connecting Two AIs over MCP|Cross-Validating Claude's Work with Codex — Connecting Two AIs with MCP]], [[Adding MCP to Vulnerability Analysis Tools - Connecting Ghidra, Burp, and jadx to Claude|Attaching MCP to Vulnerability Assessment Tools — Connecting Ghidra, Burp, and jadx to Claude]]). From Claude's perspective, Codex or Ghidra looks like just one tool callable with a standard spec.

### Security connection: tool attack surface and supply-chain risk
- The fact that the connection method is standardized means exactly **"which MCP server you connected to = which external code you decided to trust"**.
- If you connect a maliciously or sloppily implemented MCP server, the scope of damage is determined by the permissions and credential scope the client passed on, and by the approval procedure.
- The agent's "improper permissions" and "no sandbox applied" vulnerabilities expand in the MCP ecosystem into a **supply chain problem of "which MCP server did you trust and connect to"**.

---

## 7. Fine-tuning vs Prompting vs RAG Comparison

**💡 One-line analogy**: **Prompting** is **verbally telling someone the points to note** before starting work, **RAG** is **placing a reference work-manual binder next to them**, and **fine-tuning** is **retraining that sends the employee off to a training center to internalize their tone and work habits**.

Comparing the three methods of teaching a model new knowledge or behavior gives the following.

| Method | What it does | Cost / speed | Suitable situation | Main security implication (attack surface) |
|---|---|---|---|---|
| **Prompting** | Writing instructions and examples in the prompt to induce behavior on the spot | Cheapest and fastest | General task instructions, tone and format adjustment | Manipulation of the user input of each request (**direct prompt injection**, system prompt leakage) |
| **RAG** | Retrieving relevant documents at question time and inserting them into the prompt | Medium (needs search and vector DB infrastructure) | Frequently changing knowledge, responses based on non-public internal documents | Poisoning of externally retrieved documents (**indirect prompt injection**, vector DB tenant boundary bypass) |
| **Fine-tuning** | Adjusting the model weights themselves through additional training | Generally the most expensive and slow (varies by scale) | Imprinting a specific tone and format into the model itself, repetitive specialized work | If the training data itself is poisoned, **the model permanently embeds backdoors and sensitive information until retraining** |

- In practice, the three methods are mixed.
- With prompting and RAG, the **input (prompt/context)** that comes in every time becomes the attack surface, and with fine-tuning, **the training data and the model files themselves** become the attack surface (see Part 3 "model section" of [[LLM Application Pentesting - 14 Vulnerability Assessments|LLM Application Pentesting — 14 Vulnerability Assessments]]).
- Now that the basic structure is set, check the classification system in [[OWASP Top 10 for LLM 2025 - In-Depth Guide|OWASP Top 10 for LLM 2025 In-Depth Commentary]] and the practical inspection techniques in [[LLM Application Pentesting - 14 Vulnerability Assessments|LLM Application Pentesting — 14 Vulnerability Assessments]] next.