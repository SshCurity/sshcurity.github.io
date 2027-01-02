---
title: "Building a Local LLM on a Mac Studio 64GB — From oMLX Security Hardening to Model Benchmarks, Agents, and RAG Auto-Learning"
description: "A field record from an Apple M2 Max 64GB machine: hardening an oMLX local LLM server under a zero-data-exfiltration principle, comparing Qwen4 with a derivative model and oMLX with Inferrax, and running multi-turn agent and RAG verification loops."
tags:
  - LLM
  - LocalLLM
  - oMLX
  - AppleSilicon
  - AISecurity
  - RAG
  - Agent
---

> [!summary] ⏱️ 5-Second Summary
> - **Goal**: Sensitive work such as security assessments and reverse engineering must not send data off the PC. I built a **local LLM server + Open WebUI + a RAG/coaching loop** on a single Apple M2 Max 64GB machine.
> - **Key conclusion**: Automated agents keep **`oMLX` + `Qwen4-35B-A3B` as the single resident model**, and a **derivative model** serves as a helper for Open WebUI and one-shot analysis.
> - **Field lessons**: ① A one-shot tool call and a multi-turn agent loop are different things. ② Give a local agent one task at a time, in a new session, with the exact path and how to reply. ③ Put evidence, verification-date, and independent-audit gates on RAG. ④ "Zero external traffic" must be checked for **every process in the stack**, not just the inference server.

> [!note] How to read the numbers in this post
> Settings, versions, and model files were **re-checked on the machine on 2027-01-02**. The speed and memory benchmarks are records from the time of the build; I **did not re-measure them and did not verify the original measurement logs**. Treat them as reference values only.

---

## 1. Why I Built a Local LLM

Cloud LLMs are convenient, but they have clear limits in security work.

1. **Data boundary (NDA)**: Client assessment results, packet captures (`pcap`), and drafts of internal vulnerability reports cannot be sent to an external cloud API.
2. **Cost and quota dependency**: Once a weekly or session usage limit on the cloud is hit, the whole automation pipeline stops.
3. **Turning work into assets**: Beyond simple Q&A, I wanted to keep accumulating public open-source architectures, security patterns, and notes on past mistakes in a local RAG to raise the skill of the whole team.

So I set the principle **"sensitive data stays local, zero external traffic off the PC"** and put a local LLM stack on an **Apple Mac Studio (M2 Max 12-core CPU, 64GB unified memory, 1TB SSD, macOS 26.7.5)**.

---

## 2. Choosing the Engine: `oMLX` vs `Inferrax` Measured on M2 Max

The first thing I weighed when running local models on Apple Silicon was the inference engine. I compared the existing main candidate **[`oMLX` v0.8.9](https://github.com/jundot/omlx/releases/tag/v0.8.9)** with **[`Inferrax` v0.2.0](https://github.com/erfanzar/inferrax/releases/tag/v0.2.0)**, a newer engine built on Rust + Metal, on the same M2 Max 64GB machine.

### Comparison on the Same Derivative Model (MLX 4-bit)

*Records from the time of the build. Not re-measured.*

| Item | `oMLX` v0.8.9 | `Inferrax` v0.2.0 | Verdict |
|---|---|---|---|
| **Model process RSS** | 19.32 GB | **14.43 GB** | `Inferrax` saves ~4.9 GB |
| **Swap increase** | +0.0 MB | +0.0 MB | Same (safe) |
| **Short-output speed (`max 256`)** | **17.90 tok/s** *(TTFT 0.80s)* | 7.78 ~ 8.82 tok/s *(TTFT 0.50~1.40s)* | **`oMLX` 2.1x faster** |
| **Medium-output speed (`max 512`)** | **11.70 tok/s** | 7.07 ~ 8.64 tok/s | **`oMLX` 1.5x faster** |
| **Long-input speed** | **20.37 tok/s** *(TTFT 13.5s)* | 8.65 tok/s *(TTFT 36.9s)* | **`oMLX` 2.4x faster** |
| **Existing `Qwen4` cache compatibility** | Loads directly (`tiktoken` supported) | Cannot load, requires `tokenizer.json` | **`oMLX` ahead** |
| **External sockets during inference (`lsof`)** | **0** | **0** | Same (safe) |

- **Conclusion**: On this machine and this model, these records show `oMLX` about 1.5~2.4x faster, and it could use the models I had already downloaded as they were, so I settled on `oMLX` only. `Inferrax` used less memory.
- **Caution when interpreting**: The official benchmarks in the Inferrax [README](https://github.com/erfanzar/inferrax/blob/v0.2.0/README.md) are for M5 Max (Metal 4.1), and it states that hardware verification for M1~M4 is still in progress. The same document highlights SSD streaming that runs a 95B MoE in about 23GiB of RAM (I did not verify this). Do not apply M2 Max results to other chips as they are.

---

## 3. Six Hardening Principles for a Local LLM, from a Security Engineer's View

Even a local server left on default settings can run into internal network exposure, unauthenticated calls, and runaway disk usage. I applied the six items below. How far each was verified is noted per item.

1. **Binding isolation (no `0.0.0.0`)** — *verified*
   - Instead of opening to the whole shared LAN, I bound only to the private VPN interface.
   - `Open WebUI` (v0.14.3) is also exposed only on the same private VPN interface, with `WEBUI_AUTH=true`, `ENABLE_SIGNUP=false`, and telemetry disabled. Some settings, such as `ENABLE_SIGNUP`, are [ones where the value stored in the DB takes precedence over the environment variable](https://docs.openwebui.com/reference/env-configuration.md), so check the value actually in effect on the running server.
2. **Enforced API key authentication** — *unauthenticated rejection verified*
   - I confirmed that a request without a key returns `401 Unauthorized`.
   - The startup script does not hardcode the key but reads and injects it at run time, and the settings file is readable only by its owner.
3. **Blocking prompt logging and MCP exposure** — *setting values verified*
   - I set `logging.save_to_disk=false`, `usage_history=false`, and `mcp.expose_tools=false`.
   - The `oMLX` settings also include a web search provider entry. Even on a "local server," check whether integrations like this are enabled (I did not verify whether it actually makes calls on this machine).
4. **External traffic check** — *look at the inference server and the UI separately*
   - When checked with `lsof -nP -i`, the `oMLX` process had no external connections (this is a snapshot at the time of the check).
   - The `Open WebUI` process, however, **still had one trace (`CLOSE_WAIT`) of an external HTTPS connection to a CDN**, and the server log also contained `huggingface.co` addresses. Turning off telemetry alone does not make external traffic zero.
   - In Open WebUI, update checks are [on by default](https://docs.openwebui.com/reference/env-configuration.md), and `OFFLINE_MODE=true` turns off update checks and automatic model downloads. Even this mode does not block external model APIs, OAuth, or web search, so guaranteeing zero requires network-level blocking such as a firewall.
   - After this check I added `OFFLINE_MODE=true` to the Open WebUI startup script and restarted it (2027-01-02). The setting was in effect in the restarted process, the new log had no `huggingface.co` requests for about 1 minute after startup, and `lsof` showed no external connections. This is **a snapshot of that moment**, not confirmation that there is no external traffic over the long term.
5. **Capping the SSD KV cache (`16GB`)** — *verified*
   - So that the prefix KV cache does not keep growing, I set `ssd_cache_max_size: "16GB"`. The cache folder was also 16GB at the time of the check.
6. **Supply chain check** — *what was kept and what was not*
   - `mlx-community` is a community organization, not the official repository of the original model makers.
   - I first set the principle of "no unofficial modified models," but the helper model I actually kept is a 4-bit conversion of a **derivative model**. It goes against the principle, so use it only knowing where it comes from.
   - All files listed in the derivative model repository's `SHA256SUMS` matched. That means the files were not corrupted or tampered with, not that the model is guaranteed safe. The Qwen4 repository has no `SHA256SUMS`.
   - This Qwen4 conversion has to run Python code included in the repository, so **Trust Remote Code must be turned on** ([model card](https://huggingface.co/mlx-community/Qwen4-35B-A3B-oQ4e-mtp)). The `oMLX` log had a record of loading this code pinned by SHA-256. It is best to review the code yourself before turning it on.
   - **Practical tip**: In the Hugging Face cache, `snapshots/` points to the real files in `blobs/`, and recent `huggingface_hub` puts some files in [`blobs/` shared across repositories](https://huggingface.co/docs/huggingface_hub/guides/manage-cache). Do not just delete `models--*` folders; use `hf cache rm` and `hf cache prune`, then check the space actually reclaimed with `df -h`.

---

## 4. Benchmarks on 64GB Unified Memory and Splitting Model Roles

Having 64GB does not mean all of it can go to models. The `oMLX` log on this machine showed a Metal working set cap of **51.8GB** and a memory guard ceiling of **50.7~52.0GB** (then on the `balanced` tier). The values vary with run state and guard tier (the current setting is `aggressive`).

> [!warning] Why I Excluded `Qwen3-Coder-Next` 4-bit
> The MLX 4-bit conversion ([`mlx-community/Qwen3-Coder-Next-4bit`](https://huggingface.co/mlx-community/Qwen3-Coder-Next-4bit)) is about 44.8GB (41.8GiB) in files alone. Only around 10GiB is left up to the cap, so I judged the margin too small for long code or concurrent requests. This is not a result of actually running it and measuring swap.

The two adopted models are the [oQ4e conversion](https://huggingface.co/mlx-community/Qwen4-35B-A3B-oQ4e-mtp) of [`Qwen4-35B-A3B`](https://huggingface.co/Qwen/Qwen4-35B-A3B) (a MoE with 3B of 35B active) and a 4-bit conversion of a dense derivative model. Below are the **averages of 3 runs (`temperature=0.2`, `oMLX v0.8.9`)** recorded at the time of the build, not re-measured. There is no record of detailed conditions such as whether Qwen4 used MTP.

| Test item | `Qwen4-35B-A3B` (MoE · 3B active) | Derivative model (Dense 4-bit) | Speed difference |
|---|---|---|---|
| **Short (`256 tok`)** | **73.99 tok/s** *(TTFT 0.27s · total 3.74s)* | 17.90 tok/s *(TTFT 0.80s · total 8.11s)* | **Qwen4 4.1x** |
| **Medium (`512 tok`)** | **72.82 tok/s** *(TTFT 0.74s · total 7.78s)* | 11.70 tok/s *(TTFT 9.89s · total 58.43s)* | **Qwen4 6.2x** |
| **Long (`~2.5k in / 768 out`)** | **69.31 tok/s** *(TTFT 3.00s · total 14.09s)* | 20.37 tok/s *(TTFT 13.49s · total 49.35s)* | **Qwen4 3.4x** |
| **2 concurrent, batched (`512 tok`)** | **92.82 tok/s combined** *(done in 11.0s)* | 23.37 tok/s combined *(done in 43.8s)* | **Qwen4 4.0x** |
| **Peak system RAM / swap** | 50.48 GB / **+0.0 MB** | **37.02 GB** / **+0.0 MB** | Both 0MB swap |
| **Model swap latency** | `Derivative model → Qwen4`: **9.26s** | `Qwen4 → Derivative model`: **11.13s** | About 10s |

### The Most Important Field Finding: "One-Shot Tool Call ≠ Multi-Turn Agent Loop"

- The derivative model was usable for one-shot coding, Korean, vision, and single tool calls (an impression from use, not a quantitative evaluation).
- But in a multi-turn setup with 10-odd tools attached (`read file → query CLI → analyze → run the reply command`), it repeatedly ① ended the turn without calling a tool, leaving only the text *"I will check and get back to you,"* or ② returned an empty response as `thinking` collided with tool parsing.
- **`Qwen4-35B-A3B`** handled chained tool calls more reliably for the same use, so I chose it for agents. I have no re-measured pass rate.

To keep both models from being loaded at once and running out of memory, I split the roles. I turned on `oMLX`'s single-model mode and limited concurrent requests to 2.
- **Automated agents**: **`Qwen4-35B-A3B`** stays resident
- **Open WebUI · one-shot analysis with security tools**: the **derivative model**, swapped in when needed

---

## 5. A RAG and Coaching Loop to Get More out of Local LLMs

A local model does not improve just by being left running. So I set the flow **"analyze public projects → verify and coach → turn into local RAG assets → local agent practice"** as an operating rule. The steps of leaving `FIX / DO NOT` records and reflecting them in the RAG index are actually running. The promotion after 3 occurrences, the 90-day re-verification, and the independent sample audit, on the other hand, are **designed rules**, and I did not verify their results while revising this post.

### 1) Small Tasks, New Sessions
When I sent a new task into a chat with a long history, I ran into **Stale-History Hijack**, where the local model ignored the new instruction and repeated its previous answer. So I made **a new session + a single target** the default rule.

There is also a real case. When I gave the local translation agent (`Qwen4-35B-A3B`, local `oMLX`) **8 posts in one batch**, it stopped without answering. When I gave it **1 post at a time, with the exact file path and how to reply**, it finished. I did not analyze the cause separately, but since then I hand over one post at a time.

### 2) The `FIX / DO NOT` Coaching Loop
When a local agent submits a draft, a higher-tier model checks it against the source code and leaves structured feedback.
- Record `[things to fix (FIX)]` and `[things not to do (DO NOT)]` per pattern
- When the same mistake accumulates **3 or more times**, promote it to a `SKILL.md` rule for that agent
- Reflect coaching records that passed verification in a local BM25 RAG index

If the higher-tier model is a cloud model, what it reviews leaves the PC. Apply this **only to public material** so it does not conflict with the data boundary principle above.

### 3) Three Gates Against Misinformation and RAG Poisoning
The biggest danger is **wrong information entering the RAG and being amplified**.

1. **Citation Gate**: Speculative sentences without a public repository (`owner/repo`), a file path or symbol name, and a verification date are not made into chunks.
2. **TTL (`verified_at`)**: Each chunk records its verification date, and knowledge about versions, APIs, and security is marked for re-verification after 90 days.
3. **Independent sample audit**: When enough new chunks accumulate, a review agent other than the author samples them, compares them with the public originals, and quarantines anything false.

---

## 6. Wrap-up: What Changed After the Build

- **Disk**: With about 55GB of files for the 2 models, a 16GB `oMLX` SSD cache, and about 2GB for the `Open WebUI` runtime environment, there was still 741GiB free (checked 2027-01-02).
- **Operation**: I run it with a single model and a limit of 2 concurrent requests. I have no continuous record, so I cannot say there was never any swap over long periods.
- Next, I plan to apply the accumulated local RAG patterns (security tools, desktop UI, iOS/macOS, game loops) directly to my own security tools and app development pipeline.
