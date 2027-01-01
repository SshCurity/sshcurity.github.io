---
title: "Java Web Basics 3 — JSP, EL, JSTL, and MVC Model 1·2"
description: "Explains how JSP is translated into a Servlet, EL and JSTL, the MVC Model 1 and Model 2 structures, along with XSS in EL output and the security boundaries of forward and redirect."
tags:
  - Java
  - JSP
  - MVC
  - Web Basics
  - Secure Coding
---

> [!summary] ⏱️ 5-Second Key Summary
> - **One-line analogy**: **JSP** looks like an HTML document on the surface, but it is actually a **template that the WAS automatically translates behind the scenes into Java Servlet code of the form `out.write("<html>...")` and runs**.
> - **Core principle**: In **MVC Model 2**, the Servlet (Controller) handles request control and business calls, and only the processing result (Model) is placed in `request.setAttribute()` and **`forward`ed to the JSP (View)**, separating screen output.
> - **Core security point**: EL (`${...}`) does not HTML-encode by default, so to block XSS you must apply **encoding that matches the output context (HTML body, attributes, JS, URL)**, and you must strictly separate the authorization and external-URL validation boundaries between server-internal movement (`forward`) and browser re-request (`redirect`).

In the previous post [[Java Web Basics 2 - Servlet Lifecycle, Multithreading and Scope|Java Web Basics 2 — Servlet Lifecycle, Multithreading, and Scope]], we looked at the lifetime and concurrency of request-processing objects. This post covers how data created by Java code is passed to a JSP screen and the evolution of MVC architecture (Model 1 → Model 2).

> **Where this post sits in the full round trip:** This is the part where the Controller receives the results from the Service and DAO, passes them to the JSP, and the JSP assembles the final HTML to send to the browser.

```mermaid
flowchart TD
    Req["🌐 Browser HTTP request"] --> Ctrl["🎯 Controller (Servlet)<br/>1. Receive and validate input<br/>2. Call Service · DAO"]
    Ctrl --> Model["📦 Store Model<br/>request.setAttribute('user', userDto)"]
    Model --> Move{"Decide movement method"}
    Move -->|"Lookup/screen output: forward()<br/>(server-internal move, Request kept)"| JSP["📄 JSP (View)<br/>Assemble HTML with EL(${...}) · JSTL"]
    Move -->|"Move after state change: sendRedirect()<br/>(302/303 response → browser re-request)"| Redir["🔄 Browser sends GET request to new URL<br/>(existing Request destroyed)"]
    JSP -->Compile["⚙️ On first request or after change, WAS<br/>converts JSP → Servlet (.java → .class)"]
    Compile --> Resp["🖥️ Return completed HTML response"]
```

---

## MVC Structure and Movement Methods at a Glance

| Comparison item | MVC Model 1 (early structure) | MVC Model 2 (standard structure) | `forward` (server-internal transfer) | `redirect` (browser re-request) |
|---|---|---|---|---|
| **Core behavior** | **JSP alone** handles parameter reception + business logic + DB lookup + HTML output all by itself | **Servlet (Controller)** controls the flow, **Service/DAO** handle logic/DB, **JSP (View)** handles output only | Passes the same `request`/`response` to the next resource inside the server | The server returns `302`/`303` with `Location` and the browser sends a new request |
| **Browser URL** | `.jsp` path exposed directly | Controller mapping path kept | **Does not change** (original request URL kept) | **Changes to the new URL** |
| **Request Scope** | Kept during that request | Data passed from Controller to JSP | **Kept as-is** (`request.getAttribute` works) | **Destroyed** (a completely new request) |
| **Security cautions** | Validation, authorization, and output tangled in one file maximize the risk of omissions | Layers are separated, but leaving Scriptlets in the JSP nullifies responsibility separation | Watch for **missing authorization checks** and path manipulation around the internal transfer | Allowing external URLs in `Location` causes **Open Redirect** |

---

## 1. JSP Is Ultimately Translated into a Servlet and Executed

**💡 One-line analogy**: If a cook writes an easy-to-read recipe in HTML (`login.jsp`), the kitchen machine (Container) automatically **translates it into Java code the machine can run (`login_jsp.java` → `.class`) when the first order comes in and runs it**.

```mermaid
flowchart LR
    J["📄 JSP file (.jsp)"] --> T["📝 Converted to Servlet source (.java)"]
    T --> C["⚙️ Compiled to Java bytecode (.class)"]
    C --> E["🚀 Servlet instance runs and generates HTML response"]
```

- **How it works**: JSP (JavaServer Pages: a View technology that puts server-side expressions into HTML-centric documents) is not executed as the file itself. The Container converts the JSP into Java Servlet source, compiles it, and then runs that Servlet.
- **Performance and concurrency cautions**:
  - Right after the first request or a change to the JSP file, conversion and compilation costs can occur.
  - **The converted result also handles multiple requests concurrently as a singleton-like instance, exactly like an ordinary Servlet**. Therefore, if you put mutable instance member variables in the JSP declaration (`<%! ... %>`), the same multithreaded state-mixing problem you saw in [[Java Web Basics 2 - Servlet Lifecycle, Multithreading and Scope|Java Web Basics 2 — Servlet Lifecycle, Multithreading, and Scope]] occurs.
- Reference: [Jakarta Pages Specification](https://jakarta.ee/specifications/pages/)

---

## 2. EL and JSTL Simplify View Expressions (And XSS Cautions)

**💡 One-line analogy**: Instead of carving raw Java code (`<% ... %>`) directly into the middle of an HTML document, this is a tool that tidies things up so you use only **clean fill-in-the-blank stickers (`EL`) and standard assembly blocks (`JSTL`)**.

- **Avoid Scriptlets (`<% ... %>`)**: Scriptlets, which wrote Java code directly in old JSPs, tightly couple the screen and business logic, making maintenance and security review difficult, so the principle is not to use them in new code. The Controller and Service should pass their results as a clear model such as `request` attributes, and the JSP should focus only on output.
- **EL (Expression Language)**: An expression language that concisely looks up values stored in a Scope (`page` → `request` → `session` → `application` search order), such as `${user.name}`.
- **JSTL (Jakarta Standard Tag Library)**: A collection of standard tags for loops, conditions, and output, such as `<c:forEach>`, `<c:if>`, and `<c:out>`.

### XSS (Cross-Site Scripting) Pitfalls and Defenses in EL Output
Using EL or tags does not mean output automatically becomes safe in every context!

```jsp
<%-- ❌ Vulnerable output: using EL(${...}) alone renders HTML special characters (<, >, ", ') as-is, causing XSS --%>
<div class="bio">${user.bio}</div>

<%-- ✅ Safe output (HTML body/normal attributes): apply HTML encoding with JSTL <c:out> or fn:escapeXml() --%>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>
<%@ taglib prefix="fn" uri="jakarta.tags.functions" %>

<div class="bio"><c:out value="${user.bio}" /></div>
<input type="text" name="nick" value="${fn:escapeXml(user.nickname)}" />
```

- **Context-specific encoding is required**: HTML body, HTML attributes, JavaScript variables inside `<script>`, and URL contexts such as `href`/`src` each have different required encoding rules and allowed-scheme validation (blocking `javascript:`, etc.), so you must use safe APIs and template features that match the output location.

---

## 3. The Difference Between MVC Model 1 and Model 2

**💡 One-line analogy**: **Model 1** is a one-person restaurant where the owner takes orders, cooks, handles payment, and serves all by themselves, and **Model 2** is a restaurant where the **floor manager (Controller), head chef (Service), storeroom keeper (DAO), and plating staff (JSP View)** strictly divide roles.

### Model 1: JSP-Centric Structure
- A single JSP reads request parameters, performs business processing or data access (DB queries), and then builds the screen.
- A very small example looks simple, but **input validation, authorization, transactions, and screen output are mixed in one file**, so even slight growth makes changes and security verification nearly impossible.

### Model 2: Structure Separating Controller (Servlet) and View (JSP)
```mermaid
flowchart LR
    Req["Request"] --> Ctrl["Controller (Servlet)"]
    Ctrl --> Svc["Service"]
    Svc --> DAO["DAO"]
    DAO --> DB[("Database")]
    Ctrl -->|"Model (request attribute)"| View["JSP View"]
    View --> Resp["Response (HTML)"]
```

- The Servlet Controller receives the request, calls the Service/DAO, and then passes only the result (Model) to the View (JSP).
- **Caution**: Model 2 is not a product that forces specific class names but a **responsibility-separation approach**. If you only split classes and the Controller takes on all business logic and SQL, or the JSP calls the database again inside itself, it is Model 2 in shell only and responsibilities are not separated at all.

---

## 4. `forward` and `redirect` Differ in Destination and Security Boundary

**💡 One-line analogy**: **`forward`** is **transferring an internal phone call directly to the next department** (the customer is handled with one call), and **`redirect`** is **telling the customer "please call the other department's number again" and hanging up** (the customer must place a new call).

```java
// 1. forward: pass the same request/response objects to the JSP inside the server (browser URL kept, request attributes kept)
request.setAttribute("profile", profileDto);
request.getRequestDispatcher("/WEB-INF/views/profile.jsp").forward(request, response);

// 2. redirect: respond telling the browser to send a new GET request to a new URL (browser URL changes, existing request destroyed)
response.sendRedirect(request.getContextPath() + "/home");
```

### Security Check Points
1. **Block direct JSP access (`/WEB-INF/`)**: In Model 2, if you place JSPs directly under the web root, users can call `.jsp` URLs directly without going through the Controller (and authorization checks). It is safer to place JSP files under **`/WEB-INF/views/`**, where they cannot be requested directly from outside, and configure them to be `forward`ed only through the Controller.
2. **Watch for dynamic `forward` path manipulation**: If you assemble the `getRequestDispatcher(path)` path from user input parameters, disallowed server-internal resources or `/WEB-INF/web.xml` and the like can be exposed, so you must select only from a list of allowed internal paths (whitelist).
3. **Prevent Open Redirect with `redirect`**: If you pass external input values like `?next=https://evil.example` to `sendRedirect()` without validation, an **Open Redirect** vulnerability occurs that can be abused for phishing and the like. You must verify that it is an internal relative path or an allowed host.

---

## 5. Assessment and Secure Coding Checklist

- [ ] Does the JSP focus only on screen output, with business rules and data-access logic fully separated into Controller/Service/DAO?
- [ ] Have you blocked Controller bypass paths, such as placing Views under `/WEB-INF/` so they cannot be called directly?
- [ ] Do you avoid putting unnecessary sensitive information such as password hashes or internal identifiers in the Model, or exposing them on screens/comments?
- [ ] When outputting with EL, have you applied encoding (`<c:out>`, etc.) that matches the context (HTML body, attributes, JS, URL)?
- [ ] Do you distinguish the request lifetime difference between `forward` and `redirect`, and perform allowed-list validation when external input enters the movement path?
- [ ] As the next step, to see common security checks around requests and session management, continue with [[Java Web Basics 4 - Filter, Session, Authentication and Authorization|Java Web Basics 4 — Filter, Session, Authentication, and Authorization]].
- References: [Jakarta Expression Language](https://jakarta.ee/specifications/expression-language/), [Jakarta Tags](https://jakarta.ee/specifications/tags/)