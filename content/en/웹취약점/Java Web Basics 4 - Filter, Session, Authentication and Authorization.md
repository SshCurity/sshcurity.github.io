---
title: "Java Web Basics 4 — Filter, Session, Authentication, and Authorization"
description: "Explains the behavior of Servlet Filter, Cookie, and Session and the authentication/authorization boundary, and covers session fixation prevention, cookie attributes, and object-level authorization."
tags:
  - Java
  - ServletFilter
  - Session
  - Authentication and Authorization
  - Web Basics
---

> [!summary] ⏱️ 5-Second Key Summary
> - **One-line analogy**: **Filter** is the **common security checkpoint at the building entrance**, **Cookie** is the **locker claim ticket (`JSESSIONID`)** the guest carries around, **Session** is the **actual customer locker** inside the server's safe, **authentication** is **"checking your ID"**, and **authorization** is **"checking whether you are qualified to enter this room"**.
> - **Core principle**: The Filter Chain performs common work (encoding, authentication, logging) before and after the Servlet runs, but **confirming only whether the user is logged in (authentication) at the entrance does not mean individual data (object-level authorization) is permitted.**
> - **Core security point**: When the privilege level changes, such as on successful login, you must **reissue the Session ID (prevent session fixation)**, set the **`HttpOnly`, `Secure`, and `SameSite`** attributes on the session cookie, and verify **user × action × target object ownership** on the server for every request.

In the previous post [[Java Web Basics 3 - JSP, EL, JSTL and MVC Model 1-2|Java Web Basics 3 — JSP, EL, JSTL, and MVC Model 1·2]], we split the responsibilities of Controller and View. This post looks at Filter, the common processing boundary before and after requests; Cookie and Session, which maintain user state; and the authentication/authorization boundary, a core axis of web security.

> **Where this post sits in the full round trip:** This is the part where the Filter inspects the request before it reaches the Controller, and where the Session ID Cookie from the successful-login response is carried again on the next request and used for authentication/authorization decisions.

```mermaid
flowchart LR
    Req["🌐 HTTP request<br/>(Cookie: JSESSIONID=...)"] --> F1["1️⃣ Encoding Filter<br/>Pre-processing (set UTF-8)"]
    F1 --> F2["2️⃣ Auth Filter<br/>First-pass authentication check (logged in?)"]
    F2 -->|"chain.doFilter()"| Ctrl["🎯 Controller / Service<br/>Second-pass object/feature-level authorization check<br/>(Is this user the owner of this resource?)"]
    Ctrl -->|"Response returned"| F2Post["2️⃣ Auth/Security Filter<br/>Post-processing (security headers, etc.)"]
    F2Post --> F1Post["1️⃣ Encoding Filter<br/>Post-processing"]
    F1Post --> Resp["📦 HTTP response"]
```

---

## State and Security Concepts at a Glance

| Comparison axis | Concept A | Concept B | Core security difference and practical pitfall |
|---|---|---|---|
| **State storage** | **Cookie**<br/>A small string the browser stores and sends automatically with every request | **Session**<br/>A user state object stored in server memory/storage | The cookie should hold only an **unpredictable key (`JSESSIONID`)**, not the state itself; if the key is stolen, the entire session is stolen |
| **Security verification** | **Authentication**<br/>"Who is this requester?" (identity check) | **Authorization**<br/>"May this user perform this action on this target?" | **Authentication ≠ authorization**: even if the request passes the login Filter, being able to look up someone else's order number (IDOR/BOLA) is an authorization failure |
| **Lifecycle hooks** | **Filter**<br/>Intercepts the request/response flow to do pre/post processing and blocking | **Listener**<br/>Observes creation/destruction events of the app, sessions, and requests | For Filters, watch for ordering issues and missing URL patterns; for Listeners, watch for whole-request/shutdown delays from heavy synchronous work |

---

## 1. The Filter Chain Is the Common Boundary Before and After Requests

**💡 One-line analogy**: This is like the **baggage check → passport control (Filter Chain)** that every passenger must pass through in order before boarding the plane (Servlet/Controller) at an airport; when disembarking, you pass through the corridors in reverse order.

- **How it works**: Filters intercept and process requests and responses before and after the Servlet call. They suit work that is commonly needed across many paths, such as setting character encoding, checking login status, adding security response headers, and audit logging.
- **Three cautions when running Filters**:
  1. **Importance of Filter order**: For example, if a Filter that reads parameters first is placed before the encoding-setting Filter, Korean character encoding breaks.
  2. **Watch out for consuming the request body (Stream)**: The `HttpServletRequest` InputStream cannot be read again once read, by default. If a Filter fully reads the body first for logging or validation and then calls `chain.doFilter()` without a wrapper (`HttpServletRequestWrapper`), the Controller downstream receives an empty body.
  3. **Filters alone cannot replace all authorization**: Relying only on a URL-pattern-based authentication Filter and skipping **object-level ownership authorization** in the Controller/Service layers causes serious access-control vulnerabilities.
- **Difference from Listeners**: Listeners observe lifecycle events such as the creation and destruction of the application (`ServletContextListener`), Sessions (`HttpSessionListener`), and Requests. They are useful for initial resource preparation and access statistics, but performing heavy external network work synchronously can delay requests and server shutdown.
- Reference: [Jakarta Servlet Specification — Filters and Listeners](https://jakarta.ee/specifications/servlet/)

---

## 2. Cookie and Session Are Not the Same Thing

**💡 One-line analogy**: At a Korean sauna (jjimjilbang), the **plastic number tag you wear on your wrist is the `Cookie` (`JSESSIONID`)**, and the **real valuables locker you open inside the counter with that tag is the server's `Session`**.

A Cookie is small data the browser stores and then automatically sends with requests that match its conditions; a Session is a structure where the server stores per-user state and finds and connects that state using the Session ID Cookie the browser sends.

### Five Essential Cookie Security Attributes

| Attribute | Role | Risk if not set |
|---|---|---|
| **`HttpOnly`** | Blocks direct access from JavaScript (`document.cookie`) | If XSS occurs, the attacker's script steals the session cookie immediately |
| **`Secure`** | Sends the cookie only over encrypted HTTPS connections | On plain HTTP requests, the session ID is exposed to network sniffing |
| **`SameSite`** | Limits automatic cookie sending on cross-site requests (`Strict`/`Lax`/`None`) | The cookie is sent along with state-changing requests induced from external sites (CSRF) |
| **`Path` / `Domain`** | Limits the URL path and domain scope in which the cookie is sent | The session cookie is exposed to other sub-services on the same domain or unnecessary paths |
| **`Max-Age` / `Expires`** | Sets the cookie's retention period | Without an expiration policy, sessions are left unattended for long periods on shared PCs, etc. |

### Example Code for Safe Session Lifecycle Management
```java
// ✅ On successful login: always reissue the session ID to prevent Session Fixation!
HttpSession session = request.getSession(true);
request.changeSessionId(); // Keep the existing session object but issue a new JSESSIONID (Servlet 3.1+)
session.setAttribute("loginUserId", authenticatedUser.getId());

// ✅ On logout: don't just clear the browser cookie — invalidate the server-side session state immediately!
HttpSession currentSession = request.getSession(false);
if (currentSession != null) {
    currentSession.invalidate();
}
```

- The Session ID is the key that points to the authentication state, so it must never be exposed in **log files, URL query strings (`;jsessionid=...`), or error screens**.

---

## 3. Authentication and Authorization Ask Different Questions

**💡 One-line analogy**: **Authentication** is checking at the company front gate, **"Is this really our company's employee ID?"**, and **authorization** is checking whether an employee who badge-swiped their way in **"has permission to open the HR team's safe (the target object)"**.

- **Authentication**: checks "who is the subject that sent this request?".
- **Authorization**: decides "may this verified user perform this action (Action) on this target object (Resource)?".

> [!warning] Hiding a button on the screen is not security
> Knowing that a user is logged in does not mean you can allow access to all data. Hiding the admin menu URL on the screen or disabling (`disabled`) the edit button is only a UI convenience; attackers craft and send HTTP requests directly. For every request, the server must verify, using trustworthy server-side data, **the current session's user, the action being performed, and the ownership/tenant match of the target object**.

---

## 4. Four Failure Conditions That Frequently Occur in Practice

**💡 One-line analogy**: These are typical accident patterns: using the same access card before and after login (session fixation), letting someone secretly push your back so you stamp a seal for them (CSRF), or guarding only the entrance while leaving every room door open (missing object-level authorization).

1. **Session Fixation**: If you keep using the Session ID issued before login without reissuing it (`changeSessionId()`) after successful login or privilege escalation, an attacker who planted the session ID in advance can hijack the victim's logged-in session.
2. **CSRF (Cross-Site Request Forgery)**: If state-changing requests such as password changes, money transfers, or privilege grants lack CSRF tokens or `Origin`/`Referer` validation, then when a logged-in user opens a malicious page, the browser automatically attaches the cookie and an unintended request is executed.
3. **Session state race conditions from concurrent requests (Race Condition)**: `HttpSession` itself is not synchronized to be thread-safe. If one user sends multiple requests at the same time and reads and modifies the same Session attribute, order competition (TOCTOU) can scramble the state or cause duplicate processing.
4. **Missing horizontal/vertical access control (BOLA/BFLA)**: If the Filter only roughly checks "whether the user is logged in" or the `/admin/*` URL pattern, and the Controller/Service does not actually check **whether the owner matches** for individual posts, orders, or accounts, someone else's data can be viewed or modified.

---

## 5. Assessment and Secure Coding Checklist

- [ ] Are the Filter execution order and applied URL patterns fully specified, with no path-normalization bypass?
- [ ] Do you reissue the Session ID (`request.changeSessionId()`) on every successful login and privilege-level change?
- [ ] Do you immediately `invalidate()` the server-side `HttpSession` on logout and expiration?
- [ ] Are `Secure`, `HttpOnly`, `SameSite`, appropriate `Path`/`Domain`, and expiration attributes set on the session cookie?
- [ ] Independently of entrance authentication (Filter), do you verify **object-level ownership authorization** in the Service/Controller layers every time?
- [ ] Have you secured CSRF defense for state-changing requests and synchronization/atomicity for concurrent Session changes?
- [ ] As the next step, to see how database access (JDBC, transactions) and Spring MVC complete this entire flow, continue with [[Java Web Basics 5 - JDBC, Transactions and the Spring MVC Request Flow|Java Web Basics 5 — JDBC, Transactions, and the Spring MVC Request Flow]].