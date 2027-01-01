---
title: "Java Web Basics 2 — Servlet Lifecycle, Multithreading, and Scope"
description: "Explains the Servlet lifecycle, multithreaded behavior, and Scope, and covers the information exposure problem that occurs when user data is stored in instance or static fields."
tags:
  - Java
  - Servlet
  - Multithreading
  - Web Basics
  - Secure Coding
---

> [!summary] ⏱️ 5-Second Key Summary
> - **One-line analogy**: A **Servlet inside a WAS is like a single unmanned kiosk installed in the store (a singleton-like instance)**, and **many customers (threads) crowd in and press that one machine at the same time**.
> - **Core principle**: The Container usually creates **only one Servlet instance (`init`)**, and for each incoming request **a different thread runs the same instance's `service()` (`doGet`/`doPost`) concurrently**.
> - **Core security point**: If you store per-user data in a Servlet's **instance fields (member variables) or `static` fields**, a race condition mixes values with other users' requests, causing a critical information exposure. Per-request values must be kept in **local variables** or the **`Request` Scope**.

In the previous post [[Java Web Basics 1 - HTTP, Web Servers, WAS and the Request Processing Flow|Java Web Basics 1 — HTTP, Web Servers, WAS, and the Request Processing Flow]], we looked at the boundaries a request passes through, from the network and proxy until it reaches the WAS. Now let's see how the WAS (Servlet Container) creates Java objects and how it handles requests from many users arriving at the same time without mixing them up.

> **Where this post sits in the full round trip:** This is the part where the WAS picks the Java code that matches `/login` and runs methods like `service`, `doGet`, and `doPost`. We cover both why requests do not get mixed when many people press the button at the same time, and why they get mixed when it is implemented wrong.

```mermaid
flowchart TD
    subgraph Container["⚙️ Servlet Container (JVM / WebApp ClassLoader)"]
        Init["1️⃣ init()<br/>One-time initialization"] --> Instance["📦 Single Servlet instance<br/>(exactly one in memory)"]
        Instance --> Destroy["3️⃣ destroy()<br/>One-time cleanup before shutdown/redeployment"]
    end

    T1["🧵 Thread 1 (User A's request)"] -->|"2️⃣ service() / doPost() concurrent call"| Instance
    T2["🧵 Thread 2 (User B's request)"] -->|"2️⃣ service() / doPost() concurrent call"| Instance
    T3["🧵 Thread 3 (User C's request)"] -->|"2️⃣ service() / doPost() concurrent call"| Instance

    T1 --> S1["Stack memory: A's local variables only<br/>+ Request A object"]
    T2 --> S2["Stack memory: B's local variables only<br/>+ Request B object"]
    T3 --> S3["Stack memory: C's local variables only<br/>+ Request C object"]
```

---

## Java Web Data Storage Locations (Scope) and Thread Safety at a Glance

| Storage location / Scope | Representative object / declaration site | Lifetime (Lifecycle) | Sharing range | Thread safety and cautions |
|---|---|---|---|---|
| **Local variable** | Variable inside a method (`String userId`) | While the method runs | **Current thread only** | ✅ **Safe** (but risky if the referenced object is a shared mutable object) |
| **Request Scope** | `HttpServletRequest` | One HTTP request round trip | The current request processing segment (including `forward`) | ✅ **Safe** (a new object is created per request) |
| **Session Scope** | `HttpSession` | The session lifetime (e.g., login) | **Multiple requests from the same user (session)** | ⚠️ **Caution** (race conditions possible when one user sends multiple tabs/requests at once) |
| **Servlet instance field** | Class member variable | Servlet creation to destruction | **All request threads of all users** | 🚨 **Very dangerous** (never store per-user state) |
| **Application Scope** | `ServletContext` | Web app start to end | **All users of the web application** | ⚠️ **Caution** (be careful storing mutable state beyond global read-only settings) |

---

## 1. A Servlet Is a Java Component That Processes Requests

**💡 One-line analogy**: A **Servlet** is a **standard translation counter** that takes a letter written in the foreign language of HTTP (`HttpServletRequest`), reads it as Java code, and writes and returns a reply (`HttpServletResponse`).

### Core Principle and Namespace Caveats
- **Role**: A Servlet is a server-side component that connects HTTP requests to Java code. The Container looks at the URL mapping, picks the appropriate Servlet, creates `HttpServletRequest` and `HttpServletResponse`, and passes them along.
- **Method flow**: When the Container calls the entry point `service()`, it branches inside to methods like `doGet()` and `doPost()` depending on the HTTP method (`GET`, `POST`, etc.).
- **`jakarta.servlet.*` vs `javax.servlet.*`**: Modern Jakarta EE (Tomcat 10.1+, Spring Boot 3+) uses the `jakarta.servlet.*` package. The `javax.servlet.*` from the old Java EE era is the previous namespace of the same lineage, so when analyzing code or applying libraries, check the platform version first.

---

## 2. Lifecycle: `init` → `service` → `destroy`

**💡 One-line analogy**: Setting up the kitchen tools when the restaurant opens in the morning is **`init`**, taking orders and cooking throughout business hours is **`service`**, and turning off the lights and cleaning up after closing at night is **`destroy`**.

```mermaid
flowchart LR
    L["Class loading · instance creation"] --> I["init()<br/>initialized exactly once"]
    I --> S["service() → doGet/doPost<br/>multithreaded call per request"]
    S -->|"repeated execution"| S
    S --> D["destroy()<br/>one-time cleanup before shutdown/redeployment"]
```

- **`init`**: The initialization point that prepares configuration and shared resources (usually runs once at the first request or at server startup).
- **`service`**: Processes each incoming HTTP request.
- **`destroy`**: Provides a chance to clean up resources left open before the application shuts down or is redeployed.

> [!important] The lifecycle belongs to the Container, not the developer
> You should not understand Servlets as being created and called directly in application code like `new LoginServlet()`. Initialization failures, redeployment, and ClassLoader separation across multiple applications all behave according to the Container's lifecycle management.
- References: [Jakarta Servlet — Servlet Interface](https://jakarta.ee/specifications/servlet/), [Java Virtual Machine Specification](https://docs.oracle.com/javase/specs/jvms/se21/html/)

---

## 3. Multithreading: Multiple Requests Arrive at One Instance Simultaneously

**💡 One-line analogy**: If you put one whiteboard (Servlet instance field) in front of 10 employees (threads) and each writes a customer name at the same time, the writing overlaps and becomes a mess. Each employee must write in **their own personal notepad (local variables, `HttpServletRequest`)** to avoid mixing.

A typical Container **calls the request-processing methods of a single Servlet instance from multiple threads simultaneously**. Therefore, if you store per-user values in instance fields, values get mixed between requests — a concurrency accident. (The old `SingleThreadModel` is a deprecated approach and must never be used in modern design.)

### Vulnerable Code vs Safe Code Comparison
```java
// ❌ Vulnerable code: storing per-request values in a Servlet instance field (exposed to other users!)
public class ProfileServlet extends HttpServlet {
    private String currentUserId; // A field shared by all threads!

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        this.currentUserId = request.getParameter("userId");
        // If a context switch happens here, it gets overwritten with another user's userId!
        response.getWriter().println("User: " + this.currentUserId);
    }
}

// ✅ Safe code: per-request values go in local variables inside the method
public class SafeProfileServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String userId = request.getParameter("userId"); // Exists only on the current thread's stack
        // Validate and use safely only within this request
    }
}
```

### Cases Where Even Local Variables Are Not Safe
- Local variables themselves are separated per thread, but if **the object a local variable references is a shared, mutable object**, it is still not safe.
- Shared caches, thread-unsafe date formatters (`SimpleDateFormat`, etc.), ordinary collections (`HashMap`, `ArrayList`), counters, and DB connection objects must use **immutability, synchronization, thread-safe implementations (`ConcurrentHashMap`, `DateTimeFormatter`), and proper connection pools**.

---

## 4. Scope: Three Levels of Vessels That Determine a Value's Lifetime and Sharing Range

**💡 One-line analogy**: **`Request`** is a **disposable tray** served to one customer, **`Session`** is a **personal locker** used until the customer leaves, and **`Application`** is a **central bulletin board** that all customers in the store see together.

- **Request Scope (`HttpServletRequest`)**: Lives only while a single request is being processed and does not automatically carry over to the next request. It is the smallest, most appropriate scope when passing screen-rendering data from a Controller to a JSP.
- **Session Scope (`HttpSession`)**: Persists across multiple requests of the same session (the same user's browser). It is used to store per-user login state, but you must consider expiration management and **state races when one user sends multiple requests at once**.
- **Application Scope (`ServletContext`)**: Exists exactly once for the entire web application and is shared by all users. Putting mutable user state here exposes information to all users.

**Principle**: The wider the scope, the greater the risk of concurrent access and information mixing, so **always choose the narrowest Scope you need (Request first)**, and when using Session storage, make the keys and authorization boundaries clear.

---

## 5. Understanding JVM and ClassLoader at a Minimum

**💡 One-line analogy**: When multiple tenants (web applications) move into one building (JVM), **the dedicated cabinets per tenant (`WebApp ClassLoader`)** are separated, but **the building's shared plumbing and luggage left behind after move-out (`ThreadLocal` leaks, threads that never terminate)** cause problems for the whole building.

- **Limits of ClassLoader separation**: A WAS running on the JVM (Java Virtual Machine) usually uses a ClassLoader per web application to separate each app's libraries and `static` fields. However, not everything — including Container-shared libraries and external system resources — is isolated.
- **Caution with `static` fields and `ThreadLocal`**:
  - `static` fields are not per-request storage but a global space at the class loader level.
  - A WAS reuses threads using a thread pool. Therefore, **if you put user information in a `ThreadLocal` and do not clear it with `remove()` when the request ends**, a **serious security incident** occurs where the previous user's information is read as-is in the next request from another user who is reassigned that thread, along with a memory leak.

---

## 6. Assessment and Secure Coding Checklist

- [ ] Is there any per-request or per-user mutable state left in the instance fields of a Servlet (or a Spring `@Controller`/`@Service` singleton bean)?
- [ ] When using `ThreadLocal`, do you always clear it with `remove()` in the `finally` block of a Filter or Interceptor?
- [ ] Have you verified the thread safety and resource release of shared objects (caches, formatters, collections, etc.)?
- [ ] Did you choose the **minimum scope** appropriate for the purpose among Request, Session, and Application Scope?
- [ ] Did you correctly distinguish the `jakarta.servlet` and legacy `javax.servlet` namespaces according to the platform version you use?
- [ ] As the next step, to see how the data created by Java code turns into JSP screens, continue with [[Java Web Basics 3 - JSP, EL, JSTL and MVC Model 1-2|Java Web Basics 3 — JSP, EL, JSTL, and MVC Model 1·2]].
- References: [Jakarta Servlet Specification](https://jakarta.ee/specifications/servlet/), [Apache Tomcat Class Loader How-To](https://tomcat.apache.org/tomcat-11.0-doc/class-loader-howto.html)