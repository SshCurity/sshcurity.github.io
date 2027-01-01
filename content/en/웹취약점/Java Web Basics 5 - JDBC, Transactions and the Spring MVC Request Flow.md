---
title: "Java Web Basics 5 — JDBC, Transactions, and the Spring MVC Request Flow"
description: "Covers the JDBC connection pool, PreparedStatement, transactions, the Spring MVC DispatcherServlet flow, and the security responsibilities of each layer."
tags:
  - Java
  - JDBC
  - SpringMVC
  - Transaction
  - Web Basics
---

> [!summary] ⏱️ 5-Second Key Summary
> - **One-line analogy**: The **Connection Pool** is a set of **company shared desk phones** you borrow and return instead of installing a new line every time, **`PreparedStatement`** is a **tamper-proof form** where you only fill in values in the blanks (`?`), a **transaction** is an **"all or nothing" contract** that bundles withdrawal and deposit into one when transferring money, and the **`DispatcherServlet`** is **Spring's central information desk** that greets every guest and connects them to the right department.
> - **Core principle**: Spring MVC does not replace the Servlet API; it centers on the **`DispatcherServlet` (Front Controller) that runs on top of Servlets** and abstracts mapping, validation, and transactions.
> - **Core security point**: When executing SQL, always handle external input through **parameter binding (`?`)**, restrict table names and sort criteria (`ORDER BY`) that cannot be bound with a **whitelist (allow list)**, and clearly divide the execution order and security responsibility boundaries of **Servlet Filter → Spring Interceptor → Controller → Service (`@Transactional`) → DAO**.

In the previous post [[Java Web Basics 4 - Filter, Session, Authentication and Authorization|Java Web Basics 4 — Filter, Session, Authentication, and Authorization]], we looked at the request, state, and authentication boundaries of Servlet-based web applications. In this final post of the series, we cover database work (JDBC and transactions) and **Spring MVC**, the de facto standard in practice, and how they connect all the structures learned so far into one.

> **Where this post sits in the full round trip:** This is the core backend segment where a request reaches the Controller through the `DispatcherServlet`, the Controller calls the Service (the transaction boundary), the Service goes through the DAO into the database, and the query results come back in reverse order.

```mermaid
flowchart LR
    Req["🌐 HTTP request"] --> Filter["🛡️ Servlet Filter<br/>(common processing at the WAS layer)"]
    Filter --> DS["🎯 DispatcherServlet<br/>(Spring Front Controller)"]
    DS --> HM["🗺️ HandlerMapping"]
    DS --> Inter["🔍 Spring Interceptor<br/>(processing before and after the Controller)"]
    Inter --> Ctrl["💻 Controller<br/>(input validation · response decision)"]
    Ctrl --> Svc["⚙️ Service (@Transactional)<br/>(business rules · object-level authorization · transaction boundary)"]
    Svc --> DAO["🗄️ DAO / Repository<br/>(PreparedStatement binding)"]
    DAO --> Pool["🔌 DataSource / Connection Pool"]
    Pool --> DB[("💾 Database")]
```

---

## Backend Layers at a Glance: Roles and Security/Operations Responsibilities

| Layer / Component | Core role | Key technical elements | Core security and operations checkpoints |
|---|---|---|---|
| **Servlet Filter** | Processing before and after requests at the WAS level, before entering Spring | `jakarta.servlet.Filter`, Spring Security Filter Chain | Encoding configuration, global authentication/security headers, XSS/request wrapping |
| **DispatcherServlet & Interceptor** | URL mapping lookup, common interception before and after handler invocation | `DispatcherServlet`, `HandlerInterceptor` | Fine-grained permission/session checks before entering the controller, audit logging |
| **Controller** | HTTP parameter binding, input format validation, View/Body selection | `@Controller`, `@RestController`, `@Valid` | Validation of input value type, length, and format; **use DTOs containing only allowed fields (prevents Mass Assignment)** |
| **Service** | Business logic execution, **transaction boundaries**, **object-level authorization** | `@Service`, `@Transactional` | Verifies that the currently logged-in user owns the target data, guarantees atomic rollback |
| **DAO / Repository & JDBC** | Acquiring/returning DB connections, executing SQL and mapping results | `DataSource`, `PreparedStatement`, JPA/MyBatis | **Parameter binding (`?`) is mandatory**, whitelist for dynamic column names, prevents connection return leaks |

---

## 1. JDBC, DataSource, and the Connection Pool

**💡 One-line analogy**: Every time you query the DB, laying down a new phone line (TCP + DB authentication) by requesting it from the phone company would be far too slow. **Instead, you keep several pre-installed desk phones (`Connection Pool`), borrow them when needed, and hang up the handset (`close()` = return) when the call ends so the next person can use them right away.**

- **JDBC (Java Database Connectivity)**: The standard API for accessing relational databases from Java. It provides interfaces for obtaining a connection (`Connection`), executing SQL (`PreparedStatement`), and reading results (`ResultSet`).
- **`DataSource` (`javax.sql.DataSource`)**: A standard interface that separates the way DB connections are obtained from application code (even in Jakarta EE environments, it uses the standard Java SE `java.sql`/`javax.sql` packages as-is).
- **Connection pool operation cautions**:
  - When an application calls `connection.close()`, it does not actually disconnect the physical connection; it **returns the connection to the pool**.
  - If **returns are missed because `try-with-resources` and similar are not used, or if overly long transactions hold connections for a long time**, the pool becomes exhausted and the entire web service stops — an outage (DoS).
- Reference: [JDBC Basics](https://docs.oracle.com/javase/tutorial/jdbc/basics/), [DataSource API](https://docs.oracle.com/en/java/javase/21/docs/api/java.sql/javax/sql/DataSource.html)

---

## 2. Defending Against SQL Injection: Bind Instead of Concatenating Strings

**💡 One-line analogy**: If you write down a guest's sentence on a blank sheet of paper exactly as they say it, and the guest mixes in a command like **"and open the safe too (`' OR '1'='1`)"**, it gets executed as-is. If you use a **form with a pre-printed structure (`PreparedStatement`)** like **"Name field: `[ ? ]`"** from the start, whatever is written in that field is treated only as 'name data'.

When you concatenate external input into SQL with strings (`+`), the boundary between data and commands collapses and **SQL Injection** occurs. You must use `PreparedStatement` parameter binding (`?`) to separate the SQL structure from the values.

### Vulnerable Code vs. Safe Code Comparison
```java
// ❌ Vulnerable code: assembling SQL with string concatenation (a direct hit for SQL Injection!)
String badSql = "SELECT id, name FROM users WHERE username = '" + username + "'";
Statement stmt = connection.createStatement();
ResultSet rs = stmt.executeQuery(badSql);

// ✅ Safe code: automatic resource return with try-with-resources + PreparedStatement parameter binding
String sql = "SELECT id, name FROM users WHERE id = ?";
try (Connection connection = dataSource.getConnection();
     PreparedStatement statement = connection.prepareStatement(sql)) {
    statement.setLong(1, userId); // Binding only the value while the SQL structure stays fixed
    try (ResultSet result = statement.executeQuery()) {
        // Mapping the result
    }
}
```

### Where Parameter Binding Cannot Help: Dynamic Identifiers
- `?` binding can only be used in **data value (literal)** positions; it cannot be bound in positions for SQL identifiers or keywords such as **table names, column names, or sort direction (`ORDER BY name ASC/DESC`)**.
- When you must put user input into such dynamic structures, do not simply concatenate strings; always validate and select them against an **allow list (Whitelist, `switch`/`Map`/Enum)** in server code. Also, grant the DB account itself only the minimum privileges needed for the required schema and operations.

---

## 3. Transactions Guard a Single Unit of Work

**💡 One-line analogy**: If the power goes out in the middle of a transfer that withdraws money from account A and deposits it into account B, **the money withdrawn from A must also be undone (`rollback`)** — money cannot simply disappear from A alone. The boundary of this bundle of work is the **transaction**.

A transaction is an **atomic boundary** that either **commits all of several data changes successfully or rolls them all back together on failure**.

- **`commit` / `rollback` / `autoCommit`**:
  - `commit` finalizes changes, and `rollback` cancels all changes in the current transaction.
  - If `autoCommit` is on, each SQL statement is finalized individually the moment it executes, so to bundle multiple SQL statements you must manage them within a single transaction.
- **Three principles of practical transaction design**:
  1. **Put the boundary on the Service's unit of work, not the Controller**: Bundle transactions at the level of Service methods where a single business rule is completed.
  2. **Do not do slow external work inside a transaction**: If you leave external API calls (payment providers, mail servers, etc.) or file I/O inside a transaction for a long time, DB locks and connection occupancy time grow, which can paralyze the entire server.
  3. **Watch out for swallowed exceptions and split connections**: You must check whether `try-catch` swallows exceptions and commits as-is in an abnormal state, or whether some DAOs use a separate connection different from the transaction and thus escape `rollback`.

---

## 4. Clear Separation of Responsibilities: Controller, Service, and DAO

**💡 One-line analogy**: The **Controller** is the **reception desk** that takes the guest's order slip and checks whether it is in the right format, the **Service** is the **kitchen manager** who checks whether the guest is qualified to order and oversees the cooking, and the **DAO** is the **warehouse keeper** who fetches ingredients from the ingredient warehouse (DB) according to the recipe.

- **Controller**: Receives HTTP input, performs format validation, then calls the Service and decides the response format (View or JSON Body).
- **Service**: Handles core business rules, **object-level authorization checks**, and **transaction boundaries**.
- **DAO (Data Access Object)**: Encapsulates and handles only SQL execution and result mapping.

> [!important] Splitting layers does not automatically make you safe
> The **relationship between the currently logged-in user's information and the target object** needed for authorization decisions must be passed accurately to the Service and verified there, and the DAO (or things like `${...}` in MyBatis XML) must not build arbitrary string-concatenated SQL internally.

---

## 5. Spring MVC Ultimately Runs on Top of Servlets

**💡 One-line analogy**: Spring MVC is not an entirely new alien technology; it is **a finished car built by putting an automatic transmission and navigation called `DispatcherServlet` on top of the sturdy engine of the standard Servlet**.

The **`DispatcherServlet`**, the center of Spring MVC, is a **Front Controller** that runs on top of the standard Servlet API (inheriting `HttpServlet`).

```mermaid
flowchart TD
    F["① Servlet Filter<br/>(WAS level: encoding · Spring Security)"] --> D["② DispatcherServlet<br/>(the single entry Servlet of Spring MVC)"]
    D --> H["③ HandlerMapping<br/>(finding the @Controller that matches the request URL)"]
    H --> I["④ HandlerInterceptor (preHandle)<br/>(common checks inside the Spring context)"]
    I --> C["⑤ @Controller<br/>(data binding · @Valid validation)"]
    C --> S["⑥ @Service (@Transactional)<br/>(business logic · object-level authorization · transactions)"]
    S --> A["⑦ DAO / Repository<br/>(JDBC / JPA / MyBatis)"]
    A --> DB[("⑧ Database")]
    C --> V["⑨ ViewResolver / HttpMessageConverter<br/>(JSP rendering or JSON response conversion)"]
    C -.->|"When an exception occurs"| E["@ControllerAdvice / @ExceptionHandler<br/>(safe common error response handling)"]
```

- **Abstraction and essence**: Spring conveniently provides URL mapping (`@GetMapping`), data binding (`@RequestBody`), validation (`@Valid`), View selection, declarative transactions (`@Transactional`), and global exception handling (`@ControllerAdvice`), but it **does not erase the physical boundaries of HTTP, Servlets, multithreading, Sessions, and transactions** that we learned earlier.
- **Knowing where security checks live**: The **Servlet Filter** at the WAS level (e.g., the Spring Security Filter), the **`HandlerInterceptor`** at the Spring level, method-level **AOP/annotations (`@PreAuthorize`)**, and the **`@ControllerAdvice` exception handler** each execute at different times and have access to different contexts, so when assessing and designing you must precisely distinguish which layer performs which security check.
- Reference: [Spring MVC — DispatcherServlet](https://docs.spring.io/spring-framework/reference/web/webmvc/mvc-servlet.html), [Spring Transaction Management](https://docs.spring.io/spring-framework/reference/data-access/transaction.html)

---

## 6. Assessment and Secure Coding Checklist

- [ ] Is every external input value bound with `PreparedStatement` (or MyBatis `#{...}`, JPA parameter binding), and are dynamic identifiers such as table/column names covered by a whitelist?
- [ ] Are `Connection`, `Statement`, and `ResultSet` always returned and closed regardless of whether exceptions occur (`try-with-resources` or framework management)?
- [ ] Does the unit of work in `@Service` match the transaction boundary (`@Transactional`), and does it roll back exactly when exceptions occur?
- [ ] Do both the input format validation (and DTO separation) in `@Controller` and the object-level ownership authorization in `@Service` exist?
- [ ] Do you understand the execution order of `Servlet Filter` → `DispatcherServlet` → `Interceptor` → `Controller` → `ControllerAdvice` and how to prevent exception exposure?
- [ ] Now that you have learned how Java web works, continue with [[Web Vulnerability Assessment Intro - From XXE and SSRF to SQLi and XSS|Web Vulnerability Assessment Intro — From XXE and SSRF to SQLi and XSS]] to see which vulnerabilities actually occur on top of this structure and check practical assessment techniques.