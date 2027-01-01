---
title: "Secure Coding — White-Box Review of Authentication and Authorization in Java, Spring, and Node, with Custom Semgrep Rules"
description: "White-box review patterns for finding authentication and authorization flaws in Java, Spring, and Node code, and how to turn recurring anti-patterns into custom Semgrep rules."
tags:
  - Secure Coding
  - White-Box Assessment
  - SpringSecurity
  - NodeJS
  - Semgrep
  - Static Analysis
---

> [!summary] ⏱️ 5-Second Key Summary
> - **One-line analogy**: If a black-box assessment is **the work of tapping on a finished building from the outside to find weak walls**, a white-box code review is **the work of spreading out the design blueprints (source code) and pointing out where a wall was drawn thin from the start or a door was left without a lock**.
> - **Core principle**: Authentication and authorization vulnerabilities don't come from syntax errors on a single line of code, but from **misunderstanding a framework's default behavior (`hasRole` prefix, `ThreadLocal` context propagation, middleware registration order)** and **mismatched responsibility between layers (URL filters vs method security, controller vs service ownership checks)**.
> - **Core defense points**: After organizing the manual review patterns to find by eye, **codify the recurring anti-patterns (missing annotations, unpinned `jwt.verify` algorithms, Raw Query string concatenation) as Semgrep custom rules (`pattern`, `pattern-not`, `metavariable-regex`) and verify them continuously in your CI/CD pipeline**.

The black-box perspective of cross-substituting external requests to find authorization gaps was covered in [[Web Vulnerability Assessment Authorization Edition - Finding BOLA and BFLA with a Permission Matrix|Web Vulnerability Assessment Authorization Edition — Finding BOLA and BFLA with a Permission Matrix]], and the structural flaws in encryption configuration code were examined in [[Java Properties File AES Encryption - The ECB Mode Trap|Java Properties File AES Encryption — The ECB Mode Trap]]. If a black-box assessment is tapping on a finished building to find weak walls, a white-box code review is the process of looking at the design blueprints (source code) and pointing out places where the walls were designed to be thin from the start. This post organizes the danger signals you must suspect when reading authentication, authorization, and input validation code in Java (Spring Boot) and Node.js (Express, NestJS) environments, and looks at how to automate them with Semgrep static analysis rules.

```mermaid
flowchart TD
    subgraph Whitebox["🔍 Four Core Areas of White-Box Code Review"]
        direction LR
        W1["① Java/Spring authentication<br/>authority expressions, permitAll<br/>timing attacks, async context"] --> W2["② Java/Spring authorization<br/>responsibility mismatch between layers<br/>missing ownership (BOLA) checks"]
        W2 --> W3["③ Node.js authentication and authorization<br/>JWT alg pinning, middleware order<br/>Passport, prototype pollution"]
        W3 --> W4["④ Input validation common<br/>server re-validation, allowlists<br/>ORM Raw Query binding"]
    end

    subgraph SAST["⚙️ Semgrep Static Analysis Automation (CI/CD Guardrails)"]
        direction LR
        S1["Pattern abstraction<br/>(pattern / pattern-either)"] --> S2["False positive removal<br/>(pattern-not / metavariable-regex)"]
        S2 --> S3["Continuous code scanning<br/>(semgrep --config rule.yaml .)"]
    end

    Whitebox ~~~ SAST
```

---

## Authentication, Authorization, and Input Validation White-Box Review Comparison Table at a Glance

| Area to check | Vulnerable code patterns found often (smell) | Framework / runtime cause | Safe code design principles |
|---|---|---|---|
| **① Spring authentication** | Mixing `hasRole('ROLE_ADMIN')`, broad `permitAll()`, password comparison with `String.equals()`, `SecurityContextHolder` lookups inside `@Async` | Misunderstanding the `ROLE_` auto-prefix rule, overly broad Ant/PathPattern matching, non-constant-time comparison, thread isolation of the `ThreadLocal` strategy | Keep `hasRole` and `hasAuthority` consistent, apply minimal-scope matching with `authenticated()` as the default, delegate to `PasswordEncoder.matches()`, use `DelegatingSecurityContextExecutor` |
| **② Spring authorization** | Leaving permission checks only in the controller while the service layer is left undefended, fetching an entity by `@PathVariable` ID alone and returning it immediately | Bypass when multiple entry points (REST, batch, message queue) call the same service, missing comparison between the object owner (`ownerId`) and the current principal (`principal`) | Enforce `@PreAuthorize` and ownership checks in the domain/service layer, restrict the query scope at the query level with `findByIdAndOwnerId(id, userId)` |
| **③ Node.js authentication and authorization (Express/NestJS)** | Omitting the `algorithms` option in `jwt.verify(token, key)`, placing `app.use(auth)` after route declarations, deep-merging user input | Trusting the `alg` value in the token header as-is (algorithm confusion), Express's sequential middleware execution, privilege flag injection via `__proto__` pollution | Pin an explicit allowlist like `algorithms: ['RS256']`, place global/per-route guards before mounting the router, use `Object.create(null)` or merge only after schema validation |
| **④ Input validation common** | Trusting only frontend validation and omitting backend `@Valid`, blacklist filtering of forbidden words, template literal/string concatenation in ORM Raw Queries | Defenseless against client-bypassed requests, vulnerable to encoding/transformation bypass, SQLi directly when concatenating strings in Native Queries even while using an ORM | Server DTO schema validation is required separately from UX-oriented client validation, apply an allowlist of permitted characters, enforce name-based/positional parameter binding (`:param`, `?`, `$1`) |
| **⑤ Semgrep rule automation** | Relying only on manual code review, so missing annotations recur when new endpoints are added | Hard to track every controller and configuration change by human eyes in a large codebase | Write project-specific custom rules (excluding normal patterns with `pattern-not`) and block automatically at the PR stage |

---

## 1. Java/Spring Authentication Code Review Patterns

**💡 One-line analogy**: The building security regulation says **"let people through only if their badge says `title_executive`"**, but one guard reads it literally (`hasAuthority`) while another guard adds `title_` once more in front on his own (`hasRole`), so the actual permission settings get tangled — or, **in the corridor leading to the annex (`@Async` threads), the badge basket (`ThreadLocal`) doesn't follow along, so identity verification comes undone** — a design flaw.

### 1.1 Missing `@PreAuthorize` / `@Secured` Annotations and Confusing `hasRole` vs `hasAuthority`
The first thing to check when reading code is the consistency of how Spring Security interprets authority strings.
- **Difference between `hasRole('ADMIN')` and `hasAuthority('ADMIN')`**: Spring Security's `hasRole("ADMIN")` internally automatically prepends the default prefix `ROLE_` and checks whether `"ROLE_ADMIN"` is in the actual authority list (based on Spring Security 6's `DefaultMethodSecurityExpressionHandler`). On the other hand, `hasAuthority("ADMIN")` checks for an exact match with the string `"ADMIN"` without adding any prefix.
- **Patterns to suspect during review**: When generating authorities in `UserDetailsService`, code that puts them in without `ROLE_` like `new SimpleGrantedAuthority("ADMIN")` and then checks with `@PreAuthorize("hasRole('ADMIN')")` in the controller, or code that duplicates the prefix inside the expression like `@PreAuthorize("hasRole('ROLE_ADMIN')")` and throws exceptions or falls into the wrong branch, deserves careful attention. Also, typos in SpEL expressions and logical operator precedence (missing parentheses when mixing `and` and `or`) are staple review targets.

### 1.2 Abuse of `permitAll()` in `authorizeHttpRequests` and Path Matching Pitfalls
When reviewing the `SecurityFilterChain` configuration file, you need to check **whether the wildcard scope specified in `requestMatchers(...).permitAll()` is broader than intended**, and **whether `anyRequest().authenticated()` (or `denyAll()`) is declared without omission at the end**.
- For example, if you open up all of `/api/v1/**` with `permitAll()` in the name of static resources or public APIs, and then declare `hasRole("ADMIN")` for `/api/v1/admin/**` on the line below, **Spring Security applies the first matched rule from top to bottom with priority, so even the admin paths end up fully public (fail-open)**.

### 1.3 `String.equals()` Password/Token Comparison in Custom Authentication Logic (Timing Attack Risk)
When you see code that directly writes custom `AuthenticationProvider` or `UserDetailsService` post-processing logic for legacy integration or API key verification, and compares plaintext or hash strings directly with `String.equals()`, you should point it out immediately.
- Because `String.equals()` returns `false` immediately at the first differing character (short-circuit), it can be exposed to **timing attacks** that statistically measure tiny differences in response time to infer secret values one character at a time.
- Password verification should be delegated to Spring Security's **`PasswordEncoder.matches(rawPassword, encodedPassword)`**, which internally performs salt processing and constant-time comparison (`MessageDigest.isEqual`), and when comparing separate API tokens or HMAC signatures, you should also use `MessageDigest.isEqual(a, b)`.

### 1.4 Loss/Contamination of `SecurityContextHolder` in Asynchronous (`@Async`) and Multithreaded Sections
Spring Security's `SecurityContextHolder` uses the **`MODE_THREADLOCAL` strategy** by default. That is, the currently authenticated user information (`Authentication`) exists only in the `ThreadLocal` of the original worker thread that was processing the request.
- **Patterns to suspect during review**: Code that calls `SecurityContextHolder.getContext().getAuthentication()` inside methods annotated with `@Async`, `CompletableFuture.supplyAsync(...)`, or a directly created `ExecutorService`.
- In a new thread, `SecurityContext` is empty and `null` is returned, or during thread pool reuse there is a risk of mistakenly referencing contaminated context left by a previous task. To safely pass the authentication context to asynchronous work, wrap the thread pool with **`DelegatingSecurityContextAsyncTaskExecutor`** or **`DelegatingSecurityContextExecutorService`**, or explicitly pass only the necessary user identifier (`Long userId`) as an immutable parameter.

```java
// ❌ Vulnerable code: Spring authentication configuration and async/password comparison anti-patterns combined
@Configuration
@EnableWebSecurity
@EnableMethodSecurity
public class VulnerableSecurityConfig {

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(auth -> auth
            // [Flaw 1] A broad wildcard (/api/**) is opened with permitAll() first, so the /api/admin/** rule below is ignored!
            .requestMatchers("/api/**").permitAll()
            .requestMatchers("/api/admin/**").hasRole("ADMIN")
            .anyRequest().authenticated()
        );
        return http.build();
    }
}

@Service
public class VulnerableAuthService {

    // [Flaw 2] Without using PasswordEncoder, comparing hash strings directly with String.equals() in non-constant time
    public boolean verifyApiKey(String inputSecret, String storedSecret) {
        return inputSecret.equals(storedSecret);
    }

    // [Flaw 3] With the default ThreadLocal strategy, SecurityContext is not propagated to @Async threads
    @Async
    public void writeAuditLogAsync(String action) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        // auth becomes null, causing missing audit logs or a NullPointerException!
        String username = (auth != null) ? auth.getName() : "ANONYMOUS";
        auditRepository.save(new AuditLog(username, action));
    }
}
```

```java
// ✅ Safe code: specific paths matched first, constant-time comparison, safe async context propagation
@Configuration
@EnableWebSecurity
@EnableMethodSecurity
public class SafeSecurityConfig {

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(auth -> auth
            // [Defense 1] Explicitly allow only narrow, specific public endpoints, and declare the admin path first
            .requestMatchers("/api/public/health", "/api/auth/login").permitAll()
            .requestMatchers("/api/admin/**").hasRole("ADMIN") // Grant "ROLE_ADMIN" consistently in DB/token
            .anyRequest().authenticated()
        );
        return http.build();
    }

    // [Defense 3-A] Executor configuration that safely copies and cleans up SecurityContext to child threads during async execution
    @Bean
    public DelegatingSecurityContextAsyncTaskExecutor taskExecutor(ThreadPoolTaskExecutor delegate) {
        return new DelegatingSecurityContextAsyncTaskExecutor(delegate);
    }
}

@Service
@RequiredArgsConstructor
public class SafeAuthService {

    private final PasswordEncoder passwordEncoder;

    // [Defense 2-A] Passwords must always be delegated to PasswordEncoder.matches()
    public boolean verifyPassword(String rawPassword, String encodedPassword) {
        return passwordEncoder.matches(rawPassword, encodedPassword);
    }

    // [Defense 2-B] Constant-time comparison via MessageDigest.isEqual() when comparing fixed tokens/signatures
    public boolean verifyApiKey(String inputSecret, String storedSecret) {
        byte[] inputBytes = inputSecret.getBytes(StandardCharsets.UTF_8);
        byte[] storedBytes = storedSecret.getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(inputBytes, storedBytes);
    }

    // [Defense 3-B] Or pass the identifier extracted in the controller/caller thread before calling the async method as an explicit argument
    @Async
    public void writeAuditLogAsync(Long actorUserId, String action) {
        auditRepository.save(new AuditLog(actorUserId, action));
    }
}
```

### Checkpoints
- Are the strings granted when creating `GrantedAuthority` (`ROLE_ADMIN` vs `ADMIN`) and the verification functions in `@PreAuthorize` (`hasRole` vs `hasAuthority`) consistently paired across the whole project?
- In the `authorizeHttpRequests` block of `SecurityFilterChain`, do the matchers declared with `permitAll()` not overwrite protected paths below them, and is `anyRequest().authenticated()` positioned at the end of the chain?
- Is there anywhere that uses manual string comparison (`equals`) other than `PasswordEncoder.matches()` for password verification, or omits `MessageDigest.isEqual()` when comparing API secrets?
- When referencing `SecurityContextHolder` directly inside `@Async`, `CompletableFuture`, or custom thread pools, is `DelegatingSecurityContextExecutor` applied?
- **References**: [Spring Security Reference — Authorize HttpServletRequests](https://docs.spring.io/spring-security/reference/servlet/authorization/authorize-http-requests.html), [Spring Security Reference — Method Security](https://docs.spring.io/spring-security/reference/servlet/authorization/method-security.html), [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)

---

## 2. Java/Spring Authorization Code Review Patterns

**💡 One-line analogy**: It's like a design where **passing only the guard post at the apartment complex main gate (URL filter) hands you a key to the front door of any building or unit (`@PathVariable Long id`) without checking the homeowner's ID**, while a guard is posted at the main gate but no control device is placed at the underground parking elevator (other controllers/internal call paths).

### 2.1 Authorization Responsibility Mismatch Between the Controller Layer and the Service Layer
A structural gap often seen in white-box reviews is **leaving permission checks in one specific web controller only, with no authorization device at all in the `Service` layer that holds the core business logic**.
- At first, only `AdminOrderController` may call `OrderService.cancelOrder(orderId)`, but as the service grows, a general-user `UserOrderController`, a GraphQL resolver, or a batch/webhook handler ends up calling the same `OrderService.cancelOrder(orderId)`.
- If `@PreAuthorize("hasRole('ADMIN')")` was attached only to the controller, the business logic runs without verification through the newly connected entry point. Conversely, if `@PreAuthorize` is attached only to the service method and configured out of sync with the URL matcher (`authorizeHttpRequests`) settings, requests that should be blocked at the filter layer unnecessarily enter the controller parsing/binding layer, or the exception-handling flow loses consistency. Therefore, it is safer to **align both the macro-level access control at the URL filter layer (first line of defense in depth) and the fine-grained permission checks in domain/service methods (second line of defense in depth)**.

### 2.2 Missing Ownership Checks When Fetching by `@PathVariable` (BOLA / IDOR-Causing Pattern)
When reading source code, if you see `@PathVariable Long id` (or `UUID id`) in a controller or service method signature, you need to trace to the end **how that `id` is combined with the identifier of the currently logged-in user (`@AuthenticationPrincipal`) when it enters the repository query**.
- If you only call `orderRepository.findById(orderId)` to fetch the entity and then immediately convert it to a DTO and return it, or modify/delete it, that is a 100% BOLA (IDOR) vulnerability.
- Safe code takes one of these patterns: **① binding the owner ID into the query condition itself to fetch (`findByIdAndUserId(orderId, currentUser.getId())`)**, **② calling the domain entity's ownership validation method (`order.validateOwnership(currentUser.getId())`) immediately after fetching**, or **③ explicitly specifying Spring Security's `@PostAuthorize("returnObject.ownerId == authentication.principal.id")`**.

```java
// ❌ Vulnerable code: Fetching by @PathVariable ID alone without ownership checks, and controller-service authorization mismatch
@RestController
@RequestMapping("/api/orders")
@RequiredArgsConstructor
public class VulnerableOrderController {

    private final OrderService orderService;

    // [Flaw 1] Fetches a single record by ID alone without even receiving who the currently logged-in user is (@AuthenticationPrincipal) (BOLA)
    @GetMapping("/{orderId}")
    public OrderResponse getOrder(@PathVariable Long orderId) {
        return orderService.getOrderById(orderId);
    }

    // [Flaw 2] Calls the service's public delete method with role/ownership validation annotations missing from the URL or method
    @DeleteMapping("/{orderId}")
    public void cancelOrder(@PathVariable Long orderId) {
        orderService.forceCancelOrder(orderId);
    }
}

@Service
@RequiredArgsConstructor
public class OrderService {

    private final OrderRepository orderRepository;

    public OrderResponse getOrderById(Long orderId) {
        // Fetches the record from DB by orderId alone and returns it as-is (allows viewing someone else's order)
        Order order = orderRepository.findById(orderId)
                .orElseThrow(() -> new EntityNotFoundException("Order not found."));
        return OrderResponse.from(order);
    }

    // Assumes AdminController will call it, so @PreAuthorize is omitted on the Service method
    @Transactional
    public void forceCancelOrder(Long orderId) {
        orderRepository.deleteById(orderId);
    }
}
```

```java
// ✅ Safe code: Query-level ownership condition combined + service-layer method security defense in depth
@RestController
@RequestMapping("/api/orders")
@RequiredArgsConstructor
public class SafeOrderController {

    private final SafeOrderService orderService;

    @GetMapping("/{orderId}")
    @PreAuthorize("isAuthenticated()")
    public OrderResponse getOrder(
            @PathVariable Long orderId,
            @AuthenticationPrincipal CustomUserDetails currentUser) {
        // [Defense 1] Explicitly pass the user ID taken from the authentication principal (SecurityContext) to the service layer
        return orderService.getMyOrder(orderId, currentUser.getUserId());
    }

    @DeleteMapping("/admin/{orderId}")
    @PreAuthorize("hasRole('ADMIN')")
    public void adminCancelOrder(@PathVariable Long orderId) {
        orderService.forceCancelOrderByAdmin(orderId);
    }
}

@Service
@RequiredArgsConstructor
public class SafeOrderService {

    private final OrderRepository orderRepository;

    @Transactional(readOnly = true)
    public OrderResponse getMyOrder(Long orderId, Long currentUserId) {
        // [Defense 2] Block access to other people's objects at the source with a WHERE id = :orderId AND user_id = :currentUserId query
        Order order = orderRepository.findByIdAndUserId(orderId, currentUserId)
                .orElseThrow(() -> new AccessDeniedException("No permission to view this order, or the order does not exist."));
        return OrderResponse.from(order);
    }

    // [Defense 3] Even if called incorrectly from another controller or entry point, the service layer itself enforces ROLE_ADMIN
    @Transactional
    @PreAuthorize("hasRole('ADMIN')")
    public void forceCancelOrderByAdmin(Long orderId) {
        orderRepository.deleteById(orderId);
    }
}
```

### Checkpoints
- In every endpoint that takes a resource identifier (`id`, `uuid`) via `@PathVariable` or `@RequestParam`, does **logic that compares ownership against the ID of the currently authenticated user (`@AuthenticationPrincipal`)** exist instead of a standalone `findById(id)` call?
- When the same `Service` method is shared by multiple `Controller`s (for general users, for admins, for partners), is **`@PreAuthorize` or a domain permission check also declared as a defensive line on the service-layer method itself**?
- Is there a blind spot caused by path-matching mismatch (e.g., trailing slash, path variable regex differences) between URL-pattern-based security (`SecurityFilterChain`) and annotation-based method security (`@EnableMethodSecurity`)?
- **References**: [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html), [OWASP API Security Top 10 2023 — API1 Broken Object Level Authorization](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/), [Spring Security Reference — Method Security](https://docs.spring.io/spring-security/reference/servlet/authorization/method-security.html)

---

## 3. Node.js (Express/NestJS) Authentication and Authorization Code Review Patterns

**💡 One-line analogy**: It's like **a guard taking at face value the words "inspection method: no stamp check (`alg: none`)" written on a forged ID and letting the person through**, or **letting someone pass the building door (route handler) first and only setting up the ID inspection desk (authentication middleware) at the exit**.

### 3.1 Unpinned `algorithms` and Allowed `none` Algorithm During JWT Verification (Algorithm Confusion)
When reviewing the `jsonwebtoken` or `express-jwt` configuration code in the Node.js ecosystem, the first thing to find is **whether the third argument of `jwt.verify(token, secretOrPublicKey, options)` — the `options.algorithms` array — is explicitly pinned**.
- Historically, when multiple JWT library implementations did not restrict the `alg` field of the token header with validation options, two fatal design flaws have repeatedly appeared:
  1. **Accepting `alg: "none"`**: A configuration error that accepts tokens with no signature at all as valid.
  2. **Algorithm confusion (e.g., `RS256` → `HS256`)**: The server intends asymmetric-key (`RS256`) verification and passes the public key (`publicKey`) as the second argument, but if the `algorithms` option is not pinned, when an attacker sends a token with the header changed to a symmetric-key algorithm (`HS256`), the library **verifies the signature using the server's public key string as a symmetric key (HMAC secret)** — a structural vulnerability class.
- Therefore, during code review you must check whether the `jwt.verify` or `expressjwt` call site has **a single-algorithm allowlist intended by the server pinned in, like `algorithms: ['RS256']` (or `['HS256']`)**.

### 3.2 Express Middleware Registration Order Errors and Missing NestJS Guards
Express **executes the pipeline from top to bottom in exactly the order `app.use()` and route handlers are declared in the code**.
- **Patterns to suspect during review**: Code that declares `app.get('/api/admin/users', ...)` or `app.use('/api', apiRouter)` first, then registers `app.use(authenticateMiddleware)` on the line below. In this case, the preceding route handler sends the response (`res.json(...)`) and ends the request, so the auth middleware behind it never runs at all.
- In NestJS environments, because of the approach of attaching `@UseGuards(JwtAuthGuard, RolesGuard)` one by one to controllers or methods, **it is common to forget `@UseGuards` when creating a new controller, or to write the order backwards so that `RolesGuard` runs before `JwtAuthGuard` (`@UseGuards(RolesGuard, JwtAuthGuard)`)**. If `RolesGuard` runs first, `request.user` has not been populated yet, so the authorization check always fails or can be bypassed with a wrong default.

### 3.3 Misconfigured Passport Strategies and `express-jwt` Options
When reading the callback code of a custom Passport.js `Strategy` (e.g., `LocalStrategy`, `JwtStrategy`), you need to check **whether `return done(null, false)` is called exactly in the authentication-failure branch**.
- If a developer accidentally passes `done(null, {})` (an empty object is a Truthy value in JavaScript!) without an error object in the branch where the user is not found or the account is deleted, or forgets the `return` statement so that the normal `done(null, user)` code below runs consecutively, authentication passes right through.

### 3.4 Authorization Logic Bypass via Prototype Pollution
In Node.js code that uses JavaScript's characteristic dynamic object model, you should watch for **the pattern of passing user-input JSON as-is to a recursive deep-merge function or an unsafe clone utility**.
- If the recursive merge function does not filter the `__proto__`, `constructor`, `prototype` keys, properties like `{"__proto__": {"isAdmin": true}}` included in the input object can pollute `Object.prototype` inside the application process.
- Later, when authorization check code reads a property not explicitly defined on that object, like `if (user.isAdmin)`, it walks up the prototype chain and references the polluted `true` value, risking neutralization of the authorization check.

```typescript
// ❌ Vulnerable code: Node.js (Express) authentication, authorization, and object merge anti-patterns
import express from 'express';
import jwt from 'jsonwebtoken';

const app = express();
app.use(express.json());

// [Flaw 1] No __proto__ / constructor key validation during recursive merge, exposing it to Prototype Pollution
function unsafeMerge(target: any, source: any) {
  for (const key of Object.keys(source)) {
    if (typeof source[key] === 'object' && source[key] !== null) {
      if (!target[key]) target[key] = {};
      unsafeMerge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

// [Flaw 2] Route handlers declared before the auth middleware (app.use(authMiddleware)), allowing unauthenticated access!
app.post('/api/settings', (req, res) => {
  const userConfig: Record<string, any> = {};
  unsafeMerge(userConfig, req.body);

  // Even if userConfig itself has no isAdmin, there is a risk the condition passes if Object.prototype is polluted
  if (userConfig.isAdmin) {
    return res.json({ status: 'Admin settings updated' });
  }
  return res.json({ status: 'User settings updated' });
});

app.use((req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1] ?? '';
  try {
    // [Flaw 3] No algorithms allowlist specified (depends on the alg value in the token header)
    const decoded = jwt.verify(token, process.env.JWT_PUBLIC_KEY!);
    (req as any).user = decoded;
    next();
  } catch (err) {
    res.status(401).json({ error: 'Unauthorized' });
  }
});
```

```typescript
// ✅ Safe code: middleware placed first, JWT algorithms explicitly pinned, prototype pollution prevented
import express, { Request, Response, NextFunction } from 'express';
import jwt from 'jsonwebtoken';

const app = express();
app.use(express.json());

const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

// [Defense 1] Block prototype pollution keys and safe merging based on Object.hasOwn (using a schema parser like Zod is also recommended)
function safeMerge(target: Record<string, unknown>, source: Record<string, unknown>) {
  for (const key of Object.keys(source)) {
    if (DANGEROUS_KEYS.has(key)) {
      continue; // Ignore dangerous keys immediately
    }
    const val = source[key];
    if (typeof val === 'object' && val !== null && !Array.isArray(val)) {
      if (!Object.hasOwn(target, key) || typeof target[key] !== 'object') {
        target[key] = Object.create(null);
      }
      safeMerge(target[key] as Record<string, unknown>, val as Record<string, unknown>);
    } else {
      target[key] = val;
    }
  }
  return target;
}

// [Defense 2 & 3] Register the auth middleware before the routes it protects, and explicitly pin the algorithms array
function requireAuth(req: Request, res: Response, next: NextFunction) {
  const authHeader = req.headers.authorization;
  if (!authHeader?.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Missing Bearer token' });
  }
  const token = authHeader.slice(7);
  try {
    // Pin to allow only public-key-based RS256 (blocks HS256 downgrade and the none algorithm at the source)
    const payload = jwt.verify(token, process.env.JWT_PUBLIC_KEY!, {
      algorithms: ['RS256'],
      issuer: 'https://auth.example.com',
    });
    (req as any).user = payload;
    return next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

app.use('/api', requireAuth);

app.post('/api/settings', (req, res) => {
  const user = (req as any).user;
  const userConfig = safeMerge(Object.create(null), req.body);

  // Authorization decisions must be made only from the signature-verified token payload (or DB lookup results), not from the user-input merge object!
  if (user?.role === 'ADMIN') {
    return res.json({ status: 'Admin settings updated', config: userConfig });
  }
  return res.json({ status: 'User settings updated', config: userConfig });
});
```

### Checkpoints
- When calling `jwt.verify()` or `expressjwt()`, is the **allowed-algorithms array explicitly specified as a hardcoded allowlist** like `algorithms: ['RS256']`, and does it not include `'none'`?
- In Express's `app.use()` / Router mount order, do **the authentication and authorization middleware come before all protected routes**? (Or in NestJS, is the default locked with the `APP_GUARD` global guard and only public routes excepted with the `@Public()` decorator?)
- In the Passport Strategy's verification callback, is `return done(null, false)` called without omission in every failure case, and are Truthy values like an empty object (`{}`) not passed by accident?
- When merging or copying user-input objects, are the `__proto__`, `constructor`, `prototype` keys blocked, or does the input go through an explicit schema validator like Zod, Joi, or class-validator?
- **References**: [RFC 8725 — JSON Web Token Best Current Practices](https://datatracker.ietf.org/doc/html/rfc8725), [OWASP JSON Web Token (JWT) Cheat Sheet for Java](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html), [OWASP NodeJS Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Nodejs_Security_Cheat_Sheet.html), [OWASP Prototype Pollution Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Prototype_Pollution_Prevention_Cheat_Sheet.html)

---

## 4. Input Validation White-Box Review Common Patterns

**💡 One-line analogy**: It's like an airport security checkpoint that **trusts only the 'self-declared no-anomaly baggage form (client-side validation)' that the passenger wrote at home and skips the X-ray screening (server-side re-validation)**, or a sloppy checkpoint that lets you through if you just erase the words on the prohibited items list.

### 4.1 Relying Only on Client-Side Validation and Missing Server-Side Re-Validation
Frontend (React, Vue, mobile app) form validation has **clear value as a user experience (UX) aid that helps users quickly notice typos and as a means to reduce unnecessary network traffic**. But since attackers can call the API directly with an HTTP client without going through the browser UI, **client-side validation cannot be a security boundary.**
- During code review, if regex, length, and type restrictions exist only in the frontend repository and the backend controller DTO is missing `@Valid` (Spring Jakarta Bean Validation) or `ValidationPipe` / Zod schema (Node.js), you should avoid the extreme of "server-side validation alone is enough" while also correcting toward the principle that **"the final decision-making power as a security control must lie in server-side schema validation"**.

### 4.2 Blacklist-Based Validation vs Allowlist-Based Validation
If you see **blacklist filtering** in code that picks out and blocks or erases only a few specific attack strings or special characters, like `input.replaceAll("(?i)<script>|select|union|--", "")`, classify it immediately as a danger signal.
- Blacklists are easily neutralized in the face of unpredicted variants like case variations, nested strings (`selselectect`), comment insertion, and encoding bypass.
- On the other hand, inputs where the set of allowed values is fixed — like sort column names (`sortBy`), status codes (`status`), file extensions — should be passed only through **strict allowlist comparison like an `enum` type or `Set.of("createdAt", "price")`**.

### 4.3 Raw Query String Concatenation in ORM Environments (JPA, TypeORM, Sequelize)
The belief that "our project uses an ORM like JPA (or TypeORM, Sequelize), so we are completely safe from SQL Injection" is the notion that breaks most often in white-box assessment. **The moment developers write string concatenation (`+`) or template literals (`` `${...}` ``) as-is into the ORM's Raw/Native Query feature when writing complex statistical queries or dynamic conditions, the ORM's protective shield disappears.**
- **Spring Data JPA**: `@Query(value = "...", nativeQuery = true)` supports positional (`?1`) or name-based (`:param`) binding and can be used safely, but if you concatenate strings directly like `EntityManager.createNativeQuery("SELECT * FROM users WHERE name = '" + name + "'")`, SQL Injection occurs immediately.
- **TypeORM / Sequelize (Node.js)**: Find patterns that insert variables directly inside backticks (template literals), like `dataSource.query(\`SELECT * FROM orders WHERE code = '\${code}'\`)` or `sequelize.query(\`... \${input}\`)`, and fix them to always separate into parameter binding arrays/objects (`parameters`, `replacements`, `bind`).

```java
// ❌ Vulnerable code (Java / JPA): Blacklist substitution followed by EntityManager Native Query string concatenation
@Repository
@RequiredArgsConstructor
public class VulnerableUserCustomRepository {

    private final EntityManager em;

    public List<User> searchUsers(String keyword, String sortColumn) {
        // [Flaw 1] Attempts to block SQL keywords with a sloppy blacklist substitution
        String filteredKeyword = keyword.replace("'", "").replace("--", "");

        // [Flaw 2] Native SQL assembled with string concatenation (+) -> SQL Injection vulnerability!
        String sql = "SELECT * FROM users WHERE username LIKE '%" + filteredKeyword + "%' ORDER BY " + sortColumn;
        return em.createNativeQuery(sql, User.class).getResultList();
    }
}
```

```java
// ✅ Safe code (Java / JPA): Parameter binding (:keyword) + ORDER BY column allowlist validation
@Repository
@RequiredArgsConstructor
public class SafeUserCustomRepository {

    private final EntityManager em;
    // Identifiers for ORDER BY where binding variables cannot be used must be mapped only through a strict allowlist!
    private static final Set<String> ALLOWED_SORT_COLUMNS = Set.of("id", "username", "created_at");

    public List<User> searchUsers(String keyword, String sortColumn) {
        if (!ALLOWED_SORT_COLUMNS.contains(sortColumn)) {
            throw new IllegalArgumentException("Not an allowed sort column: " + sortColumn);
        }

        String sql = "SELECT * FROM users WHERE username LIKE :keyword ORDER BY " + sortColumn + " DESC";
        return em.createNativeQuery(sql, User.class)
                .setParameter("keyword", "%" + keyword + "%")
                .getResultList();
    }
}
```

```typescript
// ❌ Vulnerable code (TypeScript / TypeORM & Sequelize): Raw Query direct insertion via template literals (${})
export async function findInvoicesVulnerable(dataSource: DataSource, sequelize: Sequelize, status: string) {
  // [TypeORM flaw] User input variable interpolated directly inside a backtick string
  const rows1 = await dataSource.query(`SELECT * FROM invoices WHERE status = '${status}'`);

  // [Sequelize flaw] Query executed with string concatenation without replacements
  const rows2 = await sequelize.query(`SELECT * FROM invoices WHERE status = '${status}'`);
  return { rows1, rows2 };
}

// ✅ Safe code (TypeScript / TypeORM & Sequelize): Positional/name-based parameter binding used
import { QueryTypes } from 'sequelize';

export async function findInvoicesSafe(dataSource: DataSource, sequelize: Sequelize, status: string) {
  // [TypeORM defense] Pass the driver placeholder ($1 or ?) and the parameter array separately
  const rows1 = await dataSource.query(
    'SELECT * FROM invoices WHERE status = $1',
    [status]
  );

  // [Sequelize defense] Specify the replacements object (:status) and QueryTypes.SELECT
  const rows2 = await sequelize.query(
    'SELECT * FROM invoices WHERE status = :status',
    {
      replacements: { status },
      type: QueryTypes.SELECT,
    }
  );
  return { rows1, rows2 };
}
```

### Checkpoints
- Separate from the frontend's input validation logic, is **server-side schema/DTO validation (`@Valid`, `ValidationPipe`, `Zod`) enforced** at every backend API entry point?
- Have you switched filtering code that relies on special-character substitution or forbidden-word lists (blacklists) to **allowed-format/allowed-value list (allowlist/enum) validation**?
- Are there no places where string concatenation (`+`) or template literals (`` `${...}` ``) are used in `createNativeQuery`, `.query(`, `sequelize.query(` calls in the codebase?
- For SQL identifiers where parameter binding is impossible (table names, `ORDER BY` column names, `ASC`/`DESC`), are they mapped and used from the server's `Set`/`Map`/`Enum` allowlist instead of concatenating user input directly?
- **References**: [OWASP Input Validation Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html), [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)

---

## 5. Writing Custom Semgrep Rules in Practice — Automating Review Patterns as Code

**💡 One-line analogy**: It's like **registering the design-flaw checklist that a veteran drawing inspector used to find only by eye as an 'automatic spec-checking macro (Semgrep YAML rule)' in the CAD program, so that every time someone draws a new room (API endpoint), a warning light turns on immediately if a lock is missing**.

Even if you find and fix the patterns above through manual white-box reviews, the same omissions tend to repeat when new controllers or APIs are added in the next sprint. Unlike regular expressions (grep), **Semgrep** understands the semantic structure of per-language abstract syntax trees (AST) while still letting you write static analysis (SAST) rules quickly with just code-snippet patterns (`...`, `$METAVAR`), without a complex build environment.

### 5.1 Writing Practical Custom Rules (`custom-auth-rules.yaml`)
Here are examples of two of the core anti-patterns covered in Sections 1–3 — **① a rule detecting missing authorization annotations on Spring MVC controller handler methods** and **② a rule detecting unpinned algorithms and `'none'` acceptance in Node.js `jsonwebtoken`'s `jwt.verify()`** — written as actually working Semgrep schemas.

```yaml
rules:
  # ------------------------------------------------------------------------
  # Rule 1: Detect the pattern where method security annotations are missing on Spring MVC mapping methods
  # ------------------------------------------------------------------------
  - id: spring-controller-missing-method-security
    languages:
      - java
    severity: WARNING
    message: >-
      The Spring MVC endpoint method ($METHOD) is missing the @PreAuthorize, @Secured, or @PostAuthorize
      authorization annotation. Declare a method-level authorization policy instead of relying only on URL filters,
      or, if it is an intended public API, declare the project's standard public annotation.
    metadata:
      category: security
      subcategory:
        - audit
      cwe: "CWE-862: Missing Authorization"
      owasp:
        - "A01:2021 - Broken Access Control"
        - "API5:2023 - Broken Function Level Authorization"
      confidence: MEDIUM
    patterns:
      # 1) Match public methods with controller mapping annotations
      - pattern: |
          @$MAPPING(...)
          public $RET $METHOD(...) {
            ...
          }
      # 2) Limit to cases where the $MAPPING metavariable is a Spring Web request mapping annotation
      - metavariable-regex:
          metavariable: $MAPPING
          regex: ^(RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping)$
      # 3) Remove false positives: exclude cases where the method already has an authorization annotation
      - pattern-not: |
          @PreAuthorize(...)
          public $RET $METHOD(...) {
            ...
          }
      - pattern-not: |
          @PostAuthorize(...)
          public $RET $METHOD(...) {
            ...
          }
      - pattern-not: |
          @Secured(...)
          public $RET $METHOD(...) {
            ...
          }
      - pattern-not: |
          @RolesAllowed(...)
          public $RET $METHOD(...) {
            ...
          }
      # 4) Remove false positives: example of excluding explicitly allowed method name patterns like health checks or logins
      - pattern-not: |
          @$MAPPING(...)
          public $RET healthCheck(...) {
            ...
          }

  # ------------------------------------------------------------------------
  # Rule 2: Detect a missing algorithms option or use of the 'none' algorithm in Node.js jwt.verify calls
  # ------------------------------------------------------------------------
  - id: nodejs-jwt-verify-unpinned-or-none-algorithm
    languages:
      - javascript
      - typescript
    severity: ERROR
    message: >-
      The jwt.verify() call does not explicitly pin the allowed signing algorithms
      (algorithms: ['RS256'], etc.), or includes the 'none' algorithm. Specify a safe
      algorithm allowlist to prevent algorithm confusion and signature bypass.
    metadata:
      category: security
      subcategory:
        - vuln
      cwe: "CWE-347: Improper Verification of Cryptographic Signature"
      owasp:
        - "A02:2021 - Cryptographic Failures"
      confidence: HIGH
    pattern-either:
      # Case A: Synchronous call passing only 2 arguments (token, secretOrKey) without the third options argument
      - pattern: $JWT.verify($TOKEN, $SECRET)
      # Case B: Asynchronous call passing only the callback function as the third argument without an options object
      - pattern: |
          $JWT.verify($TOKEN, $SECRET, function(...) {
            ...
          })
      - pattern: |
          $JWT.verify($TOKEN, $SECRET, (...) => ...)
      # Case C: Options object passed but the algorithms property is entirely missing
      - patterns:
          - pattern: |
              $JWT.verify($TOKEN, $SECRET, { ... }, ...)
          - pattern-not: |
              $JWT.verify($TOKEN, $SECRET, { ..., algorithms: [...], ... }, ...)
      # Case D: 'none' (case-insensitive) explicitly specified in the algorithms array or algorithm property
      - patterns:
          - pattern-either:
              - pattern: |
                  $JWT.verify($TOKEN, $SECRET, { ..., algorithms: [..., $ALG, ...], ... }, ...)
              - pattern: |
                  $JWT.verify($TOKEN, $SECRET, { ..., algorithm: $ALG, ... }, ...)
          - metavariable-regex:
              metavariable: $ALG
              regex: "^['\"](?i:none)['\"]$"
```

### 5.2 How to Run Semgrep and CI/CD Integration Commands
After saving the rule file you wrote (`custom-auth-rules.yaml`) in the project root or a security rules directory, you can immediately scan the entire local codebase with the commands below.

```bash
# 1. Scan the entire current directory (.) with the custom rule file
semgrep --config custom-auth-rules.yaml .

# 2. Return exit code 1 when a matching vulnerable pattern is found, failing the CI pipeline (GitHub Actions, etc.)
semgrep scan --config custom-auth-rules.yaml --error .

# 3. Output results in SARIF format to integrate with the GitHub Security tab (Code Scanning) or a dashboard
semgrep scan --config custom-auth-rules.yaml --sarif --output semgrep-results.sarif .
```

### 5.3 Two Key Techniques for Reducing False Positives: `pattern-not` and `metavariable-regex`
For static analysis rules not to be ignored by the development team, you must tune them so that **"they catch exactly the truly dangerous code and quietly let normal exception code pass (minimizing false positives)"**.

1. **Safe-pattern exclusion using `pattern-not`**:
   - In the `Rule 1` above (`spring-controller-missing-method-security`), if you had written only `pattern: @$MAPPING(...) public $RET $METHOD(...) { ... }`, warnings would have poured out for **every** controller method in the project.
   - Adding `pattern-not` to subtract the methods with `@PreAuthorize(...)`, `@Secured(...)`, `@RolesAllowed(...)` as a set difference **filters exactly the methods that forgot the annotation**.
   - By the same principle, in Case C of `Rule 2`, among all `jwt.verify` calls (`pattern`) that take a `{ ... }` options object, excluding the calls (`pattern-not`) where the `algorithms: [...]` key exists normally catches the subtle mistake of writing only `issuer` or `maxAge` and forgetting `algorithms`.
2. **Precise metavariable filtering using `metavariable-regex`**:
   - Semgrep's metavariables (`$MAPPING`, `$ALG`, `$METHOD`) match any identifier or literal by default.
   - Combining `metavariable-regex` with them lets you **compress the rule so that it works only when `$MAPPING` matches the `^(RequestMapping|GetMapping|...)$` regex**, instead of copying and pasting the `@GetMapping`, `@PostMapping`, `@PutMapping` blocks six times with `pattern-either`.
   - Also, excluding targets that are normal without authorization annotations — like public API controllers (`Public*Controller`) or health-check methods (`health*`, `ping*`) — with a `pattern-not` + `metavariable-regex` combination can dramatically lower the practical false-positive rate.

### Checkpoints
- Instead of ending the vulnerability patterns found in manual code review as one-off patches, have you **codified them as Semgrep custom rules (`.semgrep/rules.yaml`) to prevent recurrence**?
- Have you used `pattern-not` and `metavariable-regex` to **sufficiently remove false positives** for the project's own normal exceptions (public endpoints, common wrapper utilities, etc.)?
- Have you integrated the rules you wrote into the CI workflow at the PR stage (`semgrep scan --config ... --error`) so that they automatically give feedback before vulnerable patterns are merged into the main branch?
- **References**: [Semgrep Rule Syntax Documentation](https://semgrep.dev/docs/writing-rules/rule-syntax), [Semgrep Pattern Syntax Reference](https://semgrep.dev/docs/writing-rules/pattern-syntax), [OWASP Source Code Analysis Tools](https://owasp.org/www-community/Source_Code_Analysis_Tools)

---

## Wrap-up

White-box code review is a process of **comparing whether the framework configuration and data flow written in the code match the developer's original security intent**, instead of throwing attack payloads at it.
1. In **Java/Spring environments**, prioritize checking the `hasRole`/`hasAuthority` prefix rules, `permitAll()` matching order, `SecurityContext` propagation in async threads, and whether ownership is combined into `@PathVariable` fetch queries.
2. In **Node.js environments**, carefully verify the `algorithms` allowlist pinning in `jwt.verify`, the execution order of Express middleware and NestJS guards, and the possibility of prototype pollution during object merging.
3. For **common input validation and static analysis**, enforce server-side schema validation and ORM parameter binding separately from client validation, and **turn the recurring review checklist into Semgrep custom rules (`pattern-not`, `metavariable-regex`) and embed them as continuous guardrails in the CI/CD pipeline.**
