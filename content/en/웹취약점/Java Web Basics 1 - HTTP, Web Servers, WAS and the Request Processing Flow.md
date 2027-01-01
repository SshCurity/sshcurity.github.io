---
title: "Java Web Basics 1 — HTTP, Web Servers, WAS, and the Request Processing Flow"
description: "Explains the flow in which a browser request passes through DNS, TLS, a proxy, a WAS, Servlets, Controllers, and a DB, and the risk of parsing mismatches between layers."
tags:
  - Java
  - HTTP
  - WAS
  - Web Basics
  - Secure Coding
---

> [!summary] ⏱️ 5-Second Key Summary
> - **One-line analogy**: Pressing the login button in a browser is like writing an **order slip (HTTP request)**, passing it through the **front desk (reverse proxy / web server)** to the **kitchen manager (WAS / Servlet Container)** and the **cooks (Controller / Service / DAO)**, and getting the finished dish back.
> - **Core principle**: The button does not directly run the server's Java code; instead, the request is interpreted and passed along in the order **`browser (creates the HTTP request)` → `network (DNS, TCP, TLS)` → `proxy / web server` → `WAS (Filter, Servlet)` → `application (Controller, Service, DAO)` → `DB`**.
> - **Core security point**: When the proxy, WAS, and framework **interpret (parse) the same request (path, headers, parameters, encoding) differently (parsing mismatch)**, access-control bypasses and vulnerabilities appear, so every validation and authorization decision must be based on **the normalized value the application finally processes**.

To understand web vulnerabilities deeply, you must first know **at which stage the request is interpreted and what value it turns into**, before attack payloads. This post dissects the full round trip: what runs when you press the login button in a browser, how far the request travels, and in what order it comes back to the screen.

```mermaid
flowchart TD
    User["👤 User: clicks the login button"] --> Browser["🌐 Browser: creates a POST /login HTTP request"]
    Browser --> Net["🔒 Network stage: DNS lookup → TCP/QUIC connection → TLS handshake"]
    Net --> Proxy["🛡️ Web server / reverse proxy (Nginx, etc.)<br/>TLS termination · path routing · size limits"]
    Proxy --> WAS["⚙️ WAS / Servlet Container (Tomcat, etc.)<br/>Creates and maps HttpServletRequest / Response"]
    WAS --> Filter["🔍 Filter Chain: pre-processing for encoding, authentication, logging"]
    Filter --> Servlet["🎯 Servlet / DispatcherServlet"]
    Servlet --> App["💻 Controller → Service → DAO"]
    App --> DB[("🗄️ Database query and result return")]
    DB --> Resp["📦 HTTP response creation (Set-Cookie / HTML·JSON / 303 Redirect)"]
    Resp --> BrowserRender["🖥️ Browser: interprets the response and updates the screen"]
```

---

## Request Processing Layers at a Glance: Roles and Security Boundaries

| Stage / Layer | Core role | Main data handled | Representative security checkpoint |
|---|---|---|---|
| **Browser (Client)** | Creates HTTP messages via `<form>` submission or `fetch()`, renders responses | URL, input forms, DOM, Cookie | Client-side validation can be bypassed at any time (not a security boundary) |
| **Network (DNS, TCP, TLS)** | Domain→IP conversion, connection establishment, encryption of the transmission stage | IP packets, TLS records, SNI | TLS only prevents eavesdropping on the transmission stage; it does not replace server-side input validation |
| **Reverse proxy / web server** | Receives external requests, TLS termination, static file responses, forwarding to the internal WAS | Original URI, `Host`, `X-Forwarded-*` headers | Watch for path normalization (`/..;`) and header-trust setting mismatches between proxy and WAS |
| **WAS / Servlet Container** | Reads the socket, parses HTTP, runs the Filter chain and Servlets | `HttpServletRequest`, `HttpServletResponse`, `HttpSession` | Fix the character encoding (`UTF-8`) before reading the request body, reissue the session ID |
| **Application (MVC + DB)** | Input validation, business rules (authentication, authorization), SQL execution | DTO/VO, domain objects, SQL parameters | Parameter binding (`PreparedStatement`), per-object authorization checks |

---

## 1. First Look: What Happens When You Press the Login Button?

**💡 One-line analogy**: The login button on the screen is not a switch that directly turns on the kitchen's gas stove, but a **call bell that instructs the waiter (browser) to "take this order slip (`POST /login`) to the kitchen (server)"**.

The first thing to remember is that **the button does not directly run the server's Java code**. When you press the button, the browser moves first and creates an HTTP request, and the server receives that request and then runs the appropriate Java code.

For example, suppose there is a login screen like the following.

```html
<form action="/login" method="post">
  <input name="username" />
  <input name="password" type="password" />
  <button type="submit">Log in</button>
</form>
```

When the user enters an ID and password and presses the login button, things move in the following order from **step 1 to step 7**.

### Step 1: The browser handles the click
- **Ordinary `<form>` submission**: The example above uses a `type="submit"` button, so if the input values pass browser validation and JavaScript does not cancel the default submission, the browser uses the `<form>`'s `action="/login"` as the destination and `method="post"` as the request method. (The button itself does not decide the address and method.) In many cases, the whole page is replaced with the new HTML document received as the response.
- **JavaScript `fetch()` call**: If JavaScript is bound to the button, the click event first runs the function and sends the request with `fetch()`. It can receive only data such as JSON and then update only the necessary part of the screen. In both approaches, the starting point is the browser.

### Step 2: The browser creates the HTTP request
Simplified, the HTTP request the browser creates looks like this.

```http
POST /login HTTP/1.1
Host: example.com
Content-Type: application/x-www-form-urlencoded

username=alice&password=example
```

- **Start line**: `POST` is the request method, and `/login` is the destination path.
- **Headers**: Carry data formats or extra information such as `Host` and `Content-Type`.
- **Body**: Below the blank line goes the data the user entered. When HTTPS is used, this message is encrypted in transit.

### Step 3: The request arrives at the server's entrance
- The browser finds the server IP address corresponding to the domain name and establishes a connection.
- In real-world deployment configurations, requests often pass through a **web server or reverse proxy** such as Nginx first. This layer handles the HTTPS connection (TLS termination), request size limits, and routing to which internal server to send, then passes the request to the **WAS (Web Application Server: the server that runs Java web code)**.
- Depending on the configuration, the WAS may receive requests directly without a reverse proxy.

### Step 4: The WAS finds the Java code to run
- The **Servlet Container** inside the WAS determines the Servlet that corresponds to `/login` and the **Filter chain** to apply.
- When the Filters finish pre-processing such as encoding, authentication, and logging and call the next target, the Servlet runs. (If a Filter blocks the request or creates the response directly, it may never reach the Servlet.)
- The Container creates the `HttpServletRequest` object for reading the request contents and the `HttpServletResponse` object for writing the response, and passes them to the Java code.

```java
protected void doPost(HttpServletRequest request, HttpServletResponse response) {
    String username = request.getParameter("username");
    String password = request.getParameter("password");
    // Call the login logic from the next step
}
```

- **When using Spring MVC**: The Container first passes the request to a single entry-point Servlet called `DispatcherServlet`. `DispatcherServlet` looks at Spring's mapping information and continues on to running the `@Controller` method connected to `/login` (the Container does not pick the Spring Controller directly).

### Step 5: The application divides up the work
In the typical **MVC (Model, View, Controller: a structure that divides responsibility for data, screen, and request control)**, roles are separated as follows.

- **Controller**: Receives input and decides what work to do.
- **Service**: Runs business logic rules such as password verification and locked-account checks.
- **DAO (Data Access Object: the object responsible for database access)**: Runs SQL to look up the user.
- **Database (DB)**: Finds the stored user information and returns the result.

Calls go in the order `Controller → Service → DAO → database`, and query results return in reverse order `database → DAO → Service → Controller` through each method's `return` value or exceptions. Not every request goes all the way to the database, and if the Filter has post-processing, it runs before the response goes out.

### Step 6: The server creates the HTTP response
- **Session and cookie issuance**: The server can manage a **Session** (session: server-side state that keeps values across multiple requests), and usually passes the browser a **Cookie** (cookie: a small value the browser stores and sends back on requests that match its conditions) containing the Session ID. The Cookie does not contain the password or the entire session data. After a successful login, it is safe to **issue a new Session ID** to prevent Session Fixation.
- **Choosing the response format**:
  - **JSP style**: The Controller passes the result to a JSP, and the JSP responds with the completed HTML.
  - **API style**: The Controller responds with JSON data such as success status.
  - **Redirect style**: Right after login, the server may send a **redirect** (redirect: a response that instructs the browser to request a new address again). In this case, the browser sends a separate `GET` request to the new address, adding one more round trip.

```http
HTTP/1.1 200 OK
Content-Type: text/html; charset=UTF-8
Set-Cookie: JSESSIONID=newValue; HttpOnly; Secure

<html><body>Welcome, alice.</body></html>
```

### Step 7: The browser turns the response into a screen
- The response passes through the Filter's post-processing, the WAS, and the proxy to reach the browser.
- The browser first checks the status code and headers, and if it is HTML, interprets the document and draws the screen.
- If it is a JSON response, the JSON itself does not change the screen; the JavaScript that ran `fetch()` reads the JSON and reflects success messages or user information in the DOM.

---

## 2. From DNS to the Server: A Closer Look at the Network Stage

**💡 One-line analogy**: When you only know the shop name (`shop.example`), it is like finding the actual address (`203.0.113.10`) in the **phone book (DNS)**, traveling along the **road network (routers, gateways)**, establishing a **call connection (TCP/QUIC)** with the other party, and then turning on the **anti-eavesdropping cipher (TLS)**.

Earlier I briefly said "the browser sends a request to the server", but in reality you must first convert the domain name into an IP address, create an encrypted tunnel, and then send the HTTP request.

| Item | Example value (for documentation) | Meaning |
|---|---|---|
| Page the user pressed | `https://shop.example/login` | The address that receives the login request |
| DNS response | `203.0.113.10` | Example server IP address ([RFC 5737](https://www.rfc-editor.org/rfc/rfc5737) reserved range) |
| HTTPS port | `443` | Default port for encrypted web connections |
| Internal address the proxy forwards to | `10.0.2.15:8080` | Example internal WAS address not directly visible from outside |
| Servlet mapping | `/login` | The Java code that handles this path |
| Success response | `303 Location: /home` | Instruction telling the browser to GET the home screen after the POST |

*(Note: `shop.example` and `203.0.113.10` are documentation values reserved by the standard, so use a real host you manage or have permission for in practice commands.)*

### 1) The browser splits the URL
The browser splits and interprets `https://shop.example/login` as follows.
- **`https` (Scheme)**: Connects using the HTTPS communication method.
- **`shop.example` (Host)**: The domain name of the server to visit.
- **`443` (Port)**: Since the port is omitted in the URL, the HTTPS default port (`443`) is used.
- **`/login` (Path)**: The path of the resource to request inside the server.

Even if only a relative path such as `<form action="/login">` is written, the browser combines the current page's scheme, host, and port to compute the full destination. (If a **Service Worker** is registered in the browser, it may intercept and handle the request before it goes out to the network.)

### 2) DNS turns the domain into an IP address
**DNS (Domain Name System)** lookup checks the cache first instead of querying from the root server every time.

```mermaid
flowchart LR
    C1["① Browser DNS cache"] -->|"if missing"| C2["② OS DNS cache · hosts file"]
    C2 -->|"if missing"| R["③ Recursive DNS resolver<br/>(ISP, corporate, or public DNS)"]
    R -->|"sequential queries if no cache"| Tree["④ Root DNS → TLD DNS (.com) → authoritative DNS"]
    Tree --> Ans["⑤ A (IPv4) / AAAA (IPv6) record response"]
```

- **Stub resolver and recursive resolver**: If the result is not in the browser or OS cache, the OS's stub resolver asks the configured recursive DNS resolver (router, ISP, cloud DNS, etc.). (If the browser uses a secure DNS such as DoH directly, it may query through a different path than the OS.)
- **Hierarchical query**: If the recursive resolver also does not know the answer, it finds it in the order **root DNS** (guidance to the TLD) → **TLD DNS** (guidance to the authoritative DNS for `.com`, `.kr`, etc.) → **authoritative DNS** (holds the final record).
- **Records and TTL**: `A` gives IPv4 addresses and `AAAA` gives IPv6 addresses; `CNAME` points to an alias domain, which can cause additional lookups. If the response's **TTL (Time To Live)** is still valid or an existing server connection is reused, DNS lookup and connection establishment are skipped even if you press the button again.
- References: [RFC 1034 — DNS Concepts and Facilities](https://www.rfc-editor.org/rfc/rfc1034), [RFC 1035 — DNS Implementation and Record Types](https://www.rfc-editor.org/rfc/rfc1035)

### 3) My computer sends it to the first network device
- The operating system looks at the routing table and decides whether the destination is on the same local network or should be sent to the default gateway (router, etc.).
- It finds the next device's MAC address with **ARP** (IPv4) or **NDP** (IPv6) and delivers the packet over the LAN cable or Wi-Fi.
- Home routers commonly perform **NAT (Network Address Translation)** that converts private IPs into public IPs, and paths between internet providers are delivered to the destination IP through multiple intermediate routers based on **BGP (Border Gateway Protocol)** information. Each router looks at the **destination IP**, not the domain, to choose the next stage.

### 4) Establishing a TCP or QUIC connection
- **HTTP/1.1 and HTTP/2 (TCP-based)**: Run on top of TCP, which guarantees order and delivery, and new connections start with a **3-way handshake** (`SYN` → `SYN-ACK` → `ACK`).
- **HTTP/3 (QUIC-based)**: Uses **QUIC** over UDP instead of TCP, and QUIC integrates the TLS 1.3 handshake into the connection establishment process.
- **Connection reuse**: A connection made once is reused for multiple requests via Keep-Alive or multiplexing (HTTP/2, HTTP/3), so it is not "1 request = 1 TCP connection".

### 5) Verifying the server with TLS and creating encryption keys
In HTTPS, a **TLS handshake** proceeds before sending the HTTP message.
1. The browser sends its supported TLS versions, cipher suites, key share information, and the **SNI (Server Name Indication)** — the domain name it is trying to connect to.
2. The server sends the selected cipher conditions and its **server certificate**.
3. The browser verifies the certificate's domain match, validity period, and issuer (CA).
4. Both sides compute a symmetric encryption key and agree on a protocol such as `http/1.1` or `h2` via **ALPN (Application-Layer Protocol Negotiation)**.
5. After that, all HTTP headers and bodies are carried inside encrypted TLS records. *(However, TLS only protects the transmission stage; it does not prevent SQL Injection or authorization flaws in the server code.)*
- Reference: [RFC 8446 — TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446)

### 6) Passing through internet boundary devices to the actual application
In real production services, requests pass through multiple boundary devices.

```mermaid
flowchart LR
    B["Browser"] --> CDN["CDN<br/>(serves cached static responses)"]
    CDN --> WAF["WAF<br/>(blocks attack patterns)"]
    WAF --> LB["Load Balancer<br/>(distributes traffic)"]
    LB --> RP["Reverse Proxy<br/>(TLS termination, routing)"]
    RP --> WAS["WAS / Filter / Servlet / Controller"]
```

- If the CDN serves a cached response directly, the request never reaches the WAS.
- If TLS is terminated at the CDN or reverse proxy (TLS Termination), the HTTPS connection with the browser ends at that device, and a separate internal connection is made from the proxy to the internal WAS.

### 7) The response comes back and additional requests occur (PRG pattern)
After a successful login, the **POST / Redirect / GET (PRG)** pattern is commonly used to prevent duplicate `POST` submissions on refresh.

```http
# 1) Login form submission
POST /login HTTP/1.1
...
# 2) Server's redirect and session cookie issuance response
HTTP/1.1 303 See Other
Location: /home
Set-Cookie: JSESSIONID=xyz987; HttpOnly; Secure

# 3) Browser automatically sends a GET request to the new address
GET /home HTTP/1.1
Cookie: JSESSIONID=xyz987
```

After that, as the browser interprets the HTML of `/home` and finds CSS, JS, image, and font files, it sends additional requests for each, so even though the button was pressed once, dozens of lines of requests are recorded in the developer tools Network tab.

---

## 3. Hands-On Checks (PowerShell & Browser Developer Tools)

**💡 One-line analogy**: This is the stage where you trace the delivery route you learned only in theory with your own eyes, using **tracking commands (`Resolve-DnsName`, `curl -v`) and CCTV (the browser Network tab)**.

*(Be sure to perform this only on sites you own or have permission to test, and use a test account.)*

### 1) DNS, port, TLS, and HTTP round-trip command checks
```powershell
# 1. Check DNS A (IPv4) and AAAA (IPv6) records and TTL
Resolve-DnsName example.com
Resolve-DnsName example.com -Type AAAA

# 2. Check whether a TCP connection can be established to port 443 of the destination IP
Test-NetConnection example.com -Port 443

# 3. Check the TLS handshake process and request (>) / response (<) headers in detail
curl.exe -v https://example.com/

# 4. Check 301/302/303 redirect responses by automatically following to the next Location
curl.exe -v -L https://example.com/
```

### 2) Order for checking the browser developer tools (`F12`) Network tab
1. Open the **Network** tab, clear the list, and click the test login button.
2. Select the `/login` request and check `Request URL`, `Request Method`, `Status Code`, and `Remote Address` in the **Headers** tab.
3. Check the form data or JSON structure the browser sent in the **Payload** tab.
4. Check the body the server returned in the **Response** tab, and if it is a `302`/`303` redirect, check whether the `Cookie` header is included in the subsequent `/home` request.
5. Check the time spent on `DNS Lookup`, `Initial connection`, `SSL(TLS)`, and `Waiting (TTFB)` in the **Timing** tab. (When an existing connection is reused, it may show close to `0ms`.)

---

## 4. Parsing Mismatches: Problems When Each Layer Interprets the Same Request Differently

**💡 One-line analogy**: Security incidents happen when **interpretation standards differ** — like when the building entrance guard (proxy) checks the access badge and lets someone through as **"an ordinary visitor corridor (`/public/../admin` → `/public` family?)"**, but the office door guard inside (WAS) computes the path and opens the **"admin room (`/admin`)"** door.

HTTP ([RFC 9110](https://www.rfc-editor.org/rfc/rfc9110), [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112)) messages are parsed separately by the proxy, WAS, and framework. Differences in interpretation between layers become the starting point of vulnerabilities.

### Key parsing mismatch points between layers
- **Path normalization differences**: The phenomenon where the proxy and WAS/Spring interpret `/admin/..;/login` or double URL encoding (`%252e%252e%252f`) differently, bypassing access control
- **Duplicate parameter/header handling (HPP)**: When parameters or headers with the same name appear twice, such as `?id=user&id=admin`, the layer that reads the first value and the layer that reads the last value diverge
- **Abuse of untrusted forwarding headers**: The problem where the application trusts the values sent by the client as-is because a trusted reverse proxy does not overwrite `X-Forwarded-For` or `X-Forwarded-Host`
- **Character encoding and Content-Type parser differences**: JSON, `application/x-www-form-urlencoded`, and `multipart/form-data` each have different parsers. A filter applied to one format may not apply to another, and in Java you must fix the character encoding (`request.setCharacterEncoding("UTF-8")`) before reading the request body to avoid byte interpretation errors.

---

## 5. Assessment and Secure Coding Checklist

**💡 One-line analogy**: When building a house, this is a final checklist that verifies that the specifications and locks of every door — **road (network) → gate (proxy) → entrance (WAS) → room doors (application)** — do not mismatch each other.

- [ ] Can you distinguish the flow in which the domain name becomes an IP address through DNS caches and recursive resolvers, and connects via TCP/QUIC and TLS?
- [ ] Have you identified which layers (CDN, WAF, load balancer, reverse proxy) actually exist in front of the service and where TLS termination happens?
- [ ] Does the URL path normalized by the proxy exactly match the path used by the WAS and application for authorization decisions?
- [ ] Have you configured it to accept proxy headers such as `X-Forwarded-For` only from trusted internal proxy segments?
- [ ] Are parsers, character encoding (`UTF-8`), and request size and time limits applied consistently per request format (`urlencoded`, `multipart`, `json`)?
- [ ] As the next step, to see how requests are processed with multiple threads inside the WAS, continue with [[Java Web Basics 2 - Servlet Lifecycle, Multithreading and Scope|Java Web Basics 2 — Servlet Lifecycle, Multithreading, and Scope]].
- References: [Jakarta Servlet Specification](https://jakarta.ee/specifications/servlet/), [Tomcat Architecture](https://tomcat.apache.org/tomcat-11.0-doc/architecture/overview.html)