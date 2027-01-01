---
title: Cloud Infrastructure Assessment — Credential Theft via IMDS SSRF
description: "How to judge whether a chain that reaches IMDS via SSRF to obtain IAM role credentials holds — depending on IMDS version, hop limit, and proxy conditions — and how to block it."
tags:
  - Cloud Security
  - Vulnerability Assessment
  - AWS
  - SSRF
  - IMDS
---

> [!summary] ⏱️ 5-Second Key Summary
> - **One-line analogy**: An attack where you **trick a web server into running an errand for you (SSRF)** at the hotel's internal-only information desk (`169.254.169.254`) that outsiders can't enter, and **walk out with that server's temporary master access pass (IAM Role credentials)**.
> - **Core principle**: After an SSRF vulnerability reaches IMDS at a link-local address, the temporary credential theft chain holds only when **the IMDS version (`v1`/`v2`), the container network hop limit (`HttpPutResponseHopLimit`), and the reverse proxy's method/header forwarding conditions** all align.
> - **Core defense**: Layer **IMDSv2 enforcement (`HttpTokens=required`) + keeping `HopLimit=1` in container environments + application destination allowlist validation + least-privilege separation of instance profiles**.

Where [[Web Vulnerability Assessment Infrastructure Edition - Exposed CI-CD and Cloud Configuration|Web Vulnerability Assessment Infrastructure Edition — CI/CD and Cloud Configuration Exposure]] covered the entry-level reconnaissance stage of finding externally exposed cloud configurations and metadata accessibility, this post takes already-secured low privileges or SSRF as a starting point and covers the **post-exploitation chain** that extends all the way to instance role credentials. Drawing a boundary with the SSRF introduction in [[Web Vulnerability Assessment Intro - From XXE and SSRF to SQLi and XSS|Web Vulnerability Assessment Intro — From XXE and SSRF to SQLi and XSS]], this post focuses not on how to discover SSRF itself, but on **how network hops and request constraints after reaching IMDS inside a cloud instance change whether the chain holds**.

```mermaid
flowchart TD
    Start["🌐 External attacker request<br/>(SSRF or container compromise)"] --> Cond1{"① Can IMDS (169.254.169.254)<br/>be reached and responses read?"}
    Cond1 -->|"Blind SSRF (no response)"| Fail1["🛡️ Direct theft does not hold"]
    Cond1 -->|"Response readable"| Cond2{"② Instance IMDS version setting<br/>(HttpTokens)"}
    Cond2 -->|"optional (IMDSv1 allowed)"| V1["Credentials immediately readable<br/>with a single GET request"]
    Cond2 -->|"required (IMDSv2 enforced)"| Cond3{"③ PUT token issued +<br/>HopLimit passed +<br/>no X-Forwarded-For attached?"}
    Cond3 -->|"Conditions not met"| Fail2["🛡️ Token issuance and forwarding blocked"]
    Cond3 -->|"All met"| V2["After obtaining the session token,<br/>credentials read via follow-up GET"]
    V1 & V2 --> Role["🔑 Temporary IAM credentials secured<br/>(AccessKeyId · SecretAccessKey · Token)"]
    Role --> Impact["🚨 Cloud API calls within the scope of<br/>the attached IAM Role and SCPs"]
```

---

## The Four Boundaries of the IMDS SSRF Chain at a Glance

| Boundary segment | Condition for the chain to hold | Defensive condition that blocks the chain | Key check items |
|---|---|---|---|
| **1. SSRF → IMDS** | Can reach `169.254.169.254` + the attacker can read the **Response Body** | Blind SSRF, or the application blocks link-local/private IP ranges and redirects | URL parser and redirect re-validation, whether the response body is reflected |
| **2. IMDSv1 vs IMDSv2** | With `HttpTokens=optional`, theft is possible with a single simple `GET` | With `HttpTokens=required`, returns `401 Unauthorized` without a `PUT`-based session token | `HttpTokens` setting on instance, AMI, and Launch Template |
| **3. Container → Host IMDS** | Even a bridge-network container receives the token response if `HttpPutResponseHopLimit >= 2` | With `HttpPutResponseHopLimit = 1`, TTL expires at an additional routing hop and token reception fails | `HttpPutResponseHopLimit` value, whether ECS Task Roles are separated |
| **4. Proxy → IMDSv2** | The proxy passes the `PUT` method + custom headers through and does not attach `X-Forwarded-For` | Only `GET` is allowed, or the proxy automatically adds the `X-Forwarded-For` header (IMDSv2 rejects immediately) | No variable-ization of reverse proxy upstream, method/header restrictions |

---

## 1. IMDS and SSRF — Sending an Errand to the Internal Information Desk on Your Behalf

**💡 One-line analogy**: The Instance Metadata Service (IMDS) is **a front desk (`169.254.169.254`) reachable only from the in-room phone of a hotel guest room**. Outsiders can't call it directly, but if you trick an employee inside the room (the web server's URL request feature) into making the internal call for you (SSRF), you can extract the temporary key number of the guest room safe.

### Core principle
- **Link-local address and temporary credentials**: `169.254.169.254` (IPv6 is `fd00:ec2::254`) is an instance-internal-only address that is not directly routable from the internet. However, if the server functionality has an SSRF vulnerability, the attacker can use the server as a proxy to query IMDS.
- **IMDS access success ≠ unconditional admin takeover**: The credentials returned by IMDS (`AccessKeyId`, `SecretAccessKey`, `Token`) are not permanent keys but **temporary sessions of the IAM instance profile (Role)** attached to the instance. Therefore:
  1. **Blind SSRF limitation**: Even if the request reaches IMDS, if it's a Blind SSRF that doesn't return the response body externally, the credential strings can't be read, and without a separate exfiltration path the chain doesn't complete.
  2. **Privilege scope limitation**: Even if the response is readable, the actual damage scope only holds within the range permitted by that instance role's IAM policy and the organization's SCP.

### IMDSv1 vs IMDSv2 Request Comparison
```bash
# [IMDSv1] Credentials can be stolen with a single GET request, no token needed (highly vulnerable to SSRF)
curl http://169.254.169.254/latest/meta-data/iam/security-credentials/<role-name>

# [IMDSv2] Step 1: Issue a session token with a PUT request + TTL header
TOKEN=$(curl -X PUT "http://169.254.169.254/latest/api/token" \
  -H "X-aws-ec2-metadata-token-ttl-seconds: 21600")

# [IMDSv2] Step 2: Metadata can only be queried with the issued token in the header
curl -H "X-aws-ec2-metadata-token: $TOKEN" \
  http://169.254.169.254/latest/meta-data/iam/security-credentials/<role-name>
```

### What to check
- Does the SSRF vulnerability return the response body to the attacker (in-band), or is it a Blind form?
- Is the target instance's `HttpTokens` setting enforced as `required` (IMDSv2 only)?
- What policies are actually attached to the IAM Role connected to the instance, and does the application need IMDS access for business purposes?
- References: [AWS — Using EC2 instance metadata](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-metadata.html), [OWASP — Server-Side Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)

---

## 2. `HttpPutResponseHopLimit` and the Container Boundary

**💡 One-line analogy**: When the front desk (IMDSv2) sends a temporary access pass to an internal extension number, it's the principle that **if it's packed in a "capsule that vanishes after passing through one door (`HopLimit = 1`)"**, the person in the host's living room receives it, but **the person in a small room inside the living room (container network namespace) can't receive it because the capsule disappears at the threshold**.

```mermaid
flowchart LR
    A["Vulnerable process inside container"] -->|"IMDSv2 token PUT"| B["Container network boundary<br/>(veth / bridge routing)"]
    B --> C["Host network"]
    C --> D["IMDS"]
    D -->|"Token response packet"| E{"HttpPutResponseHopLimit"}
    E -->|"1: TTL expires at the additional hop"| F["🛡️ Container does not receive the token"]
    E -->|"2 or more: passes container boundary"| G["🚨 Follow-up metadata queries possible"]
```

### Core principle
- **Hop limiting using IP TTL**: IMDSv2's `HttpPutResponseHopLimit` determines **what TTL (Time-To-Live) value to set on the response IP packet for the token issuance request (`PUT`)**.
  - **`HopLimit = 1`**: Processes running directly on the host OS don't cross a hop, so they receive the token normally. On the other hand, Docker, ECS, and EKS containers that go through a separate bridge network namespace have the routing hop decrease by 1 when the host forwards the packet to the container, and the packet vanishes — creating a defensive effect where host role credentials don't reach inside the container. *(However, if the container directly shares the host network with `hostNetwork: true`, hops don't increase, so it's reachable even with `HopLimit = 1`.)* The value ranges from `1` to `64` and is decided, in order of precedence, by the launch-time instance configuration, the account-level default, and then the AMI: an instance launched from an IMDSv2-only AMI (`ImdsSupport = v2.0`) gets `HopLimit = 2` together with IMDSv2 unless a higher-precedence setting overrides it, so don't assume `1` — read the actual `MetadataOptions` ([AWS docs](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-options.html)).
  - **`HopLimit >= 2`**: If the value is raised to `2` or more for container workload compatibility, the token response passes through the container bridge boundary, and SSRF or compromised processes inside the container can steal **the host node's IAM Role** as-is.
- **Privilege separation principle**: Rather than relying on the host instance role for cloud permissions used by containers, separate least privilege per container with **ECS Task Roles (Task IAM Role)** or **EKS IRSA / Pod Identity**, and block host IMDS access with `HopLimit = 1` and host firewall (`iptables`).

### What to check
- Is the `HttpPutResponseHopLimit` value and its change history per instance kept at `1`? (`aws ec2 describe-instances --query 'Reservations[*].Instances[*].MetadataOptions'`)
- Have you verified whether host IMDS token responses reach inside the container, or whether `hostNetwork` is not open?
- Are the host instance profile role and per-container roles (ECS Task Role, EKS Pod Identity) strictly separated?
- References: [AWS — Configuring instance metadata options](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-options.html), [AWS — ECS task IAM roles](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html)

---

## 3. The IMDSv2 Chain When the Proxy Preserves Methods and Headers

**💡 One-line analogy**: IMDSv2 strengthened the rule to "only issue an access pass if you bring the application form (`PUT`) and ID header yourself," but if there's an **all-purpose errand runner inside (a misconfigured reverse proxy) that forwards any errand's method and envelope (headers) as-is**, the two-step rule is also broken through. However, **the moment the errand runner stamps "external proxy request (`X-Forwarded-For`)" on the outside of the envelope, the front desk rejects it immediately**.

```mermaid
sequenceDiagram
    participant A as External requester
    participant P as Vulnerable proxy
    participant I as IMDSv2
    A->>P: 1. Specify internal destination (169.254.169.254) + PUT + TTL header
    P->>I: Forward token issuance request as-is (but no X-Forwarded-For)
    I-->>P: Return session token (or 403/reject if X-Forwarded-For present)
    P-->>A: Expose token response body
    A->>P: 2. Induce follow-up GET with token header (X-aws-ec2-metadata-token)
    P->>I: Forward metadata query
    I-->>P: Return role credentials (within policy scope)
```

### Core principle
- **What IMDSv2 blocks and what it can't**: IMDSv2 is a very strong barrier against typical simple SSRF that can only change the URL and send `GET`. However, if a misconfigured reverse proxy or webhook/API gateway **forwards the user-specified HTTP method (`PUT`) and custom headers as-is to the internal destination**, the chain can hold even in an IMDSv2 environment.
- **Three tricky preconditions for the IMDSv2 chain to hold**:
  1. Being able to specify the proxy's upstream destination as `169.254.169.254` with external input
  2. Being able to issue a token with the `PUT` method and `X-aws-ec2-metadata-token-ttl-seconds` header, read the response, and send the `X-aws-ec2-metadata-token` header in the second request
  3. **No `X-Forwarded-For` header attached**: To block proxy-routed attacks, IMDSv2 **rejects the request if the token issuance (`PUT`) request contains the `X-Forwarded-For` header**. Therefore, if the proxy is configured to forcibly attach this header, the chain is blocked midway even if you control the method and other headers.
- **Safe diagnosis and multi-layer defense**: During diagnosis, rather than exfiltrating actual credentials, it's preferable to check only the proxy's method/header/destination control scope against a safe internal test endpoint. For defense, don't rely solely on `HttpTokens=required`; also apply **link-local/private IP range blocking (including IPv4, IPv6, and radix conversion), re-validation of the final destination after redirects, removal of unnecessary HTTP methods/headers, and forced `X-Forwarded-For` setting on the proxy**.

### What to check
- Does external user input directly determine the reverse proxy or HTTP client's upstream address?
- Are the `PUT` method and arbitrary request headers forwarded as-is to the internal destination, with the `X-Forwarded-For` header missing?
- Is the final destination IP after HTTP redirects (`301`/`302`) also re-validated against the link-local/private range block list?
- References: [AWS — How IMDSv2 works](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html), [AWS Security Blog — IMDSv2 proxy and SSRF defense](https://aws.amazon.com/blogs/security/defense-in-depth-open-firewalls-reverse-proxies-ssrf-vulnerabilities-ec2-instance-metadata-service/), [OWASP — Network layer controls for SSRF defense](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html#network-layer)

---

## 4. Privilege Scope and Detection After Theft

**💡 One-line analogy**: Even if you get the hotel employee's temporary access pass, how far you can go with it is determined by **the privilege grade entered on the pass (IAM Policy, SCP)**, and **the moment the employee suddenly taps that pass outside the hotel (external IP), the security office alarm (GuardDuty) sounds**.

### Core principle
- **Effective privileges of the stolen session**: The credentials obtained from IMDS (STS temporary keys starting with `ASIA...`) are sessions of the instance profile role, so subsequent API calls only succeed within the range permitted by **IAM policy + Permissions Boundary + organization SCP + target resource policy** all together. If this role has S3 sensitive bucket read permissions ([[Cloud Infrastructure Assessment - S3 and Storage Misuse and Data Exfiltration Chains|Cloud Infrastructure Assessment — S3 and Storage Misuse and Data Exfiltration Chains]]) or `iam:PassRole`/policy modification permissions ([[Cloud Infrastructure Assessment - AWS IAM Privilege Escalation Chain|Cloud Infrastructure Assessment — AWS IAM Privilege Escalation Chain]]), it can lead to full account compromise.
- **Detection points (CloudTrail & GuardDuty)**:
  - When the attacker uses the stolen temporary credentials **outside the EC2 instance (attacker's PC, etc.)**, the CloudTrail log's `userIdentity.arn` is the instance profile, but `sourceIPAddress` is recorded as an external IP rather than that EC2's IP.
  - Amazon GuardDuty catches this immediately and fires **`UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS`** or (if used from another AWS account) **`InsideAWS`** alerts.
  - Even if the attacker tries to evade detection by calling directly from inside the SSRF or compromised instance, it can be detected as an anomaly when regions, services, or enumeration APIs the workload doesn't normally use (`sts:GetCallerIdentity`, `iam:List*`, `s3:ListAllMyBuckets`) are called.
- **Incident response (immediate session revocation)**: Already-issued temporary credentials are valid until their expiration time, so upon confirming compromise, attach an **`AWSRevokeOlderSessions` inline policy** (rejects all tokens issued before the specified time) to the relevant IAM Role simultaneously with the SSRF patch to immediately invalidate existing sessions.

### What to check
- Are high-impact permissions like full storage access, secret retrieval, or `iam:PassRole` excessively granted to the instance role policy?
- Are you monitoring abnormal source IPs, regions, and API calls of instance role sessions in CloudTrail, and is **GuardDuty credential exfiltration detection** enabled?
- Does the compromise response procedure include **immediate IMDSv2 enforcement (`modify-instance-metadata-options`) + bulk revocation of the role's existing temporary sessions (Revoke Sessions)**?
- References: [AWS — Revoking IAM role temporary security credentials](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html), [AWS — GuardDuty EC2 credential detection](https://docs.aws.amazon.com/guardduty/latest/ug/compromised-creds.html)