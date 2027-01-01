---
title: Cloud Infrastructure Assessment — EKS RBAC, Secrets, and NetworkPolicy Misconfigurations and MSA Service-to-Service Authentication
description: "A guide to assessing misconfigurations in EKS RBAC and IRSA permissions, Secret storage and injection, NetworkPolicy isolation, and MSA internal JWT and mTLS authentication and authorization."
tags:
  - Cloud Security
  - Vulnerability Assessment
  - Kubernetes
  - EKS
  - MSA
---

> [!summary] ⏱️ 5-Second Key Summary
> - **One-line analogy**: It is like building an apartment complex (the cluster) and then **handing a master key (`cluster-admin`/over-privileged IRSA) to every unit**, **sticking the safe combination on a transparent Post-it (Base64 `Secret`, environment variables)**, and **leaving the interior doors between units completely uninstalled (`NetworkPolicy` absent)** — trusting only the front-gate guard while skipping ID checks for internal visitors (internal **JWT signature and `aud` validation** and **application-level authorization on top of mTLS**).
> - **Core principle**: In-cluster security assessment is completed by **① auditing the K8s RBAC and EKS IRSA (AWS IAM) permission matrix, ② checking Secret storage (`etcd` KMS), injection (environment variables vs volumes), and external-integration boundaries, ③ verifying `NetworkPolicy` coverage (L3/L4 isolation), and ④ validating JWT claims for MSA internal East-West traffic and separating mTLS (identity authentication) from L7 authorization**.
> - **Core defense**: Enforce, across multiple layers, **removing RBAC wildcards and isolating IRSA to least privilege + `etcd` encryption at rest and CSI volume mounts + namespace `Default Deny` network policies + per-microservice JWT validation (including `aud`) and service-mesh `AuthorizationPolicy` (L7 authorization)**.

Where [[Cloud Infrastructure Assessment - Container and Kubernetes Escape|Cloud Infrastructure Assessment — Container and Kubernetes Escape]] covered dangerous combinations of RBAC verbs as the **attack link in a post-exploitation chain** that jumps from an already-compromised low-privilege pod to host-node or cluster-admin privileges, this post takes a completely different view. First, continuing the configuration-assessment thread of [[Cloud Infrastructure Assessment - IaC Security Scanning|Cloud Infrastructure Assessment — IaC Security Scanning (Terraform and Kubernetes Manifests)]], it focuses on **a methodology for systematically auditing the RBAC (including EKS IRSA), Secret, and NetworkPolicy configurations themselves — both before deployment and in running clusters**. Second, it dissects a completely new territory that the existing infrastructure-assessment posts never covered: **authentication and authorization between services (East-West) inside an MSA (microservices architecture) — JWT pass-through validation and service-mesh mTLS certificate and permission verification**.

```mermaid
flowchart TD
    Audit["🔍 EKS cluster and MSA internal security assessment"] --> Infra["🏗️ Area A: K8s and EKS infrastructure configuration audit"] & MSA["🕸️ Area B: MSA service-to-service (East-West) authentication and authorization"]
    Infra --> A1["① EKS RBAC and IRSA audit<br/>cluster-admin bindings · wildcards (*)<br/>ServiceAccount ↔ AWS IAM over-privilege"]
    Infra --> A2["② Secret management misconfiguration<br/>Base64 encoding · plaintext etcd storage<br/>environment-variable exposure · ESO IAM boundary"]
    Infra --> A3["③ Missing NetworkPolicy<br/>Default Allow lateral movement<br/>L3/L4 control vs L7 authorization distinction"]
    MSA --> B1["④ MSA service-to-service JWT validation<br/>Gateway pass-through skipping signature verification<br/>user/service token confusion · missing aud"]
    MSA --> B2["⑤ MSA service-to-service mTLS validation<br/>mTLS (authentication) ≠ application authorization<br/>CRL/OCSP checks · sidecar-less bypass"]
    A1 & A2 & A3 & B1 & B2 --> Goal["🛡️ Ensuring cluster configuration integrity and<br/>achieving internal Zero Trust"]
```

---

## The Five Assessment Areas of EKS Configuration Auditing and MSA Internal Authentication at a Glance

| Assessment area | Common misconfigurations and weak assumptions | Actual security impact when exploited | Core audit and defense controls |
|---|---|---|---|
| **1. EKS RBAC and IRSA** | Indiscriminate `cluster-admin`, `*` inside rules, trimming only K8s RBAC while granting over-privilege to the AWS IAM Role attached to IRSA | Cluster API takeover, or direct theft of cloud resources (AWS S3, RDS, IAM) from a pod even when K8s RBAC is least-privilege | `rbac-lookup` and `kubeaudit` matrix audits; strict least-privilege IRSA IAM Roles and Trust Policy (pinning namespace and SA) |
| **2. Secret management** | Mistaking `Secret` for encryption (it is Base64 encoding by default), no `etcd` encryption, environment-variable injection, sharing external-integration Roles | Plaintext leakage via `etcd` snapshots, `describe pod`, and crash dumps; cross-namespace secret reads | Enable EKS KMS Envelope Encryption, switch to volume/CSI mounts, isolate ESO `SecretStore` per-namespace IAM Roles |
| **3. NetworkPolicy** | No policies set (leaving `Default Allow`), or the opposite — assuming L3/L4 `NetworkPolicy` alone completes application security | On a single pod compromise, scanning the whole cluster's internal network and lateral movement to other namespaces' DBs and internal APIs | Apply a per-namespace `Default Deny` baseline; combine L7 authentication and authorization as a separate layer on top of L3/L4 port control |
| **4. MSA authentication — JWT** | Trusting only the API Gateway while internal services skip JWT signature verification, mixing user JWTs and service JWTs, not validating the `aud` claim | On reaching the internal network, impersonating arbitrary users with forged JWTs and replaying a token issued for service A against service B to gain privileges | Validate signatures directly against JWKS in every internal service, separate token purposes (`typ`/claims), and enforce validation of the receiving service's unique `aud` |
| **5. MSA authentication — mTLS** | Assuming that applying service-mesh (Istio/Linkerd) `mTLS` means "application authorization is done", missing revocation checks, allowing legacy plaintext | A compromised frontend pod with a valid certificate calls a backend payment API's admin endpoint over a legitimate mTLS channel | Enforce `PeerAuthentication: STRICT`; specify `AuthorizationPolicy` (what can be done) on top of mTLS (who sent it); apply OCSP/short-lived certificates |

---

## 1. Systematic Audit of EKS/K8s RBAC

**💡 One-line analogy**: When auditing corporate access badges, this is the work of exhaustively investigating **"who the building master key (`cluster-admin`) is released to"** and **"whether any access badge carries an all-access pass phrase (`*`)"**, and especially in EKS, cross-checking together **"the spending limit of the AWS corporate card (IRSA IAM Role) attached behind each corporate access badge."**

```mermaid
flowchart LR
    SA["🪪 K8s ServiceAccount<br/>(namespace: app / name: order-sa)"] --> K8s["☸️ K8s RBAC inspection<br/>RoleBinding · ClusterRoleBinding<br/>(cluster-admin · wildcard * or not)"]
    SA -->|"eks.amazonaws.com/role-arn<br/>OIDC web ID token exchange"| IRSA["☁️ AWS IAM Role (IRSA)<br/>Trust policy (sub) and attached IAM Policy"]
    K8s --> M1["✅ Even if K8s API permissions are least-privilege"]
    IRSA --> M2["🚨 If the attached AWS IAM has over-privilege such as s3:* · dynamodb:*,<br/>direct theft of cloud assets"]
    M1 ~~~ M2
```

### Core principle
- **Exhaustive audit of `cluster-admin` bindings and wildcards (`*`)**:
  - From the perspective of a **cluster auditor (Auditor)** rather than a post-incident attacker, instead of digging through individual pods one by one, you should first dump every `ClusterRoleBinding` and `RoleBinding` across the entire cluster and find whether `cluster-admin` is bound to a general workload `ServiceAccount` or the `default` service account rather than a system component (`kube-system`).
  - You must also statically and dynamically extract wildcard declarations such as `resources: ["*"]`, `verbs: ["*"]`, and `apiGroups: ["*"]` from custom `Role` and `ClusterRole` definitions. This is because wildcards automatically grant control not only over currently existing resources but also over CRDs to be installed later (e.g., External Secrets, ArgoCD, and Istio security policy objects).
- **Deriving the Permission Matrix**:
  - To check the final effective permissions of a specific service account, use `kubectl auth can-i --list --as=system:serviceaccount:<ns>:<sa>`, and to extract the mapping of every principal (User, Group, ServiceAccount) to roles across the entire cluster at a glance, combine audit tools like **`rbac-lookup`**, **`kubeaudit`**, and **`rakkess`** to generate the full permission matrix.
- **EKS-specific blind spot — IRSA (IAM Roles for Service Accounts) over-privilege**:
  - In EKS, AWS IAM Role credentials are injected into pods through the `ServiceAccount` annotation (`eks.amazonaws.com/role-arn`) and the cluster OIDC Provider.
  - **Key audit point**: In assessment engagements, it is very common that **Kubernetes RBAC itself is perfectly tightened as an empty shell with no permissions (least privilege), but the AWS IAM Role actually mapped to that `ServiceAccount` carries excessive cloud permissions such as `AdministratorAccess`, `s3:*`, and `secretsmanager:*`**. In this case, AWS cloud resources can be taken over directly from inside the pod without touching the K8s API at all.
  - Additionally, if the `sub` claim in the `Condition` of the IAM Role's **Trust Policy** is not pinned exactly to `system:serviceaccount:<specific-namespace>:<specific-sa>` but is broadly open with `StringLike` and `*`, pods in other namespaces within the cluster can hijack and use that AWS Role.

### Example commands for the RBAC and EKS IRSA matrix audit
```bash
# 1. Query every principal (ServiceAccount, etc.) bound to cluster-admin
kubectl get clusterrolebindings -o json | jq -r '
  .items[] | select(.roleRef.name=="cluster-admin") |
  {binding: .metadata.name, subjects: .subjects}'

# 2. Detect ClusterRoles containing wildcard (*) verbs or resources
kubectl get clusterroles -o json | jq -r '
  .items[] | select(.rules[]? | (.verbs[]? == "*") or (.resources[]? == "*")) |
  .metadata.name' | sort -u

# 3. Check the effective permission matrix of a specific SA with rbac-lookup / kubectl auth can-i
rbac-lookup --kind serviceaccount --output wide
kubectl auth can-i --list --as=system:serviceaccount:prod:payment-sa -n prod

# 4. [EKS-specific] Extract the list of every ServiceAccount mapped to IRSA (AWS IAM Role) in the cluster
kubectl get sa -A -o json | jq -r '
  .items[] | select(.metadata.annotations["eks.amazonaws.com/role-arn"] != null) |
  "\(.metadata.namespace)/\(.metadata.name) -> \(.metadata.annotations["eks.amazonaws.com/role-arn"])"'
```

### What to check
- Have you exhaustively identified general workload `ServiceAccount`s granted `cluster-admin` and wildcards (`resources: ["*"]`, `verbs: ["*"]`) in `ClusterRoleBinding` and `RoleBinding`?
- Have you used `kubectl auth can-i --list`, `rbac-lookup`, and `kubeaudit` to extract and review the actual permission matrix of service accounts per namespace?
- **[EKS IRSA]** Separate from K8s RBAC, have you cross-audited the permission policy (IAM Policy) and trust policy (whether the `oidc:sub` condition pins namespace and SA) of the AWS IAM Role attached to each `ServiceAccount`?
- References: [Kubernetes — RBAC Good Practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices/), [AWS EKS — IAM Roles for Service Accounts (IRSA)](https://docs.aws.amazon.com/eks/latest/userguide/iam-roles-for-service-accounts.html)

---

## 2. Secret Management Misconfigurations

**💡 One-line analogy**: It is like **writing confidential documents only in Morse code that anyone can read (Base64 encoding) and storing them in a cabinet without a lock (`etcd` plaintext)**, or **printing them large on the back panel of an employee's work uniform (pod environment variables) so that they get captured as-is on the building inspection sheet (`describe pod`) or in accident photos (crash dumps)**.

### Core principle
- **Base64 is encoding, not encryption**:
  - When storing values in the `data` field of Kubernetes's default `Secret` object, **by default it performs only simple Base64 encoding, not encryption**. Of course, since RBAC can control access to the `Secret` resource itself, you cannot exaggerate and say "it is not protected at all," but to any principal who can access the manifest file, API response, or storage blocks, it is equivalent to plaintext that can be restored immediately with a single line of `base64 -d`.
- **Risk of not applying encryption at rest when storing in `etcd`**:
  - Without separate configuration, `Secret` data is written to disk in its encoded state in `etcd`, the state store of the Kubernetes control plane. If an `etcd` volume snapshot or backup file leaks, every `Secret` in the cluster is exposed without going through RBAC. Therefore, self-managed clusters must enable `EncryptionConfiguration` (`aescbc` or KMS v2), and AWS EKS must enable **KMS key-based Envelope Encryption**.
- **Leak paths of environment variable (`env` / `envFrom`) injection**:
  - Injecting `Secret`s as pod environment variables makes it easy for application code to read them, but values leak through multiple operational paths.
  - ① If values are written directly in the manifest or runtime configuration is queried, they can be exposed in `kubectl describe pod` or deployment logs; ② when an application exception occurs, the framework's **crash dump, error report (Sentry, etc.), and debug page (`/actuator/env`, `phpinfo`)** collect and transmit the entire process environment (`os.environ`, `/proc/self/environ`) as-is; and ③ secrets are inherited by every child subprocess running inside the same container.
  - Therefore, instead of environment variables, sensitive secrets should be **file-mounted as read-only memory-based volumes (`secret` volume or Secrets Store CSI Driver)** and restricted so that only the processes that need them can read them.
- **IAM permission boundaries when integrating external secret management tools (AWS Secrets Manager / ESO)**:
  - A common mistake when integrating AWS Secrets Manager with the **External Secrets Operator (ESO)** is **giving a single IRSA permission that can read every secret in AWS (`secretsmanager:GetSecretValue` on `*`) to one ESO controller pod, and sharing a cluster-scale `ClusterSecretStore` across all namespaces**. With this configuration, a user who can only create `ExternalSecret` resources in the `dev` namespace can specify the AWS Secret ARN of the `prod` DB and pull it into a K8s `Secret` in their own namespace, causing a **permission boundary bypass (Cross-Namespace Secret Theft)**.

### Example of vulnerable Secret injection vs safe external secret integration and volume mount
```yaml
# ❌ Vulnerable configuration: environment-variable injection + reference to an over-privileged ClusterSecretStore shared by all namespaces
apiVersion: v1
kind: Pod
metadata:
  name: bad-app
  namespace: dev
spec:
  containers:
    - name: app
      image: example/app:1.0
      env:
        - name: DB_PASSWORD
          valueFrom:
            secretKeyRef:
              name: prod-db-secret # Risk of leakage via crash dump, /proc/self/environ, and debug logs
              key: password
---
# ✅ Secure configuration: namespace-dedicated SecretStore (individual IRSA separation) + file volume mount
apiVersion: external-secrets.io/v1beta1
kind: SecretStore
metadata:
  name: payment-ns-store
  namespace: payment # SecretStore isolated at the namespace scope
spec:
  provider:
    aws:
      service: SecretsManager
      region: ap-northeast-2
      auth:
        jwt:
          serviceAccountRef:
            name: payment-eso-sa # Dedicated IRSA restricted to reading only AWS Secrets under the payment/* path
```

### What to check
- Is the cluster's `etcd` storage encryption (`EncryptionConfiguration` or EKS KMS Envelope Encryption) actually enabled?
- In the pod spec, are sensitive `Secret`s delivered via **dedicated volume mounts (or the Secrets Store CSI Driver)** rather than environment variables (`env`/`envFrom`)?
- When using the External Secrets Operator or CSI Driver, are the AWS Secrets Manager paths and IRSA IAM Roles referenceable per namespace strictly separated (blocking cross-namespace secret ARN reads)?
- References: [Kubernetes — Good Practices for Kubernetes Secrets](https://kubernetes.io/docs/concepts/security/secrets-good-practices/), [Kubernetes — Encrypting Confidential Data at Rest](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/), [AWS EKS — Using EKS Encryption Provider Support](https://docs.aws.amazon.com/eks/latest/userguide/enable-kms.html)

---

## 3. Lateral Movement Caused by Missing NetworkPolicy

**💡 One-line analogy**: This is a structure where **no doors are installed at all between the dozens of companies (namespaces) that have moved into a single building (`Default Allow`), so an outsider who entered the 1st-floor café can walk all the way to the basement vault and the 10th-floor executive offices without any restriction whatsoever**. However, even if you install fire doors for each floor (`NetworkPolicy`), **the fire door does not inspect whether the contents of the documents the visitor is carrying are forged (L7 application-level authorization)**.

```mermaid
flowchart LR
    subgraph Before["🚨 NetworkPolicy not applied (Default Allow)"]
        direction TB
        P1["Compromised frontend pod<br/>(ns: web)"] -->|"Unrestricted L3/L4 reachability"| P2["Payment API pod<br/>(ns: payment)"]
        P1 -->|"Direct connection to other namespaces"| P3["Internal Redis · DB pods<br/>(ns: data)"]
    end
    subgraph After["🛡️ NetworkPolicy applied + boundary of limitations distinguished"]
        direction TB
        N1["Frontend pod<br/>(ns: web)"] -.->|"❌ Blocked by Default Deny"| N3["Internal Redis · DB pods<br/>(ns: data)"]
        N1 -->|"✅ L3/L4 allowed: only TCP 8080 opened"| N2["Payment API pod<br/>(ns: payment)"]
        N2 -->|"⚠️ L7 request body and permissions<br/>require separate authentication and authorization (JWT/mTLS)"| L7["Application-level authorization"]
    end
    Before ~~~ After
```

### Core principle
- **Kubernetes's default network model (`Default Allow`)**:
  - The fundamental principle of Kubernetes network design is that **"unless there is a separate policy, every pod in the cluster can communicate directly with every other pod without NAT, regardless of the node."**
  - Therefore, if you do not define a `NetworkPolicy`, or even if you create policy objects, if the cluster's CNI plugin does not enforce them (e.g., the Network Policy feature is not enabled in the default-configured AWS VPC CNI, or Calico/Cilium is not present), the entire cluster effectively behaves like **one flat internal local network**.
- **Lateral Movement structure upon namespace compromise**:
  - A `Namespace` is **merely a logical division that separates resource names and RBAC application scope, not a network firewall.**
  - If a pod in the externally exposed `dev` or `web` namespace is compromised via a web vulnerability (RCE/SSRF) and there is no `NetworkPolicy`, the attacker can use that pod as a stronghold to freely scan and directly connect to the internal APIs, Redis caches, and management console ports of the `payment`, `admin`, and `monitoring` namespaces.
- **Coverage audit method and precise distinction between L3/L4 vs L7 control scope**:
  - During an audit, use `kubectl get networkpolicy -A` to check the policy application ratio against all namespaces, and in particular verify whether each namespace has a **`Default Deny`** baseline policy that blocks all traffic first (**specifying `Ingress`/`Egress` with an empty `podSelector: {}`**).
  - **Precise awareness of limitations (Is it safe with just `NetworkPolicy`?)**: `NetworkPolicy` only allows or blocks traffic at the **OSI L3/L4 layer (IP ranges, pod/namespace labels, protocols, TCP/UDP port numbers)**. That is, it controls "whether the `web` pod can send packets to the `payment` pod's `8080` port," but **it cannot prevent L7 application-level authorization — such as who the user is inside an HTTP request arriving over the already-allowed `8080` port, or whether they have permission to cancel another customer's order — or payload attacks at all**. Therefore, `NetworkPolicy` is an essential barrier that reduces internal scanning and unauthorized paths, but it cannot be a substitute for service-to-service authentication and authorization (Sections 4 and 5).

### Coverage audit commands and namespace Default Deny baseline example
```bash
# 1. Audit comparing the full namespace list against the namespaces where NetworkPolicy actually exists
kubectl get ns -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}'
kubectl get networkpolicy -A -o wide
```

```yaml
# 2. Example of a namespace default-deny (Default Deny All Ingress & Egress) policy
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: payment
spec:
  podSelector: {} # Applies to all pods in the payment namespace
  policyTypes:
    - Ingress
    - Egress
```

### What to check
- Is the cluster's CNI (AWS VPC CNI Network Policy enabled, Calico, Cilium, etc.) actually enforcing `NetworkPolicy` objects?
- From the `kubectl get networkpolicy -A` audit results, is a **`Default Deny` (default block of Ingress/Egress) + whitelist policy that opens only the necessary pod labels and ports** applied without omission to core workload namespaces?
- Do you have complementary controls for both layers, without confusing the **L3/L4 network reachability** controlled by `NetworkPolicy` with the **L7 authentication and authorization** that the application must verify?
- References: [Kubernetes — Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/), [AWS EKS — Amazon VPC CNI Network Policies](https://docs.aws.amazon.com/eks/latest/userguide/cni-network-policy.html)

---

## 4. MSA Service-to-Service Authentication — JWT

**💡 One-line analogy**: This is a situation where, just because someone has passed through the airport immigration checkpoint (API Gateway) once, **every time they enter the airport's restricted area (each microservice), they are given a free pass without checking at all whether the passport is forged (signature), the destination gate on the boarding pass (`aud` claim), or whether it is a regular passenger ticket or a crew member ID**.

```mermaid
flowchart TD
    Client["👤 External user request<br/>(Authorization: Bearer JWT)"] --> GW["🚪 API Gateway<br/>Performs first-stage JWT authentication"]
    GW -->|"JWT Pass-through delivery"| SvcA["📦 Order Service (Order Svc)"]
    Attacker["🕵️ Internally compromised pod / SSRF"] -->|"Gateway-bypass direct call<br/>or tampered / another service's JWT sent"| SvcB["💳 Payment Service (Payment Svc)"]
    SvcA -->|"Internal service-to-service call"| SvcB
    SvcB --> Check{"JWT validation inside the payment service"}
    Check -->|"❌ Vulnerable: signature verification skipped ·<br/>user/service tokens not distinguished · aud missing"| Vuln["🚨 Arbitrary user impersonation · privilege confusion ·<br/>another service's token replay succeeds"]
    Check -->|"✅ Safe: JWKS signature verification +<br/>aud='payment-svc' + scope/subject validation"| Safe["🛡️ Only properly authorized requests are processed"]
```

### Core principle
- **Risk of skipping internal signature verification in a Gateway Pass-through structure**:
  - In many MSA environments, the front-end API Gateway verifies the external user's JWT signature in the first stage, and when passing the request to internal microservices, it either delivers the original JWT as-is in the header (Pass-through) or passes only the decoded payload (`X-User-Id`, etc.). At this point, it becomes a critical vulnerability if the internal backend service developer assumes that **"since the front-end gateway has already verified it, it is safe to just read the claims internally with `jwt.decode(token, verify=False)`."**
  - If an attacker sends HTTP requests directly to the payment/settlement service from inside the cluster network without going through the gateway, via the sloppy `NetworkPolicy` in Section 3 or an SSRF vulnerability, **a JWT without a signature (`alg: none`) or forged with an arbitrary key (`{"sub": "admin", "role": "SUPERUSER"}`) is trusted as-is without any verification**.
- **Privilege confusion caused by not distinguishing user JWTs from service-to-service (M2M) JWTs**:
  - If you process the **user token (User Context JWT)** carrying the end user's context and the **service account token (Client Credentials / Machine-to-Machine JWT)** issued for the microservice itself to run batch jobs or internal synchronization with the same validation logic and claim structure, privilege confusion occurs.
  - For example, when an internal service judges permissions based only on the user ID (`sub`), a **confused deputy** problem arises: a regular user sets their profile name or identifier as an internal service name, or conversely, a service that was proxying a specific user's request executes that user request on their behalf using its own high M2M token privileges.
- **Missing `aud` (Audience) claim validation to prevent token replay / cross-service relay**:
  - Even if you properly validate the signature (`iss`, JWKS) and expiration (`exp`), **if you do not check the `aud` (Audience) claim indicating "which service this token was issued to call,"** a service-to-service token replay attack succeeds.
  - An attacker legitimately obtains a JWT and sends it to the 'Notification Svc,' but if the notification service is compromised or is a malicious internal component, it can copy that token as-is and present it to the 'Payment Svc' or 'Account Svc.' If the payment service lets the request through as long as the signature matches without checking `aud == "https://payment.internal"`, a token handed over for notification lookup is reused as-is for a payment approval request.

### Example of vulnerable vs safe JWT handling in internal microservices (Python)
```python
# ❌ Vulnerable internal service implementation: blindly trusts the Gateway and skips both signature verification and aud validation
def get_user_from_token_bad(token: str) -> dict:
    # Because verify_signature=False, an arbitrarily forged token passes immediately upon reaching the internal network or via SSRF
    return jwt.decode(token, options={"verify_signature": False})

# ✅ Safe internal service implementation: JWKS signature verification + iss/aud/exp enforcement + token subject (typ/scope) check
def get_user_from_token_good(token: str, signing_key) -> dict:
    payload = jwt.decode(
        token,
        key=signing_key,
        algorithms=["RS256"], # Prevents symmetric-key confusion and explicitly pins the algorithm
        issuer="https://auth.example.com",
        audience="payment-service", # Fundamentally blocks replay of another service's token
        options={"require": ["exp", "iss", "aud", "sub"]},
    )
    if payload.get("token_use") != "user_access":
        raise PermissionError("Service (M2M) tokens and user tokens cannot be used interchangeably.")
    return payload
```

### What to check
- Are internal microservices trusting only the front-end API Gateway and skipping JWT signature verification (`verify_signature`), or unconditionally trusting plaintext custom headers (`X-User-Id`)?
- Does each microservice strictly validate the **`aud` (Audience) claim, `iss` (Issuer), and allowed algorithms (`RS256`/`ES256`)** so that it accepts only tokens issued to itself?
- Are the JWT for end-user context delivery (or the `act` claim of OAuth 2.0 Token Exchange `RFC 8693`) and the M2M JWT for service-to-service background calls clearly separated?
- References: [RFC 7519 — JSON Web Token (JWT) `aud` Claim](https://datatracker.ietf.org/doc/html/rfc7519#section-4.1.3), [RFC 8725 — JSON Web Token Best Current Practices](https://datatracker.ietf.org/doc/html/rfc8725), [OWASP — Microservices Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Microservices_Security_Cheat_Sheet.html)

---

## 5. MSA Service-to-Service Authentication — mTLS

**💡 One-line analogy**: **mTLS in a service mesh is a procedure that only confirms whether the delivery driver is "a real postal employee (identity authentication and encryption)."** Just because someone is a postal employee does **not at all mean they automatically have the permission (application-level authorization) to press the cash withdrawal button (`POST /admin/refund`) in the company's vault.**

```mermaid
flowchart LR
    subgraph Mesh["🕸️ Inside the service mesh (Istio / Linkerd sidecar)"]
        direction TB
        Front["📦 Compromised frontend pod<br/>SPIFFE ID: .../ns/web/sa/front-sa"] -->|"① mTLS handshake succeeds<br/>(holds a valid X.509 certificate)"| AuthZ{"② Backend L7 authorization check<br/>(AuthorizationPolicy)"}
        AuthZ -->|"❌ No authorization rules<br/>(mTLS mistaken for authorization)"| Danger["🚨 Payment refund / admin API<br/>unauthorized call succeeds"]
        AuthZ -->|"✅ Per-SA allowed methods and paths restricted<br/>(only GET /catalog allowed)"| Block["🛡️ POST /admin/refund<br/>blocked with 403 Forbidden"]
    end
    subgraph Bypass["⚠️ Sidecar bypass and certificate lifetime boundary"]
        direction TB
        Legacy["Legacy pod / external intrusion"] -->|"Abusing PERMISSIVE mode<br/>direct plaintext call"| Danger2["🚨 Bypasses mTLS verification itself<br/>and directly accesses the backend port"]
    end
    Mesh ~~~ Bypass
```

### Core principle
- **mTLS (mutual TLS) is "identity authentication (Authentication)," not "permission authorization (Authorization)"**:
  - When you introduce a service mesh like Istio or Linkerd, each pod's sidecar proxy (Envoy, etc.) automatically issues and exchanges X.509 certificates carrying the SPIFFE ID (`spiffe://cluster.local/ns/<namespace>/sa/<serviceaccount>`), establishing **mTLS**.
  - **The most common and dangerous misunderstanding**: the operations team concludes that "our cluster has mTLS across the whole mesh via the service mesh, so internal service-to-service security is done." What mTLS guarantees is only **① encryption of the transport segment and ② identity confirmation (Authentication) that "the peer pod sending this request really is the `front-sa` service account."**
  - If on top of that you do not set an **L7 Authorization policy that asks "does `front-sa` have permission to call `payment-sa`'s `POST /internal/v1/refund` API?"**, then even if an attacker compromises only one externally exposed frontend pod, they can ride the legitimate mTLS certificate the sidecar automatically attaches to freely call the sensitive internal APIs of every backend microservice in the cluster.
- **Skipping certificate validity and revocation (CRL, OCSP) checks**:
  - In an environment that issues and uses client certificates with a long validity period (e.g., 1 year) from its own CA, **skipping the CRL (certificate revocation list) or OCSP (Online Certificate Status Protocol) check** means that even if a leaked certificate is registered as revoked, it keeps passing internal mTLS authentication until its expiration date. To compensate for this, a service mesh should keep the certificate lifetime (TTL) very short — within a few hours up to 24 hours — rotate it automatically, or reflect the revocation list immediately.
- **Paths bypassed outside the service mesh (no sidecar, `PERMISSIVE` mode)**:
  - If you leave the service mesh's mTLS mode as **`PERMISSIVE` (allowing both mTLS and plain HTTP traffic)** for migration convenience, or if sidecar injection (`istio-injection=enabled`) is missing on some legacy namespaces or pods, an attacker can call the backend directly in plaintext from a pod without a sidecar, bypassing mTLS identity confirmation itself.
  - Also, if `CAP_NET_ADMIN`/`CAP_NET_RAW` capabilities remain in the container or there is an incorrect `hostNetwork` setting, the `iptables` redirection rules inside the pod can be manipulated to attempt external or internal communication directly without going through the sidecar proxy.

### Example of enforcing Istio `STRICT` mTLS and separating L7 `AuthorizationPolicy` authorization
```yaml
# 1. Enforce identity authentication: apply STRICT mTLS to block plaintext (PERMISSIVE) bypass
apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata:
  name: default-strict-mtls
  namespace: payment
spec:
  mtls:
    mode: STRICT
---
# 2. Application authorization: restrict the methods and paths the principal confirmed by mTLS may call
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: payment-api-authz
  namespace: payment
spec:
  selector:
    matchLabels:
      app: payment-service
  action: ALLOW
  rules:
    - from:
        - source:
            # Allow only mTLS requests coming from the order-sa service account (SPIFFE ID) in the order namespace
            principals: ["cluster.local/ns/order/sa/order-sa"]
      to:
        - operation:
            methods: ["POST"]
            paths: ["/api/v1/payments/charge"] # Fundamentally block calls to admin and refund (/admin/*) paths
```

### What to check
- Are the service mesh's mTLS (**authentication** that confirms who sent it) and service-to-service call permissions (**L7 authorization such as `AuthorizationPolicy` that controls what may be called**) clearly separated and applied?
- Are the mTLS modes of namespaces and workloads enforced as **`STRICT`** rather than left as `PERMISSIVE` (plaintext allowed), and are there no bypass paths through legacy pods without a sidecar?
- Are the client certificate's validity period (short-TTL automatic rotation), **revocation checks (CRL/OCSP)**, and the protection state of the root/intermediate CA private keys appropriately managed?
- References: [Istio — Authentication Policy (PeerAuthentication & mTLS)](https://istio.io/latest/docs/concepts/security/#authentication), [Istio — Authorization Policy](https://istio.io/latest/docs/concepts/security/#authorization), [Linkerd — Automatic mTLS & Authorization Policy](https://linkerd.io/2.16/features/automatic-mtls/)