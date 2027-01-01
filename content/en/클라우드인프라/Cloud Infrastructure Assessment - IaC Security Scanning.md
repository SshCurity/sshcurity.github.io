---
title: Cloud Infrastructure Assessment — IaC Security Scanning (Terraform and Kubernetes Manifests)
description: "A guide to IaC security scanning with Checkov, Trivy, and KICS that detects risky configurations in Terraform and Kubernetes manifests before deployment and blocks them in CI."
tags:
  - Cloud Security
  - Vulnerability Assessment
  - IaC
  - Terraform
  - DevSecOps
---

> [!summary] ⏱️ 5-Second Key Summary
> - **One-line analogy**: Instead of tearing down walls after the building is finished asking "Where are the emergency exits?", this is **the process of running the building's blueprints (`.tf`, `.yaml`) through an automated inspector before construction starts and marking dangerous structures with a red pen in advance**.
> - **Core principle**: Static analysis before deployment (Checkov, Trivy, KICS) detects **fully open networks (`0.0.0.0/0`), privileged containers (`privileged`), plaintext secrets, and state file (`tfstate`) exposure** declared in Terraform HCL and Kubernetes YAML.
> - **Core defense**: Immediately block CI merges (PRs) on high-risk rule violations, and enforce remote State bucket encryption, least privilege, and expiration-date (`Expiration`) management for exception rules.

If [[Web Vulnerability Assessment Infrastructure Edition - Exposed CI-CD and Cloud Configuration|Web Vulnerability Assessment Infrastructure Edition — CI/CD and Cloud Configuration Exposure]] was the entry-level reconnaissance stage of finding exposed configurations in deployed environments, this post focuses on **shift-left prevention** — finding, in the infrastructure declaration code, the conditions that would enable a post-exploitation chain starting from an already-secured low privilege, and blocking them before deployment. Unlike supply-chain SCA posts that look for known vulnerabilities in application code dependencies, this post covers only **configuration flaws in network, permissions, secrets, and state storage declared in Terraform and Kubernetes manifests**, and draws a boundary from the runtime assessment stage that reproduces chains on running targets.

```mermaid
flowchart TD
    Code["📝 Write IaC declaration code<br/>(Terraform .tf / K8s .yaml)"] --> Scan["🔍 Static security scanning (CI Gate)<br/>Checkov · Trivy · KICS"]
    Scan --> R1 & R2 & R3 & R4
    R1["① Network exposure<br/>0.0.0.0/0 · ::/0 · external LB"]
    R2["② Hardcoded secrets<br/>plaintext passwords · K8s Secret YAML"]
    R3["③ State file (tfstate)<br/>Git commits · vulnerable remote backend"]
    R4["④ Weakened workload isolation<br/>privileged · hostPath · excessive IAM"]
    R1 & R2 & R3 & R4 --> Gate{"High-risk rule violations and<br/>exception approval?"}
    Gate -->|"unapproved high-risk finding"| Block["🛑 Block PR merge and deployment"]
    Gate -->|"pass + runtime drift check"| Deploy["✅ Deploy to cloud/cluster"]
```

---

## The Four IaC Assessment Areas and Their Boundary Limits at a Glance

| Assessment target | Signals static scanners look for in code | Separate verification boundaries that static scanning alone cannot reveal | Core defenses and controls |
|---|---|---|---|
| **1. Network exposure** | `0.0.0.0/0`, `::/0`, `type: LoadBalancer`, external Ingress declarations | Actual routing tables, front-end WAF/firewalls, business context per port | Immediately block fully open management/DB ports; restrict with security group references |
| **2. Hardcoded secrets** | Plaintext keys in variable defaults and resource attributes, committed K8s `Secret` manifests | Whether values are example dummies (false positives), past commits already left in Git history | Integrate external Secret Managers; immediately revoke and rotate exposed credentials |
| **3. Terraform State** | `.tfstate` files tracked by Git, missing encryption/Block Public Access on S3 backends | Actual IAM permissions on the remote bucket, CI runner cache and artifact retention periods | Enforce S3 backend encryption, Block Public Access, versioning, and least privilege |
| **4. CI gates and exceptions** | Policy-violating resources and inline exception (`skip`) comments | **Runtime Drift** made directly by operators in the console | Block PRs on high-risk rules; require exception reason, approver, and expiration date |

---

## 1. IaC and Static Scanning — Inspecting the Blueprints Before Building

**💡 One-line analogy**: If building servers and networks by hand, click by click, is **on-the-spot improvised construction**, then IaC is the **standard building blueprint**, and static scanning is the **drawing review that catches fire-code and security-regulation violations in the blueprint before construction is approved**.

### Core principle
- **Declarative code parsing**: Static scanners like Checkov, Trivy, and KICS parse Terraform HCL (`.tf`, `.tf.json`) and Kubernetes YAML and match resource types and attributes against security rules. Patterns explicitly written in code — such as whether a security group ingress is `0.0.0.0/0` and allows sensitive ports, or whether a container is declared with `privileged: true` — can be found immediately without deploying to the cloud.
- **Limits of the blueprint analogy (difference from runtime)**:
  1. **Configuration Drift**: If an operator changes settings directly in the AWS console or via `kubectl edit` after deployment, a gap opens between the code (blueprint) and the actual infrastructure.
  2. **Unresolved dynamic variables and external modules**: Until variable values injected only at deployment time or combinations of external modules are fully resolved, scanners may not grasp the final configuration 100%, so **IaC scanning complements rather than replaces runtime assessment** (scanning the JSON output of `terraform plan` can improve accuracy).
- **The CI criteria that decide success or failure**: What matters more than tool names is **the CI fail threshold and exception management**. If scan results are left as mere reports and merges keep being allowed, or if all false positives are globally excluded, pre-emptive control is neutralized; conversely, blocking everything from trivial rules without distinguishing severity and business context buries important warnings under the boy-who-cried-wolf effect (Alert Fatigue).

### Example commands for major IaC scanners
```bash
# Checkov: scan a Terraform directory and Kubernetes manifests
checkov -d ./terraform --framework terraform
checkov -d ./k8s --framework kubernetes

# Trivy: scan IaC misconfigurations and exit with code 1 on high-severity findings
trivy config --severity HIGH,CRITICAL --exit-code 1 ./terraform
```

### What to check
- Are all `.tf`, `.tf.json`, and Kubernetes YAML files in the repository (including Helm rendering results and Kustomize) included in the scan targets?
- Do `HIGH`/`CRITICAL` rule violations actually block PR merges (`exit code != 0`)?
- Are reason, owner, and expiration date recorded for exceptions, and is production drift detected separately?
- References: [Checkov — Supported frameworks and IaC scanning](https://www.checkov.io/1.Welcome/Quick%20Start.html), [Trivy — IaC Misconfiguration Scanning](https://trivy.dev/latest/docs/scanner/misconfiguration/)

---

## 2. `0.0.0.0/0` Ingress and Context-Aware Judgment

**💡 One-line analogy**: Leaving the building's front lobby (web port 443) open to all visitors is normal business, but **posting an "anyone may enter (`0.0.0.0/0`)" sign on the server room and vault doors (SSH 22, DB ports 3306/5432)** is a clear security incident.

```mermaid
flowchart TD
    A["Terraform/K8s manifest"] --> B["Static scanner rules"]
    B --> C{"Fully public source (0.0.0.0/0 · ::/0) or<br/>external exposure (LoadBalancer/Ingress) declared?"}
    C -->|"No"| D["Continue checking other network rules"]
    C -->|"Yes"| E["Check port, protocol, and resource context"]
    E --> F{"Public exposure needed for business?<br/>(e.g., public web 80/443)"}
    F -->|"Needed"| G["Review compensating controls: WAF, TLS, backend restrictions"]
    F -->|"Not needed (SSH, RDP, DB, management ports)"| H["Immediately narrow to approved CIDRs or security group references"]
```

### Core principle
- **Context-based severity judgment**: In Terraform security groups and firewall rules, `0.0.0.0/0` (IPv4) and `::/0` (IPv6) mean that all addresses are allowed as sources. However, the severity of a vulnerability is not determined by this string alone.
  - **Legitimate exposure**: Opening port `443` on an ALB for a public web service (but verify compensating controls such as WAF and TLS)
  - **Risky exposure to block immediately**: Fully open management ports (`22` SSH, `3389` RDP) or database/cache ports (`3306`, `5432`, `6379`, `27017`, etc.), and configurations where the resource actually has a public IP or internet path connected
- **Multi-layered nature of Kubernetes network exposure**: In Kubernetes manifests, a Service's `type: LoadBalancer`/`NodePort` or an `Ingress` can create an external entry point, but actual reachability is also determined by cloud firewalls (Security Group annotations), Ingress Controller settings, and `NetworkPolicy` within the cluster.

### Vulnerable vs secure declarations (Terraform example)
```hcl
# ❌ Vulnerable configuration: management port (SSH 22) open to the entire world (0.0.0.0/0)
resource "aws_security_group_rule" "bad_ssh" {
  type              = "ingress"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.app.id
}

# ✅ Secure configuration: allow access only from the Bastion security group (or remove port 22 by using SSM Session Manager)
resource "aws_security_group_rule" "good_ssh" {
  type                     = "ingress"
  from_port                = 22
  to_port                  = 22
  protocol                 = "tcp"
  source_security_group_id = aws_security_group.bastion.id
  security_group_id        = aws_security_group.app.id
}
```

### What to check
- Are you checking **IPv6 `::/0`** with the same criteria as IPv4 `0.0.0.0/0`?
- Have you cross-checked public ports/protocols together with whether a public IP, `LoadBalancer`, or `Ingress` is connected?
- Are management and database ports restricted to approved source CIDRs or source security group ID (`source_security_group_id`) references?
- References: [AWS — Security group rules](https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html), [Kubernetes — Ingress](https://kubernetes.io/docs/concepts/services-networking/ingress/)

---

## 3. Hardcoded Secrets in `.tf` and `.yaml`

**💡 One-line analogy**: It is like **writing the vault combination directly in the margin of the building blueprint that anyone can copy, or writing it only in Base64 that anyone can decode**.

### Core principle
- **Code repository = replication path**: If you write plaintext passwords, DB connection strings, or API keys directly in Terraform variable defaults (`default`), resource attributes, `.tfvars`, or Kubernetes `Secret` manifests, the values are replicated as-is to everyone with read access to the Git repository and through CI logs and artifact paths.
- **Base64 is not encryption**: The `data` field of a Kubernetes `Secret` is not encryption but simple **Base64 encoding**, so a `Secret` YAML committed to Git is no different from plaintext exposure.
- **Secret detection methods and caveats per scanner**:
  - Static scanners look for suspicious values based on key names, regex patterns, and string entropy (randomness), but example values can be flagged as false positives and regular internal tokens can be missed.
  - **Scanner option differences**: Checkov provides a separate `--framework secrets` and KICS includes secret rules, but **Trivy's `trivy config` checks only misconfigurations by default**, so to find plaintext credentials as well you must explicitly enable the secret scanner, e.g., `trivy fs --scanners misconfig,secret`.
  - **Beware of log re-exposure**: If a scanner prints the raw secret values it found into CI console logs or PR comments, that becomes another leak path, so check the masking options.

### Safe injection and post-leak response
1. **Integrate external secret stores**: Instead of the window-dressing of moving values to another plaintext file, inject them at deployment/runtime via AWS Secrets Manager, Parameter Store, HashiCorp Vault, or Kubernetes **External Secrets Operator / Secrets Store CSI Driver**.
2. **Immediate revocation and rotation**: A secret committed to Git even once remains in **Git history, developers' local clones, forks, and CI caches** even if the file is removed in the latest commit, so the credential must be immediately revoked and reissued.

### What to check
- Are password/token/private-key patterns in `.tf`, `.tfvars`, `.yaml`, and Kubernetes `Secret` manifests not committed directly to Git?
- Is the secret scanning feature of the scanner you use (e.g., Trivy's `secret` scanner) actually enabled?
- Do scan output logs avoid re-exposing raw secrets, and is the **revocation/rotation procedure** for discovered credentials executed immediately?
- References: [Kubernetes — Secrets good practices](https://kubernetes.io/docs/concepts/security/secrets-good-practices/), [Checkov — Scanning credentials and secrets](https://www.checkov.io/2.Basics/Scanning%20Credentials%20and%20Secrets.html), [Trivy — Secret scanning](https://trivy.dev/latest/docs/scanner/secret/), [HashiCorp — Manage sensitive data in Terraform](https://developer.hashicorp.com/terraform/language/manage-sensitive-data)

---

## 4. `terraform.tfstate` Is Sensitive Operational Data

**💡 One-line analogy**: Even if the blueprint (`.tf`) only says "install a vault," the completion ledger — **`terraform.tfstate` — records the serial number and initial master password of the actually installed vault in plaintext**.

```mermaid
flowchart LR
    A["Terraform configuration (.tf)"] --> B["terraform plan / apply"]
    B --> C["Remote State (terraform.tfstate)"]
    C --> D["All resource attributes and identifiers"]
    C --> E["🚨 Sensitive values (DB passwords, keys) may be included in plaintext"]
    F["CI worker"] -->|"least privilege"| C
    G["Developer"] -->|"only what business needs"| C
    C --> H["🛡️ S3 encryption · Block Public Access · audit logging · versioning"]
```

### Core principle
- **The real meaning of `sensitive = true`**: Terraform stores resource attributes and identifiers in the `terraform.tfstate` file to map declared code to actual cloud resources. Setting `sensitive = true` on a variable or output **only masks the CLI terminal output; the password or key returned by the provider is still recorded in plaintext JSON inside the `terraform.tfstate` file**.
- **Remote backend and CI artifact security**:
  - Putting `terraform.tfstate` and `.tfstate.backup` files in `.gitignore` to prevent Git commits is the baseline.
  - The remote State shared by the team (e.g., an AWS S3 bucket) must have **storage encryption (SSE-KMS/S3), enforced TLS in transit, S3 Block Public Access enabled, IAM least privilege, access audit logs (CloudTrail/Server Access Log), versioning, and state Locking** all applied.
  - Even if the backend bucket is safe, if the CI pipeline **retains build artifacts and caches for the long term** — `terraform plan` files (`tfplan`) or local state in the working directory — sensitive information can leak through that path.

### Example of a secure Terraform S3 backend declaration
```hcl
terraform {
  backend "s3" {
    bucket       = "my-org-prod-tfstate-bucket"
    key          = "network/terraform.tfstate"
    region       = "ap-northeast-2"
    encrypt      = true
    kms_key_id   = "arn:aws:kms:ap-northeast-2:123456789012:key/..."
    use_lockfile = true # S3 native state locking (older versions use dynamodb_table)
  }
}
```

### What to check
- Are `terraform.tfstate`, `*.tfstate.*`, and plan output files (`tfplan`) containing sensitive values not included in Git repositories or public CI artifacts?
- Are **encryption, Block Public Access (BPA), IAM least privilege, audit logs, and versioning** all configured on the remote backend storage?
- Are developers and operators not mistaking the `sensitive = true` marker in code for state file encryption?
- References: [HashiCorp — Sensitive data in Terraform state](https://developer.hashicorp.com/terraform/language/state/sensitive-data), [AWS — S3 security best practices](https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html)

---

## 5. CI Gates and Exception Lifecycle Management

**💡 One-line analogy**: If you install a security checkpoint but **let everyone through even when the alarm sounds, or never revoke the "temporary pass (exception)" you issued once**, the checkpoint becomes a decoration.

### Core principle
- **Combining change (PR) checks with full checks**: The purpose of putting IaC scanners in CI is to control the conditions under which dangerous declarations reach the deployment stage. Even if only changed files are quickly checked at the PR stage, you must not miss **the impact of Shared Module changes on the multiple environments that reference them**, and you should also run periodic full-repository scans to reflect new rules.
- **Establish a single baseline rather than overlapping multiple scanners**: Checkov, Trivy, and KICS share many overlapping rules, but rule IDs and parsing scopes differ slightly. Rather than unconditionally running all three and drowning in duplicate warnings, it is far more effective to **designate one primary scanner that fits the team's repository format as a clear blocking gate** and add supplementary tools only when gaps are confirmed.
- **Exception (Suppression) lifecycle management**: Inline comments (`#checkov:skip=...`, `#trivy:ignore:...`) and CI allowlists do not mean the vulnerability is gone — they are **a record that "the risk is accepted under compensating controls for a specific period."** You must record **the reason, approver, compensating controls, and expiration date**, and configure CI to fail again automatically once the expiration passes.

```hcl
# ✅ Exemplary inline exception record: rule ID + clear business justification + approval ticket and expiration date
resource "aws_security_group_rule" "public_http_redirect" {
  #checkov:skip=CKV_AWS_260:ALB port 80 is open only for HTTPS (443) redirect (SEC-1042, expires: 2026-12-31)
  type              = "ingress"
  from_port         = 80
  to_port           = 80
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.alb.id
}
```

### What to check
- On high-risk rule violations, does the CI pipeline actually fail and block the merge?
- Do PR change checks and periodic full-repository/shared-module checks run together?
- Do all inline skips and allowlist entries have **reason, approver, and expiration date**, and are scanner versions and policy bundles updated regularly?
- For credential and permission chain assessment in the cloud environment after deployment, continue with [[Cloud Infrastructure Assessment - AWS IAM Privilege Escalation Chain|Cloud Infrastructure Assessment — AWS IAM Privilege Escalation Chain]] and [[Cloud Infrastructure Assessment - Container and Kubernetes Escape|Cloud Infrastructure Assessment — Container and Kubernetes Escape]].
- References: [KICS — CI/CD Integrations](https://docs.kics.io/latest/integrations/), [Trivy — Setting exit codes in CI](https://trivy.dev/latest/docs/configuration/others/#exit-code)