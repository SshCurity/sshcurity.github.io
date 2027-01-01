---
title: Cloud Infrastructure Assessment — AWS IAM Privilege Escalation Chain
description: "A summary of AWS IAM privilege escalation chains — from iam:PassRole combined with compute creation, to policy version manipulation, to policy attachment and inline policy injection — and their defenses."
tags:
  - Cloud Security
  - Vulnerability Assessment
  - AWS
  - IAM
  - Privilege Escalation
---

> [!summary] ⏱️ 5-Second Key Summary
> - **One-line analogy**: Even if a low-level employee never holds the master key directly, **building a robot (EC2, Lambda) that holds the master key and moves on your command, or rewriting the access-rule document (Policy Version)** eventually gets you admin privileges.
> - **Core principle**: AWS IAM privilege escalation doesn't hinge on a single permission — it holds when **a low-privilege principal** + **a privilege-passing/policy-modifying verb** + **a controllable execution environment** connect in one line.
> - **Three attack chains**: ① `iam:PassRole` + compute creation (EC2/Lambda, etc.), ② customer managed policy version manipulation (`CreatePolicyVersion`/`SetDefaultPolicyVersion`), ③ policy attachment and inline policy injection (`Attach*Policy`/`Put*Policy`).
> - **Core defense**: Enforce **target Role ARN scoping + the `iam:PassedToService` condition** on `iam:PassRole`, and fully separate IAM-modifying verbs from general development and service roles.

Where [[Web Vulnerability Assessment Infrastructure Edition - Exposed CI-CD and Cloud Configuration|Web Vulnerability Assessment Infrastructure Edition — CI/CD and Cloud Configuration Exposure]] covered the **entry-level reconnaissance stage** of finding externally exposed configurations and secrets, this post picks up from the low-privilege AWS credentials secured that way and covers the **post-exploitation chain** for verifying whether you can move to a higher role. Privilege escalation doesn't hold just because an access key is valid — the chain only completes when policy evaluation conditions and actually controllable resources line up.

```mermaid
flowchart TD
    Start["🔑 Low-privilege credentials secured<br/>(sts:GetCallerIdentity)"] --> P1 & P2 & P3
    P1["Path 1: Role-passing chain<br/>iam:PassRole + compute creation<br/>(EC2 / Lambda / Glue / SageMaker)"]
    P2["Path 2: Policy version manipulation<br/>iam:CreatePolicyVersion<br/>iam:SetDefaultPolicyVersion"]
    P3["Path 3: Direct policy attachment/writing<br/>iam:AttachUser/RolePolicy<br/>iam:PutUser/RolePolicy"]
    P1 & P2 & P3 --> Gate{"Guardrail check<br/>SCP · Permissions Boundary · explicit Deny"}
    Gate -->|"All pass"| Admin["🚨 Higher privilege obtained (Privilege Escalation)"]
    Gate -->|"Blocked at the ceiling"| Block["🛡️ Chain does not form"]
```

---

## The Three AWS IAM Privilege Escalation Patterns at a Glance

| Pattern | Core IAM Action combination | Required preconditions | Key CloudTrail detection events |
|---|---|---|---|
| **1. Role passing + workload execution** | `iam:PassRole` + `ec2:RunInstances` / `lambda:CreateFunction`, etc. | The target Role's trust policy (`Principal.Service`) matches + the created workload's code/commands are controllable | Role ARN in `requestParameters` of `RunInstances`, `CreateFunction`, etc. |
| **2. Managed policy version tampering/rollback** | `iam:CreatePolicyVersion` or `iam:SetDefaultPolicyVersion` | The target is a **customer managed policy** attached to the current principal (or a Role it can assume) | `CreatePolicyVersion` (`setAsDefault: true`), `SetDefaultPolicyVersion` |
| **3. Policy attachment and inline injection** | `iam:AttachUserPolicy`, `iam:AttachRolePolicy`, `iam:Put*Policy` | The target scope includes the principal itself or a Role/Group it can assume (`sts:AssumeRole`) | `AttachUserPolicy`, `AttachRolePolicy`, `PutUserPolicy`, `PutRolePolicy` |

---

## 1. IAM Policies, Roles, Trust Relationships, and `iam:PassRole`

**💡 One-line analogy**: An **IAM policy** is a building's access rules, a **Role** is a special-duty vest that bundles those rules, a **Trust Policy** is the lending registry, and **`iam:PassRole`** is **the permission to put a high-privilege vest you can't wear yourself onto an agent (EC2, Lambda) you control and send it out**.

### Core principle
AWS permission evaluation doesn't look at just the current principal's identity-based policies — it cross-computes **resource-based policies, Permissions Boundaries, session policies, AWS Organizations SCPs (service control policies), and Explicit Deny** all together. So you can't conclude privilege escalation just because you see an `Allow` in one policy document.

### Four required conditions for the `iam:PassRole` chain to hold
1. **Passing permission**: The principal the attacker holds must be allowed `iam:PassRole` on the high-privilege Role ARN
2. **Service trust**: The target AWS service (e.g., `lambda.amazonaws.com`, `ec2.amazonaws.com`) must be explicitly listed in that high-privilege Role's trust policy (`AssumeRolePolicyDocument`)
3. **Resource creation/modification permission**: Permission to create or modify a workload in that AWS service
4. **Execution control**: A path to put desired code/commands into the created workload, or to extract the issued temporary credentials (or observe execution results)

*(Note: `iam:PassRole` is the permission to hand a role to a service **within the same AWS account**. Moving to another account is a separate domain evaluated through cross-account trust policies and `sts:AssumeRole`.)*

### Vulnerable policy vs. safe defensive policy comparison
```json
// ❌ Vulnerable configuration: any role can be passed to any service
{
  "Effect": "Allow",
  "Action": "iam:PassRole",
  "Resource": "*"
}

// ✅ Safe configuration: restricted so only a specific Role can be passed to a designated service (Lambda)
{
  "Effect": "Allow",
  "Action": "iam:PassRole",
  "Resource": "arn:aws:iam::123456789012:role/AppLambdaExecutionRole",
  "Condition": {
    "StringEquals": {
      "iam:PassedToService": "lambda.amazonaws.com"
    }
  }
}
```

### What to check
- Is the current principal's `iam:PassRole` `Resource` scope a wildcard (`*`) or does it include higher-privilege Role ARNs?
- Does the `Condition` block specify `iam:PassedToService` to prevent passing to unintended compute services?
- Do Permissions Boundaries, session policies, SCPs, or explicit `Deny` statements block the final execution privilege?
- References: [AWS IAM — Grant a user permissions to pass a role to an AWS service](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html), [AWS IAM — Policy evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)

---

## 2. Combining `iam:PassRole` with Compute Creation Permissions

**💡 One-line analogy**: Having only the permission to hand over the master key (`Role`) (`PassRole`) is useless without hands and feet, but **if you also have the permission to assemble a new robot (`Lambda`, `EC2`) that will run your instruction manual (code, scripts)**, you can use the master key's power directly.

```mermaid
flowchart LR
    A["Low-privilege credentials"] --> B{"Do both permissions exist together?"}
    B -->|"① iam:PassRole"| C["Specify a high-privilege Role"]
    B -->|"② Compute creation/invocation"| D["Create a controllable workload"]
    C & D --> E{"Role trust policy (Service) matches +<br/>code/I-O controllable?"}
    E -->|"Yes"| F["The workload runs commands with the high-privilege Role's<br/>temporary credentials"]
    E -->|"No"| G["Chain does not form"]
```

### Core principle
`iam:PassRole` alone can't call any API, but combined with compute service creation/modification verbs whose execution content the assessor controls, the Role's privileges get injected into the execution environment.

### Conditions by major combined service

| Combined service | Required main Action combination | Execution control and verification points |
|---|---|---|
| **AWS Lambda** | `iam:PassRole` + `lambda:CreateFunction` + `lambda:InvokeFunction` (or trigger wiring) | Put high-privilege API call logic in the function code and run it directly. If a high-privilege Role is already attached to an existing function, `lambda:UpdateFunctionCode` alone suffices without `PassRole` |
| **Amazon EC2** | `iam:PassRole` + `ec2:RunInstances` | Specify an **Instance Profile** carrying the high-privilege Role, and control the `UserData` startup script or SSH key/SSM access path to obtain temporary credentials from the IMDS inside the instance |
| **AWS Glue** | `iam:PassRole` + `glue:CreateDevEndpoint` (or Job creation/modification) | Register an SSH public key on the dev endpoint to connect, or run a script to exercise the attached Role's privileges |
| **Amazon SageMaker** | `iam:PassRole` + `sagemaker:CreateNotebookInstance` + `CreatePresignedNotebookInstanceUrl` | Launch a notebook instance with the high-privilege execution Role, then run AWS CLI from the Jupyter terminal with that Role's privileges |

### What to check
- Did you cross-compare the target Role ARNs that `iam:PassRole` allows against the resource/condition scope of the compute creation permissions?
- After workload creation, does an actually permitted control path exist among **code injection, invocation, remote access, and log viewing**?
- Does the Role you're trying to pass actually have higher privileges than the current principal, and does it trust the relevant service principal (`*.amazonaws.com`)?
- References: [AWS IAM — Using and restricting PassRole](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html), [AWS Lambda — Execution role](https://docs.aws.amazon.com/lambda/latest/dg/lambda-intro-execution-role.html), [AWS SageMaker AI — API permissions reference](https://docs.aws.amazon.com/sagemaker/latest/dg/api-permissions-reference.html)

---

## 3. Managed Policy Version Manipulation (`Policy Version`)

**💡 One-line analogy**: You can't change your own badge itself, but you can **publish a 'revised edition (new version)' of the internal rulebook your badge references and designate it as the default rules**, or **roll back an old edition (past version) that once allowed broad permissions to the current one**.

### Core principle
AWS **customer managed policies** don't overwrite the document when it's modified — they manage up to 5 versions (`v1`–`v5`), and one of them is designated as the default version (`IsDefaultVersion: true`) and applied.

### Two attack paths
1. **Creating a new high-privilege version (`iam:CreatePolicyVersion`)**: Passing the `--set-as-default` option with the API call creates the new version and activates it as the default immediately. So **privilege escalation holds with `iam:CreatePolicyVersion` alone, even without `iam:SetDefaultPolicyVersion` permission**. (However, if all 5 versions are already used up, you additionally need `iam:DeletePolicyVersion` permission to delete a non-default version.)
2. **Rolling back to a past high-privilege version (`iam:SetDefaultPolicyVersion`)**: If an operator tightened security by reducing privileges in `v2` but left `v1` — which once allowed broad permissions (`*`) — undeleted, `SetDefaultPolicyVersion` alone can immediately restore the old privileges.

### Commands to check during assessment (read-only inspection)
```bash
# 1. List all versions of the customer managed policy under review (up to 5)
aws iam list-policy-versions --policy-arn arn:aws:iam::123456789012:policy/CustomDevPolicy

# 2. Check the document content of a non-default past version (e.g., v1) for leftover excessive permissions
aws iam get-policy-version \
  --policy-arn arn:aws:iam::123456789012:policy/CustomDevPolicy \
  --version-id v1

# 3. Check whether this policy is attached to the current principal or an assumable role
aws iam list-entities-for-policy --policy-arn arn:aws:iam::123456789012:policy/CustomDevPolicy
```

### What to check
- Is the target policy a **customer managed policy** rather than an unmodifiable AWS managed policy (`arn:aws:iam::aws:policy/...`)?
- Is that policy actually attached to the current principal (User/Role/Group) or a Role the assessor can assume?
- Are broader-than-current permissions left unattended in a non-default past version (`v1`, etc.)?
- References: [AWS IAM — Versioning IAM policies](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_managed-versioning.html), [AWS IAM API — CreatePolicyVersion](https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreatePolicyVersion.html)

---

## 4. Combining Policy Attachment and Inline Policy Modification Verbs

**💡 One-line analogy**: Instead of editing the rulebook, this is **hanging the 'executive access rule card (`AdministratorAccess`, etc.) kept in the safe' directly on your own badge (`Attach*Policy`)**, or **writing 'all access allowed' on a post-it and sticking it on the back of your own badge (`Put*Policy`)**.

### Core principle
`iam:AttachUserPolicy`, `iam:AttachGroupPolicy`, `iam:AttachRolePolicy` — which attach existing managed policies to a principal — and `iam:PutUserPolicy`, `iam:PutGroupPolicy`, `iam:PutRolePolicy` — which write inline policies directly — become immediate privilege escalation paths unless the target principals and allowed policy scopes are restricted.

### Pitfalls and checks often missed during assessment
- **"Attaching to any Role isn't the end of it"**: Even if you can attach an admin policy to a specific Role with `iam:AttachRolePolicy`, **the current principal must actually be able to assume that Role (`sts:AssumeRole`) or control a compute service that runs as that Role** for the chain to complete.
- **Limits of blacklists that only block `AdministratorAccess`**: Even if you block only the `AdministratorAccess` ARN with an SCP or condition statement, you can bypass it by combining other customer managed policies in the account, `PowerUserAccess`, or several partial policies that enable the previous section's `PassRole + compute creation`. The solution isn't a block list but **Permissions Boundaries and a minimum-allow list**.

### What to check
- Are the `Resource` scopes of `Attach*Policy` and `Put*Policy` strictly separated so they don't include the principal itself or higher Roles?
- When allowing a delegated admin to create IAM roles, do you **enforce Permissions Boundary attachment (the `iam:PermissionsBoundary` condition)**?
- Can the current principal actually assume or run as a workload the target Roles it can attach policies to?
- References: [AWS IAM — Adding and removing IAM identity permissions](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_manage-attach-detach.html), [AWS IAM — Permissions boundaries for IAM entities](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)

---

## 5. Chain-Level Assessment Procedure and CloudTrail Detection

**💡 One-line analogy**: The culprit doesn't leave a single footprint called 'key handover (`PassRole`)'. You can only catch them by reading the work order for **'what kind of robot they built (`CreateFunction`/`RunInstances`) and what key (Role ARN) they put inside it'**.

### Four-step practical assessment workflow
1. **Fix the starting principal**: Use `aws sts get-caller-identity` to confirm the current IAM User or Assumed Role ARN and account ID.
2. **Map effective permissions and ceilings**: Collect the managed/inline policies attached to the principal, group policies, all policy versions, and together the ceilings — **Permissions Boundary** and **SCP**.
3. **Verify chain connectivity**: Rather than the presence of a single dangerous verb, cross-check whether `starting principal → Role/Policy to pass/modify → execution service → path to obtain results` connects unbroken. *(The IAM Policy Simulator is useful for first-pass filtering, but it doesn't represent resource policies, SCPs, or runtime network conditions in full, so the final context needs a separate check.)*
4. **Derive the minimal defense point**: Along with the full chain picture, the report states **"which single condition statement, if added, breaks this chain most safely"**.

### Key cautions for CloudTrail detection
- **There is no standalone `PassRole` event**: `iam:PassRole` isn't an API call — it's a permission check performed internally when calling other APIs. So searching CloudTrail for `eventName == "PassRole"` returns nothing.
- **The correct detection method**: Watch the **`requestParameters.role` or `requestParameters.iamInstanceProfile`** fields of `RunInstances`, `CreateFunction`, `UpdateFunctionConfiguration`, `CreateDevEndpoint`, `CreateNotebookInstance` events for unusual high-privilege Role ARNs, and bundle `CreatePolicyVersion`, `SetDefaultPolicyVersion`, `Attach*Policy`, `Put*Policy` events into real-time alerts.

### What to check
- Does the assessment report prove **starting principal → target Role/Policy → execution service → impact** as a one-line chain, rather than a simple permission list?
- Do the CloudTrail detection rules watch **the Role parameter of compute creation events and IAM modification events** rather than the `PassRole` string?
- To see next how credentials are stolen from inside containers or EC2, also refer to [[Cloud Infrastructure Assessment - Credential Theft via IMDS SSRF|Cloud Infrastructure Assessment — Credential Theft via IMDS SSRF]] and [[Cloud Infrastructure Assessment - Container and Kubernetes Escape|Cloud Infrastructure Assessment — Container and Kubernetes Escape]].
- References: [AWS IAM — PassRole actions in CloudTrail logs](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html#id_roles_use_passrole_ct), [AWS CloudTrail — Logging IAM and AWS STS API calls](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html), [AWS IAM — Testing policies with the IAM policy simulator](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_testing-policies.html)