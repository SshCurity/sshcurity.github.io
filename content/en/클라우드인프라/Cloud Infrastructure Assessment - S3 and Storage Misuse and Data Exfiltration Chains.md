---
title: Cloud Infrastructure Assessment — S3 and Storage Misuse and Data Exfiltration Chains
description: "A summary of the conditions under which S3 Block Public Access, bucket policies/ACLs, and Presigned URL/SAS tokens overlap and lead to data exfiltration, along with the core defense principles."
tags:
  - Cloud Security
  - Vulnerability Assessment
  - AWS
  - S3
  - Data Exfiltration
---

> [!summary] ⏱️ 5-Second Key Summary
> - **One-line analogy**: When the **emergency shutter (Block Public Access)** outside the warehouse is raised, and either an **'anyone may enter' rule (bucket policy/legacy ACL)** is posted on the warehouse door, or a **time-limited access pass with too long an expiration (Presigned URL/SAS token)** leaks outside, the data inside the warehouse gets exfiltrated.
> - **Core principle**: S3 data exposure doesn't hinge on a single flag alone — it holds when **`Block Public Access (account/bucket)` + `Object Ownership (whether ACLs are enabled)` + `bucket policy/ACL/IAM policy` + `Presigned URL delegation scope`** are cross-evaluated and a final `Allow` is issued.
> - **Core defense**: Take as the baseline principle **full activation of all four account/bucket-level Block Public Access settings + disabling ACLs with `Bucket owner enforced` + minimizing Presigned URL/SAS token expiration and blocking log exposure**.

If [[Web Vulnerability Assessment Infrastructure Edition - Exposed CI-CD and Cloud Configuration|Web Vulnerability Assessment Infrastructure Edition — CI/CD and Cloud Configuration Exposure]] was the **entry-level reconnaissance stage** of finding externally visible buckets and exposed configurations, this post analyzes the **post-exploitation stage** — under what conditions the policies, ACLs, and delegated URLs of already-identified storage lead to actual data access. Rather than stopping at checking a single public-access indicator, it distinguishes the points where multiple permission layers intersect from the valid scope after a link has leaked, and looks at the boundary where a data exfiltration chain holds.

```mermaid
flowchart TD
    Req["🔍 S3 object access request<br/>(anonymous · other AWS account · Presigned URL)"] --> DenyCheck{"① Explicit Deny<br/>SCP · VPC Endpoint · bucket policy"}
    DenyCheck -->|"Deny exists"| Block1["🛡️ Access blocked"]
    DenyCheck -->|"No Deny"| Path{"② Which access path?"}
    Path -->|"public bucket policy / legacy ACL"| BPA{"③ Passes Block Public Access (4 settings) and<br/>Object Ownership (ACLs disabled)?"}
    BPA -->|"blocked by higher-level BPA or ACLs ignored"| Block2["🛡️ Public access does not hold"]
    BPA -->|"BPA off + public policy/ACL valid"| Allow1["🚨 Public data exposure holds<br/>(ListBucket / GetObject / PutObject)"]
    Path -->|"Presigned URL / cross-account IAM"| SignCheck{"③ Valid permissions of the signing principal (Role/User) +<br/>expiration (Expires · signatureAge) valid?"}
    SignCheck -->|"insufficient permissions or expired"| Block3["🛡️ Delegated access blocked"]
    SignCheck -->|"valid"| Allow2["🚨 Regardless of BPA,<br/>signed object exfiltration holds"]
```

---

## Storage Permission Model Comparison at a Glance

| Permission/control layer | Analogy and role | Scope of effect and key features | Most common misconception during assessment |
|---|---|---|---|
| **Block Public Access (BPA)** | The **integrated safety shutter** outside the warehouse | Overrides and blocks public ACLs and public bucket policies at the account, bucket, and access point levels (4 detailed settings) | "Turning BPA off immediately makes the bucket public" (❌ exposure only happens if an existing public policy/ACL is present) |
| **Bucket Policy** | The **official access rulebook** posted on the warehouse's main gate | A bucket-level JSON resource policy. Fine-grained control over anonymous (`*`), cross-account, VPC conditions, etc. | "If `ListBucket` is denied, files can't be read either" (❌ if you know the key name, download is possible as long as `GetObject` alone is open) |
| **Legacy ACL (Access Control List)** | The **old-fashioned key cabinet** once hung on every room and item | Bucket/object-level legacy permissions. Currently, disabling them with `Bucket owner enforced` is the standard | "`AuthenticatedUsers` means only our company employees" (❌ it means **every AWS account in the world**) |
| **Presigned URL / Azure SAS** | A **time-limited temporary invitation (Bearer Token)** handed to an outsider | Borrows the issuer's permissions to allow a specific object/action via a single URL until the expiration time | "Keeping BPA on also blocks Presigned URL leaks" (❌ since it's a properly signed request, BPA doesn't block it) |

---

## 1. Roles of Bucket Policies, ACLs, and Presigned URLs

**💡 One-line analogy**: The **bucket policy** is the **official access rule** applied to the entire building, the **ACL** is the **individual key cabinet** once attached to each item, **Block Public Access** is the **external security shutter** that blocks things once more from the outside even if the door is accidentally left open, and the **Presigned URL** is a **time-limited bearer invitation** that anyone holding it can use during its validity period.

### Core principle
- **Multi-layer cross-evaluation**: Whether S3 access is possible is the result of evaluating **IAM identity-based policies, bucket/access point policies, ACLs, Block Public Access (account/bucket), organization policies (SCP), and Explicit Deny** together. Therefore, a single fragmentary observation like "the ACL is public" or "Block Public Access is off" is not sufficient — exposure only holds when an actual allow path to the object exists and is not blocked at a higher layer.
- **Meaning of lifting the security shutter (BPA)**: Turning off a single Block Public Access setting does not by itself create a new allow policy, but it **can reawaken a public bucket policy or public ACL that was mistakenly left in place in the past, making a single configuration change the final trigger for exposure**.
- **Difference between modern defaults and legacy environments**: New S3 buckets are public-blocked (BPA enabled) by default, and **Object Ownership** also defaults to `Bucket owner enforced`, so ACLs are entirely disabled. On the other hand, in environments where ACLs have been re-enabled for old buckets or compatibility reasons, two permission models — policy and ACL — operate simultaneously, so the current effective settings must be inspected as a set.

### What to check
- Have you confirmed which is the most restrictive value among account/bucket/access-point-level Block Public Access and organization policies (SCP)?
- Have you inspected the bucket policy's public `Principal`/`Condition`, Object Ownership mode, and ACL activation status as one set?
- Have you distinguished Presigned URLs from general anonymous public settings and separately recorded the allowed actions, target objects, issuing principal, and expiration time?
- References: [AWS S3 — Access control in Amazon S3](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-management.html), [AWS S3 — Controlling ownership of objects and disabling ACLs](https://docs.aws.amazon.com/AmazonS3/latest/userguide/about-object-ownership.html), [AWS S3 — Download and upload objects with presigned URLs](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-presigned-url.html)

---

## 2. Boundaries of the Four Block Public Access Settings

**💡 One-line analogy**: Block Public Access is not a single-button switch but a control panel made of **four individual locks: 'no new legacy key cabinets allowed in (`BlockPublicAcls`)', 'ignore existing legacy key cabinets (`IgnorePublicAcls`)', 'no posting new public rules (`BlockPublicPolicy`)', 'block existing public rules (`RestrictPublicBuckets`)'**.

```mermaid
flowchart TD
    A["Check account/organization/bucket BPA"] --> B{"Is there a public allow in a policy or ACL?"}
    B -->|"No"| C["Public access does not hold from BPA being off alone"]
    B -->|"bucket policy public"| D{"BlockPublicPolicy /<br/>RestrictPublicBuckets in effect"}
    B -->|"ACL public"| E{"BlockPublicAcls /<br/>IgnorePublicAcls in effect"}
    D & E --> F["Cross-evaluate with higher-level policies (account BPA · SCP)<br/>and explicit Deny"]
    F -->|"final allow"| G["🚨 Public access holds"]
    F -->|"blocked"| H["🛡️ Public access does not hold"]
```

### Core principle: The exact role of the 4 detailed settings

| BPA detailed flag | What it controls | Exact behavior when `true` | What to watch for when `false` |
|---|---|---|---|
| **`BlockPublicAcls`** | **New** public ACLs | Rejects `PUT` requests that include a public ACL when newly uploading or modifying | **Cannot delete or ignore existing public ACLs already stored** |
| **`IgnorePublicAcls`** | **Existing + new** public ACLs | Completely ignores all public ACLs stored on buckets/objects during permission evaluation | If this value is turned off, public ACLs left over from the past immediately regain effect |
| **`BlockPublicPolicy`** | **New** public bucket policies | Rejects saving or modifying a bucket policy if it is evaluated as allowing public access | **Does not automatically delete existing public bucket policies already applied** |
| **`RestrictPublicBuckets`** | **Existing** public bucket policies | Even for buckets with public policies, blocks public/cross-account access other than AWS services and the account owner | If this value is turned off, existing public bucket policies left in place actually allow external access |

- **Account-level vs bucket-level evaluation**: Of the account-wide BPA and individual bucket BPA, **the more restrictive side (`true`) always takes precedence**. Therefore, even if BPA appears off on an individual bucket screen, it is not public if the account-level BPA is on; conversely, turning off a specific flag when there is no account-level block can activate a hidden past policy.

### What to check
- Have you collected **all four boolean values at both the account level and the bucket level**, rather than lumping the four settings into a single `On/Off`?
- Is there no history of only the block settings being changed while a public policy or public ACL was already in place in the past?
- For exceptions that require public access such as static web hosting, have you prioritized reviewing CloudFront OAC (Origin Access Control) and thoroughly separated sensitive objects and buckets?
- References: [AWS S3 — Blocking public access to your Amazon S3 storage](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html), [AWS S3 — Configuring block public access settings for your S3 buckets](https://docs.aws.amazon.com/AmazonS3/latest/userguide/configuring-block-public-access-bucket.html)

---

## 3. Legacy ACL `AuthenticatedUsers` and `AllUsers`

**💡 One-line analogy**: If `AllUsers` means **"anyone passing by in the world anywhere"**, then `AuthenticatedUsers` does not mean **"holders of our company employee badges"** but rather **"everyone in the world who has merely signed up for a free Amazon (AWS) membership"**. Opening it while trusting only the name means opening the warehouse to attackers worldwide.

### Core principle
- **The trap of `AllUsers` vs `AuthenticatedUsers`**:
  - **`AllUsers` (`http://acs.amazonaws.com/groups/global/AllUsers`)**: Anyone in the world can access, including unsigned anonymous requests.
  - **`AuthenticatedUsers` (`http://acs.amazonaws.com/groups/global/AuthenticatedUsers`)**: The name makes it easy to mistake for "logged-in users of our organization," but it actually means **every AWS user in the world who has signed a request with their own personal AWS account**. Since anyone can create an AWS account, for sensitive data it is effectively no different from fully public.
- **Risks of write (`WRITE`) and ACL permissions (`READ_ACP`/`WRITE_ACP`)**: Not only read (`READ`) exposure — leaving `WRITE` open on a bucket ACL allows third parties to upload arbitrary objects (integrity destruction, malicious file distribution, storage cost bombs) or delete objects, and if `WRITE_ACP` or `FULL_CONTROL` is open, an attacker can rewrite the ACL itself and take all permissions.
- **Actual preconditions for it to hold**: However, this path only holds **when ACLs actually participate in evaluation**. If Object Ownership is `Bucket owner enforced` or `IgnorePublicAcls: true` is in effect, even if group URIs remain in the ACL document, they are actually ignored, so residual settings and actual exploitability must be reported separately.

### Commands to check during assessment
```bash
# 1. Check Object Ownership (if BucketOwnerEnforced, ACLs are disabled)
aws s3api get-bucket-ownership-controls --bucket <bucket-under-review>

# 2. Check whether the bucket ACL contains AllUsers or AuthenticatedUsers group URIs
aws s3api get-bucket-acl --bucket <bucket-under-review>
```

### What to check
- Have you accurately distinguished `AllUsers` from `AuthenticatedUsers` in the ACL Grantee URIs and confirmed the granted permissions (`READ`, `WRITE`, `READ_ACP`, `WRITE_ACP`, `FULL_CONTROL`)?
- Have you cross-verified whether the ACL is actually disabled/ignored due to Object Ownership (`Bucket owner enforced`) and `IgnorePublicAcls`?
- If there is no legacy reason, have you switched all buckets to `Bucket owner enforced` to permanently disable ACLs?
- References: [AWS S3 — Access control list overview](https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html), [AWS S3 — Configuring ACLs](https://docs.aws.amazon.com/AmazonS3/latest/userguide/managing-acls.html)

---

## 4. Misuse of Presigned URLs and Azure SAS Tokens

**💡 One-line analogy**: Presigned URLs and SAS tokens are **bearer delegation documents pre-stamped with "open vault door #3 with my permissions for whoever holds this link."** Even if the warehouse's external shutter (BPA) is down, **it passes because it's a delegation document stamped and sent by an official employee**, and if this link leaks into a chat room or logs, anyone can take items out until the expiration ends.

### Core principle
- **How delegated URLs work and their limits**:
  - **S3 Presigned URL**: A URL that pre-signs a specific S3 action (`GetObject`, `PutObject`, etc.), object key, and expiration time with the issuer's (IAM User or Role) credentials and includes them as query parameters. The recipient can access it with the URL alone without AWS credentials, and **since it's a properly signed request, Block Public Access does not block it.**
  - **Rules determining valid time**: A Presigned URL created with AWS CLI/SDK (SigV4) can be set for up to **7 days (604,800 seconds)**, but if signed with STS temporary credentials (e.g., EC2/Lambda Role), it expires at **whichever comes first — the URL expiration time or the signing principal's session expiration time**.
- **Defensive guardrails (`s3:signatureAge` and network conditions)**:
  - Using the `s3:signatureAge` condition key in a bucket policy or IAM policy (e.g., rejecting signatures older than 15 minutes) allows invalidating a 7-day Presigned URL that a developer accidentally issued from code shortly after issuance.
  - If it's for transfer between internal systems, combining `aws:SourceIp`, `aws:SourceVpc`, and `aws:SourceVpce` conditions can prevent the URL from being used on other networks even if it leaks outside.
- **Comparison with Azure Storage SAS (Shared Access Signature)**:
  - Azure's SAS tokens have the same structure — delegating by including the target resource, permissions (`r`, `w`, `d`, `l`, etc.), start time, and expiration time in the query string.
  - Excessively long expiration times, excessive permissions (`racwdl`), missing `sip` (allowed IP) or `spr=https`, and indiscriminate issuance of account-key-based SAS are the main risk factors. Microsoft recommends **Microsoft Entra ID-based User Delegation SAS**, short validity periods, and account-level SAS expiration policy settings.

### Example: Enforcing a maximum Presigned URL validity period (15 minutes) with a bucket policy
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyPresignedUrlOlderThan15Minutes",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:*",
      "Resource": "arn:aws:s3:::my-sensitive-bucket/*",
      "Condition": {
        "NumericGreaterThan": {
          "s3:signatureAge": 900000
        },
        "StringEquals": {
          "s3:authType": "REST-QUERY-STRING"
        }
      }
    }
  ]
}
```

### What to check
- Are the **target object scope, allowed methods (`GET`/`PUT`), issuing credential type (long-term key vs STS temporary session), and expiration time** of Presigned URLs/SAS tokens minimized to match actual business duration?
- Are `s3:signatureAge` and network conditions, or Azure SAS's `sip`, HTTPS-only, and User Delegation SAS applied?
- Are raw delegated URLs not recorded or exposed as-is in frontend URL parameters, web server access logs, error trackers, or customer support tickets, and is a **signing credential revocation/rotation** procedure prepared in case of a leak?
- References: [AWS S3 — Download and upload objects with presigned URLs](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-presigned-url.html), [AWS Prescriptive Guidance — Establishing guardrails and monitoring for presigned URLs](https://docs.aws.amazon.com/prescriptive-guidance/latest/presigned-url-best-practices/introduction.html), [Microsoft Learn — Grant limited access to Azure Storage resources using SAS](https://learn.microsoft.com/en-us/azure/storage/common/storage-sas-overview)

---

## 5. Verifying and Detecting Data Exfiltration Chains

**💡 One-line analogy**: Being able to enter the vault room doesn't mean the vault door is open; conversely, **there are cases where the list of items inside the room (`ListBucket`) is hidden, but if you already know the item numbers in advance and just reach in (`GetObject`), you can take them out.** And an assessor must not **put actual customer cash in a bag and carry it outside** to prove that the vault opens.

### Core principle
- **Separate evaluation of `s3:ListBucket` and `s3:GetObject`**:
  - `s3:ListBucket` (targeting the bucket ARN) is the permission to query the list of files in a bucket, and `s3:GetObject` (targeting `bucketARN/*`) is the permission to download actual file contents.
  - Even if listing (`ListBucket`) is blocked with `AccessDenied`, if file paths (Key patterns) are exposed in web page sources or mobile app static analysis and `GetObject` is open, the data exfiltration chain holds as-is.
- **Safe assessment ethics and verification methods**: In an approved assessment, first narrow down candidates with policy/configuration queries, and when access verification is needed, confirm minimally only with **harmless canary objects or metadata (`head-object`) prepared by the system owner**. Mass-downloading production customer data and storing it on a local PC can itself cause a secondary exfiltration incident, so it must be avoided at all costs.
- **Ensuring detection and visibility**:
  - General CloudTrail Management Events only record bucket creation and policy changes — **individual file downloads (`GetObject`) and uploads (`PutObject`) are not recorded.**
  - Therefore, for important buckets, you must enable **CloudTrail S3 Data Events** or **S3 Server Access Logging** to track who called which object or Presigned URL and when, and running **Amazon Macie** alongside can automatically identify the distribution of sensitive information (PII, credentials) in buckets and their public exposure status.

### Commands to check settings during assessment (read-only inspection)
```bash
# 1. Check the four Block Public Access settings for the account and bucket
aws s3control get-public-access-block --account-id 123456789012
aws s3api get-public-access-block --bucket <bucket-under-review>

# 2. Check the public status (IsPublic) of the bucket policy as determined by AWS and the raw policy text
aws s3api get-bucket-policy-status --bucket <bucket-under-review>
aws s3api get-bucket-policy --bucket <bucket-under-review>
```

### What to check
- Have you evaluated `ListBucket` and per-object `GetObject`/`PutObject` allowances separately, and limited actual verification to approved canary objects?
- Even after blocking public access (BPA), are there no bypass paths remaining such as **Presigned URLs, cross-account roles (`sts:AssumeRole`), VPC endpoint policies, or S3 access points**?
- Are **CloudTrail Data Events or S3 Server Access Logs** enabled on important buckets so that abnormal mass downloads and external IP access can be detected?
- References: [AWS S3 — Logging with CloudTrail](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html), [AWS S3 — Logging requests with server access logging](https://docs.aws.amazon.com/AmazonS3/latest/userguide/ServerLogs.html), [Amazon Macie — Discovering sensitive data](https://docs.aws.amazon.com/macie/latest/user/discovery-jobs.html)