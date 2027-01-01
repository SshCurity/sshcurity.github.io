---
title: Cloud Infrastructure Assessment — Container and Kubernetes Escape
description: "A summary of the conditions under which containers escape to nodes and clusters through docker.sock/hostPath mounts, privileged mode, dangerous RBAC, and Kubelet API exposure, along with the core defense principles."
tags:
  - Cloud Security
  - Vulnerability Assessment
  - Kubernetes
  - Container
  - RBAC
---

> [!summary] ⏱️ 5-Second Key Summary
> - **One-line analogy**: A container is a room partitioned by thin **drywall partitions** inside the same building (the host kernel). If you leave a **direct switch to the building's central control room (`docker.sock`/`hostPath`)** inside the room, or **tear out the partitions entirely (`privileged`/`hostPID`)**, or leave the **master badge issuer (`over-privileged RBAC`)** unattended, an intruder inside the room takes over the entire building.
> - **Core principle**: For a container/Pod compromise to spread into full host node or cluster takeover, at least one linking chain is needed: **① host volume/runtime socket exposure, ② kernel isolation removal (`privileged`, host namespaces, Capabilities), ③ dangerous RBAC verb combinations, ④ Kubelet API (10250) missing authentication**.
> - **Core defense**: Apply **Pod Security Standards (`Restricted`) enforcement + banning runtime socket mounts + disabling service account token automount with RBAC least privilege + disabling Kubelet anonymous authentication (`--anonymous-auth=false`)**.

If [[Web Vulnerability Assessment Infrastructure Edition - Exposed CI-CD and Cloud Configuration|Web Vulnerability Assessment Infrastructure Edition — CI/CD and Cloud Configuration Exposure]] was the entry-level reconnaissance stage of finding externally exposed configurations and secrets, this post covers the **post-exploitation chain** — checking whether an already-secured low-privilege container or Pod can move toward the host and cluster. Where [[Cloud Infrastructure Assessment - Credential Theft via IMDS SSRF|Cloud Infrastructure Assessment — Credential Theft via IMDS SSRF]] covers the path of obtaining role credentials from cloud metadata, this post looks at **a separate stage that extends beyond the container/Pod isolation boundary into host control or Kubernetes cluster privileges**.

```mermaid
flowchart TD
    Start["📦 Inside a compromised container / Pod<br/>(initial foothold secured)"] --> P1 & P2 & P3 & P4
    P1["Path 1: Host volume/socket exposure<br/>hostPath mounts<br/>(docker.sock · containerd.sock · /etc)"]
    P2["Path 2: Kernel isolation weakened<br/>privileged: true · CAP_SYS_ADMIN<br/>hostPID · hostNetwork"]
    P3["Path 3: K8s RBAC privilege escalation<br/>ServiceAccount token + dangerous verbs<br/>(secrets · pods/exec · bind · escalate · impersonate)"]
    P4["Path 4: Node Kubelet API exposure<br/>port 10250 reachable +<br/>anonymous-auth=true + permissive authorization"]
    P1 & P2 & P4 --> Node["🖥️ Worker node (Host OS) control seized"]
    P3 --> Cluster["👑 Full Kubernetes cluster privileges seized"]
    Node -->|"node credentials/secrets collected"| Cluster
```

---

## Container/K8s Escape and Expansion Paths at a Glance

| Boundary segment | Key conditions that create the risk | Actual impact when it holds | Top-priority defense control |
|---|---|---|---|
| **1. Container → host runtime** | A writable runtime socket (`docker.sock`, `containerd.sock`) or host `/`, `/etc` mounted via `hostPath` | Commanding the host daemon to create a new privileged container instantly grants host root privileges | Ban runtime socket mounts entirely; use Kaniko/BuildKit rootless for CI builds |
| **2. Pod → host kernel/namespaces** | Combination of `privileged: true`, `hostPID: true`, `hostNetwork: true`, `CAP_SYS_ADMIN`, etc. | Direct mounting of host disk devices, intrusion into host process and network spaces | Enforce the Pod Security Admission `Restricted` profile; isolate exception workloads on dedicated nodes |
| **3. Service account → cluster API** | The SA token mounted in the Pod allows `get secrets`, `create pods`, `pods/exec`, `bind`, `escalate`, `impersonate` | Stealing other Pods' secrets, creating high-privilege Pods and executing commands to escalate to cluster admin | Default `automountServiceAccountToken: false`; remove RBAC wildcards (`*`) |
| **4. Network → Kubelet (10250)** | Port 10250 network-reachable + `--anonymous-auth=true` + permissive authorization such as `AlwaysAllow` | Listing all Pods on the node and executing remote container commands (`/run`) without authentication | `--anonymous-auth=false`, `--authorization-mode=Webhook`, node firewall controls |

---

## 1. Container Isolation and RBAC — Partition Walls and Access Card Tables

**💡 One-line analogy**: If a virtual machine (VM) is a **standalone building with its own entirely separate foundation work**, a container is **a room partitioned inside a single building frame (the host Linux kernel) by thin drywall partitions (Namespaces, cgroups)**. And Kubernetes **RBAC** is the **access permission table that records which facilities inside the building each room's employee badge (ServiceAccount token) can operate**.

### Core principle
- **The essence of kernel sharing and isolation**:
  - **Namespaces** hide the view of processes (`PID`), network (`NET`), and filesystem mounts (`MNT`) visible from each room, **cgroups** limit the CPU and memory each room can use, and **Seccomp, AppArmor, and Capabilities** limit the system calls and privileges a container can request from the host kernel.
  - So code running inside a container does not automatically compromise the host, but when combined with **settings that punch holes in the partitions (dangerous mounts, privilege flags) or kernel vulnerabilities**, the host OS boundary collapses immediately.
- **The structure of RBAC (Role-Based Access Control)**:
  - If the **ServiceAccount token** mounted inside the Pod (`/var/run/secrets/kubernetes.io/serviceaccount/token`) is the ID badge, then **`Role`s and `ClusterRole`s** are the lists of allowed targets (Resources) and actions (Verbs), and **`RoleBinding`s and `ClusterRoleBinding`s** are the hooks that connect those permission lists to specific badges.
  - Even if a role name looks benign like `developer` or `viewer`, or is scoped only to a specific namespace (`Role`), the combination of allowed **Resources and Verbs** can become a ladder that jumps to full cluster or node privileges.

### What to check
- Have you checked the Pod security context (`securityContext`) settings and whether service account token automount (`automountServiceAccountToken`) is enabled?
- Rather than looking only at role names, have you cross-analyzed the actual RBAC rules' **resource (`resources`), subresource (`pods/exec`, etc.), and verb (`verbs`) combinations**?
- On the premise that the host kernel is shared, have you checked for additionally opened mounts, Capabilities, and host namespaces?
- References: [Kubernetes — Container runtimes](https://kubernetes.io/docs/setup/production-environment/container-runtimes/), [Kubernetes — Control API access using RBAC authorization](https://kubernetes.io/docs/reference/access-authn-authz/rbac/)

---

## 2. `docker.sock` and `hostPath` — When the Host Control Plane Is Placed Inside a Pod

**💡 One-line analogy**: It is like plugging a **'direct port to the central master console (`docker.sock` / `containerd.sock`)' — capable of building and tearing down the walls of the entire building — into the wall of the small room (Pod) a tenant occupies**.

```mermaid
flowchart LR
    A["Compromised Pod"] --> B{"Runtime socket or<br/>sensitive host path exposed via hostPath?"}
    B -->|"No"| C["🛡️ Host control not possible via this path alone"]
    B -->|"Yes (writable socket/path)"| D["Control of the host container runtime API<br/>or host configuration files"]
    D --> E["Request to create a new privileged workload<br/>that mounts the host root (/)"]
    E --> F["🚨 Complete takeover of host file and process boundaries"]
```

### Core principle
- **Runtime sockets = host `root` privileges**: Unix domain sockets like `/var/run/docker.sock`, `/run/containerd/containerd.sock`, and `/var/run/crio/crio.sock` are not simple files but **API channels that issue commands directly to the host's container daemon**. Mounting such a socket into a Pod via `hostPath` lets an attacker inside the Pod ask the host daemon to **"spin up a new privileged container that mounts the host's root filesystem (`/`)"**, instantly taking over the entire host.
- **Other dangerous `hostPath` mounts**: Even without a socket, mounting the host's `/`, `/etc`, `/var/log` (symlink abuse possible), `/root`, or `/var/lib/kubelet` in writable state (no `readOnly`) allows tampering with or stealing `/etc/crontab`, `/etc/shadow`, SSH keys, or Pod certificates and tokens.
- **Safe assessment method**: In practice, you can sufficiently prove the chain holds **without actually spinning up a new container on the host or overwriting files via the socket — just by checking the `hostPath` paths, `readOnly` status, and socket access permissions in the Pod spec (`kubectl get pods -o yaml`) and the container's internal `mount` list**.

### What to check
- Have you exhaustively checked the `hostPath` paths and `readOnly: true` settings of all workloads in the cluster, especially Docker, containerd, and CRI socket exposure?
- Have you identified which RBAC principals can create or modify Pods that use `hostPath`?
- Do policy engines such as Pod Security Admission (PSA), Kyverno, or OPA Gatekeeper block arbitrary `hostPath` volume mounts before deployment?
- References: [Kubernetes — Volumes: hostPath](https://kubernetes.io/docs/concepts/storage/volumes/#hostpath), [Kubernetes — Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)

---

## 3. Isolation Broken by `privileged`, `hostPID`, and `hostNetwork`

**💡 One-line analogy**: `privileged: true` is **tearing down all the partitions inside the room and merging it with the host's living room**; `hostPID` is **a glass window looking into every person's movement (process) in the living room**; and `hostNetwork` is **a setting that lets the room share the living room's internal private telephone network as-is**.

### Core principle: Comparison of isolation boundaries each setting breaks

| Setting | Isolation boundary that collapses | Risk when enabled alone and blast radius when combined |
|---|---|---|
| **`privileged: true`** | All Linux Capabilities + device (`/dev/*`) access control + AppArmor/Seccomp neutralized | **Very close to a host escape even alone.** From inside the container, you can directly `mount` host disk devices (`/dev/sda1`, `/dev/nvme0n1p1`, etc.) or execute host commands via cgroup `release_agent` or kernel module loading |
| **`hostPID: true`** | Process ID (PID) namespace | The container can see the host's entire process list and environment variables (`/proc/<pid>/environ`). Combined with `CAP_SYS_PTRACE` or root privileges, this enables code injection into and escape via host processes |
| **`hostNetwork: true`** | Network stack, interfaces, and localhost (`127.0.0.1`) | Direct access to internal services listening only on the host's loopback (`127.0.0.1`), the Kubelet port, and cloud IMDS (bypassing `HopLimit=1`), plus sniffing network traffic |
| **`hostIPC: true`** | Inter-process communication (IPC) shared memory | Access to shared memory segments of the host or other Pods sharing `hostIPC` |
| **`CAP_SYS_ADMIN`, etc.** | Individual kernel privileges (Capabilities) | Even without `privileged`, opening `CAP_SYS_ADMIN` (mounting, etc.), `CAP_SYS_PTRACE`, `CAP_SYS_MODULE`, or `CAP_DAC_READ_SEARCH` enables breaking the host boundary |

- **Applying Pod Security Standards (PSS)**: Kubernetes' **Restricted** profile fully bans the host namespace sharing and `privileged` containers above, drops all Capabilities (`drop: ["ALL"]`), and requires `allowPrivilegeEscalation: false`. System Pods that genuinely need exceptions, like CNI or monitoring DaemonSets, should not be mixed with general application namespaces but isolated in dedicated namespaces with minimal operating principals.

### Example of a safe Pod `securityContext` declaration (Restricted baseline)
```yaml
securityContext:
  runAsNonRoot: true
  seccompProfile:
    type: RuntimeDefault
containers:
  - name: app
    image: example/app:1.0
    securityContext:
      allowPrivilegeEscalation: false
      privileged: false
      readOnlyRootFilesystem: true
      capabilities:
        drop:
          - ALL
```

### What to check
- Have you checked the `privileged`, `hostPID`, `hostIPC`, `hostNetwork`, and `allowPrivilegeEscalation` values together with any added `capabilities.add` list?
- Have you distinguished whether such exception settings are truly needed system daemons or habitually attached to general web/application Pods?
- Is Pod Security Admission (`enforce: restricted` or `baseline`) applied to the namespace so violating Pods are blocked before deployment?
- References: [Kubernetes — Linux Kernel Security Constraints](https://kubernetes.io/docs/concepts/security/linux-kernel-security-constraints/), [Kubernetes — Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)

---

## 4. Dangerous RBAC Verb Combinations

**💡 One-line analogy**: If AWS IAM has `iam:PassRole` and policy attachment chains, Kubernetes RBAC has its own five privilege escalation ladders: **'opening the vault (`get secrets`)', 'assembling a new robot holding the master key (`create pods`)', 'remote access into someone else's room (`pods/exec`)', 'forging another person's badge (`impersonate`)', and 'sticking admin privilege stickers directly onto your own badge (`bind`/`escalate`)'**.

```mermaid
flowchart TD
    A["🔑 Low-privilege service account (ServiceAccount)"] --> B{"Allowed RBAC resource/verb combinations"}
    B --> C["get / list / watch<br/>secrets"]
    B --> D["create / patch<br/>pods · deployments · daemonsets<br/>or create pods/exec"]
    B --> E["impersonate<br/>users · groups · serviceaccounts"]
    B --> F["bind / escalate<br/>roles · clusterroles"]
    C --> G["🚨 Stealing other service account tokens and<br/>application secrets"]
    D --> H["🚨 Creating Pods with high-privilege SAs · hostPath<br/>or executing commands in existing Pods"]
    E --> I["🚨 API requests as higher principals<br/>such as system:masters"]
    F --> J["🚨 Bypassing the ceiling of held privileges to<br/>bind or modify admin Roles"]
```

### Core principle: The 5 high-risk RBAC patterns
1. **`get` / `list` / `watch` on `secrets`**: Directly reads other high-privilege credentials and secrets stored in the namespace or cluster. *(Note: even with only `list` or `watch` permission, the response body includes the `data` values of entire Secrets, so the full plaintext leaks just as with `get`.)*
2. **Workload creation (`create/patch pods`, `deployments`, `daemonsets`) and `create pods/exec`**:
   - If you can create or modify Pods or controllers, you can specify a higher-privilege `serviceAccountName` in the same namespace (the K8s version of `PassRole`) or spin up Pods with `hostPath`/`privileged` to escalate privileges.
   - With `create` on `pods/exec`, you can enter other already-running high-privilege Pods and execute commands.
3. **`impersonate` (`users`, `groups`, `serviceaccounts`)**: Attaching `Impersonate-User` or `Impersonate-Group: system:masters` headers to API requests lets you masquerade as another admin principal and execute commands.
4. **`bind` and `escalate` (`roles`, `clusterroles`)**: Kubernetes by default blocks "creating, modifying, or binding Roles with privileges greater than those you currently hold." But with the **`escalate`** verb, you can create or modify Roles containing privileges you don't have, and with the **`bind`** verb, you can bind an already-existing high-privilege Role (e.g., `cluster-admin`) to yourself.
5. **The danger of wildcards (`*`)**: Granting `*` on resources or verbs automatically allows all the dangerous verbs listed above plus any CRDs and APIs added in the future.

### Commands to query effective permissions during assessment (read-only inspection)
```bash
# List all RBAC permissions that a specific Pod's service account can actually use
kubectl auth can-i --list --as=system:serviceaccount:<namespace>:<sa-name>
```

### What to check
- For each service account, are `get/list/watch secrets`, `create/patch pods` (and workload controllers), `create pods/exec`, `impersonate`, `bind`, and `escalate` permissions open?
- Is `automountServiceAccountToken: false` applied to general Pods that don't need to call the cluster API?
- Is the use of wildcard (`*`) resources/verbs prohibited, and are high-privilege `ClusterRole`s not bound via `RoleBinding`/`ClusterRoleBinding` to unnecessary namespace principals?
- References: [Kubernetes — RBAC: preventing privilege escalation with `bind` and `escalate`](https://kubernetes.io/docs/reference/access-authn-authz/rbac/#restrictions-on-role-creation-or-update), [Kubernetes — RBAC good practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices/)

---

## 5. Kubelet Port 10250 and Anonymous Authentication

**💡 One-line analogy**: The cluster's front gate (API Server) has guards standing watch, but **the back doors of each building's management office (the Kubelet 10250 port on worker nodes) are open, and commands from visitors without badges (`system:anonymous`) are processed as-is (`AlwaysAllow`)**.

### Core principle
- **The role of the Kubelet API (10250)**: The Kubelet running on each worker node generally serves APIs on HTTPS port `10250` (older configurations with the read-only unauthenticated port enabled use `10255`) for listing the node's Pods, reading logs, and executing commands inside containers (`/run`, `/exec`).
- **Three conditions for the exposure chain to hold**: An open 10250 port alone is not a vulnerability; node takeover bypassing API Server controls holds only when the following three conditions overlap.
  1. **Network reachability**: The worker node's `10250` port must be accessible from a compromised Pod or the internal network (even a public IP)
  2. **Anonymous authentication allowed (`--anonymous-auth=true`)**: Requests sent without a client certificate or bearer token are not rejected (`401 Unauthorized`) but accepted as the `system:anonymous` user (`system:unauthenticated` group)
  3. **Permissive authorization (`--authorization-mode=AlwaysAllow` or incorrect RBAC bindings)**: The authorization mode is set to `AlwaysAllow` instead of `Webhook` (delegating authorization queries to the API Server), or someone has accidentally bound broad RBAC permissions to `system:anonymous` / `system:unauthenticated` (returning `200 OK` instead of `403 Forbidden`)

### Criteria for judging Kubelet configuration and response status

| `curl -k https://<node-ip>:10250/pods` response | Meaning and security status |
|---|---|
| **`401 Unauthorized`** | ✅ **Safe**: `--anonymous-auth=false` is applied, blocking anonymous requests at the entrance immediately |
| **`403 Forbidden`** | ⚠️ **Half-defended**: Anonymous authentication (`anonymous-auth=true`) is open, but `Webhook` authorization denies anonymous access to that path (still, additional checks are needed for other endpoints or incorrect RBAC bindings) |
| **`200 OK` (Pod JSON returned)** | 🚨 **Critical vulnerability**: Both anonymous authentication and authorization are open, creating the risk of querying Pod information on the node and executing `/run` commands without authentication |

### What to check
- Is the Kubelet configuration on all nodes (`--anonymous-auth=false`, `--authorization-mode=Webhook`, read-only port `--read-only-port=0`) securely configured?
- Is the worker nodes' `10250` port restricted by firewalls/security groups/NetworkPolicies so it is unreachable from general Pods or external networks other than the control plane and approved operating principals?
- Are there no incorrect RoleBindings/ClusterRoleBindings targeting `system:anonymous` or `system:unauthenticated` in the cluster RBAC?
- References: [Kubernetes — Kubelet Authentication and Authorization](https://kubernetes.io/docs/reference/access-authn-authz/kubelet-authn-authz/), [Kubernetes — Ports and protocols](https://kubernetes.io/docs/reference/networking/ports-and-protocols/)
