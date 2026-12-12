# DevSecOps — Policy as Code Guardrails (OPA · Conftest · Trivy · gitleaks)

![ci](https://github.com/sudhi4devops/devsecops-policy-as-code/actions/workflows/ci.yml/badge.svg)
![OPA](https://img.shields.io/badge/OPA-Rego%20v1-7D9199?logo=openpolicyagent)
![Coverage](https://img.shields.io/badge/policy%20coverage-%3E90%25-2E7D32)

Security and compliance rules written as **code**, **unit-tested**, and enforced automatically in CI/CD for
**Terraform (Azure)**, **Kubernetes manifests** and **Dockerfiles**. Other repositories adopt them with one line
through a **reusable GitHub Actions workflow**.

## Where the guardrails run

```mermaid
flowchart LR
  DEV[Developer] -->|pre-commit:<br/>gitleaks · opa test| PR[Pull request]
  PR --> GATE[policy-gate.yml<br/>reusable workflow]
  GATE --> TF[Terraform<br/>terraform.azure]
  GATE --> K8S[Kubernetes<br/>kubernetes.workloads]
  GATE --> DF[Dockerfile<br/>docker.dockerfile]
  TF & K8S & DF -->|any deny| BLOCK[❌ merge blocked]
  TF & K8S & DF -->|all pass| MERGE[✅ merge → deploy]
  PR --> SCAN[gitleaks secrets · Trivy misconfig<br/>SARIF → GitHub code scanning]
```

## Policies

| Package | Rule | Why |
|---|---|---|
| `terraform.azure` | Required tags `environment`, `owner`, `cost_center` | Cost allocation and ownership |
| | Storage: TLS 1.2, no public blobs, HTTPS-only, network default **Deny** | Data exposure is the #1 cloud breach cause |
| | NSG: no SSH/RDP (22/3389) from `*`, `Internet`, `0.0.0.0/0` | Brute-force and ransomware entry point |
| | Linux VMs: SSH keys only | No password auth |
| | Key Vault: purge protection | Recover from accidental/malicious deletion |
| `kubernetes.workloads` | No privileged containers, no privilege escalation, **runAsNonRoot** | Pod Security "restricted" |
| | CPU requests and memory limits | Noisy neighbours, OOM protection |
| | No `:latest` or untagged images | Reproducible, auditable deploys |
| | No `hostPath` volumes, no `hostNetwork` | Container escape paths |
| | Warn on missing readiness probes | Zero-downtime rollouts |
| | `LoadBalancer` Services must be **internal** (`service.beta.kubernetes.io/azure-load-balancer-internal: "true"`) | No public endpoints in the cardholder data environment (PCI DSS) |
| `docker.dockerfile` | Pinned base images, non-root final `USER` | Supply chain + least privilege |
| | No `ADD <url>`, no secrets in `ENV`/`ARG` | Integrity and secret leakage |
| | Warn without `HEALTHCHECK` | Operability |

Covers Services (type `LoadBalancer`), Deployments, StatefulSets, DaemonSets, Jobs, **CronJobs**, **Argo Rollouts** and bare Pods, including init containers.

## Proving the policies work

- **27 Rego unit tests** (`opa test`), coverage reported on every run (> 90%).
- `scripts/check-examples.sh` requires every file in `examples/good` to **pass** and every file in
  `examples/bad` to be **rejected**, so a policy that silently stops matching fails CI.
- The good examples are also cross-checked with **Trivy** (no HIGH/CRITICAL findings).

```bash
opa test policy -v
./scripts/check-examples.sh
conftest test examples/bad/deployment.yaml -p policy -n kubernetes.workloads
```

## Use it from another repository

```yaml
jobs:
  policy:
    uses: sudhi4devops/devsecops-policy-as-code/.github/workflows/policy-gate.yml@main
    with:
      terraform-path: terraform
      kubernetes-path: apps
      dockerfile: Dockerfile
```

## Local guardrails

```bash
pip install pre-commit && pre-commit install   # gitleaks + opa test + hygiene hooks on every commit
```

> Tags set by reference (`tags = local.tags`) can't be resolved from HCL alone; the policy warns and you can run
> it against `terraform show -json tfplan` for a full check.

## License

MIT
