# k8s-pr-review — Architecture

Automated, deterministic review of Kubernetes manifests on every pull request.
Runs after CI, checks the changed YAML with three engines, and posts one verdict.

---

## 1. End-to-end flow

```mermaid
flowchart TD
    DEV["👩‍💻 Developer<br/>edits k8s/*.yaml on dev-branch"] --> PR["Pull request<br/>dev-branch → main"]

    PR --> CI

    subgraph CI ["Workflow 1 · CI (ci.yml)"]
        direction LR
        C1["flake8 lint"] --> C2["import check"] --> C3["docker build"]
    end

    CI -- "completes → workflow_run event" --> GATE{"Was it a PR?<br/>Did CI pass?"}
    GATE -- "no" --> SKIP["⚪ Skipped"]
    GATE -- "yes" --> REVIEW

    subgraph REVIEW ["Workflow 2 · k8s-pr-review (k8s-review.yml)"]
        direction TB
        S1["1 · Check out review scripts<br/>from main — never the PR"]
        S2["2 · Find PR number"]
        S3["3 · Download changed YAML<br/>as plain data"]
        S1 --> S2 --> S3

        S3 --> E1["hard_checks.py<br/>~55 rules"]
        S3 --> E2["kube-linter v0.8.3<br/>pinned + SHA-256"]
        S3 --> E3["Kyverno v1.20.0<br/>19 PSS policies, vendored"]

        E1 --> D["4 · post_review.py<br/>merge · de-duplicate · decide"]
        E2 --> D
        E3 --> D
    end

    D --> V{"Verdict"}
    V -- "any MUST-FIX" --> RED["🔴 BLOCK<br/>changes-needed · ✗ check"]
    V -- "sensitive file / risky RBAC /<br/>a tool failed" --> YEL["🟡 HUMAN-REVIEW<br/>human-required"]
    V -- "otherwise" --> GRN["🟢 PASS<br/>passed · ✓ check"]

    RED --> OUT["PR label + findings comment<br/>(updated in place on every push)"]
    YEL --> OUT
    GRN --> OUT
    OUT --> HUMAN["👤 Human approves and merges"]
```

---

## 2. Decision logic

```mermaid
flowchart LR
    F["All findings<br/>(3 engines, duplicates merged)"] --> Q1{"Any MUST-FIX?"}
    Q1 -- yes --> B["🔴 BLOCK"]
    Q1 -- no --> Q2{"Touches namespace.yaml,<br/>CODEOWNERS, workflows,<br/>prd/qa paths, or RBAC?"}
    Q2 -- yes --> H["🟡 HUMAN-REVIEW"]
    Q2 -- no --> Q3{"Did every engine<br/>run successfully?"}
    Q3 -- no --> H
    Q3 -- yes --> P["🟢 PASS"]
```

| Verdict | Label | Check | Merge |
|---|---|---|---|
| 🔴 **BLOCK** | `k8s-review: changes-needed` | ✗ failed | Fix and push to the same PR |
| 🟡 **HUMAN-REVIEW** | `k8s-review: human-required` | ✓ passed | Reviewer decides |
| 🟢 **PASS** | `k8s-review: passed` | ✓ passed | Ready for human approval |

---

## 3. The three check engines

| Engine | What it covers | Source of truth |
|---|---|---|
| **hard_checks.py** | Security context, resources, probes, images, RBAC, HPA/PDB pairing, Service ports, secrets, removed APIs | Copy of the `/k8s-pr-review` skill's rule engine |
| **kube-linter** | Industry lint rules (StackRox / Red Hat): selectors, ports, env vars, deprecated fields | Pinned binary, checksum-verified |
| **Kyverno** | Kubernetes **Pod Security Standards** — Baseline + Restricted | 19 policies vendored in `.k8s-review/kyverno-policies/` |

Overlapping findings are merged so each problem appears once.

---

## 4. Repository layout

```
.github/workflows/
├── ci.yml                    Workflow 1 — existing build checks (the trigger)
└── k8s-review.yml            Workflow 2 — the review pipeline
.k8s-review/
├── hard_checks.py            Rule engine
├── post_review.py            Merges findings, decides verdict, posts to PR
├── scan_tools.py             Reads Kyverno output
└── kyverno-policies/         19 Pod Security Standard policies + SOURCE.md
```

---

## 5. Safety by design

| Principle | How |
|---|---|
| **PR code is never executed** | Scripts come from `main`; PR YAML is downloaded and parsed as data only |
| **Tools can't be swapped** | Every binary is version-pinned and SHA-256-verified before use |
| **Rules can't drift** | Kyverno policies are committed to the repo, not fetched at run time |
| **Fails safe** | If any engine breaks or produces no output → HUMAN-REVIEW, never PASS |
| **Least privilege** | Short-lived `GITHUB_TOKEN`: read code, write comments and labels only |
| **No secrets, no AI** | Fully deterministic; nothing sensitive stored in the repo |
| **Humans stay in control** | The bot labels, comments and fails checks — it never approves |

---

## 6. Relationship to the `/k8s-pr-review` skill

| Layer | Runs where | Covers |
|---|---|---|
| **Automated (this pipeline)** | GitHub Actions, every PR | Everything readable straight from the YAML |
| **Claude skill** | On demand: `/k8s-pr-review <pr-url>` | Judgment calls: IAM least-privilege, blast radius, probe timings, repo-specific CI demotion |

The pipeline is the deterministic core of the skill. The skill adds the judgment layer on top.
