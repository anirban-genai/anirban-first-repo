#!/usr/bin/env python3
"""Turn hard_checks.py JSON into a PR verdict, label, and comment.

Deterministic only: no AI, no network except the `gh` calls at the end.
Reads findings JSON, decides BLOCK / HUMAN-REVIEW / PASS, writes summary.md,
and (unless --dry-run) posts it to the PR.

Usage:
  post_review.py <findings.json> <changed-files.txt> <pr-number>
                 [--kube-linter <kl.json>]
                 [--kyverno <report.yaml> --kyverno-policies <N>] [--dry-run]

Each optional tool's output is merged into the findings, with every check mapped
to a tier. If a tool was requested but its output is missing, unparsable, or shows
the tool didn't really run, the verdict is forced to HUMAN-REVIEW, never PASS.

Env: GH_REPO (owner/repo), GH_TOKEN (for gh). Both set by the workflow.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

# Paths that always need a human, whatever the scripts found.
HUMAN_PATHS = [
    (re.compile(r"(^|/)(prd|prod|production|qa)(/|$)"), "prod/qa path"),
    (re.compile(r"(^|/)namespace\.ya?ml$"), "namespace file (may grant cloud IAM)"),
    (re.compile(r"(^|/)CODEOWNERS$"), "CODEOWNERS"),
    (re.compile(r"(^|/)\.github/workflows/"), "CI workflow"),
]
# Rules whose fix needs a judgment call, not just an edit.
HUMAN_RULES = {"risky-rbac", "wildcard-rbac", "broad-binding", "yaml-parse-error"}

# kube-linter check -> (tier, hard_checks rule it duplicates or None).
# MUST blocks the PR. A duplicate is dropped when hard_checks already reported
# that rule on the same file, so one problem shows as one row.
KL_TIERS = {
    # security
    "privileged-container": ("MUST", "privileged"),
    "host-network": ("MUST", "hostNetwork"),
    "host-pid": ("MUST", "hostPID"),
    "host-ipc": ("MUST", "hostIPC"),
    "docker-sock": ("MUST", "hostPath"),
    "sensitive-host-mounts": ("MUST", "hostPath"),
    "writable-host-mount": ("MUST", "hostPath"),
    "unsafe-sysctls": ("MUST", "unsafe-sysctl"),
    "unsafe-proc-mount": ("MUST", "unmasked-procmount"),
    "run-as-non-root": ("MUST", "runAsNonRoot-unset"),
    "env-var-secret": ("MUST", "secret-in-env"),
    "read-secret-from-env-var": ("GOOD", None),
    "wildcard-in-rules": ("MUST", "wildcard-rbac"),
    "access-to-secrets": ("MUST", "risky-rbac"),
    "access-to-create-pods": ("MUST", "risky-rbac"),
    "cluster-admin-role-binding": ("MUST", None),
    "privilege-escalation-container": ("GOOD", "allowPrivilegeEscalation"),
    "drop-net-raw-capability": ("GOOD", "capabilities"),
    "no-read-only-root-fs": ("GOOD", "readOnlyRootFilesystem"),
    "ssh-port": ("GOOD", None),
    "privileged-ports": ("GOOD", None),
    # correctness
    "latest-tag": ("MUST", "mutable-tag"),
    "unset-cpu-requirements": ("MUST", "no-requests"),
    "unset-memory-requirements": ("MUST", "no-requests"),
    "mismatching-selector": ("MUST", None),
    "invalid-target-ports": ("MUST", None),
    "readiness-port": ("MUST", "probe-port-mismatch"),
    "liveness-port": ("MUST", "probe-port-mismatch"),
    "startup-port": ("MUST", "probe-port-mismatch"),
    "duplicate-env-var": ("MUST", None),
    "no-extensions-v1beta": ("MUST", "deprecated-api"),
    "deprecated-service-account-field": ("GOOD", None),
    "pdb-max-unavailable": ("MUST", "pdb-blocks-drain"),
    "pdb-min-available": ("MUST", "pdb-blocks-drain"),
    "pdb-unhealthy-pod-eviction-policy": ("GOOD", None),
    "job-ttl-seconds-after-finished": ("GOOD", None),
    "no-anti-affinity": ("GOOD", "no-anti-affinity"),
    # cross-object: only trustworthy when the whole object graph is scanned,
    # and the workflow scans changed files only, so these never block.
    "dangling-service": ("GOOD", None),
    "dangling-ingress": ("GOOD", None),
    "dangling-horizontalpodautoscaler": ("GOOD", None),
    "dangling-networkpolicy": ("GOOD", None),
    "non-existent-service-account": ("GOOD", None),
}
CROSS_OBJECT = {"dangling-service", "dangling-ingress", "dangling-horizontalpodautoscaler",
                "dangling-networkpolicy", "non-existent-service-account"}


def load_kube_linter(path, pr_root):
    """Convert kube-linter JSON into hard_checks-shaped findings.
    Returns (findings, error). error is a string when output is missing/broken."""
    try:
        data = json.loads(Path(path).read_text())
    except (OSError, ValueError) as e:
        return [], f"kube-linter output unreadable ({e.__class__.__name__})"
    out = []
    for r in data.get("Reports") or []:
        check = r.get("Check", "?")
        tier, dup = KL_TIERS.get(check, ("GOOD", None))  # unknown checks never block
        fpath = ((r.get("Object") or {}).get("Metadata") or {}).get("FilePath", "?")
        rel = fpath.split(f"{pr_root}/", 1)[-1]
        msg = ((r.get("Diagnostic") or {}).get("Message") or "").strip()
        if check in CROSS_OBJECT:
            msg += " (needs whole-repo scan to confirm)"
        out.append({
            "rule": f"kube-linter:{check}", "severity": tier, "file": rel,
            "message": f"[kube-linter] {msg}", "checklist_ref": "kube-linter",
            "hint": None, "_dup_of": dup,
        })
    return out, None


def merge(hard, extra):
    """Drop tool rows that repeat a hard_checks rule on the same file.
    hard_checks is the reference: its rows carry a precise path hint and
    checklist ref, so it wins over the same finding from any other tool."""
    seen = {(f["file"], f["rule"]) for f in hard}
    kept = [f for f in extra if not (f["_dup_of"] and (f["file"], f["_dup_of"]) in seen)]
    for f in kept:
        f.pop("_dup_of", None)
    return hard + kept, len(extra) - len(kept)

LABELS = {
    "BLOCK": ("k8s-review: changes-needed", "d73a4a", "MUST-FIX findings present"),
    "HUMAN-REVIEW": ("k8s-review: human-required", "fbca04", "Needs a human reviewer"),
    "PASS": ("k8s-review: passed", "0e8a16", "No blocking findings"),
}
MARKER = "<!-- k8s-pr-review -->"  # lets us update our own comment instead of stacking new ones


def decide(findings, changed):
    must = [f for f in findings if f["severity"] == "MUST"]
    reasons = []
    for path in changed:
        for rx, why in HUMAN_PATHS:
            if rx.search(path):
                reasons.append(f"`{path}`: {why}")
    for f in findings:
        if f["rule"] in HUMAN_RULES:
            reasons.append(f"`{f['file']}`: {f['rule']} needs a judgment call")
    if must:
        return "BLOCK", must, reasons
    if reasons:
        return "HUMAN-REVIEW", must, reasons
    return "PASS", must, reasons


def cell(s):
    return str(s).replace("|", "\\|").replace("\n", " ")


def render(verdict, findings, reasons, files_scanned, changed, checked="hard_checks.py", not_run="kube-linter",
           deduped=0):
    tier = {"MUST": ("MUST-FIX", "Yes"), "GOOD": ("GOOD", "No")}
    findings = sorted(findings, key=lambda f: (f["severity"] != "MUST", f["file"], f["rule"]))
    lines = [
        MARKER,
        f"## k8s-pr-review — VERDICT: **{verdict}**",
        "",
        f"Files changed: {len(changed)} | YAML scanned: {files_scanned} | "
        f"Checked: {checked} | Not run: AI judgment pass{', ' + not_run if not_run else ''}"
        + (f" | {deduped} duplicate(s) merged across tools" if deduped else ""),
        "",
    ]
    if findings:
        lines += ["| # | File | Finding | Tier | Block? | Ref |", "|---|---|---|---|---|---|"]
        for i, f in enumerate(findings, 1):
            t, b = tier.get(f["severity"], ("GOOD", "No"))
            ref = f["checklist_ref"]
            ref = ref if ref in ("kube-linter", "kyverno") else f"§{ref}"
            lines.append(f"| {i} | `{cell(f['file'])}` | {cell(f['message'])} | {t} | {b} | {ref} |")
    else:
        lines.append("No findings.")
    if reasons:
        lines += ["", "**Routed to a human because:**"] + [f"- {r}" for r in sorted(set(reasons))]
    lines += ["", "_Advisory bot review. A human approval is still required to merge._"]
    return "\n".join(lines) + "\n"


def gh(*args, check=True):
    return subprocess.run(["gh", *args], check=check, capture_output=True, text=True)


def post(pr, verdict, body_path):
    repo = os.environ["GH_REPO"]
    # Make sure all three labels exist; --force updates colour/description if they do.
    for name, color, desc in LABELS.values():
        gh("label", "create", name, "--color", color, "--description", desc, "--force", check=False)
    # Swap labels so only the current verdict's label remains.
    current = LABELS[verdict][0]
    others = [n for n, _, _ in LABELS.values() if n != current]
    gh("pr", "edit", pr, "--add-label", current, *sum((["--remove-label", o] for o in others), []), check=False)

    # Update our previous comment if there is one, otherwise create it.
    existing = gh("api", "--method", "GET", f"repos/{repo}/issues/{pr}/comments", "--paginate",
                  "--jq", f'.[] | select(.body | startswith("{MARKER}")) | .id').stdout.split()
    body = Path(body_path).read_text()
    if existing:
        gh("api", "--method", "PATCH", f"repos/{repo}/issues/comments/{existing[-1]}", "-f", f"body={body}")
    else:
        gh("pr", "comment", pr, "--body-file", body_path)

    # Formal review only for BLOCK. Requesting changes on your own PR is rejected by
    # GitHub, so a failure here is reported, not fatal: the label + comment still landed.
    if verdict == "BLOCK":
        r = gh("pr", "review", pr, "--request-changes", "--body",
               "k8s-pr-review found MUST-FIX issues — see the k8s-pr-review comment.", check=False)
        if r.returncode != 0:
            print(f"note: could not submit request-changes review: {r.stderr.strip()}", file=sys.stderr)


def main():
    argv = sys.argv[1:]
    dry = "--dry-run" in argv
    argv = [a for a in argv if a != "--dry-run"]
    def take(flag):
        if flag not in argv:
            return None
        i = argv.index(flag)
        val = argv[i + 1] if i + 1 < len(argv) else ""
        del argv[i:i + 2]
        return val
    kl_path, ky_path = take("--kube-linter"), take("--kyverno")
    ky_expected = int(take("--kyverno-policies") or 0)
    args = argv
    if len(args) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    findings_path, changed_path, pr = args
    data = json.loads(Path(findings_path).read_text())
    changed = [l.strip() for l in Path(changed_path).read_text().splitlines() if l.strip()]
    # -I (isolated mode) drops the script's own dir from sys.path, so add it explicitly.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from scan_tools import load_kyverno

    pr_root = os.environ.get("PR_ROOT", "pr-files")
    yaml_files = [str(p) for p in Path(pr_root).rglob("*") if p.suffix in (".yaml", ".yml")]
    tools = [
        ("kube-linter", kl_path, lambda p: load_kube_linter(p, pr_root)),
        ("kyverno", ky_path, lambda p: load_kyverno(p, pr_root, ky_expected, yaml_files)),
    ]
    findings, deduped, ran, skipped, tool_errors = data["findings"], 0, ["hard_checks.py"], [], []
    for name, path, loader in tools:
        if path is None:
            skipped.append(name)
            continue
        extra, err = loader(path)
        if err:
            tool_errors.append(err)
            skipped.append(name)
            continue
        findings, n = merge(findings, extra)
        deduped += n
        ran.append(name)
    checked, not_run = ", ".join(ran), ", ".join(skipped)

    verdict, must, reasons = decide(findings, changed)
    if tool_errors:
        reasons.extend(tool_errors)
        if verdict == "PASS":
            verdict = "HUMAN-REVIEW"  # never pass on a check that didn't run

    body = render(verdict, findings, reasons, data.get("files_scanned", 0), changed, checked, not_run, deduped)
    Path("summary.md").write_text(body)
    print(body)

    if dry:
        print(f"[dry-run] would label PR #{pr} '{LABELS[verdict][0]}' and post summary.md")
    else:
        post(pr, verdict, "summary.md")

    # Expose the verdict to later steps, and fail the check on BLOCK.
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as fh:
            fh.write(f"verdict={verdict}\n")
    return 1 if verdict == "BLOCK" else 0


if __name__ == "__main__":
    sys.exit(main())
