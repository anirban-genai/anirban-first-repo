#!/usr/bin/env python3
"""Normalise Kyverno output into hard_checks-shaped findings.

Each tool's raw output is converted to a list of findings with the same keys
post_review.py already uses ({rule, severity, file, message, checklist_ref,
hint, _dup_of}). Converters return (findings, error); error is a string when
the tool's output is missing, unparsable, or looks like the tool didn't run,
so post_review.py can force HUMAN-REVIEW instead of passing silently.

Usage (by post_review.py, not directly):
    from scan_tools import load_kyverno
"""
from __future__ import annotations

import json
from pathlib import Path

try:
    import yaml
except ImportError:  # post_review.py itself doesn't need yaml; only Kyverno parsing does
    yaml = None

# Kyverno policy name -> (tier, hard_checks rule it duplicates or None).
# Baseline policies block. Restricted ones block where the skill's checklist
# already says MUST (seccomp, runAsNonRoot); the rest are GOOD to match §1.3/§1.4.
KYVERNO_TIERS = {
    # Baseline
    "disallow-capabilities": ("MUST", "capabilities-added"),
    "disallow-host-namespaces": ("MUST", "hostNetwork"),
    "disallow-host-path": ("MUST", "hostPath"),
    "disallow-host-ports": ("MUST", "hostPort"),
    "disallow-host-probes": ("MUST", None),
    "disallow-host-process": ("MUST", None),
    "disallow-privileged-containers": ("MUST", "privileged"),
    "disallow-proc-mount": ("MUST", "unmasked-procmount"),
    "disallow-selinux": ("MUST", "selinux-override"),
    "restrict-apparmor-profiles": ("MUST", "apparmor-unconfined"),
    "restrict-seccomp": ("MUST", "seccomp-unconfined"),
    "restrict-sysctls": ("MUST", "unsafe-sysctl"),
    # Restricted
    "restrict-seccomp-strict": ("MUST", "seccomp-unset"),
    "require-run-as-nonroot": ("MUST", "runAsNonRoot-unset"),
    "require-run-as-non-root-user": ("MUST", "runAsRoot"),
    "disallow-privilege-escalation": ("GOOD", "allowPrivilegeEscalation"),
    "disallow-capabilities-strict": ("GOOD", "capabilities"),
    "disallow-proc-mount-strict": ("GOOD", "unmasked-procmount"),
    "restrict-volume-types": ("GOOD", None),
}


POD_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "Pod"}


def _rel(path: str, pr_root: str) -> str:
    return path.split(f"{pr_root}/", 1)[-1] if f"{pr_root}/" in path else path


def load_kyverno(path, pr_root, expected_policies, resource_files):
    """kyverno apply --policy-report output (openreports ClusterReport YAML).

    Kyverno's report has no file path per result, only kind/namespace/name, so
    results are mapped back to files via an index built from the PR's YAML.
    expected_policies guards against a silent pass when policies didn't load.
    """
    if yaml is None:
        return [], "kyverno output not parsed (PyYAML missing)"
    has_workload = bool(index_kinds(resource_files) & POD_KINDS)
    try:
        raw = Path(path).read_text()
    except OSError as e:
        return [], f"kyverno output unreadable ({e.__class__.__name__})"
    # Kyverno prints nothing when no resource matches any policy. That's only a
    # legitimate result if the PR has no pod workloads; otherwise it didn't run.
    if not raw.strip():
        return ([], None) if not has_workload else ([], "kyverno produced no report although workloads are present")
    try:
        doc = yaml.safe_load(raw)
    except yaml.YAMLError as e:
        return [], f"kyverno output unreadable ({e.__class__.__name__})"
    if not isinstance(doc, dict) or "summary" not in doc:
        return [], "kyverno output has no summary — policies probably didn't load"

    results = doc.get("results") or []
    summary = doc.get("summary") or {}
    if (summary.get("error") or 0) > 0:
        return [], f"kyverno reported {summary['error']} evaluation error(s)"

    # Fail closed if fewer policies ran than are vendored.
    ran = {r.get("policy") for r in results}
    if has_workload and expected_policies and len(ran) < expected_policies:
        return [], f"kyverno evaluated {len(ran)} of {expected_policies} policies — policy set incomplete"

    files = index_resources(resource_files, pr_root)
    out = []
    for r in results:
        if r.get("result") not in ("fail", "error"):
            continue
        pol = r.get("policy", "?")
        tier, dup = KYVERNO_TIERS.get(pol, ("GOOD", None))
        res = (r.get("resources") or [{}])[0]
        key = (res.get("namespace") or "", res.get("kind"), res.get("name"))
        out.append({
            "rule": f"kyverno:{pol}", "severity": tier, "file": files.get(key, "?"),
            "message": f"[kyverno] {res.get('kind')}/{res.get('name')}: {(r.get('message') or '').strip()}",
            "checklist_ref": "kyverno", "hint": None, "_dup_of": dup,
        })
    return out, None


def _iter_objects(resource_files):
    for path in resource_files:
        try:
            docs = list(yaml.safe_load_all(Path(path).read_text()))
        except (OSError, yaml.YAMLError):
            continue
        for obj in docs:
            if isinstance(obj, dict) and obj.get("kind"):
                yield path, obj


def index_kinds(resource_files):
    return {obj.get("kind") for _, obj in _iter_objects(resource_files)}


def index_resources(resource_files, pr_root):
    idx = {}
    for path, obj in _iter_objects(resource_files):
        meta = obj.get("metadata") or {}
        idx[(meta.get("namespace") or "", obj.get("kind"), meta.get("name"))] = _rel(str(path), pr_root)
    return idx
