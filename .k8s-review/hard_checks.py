#!/usr/bin/env python3
"""Deterministic Kubernetes manifest checks.

Parses YAML and walks the object tree rather than grepping text, so findings
carry real paths and don't false-positive on comments or unrelated keys.

Usage:
    python3 -I hard_checks.py <path> [<path> ...] [--json]

Exits 0 regardless of findings — this is a reporting tool, not a gate. The
reviewing agent decides tiers after applying the repo profile.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    print(
        "error: PyYAML not installed. Run: pip install pyyaml\n"
        "       (or review manually using references/checklist.md)",
        file=sys.stderr,
    )
    sys.exit(3)

WORKLOAD_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "Pod"}
PROD_PATH = re.compile(r"(^|/)(prd|prod|production)(/|$)")
SECRET_KEY = re.compile(r"(password|passwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credential)", re.I)
# A value that looks like a real credential rather than a reference or placeholder.
SECRET_VALUE = re.compile(r"^[A-Za-z0-9+/=_\-\.]{12,}$")
# A PEM private key anywhere in a value, regardless of key name or line breaks.
PEM_KEY = re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")
PLACEHOLDER = re.compile(
    r"(\$\{|\$\(|\{\{|<|REPLACE|CHANGEME|CHANGE_ME|PLACEHOLDER|EXAMPLE|DUMMY|FIXME|TODO|xxx+|\*\*\*+)", re.I
)

# Capabilities that are close to node-root on their own (PSS Restricted allows
# only NET_BIND_SERVICE to be added back).
DANGEROUS_CAPS = {
    "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "SYS_RAWIO", "SYS_BOOT", "SYS_TIME",
    "NET_ADMIN", "NET_RAW", "DAC_READ_SEARCH", "DAC_OVERRIDE", "SETUID", "SETGID",
    "SETFCAP", "SETPCAP", "MKNOD", "BPF", "PERFMON", "SYS_CHROOT", "LINUX_IMMUTABLE",
}
# Kubernetes "safe" sysctls — namespaced, can't affect other pods (PSS Baseline).
SAFE_SYSCTLS = {
    "kernel.shm_rmid_forced", "net.ipv4.ip_local_port_range", "net.ipv4.ip_unprivileged_port_start",
    "net.ipv4.tcp_syncookies", "net.ipv4.ping_group_range", "net.ipv4.ip_local_reserved_ports",
    "net.ipv4.tcp_keepalive_time", "net.ipv4.tcp_fin_timeout", "net.ipv4.tcp_keepalive_intvl",
    "net.ipv4.tcp_keepalive_probes",
}
# RBAC grants that are dangerous without any wildcard (CIS 5.1.x, OWASP K03).
# (resource, verbs-that-matter, why)
RISKY_RBAC = [
    ("secrets", {"get", "list", "watch"}, "reads every credential in scope"),
    ("pods/exec", {"create", "get"}, "runs commands inside any pod in scope"),
    ("pods/attach", {"create", "get"}, "attaches to any running container in scope"),
    ("pods", {"create"}, "can start a pod that mounts any secret or service account in scope"),
    ("serviceaccounts/token", {"create"}, "mints tokens for any service account in scope"),
    ("nodes/proxy", {"get", "create"}, "talks directly to the kubelet API, bypassing audit"),
    ("persistentvolumes", {"create"}, "can create a hostPath volume onto the node"),
    ("mutatingwebhookconfigurations", {"create", "update", "patch"}, "can rewrite every object the API server admits"),
    ("validatingwebhookconfigurations", {"create", "update", "patch", "delete"}, "can disable admission checks"),
    ("certificatesigningrequests/approval", {"update", "patch"}, "can approve its own client certificates"),
]
RISKY_VERBS = {
    "escalate": "can grant itself permissions it doesn't hold",
    "bind": "can bind itself to any existing role, including cluster-admin",
    "impersonate": "can act as any user, group, or service account",
}
# Removed API versions → replacement, and the Kubernetes release that removed them.
REMOVED_APIS = {
    ("extensions/v1beta1", "Deployment"): ("apps/v1", "1.16"),
    ("extensions/v1beta1", "DaemonSet"): ("apps/v1", "1.16"),
    ("extensions/v1beta1", "ReplicaSet"): ("apps/v1", "1.16"),
    ("extensions/v1beta1", "NetworkPolicy"): ("networking.k8s.io/v1", "1.16"),
    ("extensions/v1beta1", "PodSecurityPolicy"): ("(removed — use Pod Security Admission)", "1.25"),
    ("extensions/v1beta1", "Ingress"): ("networking.k8s.io/v1", "1.22"),
    ("apps/v1beta1", "Deployment"): ("apps/v1", "1.16"),
    ("apps/v1beta1", "StatefulSet"): ("apps/v1", "1.16"),
    ("apps/v1beta2", "Deployment"): ("apps/v1", "1.16"),
    ("apps/v1beta2", "StatefulSet"): ("apps/v1", "1.16"),
    ("apps/v1beta2", "DaemonSet"): ("apps/v1", "1.16"),
    ("apps/v1beta2", "ReplicaSet"): ("apps/v1", "1.16"),
    ("networking.k8s.io/v1beta1", "Ingress"): ("networking.k8s.io/v1", "1.22"),
    ("networking.k8s.io/v1beta1", "IngressClass"): ("networking.k8s.io/v1", "1.22"),
    ("rbac.authorization.k8s.io/v1beta1", "Role"): ("rbac.authorization.k8s.io/v1", "1.22"),
    ("rbac.authorization.k8s.io/v1beta1", "ClusterRole"): ("rbac.authorization.k8s.io/v1", "1.22"),
    ("rbac.authorization.k8s.io/v1beta1", "RoleBinding"): ("rbac.authorization.k8s.io/v1", "1.22"),
    ("rbac.authorization.k8s.io/v1beta1", "ClusterRoleBinding"): ("rbac.authorization.k8s.io/v1", "1.22"),
    ("admissionregistration.k8s.io/v1beta1", "MutatingWebhookConfiguration"): ("admissionregistration.k8s.io/v1", "1.22"),
    ("admissionregistration.k8s.io/v1beta1", "ValidatingWebhookConfiguration"): ("admissionregistration.k8s.io/v1", "1.22"),
    ("apiextensions.k8s.io/v1beta1", "CustomResourceDefinition"): ("apiextensions.k8s.io/v1", "1.22"),
    ("scheduling.k8s.io/v1beta1", "PriorityClass"): ("scheduling.k8s.io/v1", "1.22"),
    ("storage.k8s.io/v1beta1", "StorageClass"): ("storage.k8s.io/v1", "1.22"),
    ("storage.k8s.io/v1beta1", "CSIDriver"): ("storage.k8s.io/v1", "1.22"),
    ("storage.k8s.io/v1beta1", "CSIStorageCapacity"): ("storage.k8s.io/v1", "1.27"),
    ("coordination.k8s.io/v1beta1", "Lease"): ("coordination.k8s.io/v1", "1.22"),
    ("certificates.k8s.io/v1beta1", "CertificateSigningRequest"): ("certificates.k8s.io/v1", "1.22"),
    ("batch/v1beta1", "CronJob"): ("batch/v1", "1.25"),
    ("policy/v1beta1", "PodDisruptionBudget"): ("policy/v1", "1.25"),
    ("policy/v1beta1", "PodSecurityPolicy"): ("(removed — use Pod Security Admission)", "1.25"),
    ("discovery.k8s.io/v1beta1", "EndpointSlice"): ("discovery.k8s.io/v1", "1.25"),
    ("events.k8s.io/v1beta1", "Event"): ("events.k8s.io/v1", "1.25"),
    ("node.k8s.io/v1beta1", "RuntimeClass"): ("node.k8s.io/v1", "1.25"),
    ("autoscaling/v2beta1", "HorizontalPodAutoscaler"): ("autoscaling/v2", "1.25"),
    ("autoscaling/v2beta2", "HorizontalPodAutoscaler"): ("autoscaling/v2", "1.26"),
    ("flowcontrol.apiserver.k8s.io/v1beta1", "FlowSchema"): ("flowcontrol.apiserver.k8s.io/v1", "1.26"),
    ("flowcontrol.apiserver.k8s.io/v1beta1", "PriorityLevelConfiguration"): ("flowcontrol.apiserver.k8s.io/v1", "1.26"),
    ("flowcontrol.apiserver.k8s.io/v1beta2", "FlowSchema"): ("flowcontrol.apiserver.k8s.io/v1", "1.29"),
    ("flowcontrol.apiserver.k8s.io/v1beta2", "PriorityLevelConfiguration"): ("flowcontrol.apiserver.k8s.io/v1", "1.29"),
    ("flowcontrol.apiserver.k8s.io/v1beta3", "FlowSchema"): ("flowcontrol.apiserver.k8s.io/v1", "1.32"),
    ("flowcontrol.apiserver.k8s.io/v1beta3", "PriorityLevelConfiguration"): ("flowcontrol.apiserver.k8s.io/v1", "1.32"),
}

findings: list[dict] = []

# Cross-object index built in a first pass, so HPA checks can see their target
# workload and the availability check can tell an HPA-managed Deployment from a
# genuinely pinned one. Key: (namespace, kind, name); namespace "" when unset.
hpa_targets: dict[tuple, dict] = {}
workloads: dict[tuple, dict] = {}
# For selector-based pairing (Service→pods, PDB→pods): every pod-template owner.
pod_owners: list[tuple] = []   # (namespace, obj, display, template_labels, pod_spec)
services: list[tuple] = []     # (obj, display)
pdbs: list[tuple] = []         # (obj, display)


def obj_key(obj, kind=None, name=None):
    meta = obj.get("metadata") or {}
    return (meta.get("namespace") or "", kind or obj.get("kind"), name or meta.get("name"))


def add(rule, severity, file, message, ref, line=None, hint=None):
    findings.append(
        {
            "rule": rule,
            "severity": severity,
            "file": file,
            "line": line,
            "message": message,
            "checklist_ref": ref,
            "hint": hint,
        }
    )


def pod_specs(obj):
    """Yield (pod_spec, label) for each pod template in a manifest object."""
    kind = obj.get("kind")
    if kind == "Pod":
        yield obj.get("spec") or {}, "spec"
    elif kind == "CronJob":
        spec = ((obj.get("spec") or {}).get("jobTemplate") or {}).get("spec") or {}
        tmpl = (spec.get("template") or {}).get("spec")
        if tmpl:
            yield tmpl, "spec.jobTemplate.spec.template.spec"
    elif kind in WORKLOAD_KINDS:
        tmpl = ((obj.get("spec") or {}).get("template") or {}).get("spec")
        if tmpl:
            yield tmpl, "spec.template.spec"


def containers_of(pod_spec):
    for key in ("initContainers", "containers", "ephemeralContainers"):
        for i, c in enumerate(pod_spec.get(key) or []):
            if isinstance(c, dict):
                yield c, f"{key}[{i}]"


def check_security_context(obj, f, pod_spec, base):
    pod_sc = pod_spec.get("securityContext") or {}
    name = obj.get("metadata", {}).get("name", "?")

    for host_key, ref in (("hostNetwork", "1.5"), ("hostPID", "1.5"), ("hostIPC", "1.5")):
        if pod_spec.get(host_key) is True:
            add(
                host_key, "MUST", f,
                f"{name}: {host_key}=true removes a namespace boundary between the pod and the node",
                ref, hint=f"{base}.{host_key}",
            )

    for vol in pod_spec.get("volumes") or []:
        if isinstance(vol, dict) and "hostPath" in vol:
            path = (vol.get("hostPath") or {}).get("path", "?")
            add(
                "hostPath", "MUST", f,
                f"{name}: mounts node path '{path}' into the pod",
                "1.7", hint=f"{base}.volumes[{vol.get('name','?')}]",
            )

    for c, cpath in containers_of(pod_spec):
        cname = c.get("name", "?")
        sc = c.get("securityContext") or {}
        where = f"{base}.{cpath}"

        if sc.get("privileged") is True:
            add("privileged", "MUST", f,
                f"{name}/{cname}: privileged=true gives the container root-equivalent access to the node",
                "1.1", hint=f"{where}.securityContext.privileged")

        run_as_nonroot = sc.get("runAsNonRoot", pod_sc.get("runAsNonRoot"))
        run_as_user = sc.get("runAsUser", pod_sc.get("runAsUser"))
        if run_as_user == 0:
            add("runAsRoot", "MUST", f,
                f"{name}/{cname}: runAsUser=0 runs the process as root inside the container",
                "1.2", hint=f"{where}.securityContext.runAsUser")
        elif run_as_nonroot is not True and run_as_user is None:
            add("runAsNonRoot-unset", "MUST", f,
                f"{name}/{cname}: runAsNonRoot not set and no runAsUser — defaults to the image's user, often root",
                "1.2", hint=f"{where}.securityContext")

        if sc.get("allowPrivilegeEscalation") is not False:
            add("allowPrivilegeEscalation", "GOOD", f,
                f"{name}/{cname}: allowPrivilegeEscalation not set to false",
                "1.3", hint=f"{where}.securityContext.allowPrivilegeEscalation")

        if sc.get("readOnlyRootFilesystem") is not True:
            add("readOnlyRootFilesystem", "GOOD", f,
                f"{name}/{cname}: readOnlyRootFilesystem not true — container can modify its own filesystem",
                "1.6", hint=f"{where}.securityContext.readOnlyRootFilesystem")

        caps = (sc.get("capabilities") or {})
        dropped = [str(x).upper() for x in (caps.get("drop") or [])]
        if "ALL" not in dropped:
            add("capabilities", "GOOD", f,
                f"{name}/{cname}: Linux capabilities not dropped (expected drop: [\"ALL\"])",
                "1.4", hint=f"{where}.securityContext.capabilities.drop")

        # §1.8 — PSS Restricted allows adding back only NET_BIND_SERVICE.
        added = [str(x).upper().removeprefix("CAP_") for x in (caps.get("add") or [])]
        risky = [c for c in added if c != "NET_BIND_SERVICE"]
        if risky:
            sev = "MUST" if any(c in DANGEROUS_CAPS or c == "ALL" for c in risky) else "GOOD"
            add("capabilities-added", sev, f,
                f"{name}/{cname}: adds Linux capabilities {risky} — extra kernel powers beyond the default set",
                "1.8", hint=f"{where}.securityContext.capabilities.add")

        # §1.9 — seccomp. Container value overrides pod value.
        seccomp = (sc.get("seccompProfile") or pod_sc.get("seccompProfile") or {}).get("type")
        if seccomp == "Unconfined":
            add("seccomp-unconfined", "MUST", f,
                f"{name}/{cname}: seccompProfile=Unconfined — the container can make any kernel call",
                "1.9", hint=f"{where}.securityContext.seccompProfile")
        elif seccomp not in ("RuntimeDefault", "Localhost"):
            add("seccomp-unset", "MUST", f,
                f"{name}/{cname}: no seccompProfile (expected RuntimeDefault) — kernel calls are unrestricted "
                f"unless the cluster injects a default",
                "1.9", hint=f"{where}.securityContext.seccompProfile")

        # §1.10 — PSS Baseline host-level fields, per container.
        if sc.get("procMount") not in (None, "Default"):
            add("unmasked-procmount", "MUST", f,
                f"{name}/{cname}: procMount={sc.get('procMount')} exposes the node's /proc",
                "1.10", hint=f"{where}.securityContext.procMount")
        _check_mac_overrides(name, cname, sc, f, f"{where}.securityContext")
        for pi, port in enumerate(c.get("ports") or []):
            if isinstance(port, dict) and port.get("hostPort") not in (None, 0):
                add("hostPort", "MUST", f,
                    f"{name}/{cname}: hostPort {port.get('hostPort')} binds directly on the node's network interface",
                    "1.10", hint=f"{where}.ports[{pi}].hostPort")

    # §1.10 — pod-level host-reaching fields.
    _check_mac_overrides(name, "pod", pod_sc, f, f"{base}.securityContext")
    for si, sysctl in enumerate(pod_sc.get("sysctls") or []):
        sname = (sysctl or {}).get("name", "")
        if sname not in SAFE_SYSCTLS:
            add("unsafe-sysctl", "MUST", f,
                f"{name}: sysctl '{sname}' is not in the Kubernetes safe set — it can change node-wide kernel settings",
                "1.10", hint=f"{base}.securityContext.sysctls[{si}]")
    if pod_spec.get("shareProcessNamespace") is True:
        add("shareProcessNamespace", "GOOD", f,
            f"{name}: shareProcessNamespace=true lets every container see and signal the others' processes",
            "1.10", hint=f"{base}.shareProcessNamespace")


def _check_mac_overrides(name, cname, sc, f, where):
    """SELinux/AppArmor overrides that weaken confinement (PSS Baseline)."""
    se = sc.get("seLinuxOptions") or {}
    if se.get("type") not in (None, "", "container_t", "container_init_t", "container_kvm_t", "container_engine_t"):
        add("selinux-override", "MUST", f,
            f"{name}/{cname}: seLinuxOptions.type={se.get('type')} — custom SELinux type can lift confinement",
            "1.10", hint=f"{where}.seLinuxOptions.type")
    if se.get("user") or se.get("role"):
        add("selinux-override", "MUST", f,
            f"{name}/{cname}: seLinuxOptions sets user/role — forbidden by Pod Security Baseline",
            "1.10", hint=f"{where}.seLinuxOptions")
    if (sc.get("appArmorProfile") or {}).get("type") == "Unconfined":
        add("apparmor-unconfined", "MUST", f,
            f"{name}/{cname}: appArmorProfile=Unconfined disables AppArmor confinement",
            "1.10", hint=f"{where}.appArmorProfile")


def check_resources(obj, f, pod_spec, base):
    name = obj.get("metadata", {}).get("name", "?")
    for c, cpath in containers_of(pod_spec):
        cname = c.get("name", "?")
        res = c.get("resources") or {}
        req, lim = res.get("requests") or {}, res.get("limits") or {}
        where = f"{base}.{cpath}.resources"

        for field, bucket, ref in (("requests", req, "3.1"), ("limits", lim, "3.2")):
            missing = [d for d in ("cpu", "memory") if d not in bucket]
            if missing:
                detail = "none set" if not bucket else f"missing {', '.join(missing)}"
                why = (
                    "scheduler can't size the pod, so nodes oversubscribe and unrelated pods get evicted"
                    if field == "requests"
                    else "unbounded consumption — a leak expands until the node starts evicting pods"
                )
                add(f"no-{field}", "MUST", f,
                    f"{name}/{cname}: resources.{field} {detail} — {why}",
                    ref, hint=f"{where}.{field}")

        for dim in ("cpu", "memory"):
            if dim in req and dim in lim:
                rv, lv = _quantity(req[dim]), _quantity(lim[dim])
                if rv is not None and lv is not None and rv > lv:
                    add("requests-exceed-limits", "MUST", f,
                        f"{name}/{cname}: {dim} request ({req[dim]}) exceeds limit ({lim[dim]}) — API server rejects this",
                        "3.4", hint=f"{where}")


_SUFFIX = {
    "m": 1e-3, "": 1.0, "k": 1e3, "K": 1e3, "M": 1e6, "G": 1e9, "T": 1e12,
    "Ki": 2**10, "Mi": 2**20, "Gi": 2**30, "Ti": 2**40,
}


def _quantity(val):
    """Parse a Kubernetes quantity into a float. Returns None if unparseable."""
    s = str(val).strip()
    m = re.fullmatch(r"(\d+(?:\.\d+)?)([a-zA-Z]*)", s)
    if not m:
        return None
    num, suf = m.group(1), m.group(2)
    if suf not in _SUFFIX:
        return None
    return float(num) * _SUFFIX[suf]


def check_images(obj, f, pod_spec, base):
    name = obj.get("metadata", {}).get("name", "?")
    for c, cpath in containers_of(pod_spec):
        cname, image = c.get("name", "?"), c.get("image")
        if not image or not isinstance(image, str):
            continue
        where = f"{base}.{cpath}.image"

        # Strip the registry host before looking for a tag separator, so a
        # registry port (host:5000/img) isn't mistaken for a tag.
        last = image.rsplit("/", 1)[-1]
        if "@sha256:" in image:
            continue  # digest-pinned — the strongest form
        if ":" not in last:
            add("untagged-image", "MUST", f,
                f"{name}/{cname}: image '{image}' has no tag — resolves to :latest",
                "4.1", hint=where)
        elif last.rsplit(":", 1)[1] in ("latest", "main", "master", "dev", "stable", "edge"):
            tag = last.rsplit(":", 1)[1]
            add("mutable-tag", "MUST", f,
                f"{name}/{cname}: image tag ':{tag}' is mutable — the manifest no longer describes what runs",
                "4.1", hint=where)

        if c.get("imagePullPolicy") == "Always" and "@sha256:" in image:
            add("redundant-pull-policy", "GOOD", f,
                f"{name}/{cname}: imagePullPolicy=Always on a digest-pinned image is wasted pulls",
                "4.3", hint=f"{base}.{cpath}.imagePullPolicy")


def check_probes(obj, f, pod_spec, base):
    kind, name = obj.get("kind"), obj.get("metadata", {}).get("name", "?")
    if kind not in ("Deployment", "StatefulSet", "DaemonSet", "ReplicaSet"):
        return  # Jobs/CronJobs run to completion — probes don't apply the same way
    for c, cpath in containers_of(pod_spec):
        if cpath.startswith("initContainers"):
            continue
        cname = c.get("name", "?")
        where = f"{base}.{cpath}"
        if not c.get("readinessProbe"):
            add("no-readinessProbe", "MUST", f,
                f"{name}/{cname}: no readinessProbe — traffic arrives before the app can serve, dropping requests on every deploy",
                "5.1", hint=f"{where}.readinessProbe")
        if not c.get("livenessProbe"):
            add("no-livenessProbe", "GOOD", f,
                f"{name}/{cname}: no livenessProbe — a hung process is never restarted",
                "5.2", hint=f"{where}.livenessProbe")

        port_names = {str(p.get("name")) for p in (c.get("ports") or []) if isinstance(p, dict) and p.get("name")}
        for pkey in ("readinessProbe", "livenessProbe", "startupProbe"):
            probe = c.get(pkey) or {}
            for handler in ("httpGet", "tcpSocket"):
                port = (probe.get(handler) or {}).get("port")
                if isinstance(port, str) and not port.isdigit() and port not in port_names:
                    add("probe-port-mismatch", "MUST", f,
                        f"{name}/{cname}: {pkey} targets named port '{port}' that this container doesn't declare — probe always fails",
                        "7.11", hint=f"{where}.{pkey}.{handler}.port")

        lp = c.get("livenessProbe") or {}
        if lp.get("failureThreshold") == 1:
            add("brittle-liveness", "GOOD", f,
                f"{name}/{cname}: livenessProbe failureThreshold=1 restarts the pod on a single blip",
                "5.3", hint=f"{where}.livenessProbe.failureThreshold")


def check_availability(obj, f):
    kind, name = obj.get("kind"), obj.get("metadata", {}).get("name", "?")
    if kind not in ("Deployment", "StatefulSet"):
        return
    spec = obj.get("spec") or {}
    replicas = spec.get("replicas")
    # An HPA-managed workload's replica count is owned by the autoscaler, so
    # replica findings would duplicate §6.7 (hpa-replicas-conflict) instead of
    # describing a real availability gap.
    if obj_key(obj) in hpa_targets:
        return
    if replicas == 1:
        is_prod = bool(PROD_PATH.search(f))
        add("single-replica", "MUST" if is_prod else "GOOD", f,
            f"{name}: replicas=1 — every node drain, upgrade, or crash is downtime"
            + (" (prod path)" if is_prod else ""),
            "6.1", hint="spec.replicas")
    elif isinstance(replicas, int) and replicas > 1:
        pod_spec = (spec.get("template") or {}).get("spec") or {}
        aff = (pod_spec.get("affinity") or {}).get("podAntiAffinity")
        if not aff and not pod_spec.get("topologySpreadConstraints"):
            add("no-anti-affinity", "GOOD", f,
                f"{name}: {replicas} replicas with no anti-affinity or topology spread — they can all land on one node",
                "6.2", hint="spec.template.spec.affinity.podAntiAffinity")


def check_rbac(obj, f):
    kind = obj.get("kind")
    name = obj.get("metadata", {}).get("name", "?")
    if kind in ("Role", "ClusterRole"):
        for i, rule in enumerate(obj.get("rules") or []):
            if not isinstance(rule, dict):
                continue
            wild = [
                key for key in ("resources", "verbs", "apiGroups")
                if "*" in [str(x) for x in (rule.get(key) or [])]
            ]
            if wild:
                scope = "cluster-wide" if kind == "ClusterRole" else "namespace"
                add("wildcard-rbac", "MUST", f,
                    f"{kind}/{name} rule[{i}]: wildcard in {', '.join(wild)} — grants every current and future "
                    f"match {scope}",
                    "2.1", hint=f"rules[{i}]")
                continue  # the wildcard finding already covers everything below
            # §2.5 — dangerous grants that don't use a wildcard.
            resources = {str(x) for x in (rule.get("resources") or [])}
            verbs = {str(x) for x in (rule.get("verbs") or [])}
            for res, risky_verbs, why in RISKY_RBAC:
                hit = verbs & risky_verbs
                if res in resources and hit:
                    add("risky-rbac", "MUST", f,
                        f"{kind}/{name} rule[{i}]: {sorted(hit)} on '{res}' — {why}",
                        "2.5", hint=f"rules[{i}]")
            for verb, why in RISKY_VERBS.items():
                if verb in verbs:
                    add("risky-rbac", "MUST", f,
                        f"{kind}/{name} rule[{i}]: verb '{verb}' — {why}",
                        "2.5", hint=f"rules[{i}].verbs")
    elif kind in ("RoleBinding", "ClusterRoleBinding"):
        for i, subj in enumerate(obj.get("subjects") or []):
            if not isinstance(subj, dict):
                continue
            sname = subj.get("name", "")
            if sname in ("system:authenticated", "system:unauthenticated", "system:anonymous", "system:masters"):
                add("broad-binding", "MUST", f,
                    f"{kind}/{name}: bound to '{sname}' — grants the role to everyone in that group",
                    "2.3", hint=f"subjects[{i}].name")


def check_service(obj, f):
    if obj.get("kind") != "Service":
        return
    name = obj.get("metadata", {}).get("name", "?")
    stype = (obj.get("spec") or {}).get("type")
    if stype == "NodePort":
        add("nodeport", "MUST", f,
            f"Service/{name}: type=NodePort is reachable on every node IP — use ClusterIP unless external exposure is intended",
            "7.2", hint="spec.type")
    elif stype == "LoadBalancer":
        add("loadbalancer", "GOOD", f,
            f"Service/{name}: type=LoadBalancer provisions an external load balancer — confirm external exposure is intended",
            "7.2", hint="spec.type")
    if (obj.get("spec") or {}).get("externalIPs"):
        add("service-externalIPs", "MUST", f,
            f"Service/{name}: spec.externalIPs claims {obj['spec']['externalIPs']} — any traffic to those IPs is "
            f"intercepted by this Service (CVE-2020-8554)",
            "7.10", hint="spec.externalIPs")


def check_ingress(obj, f):
    """Ingress exposure rules. Deliberately excludes what CATS already blocks:
    apiVersion (check_deprecated_api / §10.1), pathType and backend shape, and
    host presence/uniqueness (§7.4) — all enforced by the validator's
    test_ingress / test_host_ownership. Only unguarded properties land here.

    No spec.tls rule: on platforms that terminate TLS at a shared ingress
    controller (CATS — 0 of 22 Ingresses set spec.tls), absent spec.tls is the
    norm, not a defect. Whether the edge terminates TLS is a §7.5 model
    question, not something this file can decide from one manifest."""
    if obj.get("kind") != "Ingress":
        return
    name = obj.get("metadata", {}).get("name", "?")
    meta_ann = (obj.get("metadata") or {}).get("annotations") or {}
    spec = obj.get("spec") or {}
    rules = [r for r in (spec.get("rules") or []) if isinstance(r, dict)]

    tls_hosts = set()
    for entry in spec.get("tls") or []:
        if isinstance(entry, dict):
            tls_hosts.update(entry.get("hosts") or [])
            if not entry.get("secretName") and not entry.get("hosts"):
                add("ingress-empty-tls", "GOOD", f,
                    f"Ingress/{name}: tls entry has neither hosts nor secretName — it configures nothing",
                    "7.6", hint="spec.tls")

    # Platform auth annotations: a wildcard subject here exposes the route to
    # every signed-in principal. Only the contents are unguarded; CATS checks
    # none of these annotations.
    for akey, aval in meta_ann.items():
        if not isinstance(aval, str) or "security_group" not in akey:
            continue
        if re.search(r'"\*"|:\s*\*|\ball\b', aval, re.I):
            add("ingress-wildcard-access", "MUST", f,
                f"Ingress/{name}: {akey} contains a wildcard or 'all' — the route is open to every authenticated principal",
                "7.9", hint=f"metadata.annotations['{akey}']")

    for ri, rule in enumerate(rules):
        host = rule.get("host")
        if not host:
            continue
        # Env-suffix coherence: a dev/qa manifest claiming another env's hostname.
        env = None
        for candidate in ("prd", "prod", "qa", "dev"):
            if re.search(rf"(^|/)({candidate})(/|$)", f):
                env = candidate
                break
        if env in ("dev", "qa"):
            for other in ("prd", "prod"):
                if re.search(rf"(^|[.\-]){other}([.\-]|$)", str(host)):
                    add("ingress-env-mismatch", "MUST", f,
                        f"Ingress/{name}: host '{host}' looks like {other} but this manifest is under {env}/",
                        "7.7", hint=f"spec.rules[{ri}].host")
                    break
        if spec.get("tls") and host not in tls_hosts and not any(
            h.startswith("*.") and host.endswith(h[1:]) for h in tls_hosts
        ):
            add("ingress-host-not-in-tls", "GOOD", f,
                f"Ingress/{name}: host '{host}' is not covered by any spec.tls entry — cert won't match",
                "7.6", hint=f"spec.rules[{ri}].host")

        for pi, path in enumerate((rule.get("http") or {}).get("paths") or []):
            if not isinstance(path, dict):
                continue
            if path.get("path") == "/" and path.get("pathType") == "Prefix" and len(rules) == 1:
                add("ingress-catch-all", "GOOD", f,
                    f"Ingress/{name}: path '/' with pathType Prefix catches every request to this host",
                    "7.8", hint=f"spec.rules[{ri}].http.paths[{pi}].path")


def check_hpa(obj, f):
    """HPA correctness. Cross-object rules (target exists, replicas conflict,
    missing requests) run in the second pass via check_hpa_crossref."""
    if obj.get("kind") != "HorizontalPodAutoscaler":
        return
    name = obj.get("metadata", {}).get("name", "?")
    spec = obj.get("spec") or {}
    mn, mx = spec.get("minReplicas"), spec.get("maxReplicas")

    if isinstance(mn, int) and isinstance(mx, int) and mn > mx:
        add("hpa-bounds-inverted", "MUST", f,
            f"HPA/{name}: minReplicas={mn} exceeds maxReplicas={mx} — the HPA is rejected and never scales",
            "6.5", hint="spec.minReplicas")
    if mx is None:
        add("hpa-no-max", "MUST", f,
            f"HPA/{name}: maxReplicas unset — required field, and without it an autoscaler has no ceiling",
            "6.5", hint="spec.maxReplicas")
    if isinstance(mn, int) and mn == 1 and PROD_PATH.search(f):
        add("hpa-min-one", "GOOD", f,
            f"HPA/{name}: minReplicas=1 on a prod path — scaled to the floor it is a single point of failure",
            "6.5", hint="spec.minReplicas")

    if not spec.get("metrics") and not spec.get("targetCPUUtilizationPercentage"):
        add("hpa-no-metrics", "MUST", f,
            f"HPA/{name}: no metrics and no targetCPUUtilizationPercentage — nothing drives scaling",
            "6.6", hint="spec.metrics")

    ref = spec.get("scaleTargetRef") or {}
    if not ref.get("name") or not ref.get("kind"):
        add("hpa-no-target", "MUST", f,
            f"HPA/{name}: scaleTargetRef is missing kind or name — it scales nothing",
            "6.6", hint="spec.scaleTargetRef")


def check_hpa_crossref():
    """Second pass: rules that need both the HPA and its target workload.
    Only reports when both objects were in scope, so a partial scan stays quiet
    rather than false-positiving (same discipline as kube-linter cross-object)."""
    for key, (hpa_name, hpa_file, spec) in list(hpa_targets.items()):
        target = workloads.get(key)
        if target is None:
            continue
        wl_obj, wl_file = target
        wl_spec = wl_obj.get("spec") or {}

        if wl_spec.get("replicas") is not None:
            add("hpa-replicas-conflict", "MUST", hpa_file,
                f"HPA/{hpa_name} and {key[1]}/{key[2]} both set replica count — GitOps reapplies spec.replicas and fights the HPA",
                "6.7", hint="spec.replicas")

        wants_cpu_mem = False
        for m in spec.get("metrics") or []:
            res = (m or {}).get("resource") or {}
            if res.get("name") in ("cpu", "memory"):
                wants_cpu_mem = True
        if spec.get("targetCPUUtilizationPercentage") is not None:
            wants_cpu_mem = True
        if not wants_cpu_mem:
            continue
        pod_spec = (wl_spec.get("template") or {}).get("spec") or {}
        for c, cpath in containers_of(pod_spec):
            if not (c.get("resources") or {}).get("requests"):
                add("hpa-target-no-requests", "MUST", wl_file,
                    f"{key[2]}/{c.get('name','?')}: HPA/{hpa_name} scales on resource metrics but this container sets no requests — utilisation is undefined and scaling never triggers",
                    "6.6", hint=f"spec.template.spec.{cpath}.resources.requests")


def _selected_owners(ns, selector):
    """Pod-template owners in `ns` whose labels satisfy a plain-dict selector."""
    if not selector:
        return []
    return [o for o in pod_owners
            if o[0] == ns and all(o[3].get(k) == v for k, v in selector.items())]


def check_service_ports():
    """§7.11 — Service targetPort must exist on the pods it selects. Silent when
    no selected workload is in scope (partial scan) or containers declare no
    ports at all (containerPort is informational, so a numeric port can't be
    disproved)."""
    for svc, sfile in services:
        spec = svc.get("spec") or {}
        if spec.get("type") == "ExternalName":
            continue
        ns = (svc.get("metadata") or {}).get("namespace") or ""
        owners = _selected_owners(ns, spec.get("selector") or {})
        if not owners:
            continue
        sname = (svc.get("metadata") or {}).get("name", "?")
        names, numbers = set(), set()
        for _, _, _, _, pspec in owners:
            for c, cpath in containers_of(pspec):
                if cpath.startswith("initContainers"):
                    continue
                for port in c.get("ports") or []:
                    if isinstance(port, dict):
                        if port.get("name"):
                            names.add(str(port["name"]))
                        if port.get("containerPort") is not None:
                            numbers.add(port["containerPort"])
        owner_names = ", ".join(f"{o[1].get('kind')}/{(o[1].get('metadata') or {}).get('name','?')}" for o in owners)
        for pi, port in enumerate(spec.get("ports") or []):
            if not isinstance(port, dict):
                continue
            target = port.get("targetPort", port.get("port"))
            if isinstance(target, str) and not target.isdigit():
                if target not in names:
                    add("service-port-mismatch", "MUST", sfile,
                        f"Service/{sname}: targetPort '{target}' is not a named port on {owner_names} — traffic goes nowhere",
                        "7.11", hint=f"spec.ports[{pi}].targetPort")
            elif numbers and int(target) not in numbers:
                add("service-port-mismatch", "MUST", sfile,
                    f"Service/{sname}: targetPort {target} doesn't match any containerPort {sorted(numbers)} on {owner_names}",
                    "7.11", hint=f"spec.ports[{pi}].targetPort")


def _pct(val):
    m = re.fullmatch(r"(\d+)%", str(val).strip())
    return int(m.group(1)) if m else None


def check_pdb_crossref():
    """§6.8 — a PDB that allows zero voluntary disruptions blocks every node
    drain and cluster upgrade. Percent forms are checked standalone; integer
    minAvailable needs the workload's replica count (or its HPA floor)."""
    for pdb, pfile in pdbs:
        spec = pdb.get("spec") or {}
        pname = (pdb.get("metadata") or {}).get("name", "?")
        mn, mu = spec.get("minAvailable"), spec.get("maxUnavailable")
        blocked = None
        if mu is not None and (mu == 0 or _pct(mu) == 0):
            blocked = f"maxUnavailable={mu}"
        elif mn is not None and _pct(mn) == 100:
            blocked = f"minAvailable={mn}"
        if blocked:
            add("pdb-blocks-drain", "MUST", pfile,
                f"PDB/{pname}: {blocked} allows zero disruptions — node drains and cluster upgrades hang",
                "6.8", hint="spec")
            continue
        if not isinstance(mn, int):
            continue
        ns = (pdb.get("metadata") or {}).get("namespace") or ""
        sel = (spec.get("selector") or {})
        if sel.get("matchExpressions"):
            continue  # only plain matchLabels are evaluated
        for _, wl, wfile, _, _ in _selected_owners(ns, sel.get("matchLabels") or {}):
            hpa = hpa_targets.get(obj_key(wl))
            if hpa:
                replicas, src = (hpa[2].get("minReplicas") or 1), f"HPA/{hpa[0]} minReplicas"
            else:
                replicas, src = (wl.get("spec") or {}).get("replicas", 1), "replicas"
            if isinstance(replicas, int) and mn >= replicas:
                add("pdb-blocks-drain", "MUST", pfile,
                    f"PDB/{pname}: minAvailable={mn} but {wl.get('kind')}/{(wl.get('metadata') or {}).get('name','?')} "
                    f"{src}={replicas} — no pod can ever be evicted, so node drains hang",
                    "6.8", hint="spec.minAvailable")


def check_secrets(obj, f):
    """Flag credential-shaped literals. Walks env vars, ConfigMap/Secret data, and annotations."""
    kind = obj.get("kind")
    name = obj.get("metadata", {}).get("name", "?")

    if kind == "Secret":
        for key in (obj.get("stringData") or {}):
            add("plaintext-secret", "MUST", f,
                f"Secret/{name}: stringData.{key} holds a literal value — git history is permanent, so this needs rotation, not deletion",
                "8.1", hint=f"stringData.{key}")
        for key in (obj.get("data") or {}):
            add("plaintext-secret", "MUST", f,
                f"Secret/{name}: data.{key} holds a base64 literal (encoding is not encryption)",
                "8.1", hint=f"data.{key}")

    if kind == "ConfigMap":
        for key, val in (obj.get("data") or {}).items():
            if isinstance(val, str) and PEM_KEY.search(val):
                add("secret-in-configmap", "MUST", f,
                    f"ConfigMap/{name}: data.{key} contains a PEM private key",
                    "8.2", hint=f"data.{key}")
            elif SECRET_KEY.search(str(key)) and _looks_secret(val):
                add("secret-in-configmap", "MUST", f,
                    f"ConfigMap/{name}: data.{key} looks like a credential — ConfigMaps aren't access-controlled like Secrets and often reach logs",
                    "8.2", hint=f"data.{key}")

    for akey, aval in ((obj.get("metadata") or {}).get("annotations") or {}).items():
        if akey == "kubectl.kubernetes.io/last-applied-configuration":
            continue  # echo of the object itself; findings would duplicate
        if isinstance(aval, str) and (PEM_KEY.search(aval) or (SECRET_KEY.search(str(akey)) and _looks_secret(aval))):
            add("secret-in-annotation", "MUST", f,
                f"{kind}/{name}: annotation '{akey}' holds a credential-shaped value — annotations are readable by anyone who can list the object",
                "8.2", hint=f"metadata.annotations['{akey}']")

    for pod_spec, base in pod_specs(obj):
        for c, cpath in containers_of(pod_spec):
            for i, env in enumerate(c.get("env") or []):
                if not isinstance(env, dict) or "value" not in env:
                    continue  # valueFrom is the correct pattern
                val = env["value"]
                if (isinstance(val, str) and PEM_KEY.search(val)) or (
                        SECRET_KEY.search(str(env.get("name", ""))) and _looks_secret(val)):
                    add("secret-in-env", "MUST", f,
                        f"{name}/{c.get('name','?')}: env '{env.get('name')}' has a literal credential-shaped value — use valueFrom.secretKeyRef",
                        "8.2", hint=f"{base}.{cpath}.env[{i}].value")


def _looks_secret(val) -> bool:
    if not isinstance(val, str):
        return False
    v = val.strip()
    if not v or PLACEHOLDER.search(v):
        return False
    return bool(SECRET_VALUE.fullmatch(v))


def check_inline_script(obj, f):
    """Executable logic embedded in a manifest command/args."""
    for pod_spec, base in pod_specs(obj):
        name = obj.get("metadata", {}).get("name", "?")
        for c, cpath in containers_of(pod_spec):
            for field in ("command", "args"):
                for i, part in enumerate(c.get(field) or []):
                    if isinstance(part, str) and part.count("\n") >= 3:
                        lines = part.count("\n") + 1
                        add("inline-script", "GOOD", f,
                            f"{name}/{c.get('name','?')}: {lines}-line script embedded in {field} — can't be tested, linted, "
                            f"or type-checked, and bypasses the image entrypoint",
                            "11.6", hint=f"{base}.{cpath}.{field}[{i}]")


def check_deprecated_api(obj, f):
    api = obj.get("apiVersion", "")
    kind = obj.get("kind", "")
    hit = REMOVED_APIS.get((api, kind))
    if hit:
        replacement, removed_in = hit
        add("deprecated-api", "MUST", f,
            f"{kind} uses '{api}', removed in Kubernetes {removed_in} — use '{replacement}'. Fails to apply on any "
            f"cluster at or above that version.",
            "10.1", hint="apiVersion")


def index_file(path: Path, display: str):
    """First pass: record HPAs and workloads so cross-object rules can pair them."""
    try:
        docs = list(yaml.safe_load_all(path.read_text(encoding="utf-8", errors="replace")))
    except (OSError, yaml.YAMLError):
        return  # review_file reports the parse error; don't double-report here
    for obj in docs:
        if not isinstance(obj, dict) or "kind" not in obj:
            continue
        kind = obj.get("kind")
        if kind == "HorizontalPodAutoscaler":
            spec = obj.get("spec") or {}
            ref = spec.get("scaleTargetRef") or {}
            if ref.get("name") and ref.get("kind"):
                key = obj_key(obj, kind=ref["kind"], name=ref["name"])
                hpa_targets[key] = (obj.get("metadata", {}).get("name", "?"), display, spec)
        elif kind in ("Deployment", "StatefulSet", "ReplicaSet"):
            workloads[obj_key(obj)] = (obj, display)
        if kind == "Service":
            services.append((obj, display))
        elif kind == "PodDisruptionBudget":
            pdbs.append((obj, display))
        if kind in WORKLOAD_KINDS and kind not in ("Job", "CronJob"):
            ns = (obj.get("metadata") or {}).get("namespace") or ""
            if kind == "Pod":
                labels, pspec = (obj.get("metadata") or {}).get("labels") or {}, obj.get("spec") or {}
            else:
                tmpl = (obj.get("spec") or {}).get("template") or {}
                labels, pspec = (tmpl.get("metadata") or {}).get("labels") or {}, tmpl.get("spec") or {}
            pod_owners.append((ns, obj, display, labels, pspec))


def review_file(path: Path, display: str):
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        print(f"warn: cannot read {display}: {e}", file=sys.stderr)
        return
    try:
        docs = list(yaml.safe_load_all(text))
    except yaml.YAMLError as e:
        add("yaml-parse-error", "MUST", display,
            f"YAML does not parse: {str(e).splitlines()[0]}", "—")
        return

    for obj in docs:
        if not isinstance(obj, dict) or "kind" not in obj:
            continue
        check_deprecated_api(obj, display)
        check_rbac(obj, display)
        check_service(obj, display)
        check_ingress(obj, display)
        check_hpa(obj, display)
        check_secrets(obj, display)
        check_availability(obj, display)
        check_inline_script(obj, display)
        for pod_spec, base in pod_specs(obj):
            check_security_context(obj, display, pod_spec, base)
            check_resources(obj, display, pod_spec, base)
            check_images(obj, display, pod_spec, base)
            check_probes(obj, display, pod_spec, base)


def main():
    args = [a for a in sys.argv[1:] if a != "--json"]
    as_json = "--json" in sys.argv[1:]
    if not args:
        print(__doc__)
        return 2

    seen = 0
    targets: list[tuple[Path, str]] = []
    for arg in args:
        root = Path(arg)
        if root.is_dir():
            for p in sorted(root.rglob("*")):
                if p.suffix in (".yaml", ".yml") and p.is_file():
                    targets.append((p, str(p.relative_to(root))))
        elif root.is_file():
            targets.append((root, root.name))
        else:
            print(f"warn: no such path: {arg}", file=sys.stderr)

    # Pass 1: index HPAs and workloads. Pass 2: per-object checks. Pass 3: pairs.
    for path, display in targets:
        index_file(path, display)
    for path, display in targets:
        review_file(path, display)
        seen += 1
    check_hpa_crossref()
    check_service_ports()
    check_pdb_crossref()

    order = {"MUST": 0, "GOOD": 1}
    findings.sort(key=lambda x: (order.get(x["severity"], 2), x["file"], x["rule"]))

    if as_json:
        print(json.dumps({"files_scanned": seen, "findings": findings}, indent=2))
    else:
        print(f"scanned {seen} file(s), {len(findings)} finding(s)\n")
        for sev in ("MUST", "GOOD"):
            group = [x for x in findings if x["severity"] == sev]
            if not group:
                continue
            print(f"=== {sev} ({len(group)}) ===")
            for x in group:
                print(f"  [{x['rule']}] {x['file']}  (§{x['checklist_ref']})")
                print(f"      {x['message']}")
                if x["hint"]:
                    print(f"      at: {x['hint']}")
            print()
        if not findings:
            print("No deterministic findings. Model-judgment items still need review "
                  "(see references/checklist.md §2.4, §5.4, §11).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
