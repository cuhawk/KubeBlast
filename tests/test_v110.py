import json
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from kubeblast.graph import analyze, read_inventory
from kubeblast.models import Inventory
from kubeblast.parsers.k8s_rbac import KubernetesParser
from kubeblast.remediate import minimum_cut_set, write_remediation
from kubeblast.sarif import render_sarif

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("cap,expected", [
    ("SYS_ADMIN", True),
    ("CAP_SYS_PTRACE", True),
    ("sys_module", True),
    ("DAC_READ_SEARCH", True),
    ("BPF", True),
    ("ALL", True),
    ("NET_BIND_SERVICE", False),
    ("CHOWN", False),
])
def test_dangerous_capabilities_detection(cap, expected):
    inventory = Inventory()
    parser = KubernetesParser(inventory)
    parser.ingest({
        "kind": "Pod",
        "metadata": {"name": "agent", "namespace": "ai"},
        "spec": {
            "automountServiceAccountToken": False,
            "containers": [{"name": "c", "securityContext": {"capabilities": {"add": [cap]}}}],
        },
    }, "pod.yaml")
    parser.finish()
    assert any(edge.rule == "k8s_dangerous_cap" for edge in inventory.edges) is expected


@pytest.mark.parametrize("path,expected", [
    ("/var/run/docker.sock", True),
    ("/run/containerd/containerd.sock", True),
    ("/run/crio/crio.sock", True),
    ("/var/run/", True),
    ("/", True),
    ("/var/log/app", False),
    ("/tmp/cache", False),
])
def test_runtime_socket_hostpath_detection(path, expected):
    inventory = Inventory()
    parser = KubernetesParser(inventory)
    parser.ingest({
        "kind": "Pod",
        "metadata": {"name": "agent", "namespace": "ai"},
        "spec": {
            "automountServiceAccountToken": False,
            "volumes": [{"name": "sock", "hostPath": {"path": path}}],
        },
    }, "pod.yaml")
    parser.finish()
    sock_edges = [edge for edge in inventory.edges if edge.rule == "k8s_runtime_socket"]
    assert bool(sock_edges) is expected
    if expected:
        assert inventory.nodes[sock_edges[0].target].impact == 9


@pytest.mark.parametrize("profile,kind,reachable", [
    ("restricted", "Deployment", False),
    ("baseline", "Deployment", False),
    ("privileged", "Deployment", True),
    ("restricted", "Pod", True),
])
def test_host_namespaces_and_caps_respect_pod_security(profile, kind, reachable):
    inventory = Inventory()
    parser = KubernetesParser(inventory)
    parser.ingest({
        "kind": "Namespace",
        "metadata": {"name": "ai", "labels": {"pod-security.kubernetes.io/enforce": profile}},
    }, "ns.yaml")
    pod_spec = {
        "automountServiceAccountToken": False,
        "hostPID": True,
        "hostNetwork": True,
        "containers": [{"name": "c", "securityContext": {"capabilities": {"add": ["SYS_ADMIN"]}}}],
    }
    parser.ingest({
        "kind": kind,
        "metadata": {"name": "agent", "namespace": "ai"},
        "spec": pod_spec if kind == "Pod" else {"template": {"spec": pod_spec}},
    }, "workload.yaml")
    parser.finish()
    paths = analyze(inventory)["paths"]
    assert bool(paths) is reachable
    assert {"k8s_host_pid", "k8s_host_network", "k8s_dangerous_cap"} <= {e.rule for e in inventory.edges}


def test_v110_vulnerable_and_hardened_corpus_and_cut_set(tmp_path):
    vuln_report = analyze(read_inventory([ROOT / "examples" / "v110" / "vulnerable"]))
    hard_report = analyze(read_inventory([ROOT / "examples" / "v110" / "hardened"]))
    assert hard_report["paths"] == []
    assert hard_report["findings"] == []

    vuln_rules = {edge["rule"] for edge in vuln_report["findings"]}
    assert {
        "k8s_token_create",
        "k8s_runtime_socket",
        "k8s_dangerous_cap",
        "k8s_host_pid",
        "k8s_host_network",
    } <= vuln_rules

    pairs = {(p["nodes"][0], p["nodes"][-1]) for p in vuln_report["paths"] if p["impact"] >= 7}
    assert ("k8s:user:ci-bot", "aws:admin-capability") in pairs
    assert ("k8s:workload:ai-agents:Pod:mcp-runner", "k8s:host:ai-agents:Pod:mcp-runner") in pairs

    cut = minimum_cut_set(vuln_report)
    assert any(edge["rule"] in {"k8s_token_create", "aws_irsa", "aws_admin"} for edge in cut["edges"])

    sarif = render_sarif(vuln_report)
    sarif_rules = {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
    assert {"k8s_token_create", "k8s_runtime_socket", "k8s_dangerous_cap", "k8s_host_pid"} <= sarif_rules

    write_remediation(vuln_report, tmp_path)
    rego = tmp_path / "kubeblast.rego"
    kyverno_file = tmp_path / "kyverno.yaml"
    vpol_file = tmp_path / "validating-policy.yaml"
    assert rego.is_file() and kyverno_file.is_file() and vpol_file.is_file()

    # Validate generated OPA Rego and Kyverno policies with real binaries when present
    opa = shutil.which("opa")
    if opa:
        subprocess.run([opa, "check", "--strict", str(rego)], check=True)
        for name, expected_nonempty in (("vulnerable", True), ("hardened", False)):
            docs = list(yaml.safe_load_all((ROOT / "examples" / "v110" / name / "cluster.yaml").read_text()))
            role = next(d for d in docs if d["kind"] == "Role")
            payload = tmp_path / f"{name}_role.json"
            payload.write_text(json.dumps({"request": {"kind": {"kind": "Role"}, "object": role}}))
            res = subprocess.run(
                [opa, "eval", "--format", "raw", "--data", str(rego), "--input", str(payload), "data.kubeblast.deny"],
                check=True, capture_output=True, text=True,
            )
            assert bool(json.loads(res.stdout)) is expected_nonempty

    kyverno = shutil.which("kyverno")
    if kyverno:
        res_v = subprocess.run(
            [kyverno, "apply", str(vpol_file), "--resource",
             str(ROOT / "examples" / "v110" / "vulnerable" / "cluster.yaml"), "--remove-color"],
            capture_output=True, text=True,
        )
        assert res_v.returncode == 1, res_v.stdout + res_v.stderr
        assert "error: 0" in res_v.stdout
        assert "KubeBlast blocks k8s token create" in res_v.stdout

        res_h = subprocess.run(
            [kyverno, "apply", str(vpol_file), "--resource",
             str(ROOT / "examples" / "v110" / "hardened" / "cluster.yaml"), "--remove-color"],
            capture_output=True, text=True,
        )
        assert res_h.returncode == 0, res_h.stdout + res_h.stderr
        assert "error: 0" in res_h.stdout
