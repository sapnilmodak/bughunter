"""Runs the agent's capabilities on a REAL Windows machine using only the standard library (no cryptography, no network beyond this machine). Read-only.

  set PYTHONPATH=agent  &&  python tests/agent/windows_host_check.py"""
import json
import os
import socket
import sys
import tempfile

from anaveshak_agent import capabilities

WIN_POSTURE = ["win_rdp_disabled", "win_rdp_nla", "win_uac_enabled", "win_smb1_disabled", "win_ip_forwarding"]
WIN_CONTROLS = ["win_firewall_domain", "win_firewall_private", "win_firewall_public", "win_lsa_protection", "win_secure_boot", "win_defender_realtime", "win_script_block_logging"]


def main() -> int:
    assert os.name == "nt", "this check is for Windows"
    results, problems = {}, []
    state = tempfile.mkdtemp()
    ctx = {"state_dir": state, "key_path": os.path.join(state, "k"), "cert_path": os.path.join(state, "c"), "ca_path": os.path.join(state, "ca"), "server_skew": 0.0}
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(16)                                     # nothing accepts: the backlog must hold every probe
    free = socket.socket()
    free.bind(("127.0.0.1", 0))
    closed_port = free.getsockname()[1]
    free.close()

    def run(name, cid, params):
        # the capability function itself; the agent's child-process executor needs `cryptography` and is checked separately
        try:
            results[name] = json.loads(json.dumps(capabilities.run_capability(cid, params, ctx)))
        except Exception as exc:
            results[name] = {}
            problems.append(f"{name}: {type(exc).__name__}: {exc}")
        return results[name]

    osr = run("os", "host.os_inventory", {})
    sw = run("software", "host.software_inventory", {"limit": 2000})
    post = run("posture", "host.config_posture", {"checks": WIN_POSTURE + ["ssh_root_login"]})
    ctl = run("controls", "security.control_check", {"controls": WIN_CONTROLS + ["aslr"]})
    up = run("port_open", "host.service_health", {"tcp_port": listener.getsockname()[1]})
    down = run("port_closed", "host.service_health", {"tcp_port": closed_port})
    proc = run("process", "host.service_health", {"process_name": "explorer.exe"})
    reach = run("reach", "net.reachability", {"host": "127.0.0.1", "port": listener.getsockname()[1]})
    listener.close()

    def expect(condition, text):
        if not condition:
            problems.append(text)
    if not problems:
        expect(osr["system"] == "Windows" and osr["os_name"].startswith("Windows") and osr["kernel"].split(".")[0].isdigit(), f"os inventory: {osr}")
        expect(sw["count"] > 0 and all(p["name"] for p in sw["packages"]), "software inventory is empty")
        expect(set(post["checks"]) == set(WIN_POSTURE + ["ssh_root_login"]) and post["checks"]["ssh_root_login"]["compliant"] is None, "posture keys")
        expect(post["compliant"] + post["non_compliant"] >= 1, "no posture check could be evaluated")
        expect(ctl["controls"]["aslr"]["compliant"] is None and ctl["compliant"] + ctl["non_compliant"] >= 1, "no control could be evaluated")
        expect(up["listening"] is True and down["listening"] is False, f"port check: {up} {down}")
        expect(proc["running"] is None, "an unavailable check must be unknown, not false")
        expect(reach["reachable"] is True, "reachability")
        with open(os.path.join(os.path.dirname(capabilities.__file__), "catalog.json"), encoding="utf-8") as f:
            catalog = {c["capability_id"]: c for c in json.load(f)["capabilities"]}
        for cid in ("host.software_inventory", "host.config_posture", "security.control_check", "host.service_health"):
            expect("windows" in catalog[cid]["platforms"] and catalog[cid]["version"] == "1.1.0", f"catalog {cid}")
        expect(set(catalog["host.config_posture"]["input_schema"]["properties"]["checks"]["items"]["enum"]) >= set(WIN_POSTURE), "posture checks in the catalog")
        expect(set(catalog["security.control_check"]["input_schema"]["properties"]["controls"]["items"]["enum"]) >= set(WIN_CONTROLS), "controls in the catalog")
    summary = {k: v for k, v in results.items() if k != "software"}
    summary["software"] = {k: v for k, v in (results.get("software") or {}).items() if k != "packages"}
    print(json.dumps(summary, indent=1))
    print("PROBLEMS:", len(problems))
    for p in problems:
        print(" -", p)
    print("WINDOWS CAPABILITIES OK" if not problems else "FAILED")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
