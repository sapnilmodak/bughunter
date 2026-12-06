# Windows agent: **PARTIAL** (capabilities checked on a real host; the agent itself is BLOCKED here)

**No claim is made that the agent works end to end on Windows.** Enrollment, mTLS, heartbeat, policy, the isolated executor, updates and the installer have never run successfully on Windows.

## Run on a real Windows host (2026-11-25, Windows 11 10.0.26300, Python 3.12)
`tests/agent/windows_host_check.py` calls the capability functions directly with the standard library only: `host.os_inventory`, `host.software_inventory`, `host.config_posture`, `security.control_check`, `host.service_health` (TCP port) and `net.reachability` (loopback). Result: 0 problems. It does **not** go through enrollment, signed tasks, the policy engine or the child-process executor.

```
set PYTHONPATH=agent && python tests/agent/windows_host_check.py
```

## Why the whole agent is still blocked on this host
Importing `cryptography`'s native extension fails:

```
ImportError: DLL load failed while importing _rust: An Application Control policy has blocked this file.
```

The agent needs `cryptography` for its device key, CSR, request signatures, certificates and Ed25519 envelope verification. The policy was not worked around, and the installer does not work around it either. `tests/agentfleet/e2e/run_e2e_windows.ps1` checks this first and reports `BLOCKED` (exit code 3). **Run it on a Windows host whose policy allows the library to turn this page into end-to-end evidence.**

## Capabilities
| Capability | Version | On Windows |
|---|---|---|
| `agent.self_test`, `host.os_inventory`, `agent.certificate_health`, `net.reachability` | unchanged | portable |
| `host.software_inventory` | 1.1.0 | installed programs from the uninstall registry keys |
| `host.config_posture` | 1.1.0 | `win_rdp_disabled`, `win_rdp_nla`, `win_uac_enabled`, `win_smb1_disabled`, `win_ip_forwarding` |
| `security.control_check` | 1.1.0 | `win_firewall_domain`, `win_firewall_private`, `win_firewall_public`, `win_lsa_protection`, `win_secure_boot`, `win_defender_realtime`, `win_script_block_logging` |
| `host.service_health` | 1.1.0 | TCP port: connects to this machine's own addresses. Process by name: **not available**, reported as unknown |

* A check that belongs to the other operating system, or a registry value that is absent, is reported as unknown (`null`), never as compliant or non-compliant.
* Registry access lives in `winhost.py` only and is read-only (`KEY_READ`; open, query, enumerate, close). A source test enforces this. `ctypes`, subprocesses and shell execution remain banned.
* Values come from the registry, so they show configuration, not proof that a protection is effective.
* **Operator action:** the four 1.1.0 manifests must be signed, registered and allowed by policy again before the control plane will send these tasks.

## Install and uninstall (`agent/packaging/install.ps1`, `uninstall.ps1`)
Both have been parsed only, **never executed**. The installer must be run elevated, accepts only an `https://` control plane, installs into `Program Files`, restricts the data and state folders with `icacls` (SYSTEM, Administrators, LOCAL SERVICE) and registers the scheduled task `AnaveshakAgent` as LOCAL SERVICE, **disabled**. It does not enroll the agent; enrolling and enabling the task are separate manual steps.

## Not implemented or not verified
* No native Windows service (a scheduled task is used), no MSI, no Authenticode signing.
* **Key protection:** the private key is a file protected only by the folder ACL the installer sets; no DPAPI, TPM or certificate store. A local administrator can read it. A manual (non-installer) setup gets no ACL tightening, and `check_key_permissions` does nothing on Windows.
* Update staging, activation at start and the staged-version pointer are untested on Windows/NTFS. `install.ps1 -ReleaseKey <publisher.pem>` pins the publisher in `agent.json`, without which updates are refused; this parameter has not been executed.
* The isolated executor on Windows has only the wall-clock timeout and output cap (no CPU or address-space limits).

## Status for the definition of done
"Windows agent works": **BLOCKED** (cannot start on the available machine). Windows capabilities: **VERIFIED at function level on one host**. Windows packaging: **PARTIAL / unexecuted**.
