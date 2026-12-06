"""Windows readers for the fixed capabilities. The ONLY module allowed to import `winreg`, and it only READS: OpenKey (KEY_READ), QueryValueEx, EnumKey, CloseKey. No value is written, no program is
run and no native library is loaded (tests enforce this). Every registry location is a constant here; nothing comes from a task's parameters.

A value that is absent or unreadable is reported as unknown (`compliant: None`) with a note: Windows defaults differ between versions and editions, so they are not assumed."""
from __future__ import annotations

import platform
import socket
from typing import Any, Callable, Dict, List, Optional, Tuple

try:
    import winreg
except ImportError:                                    # not Windows
    winreg = None

CURRENT_VERSION = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
UNINSTALL = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
RDP = r"SYSTEM\CurrentControlSet\Control\Terminal Server"
RDP_TCP = RDP + r"\WinStations\RDP-Tcp"
UAC = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
SMB_SERVER = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
TCPIP = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
LSA = r"SYSTEM\CurrentControlSet\Control\Lsa"
SECURE_BOOT = r"SYSTEM\CurrentControlSet\Control\SecureBoot\State"
FIREWALL = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"
FIREWALL_POLICY = r"SOFTWARE\Policies\Microsoft\WindowsFirewall"
DEFENDER = r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection"
DEFENDER_POLICY = r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection"
SCRIPT_BLOCK = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"


def available() -> bool:
    return winreg is not None


def read_value(path: str, name: str, wow32: bool = False) -> Tuple[Optional[Any], Optional[str]]:
    """(value, why it is unknown) from HKEY_LOCAL_MACHINE."""
    if winreg is None:
        return None, "not a Windows host"
    view = winreg.KEY_WOW64_32KEY if wow32 else winreg.KEY_WOW64_64KEY
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | view)
    except FileNotFoundError:
        return None, "the registry key does not exist"
    except OSError:
        return None, "the registry key cannot be read by the agent's account"
    try:
        return winreg.QueryValueEx(key, name)[0], None
    except FileNotFoundError:
        return None, "the value is not configured"
    except OSError:
        return None, "the value cannot be read"
    finally:
        winreg.CloseKey(key)


def subkeys(path: str, wow32: bool = False, limit: int = 5000) -> List[str]:
    if winreg is None:
        return []
    view = winreg.KEY_WOW64_32KEY if wow32 else winreg.KEY_WOW64_64KEY
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | view)
    except OSError:
        return []
    out: List[str] = []
    try:
        while len(out) < limit:
            try:
                out.append(winreg.EnumKey(key, len(out)))
            except OSError:
                break
    finally:
        winreg.CloseKey(key)
    return out


def os_details() -> Dict[str, Any]:
    v = {n: read_value(CURRENT_VERSION, n)[0] for n in ("ProductName", "DisplayVersion", "ReleaseId", "CurrentBuild", "UBR", "EditionID", "InstallationType")}
    build = str(v["CurrentBuild"] or platform.version().split(".")[-1])
    name = str(v["ProductName"] or "Windows")
    if build.isdigit() and int(build) >= 22000 and name.startswith("Windows 10"):
        name = "Windows 11" + name[len("Windows 10"):]               # Windows 11 still reports "Windows 10" in this value
    return {"os_name": name, "os_version": str(v["DisplayVersion"] or v["ReleaseId"] or platform.release()), "os_pretty": f"{name} {v['DisplayVersion'] or ''} (build {build}.{v['UBR'] if v['UBR'] is not None else '?'})".replace("  ", " "),
            "kernel": f"{build}.{v['UBR']}" if v["UBR"] is not None else build, "edition": v["EditionID"], "installation_type": v["InstallationType"]}


def installed_software(limit: int) -> Dict[str, Any]:
    """Machine-wide installed programs from the uninstall registry keys (64 and 32 bit). Per-user installations and Store apps are not listed."""
    found: Dict[Tuple[str, str], Dict[str, str]] = {}
    for wow32 in (False, True):
        for k in subkeys(UNINSTALL, wow32):
            path = UNINSTALL + "\\" + k
            name = read_value(path, "DisplayName", wow32)[0]
            if not name or read_value(path, "SystemComponent", wow32)[0] == 1:
                continue
            version = str(read_value(path, "DisplayVersion", wow32)[0] or "")
            found[(str(name)[:200], version[:100])] = {"name": str(name)[:200], "version": version[:100]}
    pkgs = sorted(found.values(), key=lambda p: (p["name"].lower(), p["version"]))
    return {"package_manager": "windows-uninstall-registry", "count": len(pkgs), "packages": pkgs[:limit], "truncated": len(pkgs) > limit,
            "note": "machine-wide programs only; per-user installations and Store apps are not listed"}


def _result(value: Any, why: Optional[str], compliant: Callable[[Any], bool], note: Optional[str] = None) -> Dict[str, Any]:
    if value is None:
        return {"present": False, "value": None, "compliant": None, "note": why}
    try:
        ok = bool(compliant(value))
    except (TypeError, ValueError):
        return {"present": True, "value": str(value)[:100], "compliant": None, "note": "unexpected value"}
    return {"present": True, "value": value if isinstance(value, (int, str)) else str(value)[:100], "compliant": ok, "note": note}


def _policy_first(policy_path: str, path: str, name: str) -> Tuple[Any, Optional[str], str]:
    """A group policy value overrides the local setting."""
    v, why = read_value(policy_path, name)
    if v is not None:
        return v, None, "set by group policy"
    v, why = read_value(path, name)
    return v, why, "local setting"


def posture(check: str) -> Dict[str, Any]:
    if check == "win_rdp_disabled":
        return _result(*read_value(RDP, "fDenyTSConnections"), lambda v: v == 1, "1 means Remote Desktop connections are denied")
    if check == "win_rdp_nla":
        return _result(*read_value(RDP_TCP, "UserAuthentication"), lambda v: v == 1, "1 means Network Level Authentication is required")
    if check == "win_uac_enabled":
        return _result(*read_value(UAC, "EnableLUA"), lambda v: v == 1)
    if check == "win_smb1_disabled":
        return _result(*read_value(SMB_SERVER, "SMB1"), lambda v: v == 0, "SMB server setting; the optional Windows feature is not queried")
    if check == "win_ip_forwarding":
        return _result(*read_value(TCPIP, "IPEnableRouter"), lambda v: v == 0)
    return {"present": False, "value": None, "compliant": None, "note": "not applicable on Windows"}


def control(name: str) -> Dict[str, Any]:
    if name.startswith("win_firewall_"):
        profile = {"win_firewall_domain": "DomainProfile", "win_firewall_private": "StandardProfile", "win_firewall_public": "PublicProfile"}[name]
        gp = "PrivateProfile" if profile == "StandardProfile" else profile
        v, why, origin = _policy_first(FIREWALL_POLICY + "\\" + gp, FIREWALL + "\\" + profile, "EnableFirewall")
        out = _result(v, why, lambda x: x == 1, origin + "; a third-party firewall is not detected")
    elif name == "win_lsa_protection":
        out = _result(*read_value(LSA, "RunAsPPL"), lambda v: v in (1, 2))
    elif name == "win_secure_boot":
        out = _result(*read_value(SECURE_BOOT, "UEFISecureBootEnabled"), lambda v: v == 1)
    elif name == "win_defender_realtime":
        v, why, origin = _policy_first(DEFENDER_POLICY, DEFENDER, "DisableRealtimeMonitoring")
        out = _result(v, why, lambda x: x == 0, origin + "; value 1 means real-time protection is turned off")
    elif name == "win_script_block_logging":
        out = _result(*read_value(SCRIPT_BLOCK, "EnableScriptBlockLogging"), lambda v: v == 1)
    else:
        out = {"present": False, "value": None, "compliant": None, "note": "not applicable on Windows"}
    out["recommended"] = out["compliant"] is True
    return out


def tcp_listening(port: int, timeout: float = 1.0) -> Dict[str, Any]:
    """Whether something accepts TCP connections on this machine's own addresses. No byte is sent."""
    addresses = ["127.0.0.1", "::1"]
    try:
        addresses += [a[4][0] for a in socket.getaddrinfo(socket.gethostname(), None, type=socket.SOCK_STREAM)]
    except OSError:
        pass
    tried = []
    for address in list(dict.fromkeys(addresses))[:12]:
        try:
            socket.create_connection((address, port), timeout=timeout).close()
            return {"tcp_port": port, "listening": True, "matches": 1, "address": address}
        except OSError:
            tried.append(address)
    return {"tcp_port": port, "listening": False, "matches": 0, "note": f"no connection accepted on {len(tried)} local address(es); a local firewall can also refuse it"}
