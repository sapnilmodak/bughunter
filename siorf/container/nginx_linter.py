"""Nginx config linter - static security review of an nginx.conf.

Flags the TLS, header, information-disclosure and proxy misconfigurations that
matter for the workspace's web/proxy front-end, each with a reproducible
proof-of-concept (curl / testssl) so a reviewer can confirm it against the live
server. Reuses the ``ComposeFinding`` shape so it renders through the same UI.

This is a lightweight line/directive linter; for deep dataflow checks the
proven tool `gixy` is run alongside it by the engine when available.
"""

import re
from typing import Dict, List

from siorf.container.models import ComposeFinding
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_WEAK_TLS = ("sslv3", "tlsv1 ", "tlsv1;", "tlsv1.1")
_WEAK_CIPHER_TOKENS = ("rc4", "3des", "des-cbc", "null", "md5", "export", "anon", "adh", ":low", "!")


def _poc(confirm, expected, manual):
    return {"summary": "Confirm against the live server.", "confirm": confirm,
            "expected": expected, "exploit": [], "destructive": False, "manual_steps": manual}


class NginxConfigLinter:
    def lint(self, content: str) -> List[ComposeFinding]:
        out: List[ComposeFinding] = []
        lines = content.splitlines()
        lowered = content.lower()

        def add(rule_id, severity, path, snippet, description, impact, remediation, poc):
            out.append(ComposeFinding(
                rule_id=rule_id, severity=severity, service="nginx", description=description,
                path=path, snippet=snippet[:200], impact=impact, remediation=remediation,
                references=["https://nginx.org/en/docs/", "https://github.com/yandex/gixy"], poc=poc,
            ))

        for i, raw in enumerate(lines, start=1):
            line = raw.strip()
            low = line.lower()
            if low.startswith("#") or not low:
                continue

            # Weak TLS protocols
            if low.startswith("ssl_protocols"):
                if any(w in low for w in _WEAK_TLS):
                    add("nginx_weak_tls_protocol", "high", f"ssl_protocols:{i}", line,
                        "nginx enables a weak TLS/SSL protocol (SSLv3/TLSv1.0/TLSv1.1).",
                        "Legacy protocols are vulnerable to downgrade/padding attacks (POODLE/BEAST).",
                        "Set `ssl_protocols TLSv1.2 TLSv1.3;` only.",
                        _poc(["testssl.sh <host>:443", "nmap --script ssl-enum-ciphers -p 443 <host>",
                              "openssl s_client -tls1_1 -connect <host>:443 </dev/null  # connect = enabled"],
                             "A successful TLSv1.0/1.1 handshake confirms the weak protocol is served.",
                             ["Run `testssl.sh <host>` or force `openssl s_client -tls1_1`."]))

            # Weak ciphers
            if low.startswith("ssl_ciphers"):
                if any(t in low for t in _WEAK_CIPHER_TOKENS if t not in ("!",)):
                    add("nginx_weak_ssl_ciphers", "high", f"ssl_ciphers:{i}", line,
                        "nginx offers weak/legacy SSL ciphers (RC4/3DES/NULL/EXPORT/MD5/anon).",
                        "Weak ciphers enable eavesdropping or downgrade on TLS sessions.",
                        "Use a modern cipher suite (Mozilla 'intermediate'/'modern') and `ssl_prefer_server_ciphers on;`.",
                        _poc(["testssl.sh <host>:443", "nmap --script ssl-enum-ciphers -p 443 <host>"],
                             "The enumerated cipher list includes the weak entries.",
                             ["Run `testssl.sh <host>` and review the cipher grades."]))

            # server_tokens on -> version disclosure
            if low.startswith("server_tokens") and "off" not in low:
                add("nginx_server_tokens_on", "low", f"server_tokens:{i}", line,
                    "server_tokens is on (default) - nginx leaks its exact version in responses/errors.",
                    "Version disclosure helps an attacker target known-version CVEs.",
                    "Set `server_tokens off;`.",
                    _poc(["curl -sI https://<host>/ | grep -i server",
                          "curl -s https://<host>/doesnotexist | grep -i nginx"],
                         "A `Server: nginx/<version>` header or versioned error page confirms disclosure.",
                         ["Run `curl -sI https://<host>/` and look at the Server header."]))

            # autoindex on -> directory listing
            if low.startswith("autoindex") and "on" in low:
                add("nginx_autoindex_on", "medium", f"autoindex:{i}", line,
                    "autoindex is on - nginx serves directory listings, exposing file names/structure.",
                    "Directory listing can reveal backups, secrets, source files.",
                    "Set `autoindex off;` and serve only intended files.",
                    _poc(["curl -s https://<host>/<dir>/   # returns an HTML directory listing"],
                         "An HTML index of a directory confirms autoindex.",
                         ["Request a directory path and see if a listing is returned."]))

            # SSRF-prone proxy_pass with a variable
            if low.startswith("proxy_pass") and "$" in line:
                add("nginx_proxy_pass_variable", "high", f"proxy_pass:{i}", line,
                    "proxy_pass uses a variable in the upstream - request-controlled routing can enable SSRF/open-proxy.",
                    "If any part of the upstream URL is request-controlled, an attacker may reach internal services.",
                    "Use a fixed upstream, or strictly validate/allowlist the variable and resolver scope.",
                    _poc(["curl -s 'https://<host>/<proxied-path>' -H 'Host: 169.254.169.254'  # probe internal reachability"],
                         "Reaching an internal/metadata endpoint via the proxy confirms SSRF exposure.",
                         ["Test whether request-controlled input changes the proxied upstream."]))

        # Missing security headers (whole-file check on server/http context)
        for header, rule, sev, why in (
            ("strict-transport-security", "nginx_missing_hsts", "medium", "HSTS not set - users can be downgraded to HTTP (SSL-strip)."),
            ("x-content-type-options", "nginx_missing_xcto", "low", "X-Content-Type-Options not set - MIME sniffing risk."),
            ("x-frame-options", "nginx_missing_xfo", "low", "X-Frame-Options/frame-ancestors not set - clickjacking risk."),
        ):
            missing = header not in lowered
            if header == "x-frame-options" and "content-security-policy" in lowered:
                missing = False  # a CSP frame-ancestors directive also mitigates clickjacking
            if missing:
                add(rule, sev, "add_header", f"(no {header})",
                    f"nginx does not set the {header} response header.",
                    why,
                    f"Add `add_header {header} ...;` (and `always`) in the server/location block.",
                    _poc([f"curl -sI https://<host>/ | grep -i '{header}'"],
                         f"No `{header}` line in the response headers confirms it is missing.",
                         [f"Run `curl -sI https://<host>/` and check for the {header} header."]))
        return out

    def count_documents(self, content: str) -> int:
        return 1 if content.strip() else 0
