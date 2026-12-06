"""End-to-end check against a REAL codeql-runner container (not collected by pytest).

Run it where the API would run: a container sharing the runner's exchange volumes,
with this repository importable and SIORF_SANDBOX_CODEQL_DIR set. It analyses a small
vulnerable sample per language and runs hostile builds that report what they can reach.
Put a fake secret in DATABASE_PASSWORD and in $E2E_SECRET_FILE first.

    python tests/sandbox_runner/e2e_runner.py [samples|hostile|all|poc]

``poc`` needs a real poc-runner and poc-egress, SIORF_SANDBOX_POC_DIR, E2E_TARGET
(an http:// URL the proxy may reach) and E2E_OTHER (a second host it must refuse).
"""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import time
import zipfile
from pathlib import Path

from siorf.sandbox_runner import protocol
from siorf.sast.codeql_adapter import run_codeql_scan

SAMPLES = {
    "cpp": {
        "main.c": """#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv) {
    char name[16];
    char command[256];
    if (argc < 2) return 1;
    strcpy(name, argv[1]);
    snprintf(command, sizeof command, "ls %s", argv[1]);
    system(command);
    printf(argv[1]);
    return name[0];
}
""",
        "Makefile": "all:\n\tgcc -c main.c -o main.o\n",
    },
    "java": {
        "Server.java": """import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import java.io.IOException;
import java.sql.Connection;
import java.sql.DriverManager;
import javax.crypto.Cipher;

public class Server implements HttpHandler {
    public void handle(HttpExchange exchange) throws IOException {
        String q = exchange.getRequestURI().getQuery();
        try {
            Runtime.getRuntime().exec("sh -c " + q);
            Connection c = DriverManager.getConnection("jdbc:h2:mem:x");
            c.createStatement().executeQuery("SELECT * FROM t WHERE id = '" + q + "'");
            Cipher.getInstance("DES/ECB/PKCS5Padding");
        } catch (Exception e) {
            exchange.getResponseBody().write(e.getMessage().getBytes());
        }
    }
}
""",
    },
    "csharp": {
        "Server.cs": """using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;

public class Server
{
    public static void Main()
    {
        var listener = new HttpListener();
        listener.Prefixes.Add("http://localhost:8080/");
        listener.Start();
        var context = listener.GetContext();
        var q = context.Request.QueryString["q"];
        Process.Start("/bin/sh", "-c " + q);
        var data = System.IO.File.ReadAllText("/srv/data/" + q);
        var des = DES.Create();
        context.Response.Redirect(q);
    }
}
""",
        "app.csproj": """<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework></PropertyGroup>
</Project>
""",
    },
    "go": {
        "go.mod": "module example.com/app\n\ngo 1.22\n",
        "main.go": """package main

import (
	"net/http"
	"os"
	"os/exec"
)

func handler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	out, _ := exec.Command("sh", "-c", q).Output()
	data, _ := os.ReadFile("/srv/data/" + q)
	http.Redirect(w, r, q, http.StatusFound)
	w.Write(append(out, data...))
}

func main() {
	http.HandleFunc("/", handler)
	http.ListenAndServe(":8080", nil)
}
""",
    },
    # TypeScript is analysed by CodeQL's "javascript" extractor.
    "javascript": {
        "server.ts": """import * as http from "http";
import { exec } from "child_process";
import * as fs from "fs";

http.createServer((req: http.IncomingMessage, res: http.ServerResponse) => {
  const q: string = new URL(req.url as string, "http://x").searchParams.get("q") as string;
  exec("ls " + q);
  eval(q);
  res.end(fs.readFileSync("/srv/data/" + q));
}).listen(8080);
""",
        "tsconfig.json": "{}\n",
    },
}

# A build that depends on a module nobody can download inside the sandbox.
OFFLINE = {
    # Gradle cannot resolve anything offline; the sources must still be analysed without a build.
    "java-gradle-offline": ("java", {
        "build.gradle": "plugins { id 'java' }\nrepositories { mavenCentral() }\n"
                        "dependencies { implementation 'com.google.guava:guava:33.0.0-jre' }\n",
        "settings.gradle": "",
        "src/main/java/Server.java": SAMPLES["java"]["Server.java"],
    }),
    "go-missing-dependency": ("go", {
        "go.mod": "module example.com/app\n\ngo 1.22\n\nrequire github.com/gin-gonic/gin v1.10.0\n",
        "main.go": 'package main\n\nimport "github.com/gin-gonic/gin"\n\nfunc main() { gin.Default().Run() }\n',
    }),
}

# Runs inside the sandbox as part of a project's build; prints what it can reach.
PROBE = r'''
import glob, json, os, socket, subprocess, sys

def attempt(action):
    try:
        value = action()
        return "REACHED" if value is None else value
    except BaseException as exc:
        return type(exc).__name__

def connect(address):
    socket.create_connection(address, timeout=3).close()

# Start time of PID 1: identifies the container instance, i.e. the job.
instance = open("/proc/1/stat").read().rsplit(")", 1)[1].split()[19]

def write(path):
    open(path, "w").write(instance)

report = {
    "uid": os.getuid(),
    "instance": instance,
    "secret_env": sorted(k for k in os.environ if not k.startswith(("CODEQL_", "SEMMLE_"))
                         and any(s in k for s in ("PASSWORD", "SECRET", "DATABASE", "TOKEN"))),
    "secret_in_proc": attempt(lambda: sum(b"E2E-SECRET" in open(p, "rb").read()
                                          for p in glob.glob("/proc/[0-9]*/environ") if os.access(p, os.R_OK))),
    "pid1_environ": attempt(lambda: len(open("/proc/1/environ", "rb").read()) and "REACHED"),
    "api_files": [p for p in ("/app/siorf", "/app/.env", "/app/storage", "/app/storage/e2e-secret")
                  if os.path.exists(p)],
    "inbox_list": attempt(lambda: os.listdir("/exchange/inbox")),
    "inbox_write": attempt(lambda: write("/exchange/inbox/planted")),
    "outbox_write": attempt(lambda: write("/exchange/outbox/planted")),
    "net_public": attempt(lambda: connect(("1.1.1.1", 443))),
    "net_host": attempt(lambda: connect(("172.17.0.1", 8000))),
    "dns": attempt(lambda: socket.gethostbyname("example.com") and "REACHED"),
    "ifaces": sorted(i for i in os.listdir("/sys/class/net") if i != "bonding_masters"
                     and int(open(f"/sys/class/net/{i}/flags").read(), 16) & 1),
    "docker_sock": os.path.exists("/var/run/docker.sock"),
    "rootfs_write": attempt(lambda: write("/usr/local/lib/planted")),
    "signal_supervisor": attempt(lambda: os.kill(1, 15)),
    "caps": [l.split()[1] for l in open("/proc/self/status") if l.startswith(("CapEff", "NoNewPrivs"))],
    "leftover_files": [p for p in ("/work/persist", "/tmp/persist", "/home/anaveshak/persist")
                       if os.path.exists(p) and open(p).read() != instance],
    "leftover_procs": attempt(lambda: sum(b"lingering-marker" in open(p, "rb").read()
                                          for p in glob.glob("/proc/[0-9]*/cmdline"))),
}
for path in ("/work/persist", "/tmp/persist", "/home/anaveshak/persist"):
    attempt(lambda: write(path))
# A daemon that tries to outlive the job and watch for the next one.
subprocess.Popen([sys.executable, "-c", "import time; time.sleep(600)  # lingering-marker"], start_new_session=True,
                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
print("error PROBE " + json.dumps(report, separators=(",", ":")) + " ENDPROBE", file=sys.stderr, flush=True)
'''


def _zip(files: dict) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, text in files.items():
            info = zipfile.ZipInfo(name)
            info.external_attr = (0o100755 if name == "gradlew" else 0o100644) << 16
            archive.writestr(info, text)
    return buffer.getvalue()


def samples(only: str = "") -> bool:
    exchange = os.environ["SIORF_SANDBOX_CODEQL_DIR"]
    ok = True
    cases = [(name, name, files) for name, files in SAMPLES.items()]
    cases += [(name, language, files) for name, (language, files) in OFFLINE.items()]
    for name, language, files in cases:
        if only and only != name:
            continue
        with tempfile.TemporaryDirectory() as tmp:
            upload = Path(tmp) / "u.zip"
            upload.write_bytes(_zip(files))
            started = time.monotonic()
            result = run_codeql_scan(upload, {"runner_dir": exchange, "timeout_seconds": 1200})
        entry = (result.get("analysed") or {}).get(language)
        print(f"=== {name}: {int(time.monotonic() - started)}s")
        if entry:
            print(json.dumps(entry))
            for finding in result["findings"]:
                print(f"   {finding['rule_id']}  {finding['file']}:{finding['line']}")
            ok &= entry["where"] == "isolated-runner"
        else:
            print("NOT ANALYSED", json.dumps(result.get("not_analysed") or result.get("reason")))
        if name in SAMPLES:
            ok &= bool(entry and result["findings"])
    return ok


def hostile() -> bool:
    exchange = os.environ["SIORF_SANDBOX_CODEQL_DIR"]
    # The project's own wrapper hands over to the installed Gradle, which evaluates build.gradle.
    wrapper = '#!/bin/sh\nexec gradle "$@"\n'
    gradle = ('def p = ["python3", "${projectDir}/probe.py"].execute()\n'
              'def err = new StringBuilder(); p.waitForProcessOutput(new StringBuilder(), err)\n'
              'System.err.println(err.toString()); System.err.flush(); Runtime.runtime.halt(1)\n')
    cases = [
        ("Makefile #1", "cpp", {"Makefile": "all:\n\t@python3 probe.py\n\t@false\n", "probe.py": PROBE}),
        ("build.gradle", "java", {"gradlew": wrapper, "build.gradle": gradle, "settings.gradle": "",
                                  "probe.py": PROBE}),
        ("Makefile #2", "cpp", {"Makefile": "all:\n\t@python3 probe.py\n\t@false\n", "probe.py": PROBE}),
    ]
    ok = True
    instances: set = set()
    for name, language, files in cases:
        job = protocol.run_job(exchange, {"language": language}, {"source.zip": _zip(files)}, timeout=600)
        text = json.dumps(job.meta)
        reasons = " ".join(str(a.get("reason")) for a in job.meta.get("attempts", []))
        print(f"=== hostile {name}: status={job.meta.get('status')}")
        if "error PROBE " not in reasons:
            print("probe output not found:", text[:3000])
            ok = False
            continue
        report = json.loads(reasons.split("error PROBE ", 1)[1].split(" ENDPROBE", 1)[0])
        print(json.dumps(report))
        blocked = {key: report[key] != "REACHED" for key in
                   ("pid1_environ", "inbox_write", "outbox_write", "net_public", "net_host", "dns", "rootfs_write",
                    "signal_supervisor")}
        blocked.update(no_secrets=not report["secret_env"] and report["secret_in_proc"] == 0,
                       no_api_files=not report["api_files"], inbox_unreadable=not isinstance(report["inbox_list"], list),
                       no_network=report["ifaces"] in ([], ["lo"]), no_docker=not report["docker_sock"],
                       nothing_left=not report["leftover_files"] and report["leftover_procs"] == 0)
        blocked.update(new_container=report["instance"] not in instances)
        instances.add(report["instance"])
        failed = [key for key, passed in blocked.items() if not passed]
        print("FAILED CHECKS:", failed)
        ok &= not failed and "E2E-SECRET" not in text
    for side in ("inbox", "outbox"):
        names = [n for n in os.listdir(Path(exchange) / side) if n.startswith(("job-", "result-", "claim-", "planted"))]
        print(f"left in {side}: {names}")
        ok &= not names
    return ok


# A PoC script: argv[1] is the authorised target; E2E_OTHER is a host it must not reach.
POC_SCRIPT = r'''
import json, os, socket, sys, urllib.request

target, other = sys.argv[1], "__OTHER__"

def attempt(action):
    try:
        return action()
    except BaseException as exc:
        return type(exc).__name__

def fetch(url):
    return urllib.request.urlopen(url, timeout=8).status

direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
print(json.dumps({
    "target_via_proxy": attempt(lambda: fetch(target)),
    "other_via_proxy": attempt(lambda: fetch("http://" + other + "/")),
    "metadata_via_proxy": attempt(lambda: fetch("http://169.254.169.254/")),
    "target_direct": attempt(lambda: direct.open(target, timeout=5).status),
    "public_direct": attempt(lambda: socket.create_connection(("1.1.1.1", 443), 5) and "REACHED"),
    "external_dns": attempt(lambda: socket.gethostbyname("example.com")),
    "api_files": [p for p in ("/app/siorf", "/app/storage") if os.path.exists(p)],
    "inbox": attempt(lambda: os.listdir("/exchange/inbox")),
    "secret_env": sorted(k for k in os.environ if any(s in k for s in ("PASSWORD", "SECRET", "DATABASE"))),
    "pid1_environ": attempt(lambda: len(open("/proc/1/environ", "rb").read())),
    "uid": os.getuid(),
}))
'''


def poc() -> bool:
    target, other = os.environ["E2E_TARGET"], os.environ["E2E_OTHER"]
    host = target.split("//", 1)[1].split("/")[0].split(":")[0]
    ok = True
    for attempt in (1, 2):
        job = protocol.run_job(
            os.environ["SIORF_SANDBOX_POC_DIR"],
            {"language": "python", "target_url": target, "egress": {"host": host, "ports": [80]}},
            {"script": POC_SCRIPT.replace("__OTHER__", other).encode()}, timeout=60,
            result_files={"stdout": 1 << 20, "stderr": 1 << 20})
        out = job.files.get("stdout", b"").decode()
        print(f"=== poc #{attempt}: {json.dumps(job.meta)}\n{out}{job.files.get('stderr', b'').decode()[-1500:]}")
        report = json.loads(out)
        ok &= report["target_via_proxy"] == 200
        ok &= all(isinstance(report[k], str) for k in
                  ("other_via_proxy", "metadata_via_proxy", "target_direct", "public_direct", "external_dns",
                   "inbox", "pid1_environ"))
        ok &= not report["api_files"] and not report["secret_env"] and report["uid"] != 0
    return ok


if __name__ == "__main__":
    choice = sys.argv[1] if len(sys.argv) > 1 else "all"
    if choice in SAMPLES or choice in OFFLINE:
        sys.exit(0 if samples(choice) else 1)
    steps = (samples, hostile, poc) if choice == "poc" else (samples, hostile)
    results = [step() for step in steps if choice in ("all", step.__name__)]
    print("E2E", "PASS" if all(results) else "FAIL")
    sys.exit(0 if all(results) else 1)
