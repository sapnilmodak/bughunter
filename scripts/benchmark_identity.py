"""Benchmark the Phase 2 identity pipeline on SYNTHETIC AWS-shaped data (not customer data).

    python scripts/benchmark_identity.py 200 1000

For each size N (number of users) it builds N users, N/10 groups, N/5 roles and matching policies, then times: parse, canonical ingestion
(through the Phase 1 pipeline into SQLite), model load, graph build (incl. derived edges), full attack-path analysis, one blast radius,
one what-if simulation and permission-evaluation latency. Numbers describe this code on this machine only."""
import asyncio
import os
import random
import statistics
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from siorf.identity import analysis as an  # noqa: E402
from siorf.identity.collectors import aws  # noqa: E402
from siorf.identity.engine import PermissionEngine  # noqa: E402
from siorf.identity.service import IdentityService  # noqa: E402
from siorf.storage.database import Database  # noqa: E402
from tests.intelligence.helpers import AuditSink, add_workspace, make_sources  # noqa: E402

A = "111122223333"


def doc(n: int, seed: int = 7):
    rnd = random.Random(seed)
    arn = lambda k, nm: f"arn:aws:iam::{A}:{k}/{nm}"
    groups = [{"GroupName": f"g{i}", "GroupId": f"G{i}", "Arn": arn("group", f"g{i}"), "AttachedManagedPolicies": [{"PolicyName": f"gp{i}", "PolicyArn": f"arn:aws:iam::{A}:policy/gp{i}"}]} for i in range(max(2, n // 10))]
    roles = [{"RoleName": f"r{i}", "RoleId": f"R{i}", "Arn": arn("role", f"r{i}"), "Path": "/", "AssumeRolePolicyDocument": {"Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{A}:root"}, "Action": "sts:AssumeRole"}]},
              "AttachedManagedPolicies": [{"PolicyName": "Admin" if i % 25 == 0 else f"rp{i}", "PolicyArn": f"arn:aws:iam::{'aws' if i % 25 == 0 else A}:policy/{'AdministratorAccess' if i % 25 == 0 else f'rp{i}'}"}]} for i in range(max(2, n // 5))]
    users = [{"UserName": f"u{i}", "UserId": f"U{i}", "Arn": arn("user", f"u{i}"), "GroupList": [f"g{rnd.randrange(len(groups))}" for _ in range(rnd.randint(0, 2))],
              "AttachedManagedPolicies": [{"PolicyName": "PolicyWriter", "PolicyArn": f"arn:aws:iam::{A}:policy/PolicyWriter"}] if i % 50 == 7 else []} for i in range(n)]
    pol = lambda name, st, acct=A: {"PolicyName": name, "PolicyId": name, "Arn": f"arn:aws:iam::{acct}:policy/{name}", "PolicyVersionList": [{"VersionId": "v1", "IsDefaultVersion": True, "Document": {"Statement": st}}]}
    policies = [pol("AdministratorAccess", [{"Effect": "Allow", "Action": "*", "Resource": "*"}], "aws"), pol("PolicyWriter", [{"Effect": "Allow", "Action": ["iam:AttachUserPolicy", "iam:PutUserPolicy"], "Resource": "*"}])]
    policies += [pol(f"gp{i}", [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}] + [{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": arn("role", f"r{rnd.randrange(len(roles))}")} for _ in range(2)]) for i in range(len(groups))]
    policies += [pol(f"rp{i}", [{"Effect": "Allow", "Action": ["ec2:Describe*", "s3:GetObject"], "Resource": "*"}]) for i in range(len(roles)) if i % 25 != 0]
    return {"UserDetailList": users, "GroupDetailList": groups, "RoleDetailList": roles, "Policies": policies}


async def run(n: int):
    d = doc(n)
    out = {"users": n}
    t = time.perf_counter(); b = aws.collect(d, 1.0); out["parse_s"] = round(time.perf_counter() - t, 3); out.update(b.stats())
    tmp = tempfile.mkdtemp()
    db = Database(os.path.join(tmp, "b.db")); await db.connect(); await make_sources(db); await add_workspace(db, "w1")
    svc = IdentityService(db, audit=AuditSink()); await svc.ensure_schema()
    c = await svc.create_connector("w1", "aws", "bench", "import", None, {}, None, "bench")
    t = time.perf_counter(); job = await svc.collect("w1", c["connector_id"], d, "bench"); out["collect_ingest_s"] = round(time.perf_counter() - t, 2); out["job_status"] = job["status"]
    out["ingest_nodes_per_s"] = round(b.stats()["nodes"] / max(out["collect_ingest_s"], 1e-9))
    t = time.perf_counter(); model = await svc.load_model("w1"); out["load_model_s"] = round(time.perf_counter() - t, 3)
    t = time.perf_counter(); view = an.GraphView(model); out["graph_build_s"] = round(time.perf_counter() - t, 2); out["derived_edges"] = len(view.derived)
    t = time.perf_counter(); paths = view.all_paths(); out["all_paths_s"] = round(time.perf_counter() - t, 2); out["paths"] = len(paths)
    t = time.perf_counter(); cb = view.betweenness(); out["betweenness_s"] = round(time.perf_counter() - t, 2) if cb is not None else "skipped (bound)"
    t = time.perf_counter(); view.sccs(); out["scc_s"] = round(time.perf_counter() - t, 3)
    start = next(p["start"] for p in paths) if paths else next(iter(model.nodes))
    t = time.perf_counter(); view.blast_radius(start); out["blast_one_s"] = round(time.perf_counter() - t, 3)
    t = time.perf_counter(); res = an.simulate(model, [{"op": "disable_principal", "principal": start}]); out["simulate_s"] = round(time.perf_counter() - t, 2)
    eng = PermissionEngine(model)
    users = [k for k, v in model.nodes.items() if v.kind == "user"]
    lat = []
    for i in range(1000):
        u = users[i % len(users)]
        t = time.perf_counter(); eng.evaluate(u, "s3:GetObject", "arn:aws:s3:::bucket/key"); lat.append((time.perf_counter() - t) * 1000)
    lat.sort(); out["eval_ms_p50"], out["eval_ms_p95"] = round(statistics.median(lat), 3), round(lat[int(len(lat) * 0.95)], 3)
    import resource
    out["peak_rss_mb"] = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024)
    return out


async def main():
    for n in [int(a) for a in sys.argv[1:]] or [200, 1000]:
        print(await run(n), flush=True)


asyncio.run(main())
