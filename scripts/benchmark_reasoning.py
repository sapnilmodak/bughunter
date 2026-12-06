"""Measure the Phase 3 engine on synthetic graphs. Prints REAL measurements for this machine only; nothing here is a claim about production scale.

Usage: python scripts/benchmark_reasoning.py [sizes...]   (default: 200 1000 5000 20000 assets)
The synthetic graph: a fan of externally discovered URLs, servers linked by DEPLOYED_ON/CONNECTS_TO in a random mesh (cycles included), ~10% of servers carry an RCE
finding, ~10% run as the admin role from the AWS identity fixture. It is a stress shape, not a model of real networks."""
import random
import sys
import time
import tracemalloc

sys.path.insert(0, ".")
from siorf.identity.collectors import aws  # noqa: E402
from siorf.identity.engine import IdentityModel  # noqa: E402
from siorf.reasoning import rules as R  # noqa: E402
from siorf.reasoning.engine import discover  # noqa: E402
from siorf.reasoning.graph import UnifiedGraph  # noqa: E402
from tests.identity.fixtures import aws_doc  # noqa: E402
from tests.reasoning.fixtures import ROLE_ADMIN, asset, finding, rel  # noqa: E402


def build(n: int, seed: int = 7) -> UnifiedGraph:
    rnd = random.Random(seed)
    g = UnifiedGraph(identity=IdentityModel.from_bundles([aws.collect(aws_doc(), 1.0)]))
    g.assets["role"] = asset("role", "role", "Ec2AdminRole", key=ROLE_ADMIN)
    servers = [f"s{i}" for i in range(n)]
    for s in servers:
        g.assets[s] = asset(s, "server", s)
    for i in range(max(1, n // 50)):
        g.assets[f"u{i}"] = asset(f"u{i}", "url", f"https://app{i}.example", attrs={"root_target": True})
        g.rels.append(rel(f"ru{i}", "DEPLOYED_ON", f"u{i}", rnd.choice(servers)))
    for i, s in enumerate(servers):
        for j in range(3):
            g.rels.append(rel(f"c{i}-{j}", "CONNECTS_TO", s, rnd.choice(servers)))
        if rnd.random() < 0.1:
            g.findings[f"f{i}"] = finding(f"f{i}", s, "RCE", [94], "confirmed" if rnd.random() < 0.3 else "unverified")
        if rnd.random() < 0.1:
            g.rels.append(rel(f"ra{i}", "RUNS_AS", s, "role"))
    g.reindex()
    return g


def main() -> None:
    sizes = [int(a) for a in sys.argv[1:]] or [200, 1000, 5000, 20000]
    rules = R.baseline_rules()
    print(f"{'assets':>8} {'rels':>8} {'findings':>9} {'paths':>6} {'visited':>9} {'truncated':>22} {'seconds':>8} {'peak MB':>8}")
    for n in sizes:
        g = build(n)
        tracemalloc.start()
        t = time.perf_counter()
        res = discover(g, rules, {"type": "external"}, None, {"timeout_s": 60, "max_nodes_visited": 1000000})
        dt = time.perf_counter() - t
        peak = tracemalloc.get_traced_memory()[1] / 1e6
        tracemalloc.stop()
        print(f"{len(g.assets):>8} {len(g.rels):>8} {len(g.findings):>9} {len(res['paths']):>6} {res['nodes_visited']:>9} {','.join(res['truncated']) or '-':>22} {dt:>8.2f} {peak:>8.1f}")


if __name__ == "__main__":
    main()
