import type { ControlFlowGraph } from '@/types/binary-analysis';

/**
 * Deterministic layered layout for CFG nodes (BFS depth → X, siblings → Y, slight Z wave).
 * Stable across re-renders (no randomness).
 */
export function computeCfgNodePositions(
  cfg: ControlFlowGraph
): Record<string, [number, number, number]> {
  const { nodes, edges } = cfg;
  const positions: Record<string, [number, number, number]> = {};
  if (nodes.length === 0) return positions;
  if (nodes.length === 1) {
    positions[nodes[0].id] = [0, 0, 0];
    return positions;
  }

  const idSet = new Set(nodes.map((n) => n.id));

  const incomingCount = new Map<string, number>();
  nodes.forEach((n) => incomingCount.set(n.id, 0));
  edges.forEach((e) => {
    if (idSet.has(e.from) && idSet.has(e.to)) {
      incomingCount.set(e.to, (incomingCount.get(e.to) || 0) + 1);
    }
  });

  const adj = new Map<string, string[]>();
  edges.forEach((e) => {
    if (!idSet.has(e.from) || !idSet.has(e.to)) return;
    if (!adj.has(e.from)) adj.set(e.from, []);
    adj.get(e.from)!.push(e.to);
  });

  const roots = nodes.filter((n) => (incomingCount.get(n.id) || 0) === 0);
  const queue: string[] = (roots.length ? roots : [nodes[0]]).map((n) => n.id);
  const level = new Map<string, number>();
  queue.forEach((id) => level.set(id, 0));

  let qi = 0;
  while (qi < queue.length) {
    const id = queue[qi++];
    const L = level.get(id) ?? 0;
    for (const to of adj.get(id) || []) {
      if (!level.has(to)) {
        level.set(to, L + 1);
        queue.push(to);
      }
    }
  }

  let maxLevel = 0;
  nodes.forEach((n) => {
    if (!level.has(n.id)) {
      const m = Math.max(...Array.from(level.values()), 0);
      level.set(n.id, m + 1);
    }
    maxLevel = Math.max(maxLevel, level.get(n.id)!);
  });

  const byLevel = new Map<number, string[]>();
  nodes.forEach((n) => {
    const L = level.get(n.id) ?? 0;
    if (!byLevel.has(L)) byLevel.set(L, []);
    byLevel.get(L)!.push(n.id);
  });

  const sortedLevels = Array.from(byLevel.keys()).sort((a, b) => a - b);

  sortedLevels.forEach((L) => {
    const ids = (byLevel.get(L) || []).slice().sort();
    const n = ids.length;
    ids.forEach((id, i) => {
      const spread = n <= 1 ? 0 : (i - (n - 1) / 2) * 2.5;
      const zWave = Math.sin(i * 1.618033988749895 + L * 0.41) * 1.15;
      const x =
        maxLevel === 0 ? 0 : (L - maxLevel / 2) * (maxLevel > 2 ? 3.4 : 4.2);
      positions[id] = [x, spread, zWave];
    });
  });

  return positions;
}
