import { describe, expect, it } from 'vitest';
import { GOALS, buildGuidedGraph, compareRuns, practiceRun, readRun, runAt } from './guided';
import type { NodeCatalog, PipelineRun } from '@/lib/api/scan-pipelines';

const run = (change: Partial<PipelineRun>): PipelineRun => ({ ...practiceRun(), ...change });

describe('guided mode', () => {
  it('connects every check to the verdict, with the repository first', () => {
    for (const goal of GOALS) {
      for (const depth of ['quick', 'standard', 'thorough'] as const) {
        const graph = buildGuidedGraph({} as NodeCatalog, goal, depth, 'https://example.com/a.git');
        const ids = new Set(graph.nodes.map((n) => n.id));
        expect(graph.edges.every((e) => ids.has(e.source) && ids.has(e.target))).toBe(true);
        for (const check of goal.checks[depth].filter((c) => c !== 'recon')) {
          expect(graph.edges).toContainEqual({ source: check, target: 'verify' });
          if (goal.input.kind === 'repo') expect(graph.edges).toContainEqual({ source: 'git', target: check });
        }
      }
    }
  });

  it('never calls an unfinished or undecided run safe', () => {
    expect(readRun(run({ verdict: 'passed', status: 'completed' })).outcome).toBe('safe');
    expect(readRun(run({ verdict: 'passed', status: 'failed' })).outcome).not.toBe('safe');
    expect(readRun(run({ verdict: 'inconclusive' })).outcome).toBe('unsure');
    expect(readRun(run({ verdict: null, status: 'failed' })).outcome).toBe('failed');
    expect(readRun(run({ verdict: 'failed' })).outcome).toBe('blocked');
  });

  it('compares only complete runs', () => {
    const before = practiceRun();
    const after = practiceRun();
    after.nodes.gate.detail = { ...after.nodes.gate.detail, items: before.nodes.gate.detail.items?.slice(1) };
    expect(compareRuns(before, after)).toEqual({ fixed: 1, added: 0, remaining: 2 });
    after.nodes.sca = { ...after.nodes.sca, status: 'failed' };
    expect(compareRuns(before, after)).toBeNull();
  });

  it('replays recorded node states', () => {
    const recorded = practiceRun();
    recorded.nodes = {
      a: { type: 'sast', status: 'completed', error: null, detail: {}, started_at: 10, finished_at: 20 },
      b: { type: 'sca', status: 'failed', error: 'x', detail: {}, started_at: 20, finished_at: 30 },
    };
    const states = (t: number) => Object.values(runAt(recorded, t).nodes).map((n) => n.status);
    expect(states(5)).toEqual(['pending', 'pending']);
    expect(states(15)).toEqual(['running', 'pending']);
    expect(states(30)).toEqual(['completed', 'failed']);
  });
});
