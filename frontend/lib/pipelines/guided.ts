/** Guided mode: goals, presets, and plain-language reading of a run. Pure functions only. */
import type { Finding, NodeCatalog, PipelineRun } from '@/lib/api/scan-pipelines';
import { autoLayout, defaultParams, type PipelineGraph } from './graph';

export type Depth = 'quick' | 'standard' | 'thorough';

export interface Goal {
  key: string;
  title: string;
  promise: string;
  /** What the single input asks for. */
  input: { label: string; placeholder: string; help: string; kind: 'url' | 'repo' | 'file'; accept?: string };
  checks: Record<Depth, string[]>;
}

const CODE: Record<Depth, string[]> = {
  quick: ['secrets', 'sca'],
  standard: ['secrets', 'sca', 'sast', 'code_audit'],
  thorough: ['secrets', 'sca', 'sast', 'code_audit', 'cspm', 'container'],
};

export const GOALS: Goal[] = [
  {
    key: 'code', title: 'Check my code', promise: 'Find security problems before you release.',
    input: { label: 'Where is the code?', placeholder: 'https://github.com/your-org/your-app.git', help: 'The Git address of the repository.', kind: 'repo' },
    checks: CODE,
  },
  {
    key: 'dependencies', title: 'Check my libraries', promise: 'Find third-party packages with known weaknesses.',
    input: { label: 'Where is the code?', placeholder: 'https://github.com/your-org/your-app.git', help: 'The Git address of the repository.', kind: 'repo' },
    checks: { quick: ['sca'], standard: ['sca'], thorough: ['sca', 'container'] },
  },
  {
    key: 'website', title: 'Check a website', promise: 'Test a web application you are allowed to test.',
    input: { label: 'Which website?', placeholder: 'https://app.your-company.com', help: 'It must be on the authorized targets list.', kind: 'url' },
    checks: { quick: ['web_scan'], standard: ['web_scan'], thorough: ['recon', 'web_scan'] },
  },
  {
    key: 'mobile', title: 'Check a mobile app', promise: 'Inspect an Android or iPhone app file.',
    input: { label: 'Upload the app file', placeholder: '', help: 'An .apk or .ipa file.', kind: 'file', accept: '.apk,.ipa' },
    checks: { quick: ['mobile'], standard: ['mobile'], thorough: ['mobile'] },
  },
];

export const DEPTHS: { key: Depth; title: string; help: string }[] = [
  { key: 'quick', title: 'Quick', help: 'The fastest useful answer.' },
  { key: 'standard', title: 'Standard', help: 'Recommended for every release.' },
  { key: 'thorough', title: 'Thorough', help: 'Everything available. Takes longest.' },
];

/** Release rule of each depth: how many serious problems are still acceptable. */
export const POLICY: Record<Depth, { max_critical: number; max_high: number | null; text: string }> = {
  quick: { max_critical: 0, max_high: null, text: 'Blocks on any critical problem.' },
  standard: { max_critical: 0, max_high: 0, text: 'Blocks on any critical or high problem.' },
  thorough: { max_critical: 0, max_high: 0, text: 'Blocks on any critical or high problem.' },
};

const WEB_PROFILE: Record<Depth, string> = { quick: 'quick', standard: 'active-safe', thorough: 'deep' };

export function buildGuidedGraph(catalog: NodeCatalog, goal: Goal, depth: Depth, value: string): PipelineGraph {
  const checks = goal.checks[depth];
  const nodes: PipelineGraph['nodes'] = [];
  const edges: PipelineGraph['edges'] = [];
  const add = (id: string, type: string, params: Record<string, unknown> = {}) =>
    nodes.push({ id, type, position: { x: 0, y: 0 }, params: { ...defaultParams(catalog, type), ...params } });

  if (goal.input.kind === 'repo') add('git', 'git_source', { repo_url: value });
  if (checks.includes('recon')) add('recon', 'recon', { target: hostOf(value) });
  for (const type of checks.filter((c) => c !== 'recon')) {
    if (type === 'web_scan') add(type, type, { target: value, profile: WEB_PROFILE[depth] });
    else if (type === 'mobile') add(type, type, { file_id: value });
    else add(type, type);
    if (goal.input.kind === 'repo') edges.push({ source: 'git', target: type });
    if (checks.includes('recon')) edges.push({ source: 'recon', target: type });
    edges.push({ source: type, target: 'verify' });
  }
  add('verify', 'verify');
  add('gate', 'gate', { max_critical: POLICY[depth].max_critical, max_high: POLICY[depth].max_high });
  add('report', 'report');
  edges.push({ source: 'verify', target: 'gate' }, { source: 'gate', target: 'report' });
  return autoLayout(catalog, { nodes, edges });
}

function hostOf(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return url;
  }
}

/** A stable name, so the same goal on the same target keeps one history to compare against. */
export function guidedName(goal: Goal, depth: Depth, value: string, fileName = ''): string {
  const target = goal.input.kind === 'file' ? fileName || value : value.replace(/^[a-z]+:\/\//i, '').replace(/\.git$/, '');
  return `${goal.title} · ${target} · ${depth}`.slice(0, 120);
}

export const CHECK_NAMES: Record<string, string> = {
  git_source: 'Fetching your code', recon: 'Mapping the website', sast: 'Code weaknesses', sca: 'Third-party libraries',
  secrets: 'Leaked passwords and keys', code_audit: 'Code quality audit', cspm: 'Cloud setup files',
  container: 'Container files', web_scan: 'Website tests', mobile: 'Mobile app inspection',
  verify: 'Removing duplicates', gate: 'Applying your release rule', report: 'Writing the report',
};

export interface Advice { means: string; fix: string[] }

const ADVICE: Record<string, Advice> = {
  secrets: {
    means: 'A password, key or token is written inside the code. Anyone who can read the code can use it.',
    fix: ['Cancel or rotate this credential at the provider first.', 'Remove it from the code and load it from a secret store.', 'Run this check again.'],
  },
  sca: {
    means: 'A library your app uses has a publicly known weakness.',
    fix: ['Upgrade the library to a fixed version.', 'If no fix exists, check whether your app uses the affected part.', 'Run this check again.'],
  },
  sast: {
    means: 'A pattern in your own code could let an attacker misuse it.',
    fix: ['Open the file at the line shown.', 'Validate input and use safe library functions instead of building commands or queries from text.', 'Run this check again.'],
  },
  code_audit: {
    means: 'The audit found code that needs a person to review it.',
    fix: ['Open the file at the line shown.', 'Fix it, or record why it is acceptable.', 'Run this check again.'],
  },
  cspm: {
    means: 'A cloud setup file would create a resource with a risky setting.',
    fix: ['Open the file shown.', 'Remove public access and turn on encryption and logging where reported.', 'Run this check again.'],
  },
  container: {
    means: 'A container file has a setting that weakens isolation.',
    fix: ['Pin image versions, do not run as root and avoid privileged options.', 'Run this check again.'],
  },
  web_scan: {
    means: 'The live website behaved in a way that may be exploitable.',
    fix: ['Open the scan record to see the request and response.', 'Fix the server or application setting.', 'Run this check again.'],
  },
  mobile: {
    means: 'The app package contains a risky setting or data.',
    fix: ['Change the app setting named in the finding.', 'Build the app again and upload the new file.'],
  },
};

export const adviceFor = (scanner: string): Advice =>
  ADVICE[scanner] ?? { means: 'A security check reported this item.', fix: ['Review the evidence.', 'Fix it and run the check again.'] };

export type Outcome = 'running' | 'blocked' | 'safe' | 'unsure' | 'failed' | 'cancelled';

export interface Reading { outcome: Outcome; headline: string; explanation: string }

const SERIOUS = ['critical', 'high'];

/** Every finding the run's gate saw (or its report, when there is no gate). */
export function findingsOf(run: PipelineRun): Finding[] {
  const nodes = Object.values(run.nodes);
  const source = nodes.find((n) => n.type === 'gate' && n.detail.items) ?? nodes.find((n) => n.type === 'report' && n.detail.items);
  return source?.detail.items ?? [];
}

export const countsOf = (run: PipelineRun): Record<string, number> =>
  Object.values(run.nodes).find((n) => n.type === 'gate')?.detail.counts ?? {};

export function missingChecks(run: PipelineRun): string[] {
  const failed = Object.values(run.nodes)
    .filter((n) => n.status === 'failed')
    .map((n) => `${CHECK_NAMES[n.type] ?? n.type}: ${n.error ?? 'did not finish'}`);
  const partial = Object.values(run.nodes).find((n) => n.type === 'gate')?.detail.incomplete ?? [];
  return [...failed, ...partial];
}

/** What the run means, in words. A run is never called safe unless its rule actually passed. */
export function readRun(run: PipelineRun): Reading {
  if (run.status === 'running') {
    return { outcome: 'running', headline: 'Checking now', explanation: 'You can leave this page and come back.' };
  }
  if (run.status === 'cancelled') {
    return { outcome: 'cancelled', headline: 'You stopped this check', explanation: 'Nothing was decided. Start it again when ready.' };
  }
  if (run.verdict === 'failed') {
    const counts = countsOf(run);
    const serious = SERIOUS.reduce((sum, level) => sum + (counts[level] ?? 0), 0);
    return {
      outcome: 'blocked', headline: 'Do not release yet',
      explanation: `${serious} serious problem${serious === 1 ? '' : 's'} break your release rule. Start with the first one below.`,
    };
  }
  if (run.status === 'completed' && run.verdict === 'passed') {
    return { outcome: 'safe', headline: 'Passed your release rule', explanation: 'The checks that ran found nothing that breaks the rule. This is not proof that no weakness exists.' };
  }
  if (run.verdict === 'inconclusive') {
    return { outcome: 'unsure', headline: 'Cannot say yet', explanation: 'Part of the checking did not complete, so a safe answer is not possible.' };
  }
  return { outcome: 'failed', headline: 'The check did not finish', explanation: 'No decision was made. See what went wrong below.' };
}

export interface Change { fixed: number; added: number; remaining: number }

const identity = (f: Finding) => [f.scanner, f.rule, f.location, f.subject].join('\u0001');

/** Compares two runs. Returns null when either run did not finish every check, which would mislead. */
export function compareRuns(previous: PipelineRun, current: PipelineRun): Change | null {
  if ([previous, current].some((r) => r.status !== 'completed' || missingChecks(r).length > 0)) return null;
  const before = new Set(findingsOf(previous).map(identity));
  const after = new Set(findingsOf(current).map(identity));
  return {
    fixed: [...before].filter((k) => !after.has(k)).length,
    added: [...after].filter((k) => !before.has(k)).length,
    remaining: [...after].filter((k) => before.has(k)).length,
  };
}

/** The state of every node at one moment of a recorded run, for replay. */
export function runAt(run: PipelineRun, time: number): PipelineRun {
  const nodes = Object.fromEntries(Object.entries(run.nodes).map(([id, node]) => {
    if (node.finished_at !== undefined && node.finished_at <= time) return [id, node];
    if (node.started_at !== undefined && node.started_at <= time) {
      return [id, { ...node, status: 'running' as const, finished_at: time, detail: {}, error: null }];
    }
    return [id, { ...node, status: 'pending' as const, started_at: undefined, finished_at: undefined, detail: {}, error: null }];
  }));
  return { ...run, status: 'running', verdict: null, nodes };
}

export function replayRange(run: PipelineRun): [number, number] {
  const times = Object.values(run.nodes).flatMap((n) => [n.started_at, n.finished_at]).filter((t): t is number => t !== undefined);
  return times.length ? [Math.min(...times), Math.max(...times)] : [run.created_at, run.updated_at];
}

/** Sample data for practice mode. It never comes from, or reaches, the server. */
export function practiceRun(): PipelineRun {
  const items: Finding[] = [
    { scanner: 'secrets', severity: 'critical', rule: 'sample-cloud-key', title: 'Sample: a cloud access key in a settings file', location: 'config/settings.py', line: 18, subject: '' },
    { scanner: 'sca', severity: 'high', rule: 'SAMPLE-0001', title: 'Sample: outdated web framework with a known weakness', location: 'requirements.txt', line: null, subject: 'example-framework@1.0.0' },
    { scanner: 'sast', severity: 'medium', rule: 'sample-sql', title: 'Sample: database query built from user input', location: 'app/orders.py', line: 42, subject: '' },
  ];
  const counts = { critical: 1, high: 1, medium: 1, low: 0, info: 0 };
  const node = (type: string, detail = {}) => ({ type, status: 'completed' as const, error: null, detail });
  return {
    run_id: 'practice', pipeline_id: 'practice', name: 'Practice: sample application', status: 'completed', verdict: 'failed',
    error: null, created_by: 'practice', created_at: 0, updated_at: 0, graph: { nodes: [], edges: [] },
    nodes: {
      git: node('git_source'), secrets: node('secrets'), sca: node('sca'), sast: node('sast'),
      gate: node('gate', { verdict: 'failed', counts, items, incomplete: [] }), report: node('report'),
    },
  };
}
