'use client';

import { AlertOctagon, ClipboardCheck, FileSearch, ShieldCheck } from 'lucide-react';
import { StatTile } from '@/components/console';
import { HimitsuLogo } from '@/components/ui/HimitsuLogo';
import type { SSDLCReleaseGate, SSDLCWorkspace } from '@/lib/api/ssdlc';
import { SEVERITIES, SEVERITY_COLOR, controlStats, humanize, severityCounts } from './helpers';

const TONES = ['violet', 'sky', 'teal', 'blue', 'amber'] as const;
const CORE = { x: 450, y: 130 };

/** A dotted path with a light travelling along it. */
function SdlStream({ d, tone, delay }: { d: string; tone: string; delay: number }) {
  return (
    <>
      <path d={d} className="sdl-dots" data-tone={tone} />
      <circle r="5" className="sdl-comet" data-tone={tone}>
        <animateMotion dur="2.4s" begin={`-${delay}s`} repeatCount="indefinite" path={d} />
      </circle>
    </>
  );
}

/** Product mark + name, same wordmark as the scan pipelines page. */
function BrandBadge() {
  return (
    <span className="sdl-brand">
      {/* eslint-disable-next-line @next/next/no-img-element */}
      <img src="/anaveshak-logo.png" alt="Anaveshak" width={44} height={44} />
      <span>
        <strong>SOMA UDF</strong>
        <small>Release Assurance</small>
      </span>
    </span>
  );
}

/**
 * SOMA UDF hero for a release-assurance workspace: the lifecycle phases flow as
 * travelling dots into the release gate, and the verdict flows back out — the
 * "can we ship?" answer, drawn. Gate facts (coverage, findings, blockers) sit
 * below the art so nothing from the old GateHero is lost.
 */
export function SomaHero({ ws, gate }: { ws: SSDLCWorkspace; gate?: SSDLCReleaseGate }) {
  const stats = controlStats(ws);
  const sev = severityCounts(ws);
  const openTotal = SEVERITIES.reduce((n, s) => n + sev[s], 0);
  const approved = gate?.decision === 'approved';
  const evidenceCount = ws.evidence?.length ?? 0;

  const verdict = !gate
    ? { tone: 'amber', text: 'Evaluating' }
    : approved
      ? { tone: 'green', text: 'Approved' }
      : { tone: 'pink', text: 'Blocked' };

  const blockers = [
    ...(gate?.missing_controls ?? []).map((m) => {
      const [phase, control] = m.split(':');
      return `${humanize(control ?? m)} (${humanize(phase ?? '')})`;
    }),
    ...(gate?.blocking_findings?.length ? [`${gate.blocking_findings.length} open critical/high finding(s)`] : []),
  ];

  // Up to five phases become stops on the left; evenly spaced down the art.
  const phases = ws.phases.slice(0, 5);
  const span = 196;
  const top = 36;
  const yOf = (i: number) => (phases.length <= 1 ? CORE.y : top + (span * i) / (phases.length - 1));

  return (
    <section className="sdl-hero" data-tone={verdict.tone} aria-label="Release gate overview">
      <div className="sdl-hero-head">
        <BrandBadge />
        <span className="sdl-by">by <HimitsuLogo height={28} /></span>
      </div>

      <svg className="sdl-hero-art" viewBox="0 0 900 260" role="img" aria-label="Lifecycle phases flow into the release gate; the verdict flows out">
        {/* phase → gate streams */}
        {phases.map((p, i) => (
          <SdlStream key={`s-${p.id}`} tone={TONES[i % TONES.length]} delay={i * 0.35}
            d={`M 190 ${yOf(i)} C 300 ${yOf(i)}, 320 ${CORE.y}, ${CORE.x - 64} ${CORE.y}`} />
        ))}
        {/* gate → verdict + evidence streams */}
        <SdlStream tone={verdict.tone} delay={0.6} d={`M ${CORE.x + 64} ${CORE.y} C 580 ${CORE.y}, 600 96, 690 96`} />
        <SdlStream tone="violet" delay={1.0} d={`M ${CORE.x + 64} ${CORE.y} C 580 ${CORE.y}, 600 176, 690 176`} />

        {/* phase chips */}
        {phases.map((p, i) => (
          <g key={`p-${p.id}`} className="sdl-phase" data-tone={TONES[i % TONES.length]} transform={`translate(14 ${yOf(i) - 17})`}>
            <rect x="0" y="0" width="172" height="34" rx="17" />
            <circle className="sdl-phase-num" cx="17" cy="17" r="11" />
            <text className="sdl-phase-num-t" x="17" y="22" textAnchor="middle">{i + 1}</text>
            <text x="36" y="22">{p.name.length > 15 ? `${p.name.slice(0, 14)}…` : p.name}</text>
          </g>
        ))}

        {/* release gate core */}
        <circle cx={CORE.x} cy={CORE.y} r="62" className="sdl-core-ring" />
        <circle cx={CORE.x} cy={CORE.y} r="62" className="sdl-core-spin" />
        <image href="/anaveshak-logo.png" x={CORE.x - 42} y={CORE.y - 42} width="84" height="84" />
        <text x={CORE.x} y={CORE.y + 96} textAnchor="middle" fill="var(--muted)" fontSize="14" fontWeight="800" letterSpacing="0.14em">RELEASE GATE</text>

        {/* verdict + evidence chips */}
        <g className="sdl-chip" data-tone={verdict.tone} transform="translate(690 96)">
          <rect x="0" y="-22" width="196" height="44" rx="22" />
          <circle cx="24" cy="0" r="7" />
          <text x="42" y="6">{verdict.text}</text>
        </g>
        <g className="sdl-chip" data-tone="violet" transform="translate(690 176)">
          <rect x="0" y="-22" width="196" height="44" rx="22" />
          <circle cx="24" cy="0" r="7" />
          <text x="42" y="6">{evidenceCount} evidence</text>
        </g>
      </svg>

      <div className="sdl-facts">
        <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
          <StatTile label="Control coverage" value={`${ws.risk_summary.coverage_percent}%`} icon={ClipboardCheck} tone={approved ? 'green' : 'accent'} />
          <StatTile label="Controls passed" value={`${stats.passed}/${stats.total}`} icon={ClipboardCheck} tone="green" />
          <StatTile label="Open findings" value={openTotal} icon={FileSearch} tone={openTotal ? 'amber' : 'neutral'} />
          <StatTile label="Critical / High" value={sev.critical + sev.high} icon={AlertOctagon} tone={sev.critical + sev.high ? 'red' : 'neutral'} />
        </div>

        <div className="sdl-sevchips" aria-label="Open findings by severity">
          {SEVERITIES.map((s) => (
            <span key={s} className="sdl-sevchip">
              <i style={{ background: SEVERITY_COLOR[s] }} />
              {s} <b>{sev[s]}</b>
            </span>
          ))}
          <span className="sdl-sevchip"><ShieldCheck className="h-3.5 w-3.5" aria-hidden /> {evidenceCount} evidence item{evidenceCount === 1 ? '' : 's'}</span>
        </div>

        {gate && !approved && blockers.length > 0 && (
          <div className="sdl-blockers">
            <p>What is blocking this release</p>
            <ul>
              {blockers.slice(0, 6).map((b) => <li key={b}>{b}</li>)}
              {blockers.length > 6 && <li>…and {blockers.length - 6} more</li>}
              {gate.approval_reasons?.map((r) => <li key={r}>{r}</li>)}
            </ul>
          </div>
        )}
        {gate?.exception_applied && (
          <p className="sdl-exception">Released under a time-boxed risk exception. Review before it expires.</p>
        )}
      </div>
    </section>
  );
}
