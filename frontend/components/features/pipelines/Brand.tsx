'use client';

import { HimitsuLogo } from '@/components/ui/HimitsuLogo';
import { LOGOS } from '@/lib/pipelines/logos';
import { useI18n } from '@/lib/pipelines/i18n';

/** Technologies each kind of step really reads (see the scanners' supported files). */
export const STEP_LOGOS: Record<string, string[]> = {
  git_source: ['git', 'github', 'gitlab'],
  sast: ['python', 'javascript', 'typescript', 'go'],
  sca: ['npm', 'pypi', 'go', 'apachemaven', 'ruby'],
  secrets: ['git'],
  cspm: ['terraform', 'helm'],
  container: ['docker'],
  mobile: ['android', 'apple'],
  binary: ['linux'],
};

/** The same, per card of the easy mode. */
export const GOAL_LOGOS: Record<string, string[]> = {
  code: ['python', 'javascript', 'typescript', 'go', 'github'],
  dependencies: ['npm', 'pypi', 'apachemaven', 'ruby', 'go'],
  website: [],
  mobile: ['android', 'apple'],
};

/** Official marks on a white tile, so black and coloured marks both stay visible in either theme. */
export function LogoRow({ names }: { names?: string[] }) {
  if (!names?.length) return null;
  return (
    <span className="pw-logos">
      {names.map((name) => {
        const logo = LOGOS[name];
        return (
          <span key={name} className="pw-logo" title={logo.title}>
            <svg viewBox="0 0 24 24" role="img" aria-label={logo.title}><path d={logo.path} fill={logo.hex} /></svg>
          </span>
        );
      })}
    </span>
  );
}

/** Product mark and name. */
export function BrandBadge() {
  return (
    <span className="pw-brand">
      {/* eslint-disable-next-line @next/next/no-img-element */}
      <img src="/anaveshak-logo.png" alt="Anaveshak" width={40} height={40} />
      <span>
        <strong>SOMA UDF</strong>
        <small>Anaveshak</small>
      </span>
    </span>
  );
}

const IN = [
  { logo: 'github', y: 34 }, { logo: 'python', y: 82 }, { logo: 'javascript', y: 130 }, { logo: 'docker', y: 178 }, { logo: 'android', y: 226 },
];
const OUT = [
  { y: 58, tone: 'green', text: 'Passed' }, { y: 130, tone: 'amber', text: 'How to fix' }, { y: 202, tone: 'violet', text: 'Report' },
];
const CORE = { x: 450, y: 130 };

/** A path dots can be seen travelling along. */
function Stream({ d, tone, delay }: { d: string; tone: string; delay: number }) {
  return (
    <>
      <path d={d} className="pw-dots" data-tone={tone} />
      <circle r="5" className="pw-comet" data-tone={tone}>
        {/* A negative start puts the light on the path at once, already part of the way along. */}
        <animateMotion dur="2.4s" begin={`-${delay}s`} repeatCount="indefinite" path={d} />
      </circle>
    </>
  );
}

/** What the page does, drawn: your technologies flow into Anaveshak, answers flow out. */
export function HeroFlow() {
  const { t } = useI18n();
  return (
    <div className="pw-hero">
      <div className="pw-hero-head">
        <BrandBadge />
        <span className="pw-by">by <HimitsuLogo height={30} /></span>
      </div>
      <svg className="pw-hero-art" viewBox="0 0 900 260" role="img" aria-label={`${t('You give')} → ${t('We check')} → ${t('You get')}`}>
        {IN.map((item, i) => (
          <Stream key={item.logo} tone={['violet', 'sky', 'amber', 'blue', 'green'][i]} delay={i * 0.35}
            d={`M 134 ${item.y} C 260 ${item.y}, 300 ${CORE.y}, ${CORE.x - 62} ${CORE.y}`} />
        ))}
        {OUT.map((item, i) => (
          <Stream key={item.text} tone={item.tone} delay={0.6 + i * 0.4}
            d={`M ${CORE.x + 62} ${CORE.y} C 600 ${CORE.y}, 620 ${item.y}, 714 ${item.y}`} />
        ))}
        {IN.map((item) => (
          <g key={item.logo} transform={`translate(110 ${item.y})`}>
            <circle r="22" fill="#fff" />
            <path d={LOGOS[item.logo].path} fill={LOGOS[item.logo].hex} transform="translate(-13 -13) scale(1.0833)" />
            <title>{LOGOS[item.logo].title}</title>
          </g>
        ))}
        <circle cx={CORE.x} cy={CORE.y} r="62" className="pw-core-ring" />
        <circle cx={CORE.x} cy={CORE.y} r="62" className="pw-core-spin" />
        <image href="/anaveshak-logo.png" x={CORE.x - 42} y={CORE.y - 42} width="84" height="84" />
        {OUT.map((item) => (
          <g key={item.text} transform={`translate(714 ${item.y})`} className="pw-chip" data-tone={item.tone}>
            <rect x="0" y="-22" width="150" height="44" rx="22" />
            <circle cx="24" cy="0" r="7" />
            <text x="40" y="6">{t(item.text)}</text>
          </g>
        ))}
      </svg>
    </div>
  );
}

/** The connector between two stops of the journey. */
export function DottedLink() {
  return (
    <span className="gd-link" aria-hidden>
      <svg className="gd-link-x" viewBox="0 0 80 40"><Stream d="M 2 20 C 26 2, 54 38, 78 20" tone="teal" delay={0} /></svg>
      <svg className="gd-link-y" viewBox="0 0 40 56"><Stream d="M 20 2 C 2 20, 38 36, 20 54" tone="teal" delay={0} /></svg>
    </span>
  );
}
