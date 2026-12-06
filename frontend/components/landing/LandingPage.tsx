'use client';

import Link from 'next/link';
import { useEffect, useState } from 'react';
import { motion, useReducedMotion, type Variants } from 'framer-motion';
import {
  Activity,
  ArrowRight,
  BarChart3,
  Binary,
  Brain,
  Building2,
  ChevronUp,
  Cloud,
  Code2,
  Globe2,
  Layers,
  LayoutGrid,
  Menu,
  Radar,
  Server,
  Shield,
  Sparkles,
  Users,
  Wrench,
  X,
} from 'lucide-react';
import { BrandLockup, Logo } from '@/components/ui/Logo';
import { HimitsuLogo } from '@/components/ui/HimitsuLogo';
import { Petals } from '@/components/ui/Petals';

const ease = [0.22, 1, 0.36, 1] as const;

const stagger: Variants = {
  hidden: {},
  show: { transition: { staggerChildren: 0.08, delayChildren: 0.04 } },
};

const rise: Variants = {
  hidden: { opacity: 0, y: 18 },
  show: { opacity: 1, y: 0, transition: { duration: 0.5, ease } },
};

const features = [
  {
    icon: Radar,
    title: 'Continuous attack-surface mapping',
    body: 'Discover endpoints, parameters, and drift as your stack changes—not weeks after a breach.',
  },
  {
    icon: Shield,
    title: 'Prioritized vulnerability intelligence',
    body: 'Correlate findings with severity, exploitability, and business context so fixes land in the right order.',
  },
  {
    icon: Activity,
    title: 'Live scan telemetry',
    body: 'Watch scans progress in real time with dashboards tuned for operators—not slide decks.',
  },
  {
    icon: BarChart3,
    title: 'Executive-ready analytics',
    body: 'Trends, severity distribution, and risk posture in one place for leadership and engineering.',
  },
  {
    icon: Binary,
    title: 'Binary & mobile analysis',
    body: 'Go beyond web: inspect firmware and APK-style artifacts when your program needs depth.',
  },
  {
    icon: Layers,
    title: 'Unified workflow',
    body: 'One console from first scan to triage—fewer handoffs between tools and teams.',
  },
];

const comparisons = [
  {
    old: 'Scattered scanners and spreadsheets',
    next: 'One intelligence layer with shared history and metrics',
  },
  {
    old: 'Reactive firefighting after releases',
    next: 'Shift-left visibility tied to how you actually ship',
  },
  {
    old: 'Noise-heavy issue dumps',
    next: 'Context-rich findings you can defend to developers',
  },
];

/** Named tools are common industry examples; trademarks belong to their owners. */
const ecosystem = [
  {
    icon: Wrench,
    category: 'Manual & proxy testing',
    examples: 'Burp Suite, OWASP ZAP',
    angle:
      'Gold standard for expert-driven interception and manual testing. ANAVESHAK adds repeatable scans, org-wide history, and dashboards so results are not trapped on a single workstation.',
  },
  {
    icon: Server,
    category: 'Enterprise vulnerability management',
    examples: 'Tenable, Qualys, Rapid7',
    angle:
      'Strong for IT asset inventories, agents, and compliance schedules. ANAVESHAK emphasizes application attack-surface intelligence and developer-friendly triage in one console.',
  },
  {
    icon: Cloud,
    category: 'Cloud posture & CSPM',
    examples: 'Wiz, Prisma Cloud, Orca',
    angle:
      'Excellent for misconfigurations and cloud control planes. ANAVESHAK complements with application-layer exposure, dynamic findings, and security analytics aligned to how you ship code.',
  },
  {
    icon: Code2,
    category: 'SAST / SCA & code security',
    examples: 'SonarQube, Snyk, GitHub Advanced Security',
    angle:
      'Find issues in source and dependencies early. ANAVESHAK adds runtime-oriented visibility and continuous assessment narratives alongside your existing code scanners.',
  },
  {
    icon: Globe2,
    category: 'External attack surface (ASM)',
    examples: 'Cortex Xpanse, Censys ASM, ProjectDiscovery',
    angle:
      'Discover what is exposed on the Internet. ANAVESHAK unifies scanning intelligence, findings workflow, and reporting so ASM signals become actionable for AppSec—not another silo.',
  },
  {
    icon: Binary,
    category: 'Reverse engineering & mobile tooling',
    examples: 'Ghidra, jadx, MobSF',
    angle:
      'Deep RE and APK workflows for specialists. ANAVESHAK brings structured binary analysis into the same platform as your broader security program when firmware or mobile risk matters.',
  },
  {
    icon: LayoutGrid,
    category: 'SIEM / SOAR & analytics',
    examples: 'Splunk, Microsoft Sentinel, Chronicle',
    angle:
      'Aggregate logs and automate response. ANAVESHAK is the assessment and intelligence layer upstream—richer context for what to fix first, before noise hits the SOC.',
  },
];

const personas = [
  {
    icon: Building2,
    title: 'Enterprise security & SOC',
    text: 'Standardize assessments, prove control coverage, and report posture without stitching five tools.',
  },
  {
    icon: Code2,
    title: 'AppSec & DevSecOps',
    text: 'Embed checks into the SDLC with clarity dev teams can act on—severity that matches reality.',
  },
  {
    icon: Users,
    title: 'Product & platform teams',
    text: 'Understand what is exposed before launch; fewer surprises in prod and fewer emergency patches.',
  },
  {
    icon: Brain,
    title: 'Researchers & red teams',
    text: 'Deep inspection workflows and rich telemetry for structured offensive research—not toy scans.',
  },
];

/** Sections are numbered with kanji numerals, the way Japanese documents count chapters. */
const NAV_LINKS = [
  { href: '#why', label: 'Why', jp: '一' },
  { href: '#platform', label: 'Platform', jp: '二' },
  { href: '#ecosystem', label: 'Ecosystem', jp: '三' },
  { href: '#compare', label: 'Advantage', jp: '四' },
  { href: '#audience', label: "Who it's for", jp: '五' },
] as const;

const HERO_HIGHLIGHTS = [
  { icon: Globe2, text: 'Web & API attack surface' },
  { icon: Binary, text: 'Binary, firmware & mobile' },
  { icon: Activity, text: 'Live scan telemetry' },
  { icon: BarChart3, text: 'Dashboards & exports' },
] as const;

const STAT_STRIP = [
  { value: '12+', label: 'Scan engines in one console' },
  { value: '30s', label: 'Live telemetry refresh' },
  { value: '1', label: 'Console from scan to triage' },
  { value: '0', label: 'Tools ripped out on day one' },
] as const;

const PILLARS = [
  {
    icon: Layers,
    title: 'Complements',
    body: 'Keep your CSPM, SAST, and SIEM. ANAVESHAK fills the gap between “what we scan” and “what we understand as a program.”',
  },
  {
    icon: Radar,
    title: 'One narrative',
    body: 'Single place for scan lifecycle, severity trends, and stakeholder-ready analytics—less copy-paste between portals.',
  },
  {
    icon: Sparkles,
    title: 'Built forward',
    body: 'Designed for continuous delivery: live telemetry, binary-aware workflows, and a UX that matches a modern security platform.',
  },
];

function SectionHead({
  jp,
  eyebrow,
  title,
  children,
  center = true,
}: {
  jp: string;
  eyebrow: string;
  title: string;
  children?: React.ReactNode;
  center?: boolean;
}) {
  return (
    <div className={`lp-head ${center ? 'center' : ''}`}>
      <p className="lp-eyebrow">
        <span className="lp-numeral" lang="ja">
          {jp}
        </span>
        {eyebrow}
      </p>
      <h2 className="lp-title">{title}</h2>
      {children ? <p className="lp-lead">{children}</p> : null}
    </div>
  );
}

export function LandingPage() {
  const reduceMotion = useReducedMotion();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [showBackTop, setShowBackTop] = useState(false);
  const [scrolled, setScrolled] = useState(false);
  const inView = reduceMotion
    ? {}
    : ({ variants: stagger, initial: 'hidden', whileInView: 'show', viewport: { once: true, margin: '-60px' } } as const);

  useEffect(() => {
    const onScroll = () => {
      setShowBackTop(window.scrollY > 480);
      setScrolled(window.scrollY > 8);
    };
    onScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  useEffect(() => {
    document.body.style.overflow = mobileOpen ? 'hidden' : '';
    return () => {
      document.body.style.overflow = '';
    };
  }, [mobileOpen]);

  return (
    <div className="lp">
      <header className={`lp-nav ${scrolled ? 'scrolled' : ''}`}>
        <div className="lp-wrap lp-nav-row">
          <Link href="/" className="lp-brand" aria-label="ANAVESHAK home">
            <BrandLockup size={34} />
          </Link>
          <nav className="lp-links" aria-label="Primary">
            {NAV_LINKS.map((item) => (
              <a key={item.href} href={item.href}>
                <span lang="ja">{item.jp}</span>
                {item.label}
              </a>
            ))}
          </nav>
          <div className="flex items-center gap-2">
            <Link href="/login" className="btn btn-primary lp-signin">
              Sign in
            </Link>
            <button
              type="button"
              className="btn btn-ghost btn-icon lp-burger"
              aria-expanded={mobileOpen}
              aria-controls="landing-mobile-nav"
              onClick={() => setMobileOpen((o) => !o)}
            >
              {mobileOpen ? <X size={18} /> : <Menu size={18} />}
              <span className="sr-only">{mobileOpen ? 'Close menu' : 'Open menu'}</span>
            </button>
          </div>
        </div>
        {mobileOpen ? (
          <nav id="landing-mobile-nav" className="lp-mobile" aria-label="Mobile">
            {NAV_LINKS.map((item) => (
              <a key={item.href} href={item.href} onClick={() => setMobileOpen(false)}>
                <span lang="ja">{item.jp}</span>
                {item.label}
              </a>
            ))}
            <Link href="/login" className="btn btn-primary btn-block" style={{ marginTop: 8 }}>
              Sign in
            </Link>
          </nav>
        ) : null}
      </header>

      <section className="lp-hero">
        <Petals count={12} subtle />
        <div className="lp-hero-enso" aria-hidden="true">
          <Logo size={640} title="" />
        </div>
        <div className="lp-hero-kanji" aria-hidden="true" lang="ja">
          探
        </div>
        <motion.div
          className="lp-wrap lp-hero-inner"
          initial={reduceMotion ? false : 'hidden'}
          animate="show"
          variants={stagger}
        >
          <motion.p variants={rise} className="lp-jp" lang="ja">
            静かに、探る。
          </motion.p>
          <motion.h1 variants={rise} className="lp-hero-title">
            See exposure <span>before attackers do.</span>
          </motion.h1>
          <motion.p variants={rise} className="lp-hero-lead">
            ANAVESHAK unifies vulnerability discovery, prioritization, and analytics in one console—web, API,
            binary, mobile, and cloud-native. It sits alongside the tools your stack already runs; nothing to rip
            out on day one.
          </motion.p>
          <motion.div variants={rise} className="lp-cta-row">
            <Link href="/login" className="btn btn-primary btn-lg">
              Launch console <ArrowRight size={16} />
            </Link>
            <a href="#ecosystem" className="btn btn-secondary btn-lg">
              See the ecosystem fit
            </a>
          </motion.div>
          <motion.div variants={rise} className="lp-chips">
            {HERO_HIGHLIGHTS.map(({ icon: Icon, text }) => (
              <span key={text} className="lp-chip">
                <Icon size={15} /> {text}
              </span>
            ))}
          </motion.div>
        </motion.div>
      </section>

      <section className="lp-stats">
        <motion.div className="lp-wrap lp-stats-row" {...inView}>
          {STAT_STRIP.map((stat) => (
            <motion.div key={stat.label} variants={rise} className="lp-stat">
              <p className="v">{stat.value}</p>
              <p className="l">{stat.label}</p>
            </motion.div>
          ))}
        </motion.div>
      </section>

      <section id="why" className="lp-section">
        <motion.div className="lp-wrap grid gap-12 lg:grid-cols-2 lg:gap-16" {...inView}>
          <motion.div variants={rise}>
            <SectionHead jp="一" eyebrow="Why ANAVESHAK" title="Why teams adopt ANAVESHAK" center={false}>
              Modern software moves fast. Point-in-time scans and disconnected tools leave blind spots. You need
              continuous visibility, shared truth on findings, and proof that fixes land where risk is highest.
            </SectionHead>
          </motion.div>
          <motion.ul variants={rise} className="lp-card lp-why">
            <li>
              <span className="ic">
                <Shield size={16} />
              </span>
              <span>
                <b>Reduce mean time to understand</b> — map what is reachable and what hurts, not just raw CVE
                counts.
              </span>
            </li>
            <li>
              <span className="ic green">
                <Activity size={16} />
              </span>
              <span>
                <b>Align security with delivery</b> — same dashboards for operators and leadership; fewer status
                meetings.
              </span>
            </li>
            <li>
              <span className="ic">
                <Sparkles size={16} />
              </span>
              <span>
                <b>Future-ready architecture</b> — built for extensibility as your program matures from scanning
                to full intelligence.
              </span>
            </li>
          </motion.ul>
        </motion.div>
      </section>

      <section id="platform" className="lp-section lp-alt">
        <div className="lp-wrap">
          <SectionHead jp="二" eyebrow="Product" title="What the platform delivers">
            Everything you need to operate a serious AppSec program—not a patchwork of one-off scripts.
          </SectionHead>
          <motion.div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3" {...inView}>
            {features.map((f) => (
              <motion.div key={f.title} variants={rise} className="lp-card lp-feature">
                <span className="ic">
                  <f.icon size={18} />
                </span>
                <h3>{f.title}</h3>
                <p>{f.body}</p>
              </motion.div>
            ))}
          </motion.div>
        </div>
      </section>

      <section id="ecosystem" className="lp-section">
        <div className="lp-wrap">
          <SectionHead jp="三" eyebrow="Industry landscape" title="The apps & categories you already know">
            Security programs rarely use one product. Below are representative classes of tools teams run
            today—each excellent at its job. ANAVESHAK is not a vague “replacement for everything”; it is a
            unified intelligence layer for assessment, findings, and analytics that ties your program together.
          </SectionHead>
          <motion.div className="grid gap-4 lg:grid-cols-2" {...inView}>
            {ecosystem.map((row) => (
              <motion.div key={row.category} variants={rise} className="lp-card lp-eco">
                <span className="ic">
                  <row.icon size={18} />
                </span>
                <div className="min-w-0">
                  <h3>{row.category}</h3>
                  <p className="ex">Examples: {row.examples}</p>
                  <p>{row.angle}</p>
                </div>
              </motion.div>
            ))}
          </motion.div>
          <p className="lp-fine">
            Names above illustrate common categories. Third-party trademarks belong to their respective owners.
          </p>
          <motion.div className="lp-card lp-trio" {...inView}>
            {PILLARS.map(({ icon: Icon, title, body }) => (
              <motion.div key={title} variants={rise}>
                <Icon size={22} className="text-accent" />
                <p className="t">{title}</p>
                <p className="d">{body}</p>
              </motion.div>
            ))}
          </motion.div>
        </div>
      </section>

      <section id="compare" className="lp-section lp-alt">
        <div className="lp-wrap lp-narrow">
          <SectionHead jp="四" eyebrow="Advantage" title="Why it’s better">
            Purpose-built for outcomes—not checkbox compliance alone.
          </SectionHead>
          <motion.div className="grid gap-3" {...inView}>
            {comparisons.map((row) => (
              <motion.div key={row.old} variants={rise} className="lp-card lp-compare">
                <p className="old">{row.old}</p>
                <ArrowRight size={18} className="arrow" />
                <p className="new">{row.next}</p>
              </motion.div>
            ))}
          </motion.div>
        </div>
      </section>

      <section id="audience" className="lp-section">
        <div className="lp-wrap">
          <SectionHead jp="五" eyebrow="Teams" title="Who it’s for">
            From defenders to builders—one surface, tuned to how each role works.
          </SectionHead>
          <motion.div className="grid gap-4 sm:grid-cols-2" {...inView}>
            {personas.map((p) => (
              <motion.div key={p.title} variants={rise} className="lp-card lp-feature">
                <span className="ic">
                  <p.icon size={18} />
                </span>
                <h3>{p.title}</h3>
                <p>{p.text}</p>
              </motion.div>
            ))}
          </motion.div>
        </div>
      </section>

      <section id="cta" className="lp-section lp-cta-section">
        <div className="lp-wrap">
          <div className="lp-cta">
            <span className="hanko lp-cta-hanko" lang="ja" aria-hidden="true">
              探
            </span>
            <p className="lp-jp" lang="ja">
              はじめよう
            </p>
            <h2>See your real attack surface—today, not next quarter.</h2>
            <p>Sign in and run your first assessment—or explore dashboards to see how intelligence should feel.</p>
            <div className="lp-cta-row center">
              <Link href="/login" className="btn btn-primary btn-lg">
                Get started <ArrowRight size={16} />
              </Link>
              <a href="#platform" className="btn btn-secondary btn-lg">
                Tour the platform
              </a>
            </div>
          </div>
        </div>
      </section>

      <footer className="lp-footer">
        <div className="lp-wrap grid gap-10 md:grid-cols-2 lg:grid-cols-4">
          <div className="lg:col-span-2">
            <BrandLockup size={34} />
            <p className="mt-3 max-w-sm text-[13px] text-text-muted">
              Advanced security intelligence—attack surface, findings, and analytics in one console.
            </p>
          </div>
          <div>
            <p className="lp-foot-h">Explore</p>
            <ul>
              {NAV_LINKS.map((item) => (
                <li key={item.href}>
                  <a href={item.href}>{item.label}</a>
                </li>
              ))}
            </ul>
          </div>
          <div>
            <p className="lp-foot-h">Account</p>
            <ul>
              <li>
                <Link href="/login">Sign in</Link>
              </li>
              <li>
                <a href="#cta">Start now</a>
              </li>
            </ul>
          </div>
        </div>
        <div className="lp-wrap lp-foot-bottom">
          <div className="flex items-center gap-3">
            <span>A product of</span>
            <HimitsuLogo height={30} />
          </div>
          <p>
            © {new Date().getFullYear()} Himitsu Lab · ANAVESHAK. References to other products are for category
            context only; all trademarks belong to their respective owners.
          </p>
        </div>
      </footer>

      {showBackTop ? (
        <button
          type="button"
          className="btn btn-secondary btn-icon lp-top"
          onClick={() => window.scrollTo({ top: 0, behavior: reduceMotion ? 'auto' : 'smooth' })}
          aria-label="Back to top"
        >
          <ChevronUp size={18} />
        </button>
      ) : null}
    </div>
  );
}
