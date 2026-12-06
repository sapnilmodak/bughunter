import {
  Activity,
  Archive as ArchiveIcon,
  Flag,
  BarChart3,
  Bell,
  Binary,
  Boxes,
  BrainCircuit,
  Bug,
  Clock,
  Cloud,
  ClipboardCheck,
  Code,
  CreditCard,
  Database,
  ShieldQuestion,
  GitCompare,
  Download,
  File,
  FileInput,
  FileSearch,
  Fingerprint,
  FileText,
  FileText as FileTextIcon,
  Flame,
  GitBranch,
  Key,
  KeyRound,
  LayoutDashboard,
  Microscope,
  Monitor,
  Layers,
  Network,
  Package,
  PackageSearch,
  Plug,
  Radar,
  Radio,
  Cable,
  Search,
  Server,
  Settings,
  Sparkles,
  Shield,
  ShieldAlert,
  Signal,
  Smartphone,
  TestTube,
  Trophy,
  ShieldCheck,
  Users,
  Webhook,
  Wrench,
} from 'lucide-react';

/** Module maturity from docs/client-ready/scan-modules-and-claims.md */
export type MaturityLevel = 'GA' | 'Pilot' | 'Beta' | 'Experimental' | 'Controlled';

export interface NavigationItem {
  name: string;
  href: string;
  icon?: any;
  children?: NavigationItem[];
  /** Shown as a small badge in the sidebar when set. */
  maturity?: MaturityLevel;
}

export interface NavigationSection {
  title: string;
  items: NavigationItem[];
}

/** Maturity levels collapsed by default unless searching or navigating into them. */
export const COLLAPSED_BY_DEFAULT_MATURITY = new Set<MaturityLevel>([
  'Beta',
  'Experimental',
  'Controlled',
]);

export const MATURITY_BADGE_CLASS: Record<MaturityLevel, string> = {
  GA: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
  Pilot: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
  Beta: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  Experimental: 'bg-violet-500/15 text-violet-300 border-violet-500/30',
  Controlled: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
};

/** Keeps only items/children whose name matches `query`, plus their parent section if anything survives. */
export function filterNavigationSections(
  sections: NavigationSection[],
  query: string,
  options?: { hideCollapsedMaturity?: boolean; allowHref?: string | null }
): NavigationSection[] {
  const q = query.trim().toLowerCase();
  const hideCollapsed = Boolean(options?.hideCollapsedMaturity) && !q;
  const allowHref = options?.allowHref || null;

  return sections
    .map((section) => {
      const items = section.items
        .map((item) => {
          const children = item.children?.filter((child) => {
            if (q && !child.name.toLowerCase().includes(q) && !item.name.toLowerCase().includes(q)) {
              return false;
            }
            return true;
          });
          const selfMatches = !q || item.name.toLowerCase().includes(q);
          const hasMatchingChildren = Boolean(children && children.length > 0 && q);

          if (!selfMatches && !hasMatchingChildren) return null;

          if (
            hideCollapsed &&
            item.maturity &&
            COLLAPSED_BY_DEFAULT_MATURITY.has(item.maturity) &&
            allowHref !== item.href &&
            !(allowHref && item.children?.some((c) => allowHref === c.href || allowHref.startsWith(c.href + '/')))
          ) {
            return null;
          }

          if (children && children.length > 0 && (selfMatches || hasMatchingChildren)) {
            return { ...item, children };
          }
          if (selfMatches) return item;
          return null;
        })
        .filter((item): item is NavigationItem => item !== null);
      return { ...section, items };
    })
    .filter((section) => section.items.length > 0);
}

export const navigationSections: NavigationSection[] = [
  {
    title: 'Core',
    items: [
      { name: 'Dashboard', href: '/dashboard', icon: LayoutDashboard, maturity: 'GA' },
      {
        name: 'Scans',
        href: '/scans',
        icon: Search,
        maturity: 'Pilot',
        children: [
          { name: 'All Scans', href: '/scans' },
          { name: 'New Scan', href: '/scans/new' },
          { name: 'Deep Active Scan', href: '/scans/new?profile=deep' },
          { name: 'OWASP Full Scan', href: '/scans/new?profile=owasp-full' },
          { name: 'Recon Auto Paths', href: '/recon/new' },
        ],
      },
      { name: 'Scan Pipelines', href: '/pipelines', icon: GitBranch, maturity: 'Pilot' },
      { name: 'Schedules', href: '/schedules', icon: Clock, maturity: 'Pilot' },
      { name: 'Findings', href: '/findings', icon: FileSearch, maturity: 'GA' },
      { name: 'Workbench', href: '/analysis', icon: Microscope, maturity: 'Pilot' },
      { name: 'SaaS Intake', href: '/saas-intake', icon: Shield, maturity: 'Pilot' },
      { name: 'Secure SDLC', href: '/ssdlc', icon: ClipboardCheck, maturity: 'Pilot' },
      { name: 'Scanner Intelligence', href: '/scanner-intelligence', icon: BrainCircuit, maturity: 'Pilot' },
      { name: 'Out-of-band', href: '/oob', icon: Signal, maturity: 'Pilot' },
      { name: 'Authenticated DAST', href: '/scanner-intelligence', icon: KeyRound, maturity: 'Pilot' },
      { name: 'Benchmarks', href: '/benchmarks', icon: Trophy, maturity: 'Pilot' },
      { name: 'FP Tracking', href: '/fp-tracking', icon: TestTube, maturity: 'Pilot' },
      { name: 'Scan Diff', href: '/scan-diff', icon: GitCompare, maturity: 'Pilot' },
      { name: 'ASM', href: '/asm', icon: Radar, maturity: 'Pilot' },
      { name: 'ASM Monitoring', href: '/asm/monitoring', icon: Radar, maturity: 'Pilot' },
      {
        name: 'Binary Analysis',
        href: '/binary-analysis',
        icon: Binary,
        maturity: 'Beta',
        children: [
          { name: 'Analyses', href: '/binary-analysis' },
          { name: 'Upload', href: '/binary-analysis/upload' },
          { name: 'Deep Overflow', href: '/deep-analysis' },
        ],
      },
      { name: 'Malware Blast Radius', href: '/blast-radius', icon: Flame, maturity: 'Beta' },
      {
        name: 'Code Audit',
        href: '/code-audit',
        icon: ShieldQuestion,
        maturity: 'Pilot',
        children: [
          { name: 'Audits', href: '/code-audit' },
          { name: 'Upload', href: '/code-audit/upload' },
        ],
      },
      { name: 'Unified Repo Review', href: '/repo-review', icon: GitCompare, maturity: 'Pilot' },
      {
        name: 'SAST',
        href: '/sast',
        icon: ShieldAlert,
        maturity: 'Pilot',
        children: [
          { name: 'Scans', href: '/sast' },
          { name: 'Upload', href: '/sast/upload' },
        ],
      },
      {
        name: 'Secrets',
        href: '/secrets',
        icon: KeyRound,
        maturity: 'Pilot',
        children: [
          { name: 'Scans', href: '/secrets' },
          { name: 'Upload', href: '/secrets/upload' },
          { name: 'Leaked Credentials', href: '/secrets/incidents' },
        ],
      },
      {
        name: 'SCA',
        href: '/sca',
        icon: PackageSearch,
        maturity: 'Pilot',
        children: [
          { name: 'Scans', href: '/sca' },
          { name: 'Upload', href: '/sca/upload' },
        ],
      },
      { name: 'Report Import', href: '/finding-imports', icon: FileInput, maturity: 'Pilot' },
      {
        name: 'Container/IaC',
        href: '/container',
        icon: Layers,
        maturity: 'Pilot',
        children: [
          { name: 'Scans', href: '/container' },
          { name: 'Upload', href: '/container/upload' },
        ],
      },
      {
        name: 'CSPM',
        href: '/cspm',
        icon: Cloud,
        maturity: 'Pilot',
        children: [
          { name: 'Scans', href: '/cspm' },
          { name: 'Upload', href: '/cspm/upload' },
        ],
      },
      {
        name: 'Mobile',
        href: '/mobile',
        icon: Smartphone,
        maturity: 'Beta',
        children: [
          { name: 'Scans', href: '/mobile' },
          { name: 'Upload', href: '/mobile/upload' },
        ],
      },
      { name: 'Recon', href: '/recon', icon: Radar, maturity: 'Pilot' },
      { name: 'Network Discovery', href: '/network-discovery/new', icon: Network, maturity: 'Pilot' },
      { name: 'Attack Graph', href: '/attack-graph', icon: GitBranch, maturity: 'Beta' },
      { name: 'Unified Engagement', href: '/unified-engagement', icon: Layers, maturity: 'Beta' },
      { name: 'Auto-Remediation', href: '/remediation', icon: Sparkles, maturity: 'Controlled' },
      { name: 'Authz Diff', href: '/authz-diff', icon: ShieldAlert, maturity: 'Pilot' },
      { name: 'Purple Team', href: '/purple-team', icon: GitBranch, maturity: 'Beta' },
      { name: 'Purple Validation', href: '/purple-ops', icon: GitBranch, maturity: 'Beta' },
      { name: 'ATT&CK Intelligence', href: '/attack-intelligence', icon: Radar, maturity: 'Beta' },
      {
        name: 'Exploit-DB',
        href: '/exploitdb',
        icon: Bug,
        maturity: 'Pilot',
        children: [
          { name: 'Search', href: '/exploitdb' },
          { name: 'Exploit Intelligence', href: '/exploit-intel' },
          { name: 'Authorized Targets', href: '/authorized-targets' },
          { name: 'Execution Log', href: '/poc/executions', maturity: 'Controlled' },
        ],
      },
      { name: 'CVE Templates', href: '/cve-templates', icon: ShieldAlert, maturity: 'Pilot' },
    ],
  },
  {
    title: 'Operations',
    items: [
      { name: 'Analytics', href: '/analytics', icon: BarChart3, maturity: 'Pilot' },
      { name: 'Reports', href: '/reports', icon: FileText, maturity: 'Pilot' },
      { name: 'Tools', href: '/tools', icon: Wrench, maturity: 'Pilot' },
      { name: 'Search', href: '/search', icon: Search },
      { name: 'Templates', href: '/templates', icon: FileTextIcon },
      { name: 'Payloads', href: '/payloads', icon: Code },
      { name: 'Mutation Workbench', href: '/payloads/mutations', icon: TestTube },
      { name: 'Rules', href: '/rules', icon: Shield },
      { name: 'Activity', href: '/activity', icon: Activity },
      { name: 'Realtime', href: '/realtime', icon: Radio },
      { name: 'Export', href: '/export', icon: Download },
    ],
  },
  {
    title: 'Platform',
    items: [
      { name: 'Workspaces', href: '/workspaces', icon: Users },
      { name: 'Notifications', href: '/notifications', icon: Bell },
      { name: 'Webhooks', href: '/webhooks', icon: Webhook },
      { name: 'Integrations', href: '/integrations', icon: Plug, maturity: 'Pilot' },
      { name: 'Users', href: '/users', icon: Users },
      { name: 'API Keys', href: '/api-keys', icon: Key },
      { name: 'Sessions', href: '/sessions', icon: Monitor },
      { name: 'Files', href: '/files', icon: File },
      { name: 'Backup', href: '/backup', icon: Database },
      { name: 'Archive', href: '/archive', icon: ArchiveIcon },
      { name: 'Retention', href: '/retention', icon: Clock },
      { name: 'System', href: '/system', icon: Server },
      { name: 'Status', href: '/status', icon: Package },
      { name: 'Extensions', href: '/extensions', icon: Plug },
      { name: 'Audit Logs', href: '/audits', icon: Shield },
      { name: 'Platform Intelligence', href: '/platform-audit', icon: Layers },
      { name: 'Intelligence Core', href: '/intelligence', icon: Network },
      { name: 'Identity Intelligence', href: '/identity', icon: Users },
      { name: 'Attack Path Reasoning', href: '/reasoning', icon: Network },
      { name: 'Campaigns', href: '/campaigns', icon: Flag },
      { name: 'Evidence & Custody', href: '/evidence', icon: ArchiveIcon },
      { name: 'Agents', href: '/agents', icon: Radio },
      { name: 'C2 Operations', href: '/redteam-ops', icon: Cable },
      { name: 'Metasploit', href: '/metasploit', icon: Bug, maturity: 'Beta' },
      { name: 'Agent Fleet', href: '/agent-fleet', icon: Network },
      { name: 'Security Validation', href: '/validation', icon: ShieldCheck },
      { name: 'Evidence Intelligence', href: '/evidence-intel', icon: Fingerprint },
      { name: 'Identity Policy', href: '/identity-policy', icon: KeyRound },
      {
        name: 'Security Digital Twin',
        href: '/digital-twin',
        icon: Boxes,
        maturity: 'Beta',
        children: [
          { name: 'Command Center', href: '/digital-twin' },
          { name: 'Topology', href: '/digital-twin/topology' },
          { name: 'Assets', href: '/digital-twin/assets' },
          { name: 'Identity', href: '/digital-twin/identity' },
          { name: 'Risk', href: '/digital-twin/risk' },
          { name: 'Blast Radius', href: '/digital-twin/blast-radius' },
          { name: 'Simulations', href: '/digital-twin/simulations' },
          { name: 'Remediation', href: '/digital-twin/remediation' },
          { name: 'Historical Timeline', href: '/digital-twin/timeline' },
          { name: 'Crown Jewels', href: '/digital-twin/crown-jewels' },
          { name: 'Model Quality & Sync', href: '/digital-twin/quality' },
          { name: 'AI Assistant', href: '/digital-twin/ai' },
          { name: 'Reports', href: '/digital-twin/reports' },
        ],
      },
      { name: 'Billing', href: '/billing', icon: CreditCard },
      { name: 'Settings', href: '/settings', icon: Settings },
    ],
  },
];
