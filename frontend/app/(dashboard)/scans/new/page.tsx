'use client';

import { useState, useEffect, ReactNode } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { scansApi } from '@/lib/api/scans';
import { reconApi, ReconResults } from '@/lib/api/recon';
import { authorizedTargetsApi } from '@/lib/api/exploitdb';
import { NeonButton } from '@/components/ui/NeonButton';
import { ConsoleHeader } from '@/components/console';
import {
  Target, Gauge, KeyRound, Radar, Settings2, Zap, Scale, Layers, Telescope, ShieldCheck,
  ShieldAlert, AlertTriangle, ChevronDown, ChevronUp, Check, Eye, ShieldHalf, LucideIcon,
} from 'lucide-react';
import { cn } from '@/lib/utils';
import { WizardSection, Field, Note, Accordion, Chip, BOX, FIELD_CODE } from './components';
import { ServerProfiles } from './ServerProfiles';
import { CampaignScope, useCampaignScope } from '@/components/features/scans/CampaignScope';
import { PROFILE_NAMES, isProfileOffered, profileAuthProblem, profileLimits } from './profiles';
import { useUIStore } from '@/lib/store/uiStore';
import { useAuthStore } from '@/lib/store/authStore';

const targetOrIpSchema = z
  .string()
  .min(1, 'Required')
  .refine(
    (s) => {
      const raw = s.trim();
      if (!raw) return false;
      const u = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
      try {
        new URL(u);
        return true;
      } catch {
        return false;
      }
    },
    { message: 'Invalid URL, hostname, or IP (e.g. https://app or 10.0.0.1)' }
  );

const macSchema = z
  .string()
  .optional()
  .refine(
    (s) => {
      const t = (s || '').trim();
      if (!t) return true;
      const n = t.replace(/[:-]/g, '');
      return n.length === 12 && /^[0-9a-fA-F]+$/.test(n);
    },
    { message: 'Use MAC like AA:BB:CC:DD:EE:FF' }
  );

const scanSchema = z.object({
  target: targetOrIpSchema,
  host_ip: z.string().optional(),
  host_mac: macSchema,
  label: z.string().max(512).optional(),
  depth: z.number().min(1).max(10).optional(),
  rate_limit: z.number().min(1).optional(),
  profile: z.enum(PROFILE_NAMES).default('deep'),
  include_paths: z.string().optional(),
  exclude_paths: z.string().optional(),
  continuous_queue_enabled: z.boolean().default(true),
  continuous_queue_max_depth: z.number().min(1).max(8).default(3),
  continuous_queue_max_new_endpoints: z.number().min(0).max(5000).default(300),
  ssrf_simulation_enabled: z.boolean().default(true),
  ai_fuzzing_enabled: z.boolean().default(false),
  rulepack_auto_sync: z.boolean().default(false),
  feed_intel_auto_sync: z.boolean().default(false),
  exploitdb_auto_sync: z.boolean().default(false),
  low_role_headers: z.string().optional(),
  high_role_headers: z.string().optional(),
});

type ScanForm = z.infer<typeof scanSchema>;

const DEFAULT_INCLUDE_PATH_FILTERS = [
  '/',
  '/*',
  '/api/*',
  '/api/v1/*',
  '/api/v2/*',
  '/rest/*',
  '/graphql',
  '/graphql/*',
  '/graphiql',
  '/swagger*',
  '/openapi*',
  '/docs*',
  '/redoc*',
  '/login',
  '/signin',
  '/signup',
  '/register',
  '/auth/*',
  '/oauth/*',
  '/sso/*',
  '/account/*',
  '/user/*',
  '/users/*',
  '/profile/*',
  '/dashboard/*',
  '/admin/*',
  '/settings/*',
  '/billing/*',
  '/payment/*',
  '/payments/*',
  '/checkout/*',
  '/cart/*',
  '/orders/*',
  '/products/*',
  '/search*',
  '/upload*',
  '/download*',
  '/files/*',
  '/reports/*',
  '/export*',
  '/import*',
  '/webhook*',
  '/webhooks/*',
  '/callback*',
  '/callbacks/*',
  '/redirect*',
  '/assets/*',
  '/static/*',
  '/_next/*',
];

const DEFAULT_EXCLUDE_PATH_FILTERS = [
  '/logout',
  '/logout/*',
  '/signout',
  '/signout/*',
  '/logoff',
  '/exit',
  '/delete*',
  '*/delete*',
  '/remove*',
  '*/remove*',
  '/destroy*',
  '*/destroy*',
  '/drop*',
  '*/drop*',
  '/truncate*',
  '*/truncate*',
  '/reset*',
  '*/reset*',
  '/wipe*',
  '*/wipe*',
  '/purge*',
  '*/purge*',
  '/deactivate*',
  '*/deactivate*',
  '/disable*',
  '*/disable*',
  '/admin/delete*',
  '/admin/remove*',
  '/admin/reset*',
  '/admin/wipe*',
  '/account/delete*',
  '/account/close*',
  '/billing/cancel*',
  '/subscription/cancel*',
  '/payment/refund*',
  '/payments/refund*',
  '/order/cancel*',
  '/orders/cancel*',
  '/cart/empty*',
  '/checkout/confirm*',
  '/purchase/confirm*',
  '/transfer/confirm*',
  '/deploy*',
  '/release*',
  '/restart*',
  '/shutdown*',
  '/reboot*',
  '/health',
  '/healthz',
  '/ready',
  '/readyz',
  '/live',
  '/livez',
  '/metrics',
  '/metrics/*',
  '/prometheus*',
  '/status',
  '/status/*',
  '/favicon.ico',
  '/robots.txt',
  '/sitemap.xml',
  '/sitemap*.xml',
  '/manifest.json',
  '/asset-manifest.json',
  '/service-worker.js',
  '/sw.js',
  '/workbox-*',
  '/cdn-cgi/*',
  '/.well-known/*',
  '/_next/static/*',
  '/_next/image*',
  '/static/*',
  '/assets/*',
  '/public/*',
  '/dist/*',
  '/build/*',
  '/vendor/*',
  '/node_modules/*',
  '/*.css',
  '/*.js',
  '/*.map',
  '/*.png',
  '/*.jpg',
  '/*.jpeg',
  '/*.gif',
  '/*.svg',
  '/*.ico',
  '/*.webp',
  '/*.avif',
  '/*.woff',
  '/*.woff2',
  '/*.ttf',
  '/*.eot',
  '/*.mp4',
  '/*.webm',
  '/*.mp3',
  '/*.wav',
  '/*.pdf',
  '/*.zip',
  '/*.tar',
  '/*.gz',
  '/*.rar',
  '/*.7z',
  '/*.bak',
  '/*.backup',
  '/*.old',
  '/*.tmp',
  '/*.temp',
  '/*.log',
  '/logs/*',
  '/backups/*',
  '/backup/*',
  '/tmp/*',
  '/temp/*',
  '/cache/*',
];

const RECON_POLL_INTERVAL_MS = 2000;
const RECON_MAX_WAIT_MS = 10 * 60 * 1000;

function normalizeTargetInput(raw: string): string {
  const t = raw.trim();
  if (!t) return t;
  return /^https?:\/\//i.test(t) ? t : `https://${t}`;
}

function normalizeAuthorizedTarget(raw: string): string {
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) return '';
  const withoutWildcard = trimmed.startsWith('*.') ? trimmed.slice(2) : trimmed;
  const withScheme = /^https?:\/\//i.test(withoutWildcard) ? withoutWildcard : `https://${withoutWildcard}`;
  try {
    const url = new URL(withScheme);
    return url.hostname.replace(/^www\./, '');
  } catch {
    return withoutWildcard.replace(/^www\./, '').replace(/\/$/, '');
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => window.setTimeout(resolve, ms));
}

function addPathCandidate(paths: Set<string>, value: string): void {
  const raw = (value || '').trim();
  if (!raw) return;

  let pathname = raw;
  try {
    const parsed = new URL(/^https?:\/\//i.test(raw) ? raw : `https://placeholder.local${raw.startsWith('/') ? raw : `/${raw}`}`);
    pathname = parsed.pathname || '/';
  } catch {
    pathname = raw.split('?')[0].split('#')[0];
  }

  if (!pathname.startsWith('/')) pathname = `/${pathname}`;
  pathname = pathname.replace(/\/{2,}/g, '/');
  paths.add(pathname || '/');

  const segments = pathname.split('/').filter(Boolean);
  if (segments.length > 1) {
    paths.add(`/${segments.slice(0, -1).join('/')}/*`);
  }
  if (segments.length > 0 && ['api', 'rest', 'graphql', 'admin', 'auth'].includes(segments[0].toLowerCase())) {
    paths.add(`/${segments[0]}/*`);
  }
}

function buildReconIncludeFilters(results: ReconResults): string[] {
  const paths = new Set<string>(['/', '/*']);

  for (const endpoint of results.endpoints || []) {
    addPathCandidate(paths, endpoint.url);
  }

  for (const directory of results.directories || []) {
    addPathCandidate(paths, directory.url);
    try {
      const url = new URL(directory.url);
      const basePath = url.pathname.replace(/\/$/, '') || '/';
      if (basePath !== '/') paths.add(`${basePath}/*`);
    } catch {
      const basePath = directory.url.replace(/^https?:\/\/[^/]+/i, '').replace(/\/$/, '');
      if (basePath && basePath.startsWith('/')) paths.add(`${basePath}/*`);
    }
  }

  return Array.from(paths).sort((a, b) => {
    if (a === '/') return -1;
    if (b === '/') return 1;
    if (a === '/*') return -1;
    if (b === '/*') return 1;
    return a.localeCompare(b);
  });
}

const PROFILE_OPTIONS: Array<{
  value: ScanForm['profile'];
  title: string;
  blurb: string;
  cap: string;
  icon: LucideIcon;
  endpoints: string;
  params: string;
  yaml: string;
  deep: boolean;
  unlimited: boolean;
}> = [
  { value: 'passive', title: 'Passive', blurb: 'Discovery and observation only. No test payloads, logins or path guessing.', cap: 'No attacks', icon: Eye, endpoints: '0', params: '0', yaml: '0', deep: false, unlimited: false },
  { value: 'active-safe', title: 'Active-safe', blurb: 'Bounded checks on read-only (GET) endpoints. No state-changing requests during testing.', cap: 'Capped', icon: ShieldHalf, endpoints: '60', params: '10', yaml: '50', deep: false, unlimited: false },
  { value: 'quick', title: 'Quick', blurb: 'Fast triage pass on the most exposed endpoints.', cap: 'Capped', icon: Zap, endpoints: '25', params: '5', yaml: '50', deep: false, unlimited: false },
  { value: 'balanced', title: 'Balanced', blurb: 'Everyday coverage with sensible limits.', cap: 'Capped', icon: Scale, endpoints: '60', params: '10', yaml: '150', deep: false, unlimited: false },
  { value: 'authenticated', title: 'Authenticated', blurb: 'Active checks behind a login you provide. Fails if the login does.', cap: 'Capped', icon: KeyRound, endpoints: '60', params: '10', yaml: '150', deep: false, unlimited: false },
  { value: 'comprehensive', title: 'Comprehensive', blurb: 'Wide coverage plus deep unauthenticated checks.', cap: 'Capped', icon: Layers, endpoints: '500', params: '50', yaml: '1300', deep: true, unlimited: false },
  { value: 'deep', title: 'Deep Unlimited', blurb: 'No endpoint, parameter or YAML caps. Longest run.', cap: 'No caps', icon: Telescope, endpoints: 'Unlimited', params: 'Unlimited', yaml: 'Unlimited', deep: true, unlimited: true },
  { value: 'owasp-full', title: 'OWASP Full Unlimited', blurb: 'Full OWASP Top 10 rule coverage with no caps.', cap: 'No caps', icon: ShieldCheck, endpoints: 'Unlimited', params: 'Unlimited', yaml: 'Unlimited', deep: true, unlimited: true },
];

const WIZARD_SECTIONS = [
  { id: 'section-target', label: 'Target' },
  { id: 'section-type', label: 'Scan type' },
  { id: 'section-auth', label: 'Authentication' },
  { id: 'section-scope', label: 'Scope & advanced' },
];
export default function NewScanPage() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const queryClient = useQueryClient();
  const addToast = useUIStore((state) => state.addToast);
  const role = useAuthStore((state) => state.user?.role);
  const canManageTargets = role === 'admin';
  const profilesQuery = useQuery({ queryKey: ['scan-profiles'], queryFn: () => scansApi.profiles(), staleTime: 300_000 });
  const campaignScope = useCampaignScope();
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [activeScanId, setActiveScanId] = useState<string | null>(null);
  const [conflictMessage, setConflictMessage] = useState<string | null>(null);
  const [authorizationMessage, setAuthorizationMessage] = useState<string | null>(null);
  const [pendingAuthorizedTarget, setPendingAuthorizedTarget] = useState('');
  const [engagementName, setEngagementName] = useState('Web scan engagement');
  const [isReconFinding, setIsReconFinding] = useState(false);
  const [reconMessage, setReconMessage] = useState<string | null>(null);

  // Advanced options - kept as plain state rather than react-hook-form
  // fields since they're optional, free-form (login-step JSON / spec text)
  // and only ever read at submit time to build config.auth / config.api_spec.
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [authEnabled, setAuthEnabled] = useState(false);
  const [authStepsJson, setAuthStepsJson] = useState(
    '[\n  {"method": "POST", "url": "https://example.com/login", "json": {"username": "user", "password": "pass"}}\n]'
  );
  const [specEnabled, setSpecEnabled] = useState(false);
  const [specSource, setSpecSource] = useState<'auto' | 'url' | 'text'>('auto');
  const [specUrl, setSpecUrl] = useState('');
  const [specText, setSpecText] = useState('');
  const [proxyCaptureEnabled, setProxyCaptureEnabled] = useState(false);
  const [scaEnabled, setScaEnabled] = useState(false);
  const [scaManifestFiles, setScaManifestFiles] = useState<File[]>([]);
  const [graphqlDeepTestingEnabled, setGraphqlDeepTestingEnabled] = useState(false);
  const [browserCrawlEnabled, setBrowserCrawlEnabled] = useState(false);
  const [browserAutoLoginEnabled, setBrowserAutoLoginEnabled] = useState(false);
  const [browserManualSelectorsEnabled, setBrowserManualSelectorsEnabled] = useState(false);
  const [browserLoginUrl, setBrowserLoginUrl] = useState('');
  const [browserUsername, setBrowserUsername] = useState('');
  const [browserPassword, setBrowserPassword] = useState('');
  const [browserUsernameSelector, setBrowserUsernameSelector] = useState('input[type=email], input[name*=user]');
  const [browserPasswordSelector, setBrowserPasswordSelector] = useState('input[type=password]');
  const [browserSubmitSelector, setBrowserSubmitSelector] = useState('button[type=submit]');

  const parsePatterns = (value?: string) =>
    (value || '')
      .split(/\r?\n|,/)
      .map((item) => item.trim())
      .filter(Boolean);

  const parseOptionalJsonObject = (value?: string) => {
    const raw = (value || '').trim();
    if (!raw) return undefined;
    const parsed = JSON.parse(raw);
    if (!parsed || Array.isArray(parsed) || typeof parsed !== 'object') {
      throw new Error('Expected a JSON object');
    }
    return parsed as Record<string, string>;
  };

  const {
    register,
    handleSubmit,
    setValue,
    getValues,
    watch,
    formState: { errors },
  } = useForm<z.input<typeof scanSchema>, unknown, ScanForm>({
    resolver: zodResolver(scanSchema),
    defaultValues: {
      depth: 5,
      rate_limit: 10,
      profile: 'deep',
      include_paths: DEFAULT_INCLUDE_PATH_FILTERS.join('\n'),
      exclude_paths: DEFAULT_EXCLUDE_PATH_FILTERS.join('\n'),
      continuous_queue_enabled: true,
      continuous_queue_max_depth: 3,
      continuous_queue_max_new_endpoints: 300,
      ssrf_simulation_enabled: true,
      ai_fuzzing_enabled: false,
      rulepack_auto_sync: false,
      feed_intel_auto_sync: false,
      exploitdb_auto_sync: false,
      low_role_headers: '',
      high_role_headers: '',
      host_ip: '',
      host_mac: '',
      label: '',
    },
  });

  const authorizedTargetsQuery = useQuery({
    queryKey: ['authorized-targets', 'scan-create'],
    queryFn: () => authorizedTargetsApi.list(true),
    staleTime: 30_000,
  });

  const isTargetAuthorized = (target: string) => {
    const finalTarget = normalizeTargetInput(target);
    let hostname = '';
    try {
      hostname = new URL(finalTarget).hostname.replace(/^www\./, '').toLowerCase();
    } catch {
      return false;
    }
    return Boolean(
      authorizedTargetsQuery.data?.some((item) => {
        const raw = item.target.trim().toLowerCase();
        const allowed = normalizeAuthorizedTarget(raw);
        return raw === '*' || allowed === hostname || (raw.startsWith('*.') && hostname.endsWith(`.${allowed}`));
      })
    );
  };

  const addTargetMutation = useMutation({
    mutationFn: () =>
      authorizedTargetsApi.create({
        target: pendingAuthorizedTarget,
        engagement_name: engagementName.trim() || 'Web scan engagement',
        notes: 'Added from web scan create screen',
      }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ['authorized-targets'] });
      setAuthorizationMessage(null);
      addToast('Target added to Authorized Targets. You can start the scan now.', 'success');
    },
    onError: (error: any) => {
      addToast(error?.message || 'Failed to add authorized target', 'error');
    },
  });

  useEffect(() => {
    const profile = searchParams.get('profile');
    if (profile && (PROFILE_NAMES as readonly string[]).includes(profile)) {
      setValue('profile', profile as ScanForm['profile']);
    }
    const ip = searchParams.get('host_ip') || searchParams.get('ip') || '';
    const mac = searchParams.get('host_mac') || searchParams.get('mac') || '';
    const label = searchParams.get('label') || '';
    if (ip) setValue('host_ip', ip);
    if (mac) setValue('host_mac', mac);
    if (label) setValue('label', label);
  }, [searchParams, setValue]);

  const autoFindFromRecon = async () => {
    if (isReconFinding) return;

    const rawTarget = getValues('target');
    if (!rawTarget?.trim()) {
      addToast('Enter a target first — recon will then discover paths automatically.', 'error');
      return;
    }

    setIsReconFinding(true);
    setReconMessage('Starting recon for this target...');
    setAuthorizationMessage(null);

    try {
      const finalTarget = normalizeTargetInput(rawTarget);
      const targetUrl = new URL(finalTarget);
      const authTarget = targetUrl.hostname;

      if (!authorizedTargetsQuery.isLoading && !isTargetAuthorized(finalTarget)) {
        setPendingAuthorizedTarget(authTarget);
        setAuthorizationMessage(
          `${finalTarget} is not in Authorized Targets. Add it to the engagement allow-list before scanning.`
        );
        addToast('Target is not authorized yet. Add it to Authorized Targets first.', 'error');
        return;
      }

      const started = await reconApi.start(authTarget, { deep_scan: false });
      const startedAt = Date.now();
      let lastStage = 'queued';

      while (Date.now() - startedAt < RECON_MAX_WAIT_MS) {
        const progress = await reconApi.getProgress(started.scan_id);
        lastStage = progress.progress?.stage || lastStage;
        setReconMessage(
          `Recon running: ${lastStage}${typeof progress.progress?.percentage === 'number' ? ` (${progress.progress.percentage}%)` : ''}`
        );

        if (progress.status === 'completed') {
          const recon = await reconApi.get(started.scan_id);
          const reconPaths = buildReconIncludeFilters(recon.results);
          const mergedInclude = Array.from(
            new Set([...parsePatterns(getValues('include_paths')), ...reconPaths])
          );
          const mergedExclude = Array.from(
            new Set([...parsePatterns(getValues('exclude_paths')), ...DEFAULT_EXCLUDE_PATH_FILTERS])
          );

          setValue('include_paths', mergedInclude.join('\n'), { shouldDirty: true, shouldValidate: true });
          setValue('exclude_paths', mergedExclude.join('\n'), { shouldDirty: true, shouldValidate: true });
          setReconMessage(
            `Recon complete: ${reconPaths.length} path filter(s) added from ${recon.results.counts?.endpoints || 0} endpoint(s) and ${recon.results.counts?.directories || 0} directorie(s).`
          );
          addToast('Recon complete. Real discovered paths added to filters.', 'success');
          return;
        }

        if (progress.status === 'failed') {
          throw new Error(progress.progress?.error || `Recon failed at ${lastStage}`);
        }

        await sleep(RECON_POLL_INTERVAL_MS);
      }

      throw new Error('Recon timed out before path filters could be added.');
    } catch (error: any) {
      const message = error?.message || 'Recon auto-find failed';
      setReconMessage(message);
      addToast(message, 'error');
    } finally {
      setIsReconFinding(false);
    }
  };

  const onSubmit = async (data: ScanForm) => {
    if (isSubmitting) return;
    setIsSubmitting(true);
    setActiveScanId(null);
    setConflictMessage(null);
    setAuthorizationMessage(null);
    try {
      const finalTarget = normalizeTargetInput(data.target);
      const targetUrl = new URL(finalTarget);
      const authTarget = targetUrl.hostname;
      if (!authorizedTargetsQuery.isLoading && !isTargetAuthorized(finalTarget)) {
        setPendingAuthorizedTarget(authTarget);
        setAuthorizationMessage(
          `${finalTarget} is not in Authorized Targets. Add it to the engagement allow-list before scanning.`
        );
        addToast('Target is not authorized yet. Add it to Authorized Targets first.', 'error');
        return;
      }
      const includePaths = parsePatterns(data.include_paths);
      const excludePaths = parsePatterns(data.exclude_paths);
      let roleSessions: Array<Record<string, any>> = [];
      try {
        const lowRoleHeaders = parseOptionalJsonObject(data.low_role_headers);
        const highRoleHeaders = parseOptionalJsonObject(data.high_role_headers);
        roleSessions = [
          ...(lowRoleHeaders ? [{ name: 'low', headers: lowRoleHeaders }] : []),
          ...(highRoleHeaders ? [{ name: 'high', headers: highRoleHeaders }] : []),
        ];
      } catch (e: any) {
        addToast(`Invalid role-diff headers JSON: ${e.message || e}`, 'error');
        setIsSubmitting(false);
        return;
      }
      const ctx: { host_ip?: string; host_mac?: string; label?: string } = {};
      if (data.host_ip?.trim()) ctx.host_ip = data.host_ip.trim();
      if (data.host_mac?.trim()) ctx.host_mac = data.host_mac.trim();
      if (data.label?.trim()) ctx.label = data.label.trim();
      const isDeepScan = ['comprehensive', 'deep', 'owasp-full'].includes(data.profile);
      const isUnlimitedScan = ['deep', 'owasp-full'].includes(data.profile);

      let authConfig: Record<string, any> | undefined;
      if (authEnabled) {
        try {
          const steps = JSON.parse(authStepsJson);
          if (!Array.isArray(steps) || steps.length === 0) {
            throw new Error('Login steps must be a non-empty JSON array');
          }
          authConfig = { name: 'default', steps };
        } catch (e: any) {
          addToast(`Invalid login steps JSON: ${e.message || e}`, 'error');
          setIsSubmitting(false);
          return;
        }
      }

      let apiSpecConfig: Record<string, any> | string | undefined;
      if (specEnabled) {
        if (specSource === 'url' && specUrl.trim()) {
          apiSpecConfig = { url: specUrl.trim() };
        } else if (specSource === 'text' && specText.trim()) {
          apiSpecConfig = specText.trim();
        }
        // specSource === 'auto' leaves apiSpecConfig undefined - the
        // backend's detect_openapi() common-path probing still runs
        // automatically during discovery regardless of this field.
      }

      const extraDiscovery: Record<string, any> = {
        ...(proxyCaptureEnabled ? { proxy_capture_enabled: true } : {}),
        ...(graphqlDeepTestingEnabled ? { graphql_schema_expansion_enabled: true } : {}),
        ...(browserCrawlEnabled || browserAutoLoginEnabled ? { browser_crawl_enabled: true } : {}),
      };

      let browserAuthConfig: Record<string, any> | undefined;
      if (browserAutoLoginEnabled) {
        if (browserManualSelectorsEnabled && browserLoginUrl.trim()) {
          if (!browserUsername.trim() || !browserPassword) {
            addToast('Username and password are required for authenticated login', 'error');
            setIsSubmitting(false);
            return;
          }
          browserAuthConfig = {
            mode: 'browser',
            require_success: true,
            login_url: browserLoginUrl.trim(),
            username: browserUsername.trim(),
            password: browserPassword,
            username_selector: browserUsernameSelector.trim(),
            password_selector: browserPasswordSelector.trim(),
            submit_selector: browserSubmitSelector.trim(),
          };
        } else if (!browserManualSelectorsEnabled) {
          if (!browserUsername.trim() || !browserPassword) {
            addToast('Username and password are required for automatic login', 'error');
            setIsSubmitting(false);
            return;
          }
          // mode "auto": credentials only - no login URL or field selectors.
          // The backend crawls the target, locates the login form and its
          // username/password fields itself (siorf/discovery/login_form_locator.py),
          // then drives the same BrowserAuthHandler the "browser" mode above uses.
          browserAuthConfig = {
            mode: 'auto',
            require_success: true,
            username: browserUsername.trim(),
            password: browserPassword,
          };
        }
      }

      let scaConfig: Record<string, any> | undefined;
      if (scaEnabled && scaManifestFiles.length) {
        try {
          const manifestEntries = await Promise.all(
            scaManifestFiles.map(async (file) => {
              const buffer = await file.arrayBuffer();
              let binary = '';
              const bytes = new Uint8Array(buffer);
              for (let i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i]);
              return [file.name, btoa(binary)] as const;
            })
          );
          scaConfig = { manifest_files: Object.fromEntries(manifestEntries) };
        } catch (e: any) {
          addToast(`Failed to read dependency manifest file(s): ${e.message || e}`, 'error');
          setIsSubmitting(false);
          return;
        }
      }

      const authProblem = profileAuthProblem(
        data.profile,
        Boolean(authConfig || browserAuthConfig),
        Boolean(authConfig || browserAuthConfig || roleSessions.length >= 2),
      );
      if (authProblem) {
        addToast(authProblem, 'error');
        setIsSubmitting(false);
        return;
      }

      const scan = await scansApi.create({
        target: finalTarget,
        config: {
          profile: data.profile,
          ...(campaignScope.selection ? { campaign_id: campaignScope.selection.campaignId } : {}),
          ...(isDeepScan ? { deep_scan: true } : {}),
          ...(isUnlimitedScan ? { max_scan_duration_seconds: null } : {}),
          exploitdb_enrichment: true,
          ai_scan_review: {
            enabled: true,
            evidence_bound: true,
            generate_pocx: true,
            safe_retests_only: true,
          },
          ...(browserAutoLoginEnabled ? { test_rate_limits: true } : {}),
          ...(isDeepScan
            ? {
                scanner_modules: {
                  auto_run: true,
                  max_templates: isUnlimitedScan ? 250 : 120,
                  max_endpoints_tested: isUnlimitedScan ? 40 : 20,
                },
              }
            : {}),
          ...(data.rate_limit ? { rate_limit: data.rate_limit } : {}),
          ...(Object.keys(ctx).length ? { target_context: ctx } : {}),
          attack: {
            profile: data.profile,
            ...profileLimits(data.profile),
            intelligent_prioritization: true,
            continuous_queue_enabled: data.continuous_queue_enabled,
            continuous_queue_max_depth: data.continuous_queue_max_depth,
            continuous_queue_max_new_endpoints: data.continuous_queue_max_new_endpoints,
            continuous_queue_new_endpoint_limit: Math.min(75, Math.max(10, data.continuous_queue_max_new_endpoints || 25)),
            ssrf_simulation_enabled: data.ssrf_simulation_enabled,
            ssrf_simulation_canary: 'http://127.0.0.1:1/siorf-ssrf-simulation',
            ai_fuzzing_enabled: data.ai_fuzzing_enabled,
            ...(isDeepScan
              ? {
                  deep_unauthenticated: true,
                  aggressive_yaml_matching: true,
                  run_unmatched_yaml_tests: true,
                  per_test_timeout_seconds: isUnlimitedScan ? 12 : 8,
                  yaml_test_timeout_seconds: isUnlimitedScan ? 20 : 10,
                  parameter_budget_timeout_seconds: isUnlimitedScan ? 60 : 30,
                }
              : {}),
          },
          ...(isDeepScan
            ? {
                detection: {
                  required_metrics: 1,
                  min_confidence: 0.55,
                  fp_filter: true,
                },
              }
            : {}),
          ...(isDeepScan || Object.keys(extraDiscovery).length
            ? {
                discovery: {
                  ...(isDeepScan
                    ? {
                        pre_scan_recon: true,
                        deep_unauthenticated: true,
                        hidden_api_discovery: true,
                        directory_bruteforce: true,
                      }
                    : {}),
                  ...extraDiscovery,
                },
              }
            : {}),
          ...(isDeepScan
            ? {
                exploitation: {
                  verify_generated_pocs: true,
                  verification_timeout_seconds: isUnlimitedScan ? 20 : 12,
                },
              }
            : {}),
          ...(authConfig || browserAuthConfig || roleSessions.length >= 2
            ? {
                auth: {
                  ...(authConfig || {}),
                  ...(browserAuthConfig || {}),
                  ...(roleSessions.length >= 2 ? { roles: roleSessions } : {}),
                },
              }
            : {}),
          ...(roleSessions.length >= 2 ? { auth_roles: roleSessions } : {}),
          rulepacks: {
            auto_sync: data.rulepack_auto_sync,
            sync_enabled: data.rulepack_auto_sync,
          },
          feed_intel: {
            auto_sync: data.feed_intel_auto_sync,
            sync_enabled: data.feed_intel_auto_sync,
          },
          exploitdb: {
            auto_sync: data.exploitdb_auto_sync,
            safe_validation_only: true,
          },
          ...(apiSpecConfig !== undefined ? { api_spec: apiSpecConfig } : {}),
          ...(scaConfig !== undefined ? { sca: scaConfig } : {}),
        },
        scope: {
          domains: [targetUrl.hostname],
          ...(includePaths.length ? { paths: includePaths } : {}),
          ...(excludePaths.length ? { exclude: excludePaths } : {}),
        },
        depth: data.depth,
      }, campaignScope.selection?.workspaceId);
      if (scan.reused_existing) {
        addToast('This target already has an active scan — opening it.', 'info');
      } else {
        addToast('Scan created successfully', 'success');
      }
      router.push(`/scans/${scan.id}`);
    } catch (error: any) {
      const message = error?.message || 'Failed to create scan';
      if (message.toLowerCase().includes('authorized targets') || message.toLowerCase().includes('allow-list')) {
        try {
          const finalTarget = normalizeTargetInput(data.target);
          setPendingAuthorizedTarget(new URL(finalTarget).hostname);
        } catch {
          setPendingAuthorizedTarget(data.target.trim());
        }
        setAuthorizationMessage(message);
      }
      if (message.toLowerCase().includes('active scan already exists')) {
        try {
          const norm = normalizeTargetInput(data.target);
          const candidates = await scansApi.list({
            q: norm,
            limit: 20,
            offset: 0,
          });
          const matchingScan = candidates.items.find((scan) => {
            const normalizedTarget = scan.target.replace(/\/$/, '');
            const submittedTarget = norm.replace(/\/$/, '');
            return (
              (scan.status === 'running' || scan.status === 'paused' || scan.status === 'pending') &&
              normalizedTarget === submittedTarget
            );
          });
          if (matchingScan) {
            setActiveScanId(matchingScan.id);
          }
        } catch {
          // Best-effort lookup for the existing active scan.
        }
        setConflictMessage(message);
      }
      addToast(error.message || 'Failed to create scan', 'error');
    } finally {
      setIsSubmitting(false);
    }
  };

  // ---- Presentation-only derived state (never feeds the payload) ----------
  const [activeSection, setActiveSection] = useState('section-target');
  const [summaryOpen, setSummaryOpen] = useState(false);
  const [pathsOpen, setPathsOpen] = useState(false);
  const [queueOpen, setQueueOpen] = useState(false);

  useEffect(() => {
    if (typeof IntersectionObserver === 'undefined') return;
    const ids = WIZARD_SECTIONS.map((s) => s.id);
    const visible = new Map<string, number>();
    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) visible.set(entry.target.id, entry.boundingClientRect.top);
          else visible.delete(entry.target.id);
        }
        if (visible.size) {
          const first = ids.find((id) => visible.has(id));
          if (first) setActiveSection(first);
        }
      },
      { rootMargin: '-120px 0px -55% 0px', threshold: 0 }
    );
    ids.forEach((id) => {
      const el = document.getElementById(id);
      if (el) observer.observe(el);
    });
    return () => observer.disconnect();
  }, []);

  const goToSection = (id: string) => {
    setActiveSection(id);
    document.getElementById(id)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  const live = watch();
  const liveProfile = (live.profile || 'deep') as ScanForm['profile'];
  const profileMeta = PROFILE_OPTIONS.find((p) => p.value === liveProfile) || PROFILE_OPTIONS.find((p) => p.value === 'deep')!;
  const liveTarget = (live.target || '').trim();
  const targetCheck = liveTarget ? targetOrIpSchema.safeParse(liveTarget) : null;
  const targetValid = Boolean(targetCheck?.success);
  const normalizedTarget = targetValid ? normalizeTargetInput(liveTarget) : '';
  const authKnown = targetValid && !authorizedTargetsQuery.isLoading && !authorizedTargetsQuery.isError;
  const targetAuthorized = authKnown ? isTargetAuthorized(normalizedTarget) : null;
  const includeCount = parsePatterns(live.include_paths).length;
  const excludeCount = parsePatterns(live.exclude_paths).length;
  const lowHeaders = Boolean((live.low_role_headers || '').trim());
  const highHeaders = Boolean((live.high_role_headers || '').trim());
  const loginIncomplete = browserAutoLoginEnabled && (!browserUsername.trim() || !browserPassword);
  const hasErrors = Object.keys(errors).length > 0;

  // The server switches these off for passive and active-safe, whatever the form says.
  const isPassive = liveProfile === 'passive';
  const isRestricted = isPassive || liveProfile === 'active-safe';
  const engines: string[] = [
    'Discovery & crawl',
    ...(isPassive ? [] : [isRestricted ? 'Bounded attack engine (GET only)' : 'Active attack engine']),
    ...(profileMeta.deep ? ['Deep unauthenticated sweep', 'YAML templates', 'PoC verification'] : isPassive ? [] : ['YAML templates']),
    ...(live.continuous_queue_enabled && !isRestricted ? ['Continuous queue'] : []),
    ...(live.ssrf_simulation_enabled && !isPassive ? ['SSRF simulation'] : []),
    ...(live.ai_fuzzing_enabled && !isRestricted ? ['AI payload fuzzing'] : []),
    ...(browserCrawlEnabled || browserAutoLoginEnabled ? ['Browser crawl'] : []),
    ...((browserAutoLoginEnabled || authEnabled) && !isPassive ? ['Authenticated session'] : []),
    ...(lowHeaders && highHeaders && !isPassive ? ['Role-diff (IDOR)'] : []),
    ...(specEnabled ? ['API spec discovery'] : []),
    ...(graphqlDeepTestingEnabled && !isRestricted ? ['Deep GraphQL'] : []),
    ...(scaEnabled ? ['Dependency (SCA)'] : []),
    ...(proxyCaptureEnabled ? ['Proxy capture'] : []),
    ...(live.rulepack_auto_sync ? ['Rulepack sync'] : []),
    ...(live.feed_intel_auto_sync ? ['CVE/KEV feed sync'] : []),
    ...(live.exploitdb_auto_sync ? ['ExploitDB sync'] : []),
  ];

  const warnings: string[] = [];
  if (targetAuthorized === false) warnings.push('Target is not in Authorized Targets. The scan will be blocked until it is added.');
  if (profileMeta.unlimited) warnings.push('Unlimited profile: endpoint, parameter and YAML caps are removed. Authorized targets only.');
  const authProblemNote = profileAuthProblem(
    liveProfile,
    browserAutoLoginEnabled || authEnabled,
    browserAutoLoginEnabled || authEnabled || (lowHeaders && highHeaders),
  );
  if (authProblemNote) warnings.push(authProblemNote);
  if (live.ai_fuzzing_enabled) warnings.push('AI payload generation needs the AI fuzzing backend configured server-side.');
  if (loginIncomplete) warnings.push('Authenticated login is on but username or password is missing.');
  if ((lowHeaders && !highHeaders) || (!lowHeaders && highHeaders)) warnings.push('Role-diff needs both low-role and high-role headers; one alone is ignored.');
  if (authEnabled && !authStepsJson.trim()) warnings.push('Login steps JSON is empty.');

  const validationLabel = !liveTarget
    ? { tone: 'neutral' as const, text: 'Enter a target to continue' }
    : !targetValid || hasErrors
      ? { tone: 'bad' as const, text: 'Fix the highlighted fields' }
      : targetAuthorized === false
        ? { tone: 'warn' as const, text: 'Valid, but not authorized yet' }
        : targetAuthorized === null
          ? { tone: 'neutral' as const, text: 'Valid, checking authorization' }
          : { tone: 'ok' as const, text: 'Ready to start' };

  const sectionDone: Record<string, boolean> = {
    'section-target': targetValid && !errors.target && !errors.host_mac,
    'section-type': false,
    'section-auth': browserAutoLoginEnabled && !loginIncomplete,
    'section-scope': false,
  };

  const inputCls = 'w-full px-3 py-2';
  const codeInputCls = `w-full px-3 py-2 ${FIELD_CODE}`;
  const credFields = (
    <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
      <input
        value={browserUsername}
        onChange={(e) => setBrowserUsername(e.target.value)}
        placeholder="Username / email"
        aria-label="Username / email"
        autoComplete="off"
        className={inputCls}
      />
      <input
        value={browserPassword}
        onChange={(e) => setBrowserPassword(e.target.value)}
        type="password"
        placeholder="Password"
        aria-label="Password"
        autoComplete="new-password"
        className={inputCls}
      />
    </div>
  );

  return (
    <div className="mx-auto max-w-6xl console-stack pb-28 lg:pb-0">
      <ConsoleHeader
        crumbs={['Operations', 'Scans', 'New']}
        title="Create New Scan"
        subtitle="Configure and start a new security scan. Optional host IP / MAC are stored for lab context with this run (not used to route web traffic; authorized targets only)."
      />

      <form onSubmit={handleSubmit(onSubmit)} className="grid items-start gap-5 lg:grid-cols-[minmax(0,1fr)_340px]">
        <div className="min-w-0 space-y-5">
          {/* Section navigation */}
          <nav
            aria-label="Scan configuration sections"
            className="sticky top-2 z-20 overflow-x-auto rounded-xl border border-veil/10 bg-[var(--card)] px-2 py-1.5"
          >
            <ol className="flex min-w-max items-center gap-1">
              {WIZARD_SECTIONS.map((s, i) => {
                const active = activeSection === s.id;
                const done = sectionDone[s.id];
                return (
                  <li key={s.id}>
                    <button
                      type="button"
                      onClick={() => goToSection(s.id)}
                      aria-current={active ? 'step' : undefined}
                      className={cn(
                        'flex items-center gap-2 rounded-lg px-3 py-1.5 text-sm transition-colors',
                        active ? 'bg-accent/10 font-medium text-text-primary' : 'text-text-secondary hover:bg-veil/5'
                      )}
                    >
                      <span
                        className={cn(
                          'flex h-5 w-5 items-center justify-center rounded-full border text-[11px] font-semibold tabular-nums',
                          active
                            ? 'border-accent bg-accent text-white'
                            : done
                              ? 'border-emerald-500/50 text-emerald-600 dark:text-emerald-400'
                              : 'border-veil/25 text-text-muted'
                        )}
                      >
                        {done && !active ? <Check className="h-3 w-3" aria-hidden /> : i + 1}
                      </span>
                      {s.label}
                    </button>
                  </li>
                );
              })}
            </ol>
          </nav>

          {authorizationMessage ? (
            <div role="alert" className="rounded-xl border border-red-500/35 bg-red-500/10 px-4 py-3 text-sm text-text-primary">
              <p className="flex items-center gap-2 font-medium text-error">
                <ShieldAlert className="h-4 w-4" aria-hidden />
                Target is not authorized for scanning.
              </p>
              <p className="mt-1 text-text-secondary">{authorizationMessage}</p>
              {canManageTargets ? (
                <div className="mt-4 space-y-3">
                  <div className="grid grid-cols-1 md:grid-cols-[1fr_1fr] gap-3">
                    <input
                      value={pendingAuthorizedTarget}
                      onChange={(event) => setPendingAuthorizedTarget(event.target.value)}
                      placeholder="example.com or *.example.com"
                      aria-label="Authorized target"
                      className="w-full px-3 py-2"
                    />
                    <input
                      value={engagementName}
                      onChange={(event) => setEngagementName(event.target.value)}
                      placeholder="Engagement name"
                      aria-label="Engagement name"
                      className="w-full px-3 py-2"
                    />
                  </div>
                  <div className="flex flex-wrap gap-3">
                    <NeonButton
                      type="button"
                      variant="secondary"
                      disabled={!pendingAuthorizedTarget.trim()}
                      isLoading={addTargetMutation.isPending}
                      onClick={() => addTargetMutation.mutate()}
                    >
                      Add Authorized Target
                    </NeonButton>
                    <NeonButton type="button" variant="ghost" onClick={() => router.push('/authorized-targets')}>
                      Manage Targets
                    </NeonButton>
                  </div>
                </div>
              ) : (
                <div className="mt-3">
                  <NeonButton type="button" variant="ghost" onClick={() => router.push('/authorized-targets')}>
                    View Authorized Targets
                  </NeonButton>
                </div>
              )}
            </div>
          ) : null}

          {conflictMessage ? (
            <div role="alert" className="rounded-xl border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-sm text-text-primary">
              <p className="flex items-center gap-2 font-medium text-amber-600 dark:text-amber-400">
                <AlertTriangle className="h-4 w-4" aria-hidden />
                Active scan already running for this target.
              </p>
              <p className="mt-1 text-text-secondary">{conflictMessage}</p>
              {activeScanId ? (
                <div className="mt-3 flex flex-wrap gap-3">
                  <NeonButton
                    type="button"
                    variant="secondary"
                    onClick={() => router.push(`/scans/${activeScanId}`)}
                  >
                    Open Active Scan
                  </NeonButton>
                  <NeonButton
                    type="button"
                    variant="ghost"
                    onClick={() => router.push('/scans')}
                  >
                    View All Scans
                  </NeonButton>
                </div>
              ) : null}
            </div>
          ) : null}

          {/* 1. Target */}
          <WizardSection
            id="section-target"
            step={1}
            total={4}
            title="Target"
            icon={Target}
            description="What to scan. Only hosts on your Authorized Targets allow-list can be scanned."
          >
            <Field
              htmlFor="target"
              label="Target *"
              error={errors.target?.message}
              hint="URL, hostname or IP. https:// is added if missing."
            >
              <input
                id="target"
                type="text"
                autoComplete="off"
                {...register('target')}
                placeholder="https://in-scope.example or 10.0.0.5 (https:// added if missing)"
                className={inputCls}
                aria-invalid={errors.target ? true : undefined}
              />
            </Field>

            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              <Field
                htmlFor="host_ip"
                label="Host IP (optional)"
                error={errors.host_ip?.message}
                hint="Stored as lab context only. Not used to route traffic."
              >
                <input
                  id="host_ip"
                  type="text"
                  autoComplete="off"
                  {...register('host_ip')}
                  placeholder="e.g. 10.0.0.5 (must match a valid IP if set)"
                  className={inputCls}
                />
              </Field>
              <Field
                htmlFor="host_mac"
                label="Host MAC (optional)"
                error={errors.host_mac?.message}
                hint="Colon, dash or plain 12-digit hex."
              >
                <input
                  id="host_mac"
                  type="text"
                  autoComplete="off"
                  {...register('host_mac')}
                  placeholder="e.g. AA:BB:CC:DD:EE:FF or AABBCCDDEEFF"
                  className={inputCls}
                />
              </Field>
            </div>
            <Field
              htmlFor="label"
              label="Label (optional)"
              error={errors.label?.message}
              hint="A friendly name shown with this run in the scan list."
            >
              <input
                id="label"
                type="text"
                {...register('label')}
                placeholder="e.g. purple-team run / lab asset name"
                className={inputCls}
              />
            </Field>
            <CampaignScope scope={campaignScope} />
          </WizardSection>

          {/* 2. Scan type */}
          <WizardSection
            id="section-type"
            step={2}
            total={4}
            title="Scan type"
            icon={Gauge}
            description="Pick how broad and how aggressive the run should be."
          >
            <div>
              <span id="profile-group-label" className="mb-1.5 block text-sm font-medium text-text-primary">
                Scan type
              </span>
              <div role="radiogroup" aria-labelledby="profile-group-label" className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-3">
                {PROFILE_OPTIONS.map((opt) => {
                  const selected = liveProfile === opt.value;
                  const Icon = opt.icon;
                  const offered = isProfileOffered(opt.value, profilesQuery.data);
                  return (
                    <button
                      key={opt.value}
                      type="button"
                      role="radio"
                      aria-checked={selected}
                      disabled={!offered}
                      title={offered ? undefined : 'The server does not offer this profile'}
                      onClick={() => setValue('profile', opt.value, { shouldDirty: true, shouldValidate: true })}
                      className={cn(
                        'group relative flex flex-col items-start gap-2 rounded-xl border p-3.5 text-left transition-colors disabled:cursor-not-allowed disabled:opacity-50',
                        selected
                          ? 'border-accent bg-accent/[0.07] ring-1 ring-accent/60'
                          : 'border-veil/12 bg-veil/[0.02] hover:border-veil/30 hover:bg-veil/5'
                      )}
                    >
                      <span className="flex w-full items-center gap-2">
                        <span
                          className={cn(
                            'flex h-7 w-7 items-center justify-center rounded-lg border',
                            selected ? 'border-accent/50 bg-accent/10 text-accent' : 'border-veil/15 text-text-muted'
                          )}
                        >
                          <Icon className="h-4 w-4" aria-hidden />
                        </span>
                        <span className="flex-1 text-sm font-semibold text-text-primary">{opt.title}</span>
                        {selected ? <Check className="h-4 w-4 text-accent" aria-hidden /> : null}
                      </span>
                      <span className="text-xs leading-relaxed text-text-secondary">{opt.blurb}</span>
                      <span className="mt-auto flex flex-wrap gap-1.5">
                        <Chip tone={opt.unlimited ? 'warn' : 'neutral'}>{opt.cap}</Chip>
                        {opt.unlimited ? <Chip tone="warn">Intrusive</Chip> : null}
                      </span>
                    </button>
                  );
                })}
              </div>
              {/* Source of truth for react-hook-form; cards above drive it via setValue. */}
              <div className="sr-only">
                <label htmlFor="profile">Scan Profile</label>
                <select id="profile" {...register('profile')}>
                  <option value="passive">Passive</option>
                  <option value="active-safe">Active-safe</option>
                  <option value="quick">Quick</option>
                  <option value="balanced">Balanced</option>
                  <option value="authenticated">Authenticated</option>
                  <option value="comprehensive">Comprehensive</option>
                  <option value="deep">Deep Unlimited</option>
                  <option value="owasp-full">OWASP Full Unlimited</option>
                </select>
              </div>
              <p className="mt-2 text-xs leading-relaxed text-text-secondary">
                Deep and OWASP Full remove endpoint, parameter, and YAML caps for authorized targets.
              </p>
              <ServerProfiles
                profiles={profilesQuery.data}
                selected={liveProfile}
                isLoading={profilesQuery.isLoading}
                error={profilesQuery.isError ? (profilesQuery.error as { message?: string })?.message || 'request failed' : null}
              />
              {profileMeta.unlimited ? (
                <div className="mt-3">
                  <Note tone="warn">
                    <strong className="font-medium">Intrusive profile.</strong> {profileMeta.title} sends a large
                    volume of active requests with no caps. Run it only against targets you are authorized to test,
                    and prefer a maintenance window for production.
                  </Note>
                </div>
              ) : null}
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <Field
                htmlFor="depth"
                label="Scan Depth"
                error={errors.depth?.message}
                hint="Crawl link depth, 1 to 10."
              >
                <input
                  id="depth"
                  type="number"
                  {...register('depth', { valueAsNumber: true })}
                  min={1}
                  max={10}
                  className={inputCls}
                />
              </Field>
              <Field
                htmlFor="rate_limit"
                label="Rate Limit (req/s)"
                error={errors.rate_limit?.message}
                hint="Lower this for fragile or production hosts."
              >
                <input
                  id="rate_limit"
                  type="number"
                  {...register('rate_limit', { valueAsNumber: true })}
                  min={1}
                  className={inputCls}
                />
              </Field>
            </div>
          </WizardSection>

          {/* 3. Authentication */}
          <WizardSection
            id="section-auth"
            step={3}
            total={4}
            title="Authentication"
            icon={KeyRound}
            description="Optional. Give the scanner a test account to reach pages behind login."
          >
            <div className={BOX}>
              <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                <div>
                  <p className="text-sm font-medium text-text-primary">Quick login for Deep / OWASP scans</p>
                  <p className="mt-1 text-xs leading-relaxed text-text-secondary">
                    Add a test account for Deep or OWASP scans. SIORF will find the login form, sign in,
                    then crawl and test with that authenticated session.
                  </p>
                </div>
                <label className="flex shrink-0 items-center gap-2 text-sm font-medium text-text-primary">
                  <input
                    type="checkbox"
                    checked={browserAutoLoginEnabled}
                    onChange={(e) => {
                      const enabled = e.target.checked;
                      setBrowserAutoLoginEnabled(enabled);
                      if (enabled) setBrowserCrawlEnabled(true);
                    }}
                    className="rounded border-veil/20"
                  />
                  Enable
                </label>
              </div>
              {browserAutoLoginEnabled ? (
                <div className="mt-4 space-y-3">
                  {credFields}
                  <p className="text-xs leading-relaxed text-text-secondary">
                    Credentials are encrypted before storage and used only for this scan. Advanced login URL
                    and selector controls are below if auto-detection needs help.
                  </p>
                  <Note tone="warn">
                    Use a dedicated low-privilege test account. The scanner will submit forms while signed in,
                    which can create or change data.
                  </Note>
                </div>
              ) : null}
            </div>
          </WizardSection>

          {/* 4. Scope & advanced */}
          <WizardSection
            id="section-scope"
            step={4}
            total={4}
            title="Scope & advanced"
            icon={Radar}
            description="Path filters, discovery sources and engine tuning. Defaults are safe for most scans."
          >
            <div className="flex flex-col gap-3 rounded-lg border border-veil/10 bg-veil/5 p-4 sm:flex-row sm:items-center sm:justify-between">
              <div className="min-w-0">
                <p className="text-sm font-medium text-text-primary">Auto Path Discovery</p>
                {reconMessage ? (
                  <p className="mt-1 text-xs leading-relaxed text-text-secondary">{reconMessage}</p>
                ) : (
                  <p className="mt-1 text-xs leading-relaxed text-text-secondary">
                    Run recon first, then merge discovered endpoints and directories into Include filters.
                  </p>
                )}
              </div>
              <NeonButton
                type="button"
                variant="secondary"
                isLoading={isReconFinding}
                disabled={isReconFinding}
                onClick={autoFindFromRecon}
              >
                Auto Find from Recon
              </NeonButton>
            </div>

            <Accordion
              title="Path filters"
              description="Which URL paths are in or out of scope."
              badge={
                <Chip>
                  {includeCount} include · {excludeCount} exclude
                </Chip>
              }
              open={pathsOpen}
              onToggle={() => setPathsOpen((v) => !v)}
            >
              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                <Field
                  htmlFor="include_paths"
                  label="Include Path Filters"
                  hint="Auto-filled for full discovery. One pattern per line; broad `/*` keeps every path in scope."
                >
                  <textarea
                    id="include_paths"
                    {...register('include_paths')}
                    rows={12}
                    placeholder={DEFAULT_INCLUDE_PATH_FILTERS.slice(0, 8).join('\n')}
                    className={codeInputCls}
                  />
                </Field>
                <Field
                  htmlFor="exclude_paths"
                  label="Exclude Path Filters"
                  hint="Denylist sensitive or noisy paths to keep production scans controlled."
                >
                  <textarea
                    id="exclude_paths"
                    {...register('exclude_paths')}
                    rows={12}
                    placeholder={DEFAULT_EXCLUDE_PATH_FILTERS.slice(0, 8).join('\n')}
                    className={codeInputCls}
                  />
                </Field>
              </div>
            </Accordion>

            <div>
              <button
                type="button"
                onClick={() => setShowAdvanced((v) => !v)}
                aria-expanded={showAdvanced}
                className="flex w-full items-center gap-3 rounded-lg border border-veil/10 px-4 py-3 text-left hover:bg-veil/5"
              >
                <Settings2 className="h-4 w-4 shrink-0 text-text-muted" aria-hidden />
                <span className="min-w-0 flex-1">
                  <span className="block text-sm font-medium text-accent">
                    Advanced: authenticated scanning, API spec, passive proxy capture
                  </span>
                  <span className="mt-0.5 block text-xs text-text-secondary">
                    Login flows, API specs, browser crawl, SCA, queue tuning, role-diff. Collapsed by default.
                  </span>
                </span>
                <ChevronDown
                  className={cn('h-4 w-4 shrink-0 text-text-muted transition-transform', showAdvanced && 'rotate-180')}
                  aria-hidden
                />
              </button>

              {showAdvanced ? (
                <div className="mt-4 space-y-4">
                  {/* Authenticated scanning */}
                  <div className={BOX}>
                    <label className="flex items-center gap-2 text-sm font-medium text-text-primary">
                      <input
                        type="checkbox"
                        checked={authEnabled}
                        onChange={(e) => setAuthEnabled(e.target.checked)}
                        className="rounded border-veil/20"
                      />
                      Authenticated scanning
                    </label>
                    <p className="mt-1 text-xs leading-relaxed text-text-secondary">
                      Run a login flow before discovery/attack so both phases see an already-authenticated
                      session. Each step is scope-validated before it runs.
                    </p>
                    {authEnabled ? (
                      <div className="mt-3">
                        <label htmlFor="auth_steps" className="mb-1.5 block text-sm font-medium text-text-primary">
                          Login steps (JSON array)
                        </label>
                        <textarea
                          id="auth_steps"
                          value={authStepsJson}
                          onChange={(e) => setAuthStepsJson(e.target.value)}
                          rows={6}
                          className={codeInputCls}
                        />
                        <p className="mt-1.5 text-xs leading-relaxed text-text-secondary">
                          Each step: {'{'}"method", "url", "data" or "json"{'}'}. Steps run in order; Set-Cookie
                          responses accumulate into the authenticated session automatically.
                        </p>
                      </div>
                    ) : null}
                  </div>

                  {/* API spec-driven scanning */}
                  <div className={BOX}>
                    <label className="flex items-center gap-2 text-sm font-medium text-text-primary">
                      <input
                        type="checkbox"
                        checked={specEnabled}
                        onChange={(e) => setSpecEnabled(e.target.checked)}
                        className="rounded border-veil/20"
                      />
                      API spec-driven discovery
                    </label>
                    <p className="mt-1 text-xs leading-relaxed text-text-secondary">
                      OpenAPI/Swagger specs are auto-detected at common paths by default. Optionally provide
                      an explicit spec URL, paste the spec text, or paste an exported Postman collection JSON
                      (auto-detected by its "postman" schema URL) to use instead.
                    </p>
                    <label className="mt-4 flex items-center gap-2 text-sm font-medium text-text-primary">
                      <input
                        type="checkbox"
                        checked={graphqlDeepTestingEnabled}
                        onChange={(e) => setGraphqlDeepTestingEnabled(e.target.checked)}
                        className="rounded border-veil/20"
                      />
                      Deep GraphQL testing
                    </label>
                    <p className="mt-1 text-xs leading-relaxed text-text-secondary">
                      If a GraphQL endpoint is found, expand its introspected schema into one test per
                      query/mutation instead of treating the whole API as a single endpoint. Sends more
                      requests than the default single-endpoint probe.
                    </p>
                    {specEnabled ? (
                      <div className="mt-3 space-y-3">
                        <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-sm">
                          {(['auto', 'url', 'text'] as const).map((s) => (
                            <label key={s} className="flex items-center gap-1.5">
                              <input
                                type="radio"
                                name="spec_source"
                                checked={specSource === s}
                                onChange={() => setSpecSource(s)}
                              />
                              {s === 'auto' ? 'Auto-detect' : s === 'url' ? 'Spec URL' : 'Paste spec text'}
                            </label>
                          ))}
                        </div>
                        {specSource === 'url' ? (
                          <input
                            value={specUrl}
                            onChange={(e) => setSpecUrl(e.target.value)}
                            placeholder="https://api.example.com/openapi.json"
                            aria-label="Spec URL"
                            className={inputCls}
                          />
                        ) : null}
                        {specSource === 'text' ? (
                          <textarea
                            value={specText}
                            onChange={(e) => setSpecText(e.target.value)}
                            rows={6}
                            placeholder="Paste OpenAPI/Swagger JSON or YAML"
                            aria-label="Spec text"
                            className={codeInputCls}
                          />
                        ) : null}
                      </div>
                    ) : null}
                  </div>

                  {/* Real-browser (Playwright) authenticated/SPA crawling */}
                  <div className={BOX}>
                    <label className="flex items-center gap-2 text-sm font-medium text-text-primary">
                      <input
                        type="checkbox"
                        checked={browserCrawlEnabled}
                        onChange={(e) => setBrowserCrawlEnabled(e.target.checked)}
                        className="rounded border-veil/20"
                      />
                      Real-browser crawl (SPA / authenticated)
                    </label>
                    <p className="mt-1 text-xs leading-relaxed text-text-secondary">
                      Renders each page in headless Chromium instead of fetching raw HTML, so
                      client-side-rendered React/Vue/Angular routes are discovered. Optionally log in
                      with a real browser first (handles JS-rendered/CSRF-heavy login forms), then crawl
                      the already-authenticated session. Slower per-page than the default crawler.
                    </p>
                    {browserCrawlEnabled ? (
                      <div className="mt-3 space-y-3">
                        <label className="flex items-center gap-2 text-sm font-medium text-text-primary">
                          <input
                            type="checkbox"
                            checked={browserAutoLoginEnabled}
                            onChange={(e) => setBrowserAutoLoginEnabled(e.target.checked)}
                            className="rounded border-veil/20"
                          />
                          Log in before crawling
                        </label>
                        {browserAutoLoginEnabled ? (
                          <>
                            <label className="flex items-center gap-2 text-sm font-medium text-text-primary">
                              <input
                                type="checkbox"
                                checked={browserManualSelectorsEnabled}
                                onChange={(e) => setBrowserManualSelectorsEnabled(e.target.checked)}
                                className="rounded border-veil/20"
                              />
                              Advanced: specify login URL and field selectors manually
                            </label>
                            {browserManualSelectorsEnabled ? (
                              <>
                                <div>
                                  <label className="mb-1.5 block text-sm font-medium text-text-primary">Login URL</label>
                                  <input
                                    value={browserLoginUrl}
                                    onChange={(e) => setBrowserLoginUrl(e.target.value)}
                                    placeholder="https://example.com/login"
                                    className={inputCls}
                                  />
                                </div>
                                <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                                  <input
                                    value={browserUsername}
                                    onChange={(e) => setBrowserUsername(e.target.value)}
                                    placeholder="Username / email"
                                    aria-label="Username / email"
                                    className={inputCls}
                                  />
                                  <input
                                    value={browserPassword}
                                    onChange={(e) => setBrowserPassword(e.target.value)}
                                    type="password"
                                    placeholder="Password"
                                    aria-label="Password"
                                    className={inputCls}
                                  />
                                  <input
                                    value={browserUsernameSelector}
                                    onChange={(e) => setBrowserUsernameSelector(e.target.value)}
                                    placeholder="Username field CSS selector"
                                    aria-label="Username field CSS selector"
                                    className={codeInputCls}
                                  />
                                  <input
                                    value={browserPasswordSelector}
                                    onChange={(e) => setBrowserPasswordSelector(e.target.value)}
                                    placeholder="Password field CSS selector"
                                    aria-label="Password field CSS selector"
                                    className={codeInputCls}
                                  />
                                  <input
                                    value={browserSubmitSelector}
                                    onChange={(e) => setBrowserSubmitSelector(e.target.value)}
                                    placeholder="Submit button CSS selector"
                                    aria-label="Submit button CSS selector"
                                    className={`${codeInputCls} md:col-span-2`}
                                  />
                                </div>
                              </>
                            ) : (
                              <>
                                <p className="text-xs leading-relaxed text-text-secondary">
                                  SIORF will crawl the target, automatically find the login page and
                                  its username/password fields, and log in with a real browser - no
                                  URL or field selectors needed. Credentials are encrypted before
                                  storage and used only for this scan.
                                </p>
                                <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                                  <input
                                    value={browserUsername}
                                    onChange={(e) => setBrowserUsername(e.target.value)}
                                    placeholder="Username / email"
                                    aria-label="Username / email"
                                    className={inputCls}
                                  />
                                  <input
                                    value={browserPassword}
                                    onChange={(e) => setBrowserPassword(e.target.value)}
                                    type="password"
                                    placeholder="Password"
                                    aria-label="Password"
                                    className={inputCls}
                                  />
                                </div>
                              </>
                            )}
                          </>
                        ) : null}
                      </div>
                    ) : null}
                  </div>

                  {/* SCA: dependency manifest CVE scan */}
                  <div className={BOX}>
                    <label className="flex items-center gap-2 text-sm font-medium text-text-primary">
                      <input
                        type="checkbox"
                        checked={scaEnabled}
                        onChange={(e) => setScaEnabled(e.target.checked)}
                        className="rounded border-veil/20"
                      />
                      Dependency (SCA) CVE scan
                    </label>
                    <p className="mt-1 text-xs leading-relaxed text-text-secondary">
                      Upload one or more dependency manifests (requirements.txt, package.json,
                      pom.xml, go.mod, etc). Each dependency is checked against the live OSV.dev
                      database; matches are folded into this scan's findings with full CVSS and
                      feed-intel (CVE/KEV) enrichment.
                    </p>
                    {scaEnabled ? (
                      <div className="mt-3 space-y-2">
                        <input
                          type="file"
                          multiple
                          onChange={(e) => setScaManifestFiles(Array.from(e.target.files || []))}
                          aria-label="Dependency manifest files"
                          className="w-full text-sm text-text-secondary file:mr-3 file:rounded-lg file:border file:border-veil/10 file:bg-veil/10 file:px-3 file:py-1.5 file:text-text-primary"
                        />
                        {scaManifestFiles.length ? (
                          <p className="text-xs text-text-secondary">
                            {scaManifestFiles.map((f) => f.name).join(', ')}
                          </p>
                        ) : null}
                      </div>
                    ) : null}
                  </div>

                  {/* Deep active testing */}
                  <Accordion
                    flush
                    title="Continuous active testing & engine tuning"
                    description="Queue depth, SSRF simulation, AI payloads, feed syncs, role-diff headers."
                    badge={<Chip tone={live.continuous_queue_enabled ? 'accent' : 'neutral'}>{live.continuous_queue_enabled ? 'Queue on' : 'Queue off'}</Chip>}
                    open={queueOpen}
                    onToggle={() => setQueueOpen((v) => !v)}
                  >
                    <div className="flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
                      <div>
                        <p className="text-sm font-medium text-text-primary">Continuous active testing</p>
                        <p className="mt-1 text-xs leading-relaxed text-text-secondary">
                          Keep adding same-scope links, forms, JS/API routes, and recon web roots back into the attack queue.
                        </p>
                      </div>
                      <label className="flex shrink-0 items-center gap-2 text-sm font-medium text-text-primary">
                        <input
                          type="checkbox"
                          {...register('continuous_queue_enabled')}
                          className="rounded border-veil/20"
                        />
                        Enable queue
                      </label>
                    </div>

                    <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-2">
                      <Field htmlFor="continuous_queue_max_depth" label="Queue crawl depth" hint="1 to 8 levels beyond the seed pages.">
                        <input
                          id="continuous_queue_max_depth"
                          type="number"
                          min={1}
                          max={8}
                          {...register('continuous_queue_max_depth', { valueAsNumber: true })}
                          className={inputCls}
                        />
                      </Field>
                      <Field htmlFor="continuous_queue_max_new_endpoints" label="Max dynamic endpoints" hint="Cap on endpoints added while scanning (0 to 5000).">
                        <input
                          id="continuous_queue_max_new_endpoints"
                          type="number"
                          min={0}
                          max={5000}
                          {...register('continuous_queue_max_new_endpoints', { valueAsNumber: true })}
                          className={inputCls}
                        />
                      </Field>
                    </div>

                    <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
                      {[
                        ['ssrf_simulation_enabled', 'Safe SSRF simulation', 'Use a loopback canary only; cloud metadata probes stay blocked.'],
                        ['ai_fuzzing_enabled', 'AI-assisted payload generation', 'Supplement SQLi/XSS/ExploitDB testing with LLM-generated payload variants. Requires the AI fuzzing backend configured server-side.'],
                        ['rulepack_auto_sync', 'Sync OWASP/YAML rulepacks', 'Refresh local rule library before the scan when configured.'],
                        ['feed_intel_auto_sync', 'Sync CVE/KEV/OSV feeds', 'Attach local threat intel and known-exploited context to findings.'],
                        ['exploitdb_auto_sync', 'Sync ExploitDB mirror', 'Update local ExploitDB metadata; destructive exploit execution remains blocked.'],
                      ].map(([field, label, help]) => (
                        <label
                          key={field}
                          className={cn(
                            'rounded-lg border p-3 text-sm',
                            field === 'ai_fuzzing_enabled' ? 'border-amber-500/30 bg-amber-500/[0.06]' : 'border-veil/10 bg-veil/5'
                          )}
                        >
                          <span className="flex items-center gap-2 font-medium text-text-primary">
                            <input
                              type="checkbox"
                              {...register(field as keyof ScanForm)}
                              className="rounded border-veil/20"
                            />
                            {label}
                          </span>
                          <span className="mt-1 block text-xs leading-relaxed text-text-secondary">{help}</span>
                        </label>
                      ))}
                    </div>

                    <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-2">
                      <Field htmlFor="low_role_headers" label="Low-role headers JSON">
                        <textarea
                          id="low_role_headers"
                          {...register('low_role_headers')}
                          rows={4}
                          placeholder='{"Authorization":"Bearer low-role-token"}'
                          className={codeInputCls}
                        />
                      </Field>
                      <Field htmlFor="high_role_headers" label="High-role headers JSON">
                        <textarea
                          id="high_role_headers"
                          {...register('high_role_headers')}
                          rows={4}
                          placeholder='{"Authorization":"Bearer high-role-token"}'
                          className={codeInputCls}
                        />
                      </Field>
                    </div>
                    <p className="mt-2 text-xs leading-relaxed text-text-secondary">
                      Add both role header objects to enable IDOR role-diff validation. Leave blank for normal single-session scanning.
                    </p>
                  </Accordion>

                  {/* Passive proxy capture */}
                  <div className={BOX}>
                    <label className="flex items-center gap-2 text-sm font-medium text-text-primary">
                      <input
                        type="checkbox"
                        checked={proxyCaptureEnabled}
                        onChange={(e) => setProxyCaptureEnabled(e.target.checked)}
                        className="rounded border-veil/20"
                      />
                      Include passively captured proxy traffic
                    </label>
                    <p className="mt-1 text-xs leading-relaxed text-text-secondary">
                      If the MITM proxy (Tools → Proxy) has been started and a browser pointed at it, this
                      scan will pull captured requests into discovery, scope-filtered like any other source.
                    </p>
                  </div>
                </div>
              ) : null}
            </div>
          </WizardSection>
        </div>

        {/* Scan summary: sticky aside on desktop, bottom bar on mobile */}
        <aside
          aria-label="Scan summary"
          className={cn(
            'fixed inset-x-0 bottom-0 z-30 border-t border-veil/15 bg-[var(--card)] shadow-[0_-8px_24px_rgb(0_0_0/0.12)]',
            'lg:sticky lg:inset-auto lg:top-2 lg:z-10 lg:rounded-xl lg:border lg:shadow-none'
          )}
        >
          <div className="hidden items-center justify-between border-b border-veil/10 px-4 py-3 lg:flex">
            <h2 className="text-sm font-semibold text-text-primary">Scan summary</h2>
            <Chip tone={validationLabel.tone}>{validationLabel.text}</Chip>
          </div>

          <div className={cn('max-h-[55vh] space-y-4 overflow-y-auto px-4 py-4 lg:max-h-none lg:overflow-visible', summaryOpen ? 'block' : 'hidden lg:block')}>
            <SummaryRow label="Target">
              {normalizedTarget ? (
                <span className="break-all font-code text-xs text-text-primary">{normalizedTarget}</span>
              ) : (
                <span className="text-text-muted">Not set</span>
              )}
              {targetAuthorized === true ? <Chip tone="ok">Authorized</Chip> : null}
              {targetAuthorized === false ? <Chip tone="bad">Not authorized</Chip> : null}
            </SummaryRow>
            <SummaryRow label="Scan type">
              <span className="font-medium text-text-primary">{profileMeta.title}</span>
              {profileMeta.unlimited ? <Chip tone="warn">Unlimited</Chip> : null}
            </SummaryRow>
            <div>
              <p className="mb-1.5 text-[11px] font-semibold uppercase tracking-wide text-text-muted">Estimated scope</p>
              <dl className="grid grid-cols-2 gap-x-3 gap-y-1.5 text-xs">
                <ScopeStat label="Endpoints" value={profileMeta.endpoints} />
                <ScopeStat label="Parameters" value={profileMeta.params} />
                <ScopeStat label="YAML tests" value={profileMeta.yaml} />
                <ScopeStat label="Crawl depth" value={Number.isFinite(live.depth) ? String(live.depth) : 'default'} />
                <ScopeStat label="Rate limit" value={Number.isFinite(live.rate_limit) && live.rate_limit ? `${live.rate_limit} req/s` : 'default'} />
                <ScopeStat label="Path filters" value={`${includeCount} in / ${excludeCount} out`} />
              </dl>
            </div>
            <div>
              <p className="mb-1.5 text-[11px] font-semibold uppercase tracking-wide text-text-muted">
                Enabled engines ({engines.length})
              </p>
              <div className="flex flex-wrap gap-1.5">
                {engines.map((e) => (
                  <Chip key={e}>{e}</Chip>
                ))}
              </div>
            </div>
            {warnings.length ? (
              <div>
                <p className="mb-1.5 text-[11px] font-semibold uppercase tracking-wide text-text-muted">
                  Warnings ({warnings.length})
                </p>
                <ul className="space-y-1.5">
                  {warnings.map((w) => (
                    <li key={w} className="flex items-start gap-2 text-xs leading-relaxed text-text-secondary">
                      <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-500" aria-hidden />
                      {w}
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </div>

          <div className="flex items-center gap-2 border-t border-veil/10 px-4 py-3 lg:flex-col lg:items-stretch lg:gap-2">
            <button
              type="button"
              onClick={() => setSummaryOpen((v) => !v)}
              aria-expanded={summaryOpen}
              className="flex min-w-0 flex-1 items-center gap-2 text-left lg:hidden"
            >
              <span className="min-w-0 flex-1">
                <span className="block truncate text-xs font-medium text-text-primary">
                  {profileMeta.title} · {normalizedTarget || 'No target yet'}
                </span>
                <span className="block text-[11px] text-text-secondary">{validationLabel.text}</span>
              </span>
              <ChevronUp className={cn('h-4 w-4 shrink-0 text-text-muted transition-transform', summaryOpen && 'rotate-180')} aria-hidden />
            </button>
            <div className="flex shrink-0 items-center gap-2 lg:w-full lg:flex-col lg:items-stretch">
              <NeonButton type="submit" isLoading={isSubmitting} disabled={isSubmitting} className="lg:w-full lg:justify-center">
                Create Scan
              </NeonButton>
              <div className="hidden lg:block">
                <NeonButton
                  type="button"
                  variant="ghost"
                  onClick={() => router.back()}
                  disabled={isSubmitting}
                  className="w-full justify-center"
                >
                  Cancel
                </NeonButton>
              </div>
            </div>
          </div>
        </aside>
      </form>
    </div>
  );
}

function SummaryRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <p className="mb-1 text-[11px] font-semibold uppercase tracking-wide text-text-muted">{label}</p>
      <div className="flex flex-wrap items-center gap-2 text-sm">{children}</div>
    </div>
  );
}

function ScopeStat({ label, value }: { label: string; value: string }) {
  return (
    <div className="min-w-0">
      <dt className="text-text-muted">{label}</dt>
      <dd className="truncate font-medium tabular-nums text-text-primary">{value}</dd>
    </div>
  );
}

