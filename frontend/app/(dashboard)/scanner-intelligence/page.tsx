'use client';

import Link from 'next/link';
import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  BrainCircuit,
  Bug,
  Database,
  FileText,
  GitCompare,
  Loader2,
  LockKeyhole,
  Play,
  Plus,
  Radar,
  RefreshCw,
  Route,
  ShieldCheck,
  Sparkles,
  Trash2,
  Zap,
} from 'lucide-react';
import { NeonButton } from '@/components/ui/NeonButton';
import { HolographicBadge } from '@/components/ui/HolographicBadge';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { ConsoleHeader, StatTile, Panel, ListInsights, TabRail, Segmented } from '@/components/console';
import {
  Banner,
  Chip,
  Drawer,
  EmptyState,
  Field,
  MiniStat,
  RelTime,
  RowButton,
  SkeletonRows,
  StatusDot,
  StatusLabel,
  TableShell,
  Trunc,
  absTime,
  relTime,
} from './components/ui';
import { BrowserDastCoverage } from './components/BrowserDastCoverage';
import { ExportActions } from './components/ExportActions';
import { RunDetail } from './components/RunDetail';
import { SarifImport } from './components/SarifImport';
import { VersionMatch } from './components/VersionMatch';
import { continuousLoopApi } from '@/lib/api/continuous-loop';
import { authenticatedDastApi, type AuthenticatedDastProfileCreate } from '@/lib/api/authenticated-dast';
import { exploitIntelApi } from '@/lib/api/exploit-intel';
import { exploitDbApi } from '@/lib/api/exploitdb';
import { feedIntelApi, feedSyncMessage } from '@/lib/api/feed-intel';
import { FeedLookup } from '@/components/features/intelligence/FeedLookup';
import { rulesApi } from '@/lib/api/rules';
import { rulepacksApi, type RulePackTemplate } from '@/lib/api/rulepacks';
import {
  scannerModulesApi,
  type BrowserDastExecutionSummary,
  type ScannerModule,
  type ScannerModuleRun,
} from '@/lib/api/scanner-modules';

function formatTime(value?: number | string | null) {
  if (!value) return 'Never';
  const date = typeof value === 'number' ? new Date(value * 1000) : new Date(value);
  return Number.isNaN(date.getTime()) ? 'Unknown' : date.toLocaleString();
}

function errorMessage(error: unknown) {
  if (!error) return '';
  if (error instanceof Error) return error.message;
  return String(error);
}

function browserDastSummary(run: ScannerModuleRun): BrowserDastExecutionSummary | null {
  if (run.module_id !== 'authenticated-browser-dast') return null;
  const summary = run.results?.execution_summary as BrowserDastExecutionSummary | undefined;
  return summary || null;
}

const PROFILE_FIELDS: Array<[string, string]> = [
  ['name', 'Profile name'],
  ['login_url', 'Login URL'],
  ['username_selector', 'Username selector'],
  ['password_selector', 'Password selector'],
  ['submit_selector', 'Submit selector'],
  ['success_indicator', 'Success indicator'],
  ['username_secret_ref', 'Username secret ref'],
  ['password_secret_ref', 'Password secret ref'],
  ['target_scope', 'Target scope'],
];

function StatusCard({
  title,
  value,
  subtitle,
  icon: Icon,
  tone = 'cyan',
}: {
  title: string;
  value: string | number;
  subtitle?: string;
  icon: any;
  tone?: 'cyan' | 'green' | 'saffron' | 'blue';
}) {
  const mapped = tone === 'cyan' ? 'accent' : tone === 'saffron' ? 'amber' : tone;
  return <StatTile label={title} value={value} hint={subtitle} icon={Icon} tone={mapped as any} />;
}

const TABS = [
  { id: 'profiles', label: 'Login Profiles', icon: LockKeyhole },
  { id: 'intelligence', label: 'Intelligence & Rules', icon: BrainCircuit },
  { id: 'modules', label: 'Scanner Modules', icon: Radar },
  { id: 'loop', label: 'Continuous Loop', icon: Zap },
] as const;

type TabId = (typeof TABS)[number]['id'];

export default function ScannerIntelligencePage() {
  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = useState<TabId>('modules');
  const [rulepackUrls, setRulepackUrls] = useState('');
  const [lastAction, setLastAction] = useState<string | null>(null);
  const [templateFamilyFilter, setTemplateFamilyFilter] = useState('');
  const [openTemplateId, setOpenTemplateId] = useState<string | null>(null);
  const [openRunId, setOpenRunId] = useState<string | null>(null);
  const [selectedPriority, setSelectedPriority] = useState<'P0' | 'P1' | 'P2' | 'all'>('P0');
  const [selectedModuleId, setSelectedModuleId] = useState('api-security');
  const [moduleTarget, setModuleTarget] = useState('https://example.com');
  const [moduleFieldValues, setModuleFieldValues] = useState<Record<string, unknown>>({
    spec_url: 'https://example.com/openapi.json',
    test_rate_limits: false,
  });
  const [roleAProfileId, setRoleAProfileId] = useState('');
  const [roleBProfileId, setRoleBProfileId] = useState('');
  const [roleCProfileId, setRoleCProfileId] = useState('');
  const [profileForm, setProfileForm] = useState<AuthenticatedDastProfileCreate>({
    name: '',
    login_url: '',
    username_selector: 'input[name="username"]',
    password_selector: 'input[type="password"]',
    submit_selector: 'button[type=submit], input[type=submit]',
    success_indicator: '',
    username_secret_ref: '',
    password_secret_ref: '',
    target_scope: '',
    notes: '',
  });
  const [loopTargetInput, setLoopTargetInput] = useState('');
  const [profileDrawerOpen, setProfileDrawerOpen] = useState(false);

  const brainQuery = useQuery({
    queryKey: ['scanner-intelligence', 'ai-brain'],
    queryFn: () => exploitIntelApi.aiBrainStatus(),
    refetchInterval: 30000,
  });

  const exploitIntelQuery = useQuery({
    queryKey: ['scanner-intelligence', 'exploit-intel'],
    queryFn: () => exploitIntelApi.status(),
    refetchInterval: 30000,
  });

  const feedQuery = useQuery({
    queryKey: ['scanner-intelligence', 'feed-intel'],
    queryFn: () => feedIntelApi.status(),
    refetchInterval: 30000,
  });

  const rulesQuery = useQuery({
    queryKey: ['scanner-intelligence', 'rules'],
    queryFn: () => rulesApi.list(false),
  });

  const rulepacksQuery = useQuery({
    queryKey: ['scanner-intelligence', 'rulepacks'],
    queryFn: () => rulepacksApi.status(),
    refetchInterval: 30000,
  });

  const templatesQuery = useQuery({
    queryKey: ['scanner-intelligence', 'rulepack-templates', templateFamilyFilter],
    queryFn: () => rulepacksApi.listTemplates(templateFamilyFilter || undefined),
  });

  const templateContentQuery = useQuery({
    queryKey: ['scanner-intelligence', 'rulepack-template-content', openTemplateId],
    queryFn: () => rulepacksApi.getTemplateContent(openTemplateId as string),
    enabled: Boolean(openTemplateId),
  });

  const scannerModulesQuery = useQuery({
    queryKey: ['scanner-intelligence', 'scanner-modules', selectedPriority],
    queryFn: () => scannerModulesApi.list(selectedPriority === 'all' ? undefined : selectedPriority),
  });

  const scannerRunsQuery = useQuery({
    queryKey: ['scanner-intelligence', 'scanner-module-runs'],
    queryFn: () => scannerModulesApi.listRuns({ limit: 12 }),
    refetchInterval: (query) =>
      query.state.data?.some((run) => run.status === 'running') ? 2000 : 30000,
  });

  const authenticatedDastProfilesQuery = useQuery({
    queryKey: ['scanner-intelligence', 'authenticated-dast-profiles'],
    queryFn: () => authenticatedDastApi.listProfiles(),
  });

  const loopStatusQuery = useQuery({
    queryKey: ['scanner-intelligence', 'continuous-loop'],
    queryFn: () => continuousLoopApi.status(),
    refetchInterval: 10000,
  });

  const trainMutation = useMutation({
    mutationFn: () => exploitIntelApi.trainAiBrain(5000),
    onSuccess: (data) => {
      setLastAction(`ML train: ${data.message || data.status}`);
      queryClient.invalidateQueries({ queryKey: ['scanner-intelligence'] });
      queryClient.invalidateQueries({ queryKey: ['ai-brain-status'] });
    },
  });

  const rebuildMutation = useMutation({
    mutationFn: () => exploitIntelApi.rebuild(),
    onSuccess: (data) => {
      setLastAction(`Exploit intel rebuild: ${data.status} (${data.indexed_entries || 0} indexed)`);
      queryClient.invalidateQueries({ queryKey: ['scanner-intelligence'] });
      queryClient.invalidateQueries({ queryKey: ['exploit-intel-status'] });
    },
  });

  const exploitDbSyncMutation = useMutation({
    mutationFn: () => exploitDbApi.sync(),
    onSuccess: (data) => {
      setLastAction(`ExploitDB sync: ${data.entries_synced || 0} entries, ${data.errors?.length || 0} errors`);
      queryClient.invalidateQueries({ queryKey: ['scanner-intelligence'] });
    },
  });

  const feedSyncMutation = useMutation({
    mutationFn: () => feedIntelApi.sync(50000),
    onSuccess: (data) => {
      setLastAction(feedSyncMessage(data));
      queryClient.invalidateQueries({ queryKey: ['scanner-intelligence', 'feed-intel'] });
    },
  });

  const rulepackSyncMutation = useMutation({
    mutationFn: () =>
      rulepacksApi.sync(
        rulepackUrls
          .split(/\r?\n|,/)
          .map((url) => url.trim())
          .filter(Boolean)
      ),
    onSuccess: (data) => {
      setLastAction(`Rulepack sync: ${data.templates || 0} active templates`);
      queryClient.invalidateQueries({ queryKey: ['scanner-intelligence', 'rulepacks'] });
    },
  });

  const loopToggleMutation = useMutation({
    mutationFn: (enabled: boolean) => continuousLoopApi.setEnabled(enabled),
    onSuccess: (data) => {
      setLastAction(`Continuous loop ${data.enabled ? 'enabled' : 'disabled'}`);
      queryClient.setQueryData(['scanner-intelligence', 'continuous-loop'], data);
    },
  });

  const loopAddTargetMutation = useMutation({
    mutationFn: (target: string) => continuousLoopApi.addTarget(target),
    onSuccess: (data) => {
      setLoopTargetInput('');
      setLastAction(`Added ${data.targets.length} target(s) to continuous loop`);
      queryClient.setQueryData(['scanner-intelligence', 'continuous-loop'], data);
    },
  });

  const loopRemoveTargetMutation = useMutation({
    mutationFn: (target: string) => continuousLoopApi.removeTarget(target),
    onSuccess: (data) => {
      setLastAction('Removed target from continuous loop');
      queryClient.setQueryData(['scanner-intelligence', 'continuous-loop'], data);
    },
  });

  const loopScanNowMutation = useMutation({
    mutationFn: (target: string) => continuousLoopApi.scanNow(target),
    onSuccess: (_data, target) => {
      setLastAction(`Triggered immediate scan for ${target}`);
      queryClient.invalidateQueries({ queryKey: ['scanner-intelligence', 'continuous-loop'] });
    },
  });

  const startScannerModuleMutation = useMutation({
    mutationFn: () => {
      return scannerModulesApi.startRun({
        module_id: selectedModuleId,
        target: moduleTarget,
        config: moduleFieldValues,
      });
    },
    onSuccess: (data) => {
      setLastAction(`Scanner module started: ${data.run_id}`);
      queryClient.invalidateQueries({ queryKey: ['scanner-intelligence', 'scanner-module-runs'] });
    },
  });

  const createProfileMutation = useMutation({
    mutationFn: (payload: AuthenticatedDastProfileCreate) => authenticatedDastApi.createProfile(payload),
    onSuccess: (profile) => {
      setLastAction(`Saved login profile: ${profile.name}`);
      setProfileForm((prev) => ({ ...prev, name: '', login_url: '', username_secret_ref: '', password_secret_ref: '', notes: '' }));
      queryClient.invalidateQueries({ queryKey: ['scanner-intelligence', 'authenticated-dast-profiles'] });
    },
  });

  const deleteProfileMutation = useMutation({
    mutationFn: (profileId: string) => authenticatedDastApi.deleteProfile(profileId),
    onSuccess: () => {
      setLastAction('Deleted login profile');
      queryClient.invalidateQueries({ queryKey: ['scanner-intelligence', 'authenticated-dast-profiles'] });
    },
  });

  // Presentation only: close the "add profile" drawer once the save succeeds.
  useEffect(() => {
    if (createProfileMutation.isSuccess) setProfileDrawerOpen(false);
  }, [createProfileMutation.isSuccess]);

  const brain = brainQuery.data;
  const feed = feedQuery.data;
  const rules = rulesQuery.data || [];
  const activeRules = rules.filter((rule) => rule.active).length;
  const rulepacks = rulepacksQuery.data;
  const templates = templatesQuery.data?.templates || [];
  const openTemplate = templates.find((template) => template.id === openTemplateId) as RulePackTemplate | undefined;
  const scannerModules = scannerModulesQuery.data || [];
  const selectedModule =
    scannerModules.find((module) => module.module_id === selectedModuleId) ||
    scannerModulesQuery.data?.find((module) => module.module_id === selectedModuleId);
  const loop = loopStatusQuery.data;
  const currentError =
    errorMessage(brainQuery.error) ||
    errorMessage(exploitIntelQuery.error) ||
    errorMessage(feedQuery.error) ||
    errorMessage(rulesQuery.error) ||
    errorMessage(rulepacksQuery.error) ||
    errorMessage(templatesQuery.error) ||
    errorMessage(scannerModulesQuery.error) ||
    errorMessage(scannerRunsQuery.error) ||
    errorMessage(authenticatedDastProfilesQuery.error) ||
    errorMessage(loopStatusQuery.error) ||
    errorMessage(trainMutation.error) ||
    errorMessage(rebuildMutation.error) ||
    errorMessage(exploitDbSyncMutation.error) ||
    errorMessage(feedSyncMutation.error) ||
    errorMessage(rulepackSyncMutation.error) ||
    errorMessage(loopToggleMutation.error) ||
    errorMessage(loopAddTargetMutation.error) ||
    errorMessage(loopRemoveTargetMutation.error) ||
    errorMessage(loopScanNowMutation.error) ||
    errorMessage(startScannerModuleMutation.error) ||
    errorMessage(createProfileMutation.error) ||
    errorMessage(deleteProfileMutation.error);

  function selectModule(module: ScannerModule) {
    setSelectedModuleId(module.module_id);
    const defaults: Record<string, unknown> = {};
    for (const field of module.input_schema.fields || []) {
      if (field.default !== undefined) defaults[field.name] = field.default;
    }
    if (module.module_id.includes('api')) {
      defaults.spec_url = 'https://example.com/openapi.json';
    }
    setModuleFieldValues(defaults);
  }

  function setModuleFieldValue(name: string, value: unknown) {
    setModuleFieldValues((prev) => ({ ...prev, [name]: value }));
  }

  function clearModuleFieldValue(name: string) {
    setModuleFieldValues((prev) => {
      const next = { ...prev };
      delete next[name];
      return next;
    });
  }

  function updateProfileField(name: keyof AuthenticatedDastProfileCreate, value: string) {
    setProfileForm((prev) => ({ ...prev, [name]: value }));
  }

  function saveProfile() {
    const payload = Object.fromEntries(
      Object.entries(profileForm).filter(([, value]) => typeof value !== 'string' || value.trim() !== '')
    ) as AuthenticatedDastProfileCreate;
    createProfileMutation.mutate(payload);
  }

  function applyProfileToModule(profileId: string) {
    const profile = (authenticatedDastProfilesQuery.data || []).find((item) => item.id === profileId);
    if (!profile) return;
    setSelectedModuleId('authenticated-browser-dast');
    setModuleTarget(profile.target_scope || moduleTarget);
    setModuleFieldValues((prev) => ({
      ...prev,
      login_profile_id: profile.id,
      login_url: profile.login_url,
      username_selector: profile.username_selector,
      password_selector: profile.password_selector,
      submit_selector: profile.submit_selector,
      success_indicator: profile.success_indicator,
      username_secret_ref: profile.username_secret_ref,
      password_secret_ref: profile.password_secret_ref,
      max_depth: prev.max_depth || 2,
      max_endpoints_tested: prev.max_endpoints_tested || 15,
    }));
    setLastAction(`Loaded profile into Authenticated Browser DAST: ${profile.name}`);
  }

  function applyRoleDiffProfiles() {
    const profiles = authenticatedDastProfilesQuery.data || [];
    const roleA = profiles.find((item) => item.id === roleAProfileId);
    const roleB = profiles.find((item) => item.id === roleBProfileId);
    const roleC = profiles.find((item) => item.id === roleCProfileId);
    if (!roleA || !roleB) return;
    setSelectedModuleId('authenticated-browser-dast');
    setModuleTarget(roleA.target_scope || roleB.target_scope || moduleTarget);
    setModuleFieldValues((prev) => ({
      ...prev,
      role_a_profile_id: roleA.id,
      role_a_name: roleA.name,
      role_b_profile_id: roleB.id,
      role_b_name: roleB.name,
      role_c_profile_id: roleC?.id,
      role_c_name: roleC?.name,
      role_diff_enabled: true,
      role_diff_evidence: true,
      role_diff_max_endpoints: prev.role_diff_max_endpoints || 20,
      login_profile_id: roleA.id,
      login_url: roleA.login_url,
      username_selector: roleA.username_selector,
      password_selector: roleA.password_selector,
      submit_selector: roleA.submit_selector,
      success_indicator: roleA.success_indicator,
      username_secret_ref: roleA.username_secret_ref,
      password_secret_ref: roleA.password_secret_ref,
      max_depth: prev.max_depth || 2,
      max_endpoints_tested: prev.max_endpoints_tested || 15,
    }));
    setLastAction(`Loaded role diff profiles: ${[roleA.name, roleB.name, roleC?.name].filter(Boolean).join(' vs ')}`);
  }


  const profiles = authenticatedDastProfilesQuery.data || [];
  const runs = scannerRunsQuery.data || [];
  const browserRuns = runs
    .map((run) => ({ run, summary: browserDastSummary(run) }))
    .filter((item): item is { run: ScannerModuleRun; summary: BrowserDastExecutionSummary } => Boolean(item.summary));
  const runnableCount = scannerModules.filter((module) => module.maturity === 'live-safe').length;
  const railTabs = [
    { id: 'profiles', label: 'Login Profiles', badge: profiles.length },
    { id: 'intelligence', label: 'Intelligence & Rules', badge: templatesQuery.data?.count ?? templates.length },
    { id: 'modules', label: 'Scanner Modules', badge: scannerModules.length },
    { id: 'loop', label: 'Continuous Loop', badge: loop?.targets.length ?? 0 },
  ];

  function openProfileDrawer() {
    createProfileMutation.reset();
    setProfileDrawerOpen(true);
  }

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Intelligence', 'Scanner']}
        title="Scanner Intelligence"
        icon={BrainCircuit}
        subtitle="One place for the local ML brain, rule library, CVE/KEV feeds, ExploitDB mirror, and safe validation gates used by deep scans."
        pills={
          <>
            <HolographicBadge label="Air-gapped local" variant="custom" color="#34d399" />
            <HolographicBadge label="Safe validation only" variant="custom" color="#2dd4bf" />
            <HolographicBadge label="No destructive auto-run" variant="custom" color="#f7b540" />
          </>
        }
      />
      <ListInsights rows={templates} label="scanner intelligence" />

      <div className="console-kpi-grid">
        <StatusCard
          title="ML brain status"
          value={brainQuery.isLoading ? '...' : brain?.status || 'unknown'}
          subtitle={`Mode: ${brain?.mode || 'airgapped-local'}`}
          icon={BrainCircuit}
          tone="green"
        />
        <StatusCard
          title="Training samples"
          value={(brain?.training_samples_available || 0).toLocaleString()}
          subtitle={`Minimum: ${(brain?.min_training_samples || 0).toLocaleString()}`}
          icon={Sparkles}
          tone="cyan"
        />
        <StatusCard
          title="Feed records"
          value={(feed?.record_count || 0).toLocaleString()}
          subtitle={`Generated: ${relTime(feed?.generated_at)}`}
          icon={Database}
          tone="saffron"
        />
        <StatusCard
          title="YAML templates"
          value={(rulepacks?.active_templates || 0).toLocaleString()}
          subtitle={`Rule DB: ${activeRules}/${rules.length} active`}
          icon={FileText}
          tone="blue"
        />
      </div>

      {currentError ? (
        <Banner tone="error">{currentError}</Banner>
      ) : lastAction ? (
        <Banner tone="success" onDismiss={() => setLastAction(null)}>
          {lastAction}
        </Banner>
      ) : null}

      <style>{`.cc-rail-tab-on:hover{color:var(--bg)} .console-panel-head{flex-wrap:wrap;row-gap:10px} .console-panel-title-wrap{flex:1 1 240px;min-width:0} .console-panel-aside{flex-wrap:wrap} .console-stack input:not([type='checkbox']):not([type='radio']):not([type='file']), .console-stack select, .console-stack textarea{padding:8px 12px}`}</style>
      <TabRail tabs={railTabs} active={activeTab} onChange={(id) => setActiveTab(id as TabId)} ariaLabel="Scanner intelligence sections" />

      {activeTab === 'profiles' && (
        <Panel
          title="Authenticated DAST Login Profiles"
          icon={LockKeyhole}
          subtitle="Store browser login selectors with secret references, export replay bundles, and reuse profiles in the live browser DAST runner."
          aside={
            <>
              <Chip tone="info">Secrets by reference</Chip>
              <NeonButton size="sm" onClick={openProfileDrawer}>
                <Plus className="mr-1.5 h-4 w-4" />
                Add profile
              </NeonButton>
            </>
          }
        >
          {authenticatedDastProfilesQuery.isLoading ? (
            <SkeletonRows />
          ) : authenticatedDastProfilesQuery.error ? (
            <EmptyState icon={AlertTriangle} title="Could not load login profiles" hint={errorMessage(authenticatedDastProfilesQuery.error)} />
          ) : profiles.length === 0 ? (
            <EmptyState
              icon={LockKeyhole}
              title="No saved login profiles yet."
              hint="Add a profile to let the browser DAST runner authenticate with secrets that stay in your vault."
              action={
                <NeonButton size="sm" variant="secondary" onClick={openProfileDrawer}>
                  <Plus className="mr-1.5 h-4 w-4" />
                  Add profile
                </NeonButton>
              }
            />
          ) : (
            <TableShell minWidth={760} maxHeight={560}>
              <thead>
                <tr>
                  <th>Profile</th>
                  <th>Login URL</th>
                  <th>Scope</th>
                  <th>Updated</th>
                  <th>Replay</th>
                  <th className="num">Actions</th>
                </tr>
              </thead>
              <tbody>
                {profiles.map((profile) => (
                  <tr key={profile.id}>
                    <td className="max-w-[240px]">
                      <Trunc text={profile.name} className="font-medium text-text-primary" />
                      <span className="font-code text-[11px] text-text-muted">{profile.id.slice(0, 8)}</span>
                    </td>
                    <td className="max-w-[280px]">
                      <Trunc text={profile.login_url} className="text-text-secondary" />
                    </td>
                    <td className="max-w-[200px]">
                      <Trunc text={profile.target_scope} className="text-text-muted" />
                    </td>
                    <td>
                      <RelTime value={profile.updated_at || profile.created_at} />
                    </td>
                    <td>
                      <a className="text-accent hover:underline" href={authenticatedDastApi.profileReplayUrl(profile.id)}>
                        JSON
                      </a>
                    </td>
                    <td>
                      <div className="flex justify-end gap-2">
                        <RowButton tone="accent" onClick={() => applyProfileToModule(profile.id)}>
                          Use
                        </RowButton>
                        <RowButton
                          tone="danger"
                          onClick={() => deleteProfileMutation.mutate(profile.id)}
                          disabled={deleteProfileMutation.isPending}
                          ariaLabel={`Delete profile ${profile.name}`}
                          title="Delete profile"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </RowButton>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </TableShell>
          )}
        </Panel>
      )}

      {activeTab === 'intelligence' && (
        <>
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            <Panel
              title="ML Model + Digital Worker"
              icon={BrainCircuit}
              subtitle="Local model prioritizes exploit candidates, payload families, scan tests, and safe proof replay plans."
            >
              <div className="space-y-4">
                <NeonButton size="sm" variant="secondary" onClick={() => trainMutation.mutate()} isLoading={trainMutation.isPending}>
                  <BrainCircuit className="mr-1.5 h-4 w-4" />
                  Train Local Brain
                </NeonButton>
                <div className="flex flex-wrap gap-1.5">
                  {(brain?.capabilities || []).slice(0, 8).map((item) => (
                    <Chip key={item} title={item} className="max-w-[240px]">
                      <span className="truncate">{item}</span>
                    </Chip>
                  ))}
                  {brainQuery.isLoading ? <LoadingSpinner size="sm" /> : null}
                  {!brainQuery.isLoading && !(brain?.capabilities || []).length ? <p className="text-xs text-text-muted">No capabilities reported.</p> : null}
                </div>
                <div className="rounded-lg border border-veil/10 bg-veil/[0.03] px-3 py-2 text-xs text-text-secondary">
                  <span className="text-text-muted">Active model: </span>
                  <span title={brain?.active_model_path || ''} className="block truncate font-code text-text-primary">
                    {brain?.active_model_path || 'not trained yet'}
                  </span>
                </div>
              </div>
            </Panel>

            <Panel
              title="ExploitDB Intelligence"
              icon={Bug}
              subtitle="Rebuilds the local index used for CVE/ExploitDB correlation and safe guided probes."
            >
              <div className="mb-3 flex flex-wrap gap-2">
                <NeonButton size="sm" variant="secondary" onClick={() => exploitDbSyncMutation.mutate()} isLoading={exploitDbSyncMutation.isPending}>
                  <RefreshCw className="mr-1.5 h-4 w-4" />
                  Sync EDB
                </NeonButton>
                <NeonButton size="sm" variant="ghost" onClick={() => rebuildMutation.mutate()} isLoading={rebuildMutation.isPending}>
                  Rebuild Index
                </NeonButton>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <MiniStat
                  label="Indexed entries"
                  tone="accent"
                  value={(exploitIntelQuery.data?.indexed_entries || brain?.indexed_entries || 0).toLocaleString()}
                />
                <div className="min-w-0 rounded-lg border border-veil/10 bg-veil/[0.03] px-3 py-2.5">
                  <p className="text-[11px] uppercase tracking-wide text-text-muted">Latest run</p>
                  <p className="mt-1.5">
                    <StatusLabel tone={exploitIntelQuery.data?.latest_run?.status === 'completed' ? 'success' : exploitIntelQuery.data?.latest_run?.status ? 'warn' : 'neutral'}>
                      {exploitIntelQuery.data?.latest_run?.status || 'none'}
                    </StatusLabel>
                  </p>
                  <p className="text-[11px] text-text-muted" title={absTime(exploitIntelQuery.data?.latest_run?.finished_at)}>
                    {relTime(exploitIntelQuery.data?.latest_run?.finished_at)}
                  </p>
                </div>
              </div>
            </Panel>

            <Panel
              title="CVE / KEV / OSV Feeds"
              icon={Database}
              subtitle="Local feed store enriches findings with severity context, known-exploited tags, and advisory references."
            >
              <div className="mb-3">
                <NeonButton size="sm" variant="secondary" onClick={() => feedSyncMutation.mutate()} isLoading={feedSyncMutation.isPending}>
                  <Database className="mr-1.5 h-4 w-4" />
                  Sync Feeds
                </NeonButton>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div className="rounded-lg border border-veil/10 bg-veil/[0.03] px-3 py-2.5">
                  <p className="text-[11px] uppercase tracking-wide text-text-muted">Enabled</p>
                  <p className="mt-1.5">
                    <StatusLabel tone={feed?.enabled ? 'success' : 'neutral'}>{String(feed?.enabled ?? false)}</StatusLabel>
                  </p>
                </div>
                <div className="rounded-lg border border-veil/10 bg-veil/[0.03] px-3 py-2.5">
                  <p className="text-[11px] uppercase tracking-wide text-text-muted">Auto sync</p>
                  <p className="mt-1.5">
                    <StatusLabel tone={feed?.auto_sync ? 'success' : 'warn'}>{String(feed?.auto_sync ?? false)}</StatusLabel>
                  </p>
                </div>
              </div>
              <p className="mt-3 truncate text-xs text-text-muted" title={feed?.normalized_path || ''}>
                {feed?.normalized_path || 'No normalized feed file yet'}
              </p>
              <FeedLookup />
              <VersionMatch />
            </Panel>
          </div>

          <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,1.6fr)_minmax(320px,1fr)]">
            <Panel
              title="Rules + Safe Gates"
              icon={ShieldCheck}
              subtitle="Rulepacks, scanner rules, and safety gates decide what gets tested and what remains blocked."
              aside={
                <>
                  <Link href="/rules">
                    <NeonButton size="sm" variant="secondary">
                      <ShieldCheck className="mr-1.5 h-4 w-4" />
                      Manage Rules
                    </NeonButton>
                  </Link>
                  <Link href="/scans/new?profile=owasp-full">
                    <NeonButton size="sm" variant="ghost">
                      <Route className="mr-1.5 h-4 w-4" />
                      New Full Scan
                    </NeonButton>
                  </Link>
                </>
              }
            >
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <p className="text-sm font-medium text-text-primary">Browse Templates</p>
                <input
                  value={templateFamilyFilter}
                  onChange={(event) => setTemplateFamilyFilter(event.target.value)}
                  placeholder="Filter by family, e.g. cve-verification"
                  aria-label="Filter templates by family"
                  className="w-full font-code text-xs sm:w-64"
                />
              </div>
              {templatesQuery.isLoading ? (
                <SkeletonRows rows={5} />
              ) : templatesQuery.error ? (
                <EmptyState icon={AlertTriangle} title="Could not load templates" hint={errorMessage(templatesQuery.error)} />
              ) : templates.length === 0 ? (
                <EmptyState icon={FileText} title="No templates discovered for this filter." hint="Sync a rulepack or clear the family filter." />
              ) : (
                <TableShell minWidth={560} maxHeight={420}>
                  <thead>
                    <tr>
                      <th>Template</th>
                      <th>Family</th>
                      <th>Priority</th>
                      <th>Path</th>
                    </tr>
                  </thead>
                  <tbody>
                    {templates.map((template) => (
                      <tr key={template.id} className="cursor-pointer" onClick={() => setOpenTemplateId(template.id)}>
                        <td className="max-w-[280px]">
                          <button
                            type="button"
                            onClick={(event) => {
                              event.stopPropagation();
                              setOpenTemplateId(template.id);
                            }}
                            title={template.name || template.test_id || 'Untitled template'}
                            className="block max-w-full truncate text-left font-medium text-text-primary hover:text-accent"
                          >
                            {template.name || template.test_id || 'Untitled template'}
                          </button>
                          {template.description ? <Trunc text={template.description} className="text-xs text-text-muted" /> : null}
                        </td>
                        <td>{template.family ? <Chip tone="info">{template.family}</Chip> : <span className="text-text-muted">{'—'}</span>}</td>
                        <td>
                          {template.priority ? (
                            <Chip tone={template.priority === 'P0' ? 'error' : template.priority === 'P1' ? 'warn' : 'neutral'}>{template.priority}</Chip>
                          ) : (
                            <span className="text-text-muted">{'—'}</span>
                          )}
                        </td>
                        <td className="max-w-[200px]">
                          <Trunc text={template.path} mono className="text-text-muted" />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </TableShell>
              )}
              <p className="mt-2 text-xs text-text-muted">{templatesQuery.data?.count || 0} template(s) discovered (built-in + synced).</p>
            </Panel>

            <div className="space-y-4">
              <Panel
                title="YAML Rulepacks"
                icon={FileText}
                subtitle={`${rulepacks?.enabled ? 'Sync enabled' : 'Sync disabled by default'} · ${rulepacks?.active_templates || 0} active templates`}
                aside={
                  <NeonButton size="sm" variant="secondary" onClick={() => rulepackSyncMutation.mutate()} isLoading={rulepackSyncMutation.isPending}>
                    <RefreshCw className="mr-1.5 h-4 w-4" />
                    Sync Rulepacks
                  </NeonButton>
                }
              >
                <textarea
                  value={rulepackUrls}
                  onChange={(event) => setRulepackUrls(event.target.value)}
                  rows={3}
                  placeholder="Optional git URLs, one per line. Leave blank to use env-configured rulepacks."
                  aria-label="Rulepack git URLs"
                  className="w-full font-code text-xs"
                />
                <p className="mt-2 truncate text-xs text-text-muted" title={rulepacks?.active_dir || ''}>
                  Active dir: {rulepacks?.active_dir || 'not loaded'}
                </p>
              </Panel>

              <Panel title="Safety gates" icon={LockKeyhole} subtitle="Enforced on every scanner run">
                <ul className="space-y-2">
                  {(brain?.safety_gates || ['Authorization required', 'Safe validation only', 'Public exploit execution blocked']).map((gate) => (
                    <li key={gate} className="flex items-center gap-2.5 rounded-lg border border-veil/10 bg-veil/[0.03] px-3 py-2 text-sm text-text-secondary">
                      <LockKeyhole className="h-4 w-4 shrink-0 text-warning" aria-hidden />
                      <span className="min-w-0 truncate" title={gate}>
                        {gate}
                      </span>
                    </li>
                  ))}
                </ul>
              </Panel>
            </div>
          </div>
        </>
      )}

      {activeTab === 'modules' && (
        <>
          <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,1.35fr)_minmax(340px,0.65fr)] xl:items-start">
            <Panel
              title="Advanced Scanner Modules"
              icon={Radar}
              subtitle="P0/P1/P2 scanners share one DB-backed run workflow, live-safe evidence collection, SARIF export, and connector gates."
            >
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <Segmented
                  size="sm"
                  value={selectedPriority}
                  onChange={setSelectedPriority}
                  options={(['P0', 'P1', 'P2', 'all'] as const).map((priority) => ({ id: priority, label: priority.toUpperCase() }))}
                />
                <Chip tone="neutral">{runnableCount}/{scannerModules.length} runnable</Chip>
              </div>
              {scannerModulesQuery.isLoading ? (
                <SkeletonRows rows={6} />
              ) : scannerModulesQuery.error ? (
                <EmptyState icon={AlertTriangle} title="Could not load scanner modules" hint={errorMessage(scannerModulesQuery.error)} />
              ) : scannerModules.length === 0 ? (
                <EmptyState icon={Radar} title="No scanner modules in this tier" hint="Pick another priority tier to see the catalog." />
              ) : (
                <ul className="max-h-[640px] space-y-2 overflow-y-auto pr-1">
                  {scannerModules.map((module) => {
                    const selected = selectedModuleId === module.module_id;
                    return (
                      <li key={module.module_id}>
                        <button
                          type="button"
                          onClick={() => selectModule(module)}
                          aria-pressed={selected}
                          className={`flex w-full flex-col gap-2 rounded-lg border px-3.5 py-3 text-left transition ${
                            selected ? 'border-accent/60 bg-accent/[0.06]' : 'border-veil/10 bg-veil/[0.02] hover:border-veil/25'
                          }`}
                        >
                          <span className="flex flex-wrap items-center gap-2">
                            <span className="text-sm font-semibold text-text-primary">{module.name}</span>
                            <Chip tone={module.priority === 'P0' ? 'error' : module.priority === 'P1' ? 'warn' : 'info'}>{module.priority}</Chip>
                            <Chip tone={module.maturity === 'live-safe' ? 'success' : 'warn'}>{module.maturity === 'live-safe' ? 'runnable' : 'locked'}</Chip>
                            <span className="ml-auto truncate text-xs text-text-muted">{module.category}</span>
                          </span>
                          <span className="line-clamp-2 text-xs text-text-secondary" title={module.description}>
                            {module.description}
                          </span>
                          <span className="flex flex-wrap gap-1.5">
                            {module.capabilities.slice(0, 3).map((capability) => (
                              <Chip key={capability} className="max-w-[220px]" title={capability}>
                                <span className="truncate">{capability}</span>
                              </Chip>
                            ))}
                          </span>
                        </button>
                      </li>
                    );
                  })}
                </ul>
              )}
            </Panel>

            <div className="xl:sticky xl:top-4">
            <Panel
              title={selectedModule?.name || 'Select a scanner'}
              icon={Play}
              subtitle={selectedModule?.risk_level || 'No module selected'}
              aside={selectedModule ? <Chip tone={selectedModule.maturity === 'live-safe' ? 'success' : 'warn'}>{selectedModule.maturity}</Chip> : null}
            >
              <div className="space-y-4">
                <Field label="Target">
                  <input value={moduleTarget} onChange={(event) => setModuleTarget(event.target.value)} className="w-full" />
                </Field>
                {selectedModule ? (
                  <div className="space-y-3">
                    {selectedModule.module_id === 'authenticated-browser-dast' ? (
                      <div className="rounded-lg border border-accent/20 bg-accent/[0.04] p-3">
                        <div className="flex items-center gap-2">
                          <GitCompare className="h-4 w-4 text-accent" aria-hidden />
                          <p className="text-sm font-medium text-text-primary">Role A/B Session Manager</p>
                        </div>
                        <div className="mt-3 grid grid-cols-1 gap-2">
                          <select value={roleAProfileId} onChange={(event) => setRoleAProfileId(event.target.value)} className="w-full">
                            <option value="">Role A low-privilege profile</option>
                            {profiles.map((profile) => (
                              <option key={`role-a-${profile.id}`} value={profile.id}>
                                {profile.name}
                              </option>
                            ))}
                          </select>
                          <select value={roleBProfileId} onChange={(event) => setRoleBProfileId(event.target.value)} className="w-full">
                            <option value="">Role B high-privilege profile</option>
                            {profiles.map((profile) => (
                              <option key={`role-b-${profile.id}`} value={profile.id}>
                                {profile.name}
                              </option>
                            ))}
                          </select>
                          <select value={roleCProfileId} onChange={(event) => setRoleCProfileId(event.target.value)} className="w-full">
                            <option value="">Role C admin profile</option>
                            {profiles.map((profile) => (
                              <option key={`role-c-${profile.id}`} value={profile.id}>
                                {profile.name}
                              </option>
                            ))}
                          </select>
                          <button
                            type="button"
                            onClick={applyRoleDiffProfiles}
                            disabled={!roleAProfileId || !roleBProfileId || roleAProfileId === roleBProfileId}
                            className="h-9 rounded-lg border border-accent/30 px-3 text-sm text-accent transition hover:bg-accent/10 disabled:cursor-not-allowed disabled:opacity-50"
                          >
                            Apply Role Diff Config
                          </button>
                        </div>
                      </div>
                    ) : null}
                    {(selectedModule.input_schema.fields || [])
                      .filter((field) => field.name !== 'target_url' && field.name !== 'target_host')
                      .map((field) => {
                        const rawValue = moduleFieldValues[field.name];
                        if (field.type === 'boolean') {
                          const checked = rawValue !== undefined ? Boolean(rawValue) : Boolean(field.default);
                          return (
                            <label key={field.name} className="flex items-center gap-2 text-xs text-text-secondary">
                              <input type="checkbox" checked={checked} onChange={(event) => setModuleFieldValue(field.name, event.target.checked)} className="h-4 w-4" />
                              <span>
                                {field.name}
                                {field.required ? <span className="text-error"> *</span> : null}
                              </span>
                            </label>
                          );
                        }
                        const stringValue = rawValue !== undefined ? String(rawValue) : field.default !== undefined ? String(field.default) : '';
                        return (
                          <div key={field.name}>
                            <label className="block text-xs text-text-secondary">
                              {field.name}
                              {field.required ? <span className="text-error"> *</span> : null}
                              <span className="ml-1 text-text-muted">({field.type})</span>
                            </label>
                            <input
                              type={field.type === 'number' ? 'number' : field.type === 'url' ? 'url' : 'text'}
                              value={stringValue}
                              placeholder={field.required ? 'required' : 'optional'}
                              onChange={(event) => {
                                const raw = event.target.value;
                                if (!raw) {
                                  clearModuleFieldValue(field.name);
                                  return;
                                }
                                setModuleFieldValue(field.name, field.type === 'number' ? Number(raw) : raw);
                              }}
                              className="mt-1 w-full"
                            />
                          </div>
                        );
                      })}
                    {(selectedModule.input_schema.fields || []).length === 0 ? (
                      <p className="text-xs text-text-muted">This module has no additional config fields.</p>
                    ) : null}
                  </div>
                ) : (
                  <p className="text-xs text-text-muted">Select a scanner module to configure it.</p>
                )}
                <div className="flex flex-wrap gap-2">
                  <NeonButton
                    onClick={() => startScannerModuleMutation.mutate()}
                    isLoading={startScannerModuleMutation.isPending}
                    disabled={selectedModule?.maturity !== 'live-safe'}
                  >
                    <Play className="mr-2 h-4 w-4" />
                    Start Module Run
                  </NeonButton>
                  <Link href="/scans/new?profile=owasp-full">
                    <NeonButton variant="ghost">Open Full Scan</NeonButton>
                  </Link>
                </div>
                {selectedModule ? (
                  <ol className="space-y-1.5 border-t border-veil/10 pt-3 text-xs text-text-secondary">
                    {selectedModule.workflow.slice(0, 5).map((step, index) => (
                      <li key={step} className="flex items-start gap-2">
                        <span className="flex h-4 w-4 shrink-0 items-center justify-center rounded bg-veil/10 font-code text-[10px] text-text-secondary">{index + 1}</span>
                        <span className="min-w-0 break-words">{step}</span>
                      </li>
                    ))}
                  </ol>
                ) : null}
              </div>
            </Panel>
            </div>
          </div>

          <Panel title="Recent runs" icon={Zap} subtitle="Latest module runs; refreshes automatically while a run is in progress." aside={<Chip>{runs.length} shown</Chip>}>
            {scannerRunsQuery.isLoading ? (
              <SkeletonRows />
            ) : scannerRunsQuery.error ? (
              <EmptyState icon={AlertTriangle} title="Could not load runs" hint={errorMessage(scannerRunsQuery.error)} />
            ) : runs.length === 0 ? (
              <EmptyState icon={Zap} title="No scanner module runs yet." hint="Pick a runnable module, set a target, and start a run." />
            ) : (
              <TableShell minWidth={800} maxHeight={420}>
                <thead>
                  <tr>
                    <th>Run</th>
                    <th>Module</th>
                    <th>Target</th>
                    <th>Status</th>
                    <th className="num">Findings</th>
                    <th>Stage</th>
                    <th>Started</th>
                    <th>Export</th>
                    <th aria-label="Open" />
                  </tr>
                </thead>
                <tbody>
                  {runs.map((run) => (
                    <tr key={run.run_id}>
                      <td className="font-code text-xs text-text-muted" title={run.run_id}>
                        {run.run_id.slice(0, 8)}
                      </td>
                      <td className="max-w-[200px]">
                        <Trunc text={run.module_id} className="text-text-primary" />
                      </td>
                      <td className="max-w-[240px]">
                        <Trunc text={run.target} className="text-text-secondary" />
                      </td>
                      <td>
                        <StatusLabel tone={run.status === 'completed' ? 'success' : run.status === 'failed' ? 'error' : 'warn'}>{run.status}</StatusLabel>
                      </td>
                      <td className="num text-text-secondary">{run.statistics?.finding_count ?? '-'}</td>
                      <td className="max-w-[160px]">
                        <Trunc text={run.progress?.stage} className="text-text-muted" />
                      </td>
                      <td>
                        <RelTime value={run.created_at} />
                      </td>
                      <td>
                        {run.status === 'completed' ? (
                          <div className="flex flex-wrap gap-3">
                            <a className="text-accent hover:underline" href={scannerModulesApi.sarifExportUrl(run.run_id)}>
                              SARIF
                            </a>
                            <ExportActions runId={run.run_id} />
                            {run.module_id === 'authenticated-browser-dast' ? (
                              <a className="text-accent hover:underline" href={authenticatedDastApi.runReplayUrl(run.run_id)}>
                                Replay
                              </a>
                            ) : null}
                          </div>
                        ) : (
                          <span className="text-text-muted">{run.status === 'failed' ? '-' : 'Pending'}</span>
                        )}
                      </td>
                      <td className="num">
                        <RowButton tone="accent" onClick={() => setOpenRunId(run.run_id)} ariaLabel={`Open run ${run.run_id}`}>
                          Details
                        </RowButton>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </TableShell>
            )}
          </Panel>

          <SarifImport onImported={setOpenRunId} />

          <RunDetail runId={openRunId} onClose={() => setOpenRunId(null)} />

          {browserRuns.length > 0 ? (
            <Panel
              title="Authenticated Browser DAST Coverage"
              icon={GitCompare}
              subtitle="Each run shows which authenticated pages, forms, and browser API calls were tested or skipped."
              aside={<Chip>{browserRuns.length} run{browserRuns.length === 1 ? '' : 's'}</Chip>}
            >
              <div className="space-y-3">
                {browserRuns.map(({ run, summary }, index) => (
                  <BrowserDastCoverage key={`${run.run_id}-coverage`} run={run} summary={summary} defaultOpen={index < 3} />
                ))}
              </div>
            </Panel>
          ) : null}
        </>
      )}

      {activeTab === 'loop' && (
        <Panel
          title="Continuous Scan Loop"
          icon={Zap}
          subtitle="Autonomously re-scans configured targets on an interval, plus immediately when a new asset is discovered. Detection only — it never fires live exploitation on its own; that still requires a manual scan run."
          aside={
            <>
              <Chip tone={loop?.running ? 'success' : 'warn'}>
                <StatusDot tone={loop?.running ? 'success' : 'warn'} />
                {loop?.running ? 'Running' : loop?.enabled ? 'Starting' : 'Stopped'}
              </Chip>
              <NeonButton
                size="sm"
                variant={loop?.enabled ? 'ghost' : 'secondary'}
                onClick={() => loopToggleMutation.mutate(!loop?.enabled)}
                isLoading={loopToggleMutation.isPending}
              >
                <Zap className="mr-1.5 h-4 w-4" />
                {loop?.enabled ? 'Disable Loop' : 'Enable Loop'}
              </NeonButton>
            </>
          }
        >
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
              <MiniStat label="Interval" value={loop ? `${Math.round(loop.interval_seconds / 60)}m` : '-'} />
              <MiniStat label="Airgapped" value={String(loop?.airgapped ?? true)} tone="accent" />
              <MiniStat label="Targets" value={loop?.targets.length ?? 0} />
              <MiniStat label="Exploitation" value="Manual only" tone="warn" />
            </div>

            <div className="flex flex-col gap-2 rounded-lg border border-veil/10 bg-veil/[0.03] p-3 sm:flex-row sm:items-center">
              <input
                value={loopTargetInput}
                onChange={(event) => setLoopTargetInput(event.target.value)}
                placeholder="example.com"
                aria-label="Add continuous loop target"
                className="w-full sm:max-w-sm"
              />
              <NeonButton
                variant="secondary"
                onClick={() => loopTargetInput.trim() && loopAddTargetMutation.mutate(loopTargetInput.trim())}
                isLoading={loopAddTargetMutation.isPending}
                disabled={!loopTargetInput.trim()}
              >
                <Plus className="mr-2 h-4 w-4" />
                Add Target
              </NeonButton>
            </div>

            {loopStatusQuery.isLoading ? (
              <SkeletonRows rows={3} />
            ) : loopStatusQuery.error ? (
              <EmptyState icon={AlertTriangle} title="Could not load loop status" hint={errorMessage(loopStatusQuery.error)} />
            ) : !loop?.targets.length ? (
              <EmptyState icon={Radar} title="No targets under continuous coverage yet." hint="Add an authorized target above." />
            ) : (
              <TableShell minWidth={560} maxHeight={480}>
                <thead>
                  <tr>
                    <th>Target</th>
                    <th>Coverage</th>
                    <th>Last run</th>
                    <th className="num">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {loop.targets.map((target) => (
                    <tr key={target}>
                      <td className="max-w-[320px]">
                        <Trunc text={target} mono className="text-text-primary" />
                      </td>
                      <td>
                        <StatusLabel tone={loop.last_run[target] ? 'success' : 'neutral'}>{loop.last_run[target] ? 'covered' : 'pending'}</StatusLabel>
                      </td>
                      <td title={loop.last_run[target] ? new Date(loop.last_run[target] * 1000).toLocaleString() : ''}>
                        <span className="text-xs text-text-secondary">
                          Last run: {loop.last_run[target] ? new Date(loop.last_run[target] * 1000).toLocaleString() : 'Never'}
                        </span>
                      </td>
                      <td>
                        <div className="flex justify-end gap-2">
                          <RowButton onClick={() => loopScanNowMutation.mutate(target)} disabled={loopScanNowMutation.isPending} title="Scan now">
                            {loopScanNowMutation.isPending && loopScanNowMutation.variables === target ? (
                              <Loader2 className="h-3.5 w-3.5 animate-spin" />
                            ) : (
                              <Radar className="h-3.5 w-3.5" />
                            )}
                            Scan now
                          </RowButton>
                          <RowButton
                            tone="danger"
                            onClick={() => loopRemoveTargetMutation.mutate(target)}
                            disabled={loopRemoveTargetMutation.isPending}
                            title="Remove target"
                            ariaLabel={`Remove target ${target}`}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </RowButton>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </TableShell>
            )}
          </div>
        </Panel>
      )}

      <section className="flex flex-col gap-3 rounded-xl border border-veil/10 bg-[var(--card)] px-5 py-4 lg:flex-row lg:items-center lg:justify-between">
        <div className="min-w-0">
          <h2 className="text-sm font-semibold text-text-primary">Where This Runs</h2>
          <p className="mt-0.5 max-w-3xl text-xs text-text-muted">
            Deep scans use these stores during discovery, active attack queueing, ExploitDB-guided safe probes, evidence validation, and report generation.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Link href="/exploit-intel">
            <NeonButton size="sm" variant="ghost">
              <Bug className="mr-1.5 h-4 w-4" />
              Exploit Intelligence
            </NeonButton>
          </Link>
          <Link href="/exploitdb">
            <NeonButton size="sm" variant="ghost">ExploitDB Search</NeonButton>
          </Link>
          <Link href="/scans/new?profile=deep">
            <NeonButton size="sm">Start Deep Scan</NeonButton>
          </Link>
        </div>
      </section>

      <Drawer
        open={profileDrawerOpen}
        onClose={() => setProfileDrawerOpen(false)}
        title="Save Profile"
        subtitle="Selectors and secret references for the browser DAST login step."
        footer={
          <>
            <NeonButton variant="ghost" onClick={() => setProfileDrawerOpen(false)}>
              Close
            </NeonButton>
            <NeonButton onClick={saveProfile} isLoading={createProfileMutation.isPending}>
              <Plus className="mr-2 h-4 w-4" />
              Save Login Profile
            </NeonButton>
          </>
        }
      >
        <div className="space-y-3">
          {createProfileMutation.error ? <Banner tone="error">{errorMessage(createProfileMutation.error)}</Banner> : null}
          {PROFILE_FIELDS.map(([name, label]) => (
            <Field key={name} label={label}>
              <input
                className="w-full"
                placeholder={label}
                value={String(profileForm[name as keyof AuthenticatedDastProfileCreate] || '')}
                onChange={(event) => updateProfileField(name as keyof AuthenticatedDastProfileCreate, event.target.value)}
              />
            </Field>
          ))}
          <Field label="Notes">
            <textarea
              className="h-24 w-full resize-none"
              placeholder="Notes"
              value={profileForm.notes || ''}
              onChange={(event) => updateProfileField('notes', event.target.value)}
            />
          </Field>
        </div>
      </Drawer>

      <Drawer
        open={Boolean(openTemplateId)}
        onClose={() => setOpenTemplateId(null)}
        width={760}
        title={openTemplate?.name || openTemplate?.test_id || 'Template'}
        subtitle={openTemplateId}
      >
        {openTemplate ? (
          <div className="mb-3 flex flex-wrap items-center gap-1.5">
            {openTemplate.family ? <Chip tone="info">{openTemplate.family}</Chip> : null}
            {openTemplate.priority ? <Chip tone={openTemplate.priority === 'P0' ? 'error' : openTemplate.priority === 'P1' ? 'warn' : 'neutral'}>{openTemplate.priority}</Chip> : null}
            {(openTemplate.tags || []).slice(0, 6).map((tag) => (
              <Chip key={tag}>{tag}</Chip>
            ))}
          </div>
        ) : null}
        {templateContentQuery.isLoading ? (
          <SkeletonRows rows={8} />
        ) : templateContentQuery.error ? (
          <p className="text-sm text-error">{errorMessage(templateContentQuery.error)}</p>
        ) : (
          <pre className="whitespace-pre-wrap break-words rounded-lg border border-veil/10 p-4 font-code text-xs text-text-secondary">
            {templateContentQuery.data?.content}
          </pre>
        )}
      </Drawer>
    </div>
  );
}
