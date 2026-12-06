'use client';

import { ConsoleHeader } from '@/components/console';
import { useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { auditsApi } from '@/lib/api/audits';
import { useUIStore } from '@/lib/store/uiStore';
import { FileCheck, Plus, Trash2, Download, GitCompare } from 'lucide-react';
import { Card } from '@/components/features/scans/TriageKit';
import { Field } from '../../_ops/ops';
import { TenantGate } from '@/components/features/workspaces/TenantGate';

interface ScanDiffRow {
  scan_type: string;
  baseline_scan_id: string;
  current_scan_id: string;
}

export default function EvidencePackPage() {
  const addToast = useUIStore((state) => state.addToast);
  const [target, setTarget] = useState('');
  const [actor, setActor] = useState('');
  const [scanDiffs, setScanDiffs] = useState<ScanDiffRow[]>([]);

  const generateMutation = useMutation({
    mutationFn: async () => {
      const blob = await auditsApi.downloadEvidencePack({
        target: target.trim(),
        actor: actor.trim() || undefined,
        scan_diffs: scanDiffs.filter(
          (r) => r.scan_type.trim() && r.baseline_scan_id.trim() && r.current_scan_id.trim()
        ),
      });
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `evidence-pack-${target.trim() || 'target'}.pdf`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);
    },
    onSuccess: () => addToast('Evidence pack downloaded', 'success'),
    onError: (error: any) => addToast(error.message || 'Failed to generate evidence pack', 'error'),
  });

  const addScanDiffRow = () => {
    setScanDiffs((rows) => [...rows, { scan_type: 'sast', baseline_scan_id: '', current_scan_id: '' }]);
  };

  const updateScanDiffRow = (idx: number, field: keyof ScanDiffRow, value: string) => {
    setScanDiffs((rows) => rows.map((r, i) => (i === idx ? { ...r, [field]: value } : r)));
  };

  const removeScanDiffRow = (idx: number) => {
    setScanDiffs((rows) => rows.filter((_, i) => i !== idx));
  };

  return (
    <div className="console-stack">
      <ConsoleHeader crumbs={['Operations', 'Audit Logs', 'Evidence Pack']} title="Compliance Evidence Pack" icon={FileCheck} subtitle="Generate a PDF with the platform audit trail, optional scan comparisons, and a chain-of-custody appendix with shortened per-entry hashes." />

      <div className="tz-layout">
        <div className="tz-stack">
          <Card title="Pack scope" icon={FileCheck} sub="Name the target and, optionally, narrow the audit trail to one actor.">
            <div className="ops-form-grid">
              <Field label="Target" hint="Required. A label and file name only: it does not filter the audit trail.">
                <input
                  maxLength={500}
                  value={target}
                  onChange={(e) => setTarget(e.target.value)}
                  placeholder="e.g. example.com, or a project/asset name"
                />
              </Field>
              <Field label="Filter by actor (optional)" hint="Leave blank to include all actors.">
                <input
                  value={actor}
                  onChange={(e) => setActor(e.target.value)}
                  placeholder="Leave blank to include all actors"
                />
              </Field>
            </div>
          </Card>

          <Card
            title="Scan diffs to include (optional)"
            icon={GitCompare}
            sub="Attach baseline-versus-current comparisons as appendices."
            bodyClass=""
            aside={
              <button type="button" onClick={addScanDiffRow} className="tz-btn">
                <Plus /> Add scan diff
              </button>
            }
          >
            {scanDiffs.length > 0 && (
              <div style={{ padding: '12px 16px 0' }}>
                {/* Compared scans belong to a team workspace: pick the one they are in. */}
                <TenantGate>{null}</TenantGate>
              </div>
            )}
            {scanDiffs.length === 0 ? (
              <p className="tz-muted" style={{ margin: 0, padding: '16px', fontSize: 12.5, lineHeight: 1.55 }}>
                No scan diffs added. The evidence pack will still include the audit trail and
                chain-of-custody sections.
              </p>
            ) : (
              <div className="tz-scroll">
                <table className="tz-table ops-table">
                  <thead>
                    <tr>
                      <th style={{ width: 120 }}>Type</th>
                      <th>Baseline scan</th>
                      <th>Current scan</th>
                      <th className="tz-col-act">
                        <span className="sr-only">Remove</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {scanDiffs.map((row, idx) => (
                      <tr key={idx}>
                        <td>
                          <select
                            value={row.scan_type}
                            aria-label="Scan type"
                            onChange={(e) => updateScanDiffRow(idx, 'scan_type', e.target.value)}
                          >
                            <option value="sast">SAST</option>
                            <option value="sca">SCA</option>
                            <option value="secrets">Secrets</option>
                          </select>
                        </td>
                        <td>
                          <input
                            className="ops-mono"
                            value={row.baseline_scan_id}
                            onChange={(e) => updateScanDiffRow(idx, 'baseline_scan_id', e.target.value)}
                            placeholder="baseline scan_id"
                          />
                        </td>
                        <td>
                          <input
                            className="ops-mono"
                            value={row.current_scan_id}
                            onChange={(e) => updateScanDiffRow(idx, 'current_scan_id', e.target.value)}
                            placeholder="current scan_id"
                          />
                        </td>
                        <td className="tz-col-act">
                          <button type="button" onClick={() => removeScanDiffRow(idx)} className="tz-icon-btn" aria-label="Remove scan diff" title="Remove">
                            <Trash2 />
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </div>

        <aside className="tz-aside tz-stack">
          <Card title="What is in the pack" icon={Download}>
            <ol className="ops-steps">
              <li><b>1</b><span><strong>Audit chain status</strong><small>Integrity check over the whole audit log.</small></span></li>
              <li><b>2</b><span><strong>Platform audit trail</strong><small>Not filtered by target. At most the 200 most recent matching entries.</small></span></li>
              <li><b>3</b><span><strong>Scan diffs</strong><small>Only if added. Both scans must be completed and of the same target, otherwise shown as unavailable.</small></span></li>
              <li><b>4</b><span><strong>Chain of custody</strong><small>Shortened hashes of the listed entries.</small></span></li>
            </ol>
            <button
              type="button"
              className="tz-btn"
              data-tone="primary"
              style={{ width: '100%', justifyContent: 'center', marginTop: 12, height: 34 }}
              disabled={!target.trim() || generateMutation.isPending}
              onClick={() => generateMutation.mutate()}
            >
              <Download /> {generateMutation.isPending ? 'Generating...' : <>Generate &amp; Download</>}
            </button>
            {!target.trim() && <p className="tz-muted" style={{ margin: '8px 0 0', fontSize: 12 }}>Enter a target to enable generation.</p>}
          </Card>
        </aside>
      </div>
    </div>
  );
}
