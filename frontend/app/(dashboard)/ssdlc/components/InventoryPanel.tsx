'use client';

import { useEffect, useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { ListChecks, Plus, Trash2 } from 'lucide-react';
import { Panel } from '@/components/console';
import { NeonButton } from '@/components/ui/NeonButton';
import { ssdlcApi, type SSDLCWorkspace } from '@/lib/api/ssdlc';
import { addSuggestions, emptyRow, inventoryProblems, SUPPORTED_FRAMEWORKS, toRows } from './inventory';
import { apiErrorMessage, humanize, inputClass } from './helpers';

const CHECKS = ['prompt_injection_test', 'access_control_test', 'drift_monitoring'] as const;

/** Record and validate the AI/ML framework and model inventory of a release. Mount with key={ws.id}. */
export function InventoryPanel({ ws, suggestions, onChanged }: { ws: SSDLCWorkspace; suggestions?: Array<Record<string, unknown>>; onChanged: () => void }) {
  const [rows, setRows] = useState(() => {
    const stored = toRows(ws.framework_inventory);
    return stored.length ? stored : [{ ...emptyRow() } as ReturnType<typeof toRows>[number]];
  });
  const [confirming, setConfirming] = useState(false);

  const mutation = useMutation({
    mutationFn: () => ssdlcApi.validateAiInventory(ws.id, rows),
    onSuccess: onChanged,
  });

  // Detected frameworks are appended to the form; rows already there (hashes, provenance) are left alone.
  useEffect(() => {
    if (!suggestions?.length) return;
    setConfirming(false);
    setRows((list) => addSuggestions(list, suggestions));
  }, [suggestions]);

  const problems = inventoryProblems(rows);

  const change = (index: number, key: string, value: string | boolean) => {
    mutation.reset();
    setConfirming(false);
    setRows((list) => list.map((r, i) => (i === index ? { ...r, [key]: value } : r)));
  };

  return (
    <Panel
      title="AI/ML inventory validation"
      icon={ListChecks}
      subtitle="Checks each entry for version, recognised framework, artifact hash, data provenance and the three assurance attestations."
    >
      <datalist id="ssdlc-frameworks">
        {SUPPORTED_FRAMEWORKS.map((f) => (
          <option key={f} value={f} />
        ))}
      </datalist>
      <div className="space-y-3">
        {rows.map((row, i) => (
          <fieldset key={i} className="space-y-2 rounded border border-veil/10 p-3">
            <legend className="px-1 text-xs text-text-secondary">Entry {i + 1}</legend>
            <div className="grid gap-2 md:grid-cols-2">
              <input className={inputClass} list="ssdlc-frameworks" value={row.framework} onChange={(e) => change(i, 'framework', e.target.value)} placeholder="Framework, e.g. PyTorch" aria-label={`Framework ${i + 1}`} />
              <input className={inputClass} value={row.version} onChange={(e) => change(i, 'version', e.target.value)} placeholder="Version" aria-label={`Version ${i + 1}`} />
              <input className={`${inputClass} font-code`} value={row.artifact_sha256} onChange={(e) => change(i, 'artifact_sha256', e.target.value)} placeholder="Model artifact SHA-256" aria-label={`Artifact SHA-256 ${i + 1}`} />
              <input className={inputClass} value={row.training_data_source} onChange={(e) => change(i, 'training_data_source', e.target.value)} placeholder="Training data source" aria-label={`Training data source ${i + 1}`} />
            </div>
            <div className="flex flex-wrap items-center gap-4">
              {CHECKS.map((key) => (
                <label key={key} className="flex items-center gap-1.5 text-sm text-text-secondary">
                  <input type="checkbox" checked={row[key]} onChange={(e) => change(i, key, e.target.checked)} />
                  {humanize(key)} done
                </label>
              ))}
              <button
                type="button"
                className="ml-auto flex items-center gap-1 text-xs text-text-secondary hover:text-error"
                onClick={() => {
                  mutation.reset();
                  setConfirming(false);
                  setRows((list) => list.filter((_, j) => j !== i));
                }}
              >
                <Trash2 className="h-3.5 w-3.5" aria-hidden /> Remove
              </button>
            </div>
          </fieldset>
        ))}
        <button type="button" className="flex items-center gap-1 text-sm text-accent hover:underline" onClick={() => setRows((list) => [...list, { ...emptyRow() } as (typeof list)[number]])}>
          <Plus className="h-4 w-4" aria-hidden /> Add entry
        </button>

        {problems.length > 0 && (
          <ul className="text-xs text-amber-700 dark:text-amber-300">
            {problems.slice(0, 5).map((p) => (
              <li key={p}>{p}</li>
            ))}
          </ul>
        )}

        {!confirming ? (
          <NeonButton size="sm" disabled={problems.length > 0} isLoading={mutation.isPending} onClick={() => setConfirming(true)}>
            Validate inventory
          </NeonButton>
        ) : (
          <div role="alertdialog" aria-label="Confirm inventory validation" className="space-y-2 rounded border border-veil/10 bg-veil/5 p-3">
            <p className="text-sm text-text-secondary">
              This replaces the stored inventory and records control evidence under your name. Hashes, provenance and the
              test checkboxes are your declarations; the platform does not verify them independently.
            </p>
            <div className="flex gap-2">
              <NeonButton
                size="sm"
                onClick={() => {
                  setConfirming(false);
                  mutation.mutate();
                }}
              >
                I confirm, validate
              </NeonButton>
              <NeonButton size="sm" variant="ghost" onClick={() => setConfirming(false)}>
                Cancel
              </NeonButton>
            </div>
          </div>
        )}

        {mutation.isError && <p role="alert" className="text-sm text-red-700 dark:text-red-300">{apiErrorMessage(mutation.error, 'Validation failed')}</p>}
        {mutation.data && (
          <div className="space-y-1">
            <p className={`text-sm font-medium ${mutation.data.passed ? 'text-green-700 dark:text-green-300' : 'text-red-700 dark:text-red-300'}`}>
              Inventory {mutation.data.passed ? 'passed' : 'failed'} validation
            </p>
            <ul className="space-y-1 text-xs text-text-secondary">
              {mutation.data.checks.map((check, i) => {
                const failed = Object.entries(check)
                  .filter(([key, value]) => key !== 'framework' && !value)
                  .map(([key]) => humanize(key));
                return (
                  <li key={i}>
                    <span className="text-text-primary">{String(check.framework || `Entry ${i + 1}`)}</span>:{' '}
                    {failed.length ? `missing ${failed.join(', ')}` : 'all checks passed'}
                  </li>
                );
              })}
            </ul>
          </div>
        )}
      </div>
    </Panel>
  );
}
