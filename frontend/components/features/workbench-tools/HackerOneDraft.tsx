'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Download, FileText } from 'lucide-react';
import { workbenchApi } from '@/lib/api/workbench';
import { NeonButton } from '@/components/ui/NeonButton';
import { Banner, Btn, CopyIconButton, Drawer, ErrorBlock, Field, LoadingBlock } from '@/components/admin/AdminKit';
import { downloadText, errorText } from './ui';

export interface DraftFindingOption {
  finding_index: number;
  vulnerability?: string;
}

/** Editor for one generated draft. Remounted (by key) whenever new server text arrives. */
function Editor({ initial, filename }: { initial: string; filename: string }) {
  const [text, setText] = useState(initial);
  const edited = text !== initial;
  return (
    <>
      <Field label="Draft (Markdown)" hint="Edits stay in this panel only. They are lost when you close it or switch findings, so download or copy first.">
        <textarea className="font-code" rows={22} value={text} onChange={(e) => setText(e.target.value)} spellCheck />
      </Field>
      <div className="flex flex-wrap gap-2">
        <Btn tone="primary" icon={Download} disabled={!text.trim()} onClick={() => downloadText(filename, text, 'text/markdown;charset=utf-8')}>
          Download .md
        </Btn>
        <CopyIconButton text={text} />
        <Btn disabled={!edited} onClick={() => setText(initial)}>Discard edits</Btn>
      </div>
    </>
  );
}

export function HackerOneDraft({ scanId, findings }: { scanId: string; findings: DraftFindingOption[] }) {
  const [open, setOpen] = useState(false);
  const [scope, setScope] = useState<number | 'all'>('all');
  const draft = useQuery({
    queryKey: ['hackerone-draft', scanId, scope],
    queryFn: () => workbenchApi.exportHackerOneMarkdown(scanId, scope === 'all' ? undefined : scope),
    enabled: open,
    retry: false,
    // Never refetch behind the editor: a refresh would replace the user's edits.
    staleTime: Infinity,
    gcTime: 0,
  });

  return (
    <>
      <NeonButton variant="secondary" size="sm" onClick={() => setOpen(true)}>
        <FileText className="w-4 h-4 mr-2" />
        HackerOne draft
      </NeonButton>
      <Drawer open={open} onClose={() => setOpen(false)} width={820} title="HackerOne report draft" subtitle="Preview, edit and download. Nothing is submitted to HackerOne.">
        <Field label="Findings to include" hint="HackerOne expects one issue per report; pick a single finding before submitting.">
          <select value={String(scope)} onChange={(e) => setScope(e.target.value === 'all' ? 'all' : Number(e.target.value))}>
            <option value="all">All findings in this scan</option>
            {findings.map((f) => (
              <option key={f.finding_index} value={f.finding_index}>
                #{f.finding_index} {f.vulnerability}
              </option>
            ))}
          </select>
        </Field>
        {draft.isLoading ? (
          <LoadingBlock cells={0} rows={6} cols={1} />
        ) : draft.isError ? (
          <ErrorBlock title="Could not build the draft" error={errorText(draft.error, 'The request failed.')} onRetry={() => draft.refetch()} />
        ) : draft.data ? (
          <>
            <Banner tone="amber">Check every claim, the evidence and the redactions before sending this to anyone.</Banner>
            {draft.data.truncated && (
              <Banner tone="amber">
                Only {draft.data.included_count} of {draft.data.finding_count} findings are included. Select the others individually.
              </Banner>
            )}
            <Editor
              key={`${scope}-${draft.dataUpdatedAt}`}
              initial={draft.data.markdown}
              filename={`hackerone-draft-${scanId}${scope === 'all' ? '' : `-finding-${scope}`}.md`}
            />
          </>
        ) : null}
      </Drawer>
    </>
  );
}
