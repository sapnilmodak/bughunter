'use client';

import type { ScanProfile } from '@/lib/api/scans';
import { Chip, Note } from './components';

/** What the server says about the selected profile. */
export function ServerProfiles({
  profiles,
  selected,
  isLoading,
  error,
}: {
  profiles?: ScanProfile[];
  selected: string;
  isLoading: boolean;
  error?: string | null;
}) {
  if (isLoading) return <p className="mt-2 text-xs text-text-muted">Loading server scan profiles...</p>;
  if (error) {
    return (
      <div className="mt-3">
        <Note tone="warn">Could not load the server scan profiles: {error}. The profiles above are the built-in list.</Note>
      </div>
    );
  }
  const current = profiles?.find((p) => p.name === selected);
  if (!current) return null;

  return (
    <div className="mt-3 flex flex-wrap items-center gap-2 text-xs text-text-secondary">
      <span>
        Server profile <b className="font-medium text-text-primary">{current.name}</b>: {current.description}
      </span>
      <Chip tone={current.active_testing ? 'warn' : 'neutral'}>{current.active_testing ? 'active testing' : 'no active testing'}</Chip>
      {current.authenticated ? <Chip tone="neutral">authentication capable</Chip> : null}
      {current.deep ? <Chip tone="warn">deep</Chip> : null}
    </div>
  );
}
