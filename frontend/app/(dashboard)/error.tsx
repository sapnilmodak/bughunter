'use client';

import { useEffect } from 'react';
import Link from 'next/link';
import { RotateCcw } from 'lucide-react';
import { StatusScreen } from '@/components/ui/StatusScreen';

/** Page-level errors stay inside the console shell so navigation keeps working. */
export default function DashboardError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  useEffect(() => {
    console.error('Page error:', error);
  }, [error]);

  return (
    <StatusScreen
      inShell
      kanji="乱"
      eyebrow="This page hit an error"
      title="Something went wrong"
      message={error.message || 'An unexpected error occurred.'}
      actions={
        <>
          <button type="button" className="btn btn-primary" onClick={reset}>
            <RotateCcw size={15} /> Try again
          </button>
          <Link href="/dashboard" className="btn btn-secondary">
            Back to dashboard
          </Link>
        </>
      }
    />
  );
}
