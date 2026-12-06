'use client';

import { useEffect } from 'react';
import { RotateCcw } from 'lucide-react';
import { StatusScreen } from '@/components/ui/StatusScreen';

export default function Error({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  useEffect(() => {
    console.error('Application error:', error);
  }, [error]);

  return (
    <StatusScreen
      kanji="乱"
      eyebrow="Unexpected error"
      title="Something went wrong"
      message={error.message || 'An unexpected error occurred.'}
      actions={
        <>
          <button type="button" className="btn btn-primary" onClick={reset}>
            <RotateCcw size={15} /> Try again
          </button>
          <a href="/" className="btn btn-secondary">
            Go home
          </a>
        </>
      }
    />
  );
}
