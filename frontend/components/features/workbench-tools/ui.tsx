'use client';

import { ReactNode, useState } from 'react';
import { Modal } from '@/components/ui/Modal';
import { NeonButton } from '@/components/ui/NeonButton';

export function downloadText(filename: string, content: string, type: string) {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function errorText(error: unknown, fallback: string): string {
  const message = (error as { message?: unknown } | null)?.message;
  return typeof message === 'string' && message ? message : fallback;
}

/** Server-supplied text rendered as text only. */
export function CodeText({ children, label }: { children: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="space-y-1">
      {label ? (
        <div className="flex items-center justify-between gap-2">
          <span className="text-xs text-text-secondary">{label}</span>
          <button
            type="button"
            className="text-xs text-accent hover:underline"
            onClick={() => {
              void navigator.clipboard?.writeText(children).then(
                () => setCopied(true),
                () => setCopied(false)
              );
            }}
          >
            {copied ? 'Copied' : 'Copy'}
          </button>
        </div>
      ) : null}
      <pre className="max-h-80 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-veil/10 bg-shade/30 p-3 font-code text-xs text-text-secondary">
        {children}
      </pre>
    </div>
  );
}

export function ErrorNote({ children }: { children: ReactNode }) {
  return (
    <p role="alert" className="break-words rounded-lg border border-error/30 bg-error/10 px-3 py-2 text-sm text-error">
      {children}
    </p>
  );
}

/** Confirmation dialog that requires an explicit acknowledgement before the action can run. */
export function ConfirmAction({
  open,
  title,
  acknowledge,
  confirmLabel,
  onCancel,
  onConfirm,
  children,
}: {
  open: boolean;
  title: string;
  acknowledge: string;
  confirmLabel: string;
  onCancel: () => void;
  onConfirm: () => void;
  children: ReactNode;
}) {
  const [checked, setChecked] = useState(false);
  const close = () => {
    setChecked(false);
    onCancel();
  };
  return (
    <Modal isOpen={open} onClose={close} title={title}>
      <div className="space-y-3 text-sm text-text-secondary">
        {children}
        <label className="flex items-start gap-2 text-text-primary">
          <input type="checkbox" className="mt-0.5 h-4 w-4" checked={checked} onChange={(e) => setChecked(e.target.checked)} />
          <span>{acknowledge}</span>
        </label>
        <div className="flex justify-end gap-2 pt-1">
          <NeonButton variant="ghost" size="sm" onClick={close}>
            Cancel
          </NeonButton>
          <NeonButton
            size="sm"
            disabled={!checked}
            onClick={() => {
              setChecked(false);
              onConfirm();
            }}
          >
            {confirmLabel}
          </NeonButton>
        </div>
      </div>
    </Modal>
  );
}
