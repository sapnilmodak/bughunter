'use client';

import { Plus, Trash2 } from 'lucide-react';

export function lines(values: string[]) {
  return values.join('\n');
}

export function splitLines(value: string) {
  return value
    .split(/\r?\n|,/)
    .map((item) => item.trim())
    .filter(Boolean);
}

export function TextAreaField({
  label,
  value,
  onChange,
  rows = 4,
  hint,
}: {
  label: string;
  value: string[];
  onChange: (value: string[]) => void;
  rows?: number;
  hint?: string;
}) {
  return (
    <label className="block">
      <span className="mb-1 flex items-center justify-between text-[11px] font-medium uppercase tracking-wide text-text-muted">
        <span>{label}</span>
        <span className="font-normal normal-case tracking-normal">{value.length} {value.length === 1 ? 'item' : 'items'}</span>
      </span>
      <textarea
        rows={rows}
        value={lines(value)}
        onChange={(event) => onChange(splitLines(event.target.value))}
        className="w-full font-code text-xs"
      />
      {hint ? <span className="mt-1 block text-[11px] text-text-muted">{hint}</span> : null}
    </label>
  );
}

export function MatrixField<T extends Record<string, any>>({
  label,
  items,
  fields,
  onChange,
}: {
  label: string;
  items: T[];
  fields: Array<keyof T & string>;
  onChange: (items: T[]) => void;
}) {
  function updateItem(index: number, field: keyof T & string, value: string) {
    onChange(items.map((item, itemIndex) => (itemIndex === index ? { ...item, [field]: value } : item)));
  }

  return (
    <div>
      <div className="mb-3 flex items-center justify-between">
        <h3 className="text-sm font-medium text-text-primary">
          {label} <span className="ml-1 text-xs font-normal text-text-muted">{items.length}</span>
        </h3>
        <button
          type="button"
          onClick={() => onChange([...items, Object.fromEntries(fields.map((field) => [field, ''])) as T])}
          className="flex h-8 items-center gap-1.5 rounded-lg border border-accent/30 px-3 text-xs text-accent hover:bg-accent/10"
        >
          <Plus className="h-3.5 w-3.5" />
          Add
        </button>
      </div>
      {items.length === 0 ? (
        <p className="rounded-lg border border-dashed border-veil/15 px-4 py-5 text-center text-xs text-text-muted">
          No {label.toLowerCase()} declared yet. Use Add to create the first entry.
        </p>
      ) : (
        <div className="space-y-2">
          <div className="hidden gap-3 px-3 text-[11px] font-medium uppercase tracking-wide text-text-muted lg:grid lg:grid-cols-[repeat(4,minmax(0,1fr))_36px]">
            {fields.map((field) => (
              <span key={field}>{field.replace(/_/g, ' ')}</span>
            ))}
            <span />
          </div>
          {items.map((item, index) => (
            <div key={`${label}-${index}`} className="grid gap-2 rounded-lg border border-veil/10 bg-veil/[0.03] p-2.5 sm:grid-cols-2 lg:grid-cols-[repeat(4,minmax(0,1fr))_36px]">
              {fields.map((field) => (
                <input
                  key={field}
                  placeholder={field}
                  aria-label={`${label} ${field.replace(/_/g, ' ')}`}
                  value={String(item[field] || '')}
                  onChange={(event) => updateItem(index, field, event.target.value)}
                  className="w-full"
                />
              ))}
              <button
                type="button"
                onClick={() => onChange(items.filter((_item, itemIndex) => itemIndex !== index))}
                className="flex h-9 w-9 items-center justify-center rounded-lg border border-error/30 text-error hover:bg-error/10"
                aria-label={`Remove ${label}`}
              >
                <Trash2 className="h-4 w-4" />
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export function CheckField({ checked, onChange, label }: { checked: boolean; onChange: (checked: boolean) => void; label: string }) {
  return (
    <label className="flex cursor-pointer items-center gap-3 rounded-lg border border-veil/10 bg-veil/[0.03] px-3 py-2.5 text-sm text-text-primary hover:border-veil/25">
      <input type="checkbox" checked={checked} onChange={(event) => onChange(event.target.checked)} className="h-4 w-4 accent-accent" />
      <span className="min-w-0 leading-tight">{label}</span>
    </label>
  );
}
