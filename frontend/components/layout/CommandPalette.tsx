'use client';

import { useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { useRouter } from 'next/navigation';
import { ChevronRight, CornerDownLeft } from 'lucide-react';
import { navigationSections } from './navigation';

type Entry = { label: string; href: string; group: string; hay: string; icon?: any };

/** Ctrl/⌘ K jump-to-page palette over every sidebar entry, including sub-pages. */
export function CommandPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const router = useRouter();
  const [q, setQ] = useState('');
  const [sel, setSel] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  const entries = useMemo<Entry[]>(() => {
    const out: Entry[] = [];
    const seen = new Set<string>();
    for (const section of navigationSections) {
      for (const item of section.items) {
        const add = (label: string, href: string, icon: any) => {
          const key = `${label}|${href}`;
          if (seen.has(key)) return;
          seen.add(key);
          out.push({ label, href, group: section.title, icon, hay: `${label} ${section.title}`.toLowerCase() });
        };
        add(item.name, item.href, item.icon);
        item.children?.forEach((c) => add(`${item.name} › ${c.name}`, c.href, item.icon));
      }
    }
    return out;
  }, []);

  const results = useMemo(() => {
    const needle = q.trim().toLowerCase();
    if (!needle) return entries.slice(0, 30);
    const terms = needle.split(/\s+/);
    return entries.filter((e) => terms.every((t) => e.hay.includes(t))).slice(0, 40);
  }, [entries, q]);

  useEffect(() => {
    if (open) {
      setQ('');
      setSel(0);
      setTimeout(() => inputRef.current?.focus(), 20);
    }
  }, [open]);
  useEffect(() => setSel(0), [q]);

  if (!open || typeof document === 'undefined') return null;

  const go = (e?: Entry) => {
    if (!e) return;
    router.push(e.href);
    onClose();
  };

  return createPortal(
    <div className="overlay" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="palette" role="dialog" aria-label="Command palette">
        <input
          ref={inputRef}
          value={q}
          placeholder="Jump to a page… (try “sast”, “findings”, “exploit”)"
          onChange={(e) => setQ(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'ArrowDown') {
              e.preventDefault();
              setSel((s) => Math.min(results.length - 1, s + 1));
            } else if (e.key === 'ArrowUp') {
              e.preventDefault();
              setSel((s) => Math.max(0, s - 1));
            } else if (e.key === 'Enter') go(results[sel]);
            else if (e.key === 'Escape') onClose();
          }}
        />
        <div className="palette-list">
          {results.length === 0 ? (
            <div className="text-[12.5px] text-text-muted" style={{ padding: 18 }}>
              No matching pages.
            </div>
          ) : null}
          {results.map((r, i) => {
            const Icon = r.icon ?? ChevronRight;
            return (
              <div
                key={`${r.label}|${r.href}`}
                className={`palette-item ${i === sel ? 'sel' : ''}`}
                onMouseEnter={() => setSel(i)}
                onClick={() => go(r)}
              >
                <Icon size={16} />
                <span>{r.label}</span>
                <span className="grp">{r.group}</span>
                {i === sel ? <CornerDownLeft size={13} /> : null}
              </div>
            );
          })}
        </div>
      </div>
    </div>,
    document.body
  );
}
