'use client';

import Link from 'next/link';
import { useEffect, useRef } from 'react';
import { FileText, Code, Network, Shield, HardDrive, Wrench, ListTree, Link2, StickyNote, Braces, ScanSearch, GitCompare, Terminal, Activity, Crosshair, FileOutput } from 'lucide-react';

export const BINARY_TABS = [
  { id: 'overview', label: 'Overview', icon: FileText },
  { id: 'disassembly', label: 'Disassembly', icon: Code },
  { id: 'cfg', label: 'CFG', icon: Network },
  { id: 'vulnerabilities', label: 'Vulnerabilities', icon: Shield },
  { id: 'functions', label: 'Functions', icon: Code },
  { id: 'xrefs', label: 'Xrefs', icon: Link2 },
  { id: 'inventory', label: 'Inventory', icon: ListTree },
  { id: 'recovery', label: 'Recovery', icon: Braces },
  { id: 'rules', label: 'Rules', icon: ScanSearch },
  { id: 'tools', label: 'Tools', icon: Terminal },
  { id: 'notes', label: 'Notes', icon: StickyNote },
  { id: 'compare', label: 'Compare', icon: GitCompare },
  { id: 'memory', label: 'Memory', icon: HardDrive },
  { id: 'trace', label: 'Trace', icon: Activity },
  { id: 'exploits', label: 'Exploits', icon: Wrench },
  { id: 'redteam', label: 'Red team', icon: Crosshair },
  { id: 'export', label: 'Export', icon: FileOutput },
] as const;

export type BinaryTabId = (typeof BINARY_TABS)[number]['id'];

/** Shared tab rail for every binary-analysis/[id]/* page. */
export function BinaryTabs({ id, active }: { id: string; active: BinaryTabId }) {
  const ref = useRef<HTMLElement>(null);
  // The rail scrolls horizontally on narrow screens; keep the current tab visible.
  useEffect(() => {
    const el = ref.current?.querySelector<HTMLElement>('[aria-current="page"]');
    const rail = ref.current;
    if (el && rail) rail.scrollTo({ left: Math.max(0, el.offsetLeft - rail.clientWidth / 2 + el.clientWidth / 2), behavior: 'auto' });
  }, [active]);
  return (
    <nav ref={ref} aria-label="Binary analysis sections" className="cc-rail">
      {BINARY_TABS.map((tab) => {
        const Icon = tab.icon;
        return (
          <Link
            key={tab.id}
            href={`/binary-analysis/${id}/${tab.id}`}
            aria-current={active === tab.id ? 'page' : undefined}
            className={`cc-rail-tab${active === tab.id ? ' cc-rail-tab-on' : ''}`}
          >
            <Icon className="h-4 w-4" aria-hidden />
            <span>{tab.label}</span>
          </Link>
        );
      })}
    </nav>
  );
}
