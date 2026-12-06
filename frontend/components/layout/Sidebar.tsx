'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { Fragment, useEffect, useMemo, useState } from 'react';
import { ChevronDown, ChevronRight, Search } from 'lucide-react';
import { useAuthStore } from '@/lib/store/authStore';
import { BrandLockup } from '@/components/ui/Logo';
import { HimitsuLogo } from '@/components/ui/HimitsuLogo';
import {
  COLLAPSED_BY_DEFAULT_MATURITY,
  filterNavigationSections,
  navigationSections,
  type NavigationItem,
} from './navigation';

const GROUPS_KEY = 'anv.nav.closed';
/** Sections closed on first visit — dense admin lists opened rarely. */
const DEFAULT_CLOSED = ['Platform'];

function initials(name: string): string {
  const parts = name.trim().split(/[\s._@-]+/).filter(Boolean);
  return ((parts[0]?.[0] ?? '') + (parts[1]?.[0] ?? '')).toUpperCase() || 'U';
}

function isAdvanced(item: NavigationItem): boolean {
  return Boolean(item.maturity && COLLAPSED_BY_DEFAULT_MATURITY.has(item.maturity));
}

/**
 * Sidebar body shared by the desktop rail and the mobile drawer.
 */
export function SidebarPanel({ onNavigate }: { onNavigate?: () => void }) {
  const pathname = usePathname() ?? '';
  const user = useAuthStore((s) => s.user);
  const [query, setQuery] = useState('');
  const [closed, setClosed] = useState<Set<string>>(() => new Set(DEFAULT_CLOSED));
  const [advOpen, setAdvOpen] = useState<Set<string>>(new Set());

  useEffect(() => {
    try {
      const raw = localStorage.getItem(GROUPS_KEY);
      if (raw) setClosed(new Set(JSON.parse(raw) as string[]));
    } catch {
      /* storage unavailable — keep defaults */
    }
  }, []);

  const isActive = (href: string) => pathname === href || pathname.startsWith(`${href}/`);

  const sections = useMemo(
    () => filterNavigationSections(navigationSections, query, { hideCollapsedMaturity: false }),
    [query]
  );
  const searching = query.trim().length > 0;

  const toggleGroup = (title: string) =>
    setClosed((prev) => {
      const next = new Set(prev);
      if (next.has(title)) next.delete(title);
      else next.add(title);
      try {
        localStorage.setItem(GROUPS_KEY, JSON.stringify([...next]));
      } catch {
        /* ignore */
      }
      return next;
    });

  const toggleAdv = (title: string) =>
    setAdvOpen((prev) => {
      const next = new Set(prev);
      if (next.has(title)) next.delete(title);
      else next.add(title);
      return next;
    });

  const renderItem = (item: NavigationItem) => {
    const Icon = item.icon;
    const childActive = item.children?.some((c) => isActive(c.href)) ?? false;
    const active = isActive(item.href) || childActive;
    const showChildren = Boolean(item.children?.length) && (active || searching);
    return (
      <Fragment key={`${item.name}-${item.href}`}>
        <Link
          href={item.href}
          className={`nav-item ${active ? 'active' : ''}`}
          title={item.name}
          onClick={onNavigate}
        >
          {Icon ? <Icon size={17} /> : <ChevronRight size={17} />}
          <span>{item.name}</span>
          {item.maturity && item.maturity !== 'GA' && item.maturity !== 'Pilot' ? (
            <span className={`nav-tag ${item.maturity.toLowerCase()}`}>{item.maturity}</span>
          ) : null}
        </Link>
        {showChildren
          ? item.children!.map((child) => (
              <Link
                key={`${child.name}-${child.href}`}
                href={child.href}
                className={`nav-item sub ${pathname === child.href ? 'active' : ''}`}
                onClick={onNavigate}
              >
                <span>{child.name}</span>
              </Link>
            ))
          : null}
      </Fragment>
    );
  };

  const name = user?.username || 'User';

  return (
    <>
      <Link href="/dashboard" className="brand" onClick={onNavigate} aria-label="ANAVESHAK home">
        <BrandLockup size={30} />
      </Link>
      <div className="nav-search">
        <div className="input-wrap">
          <Search size={14} />
          <input
            className="input sm"
            placeholder="Find a page…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label="Find a page"
          />
        </div>
      </div>
      <nav className="nav-scroll" aria-label="Primary">
        {sections.map((section) => {
          const hasActive = section.items.some(
            (i) => isActive(i.href) || i.children?.some((c) => isActive(c.href))
          );
          const isClosed = closed.has(section.title) && !searching && !hasActive;
          const main = section.items.filter((i) => !isAdvanced(i));
          const adv = section.items.filter(isAdvanced);
          const advHere = adv.some(
            (i) => isActive(i.href) || i.children?.some((c) => isActive(c.href))
          );
          const showAdv = adv.length > 0 && (advOpen.has(section.title) || searching || advHere);
          return (
            <div className="nav-group" key={section.title}>
              <button
                type="button"
                className="nav-group-label"
                onClick={() => toggleGroup(section.title)}
                aria-expanded={!isClosed}
              >
                {isClosed ? <ChevronRight size={12} /> : <ChevronDown size={12} />}
                <span>{section.title}</span>
              </button>
              {!isClosed ? (
                <>
                  {main.map(renderItem)}
                  {adv.length > 0 && !searching && !advHere ? (
                    <button
                      type="button"
                      className="nav-more"
                      onClick={() => toggleAdv(section.title)}
                      aria-expanded={showAdv}
                    >
                      {showAdv ? 'Show less' : `More — beta & experimental (${adv.length})`}
                    </button>
                  ) : null}
                  {showAdv ? adv.map(renderItem) : null}
                </>
              ) : null}
            </div>
          );
        })}
        {sections.length === 0 ? (
          <p className="text-[12.5px] text-text-muted" style={{ padding: 12 }}>
            No pages match &ldquo;{query}&rdquo;.
          </p>
        ) : null}
      </nav>
      <div className="side-foot">
        <div className="side-user">
          <div className="avatar">{initials(name)}</div>
          <div className="side-foot-text" style={{ minWidth: 0 }}>
            <div className="truncate text-[12.5px] font-semibold text-text-primary">{name}</div>
            <div className="text-[11.5px] capitalize text-text-muted">{user?.role || 'member'}</div>
          </div>
        </div>
        <div className="side-maker">
          <span>Built by</span>
          <HimitsuLogo height={22} />
        </div>
      </div>
    </>
  );
}

/** Desktop rail. Collapsing is pure CSS (`.shell.collapsed`) so labels hide without re-rendering. */
export function Sidebar() {
  return (
    <aside className="sidebar" aria-label="Sidebar">
      <SidebarPanel />
    </aside>
  );
}
