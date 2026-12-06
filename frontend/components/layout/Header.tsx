'use client';

import { useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import {
  Bell,
  ChevronDown,
  LogOut,
  Menu,
  Monitor,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Search,
  Settings,
  Sun,
  UserRound,
} from 'lucide-react';
import { useAuthStore } from '@/lib/store/authStore';
import { useUIStore } from '@/lib/store/uiStore';
import { isLightTheme, type ThemeId } from '@/components/features/preferences/preferences';
import { CommandPalette } from './CommandPalette';
import { WorkspaceSwitcher } from './WorkspaceSwitcher';

function initials(name: string): string {
  const parts = name.trim().split(/[\s._@-]+/).filter(Boolean);
  return ((parts[0]?.[0] ?? '') + (parts[1]?.[0] ?? '')).toUpperCase() || 'U';
}

function resolvedTheme(theme: ThemeId): 'dark' | 'light' {
  if (theme === 'auto') {
    if (typeof document === 'undefined') return 'dark';
    return document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
  }
  return isLightTheme(theme) ? 'light' : 'dark';
}

export function Header() {
  const router = useRouter();
  const { user, logout } = useAuthStore();
  const addToast = useUIStore((s) => s.addToast);
  const openMobileNav = useUIStore((s) => s.openMobileNav);
  const collapsed = useUIStore((s) => s.sidebarCollapsed);
  const toggleSidebar = useUIStore((s) => s.toggleSidebar);
  const theme = useUIStore((s) => s.theme);
  const setTheme = useUIStore((s) => s.setTheme);
  const [palette, setPalette] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPalette((p) => !p);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  useEffect(() => {
    if (!menuOpen) return;
    const onDown = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) setMenuOpen(false);
    };
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && setMenuOpen(false);
    document.addEventListener('mousedown', onDown);
    window.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDown);
      window.removeEventListener('keydown', onKey);
    };
  }, [menuOpen]);

  const handleLogout = async () => {
    setMenuOpen(false);
    try {
      const identityProviderLogout = await logout();
      addToast('Logged out successfully', 'success');
      window.location.href = identityProviderLogout || '/login';
    } catch {
      addToast('Logout failed', 'error');
    }
  };

  const name = user?.username || 'User';
  const current = resolvedTheme(theme);

  return (
    <>
      <header className="topbar">
        <button
          type="button"
          className="btn btn-ghost btn-sm btn-icon only-mobile"
          onClick={() => openMobileNav()}
          aria-label="Open navigation menu"
        >
          <Menu size={17} />
        </button>
        <button
          type="button"
          className="btn btn-ghost btn-sm btn-icon only-desktop"
          onClick={toggleSidebar}
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
        >
          {collapsed ? <PanelLeftOpen size={17} /> : <PanelLeftClose size={17} />}
        </button>
        <button type="button" className="search-trigger" onClick={() => setPalette(true)}>
          <Search size={15} />
          <span>Search pages, scans and modules…</span>
          <span className="kbd">Ctrl K</span>
        </button>
        <div className="topbar-spacer" />
        <WorkspaceSwitcher />
        <button
          type="button"
          className="btn btn-ghost btn-sm btn-icon"
          onClick={() => router.push('/notifications')}
          aria-label="Notifications"
          title="Notifications"
        >
          <Bell size={17} />
        </button>
        <button
          type="button"
          className="btn btn-ghost btn-sm btn-icon"
          onClick={() => setTheme(current === 'dark' ? 'light' : 'dark')}
          aria-label="Toggle theme"
          title="Toggle theme"
        >
          {current === 'dark' ? <Sun size={17} /> : <Moon size={17} />}
        </button>
        <div ref={menuRef} style={{ position: 'relative' }}>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={() => setMenuOpen((o) => !o)}
            aria-expanded={menuOpen}
            aria-haspopup="menu"
          >
            <span className="avatar" style={{ width: 22, height: 22, fontSize: 10 }}>
              {initials(name)}
            </span>
            <span className="hidden max-w-[10rem] truncate text-[12.5px] sm:inline">{name}</span>
            <ChevronDown size={13} />
          </button>
          {menuOpen ? (
            <div className="menu" role="menu">
              <div className="menu-label">
                {name} · {user?.role || 'member'}
              </div>
              <Link href="/settings" role="menuitem" onClick={() => setMenuOpen(false)}>
                <Settings size={15} /> Settings
              </Link>
              <Link href="/sessions" role="menuitem" onClick={() => setMenuOpen(false)}>
                <Monitor size={15} /> Profile &amp; sessions
              </Link>
              <Link href="/users" role="menuitem" onClick={() => setMenuOpen(false)}>
                <UserRound size={15} /> Users
              </Link>
              <div className="sep" />
              <button type="button" role="menuitem" className="danger" onClick={handleLogout}>
                <LogOut size={15} /> Sign out
              </button>
            </div>
          ) : null}
        </div>
      </header>
      <CommandPalette open={palette} onClose={() => setPalette(false)} />
    </>
  );
}
