'use client';

import { useEffect } from 'react';
import { createPortal } from 'react-dom';
import { usePathname } from 'next/navigation';
import { useUIStore } from '@/lib/store/uiStore';
import { SidebarPanel } from './Sidebar';

/** Below 1024px the rail is hidden; the same sidebar opens as a drawer instead. */
export function MobileSidebar() {
  const pathname = usePathname();
  const isOpen = useUIStore((s) => s.mobileNavOpen);
  const closeMobileNav = useUIStore((s) => s.closeMobileNav);

  useEffect(() => {
    closeMobileNav();
  }, [pathname, closeMobileNav]);

  useEffect(() => {
    if (!isOpen) return;
    document.body.style.overflow = 'hidden';
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && closeMobileNav();
    window.addEventListener('keydown', onKey);
    return () => {
      document.body.style.overflow = '';
      window.removeEventListener('keydown', onKey);
    };
  }, [isOpen, closeMobileNav]);

  if (!isOpen || typeof document === 'undefined') return null;

  return createPortal(
    <div
      className="overlay"
      style={{ placeItems: 'stretch start', padding: 0 }}
      onMouseDown={(e) => e.target === e.currentTarget && closeMobileNav()}
    >
      <aside className="sidebar drawer-nav" role="dialog" aria-modal="true" aria-label="Navigation menu">
        <SidebarPanel onNavigate={closeMobileNav} />
      </aside>
    </div>,
    document.body
  );
}
