'use client';

import { Sidebar, MobileSidebar, Header } from '@/components/layout';
import { useAuth } from '@/lib/hooks/useAuth';
import { useUIStore } from '@/lib/store/uiStore';
import { useRouter } from 'next/navigation';
import { useEffect } from 'react';
import { PageLoader } from '@/components/ui/PageLoader';
import { PreferenceSync } from '@/components/features/preferences/PreferenceSync';
import { AssistantDock } from '@/components/features/sakha/AssistantDock';

export default function DashboardLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  const { isAuthenticated, isLoading } = useAuth();
  const e2eAuthBypass = process.env.NEXT_PUBLIC_E2E_AUTH_BYPASS === 'true';
  const router = useRouter();
  const sidebarCollapsed = useUIStore((state) => state.sidebarCollapsed);

  useEffect(() => {
    if (!e2eAuthBypass && !isLoading && !isAuthenticated) {
      router.push('/login');
    }
  }, [e2eAuthBypass, isAuthenticated, isLoading, router]);

  if (!e2eAuthBypass && isLoading) {
    return <PageLoader label="Verifying your session" />;
  }

  if (!e2eAuthBypass && !isAuthenticated) {
    return null;
  }

  return (
    <div className={`shell ${sidebarCollapsed ? 'collapsed' : ''}`}>
      <Sidebar />
      <div className="main">
        <Header />
        <main className="content" id="content">
          <div className="content-inner">{children}</div>
        </main>
      </div>
      <MobileSidebar />
      <PreferenceSync />
      <AssistantDock />
    </div>
  );
}
