import type { Metadata, Viewport } from 'next';
import './globals.css';
import './console.css';
import './console-kit.css';
import './landing.css';
import './shell-v2.css';
import './themes.css';
import { Providers } from './providers';

export const viewport: Viewport = {
  width: 'device-width',
  initialScale: 1,
  viewportFit: 'cover',
  themeColor: [
    { media: '(prefers-color-scheme: dark)', color: '#0e0e14' },
    { media: '(prefers-color-scheme: light)', color: '#f5f5f9' },
  ],
};

export const metadata: Metadata = {
  title: 'ANAVESHAK — Security intelligence for modern attack surfaces',
  description:
    'Unified vulnerability scanning, live telemetry, and analytics. See exposure before attackers do—built for AppSec, SOC, and DevSecOps teams.',
  manifest: '/manifest.json',
  icons: {
    icon: '/icon.png',
    shortcut: '/icon.png',
    apple: '/anaveshak-logo.png',
  },
  appleWebApp: {
    capable: true,
    title: 'ANAVESHAK',
    statusBarStyle: 'black-translucent',
  },
  other: {
    'mobile-web-app-capable': 'yes',
  },
  formatDetection: {
    telephone: false,
  },
  openGraph: {
    title: 'ANAVESHAK — Security intelligence for modern attack surfaces',
    description:
      'Unified vulnerability scanning, live telemetry, and analytics for AppSec, SOC, and DevSecOps.',
    type: 'website',
    locale: 'en_US',
    siteName: 'ANAVESHAK',
  },
  twitter: {
    card: 'summary_large_image',
    title: 'ANAVESHAK — Security intelligence',
    description:
      'Unified vulnerability scanning, live telemetry, and analytics. See exposure before attackers do.',
  },
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" className="scroll-smooth" suppressHydrationWarning>
      <head>
        <script
          dangerouslySetInnerHTML={{
            __html: `
              (function() {
                try {
                  const stored = localStorage.getItem('ui-storage');
                  const root = document.documentElement;
                  
                  if (stored) {
                    const parsed = JSON.parse(stored);
                    // Zustand persist stores { state: { theme, ... }, version }
                    const theme = parsed?.state?.theme || parsed?.theme || 'dark';
                    
                    if (theme === 'auto') {
                      const isDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
                      root.classList.remove('dark', 'light', 'genz', 'nextgen', 'formal');
                      root.classList.add(isDark ? 'dark' : 'light');
                      root.setAttribute('data-theme', isDark ? 'dark' : 'light');
                    } else {
                      root.classList.remove('dark', 'light', 'genz', 'nextgen', 'formal');
                      root.classList.add(theme);
                      root.setAttribute('data-theme', theme);
                    }
                  } else {
                    root.classList.remove('dark', 'light', 'genz', 'nextgen', 'formal');
                    root.classList.add('dark');
                    root.setAttribute('data-theme', 'dark');
                  }
                } catch (e) {
                  const root = document.documentElement;
                  root.classList.remove('dark', 'light', 'genz', 'nextgen', 'formal');
                  root.classList.add('dark');
                  root.setAttribute('data-theme', 'dark');
                }
              })();
            `,
          }}
        />
      </head>
      <body className="min-h-dvh touch-manipulation antialiased">
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}

