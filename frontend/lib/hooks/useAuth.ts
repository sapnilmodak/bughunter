import { useEffect, useState } from 'react';
import { useAuthStore } from '@/lib/store/authStore';
import { authApi } from '@/lib/api/auth';

export function useAuth() {
  const [isVerifying, setIsVerifying] = useState(false);
  const {
    user,
    isAuthenticated,
    isLoading,
    error,
    hasHydrated,
    login,
    completeLogin,
    logout,
    refreshAccessToken,
    setUser,
    clearError,
  } = useAuthStore();

  // A persisted Zustand flag is only a hint. Always verify the token/cookie
  // with the API before protected dashboard pages are allowed to render.
  useEffect(() => {
    if (!hasHydrated) return;

    if (!isAuthenticated) {
      setIsVerifying(false);
      return;
    }

    let cancelled = false;
    setIsVerifying(true);
    authApi
      .getCurrentUser()
      .then((currentUser) => {
        if (!cancelled) {
          setUser(currentUser);
        }
      })
      .catch(() => {
        if (!cancelled) {
          logout();
        }
      })
      .finally(() => {
        if (!cancelled) {
          setIsVerifying(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [hasHydrated, isAuthenticated, setUser, logout]);

  // Auto-refresh token before expiry
  useEffect(() => {
    if (!isAuthenticated) return;

    const interval = setInterval(() => {
      // Refresh token every 5 minutes
      refreshAccessToken().catch(console.error);
    }, 5 * 60 * 1000);

    return () => clearInterval(interval);
  }, [isAuthenticated, refreshAccessToken]);

  return {
    user,
    isAuthenticated,
    isLoading: !hasHydrated || isLoading || isVerifying,
    error,
    login,
    completeLogin,
    logout,
    clearError,
  };
}

