import { create } from 'zustand';
import { persist } from 'zustand/middleware';
import { authApi, AuthUser, isMfaChallenge, LoginResponse, MfaChallenge } from '@/lib/api/auth';

interface AuthStore {
  user: AuthUser | null;
  accessToken: string | null;
  refreshToken: string | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  error: string | null;
  hasHydrated: boolean;

  // Actions
  /** Resolves to the MFA challenge when the password step is not enough, else null (signed in). */
  login: (username: string, password: string) => Promise<MfaChallenge | null>;
  completeLogin: (response: LoginResponse) => void;
  /** Resolves to the identity provider's logout URL when a SAML session has to be ended there. */
  logout: () => Promise<string | null>;
  refreshAccessToken: () => Promise<void>;
  setUser: (user: AuthUser | null) => void;
  clearError: () => void;
  setHasHydrated: (value: boolean) => void;
}

export const useAuthStore = create<AuthStore>()(
  persist(
    (set, get) => ({
      user: null,
      accessToken: null,
      refreshToken: null,
      isAuthenticated: false,
      isLoading: false,
      error: null,
      hasHydrated: false,

      login: async (username: string, password: string) => {
        set({ isLoading: true, error: null });
        
        try {
          const response = await authApi.login({ username, password });
          if (isMfaChallenge(response)) {
            set({ isLoading: false });
            return response;
          }
          get().completeLogin(response);
          return null;
        } catch (error: any) {
          set({
            error: error.message || 'Login failed',
            isLoading: false,
            isAuthenticated: false,
          });
          throw error;
        }
      },

      completeLogin: (response: LoginResponse) => {
        set({
          accessToken: response.access_token,
          refreshToken: response.refresh_token,
          user: {
            user_id: response.user_id,
            username: response.username,
            role: response.role,
            permissions: [], // Will be fetched separately if needed
          },
          isAuthenticated: true,
          isLoading: false,
          error: null,
        });
      },

      logout: async () => {
        // Clear local state first: if the API call below triggers a redirect
        // (or the page unloads), the persisted isAuthenticated flag must
        // already be false, or the next page load re-verifies a dead session.
        set({
          user: null,
          accessToken: null,
          refreshToken: null,
          isAuthenticated: false,
          error: null,
        });

        try {
          return (await authApi.logout())?.saml_logout_url || null;
        } catch (error) {
          console.error('Logout error:', error);
          return null;
        }
      },

      refreshAccessToken: async () => {
        try {
          const response = await authApi.refreshToken();
          set({ accessToken: response.access_token });
        } catch (error: any) {
          // Refresh failed - logout user
          get().logout();
          throw error;
        }
      },

      setUser: (user: AuthUser | null) => {
        set({ user, isAuthenticated: !!user });
      },

      clearError: () => {
        set({ error: null });
      },

      setHasHydrated: (value: boolean) => {
        set({ hasHydrated: value });
      },
    }),
    {
      name: 'auth-storage',
      onRehydrateStorage: () => (state) => {
        state?.setHasHydrated(true);
      },
      // accessToken/refreshToken are deliberately excluded from persistence.
      // The backend already sets them as httpOnly cookies on login/refresh
      // (see siorf/api/routers/auth.py), so REST calls never need the raw
      // token in JS at all. Keeping tokens out of localStorage removes the
      // main payoff of an XSS bug on this app in particular — a tool whose
      // whole purpose is rendering attacker-supplied strings (scan findings,
      // payloads, evidence) throughout its UI. accessToken is still kept in
      // memory only (not persisted) because the WebSocket handshake can't
      // rely on the cookie the same way a fetch/axios request can — it's
      // passed as a URL query param instead (see lib/api/websocket.ts) — so
      // it needs to be readable from the store during the session, just
      // never written to disk.
      partialize: (state) => ({
        user: state.user,
        isAuthenticated: state.isAuthenticated,
      }),
    }
  )
);

