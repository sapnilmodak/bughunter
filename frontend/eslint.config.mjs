// Flat config for ESLint 9. `next lint` no longer exists in Next 16, so
// `npm run lint` calls ESLint directly.
import nextCoreWebVitals from 'eslint-config-next/core-web-vitals';

const config = [
  {
    ignores: ['.next/**', 'node_modules/**', 'out/**', 'coverage/**', 'test-results/**', 'playwright-report/**', 'next-env.d.ts', '.verify-*'],
  },
  ...nextCoreWebVitals,
  {
    rules: {
      'react/no-unescaped-entities': 'off',
      '@next/next/no-img-element': 'warn',
      // Existing code violates these (121 findings on 2026-11-26), so they are
      // reported without failing CI. Promote each back to 'error' once its
      // count reaches zero. Everything else, including rules-of-hooks, fails.
      'react-hooks/set-state-in-effect': 'warn',
      'react-hooks/purity': 'warn',
      'react-hooks/refs': 'warn',
      'react-hooks/immutability': 'warn',
      'react-hooks/static-components': 'warn',
      '@next/next/no-html-link-for-pages': 'warn',
    },
  },
];

export default config;
