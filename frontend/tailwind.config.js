/** @type {import('tailwindcss').Config} */

// Every brand/surface colour resolves to an RGB channel triplet defined in
// app/globals.css (dark + light). The `<alpha-value>` form keeps opacity
// modifiers such as `bg-accent/10` or `border-neon-cyan/50` working.
const ch = (name) => `rgb(var(--c-${name}) / <alpha-value>)`;

// Tailwind's stock hues re-tuned to traditional Japanese colours so every page
// (badges, alerts, severity chips) sits in the same palette as the console.
// Each scale is built from one 500 swatch by mixing toward washi white / sumi black.
function scale(hex) {
  const n = parseInt(hex.slice(1), 16);
  const rgb = [(n >> 16) & 255, (n >> 8) & 255, n & 255];
  const mix = (to, t) =>
    '#' + rgb.map((c, i) => Math.round(c + (to[i] - c) * t).toString(16).padStart(2, '0')).join('');
  const W = [255, 251, 244];
  const K = [16, 12, 10];
  return {
    50: mix(W, 0.92), 100: mix(W, 0.84), 200: mix(W, 0.68), 300: mix(W, 0.48), 400: mix(W, 0.24),
    500: hex, 600: mix(K, 0.16), 700: mix(K, 0.32), 800: mix(K, 0.48), 900: mix(K, 0.62), 950: mix(K, 0.74),
  };
}
const jp = {
  red: scale('#d9455f'), // 紅 kurenai
  rose: scale('#e0607e'), // 薔薇 bara
  orange: scale('#e8743f'), // 柿 kaki
  amber: scale('#d9a23a'), // 山吹 yamabuki
  yellow: scale('#d6b84a'), // 黄檗 kihada
  lime: scale('#8daa45'), // 萌黄 moegi
  green: scale('#5a9e5c'), // 抹茶 matcha
  emerald: scale('#3e9e74'), // 若竹 wakatake
  teal: scale('#3a8f86'), // 青磁 seiji
  cyan: scale('#3a9db0'), // 浅葱 asagi
  sky: scale('#4a8fc0'), // 縹 hanada
  blue: scale('#3f69b0'), // 藍 ai
  indigo: scale('#3e4f9e'), // 紺 kon
  violet: scale('#8a73c9'), // 藤 fuji
  purple: scale('#8e5db8'), // 菫 sumire
  fuchsia: scale('#c0508f'), // 牡丹 botan
  pink: scale('#e37e9c'), // 桜 sakura
};

module.exports = {
  darkMode: 'class',
  content: [
    './pages/**/*.{js,ts,jsx,tsx,mdx}',
    './components/**/*.{js,ts,jsx,tsx,mdx}',
    './app/**/*.{js,ts,jsx,tsx,mdx}',
  ],
  theme: {
    extend: {
      colors: {
        ...jp,
        // ANAVESHAK brand: shu-kaki vermilion accent on sumi ink / washi paper.
        accent: ch('accent'),
        'accent-light': ch('accent-strong'),
        'accent-dark': ch('accent-strong'),
        // Legacy aliases kept so existing className references keep compiling —
        // use 'accent' or the surface/text tokens in new code.
        saffron: ch('accent'),
        'saffron-light': ch('accent-strong'),
        'saffron-dark': ch('accent-strong'),
        'hindu-green': ch('green'),
        'hindu-green-light': ch('green'),
        'hindu-green-dark': ch('green'),
        'hindu-white': '#FFFFFF',
        'neon-cyan': ch('accent'),
        'electric-blue': ch('green'),
        'neon-purple': ch('accent'),
        'hot-pink': ch('accent-strong'),

        gold: ch('gold'),
        // Theme-flipping overlays: use instead of white/N and black/N so light mode works.
        veil: ch('veil'),
        shade: ch('shade'),

        // Surfaces
        'deep-space': ch('bg'),
        'dark-navy': ch('surface'),
        'glass-surface': ch('surface'),

        // Text
        'text-primary': ch('text'),
        'text-secondary': ch('text-2'),
        'text-muted': ch('muted'),

        // Status
        success: ch('green'),
        warning: ch('amber'),
        error: ch('red'),
        info: ch('blue'),

        // Severity
        critical: ch('red'),
        high: '#ea8a4f',
        medium: ch('amber'),
        low: ch('green'),
        'info-severity': ch('blue'),
      },
      fontFamily: {
        heading: ['Inter', 'Segoe UI', 'system-ui', 'sans-serif'],
        body: ['Inter', 'Segoe UI', 'system-ui', 'sans-serif'],
        jp: ['Noto Serif JP', 'Yu Mincho', 'Hiragino Mincho ProN', 'serif'],
        code: ['JetBrains Mono', 'Cascadia Code', 'Consolas', 'monospace'],
      },
      fontSize: {
        display: '3.5rem',
        h1: '2.5rem',
        h2: '2rem',
        h3: '1.5rem',
        h4: '1.25rem',
        body: '1rem',
        small: '0.875rem',
      },
      borderRadius: {
        lg: '10px',
        xl: '14px',
      },
      boxShadow: {
        glass: 'var(--shadow-sm)',
      },
    },
  },
  plugins: [],
};
