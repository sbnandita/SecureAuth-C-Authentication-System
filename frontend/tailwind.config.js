/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx,ts,tsx}'],
  theme: {
    extend: {
      colors: {
        navy: {
          950: '#050814',
          900: '#0a0f1f',
          850: '#0f162c',
          800: '#141c38',
          700: '#1e294d',
          600: '#2b3a67',
        },
        cyber: {
          blue: '#3b82f6',
          cyan: '#06b6d4',
          electric: '#38bdf8',
          purple: '#8b5cf6',
          violet: '#7c3aed',
          emerald: '#10b981',
          amber: '#f59e0b',
          rose: '#f43f5e',
        },
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'BlinkMacSystemFont', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'ui-monospace', 'monospace'],
      },
      boxShadow: {
        glow: '0 0 30px rgba(59, 130, 246, 0.2)',
        'glow-purple': '0 0 30px rgba(139, 92, 246, 0.22)',
        card: '0 8px 32px rgba(2, 6, 23, 0.45)',
      },
      animation: {
        'pulse-slow': 'pulse 4s cubic-bezier(0.4, 0, 0.6, 1) infinite',
      },
    },
  },
  plugins: [],
};
