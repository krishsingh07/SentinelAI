/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./frontend/index.html",
    "./frontend/src/**/*.{js,ts,jsx,tsx}",
  ],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        slate: {
          950: 'rgb(var(--sentinel-surface-strong) / <alpha-value>)',
          900: 'rgb(var(--sentinel-card) / <alpha-value>)',
          800: 'rgb(var(--sentinel-surface) / <alpha-value>)',
          700: 'rgb(var(--sentinel-border) / <alpha-value>)',
          600: 'rgb(var(--sentinel-text-muted) / <alpha-value>)',
          500: 'rgb(var(--sentinel-text-muted) / <alpha-value>)',
          400: 'rgb(var(--sentinel-text-secondary) / <alpha-value>)',
          300: 'rgb(var(--sentinel-text-secondary) / <alpha-value>)',
          200: 'rgb(var(--sentinel-text) / <alpha-value>)',
          100: 'rgb(var(--sentinel-text) / <alpha-value>)',
        },
        sentinel: {
          darkest: 'rgb(var(--sentinel-sidebar) / <alpha-value>)',
          bg: 'rgb(var(--sentinel-bg) / <alpha-value>)',
          card: 'rgb(var(--sentinel-card) / <alpha-value>)',
          cardHover: 'rgb(var(--sentinel-surface) / <alpha-value>)',
          panel: 'rgb(var(--sentinel-card) / <alpha-value>)',
          border: 'rgb(var(--sentinel-border) / <alpha-value>)',
          borderLight: 'rgb(var(--sentinel-border) / <alpha-value>)',
          accent: 'rgb(var(--sentinel-accent) / <alpha-value>)',
          purple: '#8B5CF6',
          indigo: '#6366F1',
          cyan: '#06B6D4',
          emerald: 'rgb(var(--sentinel-success) / <alpha-value>)',
          amber: 'rgb(var(--sentinel-warning) / <alpha-value>)',
          rose: 'rgb(var(--sentinel-danger) / <alpha-value>)',
          textMuted: 'rgb(var(--sentinel-text-secondary) / <alpha-value>)',
          textSecondary: 'rgb(var(--sentinel-text) / <alpha-value>)',
        }
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'BlinkMacSystemFont', 'Segoe UI', 'Roboto', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'Consolas', 'monospace']
      },
      boxShadow: {
        'glow-sm': '0 0 15px -3px rgba(59, 130, 246, 0.15)',
        'glow-md': '0 0 25px -5px rgba(99, 102, 241, 0.2)',
        'glow-purple': '0 0 25px -5px rgba(139, 92, 246, 0.2)',
        'glow-emerald': '0 0 20px -5px rgba(16, 185, 129, 0.2)',
        'glow-rose': '0 0 20px -5px rgba(239, 68, 68, 0.2)',
      }
    },
  },
  plugins: [],
}
