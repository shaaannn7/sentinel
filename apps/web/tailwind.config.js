/** @type {import('tailwindcss').Config} */
module.exports = {
  content: [
    './pages/**/*.{js,ts,jsx,tsx}',
    './src/**/*.{js,ts,jsx,tsx}',
  ],
  theme: {
    extend: {
      colors: {
        // Obsidian Command Core Tokens
        obsidian: {
          bg: '#0B0F14',
          surface: '#111720',
          raised: '#151D28',
          hover: '#1B2532',
          borderSubtle: '#26313F',
          borderStrong: '#344355',
          textPrimary: '#F2F5F8',
          textSecondary: '#A7B3C2',
          textMuted: '#7D8B9B',
          accent: '#72E3C4',
        },
        bg: {
          primary: '#0B0F14',
          secondary: '#111720',
          tertiary: '#151D28',
          elevated: '#1B2532',
        },
        border: {
          default: '#26313F',
          subtle: '#1C2634',
          strong: '#344355',
        },
        text: {
          primary: '#F2F5F8',
          secondary: '#A7B3C2',
          muted: '#7D8B9B',
        },
        accent: {
          primary: '#72E3C4',
          cyan: '#72E3C4',
          mint: '#72E3C4',
          blue: '#38BDF8',
          amber: '#F59E0B',
          green: '#10B981',
          red: '#EF4444',
          purple: '#A78BFA',
        },
        severity: {
          low: '#10B981',
          medium: '#F59E0B',
          high: '#F97316',
          critical: '#EF4444',
        },
        threat: {
          safe: '#10B981',
          suspicious: '#F59E0B',
          spam: '#FBBF24',
          phishing: '#F97316',
          malicious: '#EF4444',
          unknown: '#64748B',
        },
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'Menlo', 'monospace'],
      },
      boxShadow: {
        'subtle': '0 1px 2px 0 rgba(0, 0, 0, 0.35)',
        'elevated': '0 4px 16px -2px rgba(0, 0, 0, 0.45)',
        'glow-accent': '0 0 20px -5px rgba(114, 227, 196, 0.15)',
        'glow-danger': '0 0 20px -5px rgba(239, 68, 68, 0.15)',
      },
    },
  },
  plugins: [],
};