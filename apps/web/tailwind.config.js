/** @type {import('tailwindcss').Config} */
module.exports = {
  content: [
    './pages/**/*.{js,ts,jsx,tsx}',
    './src/**/*.{js,ts,jsx,tsx}',
  ],
  theme: {
    extend: {
      colors: {
        /* Semantic Design System Tokens */
        surface: {
          DEFAULT: 'rgb(var(--bg-surface-rgb) / <alpha-value>)',
          raised: 'rgb(var(--bg-surface-raised-rgb) / <alpha-value>)',
          elevated: 'rgb(var(--bg-surface-elevated-rgb) / <alpha-value>)',
          inset: 'rgb(var(--bg-surface-inset-rgb) / <alpha-value>)',
        },
        line: {
          subtle: 'rgb(var(--border-subtle-rgb) / <alpha-value>)',
          DEFAULT: 'rgb(var(--border-default-rgb) / <alpha-value>)',
          control: 'rgb(var(--border-control-rgb) / <alpha-value>)',
          strong: 'rgb(var(--border-strong-rgb) / <alpha-value>)',
        },
        ink: {
          primary: 'rgb(var(--text-primary-rgb) / <alpha-value>)',
          secondary: 'rgb(var(--text-secondary-rgb) / <alpha-value>)',
          muted: 'rgb(var(--text-muted-rgb) / <alpha-value>)',
        },
        focusRing: 'rgb(var(--focus-ring-rgb) / <alpha-value>)',
        'focus-ring': 'rgb(var(--focus-ring-rgb) / <alpha-value>)',
        verdict: {
          malicious: {
            fg: 'var(--verdict-malicious-fg)',
            bg: 'var(--verdict-malicious-bg)',
            border: 'var(--verdict-malicious-border)',
            accent: 'rgb(var(--verdict-malicious-accent-rgb) / <alpha-value>)',
          },
          phishing: {
            fg: 'var(--verdict-phishing-fg)',
            bg: 'var(--verdict-phishing-bg)',
            border: 'var(--verdict-phishing-border)',
            accent: 'rgb(var(--verdict-phishing-accent-rgb) / <alpha-value>)',
          },
          suspicious: {
            fg: 'var(--verdict-suspicious-fg)',
            bg: 'var(--verdict-suspicious-bg)',
            border: 'var(--verdict-suspicious-border)',
            accent: 'rgb(var(--verdict-suspicious-accent-rgb) / <alpha-value>)',
          },
          benign: {
            fg: 'var(--verdict-benign-fg)',
            bg: 'var(--verdict-benign-bg)',
            border: 'var(--verdict-benign-border)',
            accent: 'rgb(var(--verdict-benign-accent-rgb) / <alpha-value>)',
          },
          unknown: {
            fg: 'var(--verdict-unknown-fg)',
            bg: 'var(--verdict-unknown-bg)',
            border: 'var(--verdict-unknown-border)',
            accent: 'rgb(var(--verdict-unknown-accent-rgb) / <alpha-value>)',
          },
        },
        status: {
          info: {
            fg: 'var(--status-info-fg)',
            bg: 'var(--status-info-bg)',
            border: 'var(--status-info-border)',
          },
          success: {
            fg: 'var(--status-success-fg)',
            bg: 'var(--status-success-bg)',
            border: 'var(--status-success-border)',
          },
          warning: {
            fg: 'var(--status-warning-fg)',
            bg: 'var(--status-warning-bg)',
            border: 'var(--status-warning-border)',
          },
          error: {
            fg: 'var(--status-error-fg)',
            bg: 'var(--status-error-bg)',
            border: 'var(--status-error-border)',
          },
        },
        accent: {
          DEFAULT: 'rgb(var(--accent-rgb) / <alpha-value>)',
          hover: 'rgb(var(--accent-hover-rgb) / <alpha-value>)',
          fg: 'rgb(var(--accent-fg-rgb) / <alpha-value>)',
          fill: 'rgb(var(--accent-fill-rgb) / <alpha-value>)',
          'fill-hover': 'rgb(var(--accent-fill-hover-rgb) / <alpha-value>)',
          'fill-fg': 'rgb(var(--accent-fill-fg-rgb) / <alpha-value>)',
          /* Backwards-compatible legacy aliases mapped onto semantic tokens */
          primary: 'rgb(var(--accent-rgb) / <alpha-value>)',
          cyan: 'rgb(var(--accent-rgb) / <alpha-value>)',
          mint: 'rgb(var(--accent-rgb) / <alpha-value>)',
          blue: 'rgb(var(--accent-rgb) / <alpha-value>)',
          amber: 'rgb(var(--verdict-suspicious-accent-rgb) / <alpha-value>)',
          green: 'rgb(var(--verdict-benign-accent-rgb) / <alpha-value>)',
          red: 'rgb(var(--verdict-malicious-accent-rgb) / <alpha-value>)',
          purple: 'rgb(var(--accent-rgb) / <alpha-value>)',
        },
        chart: {
          1: 'rgb(var(--chart-1-rgb) / <alpha-value>)',
          2: 'rgb(var(--chart-2-rgb) / <alpha-value>)',
          3: 'rgb(var(--chart-3-rgb) / <alpha-value>)',
        },

        /* Backwards-compatible legacy palette keys (migrated out in Stages 2-5) */
        bg: {
          primary: 'rgb(var(--bg-surface-rgb) / <alpha-value>)',
          secondary: 'rgb(var(--bg-surface-raised-rgb) / <alpha-value>)',
          tertiary: 'rgb(var(--bg-surface-elevated-rgb) / <alpha-value>)',
          elevated: 'rgb(var(--bg-surface-elevated-rgb) / <alpha-value>)',
          hover: 'rgb(var(--bg-surface-elevated-rgb) / <alpha-value>)',
        },
        border: {
          default: 'rgb(var(--border-default-rgb) / <alpha-value>)',
          subtle: 'rgb(var(--border-subtle-rgb) / <alpha-value>)',
          strong: 'rgb(var(--border-strong-rgb) / <alpha-value>)',
        },
        text: {
          primary: 'rgb(var(--text-primary-rgb) / <alpha-value>)',
          secondary: 'rgb(var(--text-secondary-rgb) / <alpha-value>)',
          muted: 'rgb(var(--text-muted-rgb) / <alpha-value>)',
          tertiary: 'rgb(var(--text-muted-rgb) / <alpha-value>)',
        },
        severity: {
          low: 'rgb(var(--verdict-benign-accent-rgb) / <alpha-value>)',
          medium: 'rgb(var(--verdict-suspicious-accent-rgb) / <alpha-value>)',
          high: 'rgb(var(--verdict-phishing-accent-rgb) / <alpha-value>)',
          critical: 'rgb(var(--verdict-malicious-accent-rgb) / <alpha-value>)',
        },
        threat: {
          safe: 'rgb(var(--verdict-benign-accent-rgb) / <alpha-value>)',
          suspicious: 'rgb(var(--verdict-suspicious-accent-rgb) / <alpha-value>)',
          spam: 'rgb(var(--verdict-suspicious-accent-rgb) / <alpha-value>)',
          phishing: 'rgb(var(--verdict-phishing-accent-rgb) / <alpha-value>)',
          malicious: 'rgb(var(--verdict-malicious-accent-rgb) / <alpha-value>)',
          unknown: 'rgb(var(--verdict-unknown-accent-rgb) / <alpha-value>)',
        },
      },
      fontFamily: {
        sans: ['var(--font-sans)'],
        mono: ['var(--font-mono)'],
      },
      fontSize: {
        xs: ['var(--text-xs)', { lineHeight: '1.4' }],
        sm: ['var(--text-sm)', { lineHeight: '1.5' }],
        base: ['var(--text-base)', { lineHeight: '1.5' }],
        lg: ['var(--text-lg)', { lineHeight: '1.45' }],
        xl: ['var(--text-xl)', { lineHeight: '1.35' }],
        '2xl': ['var(--text-2xl)', { lineHeight: '1.25' }],
        '3xl': ['var(--text-3xl)', { lineHeight: '1.2' }],
      },
      borderRadius: {
        sm: 'var(--radius-sm)',
        md: 'var(--radius-md)',
        lg: 'var(--radius-lg)',
        full: 'var(--radius-full)',
      },
      boxShadow: {
        subtle: 'var(--shadow-sm)',
        elevated: 'var(--shadow-md)',
        modal: 'var(--shadow-lg)',
      },
      transitionDuration: {
        fast: 'var(--duration-fast)',
        base: 'var(--duration-base)',
        slow: 'var(--duration-slow)',
      },
      zIndex: {
        base: 'var(--z-base)',
        sticky: 'var(--z-sticky)',
        topbar: 'var(--z-topbar)',
        sidebar: 'var(--z-sidebar)',
        drawer: 'var(--z-drawer)',
        dialog: 'var(--z-dialog)',
        tooltip: 'var(--z-tooltip)',
        toast: 'var(--z-toast)',
      },
    },
  },
  plugins: [],
};
