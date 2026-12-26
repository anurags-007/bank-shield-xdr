/** @type {import('tailwindcss').Config} */
export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: ['"Inter"', '"Open Sans"', '"Segoe UI"', "system-ui", "-apple-system", "sans-serif"],
        mono: [
          '"JetBrains Mono"',
          '"Cascadia Code"',
          "ui-monospace",
          "SFMono-Regular",
          "Menlo",
          "Consolas",
          "monospace",
        ],
      },
      colors: {
        bs: {
          app: "var(--bs-bg-app)",
          sidebar: "var(--bs-bg-sidebar)",
          header: "var(--bs-bg-header)",
          panel: "var(--bs-bg-panel)",
          elevated: "var(--bs-bg-elevated)",
          tableHeader: "var(--bs-bg-table-header)",
          hover: "var(--bs-bg-hover)",
          border: "var(--bs-border)",
          primary: "var(--bs-text-primary)",
          secondary: "var(--bs-text-secondary)",
          muted: "var(--bs-text-muted)",
          accent: "var(--bs-accent)",
          accentSecondary: "var(--bs-accent-secondary)",
          navSelected: "var(--bs-nav-selected)",
          critical: "var(--bs-critical)",
          high: "var(--bs-high)",
          medium: "var(--bs-medium)",
          low: "var(--bs-low)",
          info: "var(--bs-info)",
          success: "var(--bs-success)",
        },
        soc: {
          bg: "var(--bs-bg-app)",
          surface: "var(--bs-bg-panel)",
          panel: "var(--bs-bg-elevated)",
          border: "var(--bs-border)",
          accent: "var(--bs-accent)",
        },
      },
    },
  },
  plugins: [],
};
