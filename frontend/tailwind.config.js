/** @type {import('tailwindcss').Config} */
export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        soc: {
          bg: "#070b14",
          surface: "#0d1424",
          panel: "#111b30",
          border: "#1e2d4a",
          accent: "#38bdf8",
        },
      },
    },
  },
  plugins: [],
};
