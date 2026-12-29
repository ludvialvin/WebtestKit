/** Konfigurasi Tailwind untuk build terkompilasi (mengganti Play CDN). */
module.exports = {
  darkMode: "class",
  content: ["./app/templates/**/*.html", "./app/**/*.py"],
  theme: {
    extend: {
      fontFamily: {
        sans: ["Inter", "ui-sans-serif", "system-ui", "-apple-system", "Segoe UI", "Roboto", "sans-serif"],
        mono: ["ui-monospace", "SFMono-Regular", "Menlo", "Consolas", "monospace"],
      },
      colors: {
        brand: {
          50: "#ecfeff", 100: "#cffafe", 200: "#a5f3fc", 300: "#67e8f9",
          400: "#22d3ee", 500: "#0ea5e9", 600: "#0284c7", 700: "#0369a1",
        },
      },
    },
  },
  plugins: [],
};
