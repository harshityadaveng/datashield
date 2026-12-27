/** @type {import('tailwindcss').Config} */
module.exports = {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        ds: {
          bg: "#0B0D12",
          sidebar: "#111620",
          card: "#141923",
          surface: "#1C2431",
          input: "#191F2A",
          primary: "#4169E1",
          secondary: "#0B3DA3",
          success: "#35C98A",
          warning: "#F0B64C",
          danger: "#EF5350",
          text: "#FFFFFF",
          muted: "#929BAA",
          border: "#252D3A",
        },
      },
      fontFamily: {
        sans: [
          "-apple-system",
          "BlinkMacSystemFont",
          "Segoe UI Variable",
          "Segoe UI",
          "Inter",
          "Roboto",
          "sans-serif",
        ],
        mono: [
          "Cascadia Code",
          "JetBrains Mono",
          "ui-monospace",
          "SFMono-Regular",
          "Consolas",
          "monospace",
        ],
      },
    },
  },
  plugins: [],
};
