/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: [
          "Inter",
          "-apple-system",
          "BlinkMacSystemFont",
          "Segoe UI",
          "Roboto",
          "sans-serif",
        ],
        mono: ["JetBrains Mono", "SFMono-Regular", "Menlo", "Consolas", "monospace"],
      },
      colors: {
        // ECDAT security-operations dark shell. Named by role, not by hue,
        // so component code reads as intent ("bg-surface-raised") rather
        // than a color value that would need re-deriving if the palette
        // is retuned later.
        base: {
          950: "#05070a",
          900: "#0a0e14",
          800: "#0f141c",
        },
        surface: {
          DEFAULT: "#0d1219",
          raised: "#121924",
          overlay: "#182231",
        },
        border: {
          DEFAULT: "#1f2937",
          subtle: "#161d29",
          strong: "#2d3b4f",
        },
        ink: {
          primary: "#e6ebf2",
          secondary: "#9aa8bc",
          muted: "#647089",
          faint: "#3f4a5e",
        },
        accent: {
          DEFAULT: "#3ba7ff",
          soft: "#1c3a52",
        },
        // Severity / risk scale -- consistent across every badge/indicator.
        severity: {
          low: "#3fb984",
          medium: "#e0a940",
          high: "#e0733f",
          critical: "#e5484d",
          unknown: "#647089",
        },
        // Confidence scale (deliberately distinct hues from severity, so the
        // two dimensions are never visually confused with one another).
        confidence: {
          confirmed: "#3fb984",
          probable: "#5b9bd5",
          possible: "#c9a24b",
          unknown: "#647089",
        },
      },
      boxShadow: {
        panel: "0 1px 2px rgba(0,0,0,0.4), 0 0 0 1px rgba(255,255,255,0.02) inset",
      },
    },
  },
  plugins: [],
};
