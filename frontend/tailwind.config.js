/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        critical: '#dc2626',
        high: '#f97316',
        medium: '#eab308',
        low: '#3b82f6',
        info: '#9ca3af',
        secureguard: {
          primary: '#1a1a2e',
          secondary: '#16213e',
          accent: '#0f3460',
        },
      },
    },
  },
  plugins: [],
}
