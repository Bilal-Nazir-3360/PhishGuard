/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx,ts,tsx}'],
  theme: {
    extend: {
      colors: {
        brand: {
          50: '#eef4ff',
          100: '#dbe7ff',
          200: '#bfd3ff',
          300: '#93b4ff',
          400: '#6089ff',
          500: '#3c62f5',
          600: '#2845db',
          700: '#2037b0',
          800: '#1f318a',
          900: '#1e2e6e',
        },
      },
      fontFamily: {
        sans: [
          'Inter',
          'ui-sans-serif',
          'system-ui',
          '-apple-system',
          'Segoe UI',
          'Roboto',
          'sans-serif',
        ],
      },
      boxShadow: {
        card: '0 6px 24px -8px rgba(15, 23, 42, 0.15)',
      },
    },
  },
  plugins: [],
};
