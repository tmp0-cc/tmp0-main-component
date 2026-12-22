/** @type {import('tailwindcss').Config} */
module.exports = {
    content: [
        '../src/main/resources/templates/**/*.html',
        '../src/main/resources/static/js/**/*.js',
    ],
    // Assembled at runtime ('text-' + color + '-400' in verify.html), so the scanner cannot see them.
    safelist: ['text-emerald-400', 'text-blue-400', 'text-red-400'],
    theme: {
        extend: {
            fontFamily: {
                sans: ['Inter', 'system-ui', 'sans-serif'],
                // Tailwind's default stack, unless the page loads vendor/fonts/jetbrains-mono.css,
                // which sets the variable. Only the paste and snippet pages ship that font.
                mono: ['var(--app-font-mono, ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace)'],
            },
        },
    },
};
