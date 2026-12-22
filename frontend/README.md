# Frontend assets

The site loads nothing from third-party hosts. The pages where a password is typed and files are
decrypted must not depend on a CDN staying uncompromised, and the CSP in `SecurityHeadersFilter`
now forbids it.

## Rebuilding the CSS

`src/main/resources/static/css/tailwind.css` is generated and committed, so running or building the
app needs no Node. Rebuild it whenever you use a Tailwind class that is not in the file yet.

With Docker, from the repository root:

```
docker run --rm -v "${PWD}:/work" -w /work/frontend node:22-alpine sh -c "npm install --no-audit --no-fund && npm run build"
```

With Node installed: `cd frontend && npm install && npm run build`.

Afterwards bump the `?v=` of `/css/tailwind.css` in the templates, because static files are cached
for 30 days. Class names assembled at runtime are invisible to the scanner and belong in the
`safelist` in `tailwind.config.js`.

## Vendored libraries

They live in `src/main/resources/static/vendor`, unmodified except for the note at the end of
`fonts/jetbrains-mono.css`.

| Library | Version | Source |
|---|---|---|
| JSZip | 3.10.2 | npm `jszip` |
| argon2-browser | 1.18.0 | npm `argon2-browser` |
| qr-code-styling | 1.9.2 | npm `qr-code-styling` |
| Font Awesome Free | 6.5.1 | npm `@fortawesome/fontawesome-free` |
| Prism | 1.30.0 | npm `prismjs`; `prism.min.js` from cdnjs, which is its only source for that build |
| Inter, JetBrains Mono | as served by Google Fonts | Google Fonts CSS and font files, requested with a current Chrome user agent |

The npm tarballs were checked against the registry's sha512 when they were added.

To update a library, add the new version in its own versioned directory and change the paths in
the templates. Do not overwrite a version in place: browsers cache these files for 30 days.
