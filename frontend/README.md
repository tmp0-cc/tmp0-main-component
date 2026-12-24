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

## Testing the privacy tools

`node --test frontend/tools.test.mjs` from the repository root. It needs Node, but no packages.

## Vendored libraries

They live in `src/main/resources/static/vendor`, unmodified except for the note at the end of
`fonts/jetbrains-mono.css`.

| Library | Version | Source |
|---|---|---|
| JSZip | 3.10.2 | npm `jszip` |
| argon2-browser | 1.18.0 | npm `argon2-browser` |
| qr-code-styling | 1.9.2 | npm `qr-code-styling` |
| Font Awesome Free | 6.5.1 | npm `@fortawesome/fontawesome-free` |
| hash-wasm | 4.13.0 | npm `hash-wasm`, only the four builds in use |
| pdf-lib | 1.17.1 | npm `pdf-lib` |
| PDF.js | 6.5.438 | npm `pdfjs-dist`, the legacy build |
| EFF large wordlist | 2016-07-18 | https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt |
| Prism | 1.30.0 | npm `prismjs`; `prism.min.js` from cdnjs, which is its only source for that build |
| Inter, JetBrains Mono | as served by Google Fonts | Google Fonts CSS and font files, requested with a current Chrome user agent |

The npm tarballs were checked against the registry's sha512 when they were added.

To update a library, add the new version in its own versioned directory and change the paths in
the templates. Do not overwrite a version in place: browsers cache these files for 30 days.
