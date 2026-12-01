# Contributing to `dicomguard`

Contributions to DICOM Part 10 binary parsing, NEMA PS3.15 confidentiality profiles, private tag dictionaries, and burned-in PHI risk detection are welcome!

## Development Workflow

```bash
npm install
npm run lint
npm run typecheck
npm run test:run
npm run build:web
```

## Guidelines

- Keep **0 runtime dependencies** (`dependencies: {}` in `package.json`).
- Keep `src/index.ts`, `src/browser.ts`, `src/dicom-binary.ts`, and `src/deidentify.ts` completely free of `node:*` imports so `npm run build:web` produces a clean client-side bundle.
- Never commit real clinical DICOM studies; construct synthetic DICOM Part 10 test buffers only.
- Preserve `7FE0,0010` `PixelData` byte-for-byte across both native and encapsulated compressed transfer syntaxes.
