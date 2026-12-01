# Security Policy

## Local-First Guarantee

`dicomguard` executes 100% locally in Node.js or client-side in your browser tab with zero runtime dependencies and zero network requests. Raw patient tags are masked before appearing in CLI tables, SARIF, JUnit XML, or Markdown audit reports.

## Reporting a Vulnerability

If you discover a DICOM Part 10 parsing issue, UID derivation bug, or metadata leak:

- Email `tranhoangtu.it@gmail.com` or open a private GitHub Security Advisory on `tranhoangtu-it/dicomguard`.
- Never attach real patient `.dcm` imaging files in public issues; use synthetic buffers generated via `dicomguard sample`.
