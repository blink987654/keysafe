# Contributing to KeySafe

Thanks for helping make Bitcoin recovery safer.

## Local Development

```bash
npm run dev
```

Then open:

```text
http://127.0.0.1:5174/
```

The prototype has no runtime dependencies. It is a static browser app served locally.

## Contribution Principles

- Keep wallet files, seeds, private keys, and password hints out of commits, tests, issues, and screenshots.
- Prefer deterministic local analysis over cloud services.
- Use synthetic fixtures for tests and demos.
- Keep the scanner conservative: false positives are acceptable when the safe action is clear; false confidence is dangerous.
- Do not add password cracking, brute-force recovery, transaction signing, or cloud-upload behavior without an explicit design review.

## Good First Contributions

- Add wallet artifact rules for historical Bitcoin wallets.
- Improve safe-action guidance.
- Add synthetic demo fixtures.
- Add browser tests around scan classification and report export.
- Improve accessibility and responsive layout.
