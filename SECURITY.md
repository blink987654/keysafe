# Security Policy

KeySafe is designed to help people identify possible Bitcoin wallet recovery artifacts without exposing secrets.

## Responsible Use

- Do not upload wallet files, seed phrases, private keys, passphrases, or password hints to issue trackers, pull requests, screenshots, chat tools, or hosted demos.
- Do not ask maintainers or contributors to recover funds from secrets you provide.
- Do not run KeySafe against files you do not own or do not have explicit permission to inspect.
- Preserve original files before opening or moving them. Recovery attempts can overwrite or corrupt important evidence.

## Reporting Security Issues

If you find a vulnerability in KeySafe, please do not open a public issue with exploit details or sensitive sample files.

Open a private security advisory on GitHub or contact the repository owner through GitHub. Include:

- A short description of the issue.
- Steps to reproduce using synthetic test data only.
- The expected impact.
- Suggested mitigation, if you have one.

## Project Boundaries

KeySafe v0.1 intentionally does not:

- Crack passwords.
- Brute-force seed phrases.
- Display raw private keys or seed phrases.
- Upload wallet files or recovery material.
- Sign or broadcast transactions.

The safest recovery workflow is local, consent-based, and offline for any file that may contain spendable secrets.
