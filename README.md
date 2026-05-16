# KeySafe

Offline Bitcoin custody and recovery assistant.

KeySafe is open source under the MIT License.

KeySafe is a local-first desktop app for people who need help finding old Bitcoin wallet artifacts, understanding whether they may be recoverable, practicing safe recovery, and setting up custody without exposing secrets to cloud AI systems.

## Opportunity

Bitcoin custody is still hard for normal people. The same questions repeat: exchange vs wallet, seed safety, hardware wallet setup, backup verification, card usability, ATMs, merchant acceptance, and what to do when an old drive might contain a wallet.

KeySafe focuses on the high-trust gap between "I might have Bitcoin somewhere" and "I know exactly what I have, what is safe to try, and what recovery path makes sense."

## What It Solves

- Discover likely wallet artifacts across selected local drives and folders.
- Inventory files such as `wallet.dat`, MultiBit data, Electrum wallets, backups, screenshots, and forgotten archive folders.
- Explain recoverability signals in plain English without uploading wallet files, seed phrases, passwords, or private keys.
- Guide users through beginner custody drills: buy a small amount, send a test transaction, wipe and recover a hardware wallet, verify backups, and document a recovery plan.
- Offer a future merchant path for BTCPay and WooCommerce setup decisions across hosted, VPS, and self-hosted options.

## Trust Model

KeySafe is designed around a strict local-first trust boundary:

- Wallet files stay on the user's machine.
- Seed phrases, passwords, xprv values, private keys, and wallet files are never sent to model providers.
- Scanning is opt-in and scoped to selected drives or folders.
- The app should prefer deterministic local analysis over probabilistic AI for sensitive material.
- Any AI-assisted explanation must operate on safe metadata or user-approved redacted summaries only.

## MVP

The first version is a macOS app that:

- Scans a selected drive or folder offline.
- Inventories likely wallet artifacts.
- Classifies findings by wallet type, location, confidence, and next safe action.
- Builds a custody checklist for the user.
- Runs a simulated recovery drill.

V1 explicitly does not crack passwords, brute-force seeds, transmit secrets, or automate risky recovery actions. The trust story comes first.

## Current Prototype

This repo now includes a dependency-free browser MVP that runs locally:

```bash
npm run dev
```

Then open:

```text
http://127.0.0.1:5174/
```

The prototype supports:

- User-selected folder and file scanning.
- Drag-and-drop scanning.
- Wallet artifact classification for Bitcoin Core, Electrum, MultiBit, hardware wallet exports, modern desktop wallets, backup archives, browser/extension data, node configs, and tax/exchange records.
- Redacted detection for seed/private-key/password-adjacent content in small text-like files.
- Confidence scoring, risk labels, safe next actions, and a recovery runway.
- Local JSON and HTML report export with no raw secret contents.

Browser security means KeySafe cannot silently scan a whole disk. The user must explicitly select files or folders. For folder picking, run over `localhost`; `file://` may not expose the full File System Access API.

## Security and Responsible Use

Do not commit, upload, screenshot, or paste real wallet files, seed phrases, private keys, passphrases, or password hints. Use synthetic files when filing issues or contributing tests.

See [SECURITY.md](SECURITY.md) for the project security policy.

## Product Paths

- Self-serve app: $99 to $299.
- Supervised recovery: $1,000+ concierge workflow with strict consent and local handling.
- Partner revenue: hardware wallets, BTCPay hosting, and custody education.

## Early Principles

- Local-first by default.
- No secrets to cloud AI.
- User consent before every scan.
- Plain-English guidance for beginners.
- Recovery practice before real recovery.
- Safety beats cleverness.

## License

MIT. See [LICENSE](LICENSE).
