# Security

Decoy opens untrusted web pages on your computer, so it is built defensively:

- Private network and cloud-metadata addresses are always refused (fail closed).
- The app only answers `127.0.0.1`, checks Host/Origin, and the extension must send a pairing token.
- Files you check go to a quarantine folder, are hashed and parsed, and are never opened or run.
- Keys live in `app/.env` (git-ignored). The sandbox browser never sees any key. Supabase writes use a service key that stays on the server.
- Reports are signed (Ed25519 over SHA-256 of canonical JSON). Editing a verdict after signing is detected.

Known limits: a page's JavaScript still runs inside a Chromium on your machine (production should use a VM or microVM), and scams that detect our bot can hide, so ALLOW means "our checks found nothing", never "safe".

**Reporting a vulnerability:** open a private security advisory on GitHub (Security tab → Report a vulnerability). Please do not post exploits in public issues.
