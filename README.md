# Decoy: let the scam rob a fake you

[![CI](https://github.com/HamidKhan1001/Decoy_security/actions/workflows/ci.yml/badge.svg)](https://github.com/HamidKhan1001/Decoy_security/actions/workflows/ci.yml)

Decoy opens a suspicious link, file or QR code in a throwaway browser as a **fake you** (fake password, card and crypto wallet) and watches where that fake data goes.

- Fake data reaches a stranger's server: **BLOCK, with proof.**
- Nothing bad seen: **ALLOW** means "our checks found nothing". It never means "safe".
- It is not an antivirus. It tests links, files and QR codes; it does not scan your computer.

**Download page (extension zip):** https://hamidkhan1001.github.io/Decoy_security/

## How it works

```mermaid
flowchart LR
  A["You: link, file or QR<br/>(extension or web page)"] --> B["Decoy app<br/>on your computer"]
  B --> C["Safe room<br/>throwaway Chrome<br/>phone + desktop"]
  C -->|"fake password, card,<br/>wallet, name, location"| D["The scam page"]
  D -->|"where does the bait go?"| E["Leak finder<br/>plain, URL, base64,<br/>hex, hashes"]
  E --> F{"Verdict"}
  F -->|"bait reached a stranger"| G["BLOCK + proof"]
  F -->|"suspicious, no proof"| H["WARN"]
  F -->|"checks found nothing"| I["ALLOW"]
  G & H & I --> J["Signed report<br/>Ed25519 + hash chain"]
  J --> K[("Supabase<br/>Postgres + RLS<br/>Storage · Realtime")]
  J --> L["AI explains in<br/>plain words<br/>(never changes the verdict)"]
```

Rule that makes it trustworthy: **BLOCK needs observed evidence.** A scary word or a look-alike name can only WARN. The database itself refuses a BLOCK saved without proof.

## Try it in 3 minutes

You need **Node 20 or newer** and **Google Chrome**.

```bash
git clone https://github.com/HamidKhan1001/Decoy_security.git
cd Decoy_security/app
npm ci
npm start
```

Open **http://127.0.0.1:4177**, paste a link and press Check. No account and no keys are needed for this.
If Chrome is not installed, run `npx playwright install chromium` once.

**Safer: run it in a container instead** (needs Docker): `docker compose up --build`, then open http://127.0.0.1:4177.

**Safe links to try** (harmless pages built into the app, use `localhost` not `127.0.0.1`):

| Link | Expect |
|---|---|
| `http://localhost:4177/lab/phish-bank` | BLOCK, fake password sent to a stranger |
| `http://localhost:4177/lab/clickfix` | BLOCK, fake "verify you are human" copies a command |
| `http://localhost:4177/lab/skimmer` | BLOCK, fake card number copied |
| `http://localhost:4177/lab/scareware` | WARN, fake "your phone is infected" |
| `http://localhost:4177/lab/clean` | ALLOW |

**Guided demo (plays itself):** `npm run demo`  ·  talk over it live: `npm run demo -- --step`

## Install the browser extension

1. Keep the app running. Open **http://127.0.0.1:4177/#/extension** and copy the pairing code.
2. In Chrome open `chrome://extensions`, switch on **Developer mode**, click **Load unpacked** and pick the `extension` folder of this repo.
3. Open the extension's settings, paste the pairing code, tick the consent box, press **Save and test**.
4. Right-click any link and choose the Decoy check, or let it check your downloads.

## Optional: cloud and AI

Copy `app/.env.example` to `app/.env` and fill in only what you want.

| Add this | You get |
|---|---|
| `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_KEY` | Reports saved to Supabase, evidence in Storage, live feed (Realtime). Schema: `supabase/supabase/migrations/` |
| `OPENAI_API_KEY` | Plain-words explanation after each check |

## Honest limits (read this first)

| Question | Straight answer |
|---|---|
| **Is it safe to open scam pages on my computer?** | The page's JavaScript runs in a throwaway Chrome, blocked from private networks, but it is still your machine. For stronger isolation run it in a container: `docker compose up --build` (read-only filesystem, no extra privileges, port open to this computer only). CI builds and tests that container on every change. |
| **What if the scam detects the bot and hides?** | We cannot see what it hides. The result is a weak ALLOW or UNSURE, never a promise. Every sandbox has this limit. |
| **How accurate is it?** | Not measured at scale. The 11 lab pages are ours. As a small real-world check, `node app/test/benign.mjs` scanned 40 well-known honest sites: 39 ALLOW, 1 WARN (microsoft.com, a scareware wording guess, now fixed), 0 BLOCK. That is a sample, not an accuracy claim. We have not measured how many real scams it misses. |
| **Are the ClickFix and QR checks a signature database?** | No. They are observed behaviour (a command copied to the clipboard, a link read from a QR) plus plain rules. A new trick will not be caught until a rule exists. |
| **What is missing?** | Supabase Auth and Edge Functions are not built. It runs on your computer, not as a hosted service. Windows steps are untested. |

## Tests

```bash
cd app
npm test           # unit tests, a few seconds
npm run test:e2e   # boots the real app and scans all 11 lab pages in a real browser (~2 min)
```

CI runs both on every push and pull request, and a bot comments the verdict table on the PR.

## More

[ARCHITECTURE.md](ARCHITECTURE.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [app/README.md](app/README.md) · MIT licence
