# Decoy: let the scam rob a fake you

Paste a link. A disposable browser (pretending to be an Android phone) opens it, gets fake bait data
(password, card, token, clipboard wallet, hidden-field details, location), acts like a user, and records
where the bait goes. Verdict: BLOCK / WARN / ALLOW / INCONCLUSIVE, with a signed, hash-chained report.

## Run
    cd app && npm install && npm start      # then open http://127.0.0.1:4177
Needs Node 20+. Playwright is pinned to 1.57.0 to match the Chromium already cached on this machine
(`npx playwright install chromium` if missing). APK checks use Android SDK build-tools (aapt2, apksigner).

## Tests
    cd app && npm test      # node's built-in test runner, no extra packages
Covers the job limiter, signed reports (tampering is caught), bait matching across encodings,
private-address blocking, link look-alike checks and the scam registry. The browser scans themselves
are checked by running the /lab pages.

## Demo (one command)
    cd app && npm run demo            # plays the whole demo by itself, with captions
    npm run demo -- --step            # waits for Enter before each step, so you can talk over it
Starts the app if needed, opens a browser with the extension already paired, then runs a fake bank (BLOCK),
a fake "verify you are human" box (BLOCK), an honest page (ALLOW), the Supabase proof and the live feed.

## Safety
- No real malware is ever used. The Attack Lab (/lab/*) is harmless fake pages served from this computer.
- Downloads go to data/quarantine (mode 600), are hashed and parsed, never opened or run.
- Private-network addresses are always blocked. The server only answers its own page (Host/Origin check).
- Reports are signed with a key in data/keys (never leaves this computer).

## Known limits
- A visit still runs the page's JavaScript in Chromium. Production should run workers in a VM/microVM.
- ALLOW means "nothing bad observed", never "safe". Scams can detect scanners or wait.
- Only browser-visible traffic is searched (requests, WebSocket, beacons). Other channels are NOT VERIFIED.
- Tracker list is a small starter list. Brand look-alike and scareware rules are heuristics (INFERRED).
- lib/emulator.js (virtual phone + bait on Android) is built but not wired into the UI yet.

## Layout
lib/scan.js (browser visit + bait) · lib/baits.js (bait + multi-encoding matcher) · lib/verdict.js (rules)
lib/report.js (hash chain + signature) · lib/files.js (file triage) · lib/labsite.js (attack lab)
