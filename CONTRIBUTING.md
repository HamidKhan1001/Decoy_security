# Contributing

    cd app && npm ci
    npm test            # fast unit tests
    npm run test:e2e    # starts the app and scans all 11 lab pages in a real browser
    npm run demo        # the guided demo

Rules of the project:
1. **BLOCK needs observed proof.** Heuristics (look-alike names, scary words) can WARN, never BLOCK.
2. **ALLOW never means "safe".** Say "our checks found nothing".
3. **Add a lab page** (`app/lib/labsite.js`) and a case in `app/test/e2e/lab.e2e.js` for every new rule.
4. Keep keys out of the repo. `app/.env` is local only.
5. Small commits with plain messages. CI must be green before merge.
