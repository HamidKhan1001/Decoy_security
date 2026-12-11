# Decoy: let the scam rob a fake you

![CI](https://github.com/HamidKhan1001/Decoy_security/actions/workflows/ci.yml/badge.svg)

Decoy opens a suspicious link, file or QR code in a throwaway browser as a **fake you** (fake password, card and wallet), then watches where that fake data goes. If it reaches a stranger's server you get a **BLOCK with proof**. If not: "our checks found nothing". Never "safe".

- Browser extension + local web app, signed reports, scam registry
- Supabase: Postgres (RLS), Storage, Realtime
- Download page: https://hamidkhan1001.github.io/Decoy_security/

**Try it**

    cd app && npm ci && npm start     # http://127.0.0.1:4177
    npm run demo                      # guided demo
    npm test && npm run test:e2e

See [ARCHITECTURE.md](ARCHITECTURE.md), [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md). Details for the app are in [app/README.md](app/README.md).
