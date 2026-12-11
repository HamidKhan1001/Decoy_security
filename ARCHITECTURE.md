# How Decoy works

```
Extension / web page ──► Decoy app (Node + Express, on your computer)
                              │
                              ├─ safe room: Playwright + Chrome, phone and desktop profiles in parallel
                              │     fake identity ("bait": unique password, card, token, wallet, name, location)
                              │
                              ├─ leak finder: searches every request, WebSocket and beacon for the bait
                              │     (plain, URL, base64, hex, MD5, SHA-1, SHA-256)
                              │
                              ├─ verdict rules (app/lib/verdict.js): BLOCK only for observed evidence
                              │
                              ├─ signed report (app/lib/report.js): hash-chained timeline + Ed25519 signature
                              │
                              └─ Supabase (app/lib/cloud.js)
                                    Postgres + RLS: scans, findings (CHECK: no proof, no BLOCK)
                                    Storage: private "evidence" bucket (signed report, screenshots), 5-minute signed links
                                    Realtime: broadcast "scan finished" (verdict only) to the open Supabase page
```

| Area | Where |
|---|---|
| Browser visit and bait | `app/lib/scan.js`, `app/lib/baits.js` |
| Rules | `app/lib/verdict.js`, `app/lib/linkintel.js` |
| Files, QR, ClickFix | `app/lib/mediacheck.js`, `app/lib/qr.js`, rules in `verdict.js` |
| Safety guard | `app/lib/safety.js` |
| Scam registry | `app/lib/registry.js` |
| AI explanations (never changes a verdict) | `app/lib/ai.js` |
| Extension (MV3) | `extension/` |
| Database | `supabase/supabase/migrations/` |
| Harmless attack pages | `app/lib/labsite.js` (`/lab/*`) |

## Tests
- `npm test`: unit tests (limiter, signing, bait matching, safety, link checks, registry, extension manifest).
- `npm run test:e2e`: boots the real app with cloud and AI switched off, scans each lab page, and checks the verdict.
- CI runs both on every push and pull request; a bot comments the verdict table on the PR.
