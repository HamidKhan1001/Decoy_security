# Market Research and Sharpened Concept (v0.2)

Supersedes the positioning in `00-product-architecture-brief.md` §3 and §6. Architecture and threat model in that document still apply.

Source quality: web search summaries, many secondary. Items are tagged **[primary]** when a primary source was seen, **[secondary]** when only commentary was seen, and **[unverified]** when I could not confirm. Re-check before quoting publicly.

---

## 1. What the research changed

| Finding | Source | Consequence |
|---|---|---|
| CNIL fined Fnac Darty companies €7M (decision SAN-2026-015, 22 Oct 2026) after an app kept sending the Android advertising ID to an SDK from first launch, including after users declined. It began with a noyb complaint backed by a traffic test | [CNIL](https://cnil.fr/en/sanction-app-cookies-fnac) [primary, partly read], [PPC Land](https://ppc.land/cnil-fines-fnac-eur7m-after-its-app-tracked-users-who-refused-consent/) [secondary] | **The wedge has a fresh, concrete enforcement precedent.** The exact evidence type (pre-consent and post-refusal traffic from first launch) is what regulators now act on |
| noyb's evidence method uses the PiRogue Tool Suite (Defensive Lab Agency), with published methodology | [noyb](https://noyb.eu/node/1347) [secondary] | Closest *practical* incumbent for the enforcement workflow. It is open source and a potential partner, not just a competitor |
| 2026 academic work already does automated consent-choice differentials: a TCF study of 4,482 Android apps found 66.2% shared the advertising ID with no lawful basis in the passive stage | [arXiv 2602.20222](https://arxiv.org/html/2602.20222v1) | **"Differential consent testing" is not novel as a method.** Our contribution must be an open, reproducible, evidence-grade *tool*, not the idea |
| Earlier CISPA work: 13,082 apps with consent notices, 20.54% violating at least one GDPR consent requirement | [CISPA](https://cispa.saarland/group/stock/papers/nguyen2022consent.pdf) | Same: the problem is validated, the method is not new |
| **mopri** (TU Dresden, open-source Android prototype): static plus dynamic workflow, several TLS capture methods, screen recordings aligned with traffic. Manual interaction, no iOS | [Help Net Security](https://www.helpnetsecurity.com/2026/02/06/mopri-mobile-app-privacy-analysis/), [arXiv 2602.03671](https://arxiv.org/abs/2602.03671) | **Closest open-source competitor, and I did not know about it when writing the first brief.** Study it deeply. Position as complementary (automation, differential, evidence integrity) or collaborate |
| **Panoptes** (PoPETs 2026): triggers Android background components, 15,456 apps, dynamic attribution of async calls to exposure events | [PoPETs](https://petsymposium.org/popets/2026/popets-2026-0125.php) | Dynamic attribution (C3) is also being researched. Background behavior is a rich area. Do not claim attribution as novel |
| Data Safety label studies find widespread mismatches (81% misrepresenting in one ~5K-app study, ~80% of 40 apps in Mozilla's review). Google disputes Mozilla's grading. Methods differ | [Mozilla](https://www.mozillafoundation.org/en/blog/mozilla-study-data-privacy-labels-for-most-top-apps-in-google-play-store-are-false-or-misleading/), [arXiv 2409.04167](https://arxiv.org/html/2409.04167v1), [USENIX Sec '24](https://usenix.org/system/files/sec24fall-prepub-399-arkalakis.pdf) | Declared-vs-observed is a validated gap. Quote ranges and caveats, never one headline number |
| Commercial consent tooling scans mobile apps mostly **statically for SDKs and permissions** (OneTrust, Usercentrics free SDK scanner). consentmanager advertises an "App Explorer" that simulates user behavior | [OneTrust docs](https://developer.onetrust.com/onetrust/docs/how-app-scanner-works), [Usercentrics](https://usercentrics.com/app-data-privacy-audit/?output_format=md), [consentmanager](https://www.consentmanager.net/en/app-compliance-monitor/) [vendor claims] | The commercial buyer already exists and is paying for *static* scanning. Runtime evidence is the upsell. Do not assume nobody does dynamic. consentmanager claims some |
| AppCensus: commercial SaaS, custom Android testbed, SDK surveillance and leak detection. I found no 2026-specific product news | [DTIC report](https://apps.dtic.mil/sti/trecms/pdf/AD1083501.pdf), [vendor listing](https://www.b2match.com/e/feindef-2025/opportunities/UGFydGljaXBhdGlvbk9wcG9ydHVuaXR5OjE2MDcwMQ==) [thin] | Still the closest *commercial* analogue. Closed. Openness and reproducibility remain the angle |
| MobSF is GPL-3.0 with Frida/mitmproxy dynamic analysis, latest listed v4.4.5 (Jan 2026) | [GitHub](https://github.com/MobSF/Mobile-Security-Framework-MobSF), secondary directories | Keep it as an optional separate service. Confirm the licence text before any integration |
| Blacklight (The Markup) is open source (GPL-3.0 listed), maintained as of July 2025, with a CLI batch tool (Blacklight Query, Oct 2024) | [The Markup](https://themarkup.org/blacklight/2024/10/16/blacklight-query) | Web scanning is crowded and free. A web differential is a supporting feature, not the headline |
| NGI Zero Commons Fund closed its final call on 1 June 2026. NLnet is pausing calls pending a successor ("Open Internet Stack"), reopening after summer 2026 [unconfirmed] | [NLnet](https://www.nlnet.nl/commonsfund) | Do not plan funding around NGI Zero. Re-check what succeeds it |

---

## 2. Honest market read

**Demand is real.** Regulators are fining on exactly this evidence (Fnac). NGOs file complaints from traffic captures. Compliance vendors sell scanning. Label-accuracy studies keep finding gaps.

**Supply is fragmented, not empty:**

| Layer | Who | Gap |
|---|---|---|
| Regulator and NGO evidence | PiRogue Tool Suite plus manual work | Manual, expert-run, one-off, not differential, little automation |
| Research | CISPA, TCF study, Panoptes, mopri | Papers and prototypes. Not maintained products with evidence integrity |
| Commercial compliance | OneTrust, Usercentrics, consentmanager | Mostly static, closed, priced for enterprises, not independently verifiable |
| Commercial security/privacy testing | AppCensus, NowSecure and similar | Closed |
| Free web | Blacklight, Webbkoll | Web only, single condition |

**The remaining gap:** an *open*, *automated*, *reproducible* tool that runs the same app under refuse/accept/GPC conditions, repeats to measure noise, confirms transmissions with canaries rather than guessing from destinations, attributes them to an SDK, and emits a **signed evidence package an NGO, auditor, or journalist can cite and a third party can re-run**. That is a defensible gap. It is an engineering-and-rigor gap, not a new-science gap. Pitch it that way. Judges who know the field will punish an overclaimed novelty.

**Who pays or adopts, in order of strength:**
1. NGOs, DPAs' technical units, journalists, academics (adoption and credibility, little revenue).
2. App publishers and agencies pre-release (revenue, since fines make it a budget line).
3. Consent-management and compliance vendors (partner or acquirer, or competitor).

---

## 3. Sharpened concept

**Working description (not a name):** *Receipts for app privacy.* Run an app twice, once with consent refused and once accepted, from first launch. Get a signed, reproducible record of what left the device, to whom, and under which condition, with every claim marked Observed, Inferred, or Not verified.

### What we build (and cut)

| Keep as the center | Demote | Cut |
|---|---|---|
| First-launch and post-refusal differential for Android (conditions: consent refused / accepted, location denied / granted, optional offline control) | Static analysis (Androguard only, context for the report) | Malware verdicts, threat scores |
| Canary identity seeding and the multi-encoding matcher | Web differential (Playwright, reusing the engine) | Browser extension |
| Repeat runs with measured baseline variance | SDK attribution (stack trace at HTTP layer) as an experiment | Interactive remote browser |
| Signed evidence package that a third party can re-verify | Declared-vs-observed (Data Safety label) as a second report section | Team features, public sharing, AI summaries |
| Claim model enforced in the schema | | iOS |

**Why cut the extension and malware angle:** both are saturated and free (uBlock, Privacy Badger, Safe Browsing, VirusTotal, ANY.RUN) and dilute a strong story. The original brief's "browser plus Android plus malware" framing would read as a generic security dashboard, which you said you wanted to avoid.

### Differentiators to state, and to avoid

- **State:** open, reproducible, evidence-grade, automated differential, independently verifiable package, honest "Not verified" handling of pinned traffic.
- **Avoid claiming:** "first" consent differential, "first" SDK attribution, "detects data exfiltration", "proves violations". Evidence supports a regulator's analysis. It does not replace legal judgment.
- **Cite and build on:** mopri, the TCF study, CISPA, Panoptes, PiRogue. Naming prior art builds credibility with expert judges.

### Evaluation story (this is what wins technical judges)

Publish a small **ground-truth benchmark**: a labeled synthetic app (known leaks across encodings, a pre-consent beacon, a refusal-ignoring SDK, a pinned destination) plus a handful of open-source F-Droid apps verified against source. Report precision and recall for canary confirmation, run-to-run variance for the differential, and the share of apps where traffic could not be decrypted. Numbers, including unflattering ones, beat adjectives.

---

## 4. Hackathon strategy

I do not know the event, theme, tracks, judging criteria, deadline, or team size. These decide the plan. Please send them. Meanwhile, general rules:

1. **One unforgettable three-minute demo.** Install nothing live on a real phone. Show the labeled synthetic app: run A (consent refused) and run B (accepted). The differential screen shows the advertising ID leaving in run A anyway, confirmed by a canary, attributed to a named SDK. Then export the signed package and verify it with an independent script. Then show a pinned destination marked **Not verified**. The honesty beat is memorable.
2. **Anchor on the real-world stakes.** Open with the Fnac decision (cite CNIL directly) in one slide. It shows why this evidence matters now.
3. **Do not demo against real third-party apps without authorization,** and never frame a finding about a named company as a verdict. Use your own app and open-source apps.
4. **Depth over breadth:** a working core loop beats thirteen screens. A polished timeline, differential view, and report are enough.
5. **Show rigor:** threat model summary, benchmark table, limitations slide, one-command reproducibility.
6. **Open-source hygiene:** README with architecture diagram, security policy, a reproducible demo, a labeled sample dataset, a licence.

---

## 5. Risks the research raised

- **Prior-art risk.** Expert judges may know mopri, the CISPA and TCF work, and PiRogue. A "we invented this" pitch fails. A "we productized and hardened this, with evidence integrity and open benchmarks" pitch can win.
- **Decryption coverage risk.** The whole confirmation story depends on decrypting traffic. If the decryptable share is low on the target corpus, the headline weakens. Measure this first (proof P2).
- **Exploration risk.** Real apps need consent banners clicked and onboarding passed. Start with scripted flows (Maestro or uiautomator2) for the demo apps. Do not promise automatic exploration.
- **Legal risk.** Analyzing third-party commercial apps has terms-of-service exposure. Keep the demonstrations on apps you control or that are open source.
- **Competitive-response risk.** Consent vendors could add dynamic evidence. Speed and openness are the answer.
- **Funding landscape shift.** NGI Zero is closed pending a successor. Monitor it.

---

## 6. Open items to verify next

1. Read mopri's repository and paper: what is automated, what is its licence, what does its evidence format look like. Decide collaborate or compete.
2. Read the noyb/PiRogue methodology (Fnac complaint annex) so the report format matches what regulators already accept.
3. Read the CNIL decision text in full (only the summary was seen).
4. Confirm AppCensus's current product state and whether consentmanager's "App Explorer" does real traffic analysis.
5. Check licences: MobSF, PiRogue, mopri, tracker lists.
6. Get the hackathon rules and judging criteria.
