# Phase 1 Deliverable: Product, Architecture and Threat Model Brief

Status: DRAFT v0.1. Working name: TBD (branding deferred until research validates the product).
Audience: founding team and early technical collaborators.

**Evidence status of this document.** Competitor, licence and platform-capability statements come from background knowledge, not from live research done for this draft. Items marked **[verify]** must be checked against primary sources before they are relied on or published. Section 12 lists the assumptions that need proof.

---

## 0. Executive verdict (read this first)

1. **The brief as written is about 3 products.** It combines a browser privacy tool, an Android malware sandbox, and a privacy-testing research platform. Shipping all of them credibly is not realistic. Several named capabilities are commodity, and one (Feature 1 as worded) is impossible.
2. **Most individual features already exist.** URL scanning, tracker detection, APK static analysis, emulator sandboxes, MITM tooling, remote browser isolation and consent scanners are all mature products or open-source projects. A dashboard over them is not differentiated.
3. **The real gap is the epistemic layer, not the sandbox.** The defensible contribution is:
   - Per-run **unique canary identities**.
   - **Confirmed-transmission detection** across encodings in decrypted traffic.
   - **Differential experiments** (same software, controlled privacy conditions, repeated runs, baseline variance).
   - **Dynamic attribution** of flows to a specific SDK or code owner.
   - An **evidence-graded claim model** (Observed / Inferred / Not verified) with tamper-evident, reproducible reports.
   - None of the canary ideas are new in isolation (TaintDroid, AppCensus and similar research exist). The combination, openness and rigor can be.
4. **Recommended wedge:** *reproducible privacy experiments*. Concretely, a first-run, pre-consent data-flow differential for Android apps and websites, with verifiable evidence. It also supports a concrete use case: **declared privacy claims (Play Data Safety labels, privacy policies, consent banners) versus observed behavior.**
5. **Sequence:** Android-first for the differentiator. Prove the experiment engine on **websites with Playwright first**, because it is far cheaper than Android, then port the engine to Android. Interactive remote-browser streaming, team features and the full 13-screen UI are out of the MVP.
6. **Kill criterion, to be tested in Phase 3:** if run-to-run nondeterminism (ads, A/B tests, login walls, anti-emulator behavior) swamps the condition effects for most apps, the differential feature does not work as a general tool. It then narrows to curated flows or the web.

---

## 1. Product definition

**One sentence:** An open-source platform that runs software (Android apps, websites) in controlled, instrumented environments with synthetic identities, and produces reproducible, evidence-graded reports of what data it accessed, where it sent it, and how that changes when privacy conditions change.

**Not:** an antivirus, a verdict engine, a threat-score generator, or a tool that proves software is safe.

**Primary users, in priority order:**

| User | Job to be done | Why they would pay or contribute |
|---|---|---|
| Privacy researchers, journalists, academics | Reproducibly show what an app does before and after consent or permission changes | Existing tools are ad hoc scripts (Frida, mitmproxy). Reproducibility and evidence integrity are missing |
| Compliance and privacy engineers, app developers, agencies | Check that actual behavior matches privacy policy, consent banner and Play Data Safety label before release | Regulatory pressure (GDPR, CCPA, DMA). Consent scanners exist for web but are shallow |
| Security analysts and advanced individuals | Triage an untrusted APK or link without exposing their own device | Overlaps with existing malware sandboxes. Not where we win |

**Principles (binding):** no fabricated results, no "malicious" label without evidence, no isolation claim without a real boundary, no silent third-party uploads, demo data labeled as demo.

---

## 2. The problem, stated honestly

- Users cannot see what software does with their data. Policies are legal text, and Play Data Safety labels are self-declared. Studies have repeatedly found labels inaccurate **[verify citations before quoting]**.
- Existing observation tools split into silos:
  - *Static* tools list permissions and trackers but cannot say what actually ran.
  - *Malware sandboxes* answer "is it malware?" and not "what personal data left, to whom, and why?".
  - *On-device VPN monitors* see destinations but usually not content, and cannot control conditions.
  - *Web scanners* check a page once, under one condition.
- Nobody lets a non-expert **change one privacy condition and see what changes**, with evidence they can hand to a regulator or editor.

**What is not a problem we solve:** protecting a user's real phone from a malicious app. Ordinary apps cannot interpose on other apps' access to private data (see §5, Feature 1).

---

## 3. Differentiation assessment

### 3.1 What is commodity (do not claim novelty)

- APK static analysis (MobSF, Androguard, JADX, Pithus).
- Tracker signature detection (Exodus Privacy).
- Instrumented Android dynamic analysis with canary or persistent-identifier detection (academic lineage: TaintDroid, ProfileDroid, Haystack/Lumen, AppCensus). AppCensus is the closest existing system in concept.
- MITM with pinning bypass (mitmproxy, Frida scripts, objection).
- Web privacy scanning with instrumented headless Chromium (Blacklight, Webbkoll, urlscan.io, commercial consent scanners).
- Remote browser isolation (Menlo, Cloudflare, Island, Kasm, Browserling).
- Timeline UIs for sandbox reports (ANY.RUN, Joe Sandbox, Hybrid Analysis).

### 3.2 Candidate genuine contributions (each needs proof in Phase 3)

| # | Contribution | Why it could be real | Main risk |
|---|---|---|---|
| C1 | **Per-run unique high-entropy canaries plus multi-encoding matcher** on decrypted flows (raw, URL-encoded, base64, hex, JSON-nested, gzip, md5/sha1/sha256 of canary and normalized variants) | Makes *Confirmed transmission* claims defensible, with near-zero false positives on unique canaries | Salted or custom-encrypted payloads cause false negatives. Must report detection coverage |
| C2 | **Differential experiment engine** (N runs per condition, baseline variance, normalization, destination and request-shape diffing, statistical caveats) | Existing tools run once. Researchers do this by hand | Nondeterminism and app exploration coverage (see §10) |
| C3 | **Dynamic SDK-level attribution** (call-stack at the network or HTTP-client layer, mapped to package prefixes and known SDKs) | Answers "who sent it", which a destination domain alone does not | Obfuscation, native code, thread hops |
| C4 | **Evidence-graded claim model enforced in the schema** (claims cannot be Observed without evidence references), hash-chained event log, signed report manifest | Rare in tooling and directly addresses trust | Proves integrity after collection, not truth of collection. Must say so |
| C5 | **Declared-vs-observed audit** (Data Safety label, policy, consent state versus flows) | Concrete, commercially legible | Mapping labels to data types is fuzzy |
| C6 | **Open "evidence format" and detector plug-in spec** | Contributor magnet and citation target | Needs adoption |

**Honest conclusion:** The idea is *moderately* differentiated if scoped to C1–C5 and executed with rigor. It is **not** differentiated as "browser + Android security platform". The innovation is the experimental method and the evidence model, not the sandbox.

---

## 4. Competitive landscape

Facts to be verified before publication **[verify all rows]**.

| Competitor | What it does | Does well | Limitations vs our scope | Intended users | Model | Technical approach | Opportunity |
|---|---|---|---|---|---|---|---|
| **MobSF** | Static and dynamic APK/IPA analysis, REST API | Mature, free, big community, good static coverage | Dynamic is manual and single-run. No canary identities, no differential, no evidence grading | Pentesters, devs | OSS (GPL-3.0 **[verify]**) plus commercial offerings | Static parsers, Frida, emulator/device, proxy | Use as optional external static engine. Do not rebuild |
| **Exodus Privacy** | Static tracker detection in APKs | Clean, trusted, nonprofit, public report corpus | Static only: shows presence, not execution or data sent | Consumers, researchers | Nonprofit/OSS | Signature matching on class names/domains | Reuse signature data (check licence). Dynamic confirmation is the gap |
| **AppCensus** | Instrumented dynamic analysis of Android privacy behavior, persistent-ID detection | Research-grade, closest to our concept, regulator-facing | Closed/commercial platform. Not an open reproducible tool | Regulators, devs, researchers | Commercial | Instrumented OS/devices, traffic analysis | **Direct overlap.** Differentiate via openness, differential UX, reproducibility |
| **ANY.RUN, Joe Sandbox, Hybrid Analysis** | Malware sandboxes with Android support | Strong malware verdicts, large IOC feeds | Malware-centric, no privacy-condition control, uploads often shared publicly | SOC analysts | Commercial / freemium | VM sandboxes, behavior signatures | Do not compete on malware detection |
| **VirusTotal** | Multi-engine reputation, some dynamic | Huge corpus, hash lookup | Uploads are shared with the industry. Contradicts our privacy rule 13 | Everyone | Freemium API | AV aggregation | Hash-only lookups, opt-in |
| **Pithus** | OSS APK static analysis and search | Open, nice workflow | Static | Researchers | OSS | Static plus YARA | Potential collaborator/upstream |
| **NowSecure, Data Theorem, Appdome etc.** | Commercial mobile appsec platforms | Enterprise integrations, CI | Expensive, closed, security-focused over privacy-diffing | Enterprises | Subscription | SAST/DAST, device farms | Open, researcher-grade alternative |
| **PCAPdroid, NetGuard, RethinkDNS, TrackerControl, Lumen** | On-device VPN traffic monitors/blockers | Real device, real usage, accessible | Mostly metadata. TLS decryption limited. No controlled conditions | Consumers | OSS | VPN API | Complement. Evidence import possible |
| **Android Privacy Dashboard / iOS App Privacy Report** | OS-native access history | Authoritative, on-device | Shows access, not transmission. Not exportable evidence | Consumers | Platform feature | OS appops/telemetry | Use appops in our recorder as an evidence source |
| **Blacklight (The Markup), Webbkoll, urlscan.io** | Web privacy and tracker scanners | Free, trusted, specific checks (canvas fingerprinting, pixels) | One-shot, one condition, no differential, no identity canaries | Journalists, public | OSS / free | Instrumented headless Chromium | Web differential (consent, GPC, permissions) is open space |
| **OneTrust, Cookiebot, Didomi, CookieYes scanners** | Consent compliance scanning | Market, sales channel, legal framing | Shallow and cookie-centric, closed | Legal/compliance | SaaS | Crawlers | Wedge for compliance users |
| **Ghostery, Privacy Badger, uBlock Origin, Safe Browsing, Netcraft** | Browser blocking and reputation | Free, ubiquitous, effective | Blocking tools, not investigation tools | Consumers | Free/OSS | Filter lists, heuristics | **Do not build another blocker** |
| **Menlo, Cloudflare Browser Isolation, Island, Kasm Workspaces** | Remote/isolated browsing | Production-grade streaming and isolation | Enterprise-priced or infra-heavy. Not evidence-focused | Enterprises | Subscription | Containerized browsers, pixel/DOM streaming | **Do not build RBI streaming in MVP.** Integrate Kasm/neko later |
| **Frida / objection / mitmproxy / JADX / apktool** | Building blocks | Best in class | Expert-only, no workflow or evidence model | Researchers | OSS | n/a | Foundations to orchestrate |
| **Corellium** | Virtualized mobile devices for research | Fidelity, scale | Commercial, costly | Security teams | Subscription | ARM virtualization | Not a target |

**Brutal summary:** The "upload an APK, see permissions, run in an emulator, see network" product is **already widely implemented**. A browser extension that lists third-party domains and trackers is **already implemented** by free tools. Only the experimental-method layer (C1–C5) is open ground, and AppCensus-style research groups are ahead on parts of it.

---

## 5. Challenges to the brief (where it is wrong, impossible, or unsafe)

| Brief item | Verdict | Detail |
|---|---|---|
| **Feature 1: apps "interact with synthetic info rather than real data"** | Misframed | In an emulator there is no real data. You are *seeding* data via ContentProviders (contacts, calendar, MediaStore), mock location, settings, and Build props. It is useful, but it is "canary seeding", not "replacing real data". On a *user's real device*, an ordinary app cannot transparently redirect other apps' access to private data. The only supported on-device options are OS features (work profiles, Private Space, per-app permissions) and are out of scope |
| Synthetic device identifiers | Partly feasible | `ANDROID_ID`, Build props and locale are settable. IMEI/IMSI/advertising ID need emulator config or Frida spoofing. Spoofing is detectable and imperfect. Document coverage per identifier |
| **Feature 5: user-controlled runtime policies** | Reframe | Valid inside our environments, where policies are experiment conditions (appops, egress rules, DNS blocks). Not possible for a browser extension to govern the user's OS. Do not imply it can |
| Browser extension "observes network requests" | Limited | MV3: observational `webRequest` still works, blocking moved to `declarativeNetRequest`. Chrome cannot read response bodies, cannot see DNS, and sees WebSocket frames only via page-context patching, which pages can detect or bypass. Firefox is more capable. Say so in the UI |
| **Inspect a URL before opening it** | Privacy and safety hazard | Server-side fetching exposes the user's browsing to us and may trigger one-time links (password resets, unsubscribe, signed URLs). It is an SSRF vector. Default: **local checks only** (hash-prefix blocklists, redirect heuristics). Server inspection only on explicit user action with a warning |
| Pre-click redirect following | Risky | Following redirects reveals the user's IP to the destination unless fetched from our infra, in which case we become an open fetch proxy. Needs rate limits, egress filtering and abuse controls |
| Android, browser and full dashboards in one MVP | Overambitious | Cut (see §13) |
| Team collaboration, 13 screens, threat-intel integrations in the MVP | Overambitious | Cut or defer |
| "Network observation including DNS" | OK only with a controlled resolver | Run our own resolver in the sandbox network. Cannot see DNS from an extension |
| "File operations where instrumented" | OK, with coverage caveats | Java-layer hooks miss native and direct-syscall access. Report coverage as a first-class field |
| "Confirmed data transmission" | Conditional | Only where decrypted content is available (system-CA MITM, unpinning, or plaintext hooks) **and** a canary matches. Pinned traffic is **Not verified**, with destination metadata only |
| Safe execution in "containers" | Not sufficient | Containers share the host kernel. A malicious APK plus an emulator bug or kernel exploit can escape. Use microVM-per-job as the real boundary (see §8) |
| Antivirus-style verdicts | Do not | Emit findings with claim levels. No overall "risk score" |
| Uploading APKs to third-party scanners | Violates rule 13 by default | Hash-only lookup, explicit opt-in per upload |

---

## 6. Feature breakdown

Legend: **MVP** (first public release), **V1**, **V2**, **Research** (needs proof first), **Cut**.

### 6.1 Android environment

| Feature | Tier | Notes |
|---|---|---|
| APK upload, validation (magic, size, zip-bomb limits), SHA-256 | MVP | Validation happens in the worker, not the backend |
| Manifest, permissions, signing certificate, components, static findings | MVP | Via Androguard/aapt2/apksigner in sandbox. MobSF as optional external engine |
| Split APK/XAPK/AAB handling | V1 | Common real-world blocker |
| Emulator session (API 33/34, Google APIs userdebug, x86_64) | MVP | Rooted for CA install and hooks |
| Canary identity seeding (contacts, calendar, media, location, settings) | MVP | Core |
| MITM decryption, unpinning for common stacks | MVP | Report pinned apps as Not verified. Flutter/native pinning is hard (V1/Research) |
| Flight recorder (Frida hooks, appops, logcat, network, DNS) | MVP (narrow set) | Start with ~10 high-value hook points |
| Scripted/UI exploration (uiautomator2/Maestro flows) | MVP: user-supplied flow plus first-run only | Automated exploration is Research |
| Differential runs (N×2 conditions) | MVP | Signature feature |
| SDK attribution via stack traces | V1 | C3 |
| Declared-vs-observed audit (Data Safety) | V1 | C5 |
| Network egress policies (offline, proxy-only, block list) | MVP | |
| iOS | Cut | Different toolchain and legal constraints |
| Interactive emulator streaming to the browser | V2 | Cost and complexity. Use screenshots/video recordings in MVP |

### 6.2 Browser/web environment

| Feature | Tier | Notes |
|---|---|---|
| Playwright detonation (headless Chromium, HAR, CDP network, screenshots) | MVP | Cheapest proof of the engine |
| Web differential (consent accept/reject, GPC on/off, geolocation denied/granted, logged-out/in with synthetic identity) | MVP | Same engine as Android |
| Canary form-field and storage seeding | MVP | |
| Third-party/tracker classification | MVP | Open lists (verify licences) |
| Local-only extension (third-party domains, permission-API usage, one-click "investigate") | V1 | Thin client |
| Pre-click URL check, local-first | V1 | Hash-prefix lists. Never auto-submit URLs |
| Interactive remote browser isolation | V2 | Integrate Kasm/neko rather than build |
| Extension network inspection beyond observable events | Cut | Platform limits |
| Cloaking detection | Research | Sites show different content to datacenter IPs and headless browsers. Always report Not verified |

### 6.3 Cross-cutting

| Feature | Tier |
|---|---|
| Flight recorder event schema, hash-chained | MVP |
| Evidence store, content-addressed | MVP |
| Claim model (Observed/Inferred/Not verified) in the DB and reports | MVP |
| Data journey visualization (Sankey/graph with claim-level styling) | MVP (simple) |
| Behavioral timeline (virtualized) | MVP |
| Differential comparison view | MVP |
| Signed JSON report plus HTML/PDF export | MVP |
| Teams, shared investigations | V1 |
| Policy library (reusable environments) | V1 |
| Public report sharing with redaction | V1 (needs redaction pipeline) |
| Threat-intel enrichment | V1, hash/domain lookups only, opt-in |
| AI-written explanations | V2 and optional. Must cite evidence IDs and be visually distinct from detector output |

### 6.4 Screens

Of the 13 listed, build for the MVP: **Overview**, **New investigation**, **Investigation detail (with tabs: Static, Timeline, Data journey, Evidence)**, **Differential comparison**, **Report**, **History**. URL inspection, APK inspection and sandbox session are tabs and states of the investigation page, not separate screens. Settings and policies are V1.

---

## 7. Technical architecture

### 7.1 Components and responsibilities

| # | Component | Responsibility | Trust level | Holds secrets? |
|---|---|---|---|---|
| 1 | **Frontend web app** | Auth, submit investigations, view timeline, journey, diff, reports | Untrusted client | No (anon key only) |
| 2 | **Browser extension** | Local-first page observations, handoff to the web app | Untrusted client | No |
| 3 | **Supabase control plane** | Auth, Postgres, RLS, Storage, Realtime, Edge Functions (signed upload URLs, job enqueue, webhooks) | Trusted | Service-role key (never leaves trusted plane) |
| 4 | **Orchestrator** | Pulls jobs (outbound-only), provisions sandboxes, drives runs, collects artifacts, writes results | **Trusted, high value** | Yes: service credentials, signing key |
| 5 | **Browser workers** | Disposable Chromium plus Playwright per run, inside a microVM or hardened container tier | Semi-trusted host, hostile guest | No |
| 6 | **Android workers** | Per-job microVM running the Android emulator, Frida server, mitm gateway | Semi-trusted host, hostile guest | No |
| 7 | **Evidence processor** | Parses captured artifacts (untrusted), canary matching, event normalization, redaction, hash-chaining | Trusted code, hostile input | Yes (writes DB) |
| 8 | **Report service** | Builds canonical JSON, renders HTML/PDF, signs manifest | Trusted | Signing key (KMS or offline-held) |

### 7.2 Data flow (simplified)

```
 Browser/Extension ──┐
 Web app (React) ────┼──► Supabase (Auth, RLS, Storage[quarantine], Queue)
                     │            ▲  │  Realtime (job status, findings)
                     │            │  ▼
                     │     ┌─────────────── Orchestrator (trusted plane, outbound-only to Supabase) ───┐
                     │     │  provisions / destroys                                                   │
                     │     ▼                                                                           │
                     │  [Worker host: KVM] ──► microVM (per job) ──► Android emulator / Chromium       │
                     │                              │ only egress path                                 │
                     │                              ▼                                                  │
                     │                    Egress gateway (mitm + DNS + policy, own netns)              │
                     │                              ▼                                                  │
                     │                          Internet (hostile)                                     │
                     │     artifacts (pcap/flows/logs/screens) pulled over one-way channel ───────────┘
                     └─ reports and evidence read back through RLS-protected Storage
```

### 7.3 Trust boundaries

- **TB0** user device and extension ⇄ **TB1** web app and Supabase (authN, RLS).
- **TB1** ⇄ **TB2** orchestrator: the orchestrator initiates every connection (polls the queue). Nothing in Supabase can reach into the worker plane.
- **TB2** ⇄ **TB3** worker host: the orchestrator holds credentials, and the host holds none.
- **TB3** ⇄ **TB4** guest (microVM, then emulator inside): hostile code lives here.
- **TB4** ⇄ **TB5** internet: egress only via the gateway.
- **Rule:** nothing leaving TB4 is trusted: logs, file names, URLs, app labels and screenshots are all attacker-controlled data. Store as data and escape on render (stored-XSS and report-injection risk).

### 7.4 Run lifecycle

1. Client requests upload, Edge Function authorizes and returns a signed URL to the **quarantine** bucket (size and MIME limits, per-user quota).
2. Client uploads. A DB trigger or Edge Function creates a `jobs` row (`queued`).
3. Orchestrator claims the job (`SKIP LOCKED` or pgmq), downloads the sample over the trusted plane, and hashes it.
4. Orchestrator boots a fresh microVM from a pinned image digest, installs the sample, seeds canaries, and applies the environment and policy.
5. The driver executes the flow, and the recorder streams events to the orchestrator over a restricted channel (vsock or serial). It does not stream to Supabase directly.
6. Orchestrator tears the VM down, then parses artifacts in the evidence processor and writes events, findings and evidence to Supabase.
7. Report service builds and signs the report. A retention timer deletes samples and raw captures.

---

## 8. Isolation design (what is real and what is not)

| Mechanism | Boundary strength | Notes |
|---|---|---|
| Docker container (shared kernel) | **Weak** against kernel/emulator exploits | Acceptable only for a *labeled dev tier*. Never advertise as isolation for untrusted APKs |
| gVisor | Medium | Userspace kernel reduces attack surface but compatibility with KVM/emulator is poor |
| **Firecracker / Kata (microVM)** | **Strong (hardware virtualization + minimal device model)** | Needs KVM. Emulator inside needs nested virtualization or bare metal |
| Full VM per job (QEMU/KVM) | Strong, heavier | Simple and robust. Slower boot |
| Redroid (Android in container) | Weak (shares host kernel, needs binder modules on host) | Fast and attractive for scale, but not a security boundary |
| Android Emulator alone | Not a security boundary on its own | QEMU bugs exist. Treat the emulator as *inside* the microVM |

**Hosting realities:**
- Emulator speed needs KVM. Cloud nested virtualization support is uneven. Bare metal is the safe choice. **[verify provider options and cost]**
- x86 emulator images run ARM-only native libs via translation, which is imperfect. Some APKs ship only ARM libraries. ARM hosts or ARM images improve coverage at a performance cost.
- Play Integrity and Google Play Services dependent apps will not work on non-Play emulator images. Report as Not verified.
- Anti-emulator and anti-Frida logic is common. Behavior in the sandbox is **not proof of behavior on a real device**. This must be stated in every report's limitations.
- **Developer machine note:** this machine is macOS (Darwin 21.6). The Android Emulator works natively with HVF for development, but Docker on macOS cannot provide KVM, so the production-like isolation path needs a Linux host with `/dev/kvm`.

**Egress policy (default deny):** block RFC1918, link-local, cloud metadata (169.254.169.254), our own infrastructure ranges, SMTP, and inbound. Enforce rate, connection and bandwidth caps and a hard session timeout. DNS goes through our resolver, logged. Modes: offline, proxy-only (recorded), allow-list.

---

## 9. Technology stack recommendation

| Layer | Choice | Rationale |
|---|---|---|
| Frontend | React + TypeScript + Vite, TanStack Query, TanStack Virtual (timeline), d3-sankey/visx (journey), uPlot (time series), Tailwind + Radix primitives | Dense data UI. SPA suffices behind auth |
| Typography/design | Neutral dark theme, monospace for hashes/ids (JetBrains Mono), one sans (Inter or similar), semantic color only for claim levels | Matches the "forensics/observability" direction |
| Extension | WXT (TypeScript, MV3, Firefox + Chrome builds) | One codebase, cross-browser |
| Control plane | Supabase (Postgres, Auth, RLS, Storage, Realtime, Edge Functions) | As specified. Self-hostable (Apache-2.0) |
| Queue | pgmq (Supabase Queues) or `jobs` table with `FOR UPDATE SKIP LOCKED` | No extra infra |
| Orchestrator and evidence processor | **Python 3.12** | mitmproxy addons, Frida bindings, Androguard, pandas/DuckDB are all Python |
| Android | Android Emulator (AVD, Google APIs userdebug, API 33/34), adb, Frida (pin versions; bridge packaging changed in recent majors **[verify]**), mitmproxy (MIT), uiautomator2 or Maestro | Mature components |
| Static analysis | Androguard (Apache-2.0), apktool (Apache-2.0), JADX (Apache-2.0), apksigner. MobSF only as an optional separate service | Avoid GPL linkage |
| Web | Playwright (Apache-2.0) + Chromium, CDP Network domain, HAR, `SSLKEYLOGFILE` as an authorized decryption mechanism | Cheap, strong |
| MicroVM | Firecracker or Kata on bare metal (production), full QEMU/KVM per job (simplest), Docker (dev tier only, labeled) | See §8 |
| Evidence | NDJSON/Parquet in Storage, DuckDB for analysis, SHA-256 content addressing | Avoid flooding Postgres |
| Signing | Ed25519 over the report manifest, key in KMS or offline | Tamper evidence |
| Reports | Canonical JSON (versioned schema), HTML via templates, PDF via headless Chromium print | |
| IaC/ops | Terraform plus Ansible/Packer images, OpenTelemetry for the control plane | |

**Licences and terms to verify [verify]:** MobSF (GPL), Frida (wxWindows Library Licence), mitmproxy (MIT), JADX/apktool/Playwright/Androguard (Apache-2.0), Android SDK/emulator terms (redistribution and hosted use), Exodus signature data licence, tracker-list licences (e.g. DuckDuckGo Tracker Radar, disconnect.me lists), VirusTotal (public sharing of uploads, non-commercial API limits), Google Safe Browsing (non-commercial) versus Web Risk (commercial), urlscan.io (public-by-default scans).

---

## 10. Supabase architecture

### 10.1 Principles

- Supabase is the **control plane**. It never parses samples or executes them.
- Sandbox workers get **no Supabase credentials**. Only the orchestrator (service role, restricted network) writes.
- Every child table carries a denormalized `org_id` so RLS stays cheap (`(select auth.uid())` initplan pattern, membership checks via a `security definer` helper).
- The firehose does not go through Postgres Changes. Stream live timeline events via **Realtime Broadcast on private channels** (authorized via RLS on `realtime.messages`). Postgres Changes is used only for `runs` status and `findings`.

### 10.2 Core tables (logical)

| Table | Purpose / key columns |
|---|---|
| `profiles` | user profile, linked to `auth.users` |
| `organizations`, `memberships(org_id, user_id, role)` | teams, roles: owner, analyst, viewer |
| `investigations` | `id, org_id, created_by, kind(url\|apk), target_label, sha256, status, retention_until, authorization_attested_at` |
| `samples` | `investigation_id, storage_path (quarantine), sha256, size, mime_sniffed, validated_at` |
| `environments` | versioned config: image digest, API level, locale, geo, policies, instrumentation set, tool versions |
| `synthetic_profiles`, `canaries` | profile definition and per-run unique canary values (field type, encodings precomputed) |
| `runs` | `investigation_id, environment_id, profile_id, condition_label, run_index, status, started_at, ended_at, worker_image_digest, coverage jsonb` |
| `events` | partitioned by `run_id`: `id, run_id, seq, ts, category, resource, destination, classification(observed\|inferred), evidence_id, prev_hash, hash, payload jsonb`. Bulk-inserted by the orchestrator, with a per-run cap |
| `evidence` | `id, run_id, kind(pcap\|flow\|har\|screenshot\|logcat\|frida_trace), storage_path, sha256, size, redaction_state` |
| `findings` | `run_id/investigation_id, rule_id, claim_level(observed\|inferred\|not_verified), confidence, statement, evidence_ids uuid[], limitations` |
| `comparisons` | `investigation_id, set_a, set_b, method_version, diff jsonb, stats jsonb` |
| `reports` | `investigation_id, version, storage_path, manifest_sha256, signature, signer_key_id` |
| `user_policies` | reusable environment/policy presets |
| `audit_log` | append-only, written via `security definer` functions only |
| `jobs` | queue (or pgmq) |

### 10.3 Schema-level enforcement of the rules

```sql
create type claim_level as enum ('observed', 'inferred', 'not_verified');

-- "Never fabricate a security result": an OBSERVED finding must cite evidence.
alter table findings add constraint observed_requires_evidence
  check (claim_level <> 'observed' or cardinality(evidence_ids) > 0);

-- Example RLS pattern (org-scoped, denormalized org_id)
create function is_member(_org uuid) returns boolean
  language sql stable security definer set search_path = ''
  as $$ select exists (select 1 from public.memberships m
         where m.org_id = _org and m.user_id = (select auth.uid())) $$;

create policy investigations_select on investigations
  for select using (is_member(org_id));
```

Storage: private buckets `quarantine`, `evidence`, `reports`; path convention `org_id/investigation_id/...`; storage policies keyed on the path prefix; `file_size_limit` and `allowed_mime_types` on `quarantine`. Authors must add RLS **tests** (pgTAP or equivalent) for every table. The cross-tenant read test is a release gate.

### 10.4 Edge Functions allowed to exist

Issue signed upload URLs, validate and enqueue jobs, receive webhooks, serve short-lived signed download URLs. **Not allowed:** parsing APKs, fetching user-supplied URLs (SSRF), running analysis.

---

## 11. Flight recorder and data-journey model

### 11.1 Event schema (required fields)

`event_id, run_id, seq, ts (monotonic plus wall), subject (app package or site origin), category, resource, destination, classification (observed|inferred), evidence_ref, environment_ref, source (hook|appops|logcat|pcap|cdp|static), coverage_tag, prev_hash, hash`.

### 11.2 Data-flow states (explicit, never collapsed)

```
requested (manifest/prompt) → granted/denied → access attempted → access succeeded
   → [canary observed in outbound payload]  = TRANSMITTED (CONFIRMED)
   → [access + connection to destination in window, payload opaque] = TRANSMITTED (PROBABLE, inferred)
   → [pinned / undecryptable / not instrumented] = NOT VERIFIED
```

- *Requested* comes from the manifest. *Granted* from `pm`/appops. *Attempted/succeeded* from hooks and `appops` access history (a useful real OS signal). *Transmitted-confirmed* requires a canary match in decrypted traffic with the matching encoding noted.
- **Temporal proximity is never reported as exfiltration.** It is "Inferred: correlated".
- Each node and edge in the visualization carries a claim level and evidence links. Opaque edges are drawn visibly different from confirmed ones.

### 11.3 Differential method

- N runs per condition (start at N=3–5, tune from measured variance), randomized order, fresh VM each time.
- Normalize: strip timestamps, UUIDs, session tokens, CDN hostnames where mapped. Compare destination sets with presence frequency (k of N), request shape clusters (method, path template, header keys, body schema), permission interactions, and first-seen timing.
- Report effect sizes and counts, not "proof". Small-N statistics are descriptive. State what was and was not controlled.
- **Correlation is not exfiltration** appears in the UI next to every difference.

### 11.4 Tamper evidence

Hash-chain events per run, content-address evidence, sign the report manifest. This proves the report was not altered after generation. It does **not** prove the sandbox observed everything, or that the app behaves the same on real devices.

---

## 12. Threat model

### 12.1 Assets

User accounts, uploaded samples and URLs (may be confidential), investigation results and evidence (may contain tokens captured from traffic), the orchestrator's service credentials and the report signing key, the worker fleet and its compute budget, platform reputation (abuse origin), and the integrity of reports (reputational and legal asset).

### 12.2 Adversaries

| Adversary | Goal |
|---|---|
| Malicious APK/site author | Escape the sandbox, evade analysis, attack the platform, attack the analyst through report content |
| Malicious platform user | Abuse compute (miners, proxies, DDoS, spam), scan internal networks, exfiltrate other tenants' data, use us to fetch URLs (SSRF) |
| Curious or hostile tenant | Cross-tenant data access via RLS or storage mistakes |
| Vendor under investigation | Detect and fingerprint analysis (emulator checks), legal pressure, poison results |
| Network attacker / compromised dependency | Supply chain via Frida/mitmproxy/images, MITM on worker links |
| Insider / compromised operator | Access samples and signing key |
| Hostile upstream content | Illegal content (CSAM, malware distribution) submitted as samples or URLs |

### 12.3 Attack surfaces

Upload endpoint and Storage, URL-submission path, parsers (zip, manifest, DEX, image decoders, PDF generation), the mitm gateway parsing hostile traffic, emulator/QEMU device model, hypervisor and kernel, the orchestrator-to-guest channel (vsock/adb), the report renderer (XSS/HTML injection from sample strings), Supabase RLS and Storage policies, Edge Functions, the extension (privileged APIs), CI and image build pipeline.

### 12.4 Escape and failure scenarios (and mitigations)

| Scenario | Mitigation |
|---|---|
| Android app breaks out of emulator to guest kernel or QEMU | microVM per job, minimal device model, no shared mounts, fresh image per run |
| Guest VM escape to the host | Dedicated hosts (no co-tenancy with the control plane), patch cadence, seccomp/jailer, host holds no secrets |
| Compromised host steals credentials | Orchestrator holds credentials, not workers. Short-lived scoped tokens |
| Sample exploits a parser | Parse only inside workers, resource limits (CPU, memory, wall clock), zip-bomb and entry-count limits, drop privileges |
| Malicious strings attack the report viewer | Treat all sample-derived text as data. Escape on render, strict CSP, render PDF in a sandboxed worker |
| Egress abuse (DDoS, mining, SMTP spam, internal scanning) | Default-deny egress, rate/bandwidth/connection caps, port blocks, metadata-range block, short sessions, quotas, email-verified accounts, authorization attestation |
| Platform used as a fetch/SSRF proxy for URLs | URL fetching only from isolated workers with egress policy. Never from Edge Functions or the backend |
| Cross-tenant leakage | RLS plus Storage policies, pgTAP tests, org_id on every table, no service-role key on clients |
| Secrets in captured traffic stored and later shared | Redact tokens and credentials at ingest (retain header names, canary hits, hashes). Raw captures encrypted and short-retention |
| Report forgery or tampering | Hash chain, signed manifest, key in KMS |
| Supply-chain compromise of tools/images | Pinned digests, SBOM, reproducible image builds, vulnerability scanning |
| Illegal content submitted | Content policy, takedown and reporting process, quarantine, legal review before any public hosting of samples |

### 12.5 Network security

TLS everywhere, orchestrator outbound-only to Supabase, no inbound path to workers, private worker network, separate netns for the gateway, DNS resolver logging, no shared credentials between tenants' jobs.

### 12.6 Data retention (defaults to be validated with counsel)

- Samples and raw captures: delete after a short window (proposal: 7 days) or on user request.
- Derived reports and findings: retained until the user deletes them.
- Synthetic identities: non-personal by design, retained freely.
- URLs the user submits and extension-derived data: personal data. Minimize, no sale, no secondary use, DPA and privacy policy needed.
- Audit logs: append-only, retained for security purposes, with a documented period.
- "Destroy session data" has an observable result: a deletion record in `audit_log` and a verified storage listing.

### 12.7 Known limitations (must appear in docs and reports)

Not perfectly secure. Anti-analysis can hide behavior. Emulator and non-Play images change app behavior. Pinned or custom-encrypted traffic is Not verified. Java hooks do not cover all native access. Absence of findings is not evidence of safety. Results from one environment do not generalize to all devices, regions, or accounts. Server-side behavior (what a server does with received data) is not observable.

### 12.8 Legal and ethical (not optional)

Require an authorization attestation to test any third-party website, app or network. Document terms-of-service risk for running commercial APKs. Establish a disclosure policy for discovered leaks and malware. Review redistribution and hosted-use terms of the Android SDK/system images. Get legal review for the sample hosting model and for GDPR roles.

---

## 13. Technically difficult components (ranked by risk)

1. **Exploration coverage.** Most privacy-relevant behavior sits behind login walls, onboarding, and specific UI paths. Fully automatic exploration is a research problem. MVP: first-launch behavior plus user-supplied scripted flows.
2. **Run-to-run nondeterminism** versus condition effects (ads, A/B tests, time, network). It determines whether differential testing works at all.
3. **TLS visibility.** Unpinning works for common stacks and fails for native/Flutter pinning. The system must degrade honestly to Not verified.
4. **Isolation at acceptable cost.** Emulator in a microVM needs KVM (bare metal or nested). Per-run cost and boot time define the business model.
5. **Instrumentation coverage and anti-analysis.** Frida/emulator detection, native syscalls. Measure and report coverage per run.
6. **Canary detection correctness.** Encoding matrix, protobuf/compression/chunking, salted hashes. Needs a ground-truth benchmark with precision and recall.
7. **SDK attribution.** Obfuscation and thread hops complicate stack-to-owner mapping.
8. **Evidence pipeline at volume.** Event firehose, redaction, partitioning, Realtime fan-out.
9. **RLS and Storage correctness.** Multi-tenant bugs are easy to introduce and expensive.
10. **MV3 extension limits** and cross-browser differences.
11. **Cloaking.** Sites and apps treating analysis environments differently.
12. **Abuse prevention** for an open execution platform.

---

## 14. Assumptions that require proof (with pass/fail tests)

| # | Assumption | Proof test | Kill/pivot signal |
|---|---|---|---|
| A1 | Users and researchers want this and would adopt it over scripts | 8–12 interviews: privacy researchers, journalists, compliance engineers. Ask about existing workflows | Nobody pays in time or effort |
| A2 | Competitor gaps are real (verify AppCensus, MobSF dynamic, Blacklight, commercial scanners) | Primary-source review, hands-on trial | A tool already covers differential plus evidence grading |
| A3 | Emulator-in-microVM boots and is usable within budget | Build on a KVM host. Measure boot time, memory, cost per run | Not feasible below an acceptable cost |
| A4 | System-CA MITM plus unpinning decrypts a meaningful share of target apps | Run on a corpus (F-Droid apps, top free apps with authorization). Measure decrypt rate | Below ~50% decryptable on the target corpus |
| A5 | Canary seeding is read by apps and reachable through standard APIs | Own test app plus F-Droid apps with known behavior | |
| A6 | Multi-encoding canary matcher has high recall and near-zero false positives | Ground-truth app that leaks canaries in known encodings. Measure precision/recall | Recall too low to claim Confirmed |
| A7 | Flight recorder with ~10 hooks captures the key events | Compare to ground-truth app behavior and appops history | Large coverage gaps in realistic apps |
| A8 | Differential signal exceeds baseline variance | Run the same app N=10 under identical conditions. Measure destination/request-shape variance, then compare to condition effects | Variance dominates for most apps |
| A9 | First-run (pre-login) behavior is interesting enough | Sample 50 apps. Count how many send third-party traffic before consent | Too few interesting flows |
| A10 | Stack-trace SDK attribution is reliable | Test on apps with known SDKs, incl. obfuscated builds | Low accuracy |
| A11 | Playwright web differential finds consent/GPC violations at useful rates | Run on a curated site set. Compare with manual review | |
| A12 | Supabase RLS plus Storage supports the multi-tenant model without performance or leak issues | pgTAP tests, load test events and Broadcast | |
| A13 | Hosting and legal model is viable (SDK terms, samples storage, abuse handling) | Legal consult before any public hosted beta | Terms prohibit the hosted model |
| A14 | Evidence-grade reports are credible to a regulator/editor | Show to 2–3 domain experts | Not considered convincing |

---

## 15. Roadmap

Durations assume a small team (1–3 engineers) and are **estimates**.

| Phase | Output | Est. | Gate |
|---|---|---|---|
| **1 Product research** | Interviews, verified competitor matrix, scope decision | 2 wks | A1, A2 |
| **2 Architecture** | Schemas, API contracts, event/report schema v0, threat-model review, naming | 1–2 wks | Design review |
| **3 Technical proofs** (P1–P8 below) | Working throwaway rigs with measurements | 4–6 wks | A3–A8, A10, A11 |
| **4 Core development** | Frontend shell, Supabase schema/RLS, orchestrator, Android and web pipelines, timeline | 6–8 wks | Cross-tenant test suite passes |
| **5 Advanced** | Differential engine UI, SDK attribution, policies, signed reports | 4–6 wks | Ground-truth benchmark published |
| **6 Validation** | Isolation tests, failure injection, evidence accuracy, performance | 3–4 wks | External security review |
| **7 Polish** | Docs, reproducible demos, deployment guide, hackathon material | 2–3 wks | |

**Phase 3 proofs:**

- P1: Emulator in microVM boots, installs APK, egress is controlled. Measure cost/time.
- P2: MITM decryption on API 33/34 Google APIs images (system CA, unpinning). Measure decrypt rate.
- P3: Canary seeding (contacts, media, mock location, settings) read by a test app.
- P4: Canary matcher on flows with a known-leak ground-truth app. Measure precision/recall.
- P5: Recorder (Frida hooks, appops, logcat) coverage versus ground truth.
- P6: Determinism: same app, same condition, 10 runs. Quantify variance.
- P7: Playwright detonation and web differential, including a cloaking test.
- P8: Hash-chained event log plus signed report, verified by an independent script.

### MVP definition

**"First-run privacy differential."** Upload an APK (or enter a URL with an authorization attestation), get a static summary, run **two conditions × N runs**, see a timeline and data journey with claim levels, see a differential comparison, and export a signed, evidence-linked report. It needs three demo targets: our own **labeled synthetic test app** with deliberately known behaviors (a pre-consent beacon, a canary leaked hashed, a location-gated upload, and a pinned destination to demonstrate "Not verified"), a set of open-source F-Droid apps where behavior can be verified against source, and one or two websites we control.

**Explicitly out of MVP:** interactive streaming, teams, extension network inspection, iOS, threat-intel integrations, AI explanations, public sharing.

### Advanced roadmap

V1: extension (local-first), split APK support, SDK attribution, declared-vs-observed audit, teams and policies, redaction and sharing. V2: interactive sessions (Kasm/neko integration), automated exploration research, pluggable detector ecosystem, managed hosted workers, optional AI explanation layer (cited, labeled).

---

## 16. Path to an internationally competitive open-source product

1. **Scientific credibility:** publish a benchmark and ground-truth corpus (precision/recall for canary detection and attribution, variance for differential runs). Consider a workshop or conference submission (privacy-enhancing-technologies or security venues). Reproducible numbers are the strongest differentiator against closed tools.
2. **Open formats:** an Evidence/Experiment schema and a detector plug-in interface (SDK signatures, encodings, hook scripts, consent-flow definitions). These are low-barrier contributions and make the project a standard others build on.
3. **Contributor ergonomics:** a one-command dev environment (`docker compose` plus documented KVM path), a labeled demo app and corpus, clear threat model and security policy, good-first-issues in detectors and signatures, governance and code-of-conduct files.
4. **Licensing:** recommend Apache-2.0 core to encourage adoption. Keep MobSF-style GPL tools as separate optional services. AGPL protects against hosted clones but narrows corporate and contributor adoption. Decide deliberately with counsel.
5. **Credibility through use:** responsibly disclosed case studies on real apps and sites, with vendor-notified findings and evidence packages. This drives press, regulators and contributors.
6. **Funding and ecosystem:** grants for privacy and open-source infrastructure (e.g. NLnet, OTF, Sovereign Tech Fund, Mozilla **[verify current programs]**). Commercial path: hosted managed workers (compute is the real cost), compliance audit reports for developers and agencies, and enterprise self-hosting support.
7. **Hackathon framing:** lead with the live differential demo on the labeled synthetic app (toggle location, watch destinations and confirmed flows change, export a signed report), then show the "Not verified" case. Honesty about limits is a strength with technical judges.

---

## 17. Decisions needed from you before Phase 2

1. **Wedge:** confirm "reproducible privacy experiments (pre-consent/first-run differential)" as the product center, with Android first for the signature feature and the web engine as the first proof.
2. **MVP cuts:** confirm removal of interactive streaming, teams, iOS and the full 13-screen UI from the MVP.
3. **Infrastructure:** do you have, or can you rent, a Linux machine with KVM (bare metal or nested virtualization) for Phase 3? This is the largest practical blocker.
4. **Team and timeline:** who builds this, and what is the hackathon date? This decides whether Phase 3 gets 4 weeks or 1.
5. **Legal:** willingness to take counsel on SDK/hosting terms and abuse policy before any public hosted beta.
