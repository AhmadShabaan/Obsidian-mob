# Obsidian 2.22: mobile network security audit toolkit (Flutter)

Obsidian is an Android app for authorized network assessment. It discovers devices on your network, scans them with eight scanner "agents", grades the risk automatically, tracks findings until they're fixed, and can explain results with AI.

## Verified on a real phone (Redmi 2404ARN45A, Android, 2026-12-21)

Results from the on-device integration test ([`screenshots/results.txt`](screenshots/results.txt)):

| Check | Result |
| --- | --- |
| Full **1–65535** TCP-connect scan (Insane, multi-core) | **41.7 s · 1,573 ports/s**, all 3 planted listeners found (0 missed) plus 2 real services |
| Stop button on a long scan | Stopped cleanly after 1,624 ports |
| LAN discovery 192.168.2.0/24 | 5.3 s, 7 live hosts, router and Apple device identified |
| HTTP header audit / TLS cert / TCP ping / DNS (github.com) | All working: grade B (88/100), certificate trusted |
| Every screen at the phone's large font size | No layout errors |

There are 29 step-by-step screenshots in [`screenshots/`](screenshots/).

### Firebase SOC sync, tested live against project `obsidian-soc`
| Check | Result |
| --- | --- |
| Analyst sign-in, scan auto-uploaded to the evidence vault | ✅ |
| Download & verify | ✅ all SHA-256 seals valid |
| Report altered directly in Firestore (open ports removed) | ✅ **detected**: "1 report FAILED integrity check" |
| Team detection rules published and pulled back | ✅ hash-verified, then applied |
| Audit trail | ✅ sign-in, scan, download and rule events recorded |
| Audit trail tamper-proof | Found a rules flaw (edit was possible), fixed and re-verified, see [FIREBASE_SETUP.md](FIREBASE_SETUP.md) |

Screenshots of these steps are the `screenshots/cloud_*.png` files.

### Speed engine (2.2)
- The scan is split across **up to 6 CPU cores** (Dart isolates), each with its own connection pool. That's about 3× faster than a single core.
- The **adaptive timeout** follows RFC 6298 (SRTT + 4·RTTVAR), learned live from every answered probe, so queueing delay from hundreds of parallel connects is measured rather than guessed.
- Timed-out ports are retried with a longer timeout, so no open port is missed under load.

### Comparing with nmap in Termux
Without root, Termux nmap can only do a TCP connect scan, the same method as Obsidian. For a fair comparison, run `nmap -sT -p- -T4 <target>` and compare with Obsidian's **Insane** preset and ports `1-65535` on the same target.

## What's new in 2.22

**Hydra — a real online credential auditor.** A new Tools entry under *Credential auditing* (`lib/hydra.dart`, `lib/screens/hydra_screen.dart`). Unlike Intruder (an HTTP fuzzer that tabulates responses for you to read), Hydra actually performs the logins itself and reports which username/password pairs authenticate — the way THC-Hydra does — across every password-authenticated service a phone can speak natively:

- **Services:** SSH, FTP, Telnet, SMTP (AUTH LOGIN), POP3, IMAP, HTTP Basic, HTTP form (POST), MySQL (`mysql_native_password`), PostgreSQL (cleartext/MD5), LDAP (simple bind), MQTT, Redis, VNC (RFB DES challenge), and SNMP (community string) — every password-authenticated protocol a stock (non-root) phone can speak. SSH runs through a vendored, patched copy of `dartssh2 2.14.0` (`third_party/dartssh2`, one-line null-promotion fix so it compiles on Dart 3.13+); it's the newest `dartssh2` that keeps `pointycastle 3.x`, so the interception CA's crypto stack is untouched. Every other service is pure `dart:io`.
- **Username modes.** Each service declares whether a username is **required**, **optional**, or **none**. Password-only services (VNC, SNMP community, Redis) run with the password list alone, and a **Use username** toggle lets you turn the username off for any optional service (e.g. password-spraying HTTP Basic).
- **Wordlists with the .txt loader.** Username and password fields each have a **Load .txt** button (the same SAF picker as Intruder, via `pickTextFile`), or type entries one per line. The engine runs the username×password grid with a configurable number of **parallel tasks**, **stop-on-first-hit**, and a per-attempt timeout; a found username is not tried with further passwords.
- **Live results.** Valid credentials are highlighted as they're found; every attempt is tabulated with its server reply and latency. The run is recorded in **History**.
- **Equivalent `hydra` command.** The screen shows (and copies) the matching THC-Hydra command line for operators who want to run it on a full Kali/Termux host.
- **Authorized targets only.** Online password guessing is intrusive and can lock accounts. Obsidian performs the logins and reports results for a human — it does not act on the accounts, and there are no stealth/evasion features by design.

## What's new in 2.21

- **Intruder payload lists from files.** Each Intruder payload set now has a **Load .txt** button that opens the system file picker (SAF), so you can load a `username.txt` / `password.txt` (or any wordlist) from **Downloads** or anywhere on the device — pick a username list into set 1 and a password list into set 2 for a cluster-bomb attack. Previously lists could only be pasted in by hand. Backed by a `pickTextFile` method on the `obsidian/mediastore` channel (reads the chosen document via `contentResolver`, capped at 2 MB); non-empty lines are loaded into the set, one payload per line. Lists still start empty — you supply your own.

## What's new in 2.20.1

- **Export CA straight to Downloads.** *Export CA certificate* now writes `obsidian-ca.crt` directly into the device's public **Downloads** folder via a MediaStore platform channel (`android/app/.../MainActivity.kt`), registered with the `application/x-x509-ca-cert` MIME type, so Android's certificate installer and file pickers see it immediately — no file-manager or adb step on any device. Falls back to app-private storage if MediaStore is unavailable. (2.20.0 wrote it to the app's own files dir, which Android 14+ won't let the certificate installer browse into.)
  - Install flow is now self-contained: **Export CA certificate → Settings → Install a certificate → CA certificate → Downloads → obsidian-ca.crt.** On Android 14+ a CA can only be installed through Settings (the OS blocks app/intent-driven CA installs by design).

## What's new in 2.20

**Burp-style toolkit — part 3 of 3: the intercepting proxy.** The toolkit is now complete. A new Tools entry under *Intercept & craft*:
- **Intercepting proxy** — a real on-device MITM proxy (not a stub). Start it on a port, point another device's Wi-Fi proxy (or a local browser) at the shown `address:port`, and every request appears in **Traffic**. Turn on **Intercept** to hold each request so you can **edit the raw request, Forward, or Drop** it — exactly like Burp's Proxy tab.
  - **HTTP** is relayed and captured as-is. **HTTPS** is MITM-decrypted for devices that trust the exported CA (plain tunnelling otherwise), so you see decrypted request/response pairs.
  - **CA certificate** — Obsidian generates its own root CA once (persisted, RSA-2048) and mints a per-host leaf on the fly, signed by that CA. **Export CA certificate** writes `obsidian-ca.crt` to storage with on-screen install steps; install it on a device you control to decrypt its HTTPS. The CA carries `BasicConstraints CA:TRUE` + `keyCertSign` and each leaf a dNSName SAN + `serverAuth`, so Android (and strict BoringSSL) accept the chain.
  - **Send to Repeater / Send to Intruder** from any captured request — carries the full request straight over.
  - Verified end-to-end in unit tests: a strict loopback TLS handshake validates the minted chain against the CA (no bad-cert override), and real HTTP + HTTPS traffic is routed through the live proxy via `HttpClient`'s `findProxy` with a client that trusts **only** the generated CA.
  - **Authorized testing only.** A trusted MITM CA can read HTTPS on any device that trusts it — install it only on devices you own or are authorized to test, and remove it when finished. The proxy records traffic for a human to read; it performs no automated exploitation or evasion.

## What's new in 2.19

**Burp-style toolkit — part 2 of 3: Intruder.** A new Tools entry under *Intercept & craft*:
- **Intruder (web credential guessing / HTTP fuzzer)** — mark payload positions in a request with `§ … §` (select text → **Mark §**), pick an attack type, add payload lists and run. Response table shows status / length / time per request and flags any matching your optional grep regex (green). You read the table — Intruder reports, it never auto-extracts credentials or logs in.
  - **Attack types** (Burp-parity): **Sniper** (one position at a time), **Battering ram** (same payload in all positions), **Pitchfork** (per-position lists in lockstep), **Cluster bomb** (every combination — the user×password grid).
  - **Payload lists start empty**, exactly like Burp — paste your own, one per line. Bounded (≤5000 requests), concurrent, cancellable.
  - **Send to Intruder** from Repeater — the crosshair button carries the current request straight over.

Still to come: the **intercepting proxy** (part 3) — on-device proxy + MITM CA + install flow. Everything here is manual authorized-testing tooling.

## What's new in 2.18

**Burp-style toolkit — part 1 of 3.** A new Tools section, *Intercept & craft*:
- **Repeater** — a real HTTP request workbench. Pick any method (GET/POST/PUT/DELETE/PATCH/HEAD/OPTIONS/TRACE), set the URL, edit raw request headers and body, send, and inspect the complete response: status line, every header, body, timing and size (Raw / Body / Headers views). Keeps a request history you can reload and resend; each send is logged to History.
- **Decoder & Comparer** — the full Burp decoder set: **Smart decode** (auto-detect), URL, HTML (incl. numeric entities), Base64, Base64URL, ASCII hex, octal, binary, GZIP compress/decompress, deflate/inflate, and MD5 / SHA-1 / SHA-224 / SHA-256 / SHA-384 / SHA-512 and JWT decode. Chain transforms with "use output as input". **Comparer** does a line-level LCS diff of two blobs (e.g. two responses) with added/removed/unchanged counts.

Still to come: the **intercepting proxy** (on-device proxy + MITM CA + install flow) as its own release. Everything here is manual authorized-testing tooling — no automated exploitation or evasion.

## What's new in 2.17

**Method choice now follows the target.** In the SQLi deep scan, with "All methods":
- **Information pages** (links carrying query parameters) are tested with **GET, OPTIONS and HEAD** — the read methods — all delivering the payload in the query string.
- **Forms** (search fields and any other named input) are tested with **POST and PUT** (payload in the body) plus **OPTIONS and HEAD** against the field. HEAD and OPTIONS confirm via status + Content-Length differential and time-blind, since they return no body.

**Every Tools run is now saved to History.** Starting any test under Tools → (HTTP headers, TLS cert, TCP ping, DNS, web audit, DNS enumeration, content discovery, SNMP, Cloudflare, subdomain discovery, fingerprint, SQLi) records a **Tool runs** entry with the **tool name**, the **target**, the **time**, a short **outcome summary**, and a badge for any findings it added. History now has two sections — *Port scans* and *Tool runs* — each independently swipe-to-delete and clearable.

## What's new in 2.16

**Every SQLi test is now shown — full transparency.** Each tested parameter is an expandable card that lists **every request the scanner sent**, so you can see exactly what ran:
- the **entry point** (method + location + parameter, e.g. `POST body:user`),
- the **endpoint** (full URL),
- the **exact request/payload** as a copyable "command" line (query string, form body, header or cookie with the injected value in place), and
- the **server's response** signal (HTTP status · size · round-trip ms).

Confirmed findings also carry a **Reproduce** block in the saved finding — the specific requests whose differential proved the injection, so a defender can replay them. Nothing changed about the detection itself; it's just no longer a black box.

## What's new in 2.15

**SQLi deep-scan now uses the full wordlists and every method.** The whole-site scan gained three toggles:
- **Brute subdomains (20k list)** — resolves the bundled `subdomains-20k.txt` against the target and folds every live host into the scan, on top of the passive sources (HackerTarget, crt.sh).
- **Deep directory list (4,751)** — discovers pages with the bundled `content-common-4700.txt` via the same content-discovery engine the Content tool uses (soft-404 baseline), then crawls and tests what it finds.
- **All methods** — for every parameterized URL it adds **POST and PUT body** variants of the same parameters, and seeds **header (User-Agent/Referer/X-Forwarded-For) and cookie** injection points on **every discovered page**, not just the root. This is why earlier scans of mostly-static sites showed GET-only: other methods only had points where a form existed. Now they're exercised site-wide.

Everything stays confirmation-only — proven injections, no dumping/evasion.

## What's new in 2.14

**SQL injection scanner (new tool) — confirmation, not guesswork.** A parameter is reported only when a reproducible **proof** fires; there are no "possible" flags:
- **error-based** — a quote raises a DB error *and* the balanced/commented payload removes it and restores the page (break → repair);
- **boolean-blind** — distinct TRUE tautologies all match the baseline while distinct FALSE conditions all diverge, across six injection **boundaries** (single-/double-quote, numeric, parenthesis, comment styles);
- **arithmetic-inline** — `id=6-1` renders like `id=5` but `id=6` differs (the server evaluated the math in SQL);
- **time-blind** — the response delay **scales** with the requested `SLEEP` (2s vs 6s), ruling out a slow endpoint.

It tests **GET, POST and PUT** parameters (query and body) plus **header and cookie** injection points, and audits **OPTIONS** for dangerous enabled methods (PUT/DELETE/TRACE…). A **whole-site deep scan** mode enumerates subdomains, discovers pages (path list + same-site crawl), extracts every injection point from links and forms, and confirms each. DBMS signatures cover MySQL/MariaDB, PostgreSQL, MSSQL, Oracle and SQLite. **Detection/confirmation only — it never dumps data, reads files, runs commands or evades WAFs.** Confirmed injections save as High findings; authorized targets only.

## What's new in 2.13

**Subdomain discovery, rebuilt.** The subdomain tool is now a full **inventory**, not just a takeover check: it enumerates subdomains (HackerTarget, crt.sh, ~80 common names), **resolves every one** to its A record / CNAME concurrently, **attributes the owning network of each IP** (reverse DNS + RDAP), and *then* flags dangling-CNAME takeovers on top. A run on a live domain now returns dozens of resolved subdomains with owners — e.g. `github.com` → 62 subdomains, 62 resolving, 19 on takeover-prone services. Toggle "resolving only" to hide dead names; confirmed takeovers still save as **High** findings.

**WAF fingerprint, now active.** Beyond passive header/cookie/body detection, the tool sends a **malicious-looking probe** (XSS + SQLi markers) and reports whether a WAF blocked it — so it detects a WAF even when identifying headers are stripped. It also grades the **security response headers** (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy — present/missing) and lists the **leaked banner headers** (Server, X-Powered-By, Via, X-Cache…).

## What's new in 2.12

**Subdomain takeover detection (new tool).** Gathers a domain's subdomains (HackerTarget, crt.sh, common names), resolves each CNAME, and flags any that point at an **unclaimed** cloud resource — GitHub Pages, S3, Heroku, Azure, Shopify, Fastly, Netlify and ~15 more — by fingerprinting the service's "unclaimed" response. Confirmed-vulnerable ones are saved as **High** findings. Runs through a concurrent pool; confirm manually before acting.

**WAF & tech fingerprinting (new tool).** Identifies the WAF/CDN (Cloudflare, Akamai, Sucuri, Imperva, CloudFront, Fastly, F5…) and the software stack (nginx/Apache/IIS with versions, PHP/ASP.NET, WordPress/Drupal/Joomla, Laravel/Django/Rails/Next.js, Angular/Vue/React, jQuery/Bootstrap) from response headers, cookies and body markers. Optionally saved as an Info finding.

**Cloud/CDN owner attribution in the Cloudflare audit.** Every reachable origin candidate is now attributed to its **owning network** via reverse DNS + **RDAP** (free, keyless, works for any IP — no hardcoded address lists). A candidate on a **CDN/edge** network (Akamai, Fastly, CloudFront…) is flagged as a *front* and demoted from "confirmed origin"; one on a **cloud/hosting** network (AWS, Linode, DigitalOcean…) stays a candidate but is clearly labelled with its owner. This fixes edge IPs being mislabelled as the true origin.

## What's new in 2.11

**Free passive-source enrichment for the Cloudflare audit (no key, no signup).** The origin audit now widens its net using free, keyless intel sources: **HackerTarget host search** (returns `hostname,ip` pairs directly) and **crt.sh** Certificate Transparency logs (subdomains from every TLS cert the domain issued). Both run automatically — no account needed. Every IP they surface flows into the **same TCP-connect + Host-header confirmation + reachability engine** as the DNS-derived candidates, so nothing is trusted blindly. The audit probes up to 200 candidates using a **concurrent worker pool (24 at a time)** with a 3s connect timeout, so even a large domain finishes in seconds rather than minutes; the result shows a per-source status line.

**Optional SecurityTrails key (for the future).** There's also a field to paste your own [SecurityTrails](https://securitytrails.com/) API key (stored locally with `flutter_secure_storage`; **the app ships no key**). With a key set, each audit spends **one** request on historical A records (pre-Cloudflare origins). Note SecurityTrails has retired its free API tier, so this is only useful if you have a paid key — the free sources above cover the keyless case. Quota/invalid-key responses (401/403/429) are surfaced, not fatal.

## What's new in 2.10.1

**Reachability tagging for origin candidates.** The Cloudflare audit now searches a much broader set of subdomains for non-Cloudflare IPs and, for every candidate, makes a **raw TCP connection** to ports 443/80 before the HTTP check. Each candidate is tagged: **reachable** (the connection succeeded — a real, directly-accessible lead, shown with its open port), **firewalled?** (packets were dropped/timed out — the classic signature of an origin that's firewalled, but whose IP the DNS record still leaks), or **port closed** (host up, no web service). Reachable-but-unconfirmed hosts become Medium findings; filtered ones become Low findings that still disclose the IP. The candidate list is sorted reachable-first.

## What's new in 2.10

**Cloudflare origin & misconfiguration audit.** Tools → Recon & enumeration → Cloudflare origin audit takes a domain and does the full real pipeline: it detects whether the site is proxied by Cloudflare (bundled IPv4 range list + `cf-ray`/`Server` headers), then hunts for the real origin IP through DNS side-channels that Cloudflare does not proxy — **MX / mail hosts, SPF `ip4:` entries, non-proxied apex records, and origin-revealing subdomains** (`direct`, `origin`, `cpanel`, `dev`, `staging`, `mail`, …). Each candidate IP is **confirmed for real** by connecting to it directly with the site's true `Host` header and comparing the page title / body size against the Cloudflare-fronted baseline, with a confidence score (redirects are never followed during confirmation, so a bounce back to Cloudflare can't fake a match). A confirmed origin is recorded as a **High** finding (WAF/DDoS bypass); non-proxied records that leak infrastructure are **Medium**. No API keys, no external services — all of it runs natively on the phone over raw DNS and HTTP(S). *Authorized testing only.*

## What's new in 2.9.2

**Large bundled wordlist for Content discovery.** The Content discovery wordlist picker gains a **Large list (4,751)** option — the SecLists-style `raft`/`common` directory-and-file list bundled at `assets/wordlists/content-common-4700.txt` — alongside the built-in 183-path list, paste, and load-from-file. Default stays the quick 183-path list.

## What's new in 2.9.1

**Selectable subdomain wordlists for DNS enumeration.** The subdomain sweep is no longer fixed at the built-in quick list — tap the list picker on the DNS enumeration screen to choose the **Quick list (76)**, a bundled **Top-20k list** (SecLists `subdomains-top1mil-20000.txt`), a **pasted** list, or a `.txt` file you load from the device's wordlists folder. The quick list stays the default so demos stay fast; the 20k list is one tap away when you want depth.

## What's new in 2.9

**Web server audit (Nikto-style).** Tools → Recon & enumeration → Web server audit points at one URL and runs a single pass: it grades security headers, enumerates allowed HTTP methods (flagging write/debug methods and TRACE/XST), checks a curated 51-entry database of known-risky files and interfaces (`.git`, `.env`, `.htpasswd`, phpMyAdmin, Adminer, Tomcat Manager, ELMAH, actuator, cgi-bin probes, config/backup/dump files…), and flags end-of-life server software from the `Server` banner (old Apache, nginx, IIS, PHP, OpenSSL). Every finding rolls into the findings list. Actual Nikto (Perl + its GPL plugin databases) can't run on an unrooted phone, so this is Obsidian's own license-clean equivalent.

## What's new in 2.8

Four full recon tools, all phone-native (no root) and read-only, under **Tools → Recon & enumeration**:

- **DNS enumeration** — queries A/AAAA/NS/MX/TXT/SOA/CNAME with a self-contained DNS client (own query builder and response parser, handling name compression), sweeps common subdomains (selectable wordlist — see 2.9.1), and attempts a zone transfer (AXFR) against each name server. A successful AXFR is recorded as a High finding.
- **Content discovery** — a Gobuster/ffuf-style path brute-forcer: walks a built-in 183-path wordlist, or your own pasted/loaded `.txt` wordlist (plus optional extensions) over HTTP(S), concurrently, with a soft-404 baseline so catch-all servers don't produce false hits. Found paths save as findings.
- **SNMP walk** — a real SNMP v1/v2c GETNEXT walk with its own BER/ASN.1 codec; reads device info with a community string and flags a readable agent (High for `public`).
- **Deeper TLS audit** — the certificate inspector now parses the DER for Subject Alternative Names and public-key algorithm/size (flags RSA < 2048-bit), and checks for the HSTS header. *Honest limit:* Dart on an unrooted phone can't force individual TLS versions or enumerate cipher suites, so full testssl.sh-style cipher scanning needs a desktop tool — that part is deliberately out.

Plus a **built-in script pack** (Tools → Script engine → Import → "Add built-in pack"): 16 ready Nuclei-style checks for common exposures (`.git`/`.env`/backup files, `server-status`, phpinfo, Spring actuator, Adminer, directory listing, and more).

Every module is covered by tests on real sockets (unit + live DNS and certificate parsing, plus an on-device headless run for content discovery, the SNMP walk and DNS parsing).

## What's new in 2.7

**A script engine with three levels.** Obsidian now runs a library of checks on open ports, each tagged by intent, and you turn the levels on or off per scan (Tools → Script engine, or on the Scan screen). Ultron runs them; every script is editable and you can add your own.

| Level | Checks | Default |
| --- | --- | --- |
| **Scanning** | banner, HTTP title, HTTP methods, robots.txt, TLS certificate | On |
| **Vulnerability assessment** | no-auth Redis/Memcached, anonymous FTP, exposed files (.git, .env, backups), permissive CORS | On |
| **Offensive** | documented default-credential check (HTTP Basic), SMTP open-relay test | **Off until you enable it** |

The offensive checks are active but **not** destructive: the default-credential check tries only a short fixed list of vendor defaults and stops at the first hit (it is not a password brute-forcer), and the open-relay test stops before sending any mail. Obsidian has no brute-force, denial-of-service or exploit-payload scripts by design — those attack or damage a target rather than audit it. Enabling the offensive level asks you to confirm you are authorized.

**Import your own scripts.** Tools → Script engine → Import lets you add a `custom` script from a pasted JSON snippet or a `.json` file (put files in `Android/data/edu.mad.obsidian_audit/files/scripts/`). A custom script is defined as data — what to send, a regex to match, the service/version to report, and an optional finding:

```json
{ "id": "redis-exposed", "type": "custom", "category": "assessment", "ports": "6379",
  "send": "INFO server\r\n", "match": "redis_version:([\\d.]+)", "service": "Redis",
  "finding": { "severity": "High", "title": "Redis reachable and answering", "fix": "Require auth." } }
```

It runs on the next scan with no rebuild. (nmap's own `.nse` scripts are Lua tied to nmap's engine and can't run here, and are license-restricted, so Obsidian uses this portable format instead.)

## What's new in 2.6

**Independent of the laptop.** The app needs only the phone and a network. The AI chat goes straight from the phone to NVIDIA; the old Laptop mode is gone from the app, and `backend/` and `Start-AI.*` are no longer used by it.

**Every agent does a different job** (editable in Tools → Detection rules):

| Agent | Job |
| --- | --- |
| Vision | Is the host up? ICMP ping and gateway ports |
| EDITH | Banner grab: listens for greetings and sends nothing |
| JARVIS | Quick TCP: port states on common ports only |
| FRIDAY | HTTP inspect: status, title, server and technology headers |
| Dume | Broad TCP 1-1024 plus UDP services |
| U | **Service versions**, then the live exploit lookup |
| Scribe | TLS certificates: trust, owner, issuer, expiry |
| **Ultron** | **Aggressive: all of the above**, plus OS guess and safe scripts |

**Service version detection.** As in nmap, a fast port sweep comes first and only the open ports are then examined with patient timeouts. Versions are read from the full reply, and probing continues until a version is found. A service that hides its version is shown as "version not disclosed".

**Exact CVEs.** Each result lists the CVE ID, the affected versions, the version that fixes it, CVSS, EPSS and whether it is exploited in the wild (NVD, CISA KEV and FIRST EPSS, queried live). Suffixes count: OpenSSL 1.1.1k and 1.1.1l are different versions. NVD allows 5 requests per 30 seconds, so several products take a minute or two. Some Linux distributions fix a CVE without changing the version number, so confirm before acting.

## What's new in 2.4

- **AI chat works without the laptop.** In **Direct to NVIDIA** mode the phone calls NVIDIA Nemotron directly, with the API key you paste once stored encrypted in Android Keystore. Verified on the phone with the laptop backend stopped.
- **The AI assistant is now a real multi-turn chat with no canned replies.** Greetings get natural answers, and assessment questions get evidence-cited summaries, rendered as formatted Markdown.

## What's new in 2.1

- **No hard-coded rules.** All detection knowledge lives in [`assets/rules/default_rules.json`](assets/rules/default_rules.json): services, severities, agent port lists and probes, evidence regexes, device fingerprints, discovery settings, HTTP header checks and scoring. **Tools → Detection rules** lets you edit, add, delete, import and export them. Every change is validated before it's applied.
- **No fake data.** The demo "sample findings" are gone, and every finding comes from a real observation or your own input.
- **Full 1–65535 scans** with any agent. Presets go up to **Insane** (450 parallel connections), timeouts adapt to the measured RTT, timed-out ports get a retry, and local socket exhaustion is retried, so it's never misreported as "filtered".
- **Firebase SOC sync** (see [`FIREBASE_SETUP.md`](FIREBASE_SETUP.md)): a SHA-256-sealed evidence vault with tamper detection, findings sync, team-shared detection rules and an append-only audit trail.
- **On-device integration test** (`integration_test/app_test.dart`): a full 65,535-port scan benchmark, LAN sweep, tools and every screen.

## What was new in 2.0

| Area | Feature |
| --- | --- |
| **Dashboard** | Animated risk gauge (0–100), stat tiles, findings-by-severity bars, latest scan, quick actions |
| **Scanner engine** | Worker pool instead of fixed batches, plus **Polite / Normal / Fast** speed presets (6 / 16 / 48 workers) |
| **Live console** | Terminal-style log that streams open ports while the scan runs |
| **Risk engine** | Knowledge base of 27 risky services (Telnet, SMB, RDP, Redis, Docker API, MongoDB…), with evidence checks for outdated OpenSSH, server-version disclosure and untrusted TLS. Findings are created automatically and de-duplicated, and a resolved finding that shows up again is reopened |
| **LAN discovery** | Detects the phone's Wi-Fi subnet and sweeps .1–.254 with TCP probes (a refused connection also counts as a live host). Reverse-DNS names, a device-type guess, and one tap to scan a host |
| **Scan history** | Saved on the phone (last 100 scans). Detail view shows the diff against the previous scan of the same target (newly opened / closed ports), with Markdown reports you can copy or save as files |
| **Tools** | HTTP security header grader (A–F), TLS certificate inspector (expiry and trust), TCP ping with sparkline, jitter and loss, DNS lookup with PTR, plus the original local HTTP demo |
| **Findings** | Five severities, four statuses, search and filters, manual findings, delete, import report, and a badge count on the tab |
| **AI assistant** | Gets the risk score, scan results and findings as evidence (unchanged privacy model) |

## Code layout

- `lib/main.dart`: app theme and the five-tab shell
- `lib/app_state.dart`: central state (`ChangeNotifier`) and JSON persistence
- `lib/network_scanner.dart`: scan profiles and the worker-pool TCP scanner
- `lib/vuln_intel.dart`: version parsing and live CVE lookup
- `lib/screens/scripts_screen.dart`: the script engine editor
- `lib/risk.dart`: risk knowledge base, finding generation and scoring
- `lib/lan_discovery.dart`: subnet sweep
- `lib/net_tools.dart`: header audit, certificate inspection (DER/SAN/key parsing, HSTS), TCP ping, DNS
- `lib/web_audit.dart`: one-pass Nikto-style web server audit (headers, methods, risky-file database, outdated-server flag)
- `lib/pentest_tools.dart`: DNS client (records, subdomain sweep, AXFR), SNMP BER codec + GETNEXT walk, content discovery
- `lib/cloudflare_audit.dart`: Cloudflare detection (IPv4 range matcher), origin-IP candidate harvesting (MX/SPF/subdomains + free passive sources), direct Host-header confirmation, and cloud/CDN owner attribution (reverse DNS + RDAP)
- `lib/subdomain_takeover.dart`: concurrent subdomain discovery (resolve + owner attribution) with dangling-CNAME takeover fingerprints
- `lib/fingerprint.dart`: WAF/CDN and tech-stack signature engine, active WAF probe, security-header grade
- `lib/sqli_scan.dart`: multi-method SQLi confirmation engine (error/boolean/arithmetic/time over boundaries; GET/POST/PUT/HEAD; header/cookie points) + OPTIONS method audit
- `lib/sqli_site_scan.dart`: site-wide SQLi scanner — subdomain + page discovery, link/form crawl, injection-point extraction and confirmation
- `lib/burp_tools.dart`: Burp-style toolkit engine — Repeater (HTTP request send/replay), Decoder/Encoder (full scheme set), Comparer (line diff), Intruder (attack types, position marking, payload runner)
- `lib/mitm_ca.dart`: the interception CA — generates a persistent RSA root CA and mints per-host leaf certificates signed by it, hand-built X.509 (CA:TRUE + keyCertSign on the root; dNSName SAN + serverAuth on leaves) so Android trusts the chain
- `lib/mitm_proxy.dart`: the intercepting proxy engine — HTTP relay + HTTPS CONNECT MITM, intercept queue (hold/edit/forward/drop), per-exchange capture
- `lib/screens/proxy_screen.dart` + `lib/screens/burp_screens.dart`: the Intercept & craft tool pages (proxy, Repeater, Decoder & Comparer, Intruder)
- `lib/hydra.dart`: the credential-auditor engine — per-service login logic (SSH/FTP/Telnet/SMTP/POP3/IMAP/HTTP/MySQL/PostgreSQL/LDAP/MQTT/Redis/VNC/SNMP), a cancellable worker pool over the username×password grid, and the equivalent-`hydra`-command builder
- `lib/screens/hydra_screen.dart`: the Hydra tool page — service picker, username-mode toggle, `.txt` wordlist loaders, live results and valid-credential highlighting
- `android/app/src/main/kotlin/edu/mad/obsidian_audit/MainActivity.kt`: `obsidian/mediastore` platform channel — writes the exported CA into the public Downloads folder via MediaStore, and `pickTextFile` (SAF) for wordlists
- `lib/screens/recon_screens.dart`: the DNS enumeration, content discovery, SNMP walk, Cloudflare origin audit, subdomain takeover and tech-fingerprint tool pages
- `lib/widgets.dart`: gauge, charts, console, agent orbs
- `lib/screens/`: dashboard, scan, discover, tools, findings, history
- `lib/ai_screen.dart` + `lib/ai_client.dart`: NVIDIA-backed assistant (see `AI_SETUP.md`)

## Build and run

```powershell
flutter pub get
flutter analyze
flutter test
flutter run
```

Scan only systems and networks you own or are authorized to test. Checks use ordinary connections and are read-only: no exploitation, no raw packets, no root.
