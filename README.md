# BotRecon

**BotRecon** is an automated, single-file **Python 3** reconnaissance and exposure-auditing pipeline designed for **authorized security assessments, penetration tests, bug bounty programs, and security research**.

Built exclusively on the **Python 3 standard library** (zero external Python packages required to launch), BotRecon orchestrates 50+ industry-standard tools into a structured, resumable workflow—from passive asset discovery and CDN-aware port scanning to JavaScript AST analysis, 8-engine secret detection, and consolidated Markdown reporting.

> **Disclaimer:** Use BotRecon **only** against systems you own or have explicit written authorization to assess.

---

## Key Capabilities

- **Zero-Config Preflight Installer & Updater:** Automatically checks, installs, and updates system packages, Go (`>= 1.22`), ProjectDiscovery (`pdtm` + Nuclei templates), Go tools, official prebuilt binaries, `pipx` CLIs, helper repos (in isolated `.venv`s), `Gf-Patterns`, and `trickest/resolvers` before starting (`--install-only`, `--no-update`, `--skip-install`).
- **Hybrid Parallel + Dependency-Ordered Pipeline:** Independent passive discovery and URL crawling stages execute concurrently (`ThreadPoolExecutor`, `--jobs`), while dependent phases run in strict order (`--no-parallel` supported).
- **Thread-Safe Atomic Checkpointing & Safe Resume:** Tracks both **stage-level** and **individual tool-level** states (`RUNNING`, `DONE`, `FAILED`) in `14_reports/checkpoint.json` using atomic writes. Press `Ctrl+C` safely anytime and resume where you left off (`--reset-failed`, `--force`, `--status`).
- **Non-Blocking Executor & Clean Data Separation:** Dedicated reader threads enforce real wall-clock timeouts even if a tool hangs silently, separate `stdout` (data) from `stderr` (logs), and feed files via native `stdin` without brittle shell pipes.
- **Scope Safety & Incremental Diffs:** Strict FQDN input validation, `--exclude <out_of_scope.txt>` filtering across every stage, and per-run diffs in `14_reports/diffs/<RUN_ID>/` showing newly discovered assets vs. previous scans.
- **100% Isolated Evidence Per Target:** Every target gets its own `recon_results/<domain>/` folder with 15 structured subdirectories (`00_wordlists` through `14_reports`), preserving raw JSONL/JSON outputs alongside normalized summaries.

---

## Pipeline Architecture (14 Stages)

```text
TARGET (FQDN + --exclude scope filter)
  │
  ├─► 01_subdomains      [Parallel] subfinder, amass, assetfinder, findomain, chaos, asnmap/hakrevdns + alterx/puredns
  ├─► 02_dns             Single-pass dnsx (-json) → resolved-hosts.txt, cname-hosts.txt, ipv4.txt
  ├─► 03_ips             cdncheck (separates CDN/WAF vs origin IPs) + mapcidr aggregation
  ├─► 04_ports           naabu (non-CDN IPs only → open-ports.txt)
  ├─► 05_services        tlsx (SAN/CN subdomain extraction) + targeted nmap -sV -sC on confirmed open ports
  ├─► 06_http            httpx (-json on resolved hosts + open ports) → live-urls, 200s, priorities + gowitness screenshots
  ├─► 07_technologies    wafw00f + httpx tech inventory (+ whatweb in --deep)
  ├─► 08_urls            [Parallel] katana (-j), gau (--subs), waybackurls, gospider (-S), urlfinder, hakrawler, paramspider → uro, unfurl, qsreplace, gf
  ├─► 09_js              subjs + live JS validation (httpx -mc 200) → controlled download + manifest.tsv → jsluice urls (AST) + xnLinkFinder
  ├─► 10_secrets         8-engine audit: Gitleaks, detect-secrets, Kingfisher, GitGuardian (ggshield), TruffleHog, SecretFinder, Mantra, jsluice secrets
  ├─► 11_endpoints       Path & API base extraction, gf classification, parameter consolidation + arjun
  ├─► 12_files_dirs      Interesting artifacts, live httpx check on .git/.env/swagger/openapi + ffuf (-ac) / dirsearch
  ├─► 13_vulnerabilities subzy + takeover.py, 2-pass nuclei (exposure/misconfig/panel/takeover/token/cve + -as in --deep), reflection funnel (Gxss/kxss → dalfox)
  └─► 14_reports         Consolidated REPORT.md + severity breakdown + secrets summary + run diffs
```

---

## Integrated Toolset

| Category | Tools |
|---|---|
| **Subdomains & ASN** | `subfinder`, `amass` (v5), `assetfinder`, `findomain`, `chaos`, `asnmap`, `prips`, `hakrevdns`, `alterx`, `puredns`, `massdns` |
| **DNS, CDN & Network** | `dnsx`, `cdncheck`, `mapcidr`, `naabu`, `tlsx`, `nmap` |
| **HTTP, Visual & Tech** | `httpx`, `gowitness` (v3/v2), `wafw00f`, `whatweb` |
| **URLs, Crawling & Params** | `katana`, `gau`, `waybackurls`, `gospider`, `urlfinder`, `hakrawler`, `paramspider`, `uro`, `unfurl`, `qsreplace`, `gf` (+ `Gf-Patterns`), `arjun` |
| **JavaScript Analysis** | `subjs`, `jsluice` (`urls` AST), `xnLinkFinder` |
| **Secret Detection (8 Engines)** | `gitleaks`, `detect-secrets`, `kingfisher` (MongoDB), `ggshield` (GitGuardian), `trufflehog`, `SecretFinder`, `mantra`, `jsluice` (`secrets` AST) |
| **Content & Exposure Checks** | `ffuf` (`-ac`), `dirsearch`, `nuclei`, `subzy`, `takeover.py`, `Gxss`, `kxss`, `dalfox`, `nikto` (`--deep`) |

---

## Installation

Designed primarily for Linux security environments (Kali Linux, Ubuntu, Debian, Arch, Fedora) with Python 3.9+.

```bash
git clone https://github.com/willdoug/botrecon.git
cd botrecon
chmod +x botrecon.py

# Automatically install & update all tools, runtimes, wordlists/resolvers, and isolated venvs
python3 botrecon.py --install-only
```

### Optional API Keys (Environment Variables)
```bash
export GITGUARDIAN_API_KEY="your_key"   # Required for ggshield in stage 10_secrets
export PDCP_API_KEY="your_key"          # Optional for ProjectDiscovery Chaos in stage 01_subdomains
```

*(Secret scanners `kingfisher` and `trufflehog` run in passive/offline mode `--no-validate` / `--no-verification` by default. Enable live verification explicitly with `--kingfisher-validate` or `--trufflehog-verify` when authorized.)*

---

## Usage

Running `python3 botrecon.py` with no arguments (or `-h`) prints the full help menu, examples, and stage aliases.

```bash
# Install / update all dependencies and print tool inventory
python3 botrecon.py --install-only

# Full standard parallel recon (runs dependency preflight first)
python3 botrecon.py example.com

# Fast recon, installing only missing tools (skip upgrading installed ones)
python3 botrecon.py example.com --fast --no-update

# Deep recon with out-of-scope exclusions (enables active amass, top-1000 ports, nuclei -as, whatweb, nikto)
python3 botrecon.py example.com --deep --exclude out_of_scope.txt

# Run a single stage using its full name or short alias
python3 botrecon.py example.com --only secrets --skip-install
python3 botrecon.py example.com --only js --skip-install

# Resume from checkpoint and retry previously failed tools
python3 botrecon.py example.com --reset-failed --skip-install

# Inspect checkpoint progress and metrics without running anything
python3 botrecon.py example.com --status
```

### Main CLI Options

| Flag | Description |
|---|---|
| `--install-only` | Install/update all tools and dependencies, print inventory, and exit |
| `--no-update` | Install missing tools only; do not upgrade existing installations |
| `--skip-install` | Skip dependency preflight completely |
| `--profile {fast,standard,deep}` | Scan depth (`--fast` and `--deep` shortcuts available) |
| `--only <stage>` | Run only one stage (e.g., `10_secrets` or alias `secrets`, `js`, `dns`, `nuclei`) |
| `--start <stage>` | Start from a specific stage through `14_reports` |
| `--status` | Show checkpoint state and secrets summary without creating directories |
| `--reset-failed` | Clear `FAILED` / `RUNNING` checkpoint entries before executing |
| `--force` | Ignore `DONE` checkpoints and re-run selected stages |
| `--exclude <file>` | Out-of-scope domain/IP exclusion list (one entry per line, `#` comments supported) |
| `--jobs <N>` | Max concurrent tools in parallel stages (default: `4`) |
| `--threads <N>` | Internal threads per tool (default: `30`) |
| `--rate-limit <N>` | Base HTTP/DNS rate limit (default: `50`) |
| `--nuclei-rl <N>` / `--nuclei-conc <N>` | Nuclei rate limit (default: `20`) and concurrency (default: `15`) |
| `--no-parallel` | Force strictly sequential execution |
| `--output-dir <path>` | Custom output directory (default: `recon_results/<target>`) |
| `--seclists <path>` | Custom SecLists path (auto-detects `/opt/SecLists`, `/usr/share/seclists`, `./tools/SecLists`) |
| `--max-js-files <N>` / `--max-js-bytes <N>` | Guardrails for local JS downloads (default: `500` files / `5MB` each) |

### Stage Aliases (`--only` / `--start`)

| Stage | Aliases | Stage | Aliases |
|---|---|---|---|
| `01_subdomains` | `subdomains`, `subs` | `08_urls` | `urls`, `katana`, `gau`, `uro` |
| `02_dns` | `dns` | `09_js` | `js`, `jsluice` |
| `03_ips` | `ips`, `cdn` | `10_secrets` | `secrets`, `gitleaks`, `kingfisher` |
| `04_ports` | `ports`, `naabu` | `11_endpoints` | `endpoints`, `api`, `params` |
| `05_services` | `services`, `tls`, `tlsx` | `12_files_dirs` | `files`, `dirs` |
| `06_http` | `http`, `httpx`, `screenshots` | `13_vulnerabilities` | `vulns`, `nuclei`, `takeover` |
| `07_technologies` | `tech`, `waf` | `14_reports` | `report`, `final` |

---

## Output Directory Structure

Wordlists are referenced in place (`00_wordlists/`) and **never duplicated** per target.

```text
recon_results/
└── example.com/
    ├── 00_wordlists/       # dns-sources.txt, api-sources.txt, web-sources.txt, files-sources.txt
    ├── 01_subdomains/      # subfinder.jsonl, amass.txt, assetfinder.txt, findomain.txt, asnmap.txt, all-subdomains.txt
    ├── 02_dns/             # dnsx.jsonl, dnsx-<type>.txt, resolved-hosts.txt, cname-hosts.txt
    ├── 03_ips/             # ipv4.txt, cdncheck.jsonl, cdn-ips.tsv, non-cdn-ips.txt, cidrs.txt
    ├── 04_ports/           # naabu.jsonl, open-ports.txt, open-hosts.txt
    ├── 05_services/        # tlsx.jsonl, tlsx-domains.txt, nmap-services.txt, nmap-services.xml
    ├── 06_http/            # httpx.jsonl, live-urls.txt, live-200.txt, urgent-priorities.txt, screenshots/
    ├── 07_technologies/    # httpx-technologies.txt, wafw00f.json, whatweb/
    ├── 08_urls/            # katana.jsonl, gau.txt, waybackurls.txt, gospider/, urlfinder.txt, all-urls-unique.txt, params-urls.txt
    ├── 09_js/              # js-urls-live.txt, files/ (+ manifest.tsv), jsluice-urls.jsonl, xnlinkfinder-*.txt
    ├── 10_secrets/         # gitleaks.json, detect-secrets.json, kingfisher.jsonl, ggshield.json, trufflehog.jsonl, secretfinder.txt, mantra.txt, jsluice-secrets.jsonl, SECRETS_SUMMARY.md
    ├── 11_endpoints/       # endpoints.txt, api-candidates.txt, api-bases.txt, param-names.txt, arjun.json, gf/
    ├── 12_files_dirs/      # interesting-files.txt, sensitive-live.txt (.git/.env 200/403), ffuf/
    ├── 13_vulnerabilities/ # subzy.txt, takeover.txt, nuclei.jsonl, nuclei-findings.tsv, gxss.txt, kxss.txt, dalfox.txt
    └── 14_reports/
        ├── REPORT.md
        ├── checkpoint.json
        ├── commands.log
        ├── recon.log
        ├── install.log
        └── diffs/<RUN_ID>/
```

---

## Roadmap

### Completed
- [x] Tool-level and stage-level atomic JSON checkpoints (`checkpoint.json`)
- [x] Controlled parallel execution of independent discovery & crawling tools
- [x] Non-blocking subprocess execution with real timeouts and clean stdout/stderr separation
- [x] Automated dependency installer & updater (`--install-only` / `--no-update`)
- [x] CDN/WAF IP separation (`cdncheck`) before port scanning
- [x] Live `.git` / `.env` / API spec verification (`httpx`)
- [x] JavaScript bundle collection (`manifest.tsv`), AST endpoint extraction (`jsluice`), and `xnLinkFinder`
- [x] 8-engine secret exposure audit (`Gitleaks`, `detect-secrets`, `Kingfisher`, `ggshield`, `TruffleHog`, `SecretFinder`, `Mantra`, `jsluice secrets`)
- [x] Screenshot capture (`gowitness`) and priority target classification
- [x] Out-of-scope exclusion filtering (`--exclude`) and per-run incremental diffs

### Planned
- [ ] HTML and SARIF report export
- [ ] SQLite asset & finding database across multi-target engagements
- [ ] Asset relationship graph generation
- [ ] Webhook / Telegram / Discord alerts for critical findings and new diffs

---

## Security & Authorization

BotRecon is intended strictly for legitimate security assessments, bug bounty programs within published scope, laboratory environments, and authorized penetration tests. High-volume scanning can trigger WAFs, IDS/IPS, and rate limiting—always adjust `--profile`, `--rate-limit`, `--jobs`, and `--exclude` to match your Rules of Engagement.

## License

MIT License
