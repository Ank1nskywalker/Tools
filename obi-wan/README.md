# Obi Wan

Defensive brand-protection and anti-phishing hunting tool. Given a brand, domain or wildcard (for example `example.com`), it looks for sites, apps and repositories that impersonate it, scores each finding and exports the results to CSV.

Python 3, standard library only. No `pip install` needed.

## What it searches

| Source | API key | Notes |
|---|---|---|
| crt.sh (Certificate Transparency) | No | Can be unstable under load |
| urlscan.io | Recommended | Without a key some queries return 403 |
| Shodan | Optional | Filter searches usually need a paid plan |
| Censys | Optional | Credential format depends on your plan |
| Domain permutations (typosquatting, homoglyphs, IDN/punycode, TLD swaps) | No | Wildcard-TLD detection plus RDAP confirmation |
| Shared hosting platforms (pages.dev, vercel.app, netlify.app, github.io, wasmer.app, free hosts, ...) | No | Brand and keyword name guessing |
| GitHub (users, repos, code, GitHub Pages) | Token for code search | Results filtered by brand-word match |
| Third-party Android app stores (Aptoide, APKPure, APKMirror, Uptodown, F-Droid, APKCombo, HappyMod) | No | Flags unofficial packages and look-alike names |
| Continuous monitor (CertStream or crt.sh polling) | No | Alerts on new certificates only |

## Validation stage

Dead domains are filtered out and live ones are inspected:

- DNS cascade: DNS over HTTPS, then direct UDP 53, then the system resolver, chosen by a preflight check.
- TCP 443/80 reachability (used instead of ICMP ping).
- HTTP fetch with redirect following, parked-page and anti-bot detection.
- Content checks: brand mentions, password forms, lure words, similarity to the official page, favicon hash.
- TLS certificate age, domain age through RDAP.
- Optional headless Chrome/Edge screenshots. **Use only from an isolated virtual machine.**

Findings are scored (HIGH >= 60, MEDIUM >= 35, otherwise LOW) with human-readable flags such as `brand-in-foreign-subdomain`, `password-form`, `official-clone-87%`, `free-hosting`, `new-domain-12d`.

## Usage

```bash
python3 obi_wan.py
```

Main menu:

1. Search for a brand / domain
2. Continuous monitor (new certificates / CertStream)
3. Configure API keys
4. Network diagnostics (which sources work from your network)
5. Exit

API keys are stored in `~/.obi_wan.json` or read from environment variables, which take priority:

```
URLSCAN_API_KEY  SHODAN_API_KEY  CENSYS_API_ID  CENSYS_API_SECRET  GITHUB_TOKEN
```

Run option 4 first if validation returns "unvalidated": some networks block DNS over HTTPS or UDP 53.

Results are written to `results_<brand>_<timestamp>.csv`. The CSV columns are `level, score, state, indicator, sources, flags, age_days, ips, final_url, final_http, title, official_similarity, favicon, certificate, screenshot, password_form, details`.

## Responsible use

- Use it only to protect brands you own or are authorized to protect.
- Never visit suspicious sites from a corporate or personal machine. Review urlscan screenshots, or use an isolated VM.
- Confirm every finding manually before reporting it or requesting a takedown. Heuristics produce false positives, including legitimate homonyms (use the exclusion prompt).
- Respect each service's terms of use and rate limits.

## License

MIT. See the [LICENSE](../LICENSE) file. Keep the copyright notice in copies and derivative works.
