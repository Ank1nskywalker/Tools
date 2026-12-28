#!/usr/bin/env python3
# Obi Wan - brand protection / anti-phishing hunting tool
# Copyright (c) 2026 David Perez (Ank1nskywalker)
# SPDX-License-Identifier: MIT
# Full license text in the LICENSE file at the repository root.
"""
obi_wan.py (Obi Wan) - Defensive brand monitoring (brand protection / threat intel).

Given a domain or wildcard (e.g. example.com), it looks for sites, apps and
repositories that use that name in: Certificate Transparency, urlscan.io, Shodan,
Censys, shared hosting platforms (pages.dev, vercel.app, github.io, etc.),
domain permutations (typosquatting), GitHub (users, repos, code) and third-party
Android app stores (APK mirrors).

Standard library only. API keys are optional and managed from the
"Configure API keys" menu (stored in ~/.obi_wan.json) or through environment
variables, which take priority: URLSCAN_API_KEY, SHODAN_API_KEY, CENSYS_API_ID,
CENSYS_API_SECRET, GITHUB_TOKEN

Usage: python3 obi_wan.py
Important: use only to protect brands you own or are authorized to protect.
Check each API's official documentation for current syntax and limits.
"""
import base64
import csv
import getpass
import json
import os
import hashlib
import html as _html
import http.client
import shutil
import subprocess
import tempfile
import random
import re
import socket
import struct
import ssl
import sys
import time
import unicodedata
import difflib
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from html.parser import HTMLParser

VERSION = "v1.6 (2026-12-28)"
UA = "Mozilla/5.0 (compatible; BrandMonitor/1.0; defensive-research)"
TIMEOUT = 15

# Free hosting with subdomains: widely abused for phishing (verify the list; some may have changed)
FREE_HOSTS = ["iceiy.com", "infinityfreeapp.com", "epizy.com", "rf.gd", "lovestoblog.com", "000webhostapp.com",
              "wuaze.com", "kesug.com", "free.nf", "great-site.net", "42web.io"]
PLATFORM_TYPOS = False  # True: also probe typo variants on platforms (slower and noisier)
SHARED_PLATFORMS = [
    "pages.dev", "workers.dev", "vercel.app", "netlify.app", "github.io",
    "web.app", "firebaseapp.com", "glitch.me", "herokuapp.com", "onrender.com",
    "surge.sh", "wixsite.com", "weebly.com", "blogspot.com", "azurewebsites.net",
    "r2.dev", "framer.app", "webflow.io", "repl.co", "fly.dev", "wasmer.app",
] + FREE_HOSTS
# Spanish lure words (kept as detection data; add other languages as needed)
KEYWORDS_ES = ["cuenta", "soporte", "ayuda", "credito", "linea", "aumento", "cupo", "bono", "premio", "verificacion",
               "acceso", "ingresar", "registro", "afiliate", "solicitud", "actualizar", "promo", "oferta"]
KEYWORDS = [
    "login", "secure", "portal", "advisor", "support", "account", "sso", "my",
    "mail", "webmail", "online", "verify", "pay", "billing", "careers", "help",
    "update", "auth", "signin", "client",
]
TLDS = [
    "com", "net", "org", "co", "io", "app", "xyz", "top", "online", "site",
    "info", "support", "click", "cc", "us", "biz", "club", "live", "shop",
]
HOMOGLYPHS = {
    "o": ["0"], "l": ["1", "i"], "i": ["l", "1"], "m": ["rn"], "w": ["vv"],
    "e": ["3"], "a": ["4"], "s": ["5"], "n": ["m"], "v": ["u"],
}


# ----------------------------------------------------------------- utilities
def http(url, headers=None, data=None, method=None, timeout=TIMEOUT, max_bytes=300000):
    h = {"User-Agent": UA, "Accept": "*/*"}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, headers=h, data=data, method=method)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # phishing sites often have odd certificates
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
        body = r.read(max_bytes)
        return r.status, dict(r.headers), body


def jget(url, headers=None, retries=2, backoff=1.5, quiet=False):
    last = None
    for i in range(retries + 1):
        try:
            _, _, body = http(url, headers=headers, max_bytes=20_000_000)
            return json.loads(body.decode("utf-8", "replace"))
        except urllib.error.HTTPError as e:
            last = e
            if e.code in (401, 403, 404):  # retrying will not help
                break
            time.sleep(backoff * (i + 1))
        except Exception as e:  # noqa: BLE001
            last = e
            time.sleep(backoff * (i + 1))
    if not quiet:
        print(f"   ! error querying {url[:80]}...: {last}")
    return None


class PageParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.title = ""
        self._in_title = False
        self.has_password = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "title":
            self._in_title = True
        if tag == "input" and (a.get("type") or "").lower() == "password":
            self.has_password = True

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False

    def handle_data(self, d):
        if self._in_title and len(self.title) < 200:
            self.title += d.strip()


def host_of(indicator):
    if "://" in indicator:
        return (urllib.parse.urlparse(indicator).hostname or "").lower()
    return indicator.lower().split("/")[0]


def resolves(host):
    try:
        socket.getaddrinfo(host.rstrip(".") + ".", None)
        return True
    except OSError:
        return False


def resolve_ips(host):
    """Set of IPs the host resolves to (empty if it does not resolve)."""
    try:
        return {a[4][0] for a in socket.getaddrinfo(host.rstrip(".") + ".", None)}
    except OSError:
        return set()


# ------------------------------------------------------------ results model
class Findings:
    def __init__(self, label, whitelist, exclude=()):
        self.label = label
        self.whitelist = [w.lower() for w in whitelist]
        self.exclude = {e.lower() for e in exclude if e}
        self.items = {}

    def is_legit(self, host):
        return any(host == w or host.endswith("." + w) for w in self.whitelist)

    def add(self, source, indicator, detail="", score=10, **extra):
        host = host_of(indicator)
        if not host and "github.com" not in indicator:
            return
        if host and self.is_legit(host):
            return
        if self.exclude and set(re.split(r"[^a-z0-9]+", (indicator + " " + detail).lower())) & self.exclude:
            return  # known homonym (exact word, not substring)
        key = indicator.lower().rstrip("/")
        it = self.items.setdefault(
            key, {"indicator": indicator, "sources": set(), "details": [], "score": 0,
                  "title": "", "password_form": False, "http_status": "", "app_flags": []})
        it["sources"].add(source)
        if detail and detail not in it["details"]:
            it["details"].append(detail)
        it["score"] += score
        for k, v in extra.items():
            if k == "flags":
                it["app_flags"].extend(f for f in v if f not in it["app_flags"])
            elif v:
                it[k] = v

    def finalize(self):
        out = []
        for it in self.items.values():
            host = host_of(it["indicator"])
            s = it["score"] + 10 * (len(it["sources"]) - 1)
            if self.label in host:
                s += 20
            if any(host.endswith(p) for p in SHARED_PLATFORMS):
                s += 15
            if it["password_form"]:
                s += 25
            if self.label in (it["title"] or "").lower():
                s += 10
            path = ""
            if "://" in it["indicator"]:
                u = urllib.parse.urlparse(it["indicator"])
                path = u.path + ("?" + u.query if u.query else "")
            pts, flags = heuristics(host, self.label, path)
            s += pts
            it["flags"] = it.get("app_flags", []) + flags
            it["age_days"] = ""
            it["final"] = min(s, 100)
            it["level"] = level_of(it["final"])
            out.append(it)
        return sorted(out, key=lambda x: -x["final"])


# ------------------------------------------------------------------- parsing
SLD = {"com", "co", "net", "org", "gov", "edu", "ac", "gub", "gob", "or", "ne"}


def parse_domain(text):
    """Return (label, tld, registrable_domain) from a URL, host or wildcard."""
    t = text.lower().strip()
    t = re.sub(r"^[a-z]+://", "", t).split("/")[0].split("?")[0].split(":")[0]
    t = t.replace("*", "").strip(".")
    parts = [p for p in t.split(".") if p]
    if not parts:
        return "", "com", ""
    if len(parts) == 1:
        return parts[0], "com", ""
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in SLD:
        return parts[-3], ".".join(parts[-2:]), ".".join(parts[-3:])
    return parts[-2], parts[-1], ".".join(parts[-2:])


# ------------------------------------------------------------------ heuristics
CHEAP_TLDS = {"top", "xyz", "click", "online", "site", "shop", "club", "live", "icu", "cyou",
              "cfd", "sbs", "buzz", "rest", "support", "work", "fit", "monster", "quest",
              "vip", "cc", "tk", "ml", "ga", "cf", "gq", "info", "biz", "link", "lol",
              "wang", "bond", "zip", "mov", "life", "world", "today", "store"}
CONFUSABLES = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0456": "i",
    "\u0455": "s", "\u0501": "d", "\u0261": "g", "\u03bd": "v", "\u03bf": "o", "\u0251": "a",
    "\u04cf": "l", "\u0445": "x", "\u0443": "y", "\u0578": "n", "\u0131": "i", "\u03b1": "a",
    "\u03c1": "p", "\u0074": "t", "0": "o", "1": "l", "3": "e", "5": "s",
}


def skeleton(text):
    t = unicodedata.normalize("NFKD", text.lower())
    t = "".join(c for c in t if not unicodedata.combining(c))
    return "".join(CONFUSABLES.get(c, c) for c in t)


def decode_idna(host):
    try:
        return host.encode("ascii").decode("idna")
    except (UnicodeError, ValueError):
        return host


def fuzzy_token(tok, label):
    """Token similar to the brand: near-equal length and high similarity (typosquatting)."""
    return (len(tok) >= 4 and tok != label and abs(len(tok) - len(label)) <= 1
            and difflib.SequenceMatcher(None, tok, label).ratio() >= 0.85)


def is_ip_or_skip(host):
    return (not host or re.fullmatch(r"[\d.:a-f]+", host) is not None and "." in host and host.replace(".", "").isdigit()
            or host == "github.com" or host.endswith(".github.com"))


def is_relevant(host, label):
    """For bulk streams (CertStream): the brand appears, via homoglyph or high similarity."""
    uni = decode_idna(host)
    sk = skeleton(uni)
    if label in host or label in sk:
        return True
    for tok in re.split(r"[.\-_]", sk):
        if fuzzy_token(tok, label):
            return True
    return False


def heuristics(host, label, path=""):
    """Return (points, flags) based on typical phishing patterns."""
    if is_ip_or_skip(host):
        return 0, []
    pts, flags = 0, []
    uni = decode_idna(host)
    sk = skeleton(uni)
    shared = any(host.endswith(p) for p in SHARED_PLATFORMS)

    if "xn--" in host:
        pts += 25
        flags.append("punycode")
        if label in sk and label not in host:
            pts += 20
            flags.append("brand-homoglyph")

    tokens = set(re.split(r"[.\-_]", sk))
    kws = [k for k in KEYWORDS + KEYWORDS_ES if k in tokens or (label + k) in sk or (k + label) in sk]
    if label in sk and kws:
        pts += 20
        flags.append("brand+" + ",".join(kws[:3]))
    elif label not in sk:
        for tok in tokens:
            if fuzzy_token(tok, label):
                pts += 15
                flags.append("brand-lookalike")
                break

    if path:
        ps = skeleton(path)
        lp = [k for k in KEYWORDS + KEYWORDS_ES if re.search(r"(?<![a-z])" + k + r"(?![a-z])", ps)]
        if lp and (label in sk or label in ps):
            pts += 10
            flags.append("lure-in-url:" + ",".join(lp[:3]))
    if any(host.endswith("." + h) for h in FREE_HOSTS):
        pts += 10
        flags.append("free-hosting")
    _, tld, reg = parse_domain(host)
    sub = host[:-(len(reg) + 1)] if reg and host.endswith("." + reg) else ""
    if sub and not shared:
        if label in skeleton(sub) and label not in skeleton(reg):
            pts += 25
            flags.append("brand-in-foreign-subdomain")
        if len(sub.split(".")) >= 3:
            pts += 10
            flags.append("excessive-subdomains")
    if not shared and tld.split(".")[-1] in CHEAP_TLDS:
        pts += 15
        flags.append("cheap-tld." + tld.split(".")[-1])
    return pts, flags


def rdap_lookup(domain):
    """(registered, age_days). registered: True / False (RDAP 404) / None (lookup failed).
    RDAP does not depend on your network DNS, so it can confirm whether a domain really exists."""
    try:
        _, _, b = http("https://rdap.org/domain/" + domain, {"Accept": "application/rdap+json"},
                       timeout=12, max_bytes=800000)
        for ev in json.loads(b.decode("utf-8", "replace")).get("events", []):
            if ev.get("eventAction") == "registration":
                dt = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
                return True, (datetime.now(timezone.utc) - dt).days
        return True, None
    except urllib.error.HTTPError as e:
        return (False, None) if e.code == 404 else (None, None)
    except Exception:  # noqa: BLE001
        return None, None


def rdap_age_days(domain):
    return rdap_lookup(domain)[1]


def level_of(score):
    return "ALTO" if score >= 60 else "MEDIO" if score >= 35 else "BAJO"


def enrich_age(results, limit=60, legit_age=None):
    """Domain age (RDAP). New domains raise the score; domains older than the official site lower it
    (they cannot impersonate a brand that did not exist yet), unless there is strong clone evidence."""
    targets = []
    for r in results:
        host = host_of(r["indicator"])
        if is_ip_or_skip(host) or any(host.endswith(p) for p in SHARED_PLATFORMS):
            continue
        if r.get("state", "").startswith("inactive"):
            continue
        reg = parse_domain(host)[2]
        if reg:
            targets.append((r, reg))
        if len(targets) >= limit:
            break
    print(f"[*] Domain age via RDAP for {len({t[1] for t in targets})} candidate domains")
    cache = {}
    with ThreadPoolExecutor(6) as ex:
        futs = {ex.submit(rdap_lookup, reg): reg for reg in {t[1] for t in targets}}
        for f in as_completed(futs):
            cache[futs[f]] = f.result()
    for r, reg in targets:
        registrado, age = cache.get(reg, (None, None))
        r["age_days"] = age if age is not None else ""
        if age is None:
            continue
        strong = any(f.startswith(("password-form", "official-clone", "favicon-identical")) for f in r["flags"])
        if legit_age is not None and age > legit_age + 30 and not strong:
            r["final"] = max(r["final"] - 25, 0)
            r["flags"].append(f"registered-before-official-{age}d")
        elif age <= 30:
            r["final"] = min(r["final"] + 25, 100)
            r["flags"].append(f"new-domain-{age}d")
        elif age <= 90:
            r["final"] = min(r["final"] + 10, 100)
            r["flags"].append(f"recent-domain-{age}d")
        r["level"] = level_of(r["final"])
    results.sort(key=lambda x: -x["final"])


# ------------------------------------------------------------------- sources
def src_crtsh(label, F):
    print("[*] crt.sh (Certificate Transparency)")
    url = f"https://crt.sh/?q=%25{urllib.parse.quote(label)}%25&output=json"
    data = jget(url, retries=4, backoff=4)
    for attempt in range(2):  # an overloaded crt.sh sometimes returns empty without an error
        if data:
            break
        print("    empty response, retrying in 8s...")
        time.sleep(8)
        data = jget(url, retries=2, backoff=4)
    n = 0
    for row in data or []:
        for name in row.get("name_value", "").split("\n"):
            name = name.strip().lower().lstrip("*.")
            if label in name:
                F.add("crt.sh", name, f"cert issued {row.get('not_before', '')[:10]} by {row.get('issuer_name', '')[:40]}", 10)
                n += 1
    if not data:
        print("    trying alternative query (valid certificates only, deduplicated)...")
        data = jget(url + "&exclude=expired&deduplicate=Y", retries=2, backoff=6, quiet=True)
    if not data:
        print("    crt.sh returned no data (overloaded, or the brand has no certificates). Retry in a few minutes or check manually at https://crt.sh")
    print(f"    {n} names in certificates")


def src_urlscan(label, F, key):
    print("[*] urlscan.io")
    hdr = {"API-Key": key} if key else {}
    queries = [
        f"page.domain:*{label}*",
        f'page.title:"{label}"',
        f"page.url:*{label}*",
    ]
    fails = 0
    for q in queries:
        data = jget("https://urlscan.io/api/v1/search/?size=100&q=" + urllib.parse.quote(q), hdr)
        if data is None:
            fails += 1
        for r in (data or {}).get("results", []):
            page = r.get("page", {})
            url = page.get("url") or page.get("domain")
            if not url:
                continue
            when = r.get("task", {}).get("time", "")[:10]
            rid = r.get("_id", "")
            F.add("urlscan", url, f"scanned {when} ip={page.get('ip', '')} asn={page.get('asn', '')}"
                  + (f" result=https://urlscan.io/result/{rid}/" if rid else ""),
                  15, title=page.get("title", ""), screenshot=r.get("screenshot") or "")
        time.sleep(1)
    if fails and not key:
        print("    urlscan rejected unauthenticated queries (403). Create a free API key at")
        print("    urlscan.io and set URLSCAN_API_KEY to get complete results.")


def src_shodan(label, F, key):
    if not key:
        print("[-] Shodan skipped (no SHODAN_API_KEY)")
        return
    print("[*] Shodan")
    for q in (f"hostname:{label}", f'http.title:"{label}"', f'ssl:"{label}"'):
        data = jget("https://api.shodan.io/shodan/host/search?key=%s&query=%s" % (key, urllib.parse.quote(q)))
        for m in (data or {}).get("matches", []):
            hosts = m.get("hostnames") or [m.get("ip_str")]
            for h in hosts:
                F.add("shodan", h, f"{m.get('ip_str')}:{m.get('port')} {(m.get('http') or {}).get('title', '')[:60]}", 15)


def src_censys(label, F, cid, secret):
    if not (cid and secret):
        print("[-] Censys skipped (no CENSYS_API_ID/SECRET)")
        return
    print("[*] Censys")
    auth = base64.b64encode(f"{cid}:{secret}".encode()).decode()
    hdr = {"Authorization": "Basic " + auth, "Content-Type": "application/json"}
    for q in (f'services.http.response.html_title: "{label}"',
              f"services.tls.certificates.leaf_data.names: *{label}*"):
        try:
            body = json.dumps({"q": q, "per_page": 50}).encode()
            _, _, raw = http("https://search.censys.io/api/v2/hosts/search", hdr, body, "POST", max_bytes=5_000_000)
            for h in json.loads(raw).get("result", {}).get("hits", []):
                F.add("censys", h.get("ip"), f"match: {q[:50]}", 15)
        except Exception as e:  # noqa: BLE001
            print(f"   ! Censys: {e} (check the current API version)")


def gen_permutations(label):
    v = set()
    for i in range(len(label)):
        v.add(label[:i] + label[i + 1:])                       # omision
        v.add(label[:i] + label[i] * 2 + label[i + 1:])        # repeticion
        if i < len(label) - 1:
            v.add(label[:i] + label[i + 1] + label[i] + label[i + 2:])  # transposicion
        for g in HOMOGLYPHS.get(label[i], []):
            v.add(label[:i] + g + label[i + 1:])               # homoglifo
        if 0 < i < len(label):
            v.add(label[:i] + "-" + label[i:])                 # guion
    v.discard(label)
    return {x for x in v if len(x) > 2}


def src_permutations(label, F, domain_tld):
    print("[*] Domain permutations (typosquatting) + DNS resolution")
    bases = gen_permutations(label) | {label}
    cands = set()
    for b in bases:
        for t in TLDS:
            cands.add(f"{b}.{t}")
    for k in KEYWORDS:
        for fmt in ("{l}-{k}", "{k}-{l}", "{l}{k}", "{k}{l}"):
            n = fmt.format(l=label, k=k)
            for t in {"com", "net", "org", "co", "io", "app", "xyz", "top", "online", domain_tld}:
                cands.add(f"{n}.{t}")
    uni_map = {"a": "\u0430", "e": "\u0435", "o": "\u043e", "p": "\u0440", "c": "\u0441", "i": "\u0456"}
    for i, ch in enumerate(label):
        if ch in uni_map:
            variant = label[:i] + uni_map[ch] + label[i + 1:]
            try:
                pc = variant.encode("idna").decode("ascii")
            except UnicodeError:
                continue
            for t in ("com", "net", "org", "co", "io", "app", "xyz", "top", domain_tld):
                cands.add(f"{pc}.{t}")
    cands = {c for c in cands if not F.is_legit(c)}
    print(f"    {len(cands)} candidatos (includes IDN/punycode homoglyphs), resolving...")

    # Wildcard / NXDOMAIN hijacking detection: nonexistent domains that "resolve"
    tlds = {c.split(".", 1)[1] for c in cands}
    baseline = {}
    for t in tlds:
        ips = set()
        for _ in range(4):
            ips |= resolve_ips(f"obiwan-{random.randrange(10**9):09d}.{t}")
        if ips:
            baseline[t] = ips
    if baseline:
        print("    WARNING: these TLDs return an IP for domains that do not exist (wildcard or DNS that")
        print("    redirects NXDOMAIN): " + ", ".join(sorted(baseline)) + ". Answers matching")
        print("    that IP are discarded. Consider using a public DNS without redirection (e.g. 1.1.1.1 or 9.9.9.9).")

    found, wild = 0, 0
    tld_of = lambda c: c.split(".", 1)[1]  # noqa: E731

    def check(c):
        ips = resolve_ips(c)
        if not ips:
            return c, "no"
        t = tld_of(c)
        if t in baseline and ips & baseline[t]:
            return c, "wildcard"
        return c, "ok" if t not in baseline else "ok-tld-wildcard"

    with ThreadPoolExecutor(50) as ex:
        outcomes = [f.result() for f in as_completed([ex.submit(check, c) for c in cands])]

    # If a TLD "resolves" most candidates, it is wildcard or DNS filtering, not real registrations
    tot = Counter(tld_of(c) for c in cands)
    hit = Counter(tld_of(c) for c, st in outcomes if st != "no")
    suspect = {t for t in tot if tot[t] >= 20 and hit[t] / tot[t] >= 0.5}
    if suspect:
        print("    WARNING: in these TLDs most invented candidates resolve (wildcard, DNS that")
        print("    redirige o filtra): " + ", ".join(f"{t} ({hit[t]}/{tot[t]})" for t in sorted(suspect)))
        print("    Discarded except the base domain. Try a public DNS without filtering (1.1.1.1 or 9.9.9.9).")

    for c, st in outcomes:
        if st == "no":
            continue
        t = tld_of(c)
        if st == "wildcard" or t in suspect:
            if c != f"{label}.{t}":
                wild += 1
                continue
            reg, _ = rdap_lookup(c)  # DNS is useless here: RDAP confirms whether the base domain exists
            if reg is False:
                wild += 1
                continue
            F.add("dns-permutation", c, "base domain in a wildcard TLD (" + ("exists per RDAP)" if reg else "RDAP unavailable)"), 20,
                  flags=["wildcard-tld", "rdap-registered" if reg else "rdap-unverified"])
            found += 1
            continue
        F.add("dns-permutation", c, "domain resolves (registered and active)", 20,
              flags=["wildcard-tld"] if st == "ok-tld-wildcard" else [])
        found += 1
    if wild:
        print(f"    {wild} discarded due to wildcard / DNS filtering")
    print(f"    {found} resuelven")


def probe_platform(host):
    try:
        st, _, body = http("https://" + host, timeout=8, max_bytes=200000)
    except urllib.error.HTTPError as e:
        return host, e.code, "", False
    except Exception:  # noqa: BLE001
        return host, None, "", False
    p = PageParser()
    try:
        p.feed(body.decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001
        pass
    return host, st, p.title, p.has_password


def src_platforms(label, F):
    print("[*] Shared hosting platforms (pages.dev, vercel.app, github.io...)")
    names = {label}
    for k in KEYWORDS + KEYWORDS_ES[:10]:
        names |= {f"{label}-{k}", f"{k}-{label}"}
    if PLATFORM_TYPOS:
        names |= {n for n in gen_permutations(label) if len(n) >= len(label) - 1}
    hosts = [f"{n}.{p}" for n in names for p in SHARED_PLATFORMS]
    print(f"    {len(hosts)} hosts to probe (DNS + basic GET)...")
    found = 0
    with ThreadPoolExecutor(40) as ex:
        futs = [ex.submit(lambda h: probe_platform(h) if resolves(h) else (h, None, "", False), h) for h in hosts]
        for f in as_completed(futs):
            host, st, title, pw = f.result()
            if st and st < 400 and st != 404:
                F.add("platform", host, f"HTTP {st} title='{title[:60]}'", 25,
                      title=title, password_form=pw, http_status=st)
                found += 1
    print(f"    {found} active")


def check_ghpage(owner, repo, label):
    """Repo GitHub Pages: only counts if it responds and mentions the brand."""
    try:
        st, _, body = http(f"https://{owner}.github.io/{repo}/", timeout=8, max_bytes=200000)
    except Exception:  # noqa: BLE001
        return None
    html = body.decode("utf-8", "replace")
    p = PageParser()
    try:
        p.feed(html)
    except Exception:  # noqa: BLE001
        pass
    if label not in skeleton(visible_text(html) + " " + p.title):
        return None
    return st, p.title, p.has_password


def src_github(label, F, token):
    print("[*] GitHub (users, repos, code)")
    hdr = {"Accept": "application/vnd.github+json"}
    if token:
        hdr["Authorization"] = "Bearer " + token
    base = "https://api.github.com/search/"
    users, pages = set(), []
    n_users = n_repos = 0

    d = jget(base + "users?per_page=50&q=" + urllib.parse.quote(f"{label} in:login in:name in:email"), hdr)
    items = (d or {}).get("items", [])
    for u in items:
        if brand_in_tokens(u["login"], label):  # brand, brand-dev, mybrand; not a longer unrelated word
            users.add(u["login"])
            F.add("github-user", u["html_url"], "profile with the brand as a word", 5)
            n_users += 1
    time.sleep(2)

    d = jget(base + "repositories?per_page=50&sort=updated&q=" + urllib.parse.quote(f"{label} in:name,description,readme"), hdr)
    ritems = (d or {}).get("items", [])
    for r in ritems:
        owner = r["owner"]["login"]
        text = f"{r['name']} {r.get('description') or ''}"
        if not (brand_in_tokens(text, label) or brand_in_tokens(owner, label)):
            continue
        n_repos += 1
        F.add("github-repo", r["html_url"], f"repo {r['full_name']} updated {r.get('pushed_at', '')[:10]} - {(r.get('description') or '')[:60]}", 8)
        pages.append((owner, r["name"]))
    time.sleep(2)

    if token:
        for extra in ("login", "password", "signin", "verify"):
            d = jget(base + "code?per_page=30&q=" + urllib.parse.quote(f'"{label}" {extra} language:html'), hdr)
            for it in (d or {}).get("items", []):
                F.add("github-code", it["html_url"], f"HTML code with '{label}' and '{extra}' in {it['repository']['full_name']}", 20)
            time.sleep(7)
    else:
        print("    (code search skipped: requires GITHUB_TOKEN)")

    ok = 0
    with ThreadPoolExecutor(8) as ex:
        futs = {ex.submit(check_ghpage, o, rp, label): (o, rp) for o, rp in pages[:40]}
        futs.update({ex.submit(check_ghpage, u, f"", label): (u, "") for u in sorted(users)[:20]})
        for f in as_completed(futs):
            res = f.result()
            if res:
                o, rp = futs[f]
                st, title, pw = res
                F.add("github-pages", f"{o}.github.io/{rp}".rstrip("/"), f"HTTP {st} title='{title[:60]}' (mentions the brand)", 30,
                      title=title, password_form=pw, http_status=st)
                ok += 1
    print(f"    {n_users}/{len(items)} users and {n_repos}/{len(ritems)} repos actually related; {ok} pages with the brand")


# --------------------------------------------- third-party app stores (APK)
# Traffic ranking per Semrush/Ahrefs (2025): Uptodown, APKPure, Aptoide, APKMirror,
# APKCombo, HappyMod. F-Droid is the best-known open store (curated catalog).
# Aptoide and F-Droid expose queryable interfaces; the rest are queried via HTML and
# may block automated requests (Cloudflare). Edit the templates if they change.
APP_SITES = [
    {"name": "Aptoide", "kind": "aptoide", "manual": "https://en.aptoide.com/search?query={q}"},
    {"name": "F-Droid", "kind": "html", "parser": "fdroid", "base": "https://f-droid.org",
     "urls": ["https://search.f-droid.org/?q={q}&lang=en"]},
    {"name": "APKPure", "kind": "html", "parser": "pkglinks", "base": "https://apkpure.com",
     "urls": ["https://apkpure.com/search?q={q}"]},
    {"name": "Uptodown", "kind": "html", "parser": "uptodown", "base": "https://en.uptodown.com",
     "urls": ["https://en.uptodown.com/android/search/{q}", "https://en.uptodown.com/android/search?q={q}"]},
    {"name": "APKMirror", "kind": "html", "parser": "apkmirror", "base": "https://www.apkmirror.com",
     "urls": ["https://www.apkmirror.com/?post_type=app_release&searchtype=apk&s={q}"]},
    {"name": "APKCombo", "kind": "html", "parser": "pkglinks", "base": "https://apkcombo.com",
     "urls": ["https://apkcombo.com/search/{q}"]},
    {"name": "HappyMod", "kind": "html", "parser": "pkglinks", "base": "https://happymod.com",
     "urls": ["https://happymod.com/search.html?q={q}"]},
]
SUSPICIOUS_APP_WORDS = ["mod", "hack", "premium", "vip", "unlocked", "pro", "free", "gratis",
                        "prestamo", "loan", "cash", "credito", "retiro", "ganar", "gana", "bonus"]
BAD_EXT = {"html", "htm", "php", "jpg", "jpeg", "png", "webp", "gif", "js", "css", "xml", "json", "svg", "ico"}


def _clean(t):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", t or "")).strip()


def parse_pkg_links(html, base):
    out, seen = [], set()
    for m in re.finditer(r'<a\b[^>]*?href="([^"#?]*?/([A-Za-z][\w]*(?:\.[\w]+)+))/?"[^>]*>', html):
        href, pkg = m.group(1), m.group(2)
        path = urllib.parse.urlparse(href).path
        if pkg.split(".")[-1].lower() in BAD_EXT or pkg in seen or pkg not in path:
            continue
        seen.add(pkg)
        t = re.search(r'title="([^"]+)"', m.group(0))
        name = _clean(t.group(1)) if t else ""
        if not name:
            chunk = html[m.end(): m.end() + 900].split("</a>")[0]
            t2 = re.search(r'title="([^"]+)"', chunk) or re.search(r'alt="([^"]+)"', chunk)
            name = _clean(t2.group(1)) if t2 else _clean(re.sub(r"<[^>]*$", "", chunk))
        name = re.sub(r"\s+APK$", "", _html.unescape(name), flags=re.I)
        out.append({"name": name or pkg, "package": pkg.lower(), "developer": "",
                    "url": href if href.startswith("http") else base + href})
    return out


def parse_fdroid(html, base):
    out, seen = [], set()
    for m in re.finditer(r'href="(https://f-droid\.org/[^"]*?packages/([\w.]+))/?"', html):
        pkg = m.group(2).lower()
        if pkg in seen:
            continue
        seen.add(pkg)
        h = re.search(r'<h4[^>]*class="package-name"[^>]*>(.*?)</h4>', html[m.end(): m.end() + 800], re.S)
        out.append({"name": _clean(h.group(1)) if h else pkg, "package": pkg, "developer": "", "url": m.group(1)})
    return out


def parse_apkmirror(html, base):
    out, seen = [], set()
    for m in re.finditer(r'href="((?:https://www\.apkmirror\.com)?/apk/([^/"]+)/([^/"]+)/)"', html):
        dev, app = m.group(2), m.group(3)
        if (dev, app) in seen:
            continue
        seen.add((dev, app))
        href = m.group(1)
        out.append({"name": app.replace("-", " "), "package": "", "developer": dev.replace("-", " "),
                    "url": href if href.startswith("http") else base + href})
    return out


def parse_uptodown(html, base):
    out, seen = [], set()
    for m in re.finditer(r'href="(https://([a-z0-9-]+)\.(?:[a-z]{2}\.)?uptodown\.com/android)"', html):
        slug = m.group(2)
        if slug in seen or slug in ("en", "www", "es", "pt", "fr", "de", "it", "ru", "ar", "ja", "ko", "tr", "id"):
            continue
        seen.add(slug)
        out.append({"name": slug.replace("-", " "), "package": "", "developer": "", "url": m.group(1)})
    return out


PARSERS = {"pkglinks": parse_pkg_links, "fdroid": parse_fdroid,
           "apkmirror": parse_apkmirror, "uptodown": parse_uptodown}


def fetch_site(site, q):
    """Return (items, note). The note explains blocks or missing results."""
    qq = urllib.parse.quote(q)
    if site["kind"] == "aptoide":
        urls = [f"https://ws75.aptoide.com/api/7/apps/search?query={qq}&limit=25",
                f"https://ws75.aptoide.com/api/7/apps/search/query={qq}/limit=25"]
        for u in urls:
            d = jget(u, retries=1, quiet=True)
            lst = ((d or {}).get("datalist") or {}).get("list") or []
            if lst:
                items = []
                for a in lst:
                    pkg = (a.get("package") or "").lower()
                    store = (a.get("store") or {}).get("name", "")
                    items.append({
                        "name": a.get("name", ""), "package": pkg, "developer": store,
                        "url": f"https://ws75.aptoide.com/api/7/app/getMeta?package_name={pkg}",
                        "extra": f"store={store} ver={((a.get('file') or {}).get('vername', ''))} "
                                 f"dl={((a.get('stats') or {}).get('downloads', ''))} "
                                 f"mod={str(a.get('modified', ''))[:10]}"})
                return items, ""
        return [], "no response from the Aptoide API (endpoint change or block)"
    note = ""
    for tmpl in site["urls"]:
        url = tmpl.format(q=qq)
        try:
            _, _, body = http(url, timeout=15, max_bytes=800000)
        except urllib.error.HTTPError as e:
            note = f"HTTP {e.code} (possible anti-bot protection)"
            continue
        except Exception as e:  # noqa: BLE001
            note = f"network error: {e}"
            continue
        items = PARSERS[site["parser"]](body.decode("utf-8", "replace"), site["base"])
        if items:
            return items, ""
        note = "no recognizable results (the brand may not exist in that catalog, or the page structure changed)"
    return [], note


def is_official_pkg(pkg, official):
    return bool(pkg) and any(pkg == o or pkg.startswith(o + ".") for o in official)


AFFIXES = set(KEYWORDS) | {"app", "apps", "pay", "card", "tarjeta", "go", "plus", "mx", "ve", "vzla",
                           "oficial", "official", "mobile", "movil", "wallet", "bank", "banco", "cuotas",
                           "credito", "prestamo", "prestamos", "loan", "loans", "cash", "free", "gratis",
                           "pro", "vip", "mod", "premium"}


def brand_in_tokens(text, label):
    """The brand appears as a whole word or with a common affix (brand, brandpay, mybrand)."""
    for tok in re.split(r"[\s.\-_:|/]+", skeleton(text)):
        if tok == label:
            return True
        if tok.startswith(label) and tok[len(label):] in AFFIXES:
            return True
        if tok.endswith(label) and tok[:-len(label)] in AFFIXES:
            return True
    return False


def evaluate_app(item, label, official_pkgs, official_devs):
    """Return (score, flags) or None if it does not look related to the brand."""
    name, pkg, dev = item["name"], item["package"], item["developer"]
    sk_name, sk_pkg, sk_dev = skeleton(name).replace(" ", ""), skeleton(pkg), skeleton(dev).replace(" ", "")
    exact_name, exact_pkg, exact_dev = brand_in_tokens(name, label), brand_in_tokens(pkg, label), brand_in_tokens(dev, label)
    fuzzy = any(fuzzy_token(tok, label) for tok in re.split(r"[\s.\-_:|/]+", skeleton(name) + " " + skeleton(pkg)))
    if not (exact_name or exact_pkg or exact_dev or fuzzy):
        return None
    if is_official_pkg(pkg, official_pkgs):
        return None  # legitimate copy of the official app hosted on a mirror
    score, flags = 25, []
    if official_pkgs and pkg:
        score += 30
        flags.append("unofficial-package")
    if official_devs and dev and not any(skeleton(d).replace(" ", "") in sk_dev for d in official_devs):
        score += 20
        flags.append("different-developer")
    if exact_name and pkg and not exact_pkg:
        score += 10
        flags.append("name-imitates-brand-foreign-package")
    if fuzzy and not (exact_name or exact_pkg):
        score += 10
        flags.append("typosquat-name")
    if exact_dev and official_devs:
        flags.append("store-or-dev-with-brand")
        score += 10
    words = [w for w in SUSPICIOUS_APP_WORDS if re.search(r"\b" + w + r"\b", skeleton(name))]
    if words:
        score += 15
        flags.append("suspicious-claim:" + ",".join(words[:3]))
    return score, flags


def src_apps(label, F, official_pkgs, official_devs, extra_terms):
    print("[*] Third-party app stores (APK)")
    if not official_pkgs:
        print("    (no official packages given: legitimate and fake apps cannot be told apart; anything using the brand will be flagged for review)")
    queries = [label] + [t for t in extra_terms if t and t != label]
    summary = []
    for site in APP_SITES:
        total, flagged, note = 0, 0, ""
        for q in queries:
            items, n = fetch_site(site, q)
            note = note or n
            for it in items:
                total += 1
                ev = evaluate_app(it, label, official_pkgs, official_devs)
                if not ev:
                    continue
                score, flags = ev
                flagged += 1
                desc = f"{site['name']}: '{it['name']}' pkg={it['package'] or 'n/a'} dev={it['developer'] or 'n/a'} {it.get('extra', '')}".strip()
                F.add("app:" + site["name"], it["url"], desc, score, flags=flags)
            time.sleep(1.5)
        manual = (site.get("manual") or site.get("urls", [""])[0]).format(q=urllib.parse.quote(label))
        if total == 0 and note:
            print(f"    {site['name']:9} not reachable automatically: {note}")
            print(f"              check manually: {manual}")
        else:
            print(f"    {site['name']:9} {total} results, {flagged} related to the brand")
        summary.append((site["name"], total, flagged))



# ------------------------------------------------- activity and content validation
# Marker lists intentionally include Spanish terms (multilingual detection of parked pages and lures)
PARKING_MARKERS = ["domain is for sale", "this domain is for sale", "buy this domain", "domain for sale",
                   "hugedomains", "sedoparking", "sedo.com", "afternic", "parkingcrew", "bodis.com",
                   "dan.com", "domain parking", "this webpage is parked", "parked free", "se vende este dominio",
                   "dominio en venta", "este dominio esta a la venta"]
ANTIBOT_MARKERS = ["just a moment", "attention required", "cf-chl", "enable javascript and cookies", "captcha"]
LURE_WORDS = ["iniciar sesion", "inicia sesion", "login", "sign in", "verify", "verifica", "contrasena", "password",
              "clave", "tarjeta", "cvv", "otp", "codigo de verificacion", "cedula", "documento de identidad"]
_UNVERIFIED = ssl.create_default_context()
_UNVERIFIED.check_hostname = False
_UNVERIFIED.verify_mode = ssl.CERT_NONE


def doh(host, rtype="A"):
    """DNS over HTTPS (Cloudflare, then Google): ignores the local network resolver."""
    q = urllib.parse.quote(host)
    for url, hdr in ((f"https://cloudflare-dns.com/dns-query?name={q}&type={rtype}", {"Accept": "application/dns-json"}),
                     (f"https://dns.google/resolve?name={q}&type={rtype}", {})):
        d = jget(url, hdr, retries=1, quiet=True)
        if isinstance(d, dict) and "Status" in d:
            return d
    return None


def doh_resolve(host):
    """(status, ips, cnames). status: ok | nxdomain | no-records | error"""
    d = doh(host, "A")
    if d is None:
        return "error", [], []
    if d.get("Status") == 3:
        return "nxdomain", [], []
    ans = d.get("Answer") or []
    ips = [a["data"] for a in ans if a.get("type") == 1]
    cn = [a["data"] for a in ans if a.get("type") == 5]
    if not ips:
        ans6 = (doh(host, "AAAA") or {}).get("Answer") or []
        ips = [a["data"] for a in ans6 if a.get("type") == 28]
    return ("ok" if ips else "no-records"), ips, cn



DNS_MODE = {"order": ["doh", "udp", "system"]}


def _skip_name(data, pos):
    while True:
        n = data[pos]
        if n == 0:
            return pos + 1
        if n & 0xC0 == 0xC0:
            return pos + 2
        pos += n + 1


def parse_dns_response(data, tid):
    """Minimal DNS response (A records). Returns (status, ips)."""
    try:
        rid, flags, qd, an, _, _ = struct.unpack(">HHHHHH", data[:12])
        if rid != tid:
            return "error", []
        rcode = flags & 0xF
        if rcode == 3:
            return "nxdomain", []
        if rcode != 0:
            return "error", []
        pos = 12
        for _ in range(qd):
            pos = _skip_name(data, pos) + 4
        ips = []
        for _ in range(an):
            pos = _skip_name(data, pos)
            rtype, _, _, rdlen = struct.unpack(">HHIH", data[pos:pos + 10])
            pos += 10
            if rtype == 1 and rdlen == 4:
                ips.append(".".join(str(b) for b in data[pos:pos + 4]))
            pos += rdlen
        return ("ok" if ips else "no-records"), ips
    except (IndexError, struct.error):
        return "error", []


def udp_dns(host, servers=("1.1.1.1", "8.8.8.8"), timeout=4):
    """Direct A query over UDP 53 to public resolvers (bypassing the network DNS)."""
    tid = random.randrange(65536)
    q = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    try:
        for part in host.rstrip(".").split("."):
            q += bytes([len(part)]) + part.encode("idna")
    except UnicodeError:
        return "error", []
    q += b"\x00" + struct.pack(">HH", 1, 1)
    for srv in servers:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            sock.sendto(q, (srv, 53))
            data, _ = sock.recvfrom(2048)
        except OSError:
            continue
        finally:
            sock.close()
        st, ips = parse_dns_response(data, tid)
        if st != "error":
            return st, ips
    return "error", []


def dns_lookup(host):
    """(status, ips, via). Tries the methods in the order chosen by the diagnostics."""
    for m in DNS_MODE["order"]:
        if m == "doh":
            st, ips, _ = doh_resolve(host)
        elif m == "udp":
            st, ips = udp_dns(host)
        else:
            ips = sorted(resolve_ips(host))
            st = "ok" if ips else "nxdomain"
        if st != "error":
            return st, list(ips), m
    return "error", [], ""


def _https_probe(url, headers=None):
    try:
        st, _, _ = http(url, headers, timeout=8, max_bytes=2000)
        return True, f"responds (HTTP {st})"
    except urllib.error.HTTPError as e:
        return True, f"responds (HTTP {e.code})" + (" - possible anti-bot block, but connectivity exists" if e.code in (403, 429) else "")
    except Exception as e:  # noqa: BLE001
        return False, f"FAILED: {type(e).__name__}: {str(e)[:70]}"


def dns_preflight(verbose=True):
    """Decide which DNS method is reliable on this network and configure it."""
    fake = f"obiwan-{random.randrange(10**9):09d}.com"
    works = {}
    st, ips, _ = doh_resolve("example.com")
    st2, _, _ = doh_resolve(fake)
    works["doh"] = (st == "ok" and st2 == "nxdomain")
    st, ips = udp_dns("example.com")
    st2, _ = udp_dns(fake)
    works["udp"] = (st == "ok" and st2 == "nxdomain")
    sys_ok = bool(resolve_ips("example.com"))
    hijack = bool(resolve_ips(fake))
    works["system"] = sys_ok and not hijack
    order = [m for m in ("doh", "udp", "system") if works[m]]
    DNS_MODE["order"] = order or ["system"]
    if verbose:
        print("    DNS over HTTPS (Cloudflare/Google):", "OK" if works["doh"] else "unavailable")
        print("    Direct DNS over UDP 53 (1.1.1.1/8.8.8.8):", "OK" if works["udp"] else "unavailable")
        print("    System DNS:", "OK" if works["system"] else ("UNRELIABLE: returns an IP for nonexistent domains" if hijack else "no response"))
        if not order:
            print("    WARNING: no reliable DNS method. Validation will use the system DNS and may give false 'active' results.")
            print("    Try another network (mobile hotspot or a VPS) or ask IT to allow DoH or UDP 53 to public resolvers.")
        else:
            print(f"    DNS method selected: {DNS_MODE['order'][0]}")
    return works


def network_diagnostics():
    print("\n=== Connectivity diagnostics ===")
    print("[DNS]")
    dns_preflight()
    print("[HTTPS services]")
    tests = [("crt.sh", "https://crt.sh/?q=example.com&output=json", None),
             ("urlscan.io", "https://urlscan.io/api/v1/search/?q=page.domain:example.com&size=1", None),
             ("GitHub API", "https://api.github.com/zen", None),
             ("RDAP (rdap.org)", "https://rdap.org/domain/example.com", {"Accept": "application/rdap+json"}),
             ("DoH Cloudflare", "https://cloudflare-dns.com/dns-query?name=example.com&type=A", {"Accept": "application/dns-json"}),
             ("DoH Google", "https://dns.google/resolve?name=example.com&type=A", None),
             ("Aptoide API", "https://ws75.aptoide.com/api/7/apps/search?query=whatsapp&limit=1", None)]
    for name, url, hdr in tests:
        ok, msg = _https_probe(url, hdr)
        print(f"    {name:18} {'OK ' if ok else 'XX '} {msg}")
    b = find_browser()
    print("[Browser for screenshots]")
    print("   ", b if b else "Chrome/Edge/Chromium not found")
    print("\nIf something shows FAILED, that source will not work from this network: use another network or configure an exception.")


def tcp_open(ip, port, timeout=5):
    """Reliable ping substitute: ICMP is often blocked or filtered by CDNs; TCP 443/80 tells whether a web server exists."""
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def get_via_ip(host, ip, scheme, path="/", timeout=10, max_bytes=300000):
    """GET connecting to a specific IP (obtained via DoH) with correct SNI and Host header."""
    port = 443 if scheme == "https" else 80
    sock = socket.create_connection((ip, port), timeout=timeout)
    if scheme == "https":
        sock = _UNVERIFIED.wrap_socket(sock, server_hostname=host)
    sock.settimeout(timeout)
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    conn.sock = sock
    try:
        conn.request("GET", path, headers={"Host": host, "User-Agent": UA, "Accept": "text/html,*/*;q=0.8",
                                           "Accept-Language": "es,en;q=0.7", "Connection": "close"})
        r = conn.getresponse()
        body = r.read(max_bytes)
        return r.status, {k.lower(): v for k, v in r.getheaders()}, body
    finally:
        conn.close()


def fetch_follow(host, ips, scheme, max_redirects=5):
    """Follow redirects manually. Returns a dict with final status, final host, body and chain."""
    cur_host, cur_ips, cur_scheme, path, chain = host, ips, scheme, "/", []
    status, headers, body = None, {}, b""
    for _ in range(max_redirects + 1):
        status, headers, body = get_via_ip(cur_host, cur_ips[0], cur_scheme, path)
        chain.append(f"{status} {cur_scheme}://{cur_host}{path}"[:140])
        loc = headers.get("location")
        if status in (301, 302, 303, 307, 308) and loc:
            u = urllib.parse.urlparse(urllib.parse.urljoin(f"{cur_scheme}://{cur_host}{path}", loc))
            if not u.hostname:
                break
            if u.hostname != cur_host:
                st, nips, _ = dns_lookup(u.hostname)
                if st != "ok":
                    return {"status": status, "host": u.hostname, "headers": headers, "body": b"",
                            "chain": chain, "redirect_dead": True}
                cur_ips = nips
            cur_host, cur_scheme = u.hostname, u.scheme
            path = (u.path or "/") + ("?" + u.query if u.query else "")
            continue
        break
    return {"status": status, "host": cur_host, "headers": headers, "body": body, "chain": chain, "scheme": cur_scheme,
            "ips": cur_ips}


def visible_text(html):
    h = re.sub(r"(?is)<(script|style|noscript)[^>]*>.*?</\1>", " ", html)
    return _clean(_html.unescape(h))


def word_set(text):
    return set(re.findall(r"[a-z]{4,}", skeleton(text)))


def find_icon_path(html):
    for m in re.finditer(r"<link\b[^>]*>", html, re.I):
        tag = m.group(0)
        if re.search(r'rel=["\'][^"\']*icon', tag, re.I):
            h = re.search(r'href=["\']([^"\']+)', tag, re.I)
            if h:
                return h.group(1)
    return "/favicon.ico"


def icon_hash(host, ip, scheme, html):
    try:
        href = find_icon_path(html)
        u = urllib.parse.urlparse(urllib.parse.urljoin(f"{scheme}://{host}/", href))
        if u.hostname != host:
            return ""
        st, hd, body = get_via_ip(host, ip, u.scheme or scheme, (u.path or "/") + ("?" + u.query if u.query else ""),
                                  timeout=8, max_bytes=200000)
        return hashlib.sha256(body).hexdigest() if st == 200 and len(body) > 100 else ""
    except Exception:  # noqa: BLE001
        return ""


def tls_info(host, ip):
    """Certificate issuer and age (only if it validates against the system store)."""
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((ip, 443), timeout=6) as s, ctx.wrap_socket(s, server_hostname=host) as t:
            c = t.getpeercert()
        issuer = dict(x[0] for x in c.get("issuer", ()))
        age = int((time.time() - ssl.cert_time_to_seconds(c["notBefore"])) / 86400)
        return {"issuer": issuer.get("organizationName") or issuer.get("commonName", ""), "age": age, "valid": True}
    except ssl.SSLCertVerificationError:
        return {"valid": False}
    except Exception:  # noqa: BLE001
        return {}


def browser_dom(url, timeout=45):
    """DOM rendered with headless Chrome/Edge (only for the brand's OFFICIAL site)."""
    b = find_browser()
    if not b:
        return ""
    tmp = tempfile.mkdtemp(prefix="obiwan_")
    try:
        r = subprocess.run([b, "--headless=new", "--disable-gpu", "--no-first-run", "--disable-extensions",
                            f"--user-data-dir={tmp}", "--virtual-time-budget=8000", "--dump-dom", url],
                           capture_output=True, timeout=timeout)
        return r.stdout.decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        return ""
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def legit_reference(domain):
    """Official page as reference: words and favicon to measure clones."""
    if not domain:
        return None
    try:
        _, _, body = http("https://" + domain + "/", {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
                                                      "Accept-Language": "es,en;q=0.8"}, timeout=12, max_bytes=400000)
        html = body.decode("utf-8", "replace")
        ref = {"words": word_set(visible_text(html)), "icon": ""}
        try:
            href = find_icon_path(html)
            _, _, ib = http(urllib.parse.urljoin("https://" + domain + "/", href), timeout=10, max_bytes=200000)
            ref["icon"] = hashlib.sha256(ib).hexdigest() if len(ib) > 100 else ""
        except Exception:  # noqa: BLE001
            pass
        return ref
    except Exception as e:  # noqa: BLE001
        dom = browser_dom("https://" + domain + "/")
        if dom and len(dom) > 200:
            print("    (the official site blocked the direct request; reference obtained with the browser)")
            return {"words": word_set(visible_text(dom)), "icon": ""}
        print(f"    (could not read the official site {domain} as a reference: {e})")
        return None


def validate_host(host, label, whitelist, ref):
    """Validate a host: DNS, TCP, HTTP, content, certificate and similarity to the official site."""
    v = {"state": "", "ips": "", "url_final": "", "http": "", "titulo": "", "sim": "", "icon": "",
         "tls": "", "delta": 0, "cap": None, "flags": []}
    st, ips, via = dns_lookup(host)
    if via == "system":
        v["flags"].append("system-dns-unverified")
    if st in ("nxdomain", "no-records"):
        v.update(state="inactive (NXDOMAIN)" if st == "nxdomain" else "inactive (no records)", cap=10)
        return v
    if st == "error":
        v["state"] = "unvalidated (no reliable DNS)"
        return v
    v["ips"] = ",".join(ips[:3]) + (f" ({via})" if via else "")
    ip4 = [i for i in ips if ":" not in i] or ips
    ports = [(p, tcp_open(ip4[0], p)) for p in (443, 80)]
    if not any(ok for _, ok in ports):
        v.update(state="inactive (no web ports)", cap=15)
        return v
    page, scheme_ok = None, None
    for scheme, port in (("https", 443), ("http", 80)):
        if not dict(ports).get(port):
            continue
        try:
            page = fetch_follow(host, ip4, scheme)
            scheme_ok = scheme
            break
        except Exception:  # noqa: BLE001
            continue
    if not page:
        v.update(state="active (no HTTP response)", delta=0, cap=30)
        return v
    if page.get("redirect_dead"):
        v.update(state="inactive (redirects to dead destination)", cap=15, url_final=page["host"])
        return v
    html = page["body"].decode("utf-8", "replace")
    p = PageParser()
    try:
        p.feed(html)
    except Exception:  # noqa: BLE001
        pass
    text = visible_text(html)
    low = skeleton(text + " " + html[:3000])
    v.update(http=page["status"], titulo=p.title[:100], url_final=f"{page['host']}")
    if scheme_ok == "https":
        t = tls_info(host, ip4[0])
        if t.get("valid"):
            v["tls"] = f"{t['issuer']} ({t['age']}d)"
            if t["age"] <= 30:
                v["flags"].append(f"cert-recent-{t['age']}d")
                v["delta"] += 10
        elif t.get("valid") is False:
            v["tls"] = "cert-invalid"
            v["flags"].append("cert-invalid")
    if page["host"] != host and any(page["host"] == w or page["host"].endswith("." + w) for w in whitelist):
        v.update(state="active (redirects to official site)", cap=20)
        v["flags"].append("redirects-to-official")
        return v
    if any(m in low for m in PARKING_MARKERS):
        v.update(state="active (parked/for sale)", cap=30)
        return v
    if page["status"] in (403, 429, 503) and any(m in low for m in ANTIBOT_MARKERS):
        v.update(state="active (anti-bot protected)", delta=v["delta"] + 5)
        v["flags"].append("anti-bot")
        return v
    if len(text) < 80 and not p.title:
        v.update(state="active (empty)", cap=40)
        return v
    if page["status"] and page["status"] >= 400:
        v.update(state=f"active (HTTP {page['status']})", cap=35)
        return v
    mentions = low.count(label)
    title_hit = brand_in_tokens(p.title, label) or any(
        fuzzy_token(t, label) for t in re.split(r"[\s.\-_:|/]+", skeleton(p.title)))
    v["_ip"], v["_scheme"] = ip4[0], scheme_ok
    spa = len(text) < 200 and re.search(r'id=["\'](root|app|__next|__nuxt)["\']|enable javascript|<noscript', html, re.I)
    if spa:
        if mentions or title_hit:
            v.update(state="active (SPA, see screenshot)")
            v["flags"].append("spa-no-readable-content")
            v["delta"] += 5
        else:
            v.update(state="active (SPA no apparent relation)", cap=25)
        return v
    if mentions == 0 and not title_hit and not p.has_password:
        v.update(state="active (unrelated to the brand)", cap=25)
        return v
    # active with content: impersonation evidence
    v["state"] = "active with content"
    v["delta"] += 10
    if mentions >= 2:
        v["delta"] += 10
        v["flags"].append(f"brand-in-content-x{mentions}")
    if p.has_password:
        v["delta"] += 25
        v["flags"].append("password-form")
    lures = [w for w in LURE_WORDS if w in low]
    if len(lures) >= 2 and mentions:
        v["delta"] += 10
        v["flags"].append("lure:" + ",".join(lures[:3]))
    if ref:
        sim = len(word_set(text) & ref["words"]) / max(len(word_set(text) | ref["words"]), 1)
        v["sim"] = round(sim, 2)
        if sim >= 0.5:
            v["delta"] += 25
            v["flags"].append(f"official-clone-{int(sim * 100)}%")
        ih = icon_hash(host, ip4[0], scheme_ok, html)
        if ih and ref["icon"] and ih == ref["icon"]:
            v["icon"] = "igual"
            v["delta"] += 25
            v["flags"].append("favicon-identical-to-official")
    return v


def find_browser():
    names = ("chrome", "google-chrome", "chromium", "chromium-browser", "msedge", "microsoft-edge")
    for n in names:
        p = shutil.which(n)
        if p:
            return p
    extra = [r"C:\Program Files\Google\Chrome\Application\chrome.exe",
             r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
             r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
             r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
             "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
             "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"]
    return next((p for p in extra if os.path.exists(p)), None)


def take_screenshot(browser, host, ip, scheme, out_path):
    tmp = tempfile.mkdtemp(prefix="obiwan_")
    cmd = [browser, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--window-size=1280,900",
           "--virtual-time-budget=10000", "--no-first-run", "--disable-extensions", "--ignore-certificate-errors",
           f"--user-data-dir={tmp}", f"--screenshot={out_path}"]
    if ip and ":" not in ip:
        cmd.append(f"--host-resolver-rules=MAP {host} {ip}")
    cmd.append(f"{scheme}://{host}/")
    try:
        subprocess.run(cmd, timeout=60, capture_output=True)
    except Exception:  # noqa: BLE001
        pass
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return os.path.exists(out_path) and os.path.getsize(out_path) > 0


def validate_results(results, label, whitelist, legit_domain, limit=150, shots=False, shot_top=15, out_dir=""):
    targets = []
    for r in results:
        host = host_of(r["indicator"])
        if is_ip_or_skip(host) or "." not in host:
            continue
        targets.append((r, host))
        if len(targets) >= limit:
            break
    print(f"[*] Validating {len(targets)} candidates (reliable DNS, TCP, HTTP, content, certificate)")
    dns_preflight()
    ref = legit_reference(legit_domain)
    cache = {}
    with ThreadPoolExecutor(20) as ex:
        futs = {ex.submit(validate_host, h, label, whitelist, ref): h for h in {t[1] for t in targets}}
        for f in as_completed(futs):
            try:
                cache[futs[f]] = f.result()
            except Exception as e:  # noqa: BLE001
                cache[futs[f]] = {"state": f"unvalidated ({type(e).__name__})", "delta": 0, "cap": None, "flags": [],
                                  "ips": "", "url_final": "", "http": "", "titulo": "", "sim": "", "icon": "", "tls": ""}
    for r, host in targets:
        v = cache[host]
        r["state"], r["ips"], r["url_final"] = v["state"], v["ips"], v["url_final"]
        r["http_final"], r["final_title"], r["sim"], r["icon"], r["tls"] = v["http"], v["titulo"], v["sim"], v["icon"], v["tls"]
        r["flags"] = r["flags"] + [f for f in v["flags"] if f not in r["flags"]]
        score = r["final"] + v["delta"]
        if v["cap"] is not None:
            score = min(score, v["cap"])
        r["final"] = max(0, min(score, 100))
        r["level"] = level_of(r["final"])
        r["_v"] = v
    results.sort(key=lambda x: -x["final"])
    alive = [r for r in results if r.get("state", "").startswith(("active with content", "active (SPA, see screenshot)"))]
    dead = sum(1 for r in results if r.get("state", "").startswith("inactive"))
    print(f"    {dead} inactive, {len(alive)} active with content, "
          f"{sum(1 for r in results if r.get('state', '').startswith('active (')) } active without relevant content")
    if shots:
        browser = find_browser()
        if not browser:
            print("    Chrome/Edge/Chromium not found for screenshots.")
            return
        os.makedirs(out_dir, exist_ok=True)
        done = 0
        for r in alive[:shot_top]:
            v = r["_v"]
            host = host_of(r["indicator"])
            path = os.path.join(out_dir, re.sub(r"[^a-z0-9.-]", "_", host) + ".png")
            if take_screenshot(browser, host, v.get("_ip", ""), v.get("_scheme", "https"), path):
                r["screenshot"] = path
                done += 1
        print(f"    {done} screenshots saved to {out_dir}")


# --------------------------------------------------------- key configuration
CONFIG_PATH = os.path.join(os.path.expanduser("~"), ".obi_wan.json")
LEGACY_CONFIG = os.path.join(os.path.expanduser("~"), ".brand_hunter.json")

SERVICES = {
    "1": {
        "name": "URLSCAN",
        "fields": [("URLSCAN_API_KEY", "API key")],
        "doc": "https://docs.urlscan.io/pages/api-intro",
        "note": "Highly recommended. Without a key, urlscan rejects several queries (403). Free account available.",
    },
    "2": {
        "name": "SHODAN",
        "fields": [("SHODAN_API_KEY", "API key")],
        "doc": "https://developer.shodan.io/api",
        "note": "Filter searches (hostname, http.title, ssl) usually require a paid plan or membership.",
    },
    "3": {
        "name": "CENSYS",
        "fields": [("CENSYS_API_ID", "API ID"), ("CENSYS_API_SECRET", "API Secret")],
        "doc": "https://docs.censys.com/",
        "note": "Censys migrated platforms and the credential format may vary by plan. Check their documentation.",
    },
    "4": {
        "name": "GITHUB",
        "fields": [("GITHUB_TOKEN", "Personal Access Token")],
        "doc": "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens",
        "note": "Required for code search. A token with no special permissions (public read-only) is enough.",
    },
}
NO_KEY_SOURCES = "crt.sh, DNS permutations and shared platforms"


def load_config():
    path = CONFIG_PATH if os.path.exists(CONFIG_PATH) else LEGACY_CONFIG
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def save_config(cfg):
    with open(CONFIG_PATH, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=2)
    try:
        os.chmod(CONFIG_PATH, 0o600)  # owner only (ignored on Windows)
    except OSError:
        pass


def get_key(name):
    """Priority: environment variable, then configuration file."""
    return os.environ.get(name) or load_config().get(name) or ""


def mask(v):
    return "(vacia)" if not v else ("*" * max(len(v) - 4, 4)) + v[-4:]


def key_status(svc):
    parts = []
    for env, label in svc["fields"]:
        if os.environ.get(env):
            parts.append("environment")
        elif load_config().get(env):
            parts.append("file")
        else:
            parts.append("missing")
    if all(p != "missing" for p in parts):
        return "CONFIGURADA (" + "/".join(sorted(set(parts))) + ")"
    return "not configured" if all(p == "missing" for p in parts) else "INCOMPLETE"


def test_service(svc):
    """Quick credentials test. Returns (ok, message)."""
    n = svc["name"]
    try:
        if n == "URLSCAN":
            k = get_key("URLSCAN_API_KEY")
            _, _, b = http("https://urlscan.io/user/quotas/", {"API-Key": k})
            return True, "key valid"
        if n == "SHODAN":
            k = get_key("SHODAN_API_KEY")
            _, _, b = http("https://api.shodan.io/api-info?key=" + urllib.parse.quote(k))
            info = json.loads(b.decode())
            return True, f"plan={info.get('plan')} creditos_query={info.get('query_credits')}"
        if n == "CENSYS":
            auth = base64.b64encode(f"{get_key('CENSYS_API_ID')}:{get_key('CENSYS_API_SECRET')}".encode()).decode()
            http("https://search.censys.io/api/v1/account", {"Authorization": "Basic " + auth})
            return True, "credentials valid"
        if n == "GITHUB":
            _, _, b = http("https://api.github.com/user", {"Authorization": "Bearer " + get_key("GITHUB_TOKEN"),
                                                           "Accept": "application/vnd.github+json"})
            return True, "token valido (usuario: %s)" % json.loads(b.decode()).get("login")
    except urllib.error.HTTPError as e:
        return False, f"HTTP {e.code} (invalid key, missing permissions or insufficient plan)"
    except Exception as e:  # noqa: BLE001
        return False, f"no se pudo probar: {e}"
    return False, "no test available"


def configure_service(svc):
    print(f"\n--- {svc['name']} ---")
    print(f"{svc['name']}: See {svc['doc']}")
    print(f"Note: {svc['note']}")
    print(f"Status: {key_status(svc)}")
    for env, label in svc["fields"]:
        cur = get_key(env)
        print(f"  {label} ({env}): {mask(cur)}")
    print("\n  [c] Load/change   [d] Delete   [t] Test   [Enter] Back")
    op = input("Option: ").strip().lower()
    cfg = load_config()
    if op == "c":
        for env, label in svc["fields"]:
            v = getpass.getpass(f"  {label} (hidden while typing; Enter to keep): ").strip()
            if v:
                cfg[env] = v
        save_config(cfg)
        print(f"  Saved to {CONFIG_PATH}")
        if any(os.environ.get(e) for e, _ in svc["fields"]):
            print("  Notice: an environment variable is set and takes priority over the file.")
        if input("  Probar ahora? (s/n) [s]: ").strip().lower() != "n":
            ok, msg = test_service(svc)
            print(("  OK: " if ok else "  FAILED: ") + msg)
    elif op == "d":
        for env, _ in svc["fields"]:
            cfg.pop(env, None)
        save_config(cfg)
        print("  Removed from the configuration file.")
    elif op == "t":
        if key_status(svc).startswith("not"):
            print("  No key configured.")
        else:
            ok, msg = test_service(svc)
            print(("  OK: " if ok else "  FAILED: ") + msg)


def config_menu():
    while True:
        print("\n=== Configure API keys ===")
        for k, svc in SERVICES.items():
            print(f" {k}) {svc['name']:8} {key_status(svc)}")
            print(f"    {svc['name']}: See {svc['doc']}")
        print(f"\n No key needed: {NO_KEY_SOURCES}")
        print(f" Keys are stored in plain text in {CONFIG_PATH} (restricted permissions on Linux/Mac).")
        print(" Environment variables take priority over the file.")
        op = input("\nChoose a service (1-4) or Enter to go back: ").strip()
        if not op:
            return
        if op in SERVICES:
            configure_service(SERVICES[op])
        else:
            print("Invalid option.")


# --------------------------------------------------------------- interface
def ask(prompt, default=""):
    v = input(f"{prompt}" + (f" [{default}]" if default else "") + ": ").strip()
    return v or default


def run_search():
    raw = ask("Domain, URL or wildcard (e.g. example.com)")
    label, tld, registrable = parse_domain(raw)
    if not label:
        print("Missing domain.")
        return
    print(f"Base brand detected: '{label}'" + (f"  (domain: {registrable})" if registrable else ""))
    if len(label) < 4:
        if ask(f"The brand '{label}' is very short and will generate a lot of noise. Continue? (y/n)", "n").lower() != "y":
            print("Cancelled.")
            return

    legit = ask("Legitimate domains to exclude, comma separated", registrable)
    whitelist = [x.strip().lower() for x in legit.split(",") if x.strip()]

    print("\nSources (key): 1=crt.sh 2=urlscan(*) 3=Shodan(*) 4=Censys(*) 5=Permutations 6=Platforms 7=GitHub(*) 8=APK stores")
    print("(*) improved by or requires an API key; configure it in the main menu.")
    sel = ask("Numbers separated by commas, or 'all'", "all")
    chosen = set(range(1, 9)) if sel == "all" else {int(x) for x in re.findall(r"\d", sel)}

    exclude_words = [x.strip().lower() for x in ask("Known homonyms or false positives to exclude (exact words, e.g. word1,word2)", "").split(",") if x.strip()]
    official_pkgs, official_devs, extra_terms = [], [], []
    if 8 in chosen:
        print("\nAPK stores: provide OFFICIAL data to separate legitimate apps from fake ones (Enter to skip)")
        raw_pk = [x.strip().lower() for x in ask("Official packages (e.g. com.company.app), comma separated", "").split(",") if x.strip()]
        official_pkgs = [p for p in raw_pk if re.fullmatch(r"[a-z][a-z0-9_]*(\.[a-z0-9_]+)+", p)]
        for p in set(raw_pk) - set(official_pkgs):
            print(f"    ignored '{p}': does not look like a valid package name (format com.company.app)")
        official_devs = [x.strip().lower() for x in ask("Official developer names, comma separated", "").split(",") if x.strip()]
        extra_terms = [x.strip().lower() for x in ask("Extra search terms (trade name, product)", "").split(",") if x.strip()]

    F = Findings(label, whitelist, exclude_words)
    t0 = time.time()
    if 1 in chosen: src_crtsh(label, F)
    if 2 in chosen: src_urlscan(label, F, get_key("URLSCAN_API_KEY"))
    if 3 in chosen: src_shodan(label, F, get_key("SHODAN_API_KEY"))
    if 4 in chosen: src_censys(label, F, get_key("CENSYS_API_ID"), get_key("CENSYS_API_SECRET"))
    if 5 in chosen: src_permutations(label, F, tld)
    if 6 in chosen: src_platforms(label, F)
    if 7 in chosen: src_github(label, F, get_key("GITHUB_TOKEN"))
    if 8 in chosen: src_apps(label, F, official_pkgs, official_devs, extra_terms)

    elapsed = time.time() - t0
    results = F.finalize()
    if ask("Validate that domains are active and have content (DNS, TCP, HTTP)? (y/n)", "y").lower() == "y":
        n = int(ask("How many candidates to validate (highest score first)", "150") or 150)
        print("Screenshots: opens suspicious sites in a headless Chrome/Edge.")
        print("Do this ONLY from a virtual machine or isolated host, never from a corporate machine.")
        shots = ask("Take screenshots of active sites with content? (y/n)", "n").lower() == "y"
        validate_results(results, label, whitelist, registrable, limit=n, shots=shots,
                         out_dir=f"screenshots_{label}_{datetime.now():%Y%m%d_%H%M%S}")
    if ask("Look up domain age (RDAP) for the top candidates? (y/n)", "y").lower() == "y":
        legit_age = rdap_lookup(registrable)[1] if registrable else None
        if legit_age is not None:
            print(f"    Age of the official domain {registrable}: {legit_age} days")
        enrich_age(results, legit_age=legit_age)
    print(f"\n=== {len(results)} unique indicators (search: {elapsed:.0f}s) ===\n")
    visible = [r for r in results if not r.get("state", "").startswith("inactive")]
    hidden = len(results) - len(visible)
    print(f"{'LEVEL':6} {'PTS':>3}  {'STATE':26} {'SOURCES':22} INDICATOR")
    for r in visible[:60]:
        pw = " [PASSWORD FORM]" if r["password_form"] else ""
        fl = (" {" + ";".join(r["flags"])[:110] + "}") if r["flags"] else ""
        print(f"{r['level']:6} {r['final']:>3}  {r.get('state', '-')[:26]:26} {','.join(sorted(r['sources']))[:22]:22} {r['indicator'][:70]}{pw}{fl}")
    if len(visible) > 60:
        print(f"... and {len(visible) - 60} more active in the CSV")
    if hidden:
        print(f"({hidden} inactive hidden; still in the CSV with their state)")

    out = f"results_{label}_{datetime.now():%Y%m%d_%H%M%S}.csv"
    with open(out, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["level", "score", "state", "indicator", "sources", "flags", "age_days", "ips", "final_url", "final_http", "title", "official_similarity", "favicon", "certificate", "screenshot", "password_form", "details"])
        for r in results:
            w.writerow([r["level"], r["final"], r.get("state", ""), r["indicator"], "|".join(sorted(r["sources"])),
                        "|".join(r["flags"]), r["age_days"], r.get("ips", ""), r.get("url_final", ""), r.get("http_final") or r["http_status"],
                        r.get("final_title") or r["title"], r.get("sim", ""), r.get("icon", ""), r.get("tls", ""), r.get("screenshot", ""), r["password_form"], " ; ".join(r["details"][:5])])
    print(f"\nCSV saved to: {out}")
    print("Reminder: confirm each finding manually before reporting or requesting a takedown.")


# ------------------------------------------------------------- continuous monitor
def monitor_crtsh(label, whitelist, minutes, threshold):
    """Poll crt.sh periodically and alert only on new certificates."""
    seen_path = f"obi_wan_seen_{label}.json"
    try:
        seen = set(json.load(open(seen_path, encoding="utf-8")))
    except (OSError, ValueError):
        seen = set()
    first = not seen
    F = Findings(label, whitelist)
    print(f"[*] crt.sh monitor every {minutes} min (Ctrl+C to stop). Alert threshold: {threshold}")
    while True:
        q = f"https://crt.sh/?q=%25{urllib.parse.quote(label)}%25&output=json&exclude=expired"
        data = jget(q, retries=3, backoff=4) or []
        new = 0
        for row in data:
            rid = str(row.get("id"))
            if rid in seen:
                continue
            seen.add(rid)
            if first:
                continue  # the first pass only establishes the baseline
            for name in row.get("name_value", "").split("\n"):
                host = name.strip().lower().lstrip("*.")
                if not host or F.is_legit(host):
                    continue
                pts, flags = heuristics(host, label)
                score = min(20 + pts, 100)
                if score >= threshold:
                    new += 1
                    print(f"[{datetime.now():%H:%M:%S}] {level_of(score):5} {score:>3} {host}  {{{';'.join(flags)}}}  issued {row.get('not_before', '')[:10]}")
        json.dump(sorted(seen), open(seen_path, "w", encoding="utf-8"))
        if first:
            print(f"    baseline saved ({len(seen)} certificates). Only new ones will trigger alerts.")
            first = False
        time.sleep(minutes * 60)


def monitor_certstream(label, whitelist, url, threshold):
    """Real-time CT stream via CertStream. Requires: pip install websocket-client"""
    try:
        import websocket  # type: ignore
    except ImportError:
        print("Missing the 'websocket-client' library. Install it with: pip install websocket-client")
        return
    F = Findings(label, whitelist)
    seen = set()

    def on_message(ws, msg):
        try:
            d = json.loads(msg)
            if d.get("message_type") != "certificate_update":
                return
            for dom in d["data"]["leaf_cert"]["all_domains"]:
                host = dom.lower().lstrip("*.")
                if host in seen or F.is_legit(host) or not is_relevant(host, label):
                    continue
                seen.add(host)
                pts, flags = heuristics(host, label)
                score = min(20 + pts, 100)
                if score >= threshold:
                    print(f"[{datetime.now():%H:%M:%S}] {level_of(score):5} {score:>3} {host}  {{{';'.join(flags)}}}")
        except Exception:  # noqa: BLE001
            pass

    print(f"[*] CertStream live: {url} (Ctrl+C to stop). Threshold: {threshold}")
    while True:
        try:
            ws = websocket.WebSocketApp(url, on_message=on_message)
            ws.run_forever(ping_interval=30, ping_timeout=10)
        except KeyboardInterrupt:
            raise
        except Exception as e:  # noqa: BLE001
            print(f"   ! connection lost: {e}")
        print("   reconnecting in 10s...")
        time.sleep(10)


def run_monitor():
    raw = ask("Domain, URL or wildcard to watch")
    label, tld, registrable = parse_domain(raw)
    if not label:
        print("Missing domain.")
        return
    legit = ask("Legitimate domains to exclude", registrable)
    whitelist = [x.strip().lower() for x in legit.split(",") if x.strip()]
    print("\n 1) Real-time CertStream (requires websocket-client; public or self-hosted server)")
    print(" 2) Periodic crt.sh polling (no dependencies)")
    mode = ask("Mode", "2")
    threshold = int(ask("Minimum alert threshold (0-100)", "35") or 35)
    try:
        if mode == "1":
            url = ask("CertStream URL", "wss://certstream.calidog.io")
            monitor_certstream(label, whitelist, url, threshold)
        else:
            monitor_crtsh(label, whitelist, int(ask("Minutes between queries", "15") or 15), threshold)
    except KeyboardInterrupt:
        print("\nMonitor stopped.")


BANNER = r"""
⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣤⣶⣶⣿⣿⣿⣿⣶⣶⣤⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⢀⣾⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣷⡀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⣠⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣆⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⣰⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣆⠀⠀⠀⠀⠀
⠀⠀⠀⠀⣴⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣦⠀⠀⠀⠀
⠀⠀⠀⣼⣿⣿⣿⣿⣿⣿⣿⣿⣿⠿⠿⠿⠿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣧⠀⠀⠀
⠀⠀⣸⣿⣿⣿⠿⠛⠉⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⠉⠙⠻⣿⣿⣿⣧⠀⠀
⠀⣰⣿⣿⠟⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⠻⣿⣿⣆⠀
⢠⣿⣿⡏⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⠀⠀⠀⢹⣿⣿⡄
⣾⣿⣿⠀⠀⠀⠀⢠⠀⠀⠀⢀⣤⣿⣿⣿⣿⣦⡀⠀⠀⠀⡼⠀⠀⠀⠀⣿⣿⣷
⢹⣿⣿⡇⠀⠀⠀⢸⡄⠀⣴⡟⠛⠛⠉⠉⠛⠛⢻⣦⠀⢠⡇⠀⠀⠀⢰⣿⣿⡏
⠀⢻⣿⣿⡀⠀⠀⠀⢿⣦⣿⣿⣤⣤⣤⣤⣤⣤⣾⣿⣶⡿⠀⠀⠀⢀⣿⣿⡟⠀
⠀⠀⠹⣿⣷⡀⠀⠀⠈⢿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡿⠃⠀⠀⢀⣾⣿⠟⠀⠀
⠀⠀⠀⠘⢿⣷⡀⠀⠀⠀⠙⢿⣿⣿⣿⣿⣿⣿⡿⠋⠀⠀⠀⠀⣾⡿⠋⠀⠀⠀
⠀⠀⠀⠀⠀⠙⠇⠀⠀⠀⠀⠀⠈⠙⠛⠛⠋⠁⠀⠀⠀⠀⠀⠸⠏⠀⠀⠀⠀⠀
"""


def main():
    print(BANNER)
    while True:
        print("\n=== OBI WAN " + VERSION + ": detection of infrastructure impersonating a brand ===")
        print(" 1) Search for a brand / domain")
        print(" 2) Continuous monitor (new certificates / CertStream)")
        print(" 3) Configure API keys")
        print(" 4) Network diagnostics (which sources work from here)")
        print(" 5) Exit")
        op = input("Option: ").strip()
        if op == "1":
            run_search()
        elif op == "2":
            run_monitor()
        elif op == "3":
            config_menu()
        elif op == "4":
            network_diagnostics()
        elif op == "5":
            return
        else:
            print("Invalid option.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nInterrupted.")
