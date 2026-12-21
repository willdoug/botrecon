#!/usr/bin/env python3
"""
reconbot.py - Unified Authorized Deep Reconnaissance & Secret Exposure Pipeline

Features:
- Pure Python 3 standard library (no external pip deps required to launch)
- Thread-safe atomic JSON checkpointing per tool and stage (safe Ctrl+C resume)
- Non-blocking subprocess runner with real timeouts and separate stdout/stderr
- Controlled parallel execution (ThreadPoolExecutor) for independent phases
- Built-in dependency installer & updater (--install-only / --no-update / --skip-install)
- Out-of-scope exclusion filter (--exclude) and incremental run diffs
- Full JS static analysis & 8-engine secret detection suite
"""

from __future__ import annotations

import argparse
import concurrent.futures
import email.utils
import hashlib
import ipaddress
import json
import os
import platform
import queue
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
FQDN_RE = re.compile(r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
IPV4_RE = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")
URL_RE = re.compile(r"https?://[^\s\"'<>]+")

STOP_EVENT = threading.Event()
PRINT_LOCK = threading.Lock()
FILE_LOCK = threading.Lock()


def enrich_path() -> None:
    """Ensure Go, PDTM, pipx, and local user binary directories are on PATH."""
    home = Path.home()
    candidates = [
        Path("/usr/local/go/bin"),
        Path("/usr/lib/go/bin"),
        Path("/opt/go/bin"),
        Path("/snap/bin"),
        Path("/usr/local/bin"),
        Path("/root/go/bin"),
        Path("/root/.pdtm/go/bin"),
        home / ".pdtm" / "go" / "bin",
        home / "go" / "bin",
        home / ".local" / "bin",
        home / ".local" / "go" / "bin",
    ]
    if platform.system().lower() == "linux" and Path("/home").is_dir():
        for user_dir in sorted(Path("/home").iterdir()):
            if not user_dir.is_dir():
                continue
            for sub in ("go/bin", ".pdtm/go/bin", ".local/bin", ".local/go/bin"):
                p = user_dir / sub
                if p.is_dir():
                    candidates.append(p)
    sep = os.pathsep
    current = os.environ.get("PATH", "").split(sep)
    additions = [str(p) for p in candidates if str(p) not in current]
    if additions:
        os.environ["PATH"] = sep.join(additions + current)


def find_go_binary() -> Optional[str]:
    """Locate the Go binary even if installed outside root's default PATH."""
    found = shutil.which("go")
    if found:
        return found
    exe_name = "go.exe" if os.name == "nt" else "go"
    search_paths: list[Path] = []
    goroot = os.environ.get("GOROOT")
    if goroot:
        search_paths.append(Path(goroot) / "bin" / exe_name)
    search_paths.extend([
        Path("/usr/local/go/bin") / exe_name,
        Path("/usr/bin") / exe_name,
        Path("/opt/go/bin") / exe_name,
        Path("/snap/bin") / exe_name,
        Path.home() / ".local" / "go" / "bin" / exe_name,
    ])
    if platform.system().lower() == "linux":
        if Path("/usr/lib").is_dir():
            for p in sorted(Path("/usr/lib").glob("go*/bin/go"), reverse=True):
                search_paths.append(p)
        if Path("/home").is_dir():
            for p in sorted(Path("/home").glob("*/.local/go/bin/go")):
                search_paths.append(p)
    for cand in search_paths:
        if cand.is_file() and os.access(cand, os.X_OK):
            parent = str(cand.parent)
            sep = os.pathsep
            current = os.environ.get("PATH", "").split(sep)
            if parent not in current:
                os.environ["PATH"] = parent + sep + os.environ.get("PATH", "")
            return str(cand)
    return None


def is_pd_httpx(bin_path: str) -> bool:
    """Verify binary is ProjectDiscovery's httpx (not Python's python3-httpx CLI)."""
    try:
        res = subprocess.run([bin_path, "-version"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=8)
        out = (res.stdout or "").lower()
        if "usage: httpx [options] url" in out:
            return False
        if "projectdiscovery" in out or "current version:" in out:
            return True
    except Exception:
        pass
    try:
        res = subprocess.run([bin_path, "-h"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=8)
        out = (res.stdout or "").lower()
        return "-status-code" in out and "usage: httpx [options] url" not in out
    except Exception:
        return False


def find_pd_httpx() -> Optional[str]:
    """Locate ProjectDiscovery's httpx binary (also checking Kali's httpx-toolkit)."""
    exe = "httpx.exe" if os.name == "nt" else "httpx"
    home = Path.home()
    raw_cands: list[Path] = [
        Path("/usr/local/bin") / exe,
        home / ".pdtm" / "go" / "bin" / exe,
        Path("/root/.pdtm/go/bin") / exe,
        home / "go" / "bin" / exe,
        Path("/root/go/bin") / exe,
    ]
    for name in ("httpx-toolkit", "httpx"):
        w = shutil.which(name)
        if w:
            raw_cands.append(Path(w))
    for d in os.environ.get("PATH", "").split(os.pathsep):
        if not d:
            continue
        for name in (exe, "httpx-toolkit"):
            raw_cands.append(Path(d) / name)

    seen: set[str] = set()
    for cand in raw_cands:
        s = str(cand)
        if s in seen:
            continue
        seen.add(s)
        if cand.is_file() and os.access(cand, os.X_OK) and is_pd_httpx(s):
            return s
    return None


def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", value).strip("_") or "item"


def command_exists(cmd: str) -> bool:
    return shutil.which(cmd) is not None


def clean_lines(text: str) -> list[str]:
    result: set[str] = set()
    for raw in text.splitlines():
        line = strip_ansi(raw).strip()
        if not line:
            continue
        result.add(line)
    return sorted(result)


def read_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    try:
        return clean_lines(path.read_text(encoding="utf-8", errors="ignore"))
    except OSError:
        return []


def write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with FILE_LOCK:
        path.write_text(content, encoding="utf-8", errors="ignore")


def append_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with FILE_LOCK:
        with path.open("a", encoding="utf-8", errors="ignore") as fh:
            fh.write(content)


def save_unique(lines: Iterable[str], path: Path, diff_path: Optional[Path] = None) -> list[str]:
    """Merge/save sorted unique lines thread-safely and optionally record newly added items."""
    incoming = {strip_ansi(str(x)).strip() for x in lines if str(x).strip()}
    path.parent.mkdir(parents=True, exist_ok=True)
    with FILE_LOCK:
        existing = set(read_lines(path)) if path.exists() else set()
        new_items = sorted(incoming - existing)
        merged = sorted(existing | incoming)
        path.write_text("\n".join(merged) + ("\n" if merged else ""), encoding="utf-8", errors="ignore")
        if diff_path and new_items:
            diff_path.parent.mkdir(parents=True, exist_ok=True)
            prev_diff = set(read_lines(diff_path)) if diff_path.exists() else set()
            merged_diff = sorted(prev_diff | set(new_items))
            diff_path.write_text(
                "\n".join(merged_diff) + ("\n" if merged_diff else ""),
                encoding="utf-8",
                errors="ignore",
            )
    return merged


def write_fresh_unique(lines: Iterable[str], path: Path) -> list[str]:
    cleaned = sorted({strip_ansi(str(x)).strip() for x in lines if str(x).strip()})
    write_text(path, "\n".join(cleaned) + ("\n" if cleaned else ""))
    return cleaned


def count_lines(path: Path) -> int:
    return len(read_lines(path))


def normalize_host(value: str) -> str:
    v = strip_ansi(value).strip().lower()
    v = re.sub(r"^https?://", "", v)
    v = v.split("/")[0].split("?")[0].split("#")[0]
    v = v.split(":")[0]
    v = v.lstrip("*.").strip(".")
    return v


def extract_base_url(url: str) -> Optional[str]:
    try:
        parsed = urllib.parse.urlparse(url.strip())
        if parsed.scheme in ("http", "https") and parsed.netloc:
            return f"{parsed.scheme}://{parsed.netloc}"
    except ValueError:
        return None
    return None


# ============================================================
# CDN / WAF / REVERSE-PROXY GUARD (OFFLINE CIDR + CNAME + CDNCHECK)
# ============================================================

_RAW_PROXY_CIDRS: tuple[tuple[str, str], ...] = (
    # Cloudflare (official IPv4 + IPv6)
    ("cloudflare", "103.21.244.0/22"),
    ("cloudflare", "103.22.200.0/22"),
    ("cloudflare", "103.31.4.0/22"),
    ("cloudflare", "104.16.0.0/13"),
    ("cloudflare", "104.24.0.0/14"),
    ("cloudflare", "108.162.192.0/18"),
    ("cloudflare", "131.0.72.0/22"),
    ("cloudflare", "141.101.64.0/18"),
    ("cloudflare", "162.158.0.0/15"),
    ("cloudflare", "172.64.0.0/13"),
    ("cloudflare", "173.245.48.0/20"),
    ("cloudflare", "188.114.96.0/20"),
    ("cloudflare", "190.93.240.0/20"),
    ("cloudflare", "197.234.240.0/22"),
    ("cloudflare", "198.41.128.0/17"),
    ("cloudflare", "2400:cb00::/32"),
    ("cloudflare", "2606:4700::/32"),
    ("cloudflare", "2803:f800::/32"),
    ("cloudflare", "2405:b500::/32"),
    ("cloudflare", "2405:8100::/32"),
    ("cloudflare", "2a06:98c0::/29"),
    ("cloudflare", "2c0f:f248::/32"),
    # Fastly
    ("fastly", "23.235.32.0/20"),
    ("fastly", "43.249.72.0/22"),
    ("fastly", "103.244.50.0/24"),
    ("fastly", "103.245.222.0/23"),
    ("fastly", "103.245.224.0/24"),
    ("fastly", "104.156.80.0/20"),
    ("fastly", "140.248.64.0/18"),
    ("fastly", "140.248.128.0/17"),
    ("fastly", "146.75.0.0/17"),
    ("fastly", "151.101.0.0/16"),
    ("fastly", "157.52.64.0/18"),
    ("fastly", "167.82.0.0/17"),
    ("fastly", "167.82.128.0/20"),
    ("fastly", "167.82.160.0/20"),
    ("fastly", "167.82.224.0/20"),
    ("fastly", "172.111.64.0/18"),
    ("fastly", "185.31.16.0/22"),
    ("fastly", "199.27.72.0/21"),
    ("fastly", "199.232.0.0/16"),
    # Imperva / Incapsula
    ("imperva", "199.83.128.0/21"),
    ("imperva", "198.143.32.0/19"),
    ("imperva", "149.126.72.0/21"),
    ("imperva", "103.28.248.0/22"),
    ("imperva", "45.64.64.0/22"),
    ("imperva", "185.11.124.0/22"),
    ("imperva", "192.230.64.0/18"),
    ("imperva", "107.154.0.0/16"),
    ("imperva", "45.60.0.0/16"),
    ("imperva", "45.223.0.0/16"),
    ("imperva", "131.125.128.0/17"),
    # Sucuri WAF (AS30148)
    ("sucuri", "192.88.134.0/23"),
    ("sucuri", "185.93.228.0/22"),
    ("sucuri", "66.248.200.0/22"),
    ("sucuri", "208.109.0.0/22"),
    ("sucuri", "192.124.249.0/24"),
    # DDoS-Guard
    ("ddos-guard", "186.2.160.0/24"),
    ("ddos-guard", "186.2.164.0/24"),
    ("ddos-guard", "186.2.167.0/24"),
    ("ddos-guard", "186.2.168.0/24"),
    ("ddos-guard", "190.115.26.0/24"),
    ("ddos-guard", "190.115.29.0/24"),
    ("ddos-guard", "190.115.30.0/24"),
    ("ddos-guard", "190.115.31.0/24"),
    ("ddos-guard", "45.10.240.0/22"),
    ("ddos-guard", "45.10.244.0/22"),
    # ArvanCloud
    ("arvancloud", "185.143.232.0/22"),
    ("arvancloud", "92.114.16.80/28"),
    ("arvancloud", "2.146.0.0/28"),
    ("arvancloud", "46.224.2.32/29"),
    ("arvancloud", "188.229.116.16/29"),
    ("arvancloud", "164.138.128.28/30"),
    ("arvancloud", "94.182.182.28/30"),
    ("arvancloud", "185.17.115.176/30"),
    ("arvancloud", "5.213.255.36/30"),
    ("arvancloud", "185.228.238.0/28"),
    ("arvancloud", "94.182.153.24/29"),
    ("arvancloud", "94.101.182.0/27"),
    ("arvancloud", "158.255.77.238/31"),
    ("arvancloud", "81.12.28.16/29"),
    ("arvancloud", "176.65.192.202/31"),
    ("arvancloud", "2.144.3.128/28"),
    ("arvancloud", "89.45.48.64/28"),
    ("arvancloud", "37.32.16.0/27"),
    ("arvancloud", "37.32.17.0/27"),
    ("arvancloud", "37.32.18.0/27"),
    ("arvancloud", "37.32.19.0/27"),
    ("arvancloud", "185.215.232.0/22"),
    # Azion Edge
    ("azion", "179.191.160.0/20"),
    ("azion", "179.191.176.0/21"),
    # Vercel / Netlify anycast edge
    ("vercel", "76.76.21.0/24"),
    ("netlify", "75.2.60.5/32"),
    ("netlify", "99.83.190.102/32"),
)

KNOWN_PROXY_NETWORKS = tuple(
    (prov, ipaddress.ip_network(cidr, strict=False))
    for prov, cidr in _RAW_PROXY_CIDRS
)

KNOWN_PROXY_CNAME_SUFFIXES: dict[str, str] = {
    "cloudflare.net": "cloudflare",
    "cdn.cloudflare.net": "cloudflare",
    "cloudflare.com": "cloudflare",
    "cloudfront.net": "cloudfront",
    "akamai.net": "akamai",
    "akamaiedge.net": "akamai",
    "akamaitechnologies.com": "akamai",
    "edgesuite.net": "akamai",
    "edgekey.net": "akamai",
    "akamaihd.net": "akamai",
    "prolexic.com": "akamai",
    "fastly.net": "fastly",
    "fastlylb.net": "fastly",
    "incapdns.net": "imperva",
    "impervadns.net": "imperva",
    "sucuri.net": "sucuri",
    "azureedge.net": "azure-cdn",
    "azurefd.net": "azure-cdn",
    "t-msedge.net": "azure-cdn",
    "s-msedge.net": "azure-cdn",
    "a-msedge.net": "azure-cdn",
    "stackpathdns.com": "stackpath",
    "stackpathcdn.com": "stackpath",
    "hwcdn.net": "stackpath",
    "b-cdn.net": "bunnycdn",
    "bunnycdn.com": "bunnycdn",
    "cdn77.org": "cdn77",
    "cdn77.net": "cdn77",
    "edgecastcdn.net": "edgio-edgecast",
    "systemcdn.net": "edgio-edgecast",
    "transactcdn.net": "edgio-edgecast",
    "edgio.net": "edgio-edgecast",
    "llnwd.net": "edgio-edgecast",
    "kxcdn.com": "keycdn",
    "cachefly.net": "cachefly",
    "ddos-guard.net": "ddos-guard",
    "arvancloud.ir": "arvancloud",
    "arvancloud.com": "arvancloud",
    "azioncdn.net": "azion",
    "azioncdn.com": "azion",
    "map.azionedge.net": "azion",
    "gcdn.co": "gcore",
    "gcorelabs.com": "gcore",
    "vercel-dns.com": "vercel",
    "vercel.app": "vercel",
    "netlify.app": "netlify",
    "netlifyglobalcdn.com": "netlify",
    "cdngslb.com": "cdn-proxy",
    "qtlcdn.com": "cdn-proxy",
    "wswebpic.com": "cdn-proxy",
    "lxdns.com": "cdn-proxy",
    "alikunlun.com": "cdn-proxy",
    "kunlungr.com": "cdn-proxy",
    "radwarecloud.net": "waf-proxy",
    "fireblade.com": "waf-proxy",
    "yottaa.net": "waf-proxy",
    "section.io": "waf-proxy",
    "footprint.net": "waf-proxy",
    "worldssl.net": "waf-proxy",
    "herokudns.com": "managed-proxy",
    "pantheonsite.io": "managed-proxy",
    "wpenginepowered.com": "managed-proxy",
    "myshopify.com": "managed-proxy",
    "shops.myshopify.com": "managed-proxy",
    "squarespace.com": "managed-proxy",
    "webflow.io": "managed-proxy",
    "wixdns.net": "managed-proxy",
    "ghost.io": "managed-proxy",
}

KNOWN_PROXY_PROVIDER_KEYWORDS: tuple[str, ...] = (
    "cloudflare", "cloudfront", "akamai", "fastly", "incapsula", "imperva",
    "sucuri", "azureedge", "frontdoor", "azure-cdn", "stackpath", "bunny",
    "cdn77", "edgecast", "edgio", "limelight", "keycdn", "cachefly",
    "ddos-guard", "arvancloud", "azion", "gcore", "vercel", "netlify",
    "qrator", "stormwall", "prolexic", "radware", "wangsu", "chinacache",
    "reblaze", "wallarm", "f5-xc",
)


def _extract_host_or_ip(value: str) -> str:
    s = strip_ansi(str(value)).strip()
    if not s:
        return ""
    s = re.sub(r"^https?://", "", s, flags=re.I)
    s = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if s.startswith("["):
        return s[1:].split("]", 1)[0].strip()
    if s.count(":") == 1:
        return s.split(":", 1)[0].strip()
    return s.strip()


def is_raw_ip(value: str) -> bool:
    addr = _extract_host_or_ip(value)
    if not addr:
        return False
    try:
        ipaddress.ip_address(addr)
        return True
    except ValueError:
        return False


def detect_proxy_ip(value: str) -> Optional[str]:
    addr = _extract_host_or_ip(value)
    if not addr:
        return None
    try:
        ip_obj = ipaddress.ip_address(addr)
    except ValueError:
        return None
    for prov, net in KNOWN_PROXY_NETWORKS:
        if ip_obj.version == net.version and ip_obj in net:
            return prov
    return None


def detect_proxy_cname(cname: str) -> Optional[str]:
    c = strip_ansi(str(cname)).strip().lower().rstrip(".")
    if not c:
        return None
    for suffix, prov in KNOWN_PROXY_CNAME_SUFFIXES.items():
        if c == suffix or c.endswith("." + suffix):
            return prov
    return None


def is_proxy_provider_name(name: str) -> bool:
    low = strip_ansi(str(name)).strip().lower()
    if not low:
        return False
    return any(kw in low for kw in KNOWN_PROXY_PROVIDER_KEYWORDS)


def load_cdn_ip_set(cfg: "ReconConfig") -> set[str]:
    path = cfg.dirs["03_ips"] / "cdn-ips.tsv"
    result: set[str] = set()
    for line in read_lines(path):
        ip = line.split("\t", 1)[0].strip().lower()
        if ip:
            result.add(ip)
    return result


def load_cdn_host_set(cfg: "ReconConfig") -> set[str]:
    path = cfg.dirs["03_ips"] / "cdn-hosts.tsv"
    result: set[str] = set()
    for line in read_lines(path):
        host = line.split("\t", 1)[0].strip().lower()
        if host:
            result.add(host)
    return result


def is_blocked_proxy_target(target_str: str, cdn_ips: set[str], cdn_hosts: set[str]) -> bool:
    addr = _extract_host_or_ip(target_str).lower()
    if not addr:
        return False
    if addr in cdn_ips or addr in cdn_hosts:
        return True
    return detect_proxy_ip(addr) is not None


def make_permissive_ssl_context() -> ssl.SSLContext:
    return ssl._create_unverified_context()


def http_fetch_bytes(
    url: str,
    max_bytes: int = 16384,
    timeout: int = 10,
    extra_headers: Optional[Iterable[str]] = None,
) -> tuple[int, str, bytes]:
    req_headers = {"User-Agent": "Mozilla/5.0"}
    for h in extra_headers or ():
        if ":" in h:
            k, v = h.split(":", 1)
            if k.strip():
                req_headers[k.strip()] = v.strip()
    req = urllib.request.Request(url, headers=req_headers)
    ctx = make_permissive_ssl_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            status = int(getattr(resp, "status", 200) or 200)
            ct = str(resp.headers.get("Content-Type", "") or "")
            body = resp.read(max_bytes)
            return status, ct, body
    except urllib.error.HTTPError as err:
        try:
            ct = str(err.headers.get("Content-Type", "") or "") if err.headers else ""
            body = err.read(max_bytes)
        except Exception:
            ct, body = "", b""
        return int(err.code or 0), ct, body
    except Exception:
        return 0, "", b""


def cli_header_args(headers: Iterable[str], flag: str = "-H") -> list[str]:
    args: list[str] = []
    for h in headers:
        s = str(h).strip()
        if s:
            args.extend([flag, s])
    return args


def audit_http_security_record(rec: dict) -> list[tuple[str, str, str, str]]:
    """Passive OWASP A01/A02/A05/A07 audit over a single httpx.jsonl record (headers, CORS, cookies, TLS)."""
    findings: list[tuple[str, str, str, str]] = []
    sc = int(rec.get("status_code") or 0)
    url = str(rec.get("url") or "").strip()
    if sc <= 0 or not url:
        return findings

    is_https = url.lower().startswith("https://")
    raw_hdrs = rec.get("header")
    hdrs: dict[str, str] = {}
    cookies_raw: list[str] = []
    if isinstance(raw_hdrs, dict):
        for k, v in raw_hdrs.items():
            nk = str(k).strip().lower().replace("_", "-")
            if nk == "set-cookie":
                if isinstance(v, list):
                    cookies_raw.extend(str(x) for x in v if str(x).strip())
                elif str(v).strip():
                    cookies_raw.append(str(v))
            if isinstance(v, list):
                hdrs[nk] = "; ".join(str(x).strip() for x in v if str(x).strip())
            else:
                hdrs[nk] = str(v).strip()

    if hdrs:
        if is_https and "strict-transport-security" not in hdrs:
            findings.append(("A02", "low", "missing-hsts", "HSTS ausente em HTTPS"))
        csp = hdrs.get("content-security-policy", "")
        if not csp:
            findings.append(("A05", "low", "missing-csp", "CSP ausente"))
        if "x-frame-options" not in hdrs and "frame-ancestors" not in csp.lower():
            findings.append(("A05", "low", "missing-clickjacking-protection", "X-Frame-Options e CSP frame-ancestors ausentes"))
        if "x-content-type-options" not in hdrs:
            findings.append(("A05", "info", "missing-xcto", "X-Content-Type-Options ausente"))

        for leak_key in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
            val = hdrs.get(leak_key, "")
            if val:
                findings.append(("A05", "info", "version-header-disclosure", f"{leak_key}: {val[:80]}"))
        srv = hdrs.get("server", "")
        if srv and re.search(r"/\d", srv):
            findings.append(("A05", "info", "version-header-disclosure", f"server: {srv[:80]}"))

        acao = hdrs.get("access-control-allow-origin", "").strip()
        acac = hdrs.get("access-control-allow-credentials", "").strip().lower()
        if acao == "*" and acac == "true":
            findings.append(("A01", "high", "cors-wildcard-credentials", "ACAO=* com ACAC=true"))
        elif acao.lower() == "null" and acac == "true":
            findings.append(("A01", "high", "cors-null-credentials", "ACAO=null com ACAC=true"))
        elif acao == "*":
            findings.append(("A05", "info", "cors-wildcard", "ACAO=*"))

        session_markers = ("session", "sess", "sid", "token", "auth", "jwt", "jsessionid", "phpsessid", "asp.net", "connect.sid", "csrftoken")
        for c_str in cookies_raw:
            cname = c_str.split("=", 1)[0].strip()[:40] or "cookie"
            clow = c_str.lower()
            if any(m in cname.lower() for m in session_markers) and "httponly" not in clow:
                findings.append(("A07", "medium", "cookie-missing-httponly", f"Cookie {cname} sem HttpOnly"))
            if is_https and "secure" not in clow:
                findings.append(("A02", "low", "cookie-missing-secure", f"Cookie {cname} sem flag Secure em HTTPS"))
            if "samesite" not in clow:
                findings.append(("A01", "info", "cookie-missing-samesite", f"Cookie {cname} sem SameSite"))

    tls_info = rec.get("tls")
    if isinstance(tls_info, dict):
        tls_ver = str(tls_info.get("tls_version") or "").strip().lower()
        if tls_ver in ("tls10", "tls11", "ssl30", "tls 1.0", "tls 1.1", "ssl 3.0"):
            findings.append(("A02", "medium", "deprecated-tls", f"Versao TLS obsoleta: {tls_ver}"))
        if tls_info.get("expired") is True:
            findings.append(("A02", "medium", "tls-expired-cert", "Certificado TLS expirado"))
        if tls_info.get("self_signed") is True:
            findings.append(("A02", "low", "tls-self-signed", "Certificado TLS autoassinado"))
        if tls_info.get("mismatched") is True:
            findings.append(("A02", "low", "tls-hostname-mismatch", "Hostname mismatch no certificado TLS"))

    return findings


def classify_owasp_candidates(urls: Iterable[str], endpoints: Iterable[str]) -> dict[str, set[str]]:
    """Pure-Python OWASP candidate triage (works without optional gf)."""
    idor_params = {
        "id", "uid", "user", "userid", "user_id", "account", "account_id",
        "order", "order_id", "doc", "doc_id", "profile", "role", "admin",
        "tenant", "org", "org_id", "member_id", "invoice", "invoice_id",
        "file_id", "uuid", "customer", "customer_id", "record", "item_id",
    }
    redirect_params = {
        "next", "url", "redirect", "redirect_uri", "redirect_url", "return",
        "return_url", "returnto", "goto", "dest", "destination", "continue",
        "target", "callback", "rurl", "out", "to", "forward", "redir",
    }
    injection_params = {
        "q", "query", "search", "s", "filter", "sort", "order", "orderby",
        "where", "table", "file", "filename", "path", "filepath", "page",
        "template", "tpl", "include", "folder", "dir", "cmd", "exec", "run",
        "ping", "eval", "lang", "locale", "cat", "category", "type", "view",
    }
    ssrf_params = {
        "url", "uri", "webhook", "callback", "feed", "fetch", "proxy", "load",
        "import", "download", "src", "source", "image_url", "img_url",
        "avatar_url", "pdf", "endpoint", "site", "domain", "host", "port",
        "link", "remote", "resource",
    }
    auth_markers = (
        "/login", "/signin", "/signup", "/register", "/logout", "/oauth",
        "/sso", "/saml", "/token", "/jwt", "/auth", "/reset", "/forgot",
        "/password", "/mfa", "/2fa", "/session",
    )
    idor_path_re = re.compile(
        r"/(?:users?|accounts?|orders?|invoices?|profiles?|docs?|files?|customers?|orgs?|members?|admin)/\d+",
        re.I,
    )

    buckets: dict[str, set[str]] = {
        "a01_idor": set(),
        "a01_redirect": set(),
        "a03_injection": set(),
        "a07_auth": set(),
        "a10_ssrf": set(),
    }

    for u in urls:
        u = str(u).strip()
        if not u:
            continue
        try:
            parsed = urllib.parse.urlparse(u)
        except ValueError:
            continue
        path_low = (parsed.path or "").lower()
        if any(m in path_low for m in auth_markers):
            buckets["a07_auth"].add(u)
        if idor_path_re.search(parsed.path or ""):
            buckets["a01_idor"].add(u)
        if parsed.query:
            q_keys = {k.strip().lower() for k, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True) if k.strip()}
            if q_keys & idor_params:
                buckets["a01_idor"].add(u)
            if q_keys & redirect_params:
                buckets["a01_redirect"].add(u)
            if q_keys & injection_params:
                buckets["a03_injection"].add(u)
            if q_keys & ssrf_params:
                buckets["a10_ssrf"].add(u)

    for ep in endpoints:
        ep_s = str(ep).strip()
        if not ep_s:
            continue
        ep_low = ep_s.lower()
        if any(m in ep_low for m in auth_markers):
            buckets["a07_auth"].add(ep_s)
        if idor_path_re.search(ep_s):
            buckets["a01_idor"].add(ep_s)

    return buckets


def detect_dns_wildcard(domain: str, probes: int = 3) -> set[str]:
    """Resolve random impossible subdomains to detect wildcard DNS IPs without breaking dnsx record queries."""
    resolved_sets: list[set[str]] = []
    for _ in range(max(2, probes)):
        fqdn = f"rb-wc-{secrets.token_hex(6)}.{domain}"
        try:
            infos = socket.getaddrinfo(fqdn, None)
            ips = {str(info[4][0]).strip().lower() for info in infos if info and len(info) >= 5 and info[4]}
            if ips:
                resolved_sets.append(ips)
        except OSError:
            continue
    if len(resolved_sets) >= 2:
        union_ips: set[str] = set()
        for s in resolved_sets:
            union_ips.update(s)
        return union_ips
    return set()


def validate_sensitive_response(
    url: str,
    status_code: int,
    content_type: str,
    body: bytes,
    baseline: Optional[tuple[int, int, str]] = None,
) -> tuple[bool, str]:
    """Reject soft-404 / HTML catch-all responses and verify structural signatures of sensitive artifacts."""
    body_len = len(body)
    if status_code == 403:
        if baseline and baseline[0] == 403 and abs(body_len - baseline[1]) <= max(32, int(baseline[1] * 0.05)):
            return False, "baseline-403"
        return True, "403-restricted"
    if status_code != 200:
        return False, f"status-{status_code}"

    body_sha = hashlib.sha256(body).hexdigest()
    if baseline and baseline[0] == 200:
        if body_sha == baseline[2] or (
            baseline[1] >= 128 and body_len >= 128 and abs(body_len - baseline[1]) <= max(32, int(baseline[1] * 0.05))
        ):
            return False, "soft-404"

    text = body.decode("utf-8", errors="ignore")
    head = text.lstrip()[:512].lower()
    if (
        "text/html" in content_type.lower()
        or head.startswith(("<!doctype html", "<html", "<!--"))
        or "<html" in head[:256]
    ):
        return False, "html-catchall"

    path_low = urllib.parse.urlparse(url).path.lower().lstrip("/")
    if path_low.endswith(".git/head"):
        ok = head.startswith("ref:") or bool(re.match(r"^[0-9a-f]{40}\s*$", text.strip()))
        return (True, "confirmed") if ok else (False, "invalid-signature")
    if path_low.endswith(".git/config"):
        low = text.lower()
        ok = "[core]" in low or "[remote " in low or "[branch " in low
        return (True, "confirmed") if ok else (False, "invalid-signature")
    if ".env" in path_low:
        ok = bool(re.search(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", text, re.M))
        return (True, "confirmed") if ok else (False, "invalid-signature")
    if path_low.endswith(("swagger.json", "openapi.json")):
        try:
            obj = json.loads(text)
            ok = isinstance(obj, dict) and any(k in obj for k in ("openapi", "swagger", "paths", "info"))
        except Exception:
            ok = False
        return (True, "confirmed") if ok else (False, "invalid-signature")
    if path_low.endswith("sitemap.xml"):
        ok = "<urlset" in head or "<sitemapindex" in head
        return (True, "confirmed") if ok else (False, "invalid-signature")
    if path_low.endswith("robots.txt"):
        low = text.lower()
        ok = any(m in low for m in ("user-agent:", "disallow:", "allow:", "sitemap:"))
        return (True, "confirmed") if ok else (False, "invalid-signature")
    return (True, "confirmed") if text.strip() else (False, "empty")


@dataclass
class ReconConfig:
    target: str
    output_dir: Path
    profile: str = "standard"  # fast | standard | deep
    jobs: int = 4
    threads: int = 30
    rate_limit: int = 50
    nuclei_rl: int = 20
    nuclei_conc: int = 15
    parallel: bool = True
    install_only: bool = False
    skip_install: bool = False
    update_tools: bool = True
    verbose_install: bool = False
    install_extras: bool = False
    force: bool = False
    reset_failed: bool = False
    only_stage: Optional[str] = None
    start_stage: Optional[str] = None
    status_only: bool = False
    exclude_file: Optional[Path] = None
    seclists_dir: Optional[Path] = None
    max_js_files: int = 500
    max_js_bytes: int = 5_242_880
    kingfisher_validate: bool = False
    trufflehog_verify: bool = False
    skip_cdn_services: bool = True
    skip_cdn_http: bool = False
    enable_nmap: bool = False
    headers: list[str] = field(default_factory=list)
    skip_tools: set[str] = field(default_factory=set)
    skip_stages: set[str] = field(default_factory=set)
    run_id: str = field(default_factory=lambda: datetime.now().strftime("%Y%m%d_%H%M%S"))
    excludes: list[str] = field(default_factory=list)
    dirs: dict[str, Path] = field(default_factory=dict)

    def init_dirs(self, create: bool = True) -> None:
        base = self.output_dir
        # Todos os relatorios e saidas ficam diretamente na pasta unica do alvo.
        # Apenas js_files/ e criado sob demanda na etapa 09_js para isolar os bundles
        # analisados pelos 8 scanners de secrets (evita re-escanear logs/relatorios).
        self.dirs = {
            "00_wordlists": base,
            "01_subdomains": base,
            "02_dns": base,
            "03_ips": base,
            "04_ports": base,
            "05_services": base,
            "06_http": base,
            "07_technologies": base,
            "08_urls": base,
            "09_js": base,
            "09_js_files": base / "js_files",
            "10_secrets": base,
            "11_endpoints": base,
            "11_gf": base,
            "12_files_dirs": base,
            "13_vulnerabilities": base,
            "14_reports": base,
            "diffs": base,
        }
        if create:
            base.mkdir(parents=True, exist_ok=True)
        if self.exclude_file and self.exclude_file.is_file():
            pats: list[str] = []
            for line in self.exclude_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                s = line.strip().lower()
                if s and not s.startswith("#"):
                    pats.append(s)
            self.excludes = pats

    @property
    def report_path(self) -> Path:
        return self.dirs["14_reports"] / "REPORT.md"

    @property
    def command_log(self) -> Path:
        return self.dirs["14_reports"] / "commands.log"

    @property
    def install_log(self) -> Path:
        return self.dirs["14_reports"] / "install.log"

    @property
    def checkpoint_path(self) -> Path:
        return self.dirs["14_reports"] / "checkpoint.json"

    def is_excluded(self, item: str) -> bool:
        low = item.lower()
        return any(pat in low for pat in self.excludes)

    def filter_excluded(self, items: Iterable[str]) -> list[str]:
        if not self.excludes:
            return list(items)
        return [x for x in items if not self.is_excluded(x)]

    def is_tool_skipped(self, tool: str, executable: str = "") -> bool:
        if not self.skip_tools:
            return False
        t = tool.strip().lower()
        exe = Path(executable).stem.lower() if executable else ""
        for pat in self.skip_tools:
            if (
                t == pat
                or t.startswith(pat + "-")
                or t.startswith(pat + "_")
                or (exe and (exe == pat or exe.startswith(pat + "-")))
            ):
                return True
        return False

    def valid_target_host(self, host: str) -> bool:
        h = normalize_host(host)
        if not h or self.is_excluded(h):
            return False
        return h == self.target or h.endswith("." + self.target)


class Logger:
    def __init__(self, log_file: Optional[Path] = None) -> None:
        self.log_file = log_file

    def log(self, message: str) -> None:
        line = f"[{now_str()}] {message}"
        with PRINT_LOCK:
            print(line, flush=True)
        if self.log_file:
            append_text(self.log_file, line + "\n")

    def banner(self, title: str) -> None:
        block = f"\n{'=' * 78}\n{title}\n{'=' * 78}\n"
        with PRINT_LOCK:
            print(block, end="", flush=True)
        if self.log_file:
            append_text(self.log_file, block)


class CheckpointManager:
    """Thread-safe atomic JSON checkpoint store."""

    def __init__(self, path: Path, target: str) -> None:
        self.path = path
        self.target = target
        self._lock = threading.Lock()
        self.state = self._load()

    def _default(self) -> dict:
        ts = now_str()
        return {"target": self.target, "started": ts, "updated": ts, "stages": {}, "tools": {}}

    def _load(self) -> dict:
        if not self.path.exists():
            return self._default()
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            data.setdefault("target", self.target)
            data.setdefault("stages", {})
            data.setdefault("tools", {})
            return data
        except Exception:
            return self._default()

    def save(self) -> None:
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.state["updated"] = now_str()
            tmp = self.path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(self.state, indent=2, ensure_ascii=False), encoding="utf-8")
            tmp.replace(self.path)

    def reset_failed(self) -> int:
        cleared = 0
        with self._lock:
            for key in list(self.state.get("tools", {}).keys()):
                if self.state["tools"][key].get("status") in ("FAILED", "RUNNING"):
                    del self.state["tools"][key]
                    cleared += 1
            for key in list(self.state.get("stages", {}).keys()):
                if self.state["stages"][key].get("status") in ("FAILED", "RUNNING"):
                    del self.state["stages"][key]
                    cleared += 1
        if cleared:
            self.save()
        return cleared

    @staticmethod
    def _tool_key(stage: str, tool: str) -> str:
        return f"{stage}:{tool}"

    def is_tool_done(self, stage: str, tool: str) -> bool:
        with self._lock:
            return self.state.get("tools", {}).get(self._tool_key(stage, tool), {}).get("status") == "DONE"

    def mark_tool(self, stage: str, tool: str, status: str, output: Optional[Path] = None, reason: str = "") -> None:
        with self._lock:
            entry: dict[str, str] = {"status": status, "updated": now_str()}
            if output:
                entry["output"] = str(output)
            if reason:
                entry["reason"] = reason
            self.state.setdefault("tools", {})[self._tool_key(stage, tool)] = entry
        self.save()

    def is_stage_done(self, stage: str) -> bool:
        with self._lock:
            return self.state.get("stages", {}).get(stage, {}).get("status") == "DONE"

    def mark_stage(self, stage: str, status: str, reason: str = "") -> None:
        with self._lock:
            entry = {"status": status, "updated": now_str()}
            if reason:
                entry["reason"] = reason
            self.state.setdefault("stages", {})[stage] = entry
        self.save()


def _reader_thread(stream, out_queue: "queue.Queue[Optional[str]]") -> None:
    try:
        for line in iter(stream.readline, ""):
            out_queue.put(line)
    finally:
        try:
            stream.close()
        except OSError:
            pass
        out_queue.put(None)


def run_cmd(
    cfg: ReconConfig,
    ckpt: CheckpointManager,
    logger: Logger,
    stage: str,
    tool: str,
    cmd: list[str],
    output_file: Optional[Path] = None,
    stdin_file: Optional[Path] = None,
    stdin_text: Optional[str] = None,
    timeout: int = 1800,
    merge_stderr: bool = False,
    stream_output: bool = True,
    env_extra: Optional[dict[str, str]] = None,
    cwd: Optional[Path] = None,
    accept_nonzero: bool = False,
) -> tuple[int, str]:
    """
    Non-blocking subprocess executor:
    - Real wall-clock timeout even if child produces zero output
    - Clean separation of stdout (data) and stderr (logs) by default
    - Native stdin_file / stdin_text (no shell piping hacks)
    - Thread-safe checkpointing and graceful SIGINT/SIGTERM handling
    """
    if STOP_EVENT.is_set():
        return -1, ""

    executable = cmd[0]
    if cfg.is_tool_skipped(tool, executable):
        logger.log(f"[SKIP] [{stage}/{tool}] pulado via --skip-tools")
        return 0, ""

    if not cfg.force and ckpt.is_tool_done(stage, tool):
        logger.log(f"[SKIP] [{stage}/{tool}] checkpoint DONE")
        if output_file and output_file.exists():
            return 0, output_file.read_text(encoding="utf-8", errors="ignore")
        return 0, ""

    if not command_exists(executable) and not Path(executable).is_file():
        logger.log(f"[AUSENTE] [{stage}/{tool}] executavel nao encontrado: {executable}")
        ckpt.mark_tool(stage, tool, "FAILED", reason=f"not installed: {executable}")
        return 127, ""

    ckpt.mark_tool(stage, tool, "RUNNING")
    cmd_str = " ".join(str(x) for x in cmd)
    logger.log(f"[RUN] [{stage}/{tool}] $ {cmd_str}")
    append_text(
        cfg.command_log,
        f"\n[{now_str()}] [STAGE={stage}] [TOOL={tool}]\n$ {cmd_str}\n",
    )

    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)

    stdin_handle = None
    try:
        if stdin_file is not None:
            if not stdin_file.exists() or stdin_file.stat().st_size == 0:
                logger.log(f"[SKIP] [{stage}/{tool}] stdin vazio: {stdin_file}")
                ckpt.mark_tool(stage, tool, "DONE", output=output_file, reason="empty stdin")
                return 0, ""
            stdin_handle = stdin_file.open("r", encoding="utf-8", errors="ignore")
            stdin_arg = stdin_handle
        elif stdin_text is not None:
            stdin_arg = subprocess.PIPE
        else:
            stdin_arg = subprocess.DEVNULL

        stderr_arg = subprocess.STDOUT if merge_stderr else subprocess.PIPE
        process = subprocess.Popen(
            [str(x) for x in cmd],
            stdin=stdin_arg,
            stdout=subprocess.PIPE,
            stderr=stderr_arg,
            text=True,
            encoding="utf-8",
            errors="ignore",
            bufsize=1,
            env=env,
            cwd=str(cwd) if cwd else None,
        )

        if stdin_text is not None and process.stdin is not None:
            def _writer() -> None:
                try:
                    process.stdin.write(stdin_text)
                except OSError:
                    pass
                finally:
                    try:
                        process.stdin.close()
                    except OSError:
                        pass
            threading.Thread(target=_writer, daemon=True).start()

        out_q: "queue.Queue[Optional[str]]" = queue.Queue()
        err_q: "queue.Queue[Optional[str]]" = queue.Queue()
        threading.Thread(target=_reader_thread, args=(process.stdout, out_q), daemon=True).start()
        stderr_done = merge_stderr
        if not merge_stderr and process.stderr is not None:
            threading.Thread(target=_reader_thread, args=(process.stderr, err_q), daemon=True).start()

        stdout_lines: list[str] = []
        stderr_lines: list[str] = []
        stdout_done = False
        start_ts = time.monotonic()
        last_progress = start_ts
        progress_interval = 15.0
        timed_out = False
        interrupted = False

        watch_file: Optional[Path] = None
        if output_file is None:
            for idx, tok in enumerate(cmd[:-1]):
                if str(tok) in ("-o", "--output", "--report-path", "-oN", "-oJ"):
                    watch_file = Path(str(cmd[idx + 1]))
                    break
            if watch_file is None and Path(executable).name == "puredns":
                for idx, tok in enumerate(cmd[:-1]):
                    if str(tok) == "-w":
                        watch_file = Path(str(cmd[idx + 1]))
                        break

        total_inputs = 0
        if stdin_file is not None and stdin_file.is_file():
            total_inputs = count_lines(stdin_file)
        else:
            for idx, tok in enumerate(cmd[:-1]):
                if str(tok) in ("-l", "-list", "-i", "-iL", "--targets"):
                    cand = Path(str(cmd[idx + 1]))
                    if cand.is_file():
                        total_inputs = count_lines(cand)
                    break

        one_to_one = tool in {"httpx", "httpx-sensitive-files", "js-httpx", "dnsx", "cdncheck", "tlsx", "subzy"}

        def _fmt_progress(done_cnt: int, elapsed_s: float, label: str) -> str:
            if one_to_one and total_inputs > 0 and 0 < done_cnt <= total_inputs:
                pct = int(done_cnt * 100 / total_inputs)
                rem = int((elapsed_s / done_cnt) * (total_inputs - done_cnt))
                rm, rs = divmod(max(0, rem), 60)
                return f"{done_cnt}/{total_inputs} ({pct}%) | ETA ~{rm}m{rs:02d}s | {label}"
            if total_inputs > 0:
                return f"{done_cnt} {label} ({total_inputs} alvos)"
            return f"{done_cnt} {label}"

        while not (stdout_done and stderr_done):
            if STOP_EVENT.is_set():
                interrupted = True
                break
            now_ts = time.monotonic()
            if now_ts - start_ts > timeout:
                timed_out = True
                break

            if not stdout_done:
                try:
                    item = out_q.get(timeout=0.1)
                    if item is None:
                        stdout_done = True
                    else:
                        clean = item.rstrip("\r\n")
                        stdout_lines.append(clean)
                        if stream_output and not cfg.parallel:
                            with PRINT_LOCK:
                                print(f"[{tool}] {clean}", flush=True)
                except queue.Empty:
                    pass

            if not stderr_done:
                try:
                    if stdout_done:
                        eitem = err_q.get(timeout=0.1)
                        if eitem is None:
                            stderr_done = True
                        else:
                            stderr_lines.append(eitem.rstrip("\r\n"))
                    else:
                        while True:
                            eitem = err_q.get_nowait()
                            if eitem is None:
                                stderr_done = True
                                break
                            stderr_lines.append(eitem.rstrip("\r\n"))
                except queue.Empty:
                    pass

            now_ts = time.monotonic()
            if now_ts - last_progress >= progress_interval:
                last_progress = now_ts
                elapsed_s = now_ts - start_ts
                mins, secs = divmod(int(elapsed_s), 60)
                elap = f"{mins}m{secs:02d}s"
                if watch_file is not None and watch_file.is_file():
                    try:
                        wlines = watch_file.read_bytes().count(b"\n")
                    except OSError:
                        wlines = 0
                    logger.log(f"[PROGRESS] [{stage}/{tool}] {elap} | {_fmt_progress(wlines, elapsed_s, f'em {watch_file.name}')}")
                elif stdout_lines:
                    logger.log(f"[PROGRESS] [{stage}/{tool}] {elap} | {_fmt_progress(len(stdout_lines), elapsed_s, 'linhas capturadas')}")
                else:
                    last_err = next((strip_ansi(l).strip() for l in reversed(stderr_lines) if strip_ansi(l).strip()), "")
                    if last_err:
                        logger.log(f"[PROGRESS] [{stage}/{tool}] {elap} | {last_err[:100]}")
                    else:
                        logger.log(f"[PROGRESS] [{stage}/{tool}] {elap} | executando...")

            if stdout_done and stderr_done:
                break

        if interrupted or timed_out:
            try:
                process.terminate()
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            if interrupted:
                append_text(cfg.command_log, "[INTERRUPTED]\n")
                logger.log(f"[INTERRUPT] [{stage}/{tool}] interrompido; checkpoint preservado.")
                return -2, ""
            partial_text = "\n".join(stdout_lines)
            if output_file is not None and partial_text:
                write_text(output_file, partial_text + "\n")
                logger.log(f"[TIMEOUT] [{stage}/{tool}] excedeu {timeout}s ({len(stdout_lines)} linhas parciais preservadas em {output_file.name})")
            else:
                logger.log(f"[TIMEOUT] [{stage}/{tool}] excedeu {timeout}s")
            ckpt.mark_tool(stage, tool, "FAILED", reason=f"timeout={timeout}s")
            append_text(cfg.command_log, f"[TIMEOUT={timeout}s partial_lines={len(stdout_lines)}]\n")
            return 124, partial_text

        rc = process.wait()
        stdout_text = "\n".join(stdout_lines)
        stderr_text = "\n".join(stderr_lines)

        if output_file is not None and stdout_text:
            write_text(output_file, stdout_text + "\n")

        log_tail = f"[exit={rc} duration={time.monotonic() - start_ts:.1f}s]\n"
        if stderr_text:
            log_tail = f"--- stderr ---\n{stderr_text[:8000]}\n" + log_tail
        append_text(cfg.command_log, log_tail)

        if rc == 0 or accept_nonzero:
            ckpt.mark_tool(stage, tool, "DONE", output=output_file)
            count_info = ""
            if output_file is not None:
                count_info = f" | {len(stdout_lines)} linhas"
            elif watch_file is not None and watch_file.is_file():
                try:
                    count_info = f" | {len(watch_file.read_bytes().splitlines())} linhas"
                except OSError:
                    pass
            elif stdout_lines:
                count_info = f" | {len(stdout_lines)} linhas"
            logger.log(f"[DONE] [{stage}/{tool}] ({time.monotonic() - start_ts:.1f}s{count_info})")
        else:
            err_lines = [strip_ansi(l).strip() for l in (stderr_text or stdout_text).splitlines() if strip_ansi(l).strip()]
            preview = err_lines[0][:180] if err_lines else ""
            reason = f"exit={rc}: {preview}" if preview else f"exit={rc}"
            ckpt.mark_tool(stage, tool, "FAILED", reason=reason)
            logger.log(f"[FAILED] [{stage}/{tool}] {reason}")
        return rc, stdout_text

    except Exception as exc:
        ckpt.mark_tool(stage, tool, "FAILED", reason=str(exc))
        logger.log(f"[ERRO] [{stage}/{tool}] {exc}")
        return 1, ""
    finally:
        if stdin_handle is not None:
            try:
                stdin_handle.close()
            except OSError:
                pass


# ============================================================
# AUTO-INSTALADOR E ATUALIZADOR DE DEPENDENCIAS
# ============================================================


class ToolInstaller:
    """Installs and updates all external binaries, runtimes, pipx CLIs, repos, and resolvers."""

    PD_CORE = {
        "subfinder": "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
        "dnsx": "github.com/projectdiscovery/dnsx/cmd/dnsx@latest",
        "cdncheck": "github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest",
        "naabu": "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest",
        "tlsx": "github.com/projectdiscovery/tlsx/cmd/tlsx@latest",
        "httpx": "github.com/projectdiscovery/httpx/cmd/httpx@latest",
        "katana": "github.com/projectdiscovery/katana/cmd/katana@latest",
        "nuclei": "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
    }

    PD_EXTRAS = {
        "asnmap": "github.com/projectdiscovery/asnmap/cmd/asnmap@latest",
        "mapcidr": "github.com/projectdiscovery/mapcidr/cmd/mapcidr@latest",
        "alterx": "github.com/projectdiscovery/alterx/cmd/alterx@latest",
        "urlfinder": "github.com/projectdiscovery/urlfinder/cmd/urlfinder@latest",
        "chaos": "github.com/projectdiscovery/chaos-client/cmd/chaos@latest",
    }

    GO_CORE: list[tuple[str, str, Optional[str]]] = [
        ("waybackurls", "github.com/tomnomnom/waybackurls@latest", None),
        ("subjs", "github.com/lc/subjs@latest", None),
        ("jsluice", "github.com/BishopFox/jsluice/cmd/jsluice@latest", "1"),
        ("mantra", "github.com/brosck/mantra@latest", None),
        ("subzy", "github.com/PentestPad/subzy@latest", None),
    ]

    GO_EXTRAS: list[tuple[str, str, Optional[str]]] = [
        ("assetfinder", "github.com/tomnomnom/assetfinder@latest", None),
        ("anew", "github.com/tomnomnom/anew@latest", None),
        ("fff", "github.com/tomnomnom/fff@latest", None),
        ("gf", "github.com/tomnomnom/gf@latest", None),
        ("qsreplace", "github.com/tomnomnom/qsreplace@latest", None),
        ("unfurl", "github.com/tomnomnom/unfurl@latest", None),
        ("gospider", "github.com/jaeles-project/gospider@latest", None),
        ("hakrevdns", "github.com/hakluke/hakrevdns@latest", None),
        ("hakrawler", "github.com/hakluke/hakrawler@latest", None),
        ("puredns", "github.com/d3mondev/puredns/v2@latest", None),
        ("gowitness", "github.com/sensepost/gowitness@latest", None),
        ("dalfox", "github.com/hahwul/dalfox/v2@latest", None),
        ("Gxss", "github.com/KathanP19/Gxss@latest", None),
        ("kxss", "github.com/Emoe/kxss@latest", None),
    ]

    PIPX_CORE: list[tuple[str, str, str]] = [
        ("ggshield", "ggshield", "ggshield"),
        ("detect-secrets", "detect-secrets", "detect-secrets"),
        ("uro", "uro", "uro"),
    ]

    PIPX_EXTRAS: list[tuple[str, str, str]] = [
        ("arjun", "arjun", "arjun"),
        ("dirsearch", "dirsearch", "dirsearch"),
        ("wafw00f", "wafw00f", "wafw00f"),
        ("xnLinkFinder", "git+https://github.com/xnl-h4ck3r/xnLinkFinder.git", "xnlinkfinder"),
        ("paramspider", "git+https://github.com/devanshbatham/ParamSpider.git", "paramspider"),
    ]

    CORE_INVENTORY_BINS = [
        "subfinder", "amass", "dnsx", "cdncheck", "naabu", "tlsx",
        "httpx", "katana", "nuclei", "gau", "waybackurls", "uro",
        "subjs", "jsluice", "mantra", "gitleaks", "trufflehog",
        "kingfisher", "ggshield", "detect-secrets", "subzy", "ffuf",
    ]

    EXTRA_INVENTORY_BINS = [
        "nmap", "prips", "massdns", "asnmap", "mapcidr", "alterx",
        "urlfinder", "assetfinder", "findomain", "anew", "fff", "gf",
        "qsreplace", "unfurl", "gospider", "hakrevdns", "hakrawler",
        "puredns", "gowitness", "arjun", "dirsearch", "wafw00f",
        "xnLinkFinder", "paramspider", "dalfox", "Gxss", "kxss",
    ]

    def __init__(self, cfg: ReconConfig, logger: Logger) -> None:
        self.cfg = cfg
        self.logger = logger
        self.log_path = cfg.install_log
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.is_linux = platform.system().lower() == "linux"
        self.sudo = self._detect_sudo()
        self.bin_dir, self.bin_sudo = self._detect_bin_dir()
        self.use_direct_goproxy: bool = False

    def _detect_sudo(self) -> list[str]:
        if not self.is_linux:
            return []
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            return []
        if command_exists("sudo"):
            return ["sudo"]
        return []

    def _detect_bin_dir(self) -> tuple[Path, list[str]]:
        if not self.is_linux:
            d = Path.home() / ".local" / "bin"
            d.mkdir(parents=True, exist_ok=True)
            return d, []
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            return Path("/usr/local/bin"), []
        if command_exists("sudo"):
            res = subprocess.run(["sudo", "-n", "true"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if res.returncode == 0:
                return Path("/usr/local/bin"), ["sudo"]
        d = Path.home() / ".local" / "bin"
        d.mkdir(parents=True, exist_ok=True)
        return d, []

    def _exec(
        self,
        cmd: list[str],
        timeout: int = 600,
        env_extra: Optional[dict[str, str]] = None,
        cwd: Optional[Path] = None,
    ) -> int:
        if STOP_EVENT.is_set():
            return 130
        env = os.environ.copy()
        if env_extra:
            env.update(env_extra)
        append_text(self.log_path, f"\n[{now_str()}] $ {' '.join(cmd)}\n")
        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="ignore",
                bufsize=1,
                env=env,
                cwd=str(cwd) if cwd else None,
            )
            out_q: "queue.Queue[Optional[str]]" = queue.Queue()
            threading.Thread(target=_reader_thread, args=(proc.stdout, out_q), daemon=True).start()
            start_ts = time.monotonic()
            done = False
            while not done:
                if STOP_EVENT.is_set():
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                    append_text(self.log_path, "[INTERRUPTED]\n")
                    return 130
                if time.monotonic() - start_ts > timeout:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                    append_text(self.log_path, f"[TIMEOUT={timeout}s]\n")
                    return 124
                try:
                    item = out_q.get(timeout=0.1)
                    if item is None:
                        done = True
                    else:
                        append_text(self.log_path, item)
                        if self.cfg.verbose_install:
                            with PRINT_LOCK:
                                print(item, end="", flush=True)
                except queue.Empty:
                    pass
            return proc.wait()
        except Exception as exc:
            append_text(self.log_path, f"[EXCEPTION] {exc}\n")
            return 1

    @staticmethod
    def _dpkg_installed(pkg: str) -> bool:
        try:
            res = subprocess.run(
                ["dpkg-query", "-W", "-f=${Status}", pkg],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=10,
            )
            return res.returncode == 0 and "install ok installed" in (res.stdout or "")
        except Exception:
            return False

    def _download(self, url: str, dest: Path, timeout: int = 120) -> bool:
        dest.parent.mkdir(parents=True, exist_ok=True)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "reconbot/2026"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                with dest.open("wb") as fh:
                    shutil.copyfileobj(resp, fh)
            if dest.exists() and dest.stat().st_size > 0:
                return True
        except Exception as exc:
            append_text(self.log_path, f"[DOWNLOAD ERR urllib] {url}: {exc}\n")
        if command_exists("curl"):
            rc = self._exec(["curl", "-fsSL", "--max-time", str(timeout), "-o", str(dest), url], timeout=timeout + 15)
            if rc == 0 and dest.exists() and dest.stat().st_size > 0:
                return True
        return False

    def sync_system_clock(self) -> None:
        if not self.is_linux:
            return
        http_date = ""
        for url in ("http://deb.debian.org", "http://google.com"):
            try:
                req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "reconbot/2026"})
                with urllib.request.urlopen(req, timeout=10) as resp:
                    http_date = resp.headers.get("Date", "")
                    if http_date:
                        break
            except Exception:
                continue
        if not http_date:
            return
        try:
            remote_dt = email.utils.parsedate_to_datetime(http_date)
            if remote_dt.tzinfo is None:
                remote_dt = remote_dt.replace(tzinfo=timezone.utc)
            local_dt = datetime.now(timezone.utc)
            drift_sec = abs((remote_dt - local_dt).total_seconds())
            if drift_sec > 120:
                self.logger.log(f"[DEPS] Desvio de relogio detectado ({int(drift_sec // 60)} min). Sincronizando...")
                if (hasattr(os, "geteuid") and os.geteuid() == 0) or self.sudo:
                    self._exec(self.sudo + ["date", "-u", "-s", http_date], timeout=15)
                    if command_exists("timedatectl"):
                        self._exec(self.sudo + ["timedatectl", "set-ntp", "true"], timeout=15)
                    self.logger.log(f"[DEPS] Relogio sincronizado para: {now_str()}")
        except Exception as exc:
            append_text(self.log_path, f"[CLOCK SYNC ERR] {exc}\n")

    @staticmethod
    def _has_libpcap_runtime() -> bool:
        if command_exists("ldconfig"):
            try:
                res = subprocess.run(["ldconfig", "-p"], capture_output=True, text=True, timeout=10)
                if res.returncode == 0 and "libpcap.so" in (res.stdout or ""):
                    return True
            except Exception:
                pass
        for root in (Path("/usr/lib"), Path("/lib")):
            if root.is_dir():
                for _ in root.rglob("libpcap.so*"):
                    return True
        return False

    def _resolve_github_latest_tag(self, repo: str) -> str:
        """Resolve latest GitHub release tag via 302 redirect (zero api.github.com rate limit)."""
        url = f"https://github.com/{repo}/releases/latest"
        final_url = ""
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "reconbot/2026"})
            with urllib.request.urlopen(req, timeout=20) as resp:
                final_url = resp.geturl()
        except Exception:
            if command_exists("curl"):
                res = subprocess.run(
                    ["curl", "-fsSLI", "-o", os.devnull, "-w", "%{url_effective}", "--max-time", "20", url],
                    capture_output=True, text=True,
                )
                if res.returncode == 0:
                    final_url = (res.stdout or "").strip()
        if "/releases/tag/" in final_url:
            return final_url.rsplit("/releases/tag/", 1)[-1].strip("/")
        return ""

    def _extract_and_install_archive(self, archive: Path, bin_name: str) -> bool:
        extract_dir = archive.parent / "extracted"
        extract_dir.mkdir(parents=True, exist_ok=True)
        try:
            if archive.name.lower().endswith(".zip"):
                with zipfile.ZipFile(archive, "r") as zf:
                    zf.extractall(extract_dir)
            else:
                with tarfile.open(archive, "r:*") as tf:
                    tf.extractall(extract_dir)
        except Exception as exc:
            append_text(self.log_path, f"[EXTRACT ERR] {archive.name}: {exc}\n")
            return False
        found_bin = next((p for p in extract_dir.rglob(bin_name) if p.is_file()), None)
        if not found_bin:
            return False
        return self._exec(self.bin_sudo + ["install", "-m", "755", str(found_bin), str(self.bin_dir / bin_name)], timeout=30) == 0

    def _install_github_release(self, repo: str, bin_name: str) -> bool:
        """Download and install a prebuilt Linux binary directly from GitHub Releases."""
        if not self.is_linux:
            return False
        mach = platform.machine().lower()
        is_arm = mach in ("aarch64", "arm64")
        arch = "arm64" if is_arm else "amd64"
        arch_tokens = ("arm64", "aarch64") if is_arm else ("amd64", "x64", "x86_64")

        # Passo A: URL direta via redirect /releases/latest (sem limite de 60 req/h da api.github.com)
        direct_urls: list[str] = []
        if repo.lower() == "findomain/findomain":
            z = "findomain-aarch64.zip" if is_arm else "findomain-linux.zip"
            direct_urls.append(f"https://github.com/Findomain/Findomain/releases/latest/download/{z}")
        else:
            tag = self._resolve_github_latest_tag(repo)
            if tag:
                ver = tag.lstrip("v")
                if repo.startswith("projectdiscovery/"):
                    direct_urls.append(f"https://github.com/{repo}/releases/download/{tag}/{bin_name}_{ver}_linux_{arch}.zip")
                elif repo == "gitleaks/gitleaks":
                    gl_arch = "arm64" if is_arm else "x64"
                    direct_urls.append(f"https://github.com/{repo}/releases/download/{tag}/gitleaks_{ver}_linux_{gl_arch}.tar.gz")
                elif repo in ("lc/gau", "ffuf/ffuf"):
                    direct_urls.append(f"https://github.com/{repo}/releases/download/{tag}/{bin_name}_{ver}_linux_{arch}.tar.gz")

        for durl in direct_urls:
            with tempfile.TemporaryDirectory() as tmp:
                archive = Path(tmp) / durl.rsplit("/", 1)[-1]
                if self._download(durl, archive, timeout=180) and self._extract_and_install_archive(archive, bin_name):
                    return True

        # Passo B: fallback via api.github.com caso o padrao de nome do release mude
        api_url = f"https://api.github.com/repos/{repo}/releases/latest"
        headers = {"User-Agent": "reconbot/2026", "Accept": "application/vnd.github+json"}
        gh_tok = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        if gh_tok:
            headers["Authorization"] = f"Bearer {gh_tok}"

        raw_json = ""
        try:
            req = urllib.request.Request(api_url, headers=headers)
            with urllib.request.urlopen(req, timeout=25) as resp:
                raw_json = resp.read().decode("utf-8", errors="ignore")
        except Exception as exc:
            append_text(self.log_path, f"[GH API urllib ERR] {repo}: {exc}\n")
            if command_exists("curl"):
                curl_cmd = ["curl", "-fsSL", "--max-time", "20", "-H", "Accept: application/vnd.github+json"]
                if gh_tok:
                    curl_cmd.extend(["-H", f"Authorization: Bearer {gh_tok}"])
                curl_cmd.append(api_url)
                res = subprocess.run(curl_cmd, capture_output=True, text=True)
                if res.returncode == 0:
                    raw_json = res.stdout or ""
        if not raw_json:
            return False

        try:
            data = json.loads(raw_json)
        except json.JSONDecodeError:
            return False

        asset_url = ""
        asset_name = ""
        for asset in data.get("assets") or []:
            name = str(asset.get("name") or "")
            low = name.lower()
            if "linux" not in low:
                continue
            if not any(tok in low for tok in arch_tokens):
                continue
            if not low.endswith((".zip", ".tar.gz", ".tgz")):
                continue
            if any(bad in low for bad in (".sha256", ".sig", ".asc", "checksum", ".deb", ".rpm")):
                continue
            asset_url = str(asset.get("browser_download_url") or "")
            asset_name = name
            if "musl" not in low:
                break
        if not asset_url:
            return False

        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / asset_name
            if not self._download(asset_url, archive, timeout=180):
                return False
            return self._extract_and_install_archive(archive, bin_name)

    def install_sys_packages(self) -> None:
        if not self.is_linux:
            self.logger.log("[DEPS] Sistema nao-Linux detectado; pulando pacotes apt/dnf/pacman.")
            return
        self.logger.log("[DEPS] Verificando dependencias base enxutas do sistema...")
        if command_exists("apt-get"):
            env_apt = {
                "DEBIAN_FRONTEND": "noninteractive",
                "NEEDRESTART_MODE": "a",
                "APT_LISTCHANGES_FRONTEND": "none",
            }
            dpkg_opts = [
                "-o", "Dpkg::Options::=--force-confdef",
                "-o", "Dpkg::Options::=--force-confold",
            ]
            # Somente o minimo real necessario para o Core (sem jq, sem chromium, sem build-essential/lib*-dev)
            base_pkgs = [
                "git", "curl", "unzip", "tar", "ca-certificates",
                "gcc", "python3", "python3-venv", "pipx",
            ]
            if self.cfg.install_extras:
                base_pkgs.extend([
                    "jq", "wget", "gzip", "build-essential", "g++", "make", "pkg-config",
                    "libpcap-dev", "libssl-dev", "libffi-dev", "libxml2-dev", "libxslt1-dev",
                    "python3-dev", "python3-pip", "prips", "nmap",
                ])
                if not command_exists("massdns") and not self._dpkg_installed("massdns"):
                    base_pkgs.append("massdns")

            missing_pkgs = [p for p in base_pkgs if not self._dpkg_installed(p)]
            need_libpcap_rt = not self._has_libpcap_runtime()
            need_chrome = self.cfg.install_extras and not any(
                command_exists(c) for c in ("chromium", "chromium-browser", "google-chrome")
            )

            if missing_pkgs or need_libpcap_rt or need_chrome:
                self.logger.log("[DEPS] Atualizando indice apt-get...")
                self._exec(self.sudo + ["apt-get", "update", "-qq"], timeout=180, env_extra=env_apt)
            if missing_pkgs:
                self.logger.log(f"[DEPS] Instalando pacotes apt ausentes ({len(missing_pkgs)}): {' '.join(missing_pkgs)}")
                self._exec(
                    self.sudo + ["apt-get", "install", "-y", "-qq", *dpkg_opts, *missing_pkgs],
                    timeout=300,
                    env_extra=env_apt,
                )
            else:
                self.logger.log("[DEPS] Dependencias base apt ja estao presentes (nenhum pacote instalado).")
            if need_libpcap_rt:
                self.logger.log("[DEPS] Instalando libpcap runtime (exigida pelo naabu)...")
                if self._exec(self.sudo + ["apt-get", "install", "-y", "-qq", *dpkg_opts, "libpcap0.8t64"], timeout=180, env_extra=env_apt) != 0:
                    self._exec(self.sudo + ["apt-get", "install", "-y", "-qq", *dpkg_opts, "libpcap0.8"], timeout=180, env_extra=env_apt)
            if need_chrome:
                self.logger.log("[DEPS] Instalando chromium para screenshots (--install-extras)...")
                if self._exec(self.sudo + ["apt-get", "install", "-y", "-qq", *dpkg_opts, "chromium"], timeout=300, env_extra=env_apt) != 0:
                    self._exec(self.sudo + ["apt-get", "install", "-y", "-qq", *dpkg_opts, "chromium-browser"], timeout=300, env_extra=env_apt)
        elif command_exists("dnf"):
            pkgs = ["git", "curl", "jq", "unzip", "tar", "gcc", "python3", "pipx"]
            if self.cfg.install_extras:
                pkgs.extend(["wget", "make", "pkgconfig", "libpcap-devel", "nmap", "chromium"])
            self._exec(self.sudo + ["dnf", "install", "-y", "-q", *pkgs])
        elif command_exists("pacman"):
            pkgs = ["git", "curl", "jq", "unzip", "tar", "gcc", "python", "python-pipx"]
            if self.cfg.install_extras:
                pkgs.extend(["wget", "base-devel", "libpcap", "nmap", "chromium"])
            self._exec(self.sudo + ["pacman", "-Sy", "--noconfirm", "--needed", *pkgs])

        if self.cfg.install_extras and not command_exists("massdns") and command_exists("git") and command_exists("make") and command_exists("gcc"):
            self.logger.log("[DEPS] Compilando massdns (--install-extras)...")
            with tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp) / "massdns"
                if (
                    self._exec(["git", "clone", "--depth", "1", "https://github.com/blechschmidt/massdns.git", str(repo)]) == 0
                    and self._exec(["make", "-C", str(repo)]) == 0
                    and (repo / "bin" / "massdns").exists()
                ):
                    self._exec(self.bin_sudo + ["install", "-m", "755", str(repo / "bin" / "massdns"), str(self.bin_dir / "massdns")])

    def ensure_go_toolchain(self) -> None:
        need_go = True
        go_bin = find_go_binary()
        if go_bin:
            res = subprocess.run([go_bin, "version"], capture_output=True, text=True)
            ver_line = (res.stdout or "").strip()
            m = re.search(r"go1\.(\d+)", ver_line)
            if m and int(m.group(1)) >= 22:
                self.logger.log(f"[DEPS] Go OK: {go_bin} ({ver_line})")
                need_go = False
        if not need_go or not self.is_linux:
            return
        mach = platform.machine().lower()
        arch = "amd64" if mach in ("x86_64", "amd64") else ("arm64" if mach in ("aarch64", "arm64") else "")
        if not arch:
            self.logger.log(f"[AVISO] Arquitetura {mach} nao suportada para auto-instalacao do Go.")
            return
        go_ver = ""
        try:
            with urllib.request.urlopen("https://go.dev/VERSION?m=text", timeout=30) as resp:
                go_ver = resp.read().decode("utf-8", errors="ignore").splitlines()[0].strip()
        except Exception as exc:
            self.logger.log(f"[AVISO] Falha ao consultar go.dev via urllib ({exc}); tentando curl...")
            if command_exists("curl"):
                res = subprocess.run(["curl", "-fsSL", "--max-time", "20", "https://go.dev/VERSION?m=text"], capture_output=True, text=True)
                if res.returncode == 0 and res.stdout:
                    go_ver = res.stdout.splitlines()[0].strip()

        if go_ver:
            self.logger.log(f"[DEPS] Instalando Go ({go_ver} linux-{arch})...")
            with tempfile.TemporaryDirectory() as tmp:
                tgz = Path(tmp) / "go.tar.gz"
                staging = Path(tmp) / "staging"
                staging.mkdir(parents=True, exist_ok=True)
                if self._download(f"https://go.dev/dl/{go_ver}.linux-{arch}.tar.gz", tgz, timeout=300):
                    try:
                        with tarfile.open(tgz, "r:gz") as tf:
                            tf.extractall(staging)
                    except Exception as exc:
                        self.logger.log(f"[AVISO] Falha ao extrair tarball do Go: {exc}")
                    if (staging / "go" / "bin" / "go").is_file():
                        if self.bin_dir == Path("/usr/local/bin"):
                            self._exec(self.bin_sudo + ["rm", "-rf", "/usr/local/go"])
                            self._exec(self.bin_sudo + ["mv", str(staging / "go"), "/usr/local/go"])
                            self._exec(self.bin_sudo + ["ln", "-sf", "/usr/local/go/bin/go", "/usr/local/bin/go"])
                            self._exec(self.bin_sudo + ["ln", "-sf", "/usr/local/go/bin/gofmt", "/usr/local/bin/gofmt"])
                            profile_sh = Path("/etc/profile.d/reconbot-path.sh")
                            try:
                                if hasattr(os, "geteuid") and os.geteuid() == 0:
                                    profile_sh.write_text(
                                        'export PATH="/usr/local/go/bin:$HOME/.pdtm/go/bin:$HOME/go/bin:$HOME/.local/bin:$PATH"\n',
                                        encoding="utf-8",
                                    )
                            except OSError:
                                pass
                        else:
                            local_go = Path.home() / ".local" / "go"
                            shutil.rmtree(local_go, ignore_errors=True)
                            shutil.move(str(staging / "go"), str(local_go))
                else:
                    self.logger.log("[AVISO] Falha ao baixar tarball do Go.")

        if not find_go_binary():
            if command_exists("apt-get"):
                self.logger.log("[DEPS] Tentando fallback golang-go via apt-get...")
                env_apt = {"DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_MODE": "a"}
                self._exec(self.sudo + ["apt-get", "install", "-y", "-qq", "golang-go"], timeout=300, env_extra=env_apt)
            elif command_exists("dnf"):
                self._exec(self.sudo + ["dnf", "install", "-y", "-q", "golang"], timeout=300)
            elif command_exists("pacman"):
                self._exec(self.sudo + ["pacman", "-Sy", "--noconfirm", "--needed", "go"], timeout=300)
        enrich_path()
        go_now = find_go_binary()
        if go_now:
            res = subprocess.run([go_now, "version"], capture_output=True, text=True)
            self.logger.log(f"[DEPS] Go pronto: {go_now} ({(res.stdout or '').strip()})")

    def ensure_pipx_runtime(self) -> None:
        if not command_exists("pipx"):
            self.logger.log("[DEPS] Instalando pipx...")
            if self._exec([sys.executable, "-m", "pip", "install", "--user", "--break-system-packages", "pipx"]) != 0:
                self._exec([sys.executable, "-m", "pip", "install", "--user", "pipx"])
            enrich_path()
        if command_exists("pipx"):
            self._exec(["pipx", "ensurepath"])
            enrich_path()

    def verify_prerequisites(self) -> None:
        go_bin = find_go_binary()
        ca_ok = Path("/etc/ssl/certs").is_dir() if self.is_linux else True
        checks: list[tuple[str, bool]] = [
            ("git", command_exists("git")),
            ("curl", command_exists("curl")),
            ("tar", command_exists("tar")),
            ("unzip", command_exists("unzip")),
            ("ca-certs", ca_ok),
            ("gcc", command_exists("gcc")),
            ("libpcap", self._has_libpcap_runtime() if self.is_linux else True),
            ("python3", command_exists("python3") or bool(sys.executable)),
            ("pipx", command_exists("pipx")),
            ("go", bool(go_bin)),
        ]
        if self.cfg.install_extras:
            chrome_ok = any(command_exists(c) for c in ("chromium", "chromium-browser", "google-chrome"))
            checks.extend([
                ("make", command_exists("make")),
                ("pkg-config", command_exists("pkg-config")),
                ("massdns", command_exists("massdns")),
                ("chromium", chrome_ok),
            ])
        ok_names = [n for n, ok in checks if ok]
        miss_names = [n for n, ok in checks if not ok]
        self.logger.log(f"[PREFLIGHT DEPS] {len(ok_names)}/{len(checks)} dependencias base OK: {', '.join(ok_names)}")
        if miss_names:
            self.logger.log(f"[PREFLIGHT DEPS] [AVISO] Dependencias ausentes ({len(miss_names)}): {', '.join(miss_names)}")

    def ensure_go_tool(self, bin_name: str, module: str, cgo: Optional[str] = None) -> None:
        if STOP_EVENT.is_set():
            return
        if command_exists(bin_name) and not self.cfg.update_tools:
            return
        go_bin = find_go_binary()
        if not go_bin:
            self.logger.log(f"[AVISO] Go indisponivel; pulando {bin_name}.")
            return
        self.logger.log(f"[DEPS] Instalando/atualizando (go): {bin_name}")
        extra: dict[str, str] = {}
        if cgo is not None:
            extra["CGO_ENABLED"] = cgo
        tried_cn = False
        if self.use_direct_goproxy:
            extra["GOPROXY"] = "https://goproxy.cn,direct"
            extra["GOSUMDB"] = "sum.golang.google.cn"
            tried_cn = True
        rc = self._exec([go_bin, "install", "-v", module], timeout=600, env_extra=extra or None)
        if rc != 0 and not tried_cn and not STOP_EVENT.is_set():
            # Fallback 1: proxy Go CN (https://goproxy.cn,direct) — rapido e contorna 403 no proxy.golang.org
            self.use_direct_goproxy = True
            self.logger.log(f"[DEPS] Retry com GOPROXY=https://goproxy.cn,direct: {bin_name}")
            cn_env = dict(extra)
            cn_env["GOPROXY"] = "https://goproxy.cn,direct"
            cn_env["GOSUMDB"] = "sum.golang.google.cn"
            rc = self._exec([go_bin, "install", "-v", module], timeout=600, env_extra=cn_env)
        if rc != 0 and not STOP_EVENT.is_set():
            # Fallback 2: direto do GitHub sem sumdb
            self.use_direct_goproxy = True
            self.logger.log(f"[DEPS] Retry com GOPROXY=direct GOSUMDB=off: {bin_name}")
            direct_env = dict(extra)
            direct_env["GOPROXY"] = "direct"
            direct_env["GOSUMDB"] = "off"
            rc = self._exec([go_bin, "install", "-v", module], timeout=600, env_extra=direct_env)
        if rc == 0:
            self.logger.log(f"[DEPS] [OK] {bin_name}")
        else:
            self.logger.log(f"[AVISO] Falha ao instalar/atualizar {bin_name} (rc={rc}, ver {self.log_path}).")

    def ensure_pd_tools(self) -> None:
        pd_target = dict(self.PD_CORE)
        if self.cfg.install_extras:
            pd_target.update(self.PD_EXTRAS)
        for tool_name, mod in pd_target.items():
            if STOP_EVENT.is_set():
                return
            installed = bool(find_pd_httpx()) if tool_name == "httpx" else command_exists(tool_name)
            if installed and not self.cfg.update_tools:
                continue
            repo_name = "chaos-client" if tool_name == "chaos" else tool_name
            self.logger.log(f"[DEPS] Instalando/atualizando (GitHub release): {tool_name}")
            if self._install_github_release(f"projectdiscovery/{repo_name}", tool_name):
                self.logger.log(f"[DEPS] [OK] {tool_name}")
                continue
            # Fallback para go install (instala libpcap-dev sob demanda apenas se naabu precisar compilar)
            if tool_name == "naabu" and self.is_linux and command_exists("apt-get") and not self._dpkg_installed("libpcap-dev"):
                env_apt = {"DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_MODE": "a"}
                self._exec(self.sudo + ["apt-get", "install", "-y", "-qq", "libpcap-dev", "pkg-config"], timeout=180, env_extra=env_apt)
            self.ensure_go_tool(tool_name, mod)
        enrich_path()
        if command_exists("nuclei"):
            self.logger.log("[DEPS] Atualizando templates do Nuclei...")
            self._exec(["nuclei", "-ut", "-silent"], timeout=600)

    def ensure_binary_tools(self) -> None:
        if not self.is_linux:
            return

        # Binarios pre-compilados oficiais do GitHub (segundos, sem proxy.golang.org nem compilacao)
        gh_binaries: list[tuple[str, str, Optional[str]]] = [
            ("gitleaks/gitleaks", "gitleaks", "github.com/zricethezav/gitleaks/v8@latest"),
            ("lc/gau", "gau", "github.com/lc/gau/v2/cmd/gau@latest"),
            ("ffuf/ffuf", "ffuf", "github.com/ffuf/ffuf/v2@latest"),
        ]
        if self.cfg.install_extras:
            gh_binaries.append(("Findomain/Findomain", "findomain", None))

        for repo, bin_name, go_fallback in gh_binaries:
            if STOP_EVENT.is_set():
                return
            if command_exists(bin_name) and not self.cfg.update_tools:
                continue
            self.logger.log(f"[DEPS] Instalando/atualizando (GitHub release): {bin_name}")
            if self._install_github_release(repo, bin_name):
                self.logger.log(f"[DEPS] [OK] {bin_name}")
            elif go_fallback and not command_exists(bin_name):
                self.ensure_go_tool(bin_name, go_fallback)

        # TruffleHog (script oficial trufflesecurity)
        if not command_exists("trufflehog") or self.cfg.update_tools:
            self.logger.log("[DEPS] Instalando/atualizando TruffleHog...")
            with tempfile.TemporaryDirectory() as tmp:
                sh_script = Path(tmp) / "install_th.sh"
                if self._download(
                    "https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh",
                    sh_script,
                ):
                    self._exec(self.bin_sudo + ["sh", str(sh_script), "-b", str(self.bin_dir)], timeout=300)

        # Kingfisher (script oficial mongodb/kingfisher)
        if not command_exists("kingfisher") or self.cfg.update_tools:
            self.logger.log("[DEPS] Instalando/atualizando Kingfisher (MongoDB)...")
            with tempfile.TemporaryDirectory() as tmp:
                kf_script = Path(tmp) / "install_kf.sh"
                if self._download(
                    "https://raw.githubusercontent.com/mongodb/kingfisher/main/scripts/install-kingfisher.sh",
                    kf_script,
                ):
                    self._exec(self.bin_sudo + ["bash", str(kf_script), str(self.bin_dir)], timeout=300)
                    nested = self.bin_dir / "bin" / "kingfisher"
                    target = self.bin_dir / "kingfisher"
                    if nested.exists() and not target.exists():
                        self._exec(self.bin_sudo + ["mv", "-f", str(nested), str(target)])

        # Amass: preserva se ja instalado; instala via apt ou go se ausente
        if not command_exists("amass"):
            if command_exists("apt-get"):
                self.logger.log("[DEPS] Instalando amass via apt-get...")
                env_apt = {"DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_MODE": "a"}
                self._exec(self.sudo + ["apt-get", "install", "-y", "-qq", "amass"], timeout=300, env_extra=env_apt)
            if not command_exists("amass"):
                self.ensure_go_tool("amass", "github.com/owasp-amass/amass/v5/cmd/amass@main", "0")

    def ensure_pipx_tools(self) -> None:
        if not command_exists("pipx"):
            self.logger.log("[AVISO] pipx indisponivel; pulando instalacao de ferramentas Python CLI.")
            return
        targets = list(self.PIPX_CORE)
        if self.cfg.install_extras:
            targets.extend(self.PIPX_EXTRAS)
        for bin_name, spec, pkg_name in targets:
            if command_exists(bin_name) and not self.cfg.update_tools:
                continue
            if not command_exists(bin_name):
                self.logger.log(f"[DEPS] Instalando (pipx): {bin_name}")
                if self._exec(["pipx", "install", spec], timeout=600) != 0:
                    self._exec(["pipx", "install", "--force", spec], timeout=600)
            else:
                self.logger.log(f"[DEPS] Atualizando (pipx): {bin_name}")
                if spec.startswith("git+"):
                    self._exec(["pipx", "install", "--force", spec], timeout=600)
                else:
                    if self._exec(["pipx", "upgrade", pkg_name], timeout=600) != 0:
                        self._exec(["pipx", "install", "--force", spec], timeout=600)

    def _sync_git_repo(self, url: str, dest: Path) -> None:
        if not command_exists("git"):
            return
        git_env = {"GIT_TERMINAL_PROMPT": "0"}
        if not (dest / ".git").exists():
            self.logger.log(f"[DEPS] Clonando {dest.name}...")
            self._exec(["git", "clone", "--depth", "1", url, str(dest)], timeout=300, env_extra=git_env)
        elif self.cfg.update_tools:
            self._exec(["git", "-C", str(dest), "pull", "--ff-only"], timeout=180, env_extra=git_env)

    def _ensure_repo_venv(self, repo_dir: Path) -> None:
        req = repo_dir / "requirements.txt"
        if not req.exists():
            return
        venv_dir = repo_dir / ".venv"
        py_bin = venv_dir / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        marker = venv_dir / ".deps_installed"
        if not py_bin.exists():
            self._exec([sys.executable, "-m", "venv", str(venv_dir)], timeout=180)
        if py_bin.exists() and (self.cfg.update_tools or not marker.exists()):
            self._exec([str(py_bin), "-m", "pip", "install", "-q", "--upgrade", "pip"], timeout=180)
            if self._exec([str(py_bin), "-m", "pip", "install", "-q", "-r", str(req)], timeout=300) == 0:
                marker.write_text(now_str() + "\n", encoding="utf-8")

    def ensure_helpers_and_wordlists(self) -> None:
        # Core: SecretFinder (m4ll0k/SecretFinder + venv isolado)
        self._sync_git_repo("https://github.com/m4ll0k/SecretFinder.git", SCRIPT_DIR / "SecretFinder")
        self._ensure_repo_venv(SCRIPT_DIR / "SecretFinder")

        if not self.cfg.install_extras:
            return

        # Extras (--install-extras)
        self._sync_git_repo("https://github.com/IvanGlinkin/Fast-Google-Dorks-Scan.git", SCRIPT_DIR / "Fast-Google-Dorks-Scan")
        fgds = SCRIPT_DIR / "Fast-Google-Dorks-Scan" / "FGDS.sh"
        if fgds.exists() and self.is_linux:
            try:
                fgds.chmod(0o755)
            except OSError:
                pass

        gf_repo = SCRIPT_DIR / "Gf-Patterns"
        self._sync_git_repo("https://github.com/1ndianl33t/Gf-Patterns.git", gf_repo)
        if gf_repo.is_dir():
            gf_home = Path.home() / ".gf"
            gf_home.mkdir(parents=True, exist_ok=True)
            for jf in gf_repo.glob("*.json"):
                shutil.copy2(jf, gf_home / jf.name)

        puredns_cfg = Path.home() / ".config" / "puredns"
        puredns_cfg.mkdir(parents=True, exist_ok=True)
        for fname in ("resolvers.txt", "resolvers-trusted.txt"):
            dest = puredns_cfg / fname
            if not dest.exists() or dest.stat().st_size == 0 or self.cfg.update_tools:
                if self._download(f"https://raw.githubusercontent.com/trickest/resolvers/main/{fname}", dest):
                    if fname == "resolvers.txt":
                        shutil.copy2(dest, SCRIPT_DIR / "resolvers.txt")

    def print_inventory(self) -> None:
        bins = list(self.CORE_INVENTORY_BINS)
        if self.cfg.install_extras:
            bins.extend(self.EXTRA_INVENTORY_BINS)
        present = [b for b in bins if (bool(find_pd_httpx()) if b == "httpx" else command_exists(b))]
        missing = [b for b in bins if not (bool(find_pd_httpx()) if b == "httpx" else command_exists(b))]
        sf_ok = (SCRIPT_DIR / "SecretFinder" / "SecretFinder.py").is_file() or command_exists("SecretFinder")
        mode_lbl = "core+extras" if self.cfg.install_extras else "core enxuto"
        self.logger.log(f"[DEPS] Inventario ({mode_lbl}): {len(present)}/{len(bins)} binarios OK | SecretFinder={'OK' if sf_ok else 'AUSENTE'}")
        if missing:
            self.logger.log(f"[AVISO] Ausentes ({len(missing)}): {', '.join(missing)} (ver {self.log_path})")

    def run_all(self) -> None:
        mode_lbl = "CORE + EXTRAS" if self.cfg.install_extras else "CORE ENXUTO"
        self.logger.banner(f"FASE 1/2 — DEPENDENCIAS BASE ({mode_lbl}: Clock, SO, Go, pipx)")
        enrich_path()
        self.sync_system_clock()
        self.install_sys_packages()
        self.ensure_go_toolchain()
        self.ensure_pipx_runtime()
        self.verify_prerequisites()

        self.logger.banner(f"FASE 2/2 — FERRAMENTAS ({mode_lbl} | update={self.cfg.update_tools})")
        self.ensure_pd_tools()
        self.ensure_binary_tools()
        go_targets = list(self.GO_CORE)
        if self.cfg.install_extras:
            go_targets.extend(self.GO_EXTRAS)
        go_workers = min(3, max(1, self.cfg.jobs))
        with concurrent.futures.ThreadPoolExecutor(max_workers=go_workers) as pool:
            futs = [pool.submit(self.ensure_go_tool, bin_name, mod, cgo) for bin_name, mod, cgo in go_targets]
            for fut in concurrent.futures.as_completed(futs):
                try:
                    fut.result()
                except Exception as exc:
                    self.logger.log(f"[AVISO] Erro em go install paralelo: {exc}")
        self.ensure_pipx_tools()
        self.ensure_helpers_and_wordlists()
        enrich_path()
        self.print_inventory()


# ============================================================
# WORDLISTS E AUXILIARES LOCAIS
# ============================================================


def detect_seclists(override: Optional[Path]) -> Optional[Path]:
    candidates = [
        override,
        SCRIPT_DIR / "tools" / "SecLists",
        Path("/opt/SecLists"),
        Path("/usr/share/seclists"),
        Path.home() / "SecLists",
    ]
    for c in candidates:
        if c and c.is_dir():
            return c
    return None


def resolve_wordlists(cfg: ReconConfig) -> dict[str, list[Path]]:
    sl = detect_seclists(cfg.seclists_dir)
    sources: dict[str, list[Path]] = {"dns": [], "api": [], "web": [], "files": []}
    local_api = SCRIPT_DIR / "httparchive_apiroutes_2023_05_28.txt"
    if local_api.is_file():
        sources["api"].append(local_api)
    if sl:
        candidates = {
            "dns": [
                sl / "Discovery/DNS/subdomains-top1million-5000.txt",
                sl / "Discovery/DNS/subdomains-top1million-20000.txt",
                sl / "Discovery/DNS/bitquark-subdomains-top100000.txt",
            ],
            "api": [
                sl / "Discovery/Web-Content/api/api-endpoints.txt",
                sl / "Discovery/Web-Content/api/objects.txt",
                sl / "Discovery/Web-Content/swagger.txt",
            ],
            "web": [
                sl / "Discovery/Web-Content/raft-small-directories.txt",
                sl / "Discovery/Web-Content/raft-medium-directories.txt",
                sl / "Discovery/Web-Content/trickest-robots-disallowed-wordlists/top-10000.txt",
            ],
            "files": [
                sl / "Discovery/Web-Content/raft-small-files.txt",
                sl / "Discovery/Web-Content/raft-medium-files.txt",
            ],
        }
        for cat, paths in candidates.items():
            for p in paths:
                if p.is_file():
                    sources[cat].append(p)
    dirb_common = Path("/usr/share/wordlists/dirb/common.txt")
    if dirb_common.is_file():
        sources["web"].append(dirb_common)
    return sources


def find_resolvers_file() -> Optional[Path]:
    for cand in (
        Path.home() / ".config" / "puredns" / "resolvers.txt",
        SCRIPT_DIR / "resolvers.txt",
    ):
        if cand.is_file() and cand.stat().st_size > 0:
            return cand
    return None


def find_repo_python(repo_name: str) -> str:
    py = SCRIPT_DIR / repo_name / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    return str(py) if py.exists() else sys.executable


# ============================================================
# HELPER DE EXECUCAO PARALELA
# ============================================================


def run_tasks_parallel(cfg: ReconConfig, tasks: list[Callable[[], None]]) -> None:
    if not tasks:
        return
    if not cfg.parallel or cfg.jobs <= 1 or len(tasks) == 1:
        for fn in tasks:
            if STOP_EVENT.is_set():
                break
            fn()
        return
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(cfg.jobs, len(tasks))) as pool:
        futures = [pool.submit(fn) for fn in tasks]
        for fut in concurrent.futures.as_completed(futures):
            try:
                fut.result()
            except Exception as exc:
                with PRINT_LOCK:
                    print(f"[{now_str()}] [TASK ERR] {exc}", flush=True)


def extract_json_strings(obj) -> list[str]:
    found: list[str] = []
    if isinstance(obj, str):
        found.append(obj)
    elif isinstance(obj, list):
        for item in obj:
            found.extend(extract_json_strings(item))
    elif isinstance(obj, dict):
        for val in obj.values():
            found.extend(extract_json_strings(val))
    return found


# ============================================================
# 01 — SUBDOMAIN & PASSIVE ASSET DISCOVERY
# ============================================================


def stage_01_subdomains(cfg: ReconConfig, ckpt: CheckpointManager, logger: Logger) -> None:
    stage = "01_subdomains"
    if not cfg.force and ckpt.is_stage_done(stage):
        logger.log(f"[SKIP] {stage} ja concluida")
        return
    logger.banner("01 — SUBDOMAIN & PASSIVE ASSET DISCOVERY")
    out_dir = cfg.dirs[stage]
    discovered: set[str] = {cfg.target}
    disc_lock = threading.Lock()

    def add_hosts(items: Iterable[str]) -> None:
        valid = {normalize_host(x) for x in items if cfg.valid_target_host(x)}
        if valid:
            with disc_lock:
                discovered.update(valid)

    def task_subfinder() -> None:
        sf_json = out_dir / "subfinder.jsonl"
        run_cmd(
            cfg, ckpt, logger, stage, "subfinder",
            ["subfinder", "-d", cfg.target, "-all", "-recursive", "-oJ", "-cs", "-silent", "-duc", "-o", str(sf_json)],
            timeout=3600,
        )
        hosts: set[str] = set()
        if sf_json.exists():
            for line in read_lines(sf_json):
                try:
                    data = json.loads(line)
                    for s in extract_json_strings(data):
                        if cfg.valid_target_host(s):
                            hosts.add(normalize_host(s))
                except json.JSONDecodeError:
                    if cfg.valid_target_host(line):
                        hosts.add(normalize_host(line))
        write_fresh_unique(hosts, out_dir / "subfinder.txt")
        add_hosts(hosts)

    def task_amass() -> None:
        if not command_exists("amass"):
            return
        if cfg.is_tool_skipped("amass", "amass"):
            logger.log("[SKIP] [01_subdomains/amass] pulado via --skip-tools")
            return
        amass_out = out_dir / "amass.txt"
        amass_raw = out_dir / "amass-raw.txt"
        help_txt = ""
        try:
            hp = subprocess.run(["amass", "enum", "-h"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=10)
            help_txt = hp.stdout or ""
        except Exception:
            pass
        cmd = ["amass", "enum", "-d", cfg.target]
        if cfg.profile == "deep" and "-active" in help_txt:
            cmd.append("-active")
        elif cfg.profile != "deep" and "-passive" in help_txt:
            cmd.append("-passive")
        if "-timeout" in help_txt:
            cmd.extend(["-timeout", "10"])
        if "-nocolor" in help_txt:
            cmd.append("-nocolor")
        use_o_flag = bool(re.search(r"(?:^|\s)-o(?:\s|,|$)", help_txt))
        if use_o_flag:
            cmd.extend(["-o", str(amass_raw)])
        _, out = run_cmd(
            cfg, ckpt, logger, stage, "amass", cmd,
            output_file=None,
            timeout=3600,
        )
        if STOP_EVENT.is_set():
            return

        dom_re = re.compile(r"(?<![a-z0-9-])(?:[a-z0-9_-]+\.)+" + re.escape(cfg.target) + r"(?![a-z0-9.-])", re.I)
        combined = out or ""
        if use_o_flag and amass_raw.exists():
            combined += "\n" + amass_raw.read_text(encoding="utf-8", errors="ignore")

        # Amass v5 grava resultados no banco OAM local e imprime apenas "Session Scope" no enum;
        # extrai subdominios reais via `amass subs` (v5) ou `amass db` (v4).
        subs_help = ""
        try:
            sp = subprocess.run(["amass", "subs", "-h"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=10)
            subs_help = sp.stdout or ""
        except Exception:
            pass
        if "-d" in subs_help and "unknown" not in subs_help.lower():
            subs_cmd = ["amass", "subs", "-d", cfg.target]
            if "-names" in subs_help:
                subs_cmd.append("-names")
            if "-nocolor" in subs_help:
                subs_cmd.append("-nocolor")
            _, subs_out = run_cmd(
                cfg, ckpt, logger, stage, "amass-subs", subs_cmd,
                timeout=600, accept_nonzero=True,
            )
            if subs_out:
                combined += "\n" + subs_out
            if not dom_re.findall(combined) and "-show" in subs_help:
                _, show_out = run_cmd(
                    cfg, ckpt, logger, stage, "amass-subs-show",
                    ["amass", "subs", "-d", cfg.target, "-show"],
                    timeout=600, accept_nonzero=True,
                )
                if show_out:
                    combined += "\n" + show_out
        elif not dom_re.findall(combined):
            db_help = ""
            try:
                dp = subprocess.run(["amass", "db", "-h"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=10)
                db_help = dp.stdout or ""
            except Exception:
                pass
            if "-d" in db_help and "-names" in db_help and "unknown" not in db_help.lower():
                _, db_out = run_cmd(
                    cfg, ckpt, logger, stage, "amass-db",
                    ["amass", "db", "-names", "-d", cfg.target],
                    timeout=600, accept_nonzero=True,
                )
                if db_out:
                    combined += "\n" + db_out

        amass_hosts = sorted({
            normalize_host(h)
            for h in dom_re.findall(combined)
            if cfg.valid_target_host(h)
        })
        write_fresh_unique(amass_hosts, amass_out)
        add_hosts(amass_hosts)
        if use_o_flag and amass_raw.exists():
            amass_raw.unlink(missing_ok=True)
        logger.log(f"[01_subdomains] Amass subdominios extraidos: {len(amass_hosts)}")

    def task_assetfinder() -> None:
        af_out = out_dir / "assetfinder.txt"
        _, out = run_cmd(
            cfg, ckpt, logger, stage, "assetfinder",
            ["assetfinder", "--subs-only", cfg.target],
            output_file=af_out, timeout=1800,
        )
        add_hosts(clean_lines(out) or read_lines(af_out))

    def task_findomain() -> None:
        fd_out = out_dir / "findomain.txt"
        run_cmd(
            cfg, ckpt, logger, stage, "findomain",
            ["findomain", "-t", cfg.target, "-q", "-u", str(fd_out)],
            timeout=1800,
        )
        add_hosts(read_lines(fd_out))

    def task_chaos() -> None:
        chaos_bin = "chaos" if command_exists("chaos") else ("chaos-client" if command_exists("chaos-client") else "")
        if not chaos_bin or not os.environ.get("PDCP_API_KEY"):
            return
        ch_out = out_dir / "chaos.txt"
        _, out = run_cmd(
            cfg, ckpt, logger, stage, "chaos",
            [chaos_bin, "-d", cfg.target, "-silent"],
            output_file=ch_out, timeout=1800,
        )
        add_hosts(clean_lines(out) or read_lines(ch_out))

    def task_asn() -> None:
        if not command_exists("asnmap"):
            return
        asn_out = out_dir / "asnmap.txt"
        run_cmd(cfg, ckpt, logger, stage, "asnmap", ["asnmap", "-d", cfg.target, "-silent", "-o", str(asn_out)], timeout=600)
        cidrs = sorted(set(re.findall(r"(?:\d{1,3}\.){3}\d{1,3}/\d+", asn_out.read_text(encoding="utf-8", errors="ignore") if asn_out.exists() else "")))
        write_fresh_unique(cidrs, out_dir / "asn-cidrs.txt")
        if cidrs and command_exists("prips") and command_exists("hakrevdns"):
            ips: set[str] = set()
            for cidr in cidrs:
                try:
                    p = subprocess.run(["prips", cidr], capture_output=True, text=True, timeout=60)
                    ips.update(clean_lines(p.stdout))
                    if len(ips) > 65536:
                        break
                except Exception:
                    pass
            if 0 < len(ips) <= 65536:
                ip_file = out_dir / "asn-ips.txt"
                write_fresh_unique(ips, ip_file)
                rev_out = out_dir / "asn-hakrevdns.txt"
                _, out = run_cmd(
                    cfg, ckpt, logger, stage, "hakrevdns",
                    ["hakrevdns", "-t", "50", "-U", "-d"],
                    output_file=rev_out, stdin_file=ip_file, timeout=1800,
                )
                add_hosts(clean_lines(out) or read_lines(rev_out))

    def task_helpers() -> None:
        st_py = SCRIPT_DIR / "securitytrails.py"
        if st_py.is_file():
            st_out = out_dir / "securitytrails.txt"
            _, out = run_cmd(cfg, ckpt, logger, stage, "securitytrails", [sys.executable, str(st_py), cfg.target], output_file=st_out, timeout=600)
            add_hosts(clean_lines(out) or read_lines(st_out))
        for fgds in (SCRIPT_DIR / "FGDS.sh", SCRIPT_DIR / "Fast-Google-Dorks-Scan" / "FGDS.sh"):
            if fgds.is_file() and command_exists("bash"):
                run_cmd(cfg, ckpt, logger, stage, "dorks", ["bash", str(fgds), cfg.target], output_file=out_dir / "dorks.txt", timeout=600)
                break

    run_tasks_parallel(
        cfg,
        [task_subfinder, task_amass, task_assetfinder, task_findomain, task_chaos, task_asn, task_helpers],
    )
    if STOP_EVENT.is_set():
        return

    all_subs_file = out_dir / "all-subdomains.txt"
    saved = save_unique(discovered, all_subs_file, diff_path=cfg.dirs["diffs"] / "new-subdomains.txt")
    logger.log(f"[01_subdomains] Candidatos consolidados: {len(saved)}")

    # Permutacoes inteligentes (alterx + puredns resolve): incorpora SOMENTE permutacoes resolvidas.
    if cfg.profile != "fast" and command_exists("alterx") and saved:
        perms_file = out_dir / "alterx-perms.txt"
        run_cmd(
            cfg, ckpt, logger, stage, "alterx",
            ["alterx", "-l", str(all_subs_file), "-en", "-limit", "50000", "-silent", "-o", str(perms_file)],
            timeout=1200,
        )
        if perms_file.exists() and perms_file.stat().st_size > 0:
            resolved_perms = out_dir / "permute-resolved.txt"
            if command_exists("puredns"):
                resolvers = find_resolvers_file()
                pd_cmd = ["puredns", "resolve", str(perms_file), "-w", str(resolved_perms), "-q"]
                if resolvers:
                    pd_cmd.extend(["-r", str(resolvers)])
                else:
                    pd_cmd.append("--trusted-only")
                run_cmd(cfg, ckpt, logger, stage, "puredns-permute", pd_cmd, timeout=3600)
            elif command_exists("dnsx"):
                run_cmd(
                    cfg, ckpt, logger, stage, "dnsx-permute",
                    ["dnsx", "-l", str(perms_file), "-silent", "-retry", "1", "-timeout", "4", "-t", "50", "-rl", str(cfg.rate_limit * 3), "-duc", "-o", str(resolved_perms)],
                    timeout=3600,
                )
            perm_hosts = [h for h in read_lines(resolved_perms) if cfg.valid_target_host(h)]
            if perm_hosts:
                saved = save_unique(perm_hosts, all_subs_file, diff_path=cfg.dirs["diffs"] / "new-subdomains.txt")
                logger.log(f"[01_subdomains] Permutacoes resolvidas: {len(perm_hosts)} | Total: {len(saved)}")

    ckpt.mark_stage(stage, "DONE")


# ============================================================
# 02 — DNS RESOLUTION (UNICA PASSADA JSON -> HOSTS RESOLVIDOS)
# ============================================================


def stage_02_dns(cfg: ReconConfig, ckpt: CheckpointManager, logger: Logger) -> None:
    stage = "02_dns"
    if not cfg.force and ckpt.is_stage_done(stage):
        logger.log(f"[SKIP] {stage} ja concluida")
        return
    logger.banner("02 — DNS RESOLUTION (SINGLE-PASS JSON)")
    out_dir = cfg.dirs[stage]
    subs_file = cfg.dirs["01_subdomains"] / "all-subdomains.txt"
    subdomains = cfg.filter_excluded(read_lines(subs_file))
    if not subdomains:
        logger.log("[02_dns] Nenhum subdominio disponivel.")
        ckpt.mark_stage(stage, "DONE")
        return

    candidates_file = out_dir / "candidates.txt"
    write_fresh_unique(subdomains, candidates_file)
    dns_jsonl = out_dir / "dnsx.jsonl"

    wildcard_ips = detect_dns_wildcard(cfg.target)
    if wildcard_ips:
        write_fresh_unique(wildcard_ips, out_dir / "wildcard-ips.txt")
        logger.log(f"[02_dns] Wildcard DNS detectado em *.{cfg.target}: {', '.join(sorted(wildcard_ips))}")

    run_cmd(
        cfg, ckpt, logger, stage, "dnsx",
        [
            "dnsx", "-l", str(candidates_file),
            "-all", "-a", "-aaaa", "-cname", "-ns", "-txt", "-mx", "-soa", "-srv", "-caa",
            "-resp", "-json", "-retry", "2", "-timeout", "5",
            "-t", "50", "-rl", str(cfg.rate_limit * 3), "-duc",
            "-o", str(dns_jsonl),
        ],
        timeout=3600,
    )
    if STOP_EVENT.is_set():
        return

    resolved_hosts: set[str] = set()
    cname_hosts: set[str] = set()
    ipv4s: set[str] = set()
    records_by_type: dict[str, set[str]] = {t: set() for t in ("a", "aaaa", "cname", "mx", "ns", "txt", "soa", "srv", "caa")}
    wildcard_filtered = 0

    if dns_jsonl.exists():
        for line in read_lines(dns_jsonl):
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            host = normalize_host(str(rec.get("host", "")))
            if wildcard_ips and host and host != cfg.target:
                host_ips: set[str] = set()
                for v in rec.get("a") or []:
                    host_ips.update(ip.lower() for ip in IPV4_RE.findall(str(v)))
                for v in rec.get("aaaa") or []:
                    addr = str(v).strip().lower()
                    if addr:
                        host_ips.add(addr)
                has_other_records = bool(rec.get("cname") or rec.get("mx") or rec.get("srv"))
                if host_ips and host_ips.issubset(wildcard_ips) and not has_other_records:
                    wildcard_filtered += 1
                    continue
            if host and cfg.valid_target_host(host):
                resolved_hosts.add(host)
            for typ in records_by_type:
                vals = rec.get(typ)
                if isinstance(vals, list):
                    for v in vals:
                        records_by_type[typ].add(f"{host} [{v}]")
                        if typ == "a":
                            for ip in IPV4_RE.findall(str(v)):
                                if not cfg.is_excluded(ip):
                                    ipv4s.add(ip)
                        elif typ == "cname" and host:
                            cname_hosts.add(host)

    if wildcard_filtered > 0:
        logger.log(f"[02_dns] Hosts wildcard descartados: {wildcard_filtered}")

    for typ, rows in records_by_type.items():
        if rows:
            write_fresh_unique(rows, out_dir / f"dnsx-{typ}.txt")

    resolved_file = out_dir / "resolved-hosts.txt"
    cname_file = out_dir / "cname-hosts.txt"
    save_unique(resolved_hosts, resolved_file, diff_path=cfg.dirs["diffs"] / "new-resolved.txt")
    save_unique(cname_hosts, cname_file)
    save_unique(ipv4s, cfg.dirs["03_ips"] / "ipv4.txt", diff_path=cfg.dirs["diffs"] / "new-ips.txt")

    logger.log(
        f"[02_dns] Resolvidos reais: {len(resolved_hosts)} | CNAMEs: {len(cname_hosts)} | IPv4: {len(ipv4s)}"
    )
    ckpt.mark_stage(stage, "DONE")


# ============================================================
# 03 — IP CONSOLIDATION, CDN FILTERING & CIDR AGGREGATION
# ============================================================


def stage_03_ips(cfg: ReconConfig, ckpt: CheckpointManager, logger: Logger) -> None:
    stage = "03_ips"
    if not cfg.force and ckpt.is_stage_done(stage):
        logger.log(f"[SKIP] {stage} ja concluida")
        return
    logger.banner("03 — IP CONSOLIDATION & CDN/PROXY FILTERING")
    out_dir = cfg.dirs[stage]
    ipv4_file = out_dir / "ipv4.txt"
    ips = cfg.filter_excluded(read_lines(ipv4_file))
    dns_jsonl = cfg.dirs["02_dns"] / "dnsx.jsonl"

    host_to_ips: dict[str, set[str]] = {}
    host_to_cnames: dict[str, set[str]] = {}
    ip_to_hosts: dict[str, set[str]] = {}
    if dns_jsonl.exists():
        for line in read_lines(dns_jsonl):
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            host = normalize_host(str(rec.get("host", "")))
            if not host or not cfg.valid_target_host(host) or cfg.is_excluded(host):
                continue
            for v in rec.get("a") or []:
                for ip in IPV4_RE.findall(str(v)):
                    if not cfg.is_excluded(ip):
                        host_to_ips.setdefault(host, set()).add(ip)
                        ip_to_hosts.setdefault(ip, set()).add(host)
            for v in rec.get("aaaa") or []:
                addr = str(v).strip().lower()
                if addr and is_raw_ip(addr) and not cfg.is_excluded(addr):
                    host_to_ips.setdefault(host, set()).add(addr)
            for v in rec.get("cname") or []:
                c = str(v).strip().lower().rstrip(".")
                if c:
                    host_to_cnames.setdefault(host, set()).add(c)

    if not ips and not host_to_ips and not host_to_cnames:
        logger.log("[03_ips] Nenhum IP disponivel.")
        ckpt.mark_stage(stage, "DONE")
        return

    write_fresh_unique(ips, out_dir / "all-ips.txt")
    non_cdn_file = out_dir / "non-cdn-ips.txt"
    cdn_jsonl = out_dir / "cdncheck.jsonl"

    # Camada 1: CIDRs oficiais embutidos (Cloudflare, Fastly, Imperva, Sucuri, DDoS-Guard, Azion, etc.)
    cdn_ip_map: dict[str, str] = {}
    for ip in ips:
        prov = detect_proxy_ip(ip)
        if prov:
            cdn_ip_map[ip] = prov

    # Camada 2: ProjectDiscovery cdncheck (Akamai, CloudFront, Azure Front Door, etc.)
    if ips and command_exists("cdncheck"):
        run_cmd(
            cfg, ckpt, logger, stage, "cdncheck",
            ["cdncheck", "-i", str(ipv4_file), "-j", "-nc", "-o", str(cdn_jsonl)],
            timeout=1200,
        )
        if cdn_jsonl.exists():
            for line in read_lines(cdn_jsonl):
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                ip = str(rec.get("input") or rec.get("ip") or "").strip()
                if not ip:
                    continue
                cdn_name = str(rec.get("cdn_name") or "").strip()
                waf_name = str(rec.get("waf_name") or "").strip()
                cloud_name = str(rec.get("cloud_name") or "").strip()
                item_name = str(rec.get("item") or "").strip()
                is_proxy = (
                    bool(rec.get("cdn"))
                    or bool(rec.get("waf"))
                    or is_proxy_provider_name(cdn_name)
                    or is_proxy_provider_name(waf_name)
                    or is_proxy_provider_name(cloud_name)
                    or is_proxy_provider_name(item_name)
                )
                if is_proxy:
                    prov = (cdn_name or waf_name or item_name or cloud_name or "cdn-waf").lower()
                    cdn_ip_map.setdefault(ip, prov)

    # Camada 3: CNAMEs de CDN/WAF/proxy detectados no dnsx.jsonl
    cdn_host_reasons: dict[str, str] = {}
    for host, cnames in host_to_cnames.items():
        for cname in sorted(cnames):
            prov = detect_proxy_cname(cname)
            if prov:
                cdn_host_reasons[host] = prov
                break

    for ip in ips:
        if ip in cdn_ip_map:
            continue
        linked_hosts = ip_to_hosts.get(ip)
        if linked_hosts and all(h in cdn_host_reasons for h in linked_hosts):
            sample_prov = cdn_host_reasons[next(iter(linked_hosts))]
            cdn_ip_map[ip] = f"cname:{sample_prov}"

    # Subtracao estrita de conjuntos (nunca cai de volta para IPs de CDN quando todos sao proxy)
    cdn_ip_rows = [f"{ip}\t{prov}" for ip, prov in sorted(cdn_ip_map.items())]
    write_fresh_unique(cdn_ip_rows, out_dir / "cdn-ips.tsv")
    if cfg.skip_cdn_services:
        non_cdn_ips = sorted(ip for ip in ips if ip not in cdn_ip_map)
    else:
        non_cdn_ips = sorted(ips)
    write_fresh_unique(non_cdn_ips, non_cdn_file)

    # Classifica hosts resolvidos entre origem direta e atras de CDN/proxy
    all_resolved = set(cfg.filter_excluded(read_lines(cfg.dirs["02_dns"] / "resolved-hosts.txt")))
    all_resolved.update(host_to_ips.keys())
    all_resolved.update(host_to_cnames.keys())
    cdn_host_rows: list[str] = []
    non_cdn_hosts: list[str] = []
    for host in sorted(all_resolved):
        h_ips = host_to_ips.get(host, set())
        cname_prov = cdn_host_reasons.get(host)
        ip_provs = {
            cdn_ip_map.get(ip) or detect_proxy_ip(ip)
            for ip in h_ips
            if ip in cdn_ip_map or detect_proxy_ip(ip) is not None
        }
        all_ips_cdn = bool(h_ips) and all((ip in cdn_ip_map or detect_proxy_ip(ip) is not None) for ip in h_ips)
        if cname_prov or all_ips_cdn:
            prov = cname_prov or ",".join(sorted(p for p in ip_provs if p)) or "cdn"
            cdn_host_rows.append(f"{host}\t{prov}\t{','.join(sorted(h_ips))}")
        else:
            non_cdn_hosts.append(host)

    write_fresh_unique(cdn_host_rows, out_dir / "cdn-hosts.tsv")
    write_fresh_unique(non_cdn_hosts, out_dir / "non-cdn-hosts.txt")

    if command_exists("mapcidr") and count_lines(non_cdn_file) > 0:
        run_cmd(
            cfg, ckpt, logger, stage, "mapcidr",
            ["mapcidr", "-cl", str(non_cdn_file), "-aggregate", "-silent", "-o", str(out_dir / "cidrs.txt")],
            timeout=600,
        )

    logger.log(
        f"[03_ips] Total IPs: {len(ips)} | CDN/Proxy ignorados: {len(cdn_ip_map)} | "
        f"Origem direta (nao-CDN): {len(non_cdn_ips)} | Hosts origem direta: {len(non_cdn_hosts)} | "
        f"Hosts CDN/Proxy: {len(cdn_host_rows)}"
    )
    ckpt.mark_stage(stage, "DONE")


# ============================================================
# 04 — PORT DISCOVERY (APENAS IPS NAO-CDN)
# ============================================================


def stage_04_ports(cfg: ReconConfig, ckpt: CheckpointManager, logger: Logger) -> None:
    stage = "04_ports"
    if not cfg.force and ckpt.is_stage_done(stage):
        logger.log(f"[SKIP] {stage} ja concluida")
        return
    logger.banner("04 — PORT DISCOVERY (NON-CDN IPS)")
    out_dir = cfg.dirs[stage]
    cdn_ips = load_cdn_ip_set(cfg) if cfg.skip_cdn_services else set()
    ips_stage_ran = (
        (cfg.dirs["03_ips"] / "all-ips.txt").exists()
        or (cfg.dirs["03_ips"] / "cdn-ips.tsv").exists()
        or (cfg.dirs["03_ips"] / "non-cdn-ips.txt").exists()
    )

    raw_targets = read_lines(cfg.dirs["03_ips"] / "non-cdn-ips.txt")
    if not raw_targets and not ips_stage_ran:
        raw_targets = read_lines(cfg.dirs["03_ips"] / "ipv4.txt")
        if not raw_targets and not cfg.skip_cdn_services:
            raw_targets = read_lines(cfg.dirs["02_dns"] / "resolved-hosts.txt")

    if cfg.skip_cdn_services:
        filtered_targets = [t for t in raw_targets if not is_blocked_proxy_target(t, cdn_ips, set())]
    else:
        filtered_targets = list(raw_targets)

    if not filtered_targets:
        write_fresh_unique([], out_dir / "open-ports.txt")
        write_fresh_unique([], out_dir / "open-hosts.txt")
        write_fresh_unique([], out_dir / "unique-ports.txt")
        if cfg.skip_cdn_services and (ips_stage_ran or cdn_ips):
            logger.log("[04_ports] Nenhum IP de origem direta (nao-CDN) para escanear (IPs Cloudflare/CDN/proxy ignorados).")
        else:
            logger.log("[04_ports] Sem IPs ou hosts resolvidos.")
        ckpt.mark_stage(stage, "DONE")
        return

    naabu_in = out_dir / "naabu-targets.txt"
    write_fresh_unique(filtered_targets, naabu_in)
    naabu_jsonl = out_dir / "naabu.jsonl"
    top_ports = "1000" if cfg.profile == "deep" else "100"
    naabu_cmd = [
        "naabu", "-list", str(naabu_in),
        "-top-ports", top_ports, "-rate", "100", "-c", "25",
        "-scan-type", "CONNECT", "-Pn", "-json", "-silent", "-duc",
        "-o", str(naabu_jsonl),
    ]
    if cfg.skip_cdn_services:
        naabu_cmd.append("-exclude-cdn")

    run_cmd(
        cfg, ckpt, logger, stage, "naabu",
        naabu_cmd,
        timeout=3600,
    )
    if STOP_EVENT.is_set():
        return

    open_pairs: set[str] = set()
    open_hosts: set[str] = set()
    open_ports: set[int] = set()
    if naabu_jsonl.exists():
        for line in read_lines(naabu_jsonl):
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            host = str(rec.get("ip") or rec.get("host") or "").strip()
            port = rec.get("port")
            if cfg.skip_cdn_services and host and is_blocked_proxy_target(host, cdn_ips, set()):
                continue
            if host and port:
                open_pairs.add(f"{host}:{port}")
                open_hosts.add(host)
                try:
                    open_ports.add(int(port))
                except (TypeError, ValueError):
                    pass

    write_fresh_unique(open_pairs, out_dir / "open-ports.txt")
    write_fresh_unique(open_hosts, out_dir / "open-hosts.txt")
    write_fresh_unique([str(p) for p in sorted(open_ports)], out_dir / "unique-ports.txt")
    logger.log(f"[04_ports] Pares host:porta abertos: {len(open_pairs)}")
    ckpt.mark_stage(stage, "DONE")


# ============================================================
# 05 — TLS CERTIFICATE DISCOVERY & SERVICE FINGERPRINTING
# ============================================================


def stage_05_services(cfg: ReconConfig, ckpt: CheckpointManager, logger: Logger) -> None:
    stage = "05_services"
    if not cfg.force and ckpt.is_stage_done(stage):
        logger.log(f"[SKIP] {stage} ja concluida")
        return
    logger.banner("05 — TLS CERTIFICATES & SERVICE FINGERPRINTING")
    out_dir = cfg.dirs[stage]

    cdn_ips = load_cdn_ip_set(cfg) if cfg.skip_cdn_services else set()
    cdn_hosts = load_cdn_host_set(cfg) if cfg.skip_cdn_services else set()

    non_cdn_hosts_file = cfg.dirs["03_ips"] / "non-cdn-hosts.txt"
    if cfg.skip_cdn_services and non_cdn_hosts_file.exists():
        tls_targets = set(read_lines(non_cdn_hosts_file))
    else:
        tls_targets = set(read_lines(cfg.dirs["02_dns"] / "resolved-hosts.txt"))
    tls_targets.update(read_lines(cfg.dirs["03_ips"] / "non-cdn-ips.txt"))
    tls_targets.update(read_lines(cfg.dirs["04_ports"] / "open-ports.txt"))
    if cfg.skip_cdn_services:
        tls_targets = {t for t in tls_targets if not is_blocked_proxy_target(t, cdn_ips, cdn_hosts)}

    tls_in = out_dir / "tls-targets.txt"
    write_fresh_unique(cfg.filter_excluded(tls_targets), tls_in)

    if count_lines(tls_in) == 0:
        if cfg.skip_cdn_services:
            logger.log("[05_services] Nenhum alvo de origem direta (nao-CDN) para tlsx — pulado.")
    elif command_exists("tlsx"):
        tls_jsonl = out_dir / "tlsx.jsonl"
        run_cmd(
            cfg, ckpt, logger, stage, "tlsx",
            ["tlsx", "-l", str(tls_in), "-cn", "-san", "-json", "-silent", "-nc", "-o", str(tls_jsonl)],
            timeout=1800,
        )
        tls_domains: set[str] = set()
        if tls_jsonl.exists():
            for line in read_lines(tls_jsonl):
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                cands: list[str] = []
                if rec.get("subject_cn"):
                    cands.append(str(rec["subject_cn"]))
                if isinstance(rec.get("subject_an"), list):
                    cands.extend(str(x) for x in rec["subject_an"])
                for cand in cands:
                    if cfg.valid_target_host(cand):
                        tls_domains.add(normalize_host(cand))
        if tls_domains:
            write_fresh_unique(tls_domains, out_dir / "tlsx-domains.txt")
            save_unique(tls_domains, cfg.dirs["01_subdomains"] / "all-subdomains.txt", cfg.dirs["diffs"] / "new-subdomains.txt")
            save_unique(tls_domains, cfg.dirs["02_dns"] / "resolved-hosts.txt", cfg.dirs["diffs"] / "new-resolved.txt")
            logger.log(f"[05_services] Dominios extraidos de certificados TLS: {len(tls_domains)}")

    # Nmap desativado por padrao (opt-in via --nmap; nunca em IPs CDN/proxy)
    open_hosts = read_lines(cfg.dirs["04_ports"] / "open-hosts.txt")
    if cfg.skip_cdn_services:
        open_hosts = [h for h in open_hosts if not is_blocked_proxy_target(h, cdn_ips, cdn_hosts)]
    unique_ports = read_lines(cfg.dirs["04_ports"] / "unique-ports.txt")
    if not cfg.enable_nmap:
        if open_hosts:
            logger.log("[05_services] Nmap desativado por padrao (use --nmap para ativar).")
    elif command_exists("nmap") and open_hosts and unique_ports:
        if len(open_hosts) <= 100:
            nmap_hosts = out_dir / "nmap-hosts.txt"
            write_fresh_unique(open_hosts, nmap_hosts)
            port_spec = ",".join(unique_ports)
            run_cmd(
                cfg, ckpt, logger, stage, "nmap-services",
                [
                    "nmap", "-sV", "-sC", "-Pn", "--open", "-T3",
                    "-p", port_spec, "-iL", str(nmap_hosts),
                    "-oN", str(out_dir / "nmap-services.txt"),
                    "-oX", str(out_dir / "nmap-services.xml"),
                ],
                timeout=3600,
            )
        else:
            logger.log(f"[05_services] Nmap pulado: {len(open_hosts)} hosts excede o limite seguro de 100.")
    elif cfg.skip_cdn_services and not open_hosts:
        logger.log("[05_services] Nenhum IP de origem direta (nao-CDN) com portas abertas — nmap pulado.")

    ckpt.mark_stage(stage, "DONE")


# ============================================================
# 06 — LIVE HTTP DISCOVERY, PRIORITIES & SCREENSHOTS
# ============================================================


def stage_06_http(cfg: ReconConfig, ckpt: CheckpointManager, logger: Logger) -> None:
    stage = "06_http"
    if not cfg.force and ckpt.is_stage_done(stage):
        logger.log(f"[SKIP] {stage} ja concluida")
        return
    logger.banner("06 — LIVE HTTP DISCOVERY & SCREENSHOTS")
    out_dir = cfg.dirs[stage]

    cdn_ips = load_cdn_ip_set(cfg)
    cdn_hosts = load_cdn_host_set(cfg)
    non_cdn_hosts_file = cfg.dirs["03_ips"] / "non-cdn-hosts.txt"

    if cfg.skip_cdn_http:
        logger.log("[06_http] --skip-cdn-http ativo: ignorando hosts/IPs atras de Cloudflare/CDNs/proxies.")
        if non_cdn_hosts_file.exists():
            targets = set(read_lines(non_cdn_hosts_file))
        else:
            targets = set(read_lines(cfg.dirs["02_dns"] / "resolved-hosts.txt"))
        targets.update(read_lines(cfg.dirs["04_ports"] / "open-ports.txt"))
        targets = {t for t in targets if not is_blocked_proxy_target(t, cdn_ips, cdn_hosts)}
    else:
        targets = set(read_lines(cfg.dirs["02_dns"] / "resolved-hosts.txt"))
        if not targets:
            targets.update(read_lines(cfg.dirs["01_subdomains"] / "all-subdomains.txt"))
        targets.update(read_lines(cfg.dirs["04_ports"] / "open-ports.txt"))
        if cfg.skip_cdn_services:
            targets = {
                t for t in targets
                if not (is_raw_ip(t) and is_blocked_proxy_target(t, cdn_ips, set()))
            }

    targets_file = out_dir / "httpx-targets.txt"
    write_fresh_unique(cfg.filter_excluded(targets), targets_file)
    if count_lines(targets_file) == 0:
        logger.log("[06_http] Nenhum alvo HTTP disponivel.")
        ckpt.mark_stage(stage, "DONE")
        return

    httpx_bin = find_pd_httpx()
    if not httpx_bin:
        logger.log("[ERRO] [06_http] ProjectDiscovery httpx nao encontrado (o /usr/bin/httpx do Kali e o pacote Python). Rode --install-only --no-update.")
        ckpt.mark_stage(stage, "FAILED", reason="pd httpx missing")
        return

    http_jsonl = out_dir / "httpx.jsonl"
    rc_httpx, _ = run_cmd(
        cfg, ckpt, logger, stage, "httpx",
        [
            httpx_bin, "-l", str(targets_file), "-json", "-irh",
            "-sc", "-cl", "-ct", "-location", "-favicon", "-jarm", "-rt",
            "-title", "-server", "-td", "-cpe", "-wp", "-method", "-ws",
            "-ip", "-cname", "-asn", "-cdn", "-probe", "-tls-grab", "-hash", "sha256",
            "-timeout", "10", "-retries", "1",
            "-threads", str(cfg.threads), "-rl", str(cfg.rate_limit),
            "-no-color", "-duc", "-o", str(http_jsonl),
            *cli_header_args(cfg.headers, "-H"),
        ],
        timeout=3600,
    )
    if STOP_EVENT.is_set():
        return
    if rc_httpx != 0 and not http_jsonl.exists():
        ckpt.mark_stage(stage, "FAILED", reason=f"httpx exit={rc_httpx}")
        return

    live_urls: set[str] = set()
    urls_200: set[str] = set()
    live_hosts: set[str] = set()
    non_cdn_ips: set[str] = set()
    newly_detected_cdn: set[str] = set()
    techs: set[str] = set()
    audit_rows: set[str] = set()

    if http_jsonl.exists():
        for line in read_lines(http_jsonl):
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            sc = int(rec.get("status_code") or 0)
            url = str(rec.get("url") or "").strip()
            if sc > 0 and url and not cfg.is_excluded(url):
                live_urls.add(url)
                if sc == 200:
                    urls_200.add(url)
                base = extract_base_url(url)
                if base:
                    live_hosts.add(normalize_host(base))
                for owasp, sev, fid, detail in audit_http_security_record(rec):
                    clean_det = re.sub(r"[\t\r\n]+", " ", detail).strip()
                    audit_rows.add(f"{owasp}\t{sev}\t{fid}\t{url}\t{clean_det}")
            hip = str(rec.get("host_ip") or "").strip()
            if hip and not cfg.is_excluded(hip):
                cdn_name = str(rec.get("cdn_name") or "").strip()
                prov = detect_proxy_ip(hip)
                if rec.get("cdn") or prov or is_proxy_provider_name(cdn_name):
                    newly_detected_cdn.add(f"{hip}\t{(cdn_name or prov or 'cdn').lower()}")
                elif hip not in cdn_ips:
                    non_cdn_ips.add(hip)
            if isinstance(rec.get("tech"), list):
                techs.update(str(t) for t in rec["tech"] if t)

    save_unique(live_urls, out_dir / "live-urls.txt", cfg.dirs["diffs"] / "new-http.txt")
    write_fresh_unique(urls_200, out_dir / "live-200.txt")
    write_fresh_unique(live_hosts, out_dir / "live-hosts.txt")
    write_fresh_unique(techs, cfg.dirs["07_technologies"] / "httpx-technologies.txt")
    write_fresh_unique(audit_rows, out_dir / "security-headers-audit.tsv")
    logger.log(f"[06_http] Auditoria passiva OWASP (headers/CORS/cookies/TLS): {len(audit_rows)} achados")
    if newly_detected_cdn:
        save_unique(newly_detected_cdn, cfg.dirs["03_ips"] / "cdn-ips.tsv")
    if non_cdn_ips and not (cfg.dirs["03_ips"] / "cdncheck.jsonl").exists() and not (cfg.dirs["03_ips"] / "non-cdn-ips.txt").exists():
        save_unique(non_cdn_ips, cfg.dirs["03_ips"] / "non-cdn-ips.txt")

    priority_re = re.compile(
        r"sql|delete|erase|old|teste|adm|sec|interno|api|test|prod|private|secret|"
        r"git|login|admin|staging|dev|jira|intranet|vip|portal|register|pass|reset|"
        r"auth|oauth|sso|graphql|swagger|kibana|grafana|jenkins|gitlab",
        re.I,
    )
    urgent = [u for u in sorted(live_urls) if priority_re.search(u)]
    write_fresh_unique(urgent, out_dir / "urgent-priorities.txt")
    logger.log(f"[06_http] URLs vivas: {len(live_urls)} | HTTP 200: {len(urls_200)} | Prioritarios: {len(urgent)}")

    # Captura de screenshots (gowitness v3 ou v2)
    if live_urls and command_exists("gowitness"):
        sdir = out_dir / "screenshots"
        sdir.mkdir(parents=True, exist_ok=True)
        probe = subprocess.run(["gowitness", "scan", "--help"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if probe.returncode == 0:
            gw_cmd = [
                "gowitness", "scan", "file", "-f", str(out_dir / "live-urls.txt"),
                "--screenshot-path", str(sdir), "--threads", "4", "--timeout", "15",
                "--write-db", "--write-db-uri", f"sqlite://{sdir / 'gowitness.sqlite3'}",
            ]
        else:
            gw_cmd = ["gowitness", "file", "-f", str(out_dir / "live-urls.txt"), "-P", str(sdir), "--threads", "4", "--timeout", "15"]
        run_cmd(cfg, ckpt, logger, stage, "gowitness", gw_cmd, timeout=3600)

    ckpt.mark_stage(stage, "DONE")


# ============================================================
# 07 — WAF & TECHNOLOGY FINGERPRINTING
# ============================================================


def stage_07_technologies(cfg: ReconConfig, ckpt: CheckpointManager, logger: Logger) -> None:
    stage = "07_technologies"
    if not cfg.force and ckpt.is_stage_done(stage):
        logger.log(f"[SKIP] {stage} ja concluida")
        return
    logger.banner("07 — WAF & TECHNOLOGY FINGERPRINTING")
    out_dir = cfg.dirs[stage]
    live_urls_file = cfg.dirs["06_http"] / "live-urls.txt"
    live_urls = read_lines(live_urls_file)

    if command_exists("wafw00f"):
        if live_urls:
            run_cmd(
                cfg, ckpt, logger, stage, "wafw00f",
                ["wafw00f", "-i", str(live_urls_file), "-o", str(out_dir / "wafw00f.json"), "-f", "json"],
                timeout=1800,
            )
        else:
            run_cmd(
                cfg, ckpt, logger, stage, "wafw00f-root",
                ["wafw00f", "-a", f"https://{cfg.target}"],
                output_file=out_dir / "wafw00f-root.txt", timeout=300,
            )

    if cfg.profile == "deep" and live_urls and command_exists("whatweb"):
        ww_dir = out_dir / "whatweb"
        ww_dir.mkdir(parents=True, exist_ok=True)
        tasks: list[Callable[[], None]] = []
        for idx, url in enumerate(live_urls[:100], start=1):
            slug = safe_name(url)
            def _make(u: str = url, i: int = idx, s: str = slug) -> None:
                run_cmd(cfg, ckpt, logger, stage, f"whatweb-{i}", ["whatweb", "-a", "1", u], output_file=ww_dir / f"{s}.txt", timeout=120)
            tasks.append(_make)
        run_tasks_parallel(cfg, tasks)

    ckpt.mark_stage(stage, "DONE")


# ============================================================
# 08 — PARALLEL URL DISCOVERY, DEDUPLICATION (URO) & GF
# ============================================================


def stage_08_urls(cfg: ReconConfig, ckpt: CheckpointManager, logger: Logger) -> None:
    stage = "08_urls"
    if not cfg.force and ckpt.is_stage_done(stage):
        logger.log(f"[SKIP] {stage} ja concluida")
        return
    logger.banner("08 — URL DISCOVERY, URO & GF CLASSIFICATION")
    out_dir = cfg.dirs[stage]

    live_urls_file = cfg.dirs["06_http"] / "live-urls.txt"
    live_hosts_file = cfg.dirs["06_http"] / "live-hosts.txt"
    resolved_file = cfg.dirs["02_dns"] / "resolved-hosts.txt"
    if not resolved_file.exists() or count_lines(resolved_file) == 0:
        resolved_file = cfg.dirs["01_subdomains"] / "all-subdomains.txt"

    collected: set[str] = set(read_lines(live_urls_file))
    url_lock = threading.Lock()

    def add_urls(items: Iterable[str]) -> None:
        clean = {u.strip() for u in items if u.strip().startswith(("http://", "https://")) and not cfg.is_excluded(u)}
        if clean:
            with url_lock:
                collected.update(clean)

    def task_katana() -> None:
        if not live_urls_file.exists() or count_lines(live_urls_file) == 0:
            return
        k_jsonl = out_dir / "katana.jsonl"
        run_cmd(
            cfg, ckpt, logger, stage, "katana",
            [
                "katana", "-list", str(live_urls_file),
                "-d", "3", "-jc", "-jsl", "-kf", "all", "-fx",
                "-ef", "png,jpg,jpeg,gif,css,woff,woff2,ttf,svg,ico",
                "-c", "10", "-p", "4", "-rl", str(cfg.rate_limit),
                "-timeout", "10", "-retry", "1", "-j", "-silent", "-duc",
                "-o", str(k_jsonl),
                *cli_header_args(cfg.headers, "-H"),
            ],
            timeout=3600,
        )
        k_urls: set[str] = set()
        if k_jsonl.exists():
            for line in read_lines(k_jsonl):
                try:
                    rec = json.loads(line)
                    ep = (rec.get("request") or {}).get("endpoint") or rec.get("endpoint") or ""
                    if isinstance(ep, str) and ep.startswith(("http://", "https://")):
                        k_urls.add(ep)
                except json.JSONDecodeError:
                    k_urls.update(URL_RE.findall(line))
        write_fresh_unique(k_urls, out_dir / "katana.urls.txt")
        add_urls(k_urls)

    def task_gau() -> None:
        if not command_exists("gau"):
            return
        gau_out = out_dir / "gau.txt"
        _, out = run_cmd(
            cfg, ckpt, logger, stage, "gau",
            ["gau", "--threads", "5", "--timeout", "30", "--retries", "2", "--subs"],
            output_file=gau_out, stdin_text=f"{cfg.target}\n", timeout=1800,
        )
        add_urls(clean_lines(out) or read_lines(gau_out))

    def task_wayback() -> None:
        if not command_exists("waybackurls"):
            return
        wb_out = out_dir / "waybackurls.txt"
        _, out = run_cmd(
            cfg, ckpt, logger, stage, "waybackurls",
            ["waybackurls"],
            output_file=wb_out, stdin_text=f"{cfg.target}\n", timeout=1800,
        )
        add_urls(clean_lines(out) or read_lines(wb_out))

    def task_gospider() -> None:
        if not live_urls_file.exists() or count_lines(live_urls_file) == 0 or not command_exists("gospider"):
            return
        gs_dir = out_dir / "gospider"
        gs_dir.mkdir(parents=True, exist_ok=True)
        run_cmd(
            cfg, ckpt, logger, stage, "gospider",
            ["gospider", "-S", str(live_urls_file), "-o", str(gs_dir), "-c", "5", "-t", "5", "-d", "2", "--other-source", "--sitemap", "-q"],
            timeout=3600,
        )
        gs_urls: set[str] = set()
        for f in gs_dir.rglob("*"):
            if f.is_file():
                gs_urls.update(URL_RE.findall(f.read_text(encoding="utf-8", errors="ignore")))
        write_fresh_unique(gs_urls, out_dir / "gospider.urls.txt")
        add_urls(gs_urls)

    def task_urlfinder() -> None:
        if not live_hosts_file.exists() or count_lines(live_hosts_file) == 0 or not command_exists("urlfinder"):
            return
        uf_out = out_dir / "urlfinder.txt"
        _, out = run_cmd(
            cfg, ckpt, logger, stage, "urlfinder",
            ["urlfinder", "-list", str(live_hosts_file), "-silent"],
            output_file=uf_out, timeout=2400,
        )
        add_urls(clean_lines(out) or read_lines(uf_out))

    def task_hakrawler() -> None:
        if not live_urls_file.exists() or count_lines(live_urls_file) == 0 or not command_exists("hakrawler"):
            return
        hk_out = out_dir / "hakrawler.txt"
        _, out = run_cmd(
            cfg, ckpt, logger, stage, "hakrawler",
            ["hakrawler", "-d", "2", "-u"],
            output_file=hk_out, stdin_file=live_urls_file, timeout=2400,
        )
        hk_urls = URL_RE.findall(out or (hk_out.read_text(encoding="utf-8", errors="ignore") if hk_out.exists() else ""))
        add_urls(hk_urls)

    def task_paramspider() -> None:
        domains = read_lines(resolved_file)[:100]
        if not domains:
            return
        ps_out = out_dir / "paramspider.txt"
        ps_urls: set[str] = set()
        if command_exists("paramspider"):
            ps_dir = out_dir / "paramspider_work"
            ps_dir.mkdir(parents=True, exist_ok=True)
            for idx, d in enumerate(domains, start=1):
                if STOP_EVENT.is_set():
                    break
                _, out = run_cmd(
                    cfg, ckpt, logger, stage, f"paramspider-{idx}",
                    ["paramspider", "-d", d],
                    cwd=ps_dir, timeout=300, stream_output=False,
                )
                ps_urls.update(URL_RE.findall(out))
            res_dir = ps_dir / "results"
            if res_dir.is_dir():
                for rf in res_dir.glob("*.txt"):
                    ps_urls.update(URL_RE.findall(rf.read_text(encoding="utf-8", errors="ignore")))
        else:
            py_cand = next(
                (p for p in (SCRIPT_DIR / "paramspider.py", SCRIPT_DIR / "ParamSpider/paramspider.py", SCRIPT_DIR / "ParamSpider/main.py") if p.is_file()),
                None,
            )
            if not py_cand:
                return
            for idx, d in enumerate(domains, start=1):
                if STOP_EVENT.is_set():
                    break
                _, out = run_cmd(
                    cfg, ckpt, logger, stage, f"paramspider-{idx}",
                    [sys.executable, str(py_cand), "-d", d, "-l", "high"],
                    timeout=300, stream_output=False,
                )
                ps_urls.update(URL_RE.findall(out))
        write_fresh_unique(ps_urls, ps_out)
        add_urls(ps_urls)

    run_tasks_parallel(
        cfg,
        [task_katana, task_gau, task_wayback, task_gospider, task_urlfinder, task_hakrawler, task_paramspider],
    )
    if STOP_EVENT.is_set():
        return

    all_urls_file = out_dir / "all-urls.txt"
    saved_urls = save_unique(collected, all_urls_file, cfg.dirs["diffs"] / "new-urls.txt")

    unique_urls_file = out_dir / "all-urls-unique.txt"
    if saved_urls and command_exists("uro"):
        run_cmd(
            cfg, ckpt, logger, stage, "uro",
            ["uro"],
            output_file=unique_urls_file, stdin_file=all_urls_file, timeout=1800,
        )
    if not unique_urls_file.exists() or count_lines(unique_urls_file) == 0:
        write_fresh_unique(saved_urls, unique_urls_file)

    unique_urls = read_lines(unique_urls_file)
    param_urls = [u for u in unique_urls if "?" in u and "=" in u.split("?", 1)[1]]
    params_file = out_dir / "params-urls.txt"
    write_fresh_unique(param_urls, params_file)

    if param_urls and command_exists("qsreplace"):
        run_cmd(
            cfg, ckpt, logger, stage, "qsreplace",
            ["qsreplace", "FUZZ"],
            output_file=out_dir / "params-normalized.txt", stdin_file=params_file, timeout=600,
        )

    if unique_urls and command_exists("unfurl"):
        run_cmd(cfg, ckpt, logger, stage, "unfurl-paths", ["unfurl", "paths"], output_file=out_dir / "unfurl-paths.txt", stdin_file=unique_urls_file, timeout=600)
        run_cmd(cfg, ckpt, logger, stage, "unfurl-keypairs", ["unfurl", "keypairs"], output_file=out_dir / "unfurl-keypairs.txt", stdin_file=unique_urls_file, timeout=600)

    if unique_urls and command_exists("gf"):
        gf_dir = cfg.dirs["11_gf"]
        for pat in ("xss", "sqli", "ssrf", "lfi", "redirect", "idor", "rce", "debug_logic", "s3-buckets", "aws-keys"):
            out_gf = gf_dir / f"gf-{pat}.txt"
            run_cmd(
                cfg, ckpt, logger, stage, f"gf-{pat}",
                ["gf", pat],
                output_file=out_gf, stdin_file=unique_urls_file, timeout=300, stream_output=False, accept_nonzero=True,
            )
            if out_gf.exists() and count_lines(out_gf) == 0:
                out_gf.unlink(missing_ok=True)

    logger.log(f"[08_urls] URLs totais: {len(saved_urls)} | Unicas (uro): {len(unique_urls)} | Com parametros: {len(param_urls)}")
    ckpt.mark_stage(stage, "DONE")


# ============================================================
# 09 — JAVASCRIPT COLLECTION, DOWNLOAD & AST LINK EXTRACTION
# ============================================================


def stage_09_js(cfg: ReconConfig, ckpt: CheckpointManager, logger: Logger) -> None:
    stage = "09_js"
    if not cfg.force and ckpt.is_stage_done(stage):
        logger.log(f"[SKIP] {stage} ja concluida")
        return
    logger.banner("09 — JAVASCRIPT COLLECTION & AST ANALYSIS")
    out_dir = cfg.dirs[stage]
    js_files_dir = cfg.dirs["09_js_files"]

    js_re = re.compile(r"\.(?:m?js|js\.map)(?:\?|$)", re.I)
    urls_src = read_lines(cfg.dirs["08_urls"] / "all-urls-unique.txt") or read_lines(cfg.dirs["08_urls"] / "all-urls.txt")
    js_candidates: set[str] = {u for u in urls_src if js_re.search(u) and not cfg.is_excluded(u)}

    live_urls_file = cfg.dirs["06_http"] / "live-urls.txt"
    if command_exists("subjs") and live_urls_file.exists() and count_lines(live_urls_file) > 0:
        subjs_out = out_dir / "subjs.txt"
        _, out = run_cmd(
            cfg, ckpt, logger, stage, "subjs",
            ["subjs", "-i", str(live_urls_file)],
            output_file=subjs_out, timeout=1800,
        )
        for u in clean_lines(out) or read_lines(subjs_out):
            if u.startswith(("http://", "https://")) and not cfg.is_excluded(u):
                js_candidates.add(u)

    # Extracao direta de <script src="..."> nas paginas vivas (complementa subjs/katana)
    live_pages = read_lines(live_urls_file)[:100]
    if live_pages and not STOP_EVENT.is_set():
        script_src_re = re.compile(r"""<script[^>]+src=["']([^"']+)["']""", re.I)

        def _extract_page_js(page_url: str) -> list[str]:
            if STOP_EVENT.is_set():
                return []
            st, ct, body = http_fetch_bytes(page_url, max_bytes=524_288, timeout=10, extra_headers=cfg.headers)
            if st != 200 or not body:
                return []
            if ct and "html" not in ct.lower() and b"<script" not in body.lower():
                return []
            html = body.decode("utf-8", errors="ignore")
            found: list[str] = []
            for src in script_src_re.findall(html):
                full = urllib.parse.urljoin(page_url, src.strip())
                if full.startswith(("http://", "https://")) and not cfg.is_excluded(full):
                    found.append(full)
            return found

        before_cnt = len(js_candidates)
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(10, max(2, cfg.jobs * 2))) as pool:
            for items in pool.map(_extract_page_js, live_pages):
                js_candidates.update(items)
        added_html_js = len(js_candidates) - before_cnt
        if added_html_js > 0:
            logger.log(f"[09_js] URLs JS extraidas de <script src> em paginas vivas: {added_html_js}")

    cand_file = out_dir / "js-candidates.txt"
    write_fresh_unique(js_candidates, cand_file)
    if not js_candidates:
        logger.log("[09_js] Nenhuma URL JS encontrada.")
        ckpt.mark_stage(stage, "DONE")
        return

    live_js_file = out_dir / "js-urls-live.txt"
    httpx_bin = find_pd_httpx()
    if httpx_bin:
        raw_live = out_dir / "js-live-raw.txt"
        run_cmd(
            cfg, ckpt, logger, stage, "js-httpx",
            [
                httpx_bin, "-l", str(cand_file), "-mc", "200", "-silent",
                "-timeout", "10", "-retries", "1", "-threads", str(cfg.threads),
                "-rl", str(cfg.rate_limit), "-no-color", "-duc", "-o", str(raw_live),
                *cli_header_args(cfg.headers, "-H"),
            ],
            timeout=1800,
        )
        live_js = read_lines(raw_live) or sorted(js_candidates)
    else:
        live_js = sorted(js_candidates)

    save_unique(live_js, live_js_file, cfg.dirs["diffs"] / "new-js.txt")
    logger.log(f"[09_js] URLs JS ativas: {len(live_js)} (baixando ate {cfg.max_js_files})")

    # Download paralelo controlado com SSL permissivo, filtro anti-HTML e recuperacao de sourceMappingURL
    js_files_dir.mkdir(parents=True, exist_ok=True)
    manifest_file = js_files_dir / "manifest.tsv"
    existing_manifest: dict[str, str] = {}
    if manifest_file.exists():
        for line in read_lines(manifest_file):
            parts = line.split("\t", 1)
            if len(parts) == 2:
                existing_manifest[parts[0]] = parts[1]

    smap_re = re.compile(r"(?://[#@]|/\*[#@])\s*sourceMappingURL=([^\s*]+)")

    def _fetch_one(url: str) -> Optional[tuple[str, str, list[str]]]:
        if STOP_EVENT.is_set():
            return None
        digest = hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]
        ext = ".js.map" if re.search(r"\.map(?:\?|$)", url, re.I) else ".js"
        fname = f"{digest}{ext}"
        dest = js_files_dir / fname
        if dest.exists() and dest.stat().st_size > 0:
            return fname, url, []
        status, ct, data = http_fetch_bytes(url, max_bytes=cfg.max_js_bytes + 1, timeout=15, extra_headers=cfg.headers)
        if status != 200 or not data or len(data) > cfg.max_js_bytes:
            return None
        prefix = data.lstrip()[:128].lower()
        if "text/html" in ct.lower() or prefix.startswith((b"<!doctype html", b"<html")):
            return None
        dest.write_bytes(data)
        discovered_maps: list[str] = []
        if ext == ".js":
            tail = data[-4096:].decode("utf-8", errors="ignore")
            for ref in smap_re.findall(tail):
                ref = ref.strip()
                if not ref or ref.lower().startswith("data:"):
                    continue
                map_url = urllib.parse.urljoin(url, ref)
                if map_url.startswith(("http://", "https://")) and not cfg.is_excluded(map_url):
                    discovered_maps.append(map_url)
        return fname, url, discovered_maps

    to_fetch = live_js[: cfg.max_js_files]
    fetched_ok = 0
    discovered_map_urls: set[str] = set()
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(10, max(2, cfg.jobs * 2))) as pool:
        for idx, res in enumerate(pool.map(_fetch_one, to_fetch), start=1):
            if res:
                existing_manifest[res[0]] = res[1]
                discovered_map_urls.update(res[2])
                fetched_ok += 1
            if idx % 25 == 0 or idx == len(to_fetch):
                logger.log(f"[PROGRESS] [09_js/download] {idx}/{len(to_fetch)} verificados ({fetched_ok} salvos)")

    remaining_budget = max(0, cfg.max_js_files - len(existing_manifest))
    new_maps = sorted(u for u in discovered_map_urls if u not in existing_manifest.values())[:remaining_budget]
    if new_maps and not STOP_EVENT.is_set():
        maps_ok = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(10, max(2, cfg.jobs * 2))) as pool:
            for res in pool.map(_fetch_one, new_maps):
                if res:
                    existing_manifest[res[0]] = res[1]
                    maps_ok += 1
        if maps_ok > 0:
            logger.log(f"[09_js] Source maps (.js.map) recuperados via sourceMappingURL: {maps_ok}")

    write_text(
        manifest_file,
        "".join(f"{k}\t{v}\n" for k, v in sorted(existing_manifest.items())),
    )
    local_js = sorted(p for p in js_files_dir.iterdir() if p.is_file() and p.suffix in (".js", ".map"))
    logger.log(f"[09_js] Arquivos JS baixados localmente: {len(local_js)}")

    # jsluice urls (BishopFox AST): extrai rotas/endpoints com menos falsos positivos
    if local_js and command_exists("jsluice"):
        jsluice_out = out_dir / "jsluice-urls.jsonl"
        all_lines: list[str] = []
        batch_size = 50
        for idx in range(0, len(local_js), batch_size):
            if STOP_EVENT.is_set():
                break
            batch = [str(p) for p in local_js[idx : idx + batch_size]]
            _, out = run_cmd(
                cfg, ckpt, logger, stage, f"jsluice-urls-{idx // batch_size + 1}",
                ["jsluice", "urls", *batch],
                timeout=600, stream_output=False, accept_nonzero=True,
            )
            if out:
                all_lines.extend(out.splitlines())
        if all_lines:
            write_text(jsluice_out, "\n".join(all_lines) + "\n")
            endpoints: set[str] = set()
            inscope_urls: set[str] = set()
            for line in all_lines:
                try:
                    rec = json.loads(line)
                    u = str(rec.get("url") or "").strip()
                    if u:
                        endpoints.add(u)
                        if u.startswith(("http://", "https://")) and cfg.target in u.lower() and not cfg.is_excluded(u):
                            inscope_urls.add(u)
                except json.JSONDecodeError:
                    continue
            write_fresh_unique(endpoints, out_dir / "jsluice-endpoints.txt")
            if inscope_urls:
                save_unique(inscope_urls, cfg.dirs["08_urls"] / "all-urls.txt", cfg.dirs["diffs"] / "new-urls.txt")

    # xnLinkFinder: extrai rotas e parametros diretamente dos JS baixados
    xnlf_cmd: list[str] = []
    if command_exists("xnLinkFinder"):
        xnlf_cmd = ["xnLinkFinder"]
    elif (SCRIPT_DIR / "xnLinkFinder.py").is_file():
        xnlf_cmd = [sys.executable, str(SCRIPT_DIR / "xnLinkFinder.py")]
    if local_js and xnlf_cmd:
        run_cmd(
            cfg, ckpt, logger, stage, "xnLinkFinder",
            [
                *xnlf_cmd, "-i", str(js_files_dir), "-sf", cfg.target,
                "-o", str(out_dir / "xnlinkfinder-links.txt"),
                "-op", str(out_dir / "xnlinkfinder-params.txt"),
            ],
            timeout=1800,
        )

    ckpt.mark_stage(stage, "DONE")


# ============================================================
# 10 — SECRET EXPOSURE AUDIT (8 ENGINES)
# ============================================================


def stage_10_secrets(cfg: ReconConfig, ckpt: CheckpointManager, logger: Logger) -> None:
    stage = "10_secrets"
    if not cfg.force and ckpt.is_stage_done(stage):
        logger.log(f"[SKIP] {stage} ja concluida")
        return
    logger.banner("10 — SECRET EXPOSURE AUDIT (8 SCANNERS)")
    out_dir = cfg.dirs[stage]
    js_files_dir = cfg.dirs["09_js_files"]
    js_urls_file = cfg.dirs["09_js"] / "js-urls-live.txt"
    local_js = sorted(p for p in js_files_dir.iterdir() if p.is_file() and p.suffix in (".js", ".map")) if js_files_dir.is_dir() else []

    if not local_js and (not js_urls_file.exists() or count_lines(js_urls_file) == 0):
        logger.log("[10_secrets] Sem arquivos JS locais ou URLs JS (execute 09_js primeiro).")
        ckpt.mark_stage(stage, "DONE")
        return

    gl_out = out_dir / "gitleaks.json"
    ds_out = out_dir / "detect-secrets.json"
    kf_out = out_dir / "kingfisher.jsonl"
    gg_out = out_dir / "ggshield.json"
    th_out = out_dir / "trufflehog.jsonl"
    sf_out = out_dir / "secretfinder.txt"
    mantra_out = out_dir / "mantra.txt"
    jsl_sec_out = out_dir / "jsluice-secrets.jsonl"

    def task_gitleaks() -> None:
        if not (local_js and command_exists("gitleaks")):
            return
        probe = subprocess.run(["gitleaks", "dir", "--help"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if probe.returncode == 0:
            gl_cmd = [
                "gitleaks", "dir", str(js_files_dir),
                "--report-format", "json", "--report-path", str(gl_out),
                "--exit-code", "0", "--no-banner", "--no-color",
            ]
        else:
            gl_cmd = [
                "gitleaks", "detect", "--no-git", "--source", str(js_files_dir),
                "--report-format", "json", "--report-path", str(gl_out),
                "--exit-code", "0", "--no-banner", "--no-color",
            ]
        run_cmd(cfg, ckpt, logger, stage, "gitleaks", gl_cmd, timeout=1800, accept_nonzero=True)

    def task_detect_secrets() -> None:
        if not (local_js and command_exists("detect-secrets")):
            return
        run_cmd(
            cfg, ckpt, logger, stage, "detect-secrets",
            ["detect-secrets", "scan", "--all-files", str(js_files_dir)],
            output_file=ds_out, timeout=1800, accept_nonzero=True,
        )

    def task_kingfisher() -> None:
        if not (local_js and command_exists("kingfisher")):
            return
        kf_cmd = ["kingfisher", "scan", str(js_files_dir), "--format", "jsonl", "--no-update-check"]
        if not cfg.kingfisher_validate:
            kf_cmd.append("--no-validate")
        run_cmd(cfg, ckpt, logger, stage, "kingfisher", kf_cmd, output_file=kf_out, timeout=1800, accept_nonzero=True)

    def task_ggshield() -> None:
        if not (local_js and command_exists("ggshield")):
            return
        has_auth = bool(os.environ.get("GITGUARDIAN_API_KEY"))
        if not has_auth:
            auth_check = subprocess.run(["ggshield", "auth", "status"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            has_auth = auth_check.returncode == 0
        if has_auth:
            run_cmd(
                cfg, ckpt, logger, stage, "ggshield",
                ["ggshield", "secret", "scan", "path", "--recursive", "--yes", "--json", "--output", str(gg_out), str(js_files_dir)],
                timeout=1800, accept_nonzero=True,
            )
        else:
            logger.log("[SKIP] [10_secrets/ggshield] GITGUARDIAN_API_KEY ausente e sessao nao autenticada.")

    def task_trufflehog() -> None:
        if not (local_js and command_exists("trufflehog")):
            return
        th_cmd = ["trufflehog", "filesystem", str(js_files_dir), "--json"]
        if not cfg.trufflehog_verify:
            th_cmd.append("--no-verification")
        run_cmd(cfg, ckpt, logger, stage, "trufflehog", th_cmd, output_file=th_out, timeout=1800, accept_nonzero=True)

    def task_secretfinder() -> None:
        sf_cmd: list[str] = []
        if command_exists("SecretFinder"):
            sf_cmd = ["SecretFinder"]
        elif command_exists("secretfinder"):
            sf_cmd = ["secretfinder"]
        else:
            for cand in (SCRIPT_DIR / "SecretFinder.py", SCRIPT_DIR / "SecretFinder" / "SecretFinder.py"):
                if cand.is_file():
                    sf_cmd = [find_repo_python("SecretFinder"), str(cand)]
                    break
        if not (local_js and sf_cmd):
            return
        if cfg.is_tool_skipped("secretfinder", "SecretFinder"):
            logger.log("[SKIP] [10_secrets/secretfinder] pulado via --skip-tools")
        elif not cfg.force and ckpt.is_tool_done(stage, "secretfinder"):
            logger.log("[SKIP] [10_secrets/secretfinder] checkpoint DONE")
        else:
            ckpt.mark_tool(stage, "secretfinder", "RUNNING")
            sf_findings: list[str] = []
            for idx, jf in enumerate(local_js, start=1):
                if STOP_EVENT.is_set():
                    break
                if idx % 25 == 0 or idx == len(local_js):
                    logger.log(f"[PROGRESS] [10_secrets/secretfinder] {idx}/{len(local_js)} arquivos JS analisados")
                try:
                    proc = subprocess.run(
                        [*sf_cmd, "-i", str(jf), "-o", "cli"],
                        capture_output=True, text=True, encoding="utf-8", errors="ignore", timeout=60,
                    )
                    lines = [strip_ansi(l).strip() for l in proc.stdout.splitlines() if l.strip()]
                    if lines:
                        sf_findings.append(f"=== {jf.name} ===")
                        sf_findings.extend(lines)
                except Exception:
                    continue
            if sf_findings:
                write_text(sf_out, "\n".join(sf_findings) + "\n")
            ckpt.mark_tool(stage, "secretfinder", "DONE", output=sf_out)
            logger.log(f"[DONE] [10_secrets/secretfinder] ({len(sf_findings)} linhas)")

    def task_mantra() -> None:
        if not (command_exists("mantra") and js_urls_file.exists() and count_lines(js_urls_file) > 0):
            return
        run_cmd(
            cfg, ckpt, logger, stage, "mantra",
            ["mantra"],
            output_file=mantra_out, stdin_file=js_urls_file, timeout=1800, accept_nonzero=True,
        )
        if mantra_out.exists():
            cleaned = [l for l in read_lines(mantra_out) if not l.startswith("[INF]")]
            write_text(mantra_out, "\n".join(cleaned) + ("\n" if cleaned else ""))

    def task_jsluice_secrets() -> None:
        if not (local_js and command_exists("jsluice")):
            return
        sec_lines: list[str] = []
        batch_size = 50
        for idx in range(0, len(local_js), batch_size):
            if STOP_EVENT.is_set():
                break
            batch = [str(p) for p in local_js[idx : idx + batch_size]]
            _, out = run_cmd(
                cfg, ckpt, logger, stage, f"jsluice-secrets-{idx // batch_size + 1}",
                ["jsluice", "secrets", *batch],
                timeout=600, stream_output=False, accept_nonzero=True,
            )
            if out:
                sec_lines.extend(out.splitlines())
        if sec_lines:
            write_text(jsl_sec_out, "\n".join(sec_lines) + "\n")

    run_tasks_parallel(
        cfg,
        [
            task_gitleaks,
            task_detect_secrets,
            task_kingfisher,
            task_ggshield,
            task_trufflehog,
            task_secretfinder,
            task_mantra,
            task_jsluice_secrets,
        ],
    )
    if STOP_EVENT.is_set():
        return

    # Consolidacao deduplicada traduzindo hashes locais para URL original via manifest.tsv
    manifest_map: dict[str, str] = {}
    manifest_path = js_files_dir / "manifest.tsv"
    if manifest_path.exists():
        for line in read_lines(manifest_path):
            parts = line.split("\t", 1)
            if len(parts) == 2:
                manifest_map[parts[0].strip()] = parts[1].strip()

    def _clean_cell(val: str, limit: int = 160) -> str:
        return re.sub(r"[\t\r\n]+", " ", strip_ansi(str(val or "")).strip())[:limit]

    def _resolve_origin(raw_path: str) -> tuple[str, str]:
        p = str(raw_path or "").strip()
        if not p:
            return "-", "-"
        base_name = Path(p).name
        return manifest_map.get(base_name, p), base_name

    consolidated: set[str] = set()

    if gl_out.exists():
        try:
            gl_data = json.loads(gl_out.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(gl_data, list):
                for item in gl_data:
                    if not isinstance(item, dict):
                        continue
                    origin, fname = _resolve_origin(item.get("File", ""))
                    rule = _clean_cell(item.get("RuleID") or item.get("Description") or "gitleaks", 80)
                    detail = _clean_cell(item.get("Match") or item.get("Secret") or "")
                    consolidated.add(f"gitleaks\t{rule}\t{origin}\t{fname}\t{detail}")
        except Exception:
            pass

    if ds_out.exists():
        try:
            ds_data = json.loads(ds_out.read_text(encoding="utf-8", errors="ignore"))
            for fpath, entries in (ds_data.get("results") or {}).items():
                if not isinstance(entries, list):
                    continue
                origin, fname = _resolve_origin(fpath)
                for e in entries:
                    if not isinstance(e, dict):
                        continue
                    rule = _clean_cell(e.get("type") or "detect-secrets", 80)
                    detail = _clean_cell(f"line={e.get('line_number', '?')} hash={str(e.get('hashed_secret', ''))[:16]}")
                    consolidated.add(f"detect-secrets\t{rule}\t{origin}\t{fname}\t{detail}")
        except Exception:
            pass

    if kf_out.exists():
        for line in read_lines(kf_out):
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            rule = _clean_cell(rec.get("rule_id") or rec.get("rule") or rec.get("name") or "kingfisher", 80)
            origin, fname = _resolve_origin(rec.get("path") or rec.get("file") or "")
            detail = _clean_cell(rec.get("match") or rec.get("snippet") or "")
            consolidated.add(f"kingfisher\t{rule}\t{origin}\t{fname}\t{detail}")

    if gg_out.exists():
        try:
            gg_data = json.loads(gg_out.read_text(encoding="utf-8", errors="ignore"))
            for ent in gg_data.get("entities_with_incidents") or []:
                origin, fname = _resolve_origin(ent.get("filename") or "")
                for inc in ent.get("incidents") or []:
                    rule = _clean_cell(inc.get("type") or "ggshield", 80)
                    detail = _clean_cell(inc.get("validity") or inc.get("policy") or "")
                    consolidated.add(f"ggshield\t{rule}\t{origin}\t{fname}\t{detail}")
        except Exception:
            pass

    if th_out.exists():
        for line in read_lines(th_out):
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            rule = _clean_cell(rec.get("DetectorName") or "trufflehog", 80)
            fs_meta = ((rec.get("SourceMetadata") or {}).get("Data") or {}).get("Filesystem") or {}
            origin, fname = _resolve_origin(fs_meta.get("file") or "")
            detail = _clean_cell(rec.get("Raw") or rec.get("Redacted") or "")
            consolidated.add(f"trufflehog\t{rule}\t{origin}\t{fname}\t{detail}")

    if sf_out.exists():
        cur_file = "-"
        for line in read_lines(sf_out):
            if line.startswith("=== ") and line.endswith(" ==="):
                cur_file = line[4:-4].strip()
                continue
            origin, fname = _resolve_origin(cur_file)
            consolidated.add(f"secretfinder\tpattern\t{origin}\t{fname}\t{_clean_cell(line)}")

    if mantra_out.exists():
        for line in read_lines(mantra_out):
            urls_in_line = URL_RE.findall(line)
            origin = urls_in_line[0] if urls_in_line else "-"
            consolidated.add(f"mantra\tsecret\t{origin}\t-\t{_clean_cell(line)}")

    if jsl_sec_out.exists():
        for line in read_lines(jsl_sec_out):
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            rule = _clean_cell(rec.get("kind") or "jsluice", 80)
            origin, fname = _resolve_origin(rec.get("filename") or "")
            detail = _clean_cell(json.dumps(rec.get("data"), ensure_ascii=False) if rec.get("data") is not None else "")
            consolidated.add(f"jsluice\t{rule}\t{origin}\t{fname}\t{detail}")

    consolidated_path = out_dir / "secrets-consolidated.tsv"
    write_fresh_unique(consolidated, consolidated_path)

    # Resumo estruturado em Markdown com contagem nativa em Python
    def _count_gitleaks(p: Path) -> int:
        if not p.exists():
            return 0
        try:
            data = json.loads(p.read_text(encoding="utf-8", errors="ignore"))
            return len(data) if isinstance(data, list) else 0
        except Exception:
            return 0

    def _count_detect_secrets(p: Path) -> int:
        if not p.exists():
            return 0
        try:
            data = json.loads(p.read_text(encoding="utf-8", errors="ignore"))
            return sum(len(v) for v in (data.get("results") or {}).values() if isinstance(v, list))
        except Exception:
            return 0

    def _count_ggshield(p: Path) -> int:
        if not p.exists():
            return 0
        try:
            data = json.loads(p.read_text(encoding="utf-8", errors="ignore"))
            if "total_incidents" in data:
                return int(data["total_incidents"])
            return sum(int(e.get("total_incidents", 0)) for e in data.get("entities_with_incidents", []))
        except Exception:
            return 0

    summary_rows = [
        ("Gitleaks", _count_gitleaks(gl_out), gl_out.name),
        ("detect-secrets", _count_detect_secrets(ds_out), ds_out.name),
        ("Kingfisher", count_lines(kf_out), kf_out.name),
        ("GitGuardian (ggshield)", _count_ggshield(gg_out), gg_out.name),
        ("TruffleHog", count_lines(th_out), th_out.name),
        ("SecretFinder", count_lines(sf_out), sf_out.name),
        ("Mantra", count_lines(mantra_out), mantra_out.name),
        ("jsluice secrets", count_lines(jsl_sec_out), jsl_sec_out.name),
    ]
    md = [
        f"# Secrets Audit Summary — `{cfg.target}`",
        "",
        f"- Gerado em: `{now_str()}`",
        f"- Arquivos JS analisados localmente: `{len(local_js)}`",
        f"- Findings consolidados (deduplicados + URL original): `{len(consolidated)}` (`{consolidated_path.name}`)",
        f"- Mapa arquivo -> URL: `{js_files_dir / 'manifest.tsv'}`",
        "",
        "| Scanner | Findings / Linhas | Arquivo |",
        "|---|---:|---|",
    ]
    for name, cnt, fname in summary_rows:
        md.append(f"| {name} | {cnt} | `{fname}` |")
    write_text(out_dir / "SECRETS_SUMMARY.md", "\n".join(md) + "\n")
    logger.log(f"[10_secrets] Consolidados: {len(consolidated)} | Resumo: {out_dir / 'SECRETS_SUMMARY.md'}")
    ckpt.mark_stage(stage, "DONE")


# ============================================================
# 11 — ENDPOINTS, API BASES & PARAMETER DISCOVERY
# ============================================================


def stage_11_endpoints(cfg: ReconConfig, ckpt: CheckpointManager, logger: Logger) -> None:
    stage = "11_endpoints"
    if not cfg.force and ckpt.is_stage_done(stage):
        logger.log(f"[SKIP] {stage} ja concluida")
        return
    logger.banner("11 — ENDPOINTS, API BASES & PARAMETERS")
    out_dir = cfg.dirs[stage]

    urls = read_lines(cfg.dirs["08_urls"] / "all-urls-unique.txt") or read_lines(cfg.dirs["08_urls"] / "all-urls.txt")
    endpoints: set[str] = set()
    api_candidates: set[str] = set()
    api_bases: set[str] = set()
    api_markers = ("/api", "/graphql", "/swagger", "/openapi", "/v1/", "/v2/", "/v3/", ".json", ".yaml", ".yml", ".xml")

    for url in urls:
        try:
            parsed = urllib.parse.urlparse(url)
        except ValueError:
            continue
        if parsed.path and parsed.path != "/":
            endpoints.add(parsed.path)
        low = url.lower()
        if any(m in low for m in api_markers):
            api_candidates.add(url)
            base = extract_base_url(url)
            if base and not cfg.is_excluded(base):
                api_bases.add(base)

    # Inclui endpoints descobertos via jsluice / xnLinkFinder
    for extra in (cfg.dirs["09_js"] / "jsluice-endpoints.txt", cfg.dirs["09_js"] / "xnlinkfinder-links.txt"):
        endpoints.update(read_lines(extra))

    write_fresh_unique(endpoints, out_dir / "endpoints.txt")
    write_fresh_unique(api_candidates, out_dir / "api-candidates.txt")
    api_bases_file = out_dir / "api-bases.txt"
    write_fresh_unique(api_bases, api_bases_file)

    # Consolida nomes de parametros (unfurl + xnLinkFinder)
    param_names: set[str] = set()
    for kp in read_lines(cfg.dirs["08_urls"] / "unfurl-keypairs.txt"):
        name = kp.split("=", 1)[0].strip()
        if name:
            param_names.add(name)
    param_names.update(read_lines(cfg.dirs["09_js"] / "xnlinkfinder-params.txt"))
    write_fresh_unique(param_names, out_dir / "param-names.txt")

    owasp_cands = classify_owasp_candidates(urls, endpoints)
    write_fresh_unique(owasp_cands["a01_idor"], out_dir / "owasp-a01-idor-access.txt")
    write_fresh_unique(owasp_cands["a01_redirect"], out_dir / "owasp-a01-open-redirect.txt")
    write_fresh_unique(owasp_cands["a03_injection"], out_dir / "owasp-a03-injection-params.txt")
    write_fresh_unique(owasp_cands["a07_auth"], out_dir / "owasp-a07-auth-endpoints.txt")
    write_fresh_unique(owasp_cands["a10_ssrf"], out_dir / "owasp-a10-ssrf-candidates.txt")
    logger.log(
        f"[11_endpoints] Candidatos OWASP -> A01-IDOR: {len(owasp_cands['a01_idor'])} | "
        f"A01-Redirect: {len(owasp_cands['a01_redirect'])} | A03-Injection: {len(owasp_cands['a03_injection'])} | "
        f"A07-Auth: {len(owasp_cands['a07_auth'])} | A10-SSRF: {len(owasp_cands['a10_ssrf'])}"
    )

    if cfg.profile != "fast" and command_exists("arjun"):
        targets = read_lines(api_bases_file) or read_lines(cfg.dirs["06_http"] / "live-urls.txt")
        if targets:
            arjun_in = out_dir / "arjun-targets.txt"
            write_fresh_unique(targets[:50], arjun_in)
            run_cmd(
                cfg, ckpt, logger, stage, "arjun",
                ["arjun", "-i", str(arjun_in), "-oJ", str(out_dir / "arjun.json"), "-t", "5"],
                timeout=2400,
            )

    logger.log(
        f"[11_endpoints] Endpoints: {len(endpoints)} | API bases: {len(api_bases)} | Param names: {len(param_names)}"
    )
    ckpt.mark_stage(stage, "DONE")


# ============================================================
# 12 — SENSITIVE FILES (.GIT/.ENV LIVE CHECK) & CONTENT DISCOVERY
# ============================================================


def stage_12_files_dirs(cfg: ReconConfig, ckpt: CheckpointManager, logger: Logger) -> None:
    stage = "12_files_dirs"
    if not cfg.force and ckpt.is_stage_done(stage):
        logger.log(f"[SKIP] {stage} ja concluida")
        return
    logger.banner("12 — EXPOSED CONFIG CHECK & CONTENT DISCOVERY")
    out_dir = cfg.dirs[stage]

    live_urls = read_lines(cfg.dirs["06_http"] / "live-urls.txt")
    bases = sorted({b for u in live_urls if (b := extract_base_url(u))})
    urls = read_lines(cfg.dirs["08_urls"] / "all-urls-unique.txt") or read_lines(cfg.dirs["08_urls"] / "all-urls.txt")

    interesting_exts = (
        ".js", ".json", ".xml", ".yaml", ".yml", ".txt", ".csv", ".pdf",
        ".zip", ".tar", ".gz", ".tgz", ".bak", ".old", ".backup", ".conf",
        ".config", ".env", ".map", ".sql", ".log", ".ini", ".toml",
    )
    interesting = [u for u in urls if u.lower().split("?", 1)[0].endswith(interesting_exts)]
    write_fresh_unique(interesting, out_dir / "interesting-files.txt")

    # Candidatos .git / .env validados ao vivo com httpx (corrige a versao antiga que nao testava!)
    sensitive_paths = (
        ".git/HEAD", ".git/config", ".gitignore",
        ".env", ".env.local", ".env.production", ".env.staging",
        ".env.backup", ".env.bak", ".env.example",
        "swagger.json", "openapi.json", "robots.txt", "sitemap.xml",
    )
    probe_urls = [f"{base}/{p}" for base in bases for p in sensitive_paths]
    probe_in = out_dir / "sensitive-candidates.txt"
    write_fresh_unique(probe_urls, probe_in)
    httpx_bin = find_pd_httpx()
    if probe_urls and httpx_bin:
        probe_jsonl = out_dir / "sensitive-live.jsonl"
        run_cmd(
            cfg, ckpt, logger, stage, "httpx-sensitive-files",
            [
                httpx_bin, "-l", str(probe_in), "-mc", "200,403", "-json", "-sc", "-cl", "-ct",
                "-timeout", "8", "-retries", "1", "-threads", str(cfg.threads),
                "-rl", str(cfg.rate_limit), "-no-color", "-duc", "-o", str(probe_jsonl),
                *cli_header_args(cfg.headers, "-H"),
            ],
            timeout=1800,
        )
        exposed: list[str] = []
        rejected = 0
        cand_hits: list[tuple[str, int, int]] = []
        if probe_jsonl.exists():
            for line in read_lines(probe_jsonl):
                try:
                    rec = json.loads(line)
                    sc = int(rec.get("status_code") or 0)
                    cl = int(rec.get("content_length") or 0)
                    u = str(rec.get("url") or "").strip()
                    if u and sc in (200, 403):
                        cand_hits.append((u, sc, cl))
                except (json.JSONDecodeError, ValueError, TypeError):
                    continue

        if cand_hits and not STOP_EVENT.is_set():
            hit_bases = sorted({b for u, _, _ in cand_hits if (b := extract_base_url(u))})
            baselines: dict[str, tuple[int, int, str]] = {}

            def _probe_baseline(base_url: str) -> tuple[str, Optional[tuple[int, int, str]]]:
                probe_u = f"{base_url}/__rb_nonexistent_{secrets.token_hex(6)}__"
                bst, _, bbody = http_fetch_bytes(probe_u, max_bytes=16384, timeout=8, extra_headers=cfg.headers)
                if bst > 0:
                    return base_url, (bst, len(bbody), hashlib.sha256(bbody).hexdigest())
                return base_url, None

            with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, max(2, cfg.jobs * 2))) as pool:
                for b_url, b_info in pool.map(_probe_baseline, hit_bases):
                    if b_info:
                        baselines[b_url] = b_info

            def _verify_hit(item: tuple[str, int, int]) -> tuple[bool, str]:
                u, sc, cl = item
                st, ct, body = http_fetch_bytes(u, max_bytes=16384, timeout=8, extra_headers=cfg.headers)
                if st == 0:
                    return False, ""
                b_url = extract_base_url(u) or ""
                ok, reason = validate_sensitive_response(u, st, ct, body, baselines.get(b_url))
                if not ok:
                    return False, ""
                tag = "200 CONFIRMED" if st == 200 else str(st)
                return True, f"[{tag}] ({len(body) or cl}B) {u}"

            with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, max(2, cfg.jobs * 2))) as pool:
                for ok, formatted in pool.map(_verify_hit, cand_hits):
                    if ok and formatted:
                        exposed.append(formatted)
                    else:
                        rejected += 1

        write_fresh_unique(exposed, out_dir / "sensitive-live.txt")
        logger.log(
            f"[12_files_dirs] Arquivos sensiveis confirmados: {len(exposed)} "
            f"(descartados por soft-404/assinatura: {rejected})"
        )

    # Descoberta focada de rotas (1 motor eficiente com auto-calibracao -ac; sem 4x redundancia)
    wordlists = resolve_wordlists(cfg)
    wl_pool = wordlists["api"] or wordlists["web"]
    api_bases = read_lines(cfg.dirs["11_endpoints"] / "api-bases.txt") or bases
    max_targets = 30 if cfg.profile == "deep" else (10 if cfg.profile == "standard" else 5)
    selected_targets = api_bases[:max_targets]

    if selected_targets and wl_pool:
        wl = wl_pool[0]
        if command_exists("ffuf"):
            for idx, base in enumerate(selected_targets, start=1):
                if STOP_EVENT.is_set():
                    break
                slug = safe_name(base)
                run_cmd(
                    cfg, ckpt, logger, stage, f"ffuf-{idx}",
                    [
                        "ffuf", "-u", f"{base}/FUZZ", "-w", str(wl), "-ac",
                        "-mc", "200,201,204,301,302,401,403,405",
                        "-t", str(min(cfg.threads, 30)), "-rate", str(cfg.rate_limit),
                        "-s", "-of", "json", "-o", str(out_dir / f"ffuf-{slug}.json"),
                        *cli_header_args(cfg.headers, "-H"),
                    ],
                    timeout=1800,
                )
        elif command_exists("dirsearch"):
            ds_in = out_dir / "dirsearch-targets.txt"
            write_fresh_unique(selected_targets, ds_in)
            run_cmd(
                cfg, ckpt, logger, stage, "dirsearch",
                [
                    "dirsearch", "-l", str(ds_in), "-w", str(wl),
                    "-f", "-i", "200,201,401,403", "-e", "json", "-t", "20",
                    "--format", "plain", "-o", str(out_dir / "dirsearch.txt"),
                ],
                timeout=3600,
            )

    ckpt.mark_stage(stage, "DONE")


# ============================================================
# 13 — EXPOSURE, TAKEOVER & MISCONFIGURATION AUDIT
# ============================================================


def stage_13_vulnerabilities(cfg: ReconConfig, ckpt: CheckpointManager, logger: Logger) -> None:
    stage = "13_vulnerabilities"
    if not cfg.force and ckpt.is_stage_done(stage):
        logger.log(f"[SKIP] {stage} ja concluida")
        return
    logger.banner("13 — TAKEOVER, NUCLEI & EXPOSURE AUDIT")
    out_dir = cfg.dirs[stage]

    # 1. Subdomain Takeover (subzy + takeover.py sobre CNAMEs / subdominios)
    cname_file = cfg.dirs["02_dns"] / "cname-hosts.txt"
    takeover_in = cname_file if cname_file.exists() and count_lines(cname_file) > 0 else cfg.dirs["01_subdomains"] / "all-subdomains.txt"
    if takeover_in.exists() and count_lines(takeover_in) > 0:
        if command_exists("subzy"):
            run_cmd(
                cfg, ckpt, logger, stage, "subzy",
                ["subzy", "run", "--targets", str(takeover_in), "--hide_fails", "--https", "--concurrency", "20", "--timeout", "10"],
                output_file=out_dir / "subzy.txt", timeout=1800, accept_nonzero=True,
            )
        tk_script = next((p for p in (SCRIPT_DIR / "takeover.py", SCRIPT_DIR / "takeover" / "takeover.py") if p.is_file()), None)
        if tk_script:
            run_cmd(
                cfg, ckpt, logger, stage, "takeover-py",
                [find_repo_python("takeover"), str(tk_script), "-l", str(takeover_in), "-o", str(out_dir / "takeover.txt"), "-T", "3", "-v"],
                timeout=1800,
            )

    # 2. Nuclei (passada focada em exposicao/misconfig + passada -as no perfil deep)
    live_urls_file = cfg.dirs["06_http"] / "live-urls.txt"
    if live_urls_file.exists() and count_lines(live_urls_file) > 0 and command_exists("nuclei"):
        nuc_focused = out_dir / "nuclei-focused.jsonl"
        nuc_err = out_dir / "nuclei-errors.log"
        run_cmd(
            cfg, ckpt, logger, stage, "nuclei-focused",
            [
                "nuclei", "-l", str(live_urls_file),
                "-tags", "exposure,misconfig,panel,takeover,token,default-login,cve,config,backup,cors,ssl,headers,ssrf,redirect,lfi,sqli,xss,xxe,ssti,idor,auth-bypass",
                "-etags", "dos,fuzz",
                "-s", "info,low,medium,high,critical,unknown",
                "-rl", str(cfg.nuclei_rl), "-c", str(cfg.nuclei_conc), "-bs", "10",
                "-timeout", "10", "-retries", "1", "-stats", "-si", "15", "-duc",
                "-jsonl", "-o", str(nuc_focused), "-elog", str(nuc_err), "-no-color",
                *cli_header_args(cfg.headers, "-H"),
            ],
            timeout=7200,
        )
        all_jsonl: list[str] = read_lines(nuc_focused)
        if cfg.profile == "deep" and not STOP_EVENT.is_set():
            nuc_deep = out_dir / "nuclei-deep.jsonl"
            run_cmd(
                cfg, ckpt, logger, stage, "nuclei-deep",
                [
                    "nuclei", "-l", str(live_urls_file), "-as", "-etags", "dos,fuzz",
                    "-s", "low,medium,high,critical,unknown",
                    "-rl", str(cfg.nuclei_rl), "-c", str(cfg.nuclei_conc), "-bs", "10",
                    "-timeout", "10", "-retries", "1", "-stats", "-si", "15", "-duc",
                    "-jsonl", "-o", str(nuc_deep), "-elog", str(nuc_err), "-no-color",
                    *cli_header_args(cfg.headers, "-H"),
                ],
                timeout=10800,
            )
            all_jsonl.extend(read_lines(nuc_deep))

        if all_jsonl:
            merged_jsonl = out_dir / "nuclei.jsonl"
            write_fresh_unique(all_jsonl, merged_jsonl)
            tsv_rows: set[str] = set()
            for line in read_lines(merged_jsonl):
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                matched = str(rec.get("matched-at") or rec.get("host") or "")
                info = rec.get("info") or {}
                sev = str(info.get("severity") or "unknown").lower()
                name = str(info.get("name") or rec.get("template") or "")
                tid = str(rec.get("template-id") or "")
                tsv_rows.add(f"{sev}\t{tid}\t{name}\t{matched}")
            save_unique(tsv_rows, out_dir / "nuclei-findings.tsv", cfg.dirs["diffs"] / "new-nuclei.txt")
            logger.log(f"[13_vulnerabilities] Nuclei findings unicos: {len(tsv_rows)}")

    # 3. Funil de reflexao em parametros (apenas URLs unicas com query string -> reflexao -> verificacao)
    params_file = cfg.dirs["08_urls"] / "params-urls.txt"
    if params_file.exists() and count_lines(params_file) > 0:
        reflected_urls: set[str] = set()
        gxss_bin = "Gxss" if command_exists("Gxss") else ("gxss" if command_exists("gxss") else "")
        if gxss_bin:
            gx_out = out_dir / "gxss.txt"
            run_cmd(
                cfg, ckpt, logger, stage, "gxss",
                [gxss_bin, "-c", "50", "-o", str(gx_out)],
                stdin_file=params_file, timeout=1800, accept_nonzero=True,
            )
            reflected_urls.update(u for u in read_lines(gx_out) if u.startswith(("http://", "https://")))
        if command_exists("kxss"):
            kx_out = out_dir / "kxss.txt"
            run_cmd(
                cfg, ckpt, logger, stage, "kxss",
                ["kxss"],
                output_file=kx_out, stdin_file=params_file, timeout=1800, accept_nonzero=True,
            )
            reflected_urls.update(URL_RE.findall(kx_out.read_text(encoding="utf-8", errors="ignore") if kx_out.exists() else ""))

        if reflected_urls and command_exists("dalfox"):
            refl_file = out_dir / "reflected-candidates.txt"
            write_fresh_unique(reflected_urls, refl_file)
            run_cmd(
                cfg, ckpt, logger, stage, "dalfox",
                ["dalfox", "file", str(refl_file), "--silence", "--worker", "5", "--timeout", "10", "--retry", "1", "-o", str(out_dir / "dalfox.txt")],
                timeout=3600, accept_nonzero=True,
            )

    # 4. Nikto apenas no perfil deep (limitado a 25 hosts)
    if cfg.profile == "deep" and command_exists("nikto") and live_urls_file.exists():
        nikto_dir = out_dir / "nikto"
        nikto_dir.mkdir(parents=True, exist_ok=True)
        for idx, url in enumerate(read_lines(live_urls_file)[:25], start=1):
            if STOP_EVENT.is_set():
                break
            run_cmd(cfg, ckpt, logger, stage, f"nikto-{idx}", ["nikto", "-h", url], output_file=nikto_dir / f"{safe_name(url)}.txt", timeout=1800, accept_nonzero=True)

    ckpt.mark_stage(stage, "DONE")


# ============================================================
# 14 — CONSOLIDATED MARKDOWN REPORT
# ============================================================


def stage_14_reports(cfg: ReconConfig, ckpt: CheckpointManager, logger: Logger) -> None:
    stage = "14_reports"
    logger.banner("14 — CONSOLIDATED REPORT")
    d = cfg.dirs
    metrics = [
        ("Subdominios (total)", d["01_subdomains"] / "all-subdomains.txt"),
        ("Hosts resolvidos (DNS)", d["02_dns"] / "resolved-hosts.txt"),
        ("Hosts com CNAME", d["02_dns"] / "cname-hosts.txt"),
        ("IPv4 unicos", d["03_ips"] / "ipv4.txt"),
        ("IPv4 CDN/Proxy ignorados", d["03_ips"] / "cdn-ips.tsv"),
        ("IPv4 origem direta (nao-CDN)", d["03_ips"] / "non-cdn-ips.txt"),
        ("Hosts origem direta (nao-CDN)", d["03_ips"] / "non-cdn-hosts.txt"),
        ("Hosts atras de CDN/Proxy", d["03_ips"] / "cdn-hosts.tsv"),
        ("Portas abertas (host:porta)", d["04_ports"] / "open-ports.txt"),
        ("URLs HTTP vivas", d["06_http"] / "live-urls.txt"),
        ("URLs HTTP 200", d["06_http"] / "live-200.txt"),
        ("Ativos prioritarios", d["06_http"] / "urgent-priorities.txt"),
        ("Auditoria passiva headers/CORS/TLS", d["06_http"] / "security-headers-audit.tsv"),
        ("URLs coletadas (total)", d["08_urls"] / "all-urls.txt"),
        ("URLs unicas (uro)", d["08_urls"] / "all-urls-unique.txt"),
        ("URLs com parametros", d["08_urls"] / "params-urls.txt"),
        ("Arquivos JS ativos", d["09_js"] / "js-urls-live.txt"),
        ("Secrets consolidados (unicos)", d["10_secrets"] / "secrets-consolidated.tsv"),
        ("Endpoints extraidos", d["11_endpoints"] / "endpoints.txt"),
        ("API bases", d["11_endpoints"] / "api-bases.txt"),
        ("Candidatos OWASP A01 (IDOR/Acesso)", d["11_endpoints"] / "owasp-a01-idor-access.txt"),
        ("Candidatos OWASP A01 (Open Redirect)", d["11_endpoints"] / "owasp-a01-open-redirect.txt"),
        ("Candidatos OWASP A03 (Injection)", d["11_endpoints"] / "owasp-a03-injection-params.txt"),
        ("Superficie OWASP A07 (Auth)", d["11_endpoints"] / "owasp-a07-auth-endpoints.txt"),
        ("Candidatos OWASP A10 (SSRF)", d["11_endpoints"] / "owasp-a10-ssrf-candidates.txt"),
        ("Arquivos sensiveis (200/403)", d["12_files_dirs"] / "sensitive-live.txt"),
        ("Nuclei findings", d["13_vulnerabilities"] / "nuclei-findings.tsv"),
        ("Subzy findings", d["13_vulnerabilities"] / "subzy.txt"),
        ("Dalfox findings", d["13_vulnerabilities"] / "dalfox.txt"),
    ]

    # Quebra de severidades do Nuclei
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "unknown": 0}
    for row in read_lines(d["13_vulnerabilities"] / "nuclei-findings.tsv"):
        sev = row.split("\t", 1)[0].lower()
        sev_counts[sev] = sev_counts.get(sev, 0) + 1

    lines = [
        f"# Deep Recon Report — `{cfg.target}`",
        "",
        f"- **Gerado em:** `{now_str()}`",
        f"- **Run ID:** `{cfg.run_id}`",
        f"- **Perfil:** `{cfg.profile}` | **Paralelo:** `{cfg.parallel}` (jobs=`{cfg.jobs}`)",
        f"- **Diretorio base:** `{cfg.output_dir}`",
        "",
        "## Resumo Consolidado",
        "",
        "| Categoria | Quantidade | Arquivo |",
        "|---|---:|---|",
    ]
    for label, path in metrics:
        lines.append(f"| {label} | {count_lines(path)} | `{path.relative_to(cfg.output_dir)}` |")

    lines.extend([
        "",
        "## Severidades Nuclei",
        "",
        "| Critical | High | Medium | Low | Info | Unknown |",
        "|---:|---:|---:|---:|---:|---:|",
        f"| {sev_counts['critical']} | {sev_counts['high']} | {sev_counts['medium']} | {sev_counts['low']} | {sev_counts['info']} | {sev_counts['unknown']} |",
        "",
    ])

    owasp_audit_counts: dict[str, int] = {"A01": 0, "A02": 0, "A05": 0, "A07": 0}
    for row in read_lines(d["06_http"] / "security-headers-audit.tsv"):
        cat = row.split("\t", 1)[0].strip().upper()
        if cat in owasp_audit_counts:
            owasp_audit_counts[cat] += 1

    lines.extend([
        "## Resumo OWASP (Passivo + Triagem)",
        "",
        "| Categoria | Achados Passivos / Evidencias | Candidatos para Revisao |",
        "|---|---:|---:|",
        f"| **A01 — Broken Access Control** | {owasp_audit_counts['A01']} (`security-headers-audit.tsv`) | {count_lines(d['11_endpoints'] / 'owasp-a01-idor-access.txt') + count_lines(d['11_endpoints'] / 'owasp-a01-open-redirect.txt')} (IDOR/Redirect) |",
        f"| **A02 — Cryptographic Failures** | {owasp_audit_counts['A02']} (TLS/HSTS/Cookies) + {count_lines(d['10_secrets'] / 'secrets-consolidated.tsv')} (Secrets) | {count_lines(d['12_files_dirs'] / 'sensitive-live.txt')} (Arquivos sensiveis) |",
        f"| **A03 — Injection** | {count_lines(d['13_vulnerabilities'] / 'dalfox.txt')} (Dalfox) | {count_lines(d['11_endpoints'] / 'owasp-a03-injection-params.txt')} (`owasp-a03-injection-params.txt`) |",
        f"| **A05 — Security Misconfiguration** | {owasp_audit_counts['A05']} (Headers/CORS) + {count_lines(d['13_vulnerabilities'] / 'nuclei-findings.tsv')} (Nuclei) + {count_lines(d['13_vulnerabilities'] / 'subzy.txt')} (Subzy) | {count_lines(d['12_files_dirs'] / 'sensitive-live.txt')} (Exposicoes) |",
        f"| **A06 — Outdated Components** | {count_lines(d['07_technologies'] / 'httpx-technologies.txt')} (Tecnologias) | {count_lines(d['13_vulnerabilities'] / 'nuclei-findings.tsv')} (Nuclei/CVEs) |",
        f"| **A07 — Auth Failures** | {owasp_audit_counts['A07']} (Cookies) | {count_lines(d['11_endpoints'] / 'owasp-a07-auth-endpoints.txt')} (`owasp-a07-auth-endpoints.txt`) |",
        f"| **A10 — SSRF** | — | {count_lines(d['11_endpoints'] / 'owasp-a10-ssrf-candidates.txt')} (`owasp-a10-ssrf-candidates.txt`) |",
        "",
        f"## Novos Ativos Nesta Execucao (Run `{cfg.run_id}`)",
        "",
        "| Tipo | Novos |",
        "|---|---:|",
    ])
    for label, fname in (
        ("Subdominios", "new-subdomains.txt"),
        ("Resolvidos DNS", "new-resolved.txt"),
        ("IPv4", "new-ips.txt"),
        ("URLs HTTP", "new-http.txt"),
        ("URLs coletadas", "new-urls.txt"),
        ("URLs JS", "new-js.txt"),
        ("Nuclei findings", "new-nuclei.txt"),
    ):
        lines.append(f"| {label} | {count_lines(d['diffs'] / fname)} |")

    sec_summary = d["10_secrets"] / "SECRETS_SUMMARY.md"
    if sec_summary.exists():
        lines.extend(["", "---", "", sec_summary.read_text(encoding="utf-8", errors="ignore").strip()])

    techs = read_lines(d["07_technologies"] / "httpx-technologies.txt")
    if techs:
        lines.extend(["", "## Tecnologias Detectadas (httpx)", ""])
        lines.extend(f"- `{t}`" for t in techs[:80])

    write_text(cfg.report_path, "\n".join(lines) + "\n")
    ckpt.mark_stage(stage, "DONE")
    logger.log(f"[OK] Relatorio consolidado salvo em: {cfg.report_path}")


# ============================================================
# ORQUESTRADOR, STATUS & CLI
# ============================================================


STAGE_LIST: list[tuple[str, Callable[[ReconConfig, CheckpointManager, Logger], None]]] = [
    ("01_subdomains", stage_01_subdomains),
    ("02_dns", stage_02_dns),
    ("03_ips", stage_03_ips),
    ("04_ports", stage_04_ports),
    ("05_services", stage_05_services),
    ("06_http", stage_06_http),
    ("07_technologies", stage_07_technologies),
    ("08_urls", stage_08_urls),
    ("09_js", stage_09_js),
    ("10_secrets", stage_10_secrets),
    ("11_endpoints", stage_11_endpoints),
    ("12_files_dirs", stage_12_files_dirs),
    ("13_vulnerabilities", stage_13_vulnerabilities),
    ("14_reports", stage_14_reports),
]

STAGE_ALIASES: dict[str, str] = {
    "subdomains": "01_subdomains", "subs": "01_subdomains",
    "dns": "02_dns", "ips": "03_ips", "cdn": "03_ips",
    "ports": "04_ports", "naabu": "04_ports",
    "services": "05_services", "tls": "05_services", "tlsx": "05_services",
    "http": "06_http", "httpx": "06_http", "screenshots": "06_http",
    "tech": "07_technologies", "technologies": "07_technologies", "waf": "07_technologies",
    "urls": "08_urls", "katana": "08_urls", "gau": "08_urls", "uro": "08_urls",
    "js": "09_js", "jsluice": "09_js",
    "secrets": "10_secrets", "gitleaks": "10_secrets", "kingfisher": "10_secrets",
    "endpoints": "11_endpoints", "api": "11_endpoints", "params": "11_endpoints",
    "files": "12_files_dirs", "dirs": "12_files_dirs",
    "vulns": "13_vulnerabilities", "nuclei": "13_vulnerabilities", "takeover": "13_vulnerabilities",
    "report": "14_reports", "reports": "14_reports", "final": "14_reports",
}


def resolve_stage_name(name: Optional[str]) -> Optional[str]:
    if not name:
        return None
    key = name.strip().lower()
    valid = {s for s, _ in STAGE_LIST}
    if key in valid:
        return key
    return STAGE_ALIASES.get(key)


def print_status(cfg: ReconConfig) -> None:
    print(f"Alvo:      {cfg.target}")
    print(f"Diretorio: {cfg.output_dir}")
    if not cfg.checkpoint_path.exists():
        print("Estado:    nenhum checkpoint encontrado ainda.")
        return
    data = json.loads(cfg.checkpoint_path.read_text(encoding="utf-8", errors="ignore"))
    print(f"Iniciado:  {data.get('started', '-')}")
    print(f"Atualizado:{data.get('updated', '-')}\n")
    print("Etapas:")
    for stage_name, _ in STAGE_LIST:
        st = (data.get("stages") or {}).get(stage_name, {}).get("status", "PENDING")
        print(f"  {stage_name:<22} {st}")
    sec = cfg.dirs["10_secrets"] / "SECRETS_SUMMARY.md"
    if sec.exists():
        print("\n" + sec.read_text(encoding="utf-8", errors="ignore"))


def _signal_handler(signum, frame) -> None:
    STOP_EVENT.set()
    with PRINT_LOCK:
        print(f"\n[{now_str()}] [INTERRUPT] Sinal {signum} recebido. Encerrando ferramentas em execucao e preservando checkpoint...", flush=True)


def build_arg_parser() -> argparse.ArgumentParser:
    epilog = """Exemplos de uso:
  python3 reconbot.py --install-only                              # instala/atualiza todas as ferramentas
  python3 reconbot.py exemplo.com                                 # instala/atualiza + recon padrao paralelo
  python3 reconbot.py exemplo.com --fast --no-update              # modo rapido, instala so ausentes
  python3 reconbot.py exemplo.com --deep --exclude out_scope.txt  # modo profundo com filtro de escopo
  python3 reconbot.py exemplo.com --only secrets --skip-install   # roda so os 8 scanners de secrets
  python3 reconbot.py exemplo.com --reset-failed --skip-install   # retoma reexecutando so o que falhou
  python3 reconbot.py exemplo.com --status                        # mostra progresso do checkpoint
  python3 reconbot.py exemplo.com --skip-cdn-http --skip-install  # ignora Cloudflare/CDNs tambem no HTTP
  python3 reconbot.py exemplo.com --skip-tools nmap,ffuf --skip-install  # pula ferramentas especificas
  python3 reconbot.py exemplo.com --nmap --skip-install           # ativa Nmap (desativado por padrao)
  python3 reconbot.py exemplo.com -H "Authorization: Bearer ..." --cookie "sid=..." --skip-install

Etapas (e aliases para --only / --start):
  01_subdomains (subdomains, subs)     08_urls (urls, katana, gau, uro)
  02_dns (dns)                         09_js (js, jsluice)
  03_ips (ips, cdn)                    10_secrets (secrets, gitleaks, kingfisher)
  04_ports (ports, naabu)              11_endpoints (endpoints, api, params)
  05_services (services, tls, tlsx)    12_files_dirs (files, dirs)
  06_http (http, httpx, screenshots)   13_vulnerabilities (vulns, nuclei, takeover)
  07_technologies (tech, waf)          14_reports (report, final)

Variaveis de ambiente opcionais:
  GITGUARDIAN_API_KEY=<chave>  (para ggshield na etapa 10_secrets)
  PDCP_API_KEY=<chave>         (para chaos na etapa 01_subdomains)
"""
    p = argparse.ArgumentParser(
        prog="reconbot.py",
        description="Unified Authorized Deep Reconnaissance & Secret Exposure Pipeline (Python 3 stdlib)",
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("target", nargs="?", help="Dominio alvo (FQDN, ex: exemplo.com)")
    p.add_argument("--install-only", action="store_true", help="Instala/atualiza apenas o nucleo enxuto de ferramentas e encerra")
    p.add_argument("--install-extras", action="store_true", help="Inclui extras opcionais pesados (chromium, gowitness, massdns, puredns, etc.)")
    p.add_argument("--no-update", action="store_true", help="Instala apenas ferramentas ausentes (nao atualiza existentes)")
    p.add_argument("--skip-install", action="store_true", help="Pula verificacao/instalacao de dependencias")
    p.add_argument("--verbose-install", action="store_true", help="Exibe saida detalhada da instalacao em tempo real")
    p.add_argument("--status", action="store_true", help="Exibe estado do checkpoint e contagens sem executar")
    p.add_argument("--only", dest="only_stage", help="Executa apenas uma etapa (ex: 10_secrets, secrets, js, dns, nuclei)")
    p.add_argument("--start", dest="start_stage", help="Inicia a partir de uma etapa especifica ate o final")
    p.add_argument("--reset-failed", action="store_true", help="Limpa checkpoints FAILED/RUNNING antes de executar")
    p.add_argument("--force", action="store_true", help="Ignora checkpoints DONE e reexecuta etapas selecionadas")
    p.add_argument("--profile", choices=("fast", "standard", "deep"), default="standard", help="Perfil de profundidade")
    p.add_argument("--fast", action="store_true", help="Atalho para --profile fast")
    p.add_argument("--deep", action="store_true", help="Atalho para --profile deep")
    p.add_argument("--exclude", type=Path, help="Arquivo com dominios/IPs fora de escopo (1 por linha)")
    p.add_argument("--jobs", type=int, default=4, help="Maximo de ferramentas em paralelo (padrao: 4)")
    p.add_argument("--threads", type=int, default=30, help="Threads internas por ferramenta (padrao: 30)")
    p.add_argument("--rate-limit", type=int, default=50, help="Rate limit HTTP/DNS base (padrao: 50)")
    p.add_argument("--nuclei-rl", type=int, default=20, help="Rate limit do Nuclei (padrao: 20)")
    p.add_argument("--nuclei-conc", type=int, default=15, help="Concorrencia do Nuclei (padrao: 15)")
    p.add_argument("--no-parallel", action="store_true", help="Forca execucao 100%% sequencial")
    p.add_argument("--output-dir", type=Path, help="Diretorio de saida personalizado")
    p.add_argument("--seclists", type=Path, help="Caminho para SecLists local")
    p.add_argument("--max-js-files", type=int, default=500, help="Limite de arquivos JS baixados (padrao: 500)")
    p.add_argument("--max-js-bytes", type=int, default=5_242_880, help="Tamanho maximo por arquivo JS em bytes (padrao: 5MB)")
    p.add_argument("--kingfisher-validate", action="store_true", help="Habilita validacao ativa de chaves no Kingfisher")
    p.add_argument("--trufflehog-verify", action="store_true", help="Habilita verificacao ativa de chaves no TruffleHog")
    p.add_argument("--include-cdn", action="store_true", help="Inclui IPs de Cloudflare/CDNs/proxies no scan de portas e servicos (padrao: ignorados)")
    p.add_argument("--skip-cdn-http", action="store_true", help="Pula tambem o probing HTTP (06_http) em hosts atras de Cloudflare/CDNs/proxies")
    p.add_argument("--nmap", "--enable-nmap", dest="enable_nmap", action="store_true", help="Ativa service fingerprinting com Nmap na etapa 05_services (desativado por padrao)")
    p.add_argument("-H", "--header", action="append", default=[], help="Header HTTP customizado (repetivel, ex: -H 'Authorization: Bearer ...')")
    p.add_argument("--cookie", help="Cookie HTTP para testes autenticados (equivalente a -H 'Cookie: ...')")
    p.add_argument("--skip-tools", action="append", default=[], help="Ferramentas a pular (virgula ou repetido, ex: --skip-tools nmap,ffuf)")
    p.add_argument("--skip-stages", action="append", default=[], help="Etapas a pular por nome ou alias (ex: --skip-stages ports,services)")
    return p


def main(argv: Optional[list[str]] = None) -> int:
    enrich_path()
    signal.signal(signal.SIGINT, _signal_handler)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _signal_handler)

    parser = build_arg_parser()
    args = parser.parse_args(argv)

    profile = "deep" if args.deep else ("fast" if args.fast else args.profile)
    if args.exclude and not args.exclude.is_file():
        print(f"[ERRO] Arquivo --exclude nao encontrado: {args.exclude}", file=sys.stderr)
        return 2

    if args.install_only:
        out_dir = args.output_dir or (SCRIPT_DIR / "recon_results" / "_install")
        cfg = ReconConfig(
            target="install",
            output_dir=out_dir,
            profile=profile,
            install_only=True,
            update_tools=not args.no_update,
            verbose_install=args.verbose_install,
            install_extras=args.install_extras,
        )
        cfg.init_dirs(create=False)
        cfg.dirs["14_reports"].mkdir(parents=True, exist_ok=True)
        logger = Logger(cfg.install_log)
        ToolInstaller(cfg, logger).run_all()
        return 0

    if not args.target:
        parser.print_help()
        return 2

    target = args.target.strip().lower()
    if not FQDN_RE.match(target):
        print("[ERRO] Alvo invalido. Informe apenas um dominio FQDN, ex: exemplo.com", file=sys.stderr)
        return 2

    only_stage = resolve_stage_name(args.only_stage)
    if args.only_stage and not only_stage:
        valid = ", ".join(s for s, _ in STAGE_LIST)
        print(f"[ERRO] Etapa desconhecida para --only: {args.only_stage}\nValidas: {valid}", file=sys.stderr)
        return 2

    start_stage = resolve_stage_name(args.start_stage)
    if args.start_stage and not start_stage:
        valid = ", ".join(s for s, _ in STAGE_LIST)
        print(f"[ERRO] Etapa desconhecida para --start: {args.start_stage}\nValidas: {valid}", file=sys.stderr)
        return 2

    skip_tools: set[str] = set()
    for raw_item in args.skip_tools:
        for tok in raw_item.split(","):
            tok = tok.strip().lower()
            if tok:
                skip_tools.add(tok)

    skip_stages: set[str] = set()
    for raw_item in args.skip_stages:
        for tok in raw_item.split(","):
            tok = tok.strip()
            if not tok:
                continue
            resolved = resolve_stage_name(tok)
            if not resolved:
                valid = ", ".join(s for s, _ in STAGE_LIST)
                print(f"[ERRO] Etapa desconhecida para --skip-stages: {tok}\nValidas: {valid}", file=sys.stderr)
                return 2
            skip_stages.add(resolved)

    custom_headers = [h.strip() for h in args.header if h.strip()]
    if args.cookie and args.cookie.strip():
        custom_headers.append(f"Cookie: {args.cookie.strip()}")

    out_dir = args.output_dir or (SCRIPT_DIR / "recon_results" / safe_name(target))
    cfg = ReconConfig(
        target=target,
        output_dir=out_dir,
        profile=profile,
        jobs=max(1, args.jobs),
        threads=max(1, args.threads),
        rate_limit=max(1, args.rate_limit),
        nuclei_rl=max(1, args.nuclei_rl),
        nuclei_conc=max(1, args.nuclei_conc),
        parallel=not args.no_parallel,
        skip_install=args.skip_install,
        update_tools=not args.no_update,
        verbose_install=args.verbose_install,
        install_extras=args.install_extras,
        force=args.force,
        reset_failed=args.reset_failed,
        only_stage=only_stage,
        start_stage=start_stage,
        status_only=args.status,
        exclude_file=args.exclude,
        seclists_dir=args.seclists,
        max_js_files=max(1, args.max_js_files),
        max_js_bytes=max(1024, args.max_js_bytes),
        kingfisher_validate=args.kingfisher_validate,
        trufflehog_verify=args.trufflehog_verify,
        skip_cdn_services=not args.include_cdn,
        skip_cdn_http=args.skip_cdn_http,
        enable_nmap=args.enable_nmap,
        headers=custom_headers,
        skip_tools=skip_tools,
        skip_stages=skip_stages,
    )

    if cfg.status_only:
        cfg.init_dirs(create=False)
        print_status(cfg)
        return 0

    cfg.init_dirs(create=True)
    logger = Logger(cfg.dirs["14_reports"] / "recon.log")
    ckpt = CheckpointManager(cfg.checkpoint_path, target)

    if cfg.reset_failed:
        cleared = ckpt.reset_failed()
        logger.log(f"[CHECKPOINT] {cleared} entradas FAILED/RUNNING limpas.")

    skip_summary = []
    if cfg.skip_tools:
        skip_summary.append(f"tools={','.join(sorted(cfg.skip_tools))}")
    if cfg.skip_stages:
        skip_summary.append(f"stages={','.join(sorted(cfg.skip_stages))}")
    skip_line = f"\nSKIP:    {' | '.join(skip_summary)}" if skip_summary else ""
    hdr_line = f"\nHEADERS: {len(cfg.headers)} configurados" if cfg.headers else ""
    logger.banner(
        f"RECONBOT UNIFIED\n"
        f"TARGET:  {cfg.target}\n"
        f"OUTPUT:  {cfg.output_dir}\n"
        f"PROFILE: {cfg.profile} | PARALLEL={cfg.parallel} (jobs={cfg.jobs}){skip_line}{hdr_line}"
    )

    if not cfg.skip_install:
        ToolInstaller(cfg, logger).run_all()
    else:
        logger.log("[INFO] Preflight de dependencias pulado (--skip-install).")

    # Registra referencias das wordlists encontradas sem copia-las
    wls = resolve_wordlists(cfg)
    for cat, paths in wls.items():
        if paths:
            write_text(cfg.dirs["00_wordlists"] / f"wordlists-{cat}.txt", "\n".join(str(p) for p in paths) + "\n")

    if cfg.only_stage:
        fn = dict(STAGE_LIST)[cfg.only_stage]
        fn(cfg, ckpt, logger)
        return 130 if STOP_EVENT.is_set() else 0

    started = cfg.start_stage is None
    total_stages = len(STAGE_LIST)
    for stage_idx, (name, fn) in enumerate(STAGE_LIST, start=1):
        if STOP_EVENT.is_set():
            break
        if not started:
            if name == cfg.start_stage:
                started = True
            else:
                continue
        if name in cfg.skip_stages:
            logger.log(f"[SKIP] [{stage_idx}/{total_stages}] {name} pulada via --skip-stages")
            continue
        logger.log(f"[ETAPA {stage_idx}/{total_stages}] {name}")
        try:
            fn(cfg, ckpt, logger)
        except Exception as exc:
            logger.log(f"[FATAL STAGE ERROR] {name}: {exc}")
            ckpt.mark_stage(name, "FAILED", reason=str(exc))
            break

    ckpt.save()
    if STOP_EVENT.is_set():
        logger.log("[INTERRUPTED] Execucao interrompida. Reexecute o mesmo comando para retomar do checkpoint.")
        return 130
    logger.log(f"[✓] Pipeline concluido. Relatorio: {cfg.report_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
