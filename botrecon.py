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
import base64
import concurrent.futures
import email.utils
import hashlib
import ipaddress
import json
import math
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


AGENTIC_SENSITIVE_PATHS: tuple[str, ...] = (
    ".well-known/agent.json",
    ".well-known/agent-card.json",
    ".well-known/ai-plugin.json",
    "v1/models",
    "v1/assistants",
    "v1/files",
    "api/tags",
    "api/ps",
    "mcp",
    "mcp/sse",
    "collections",
    "api/v1/collections",
    "v1/schema",
)

DIAGNOSTIC_SENSITIVE_PATHS: tuple[str, ...] = (
    "actuator/health",
    "actuator/env",
    "actuator/mappings",
    "metrics",
    "healthz",
    "debug/vars",
    "graphql",
    "api/graphql",
    "v1/graphql",
    ".well-known/openid-configuration",
    ".well-known/jwks.json",
    ".well-known/apple-app-site-association",
    ".well-known/assetlinks.json",
)

AI_SECRET_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("ASI03", "openai-api-key", re.compile(r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}\b")),
    ("ASI03", "anthropic-api-key", re.compile(r"\bsk-ant-api03-[A-Za-z0-9_-]{20,}\b")),
    ("ASI03", "google-ai-key", re.compile(r"\bAIzaSy[0-9A-Za-z_-]{33}\b")),
    ("ASI03", "huggingface-token", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    ("ASI03", "groq-api-key", re.compile(r"\bgsk_[A-Za-z0-9]{40,}\b")),
    ("ASI03", "perplexity-api-key", re.compile(r"\bpplx-[A-Za-z0-9]{32,}\b")),
    ("ASI03", "xai-api-key", re.compile(r"\bxai-[A-Za-z0-9]{40,}\b")),
    ("ASI03", "replicate-token", re.compile(r"\br8_[A-Za-z0-9]{30,}\b")),
    ("ASI03", "langsmith-api-key", re.compile(r"\blsv2_(?:pt|sk)_[a-f0-9]{32}_[a-f0-9]{10}\b")),
)


_PLACEHOLDER_MARKERS: tuple[str, ...] = (
    "example", "dummy", "placeholder", "your_", "your-", "sample",
    "changeme", "replace_me", "insert_", "fake_", "mock_", "xxxx",
    "000000", "123456", "abcdef", "test_key", "testkey",
)


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy (bits/char) to filter low-entropy placeholder strings."""
    if not value:
        return 0.0
    freq: dict[str, int] = {}
    for ch in value:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def is_placeholder_secret(value: str, min_entropy: float = 3.0) -> bool:
    """Return True if value looks like a placeholder/example or has very low entropy."""
    v = value.strip()
    if len(v) < 12:
        return True
    low = v.lower()
    if any(m in low for m in _PLACEHOLDER_MARKERS):
        return True
    if len(set(v)) <= 4:
        return True
    if "://" not in v and shannon_entropy(v) < min_entropy:
        return True
    return False


def extract_secret_context(text: str, pos: int) -> str:
    """Extract nearby variable/key name (e.g. NEXT_PUBLIC_*, SECRET_*) before a match."""
    window = text[max(0, pos - 64):pos]
    m = re.search(r"([A-Za-z_][A-Za-z0-9_.-]{2,48})\s*[:=]\s*[\"'`]?\s*$", window)
    return m.group(1) if m else ""


def inspect_jwt_passive(token: str) -> tuple[str, str]:
    """Passively decode JWT payload (Base64URL) to classify role/issuer/expiration without network calls."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        return "LIKELY", "jwt"
    try:
        pad = "=" * (-len(parts[1]) % 4)
        payload_raw = base64.urlsafe_b64decode(parts[1] + pad)
        payload = json.loads(payload_raw.decode("utf-8", errors="ignore"))
        if not isinstance(payload, dict):
            return "LIKELY", "jwt"
    except Exception:
        return "LIKELY", "jwt"

    role = str(payload.get("role") or "").strip().lower()
    iss = str(payload.get("iss") or "").strip()[:40]
    exp = payload.get("exp")
    exp_tag = ""
    if isinstance(exp, (int, float)):
        exp_tag = "expired" if exp < time.time() else "active"

    meta_parts = [p for p in (f"role={role}" if role else "", f"iss={iss}" if iss else "", exp_tag) if p]
    meta = ",".join(meta_parts) or "jwt-decoded"
    if role in ("service_role", "admin", "supabase_admin"):
        return "CONFIRMED", meta
    if role == "anon":
        return "INFO", meta
    return "LIKELY", meta


def extract_openapi_endpoints(base_url: str, body: bytes) -> list[str]:
    """Parse confirmed OpenAPI/Swagger JSON and extract concrete METHOD path (params) entries."""
    try:
        obj = json.loads(body.decode("utf-8", errors="ignore"))
    except Exception:
        return []
    if not isinstance(obj, dict) or not isinstance(obj.get("paths"), dict):
        return []
    results: set[str] = set()
    base = base_url.rstrip("/")
    valid_methods = {"get", "post", "put", "patch", "delete", "head", "options"}
    for path_key, path_item in obj["paths"].items():
        if not isinstance(path_key, str) or not isinstance(path_item, dict):
            continue
        p_norm = path_key if path_key.startswith("/") else "/" + path_key
        for method, op in path_item.items():
            ml = str(method).lower()
            if ml not in valid_methods:
                continue
            params: list[str] = []
            if isinstance(op, dict) and isinstance(op.get("parameters"), list):
                for prm in op["parameters"]:
                    if isinstance(prm, dict) and prm.get("name"):
                        params.append(str(prm["name"]))
            suffix = f" [params: {','.join(params[:12])}]" if params else ""
            results.add(f"{ml.upper()} {base}{p_norm}{suffix}")
    return sorted(results)


def analyze_local_sourcemaps(js_dir: Path) -> list[str]:
    """Extract original non-vendor source paths from downloaded .map files."""
    if not js_dir.is_dir():
        return []
    sources: set[str] = set()
    for mf in sorted(js_dir.glob("*.map")):
        try:
            data = json.loads(mf.read_bytes()[:4_194_304].decode("utf-8", errors="ignore"))
        except Exception:
            continue
        if not isinstance(data, dict) or not isinstance(data.get("sources"), list):
            continue
        for src in data["sources"]:
            s = str(src).strip()
            if not s or "node_modules" in s.lower() or "webpack/runtime" in s.lower():
                continue
            sources.add(f"{mf.name}\t{s}")
    return sorted(sources)


def deduplicate_urls_semantically(urls: Iterable[str]) -> list[str]:
    """Deduplicate URLs by normalizing numeric IDs and UUIDs in path segments."""
    uuid_re = re.compile(r"/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=/|$)", re.I)
    num_re = re.compile(r"/\d+(?=/|$)")
    seen_sigs: set[str] = set()
    kept: list[str] = []
    for u in urls:
        u_s = str(u).strip()
        if not u_s:
            continue
        try:
            parsed = urllib.parse.urlparse(u_s)
        except ValueError:
            continue
        norm_path = num_re.sub("/{id}", uuid_re.sub("/{uuid}", parsed.path or ""))
        q_keys = sorted({k.strip().lower() for k, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True) if k.strip()})
        sig = f"{parsed.scheme}://{parsed.netloc}{norm_path}?{','.join(q_keys)}"
        if sig in seen_sigs:
            continue
        seen_sigs.add(sig)
        kept.append(u_s)
    return sorted(kept)


def detect_dangling_cnames(dns_jsonl: Path, max_checks: int = 200) -> set[str]:
    """Check CNAME targets from dnsx.jsonl for NXDOMAIN/unresolvable dangling records."""
    rows: set[str] = set()
    if not dns_jsonl.exists():
        return rows

    pairs: set[tuple[str, str]] = set()
    for line in read_lines(dns_jsonl):
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        host = normalize_host(str(rec.get("host") or ""))
        if not host:
            continue
        for c in rec.get("cname") or []:
            target = normalize_host(str(c))
            if target and target != host:
                pairs.add((host, target))

    def _check_pair(pair: tuple[str, str]) -> Optional[str]:
        host, target = pair
        try:
            socket.getaddrinfo(target, None)
            return None
        except socket.gaierror:
            return f"CONFIRMED\t{host}\t{target}\tNXDOMAIN/unresolvable-cname-target"
        except OSError:
            return None

    checked = sorted(pairs)[:max_checks]
    if checked:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            for res in pool.map(_check_pair, checked):
                if res:
                    rows.add(res)
    return rows



def scan_js_for_ai_secrets(
    local_js: Iterable[Path],
    manifest_map: dict[str, str],
) -> list[tuple[str, str, str, str, str]]:
    """Scan local JS/map bundles for AI/LLM provider credentials (OWASP ASI03 / LLM02) with entropy/placeholder filtering."""
    hits: list[tuple[str, str, str, str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for jf in local_js:
        try:
            text = jf.read_bytes()[:2_097_152].decode("utf-8", errors="ignore")
        except OSError:
            continue
        origin = manifest_map.get(jf.name, jf.name)
        for asi_cat, rule_name, rx in AI_SECRET_PATTERNS:
            for m in rx.finditer(text):
                val = m.group(0).strip()
                if is_placeholder_secret(val):
                    continue
                key = (rule_name, jf.name, val)
                if key in seen:
                    continue
                seen.add(key)
                ctx = extract_secret_context(text, m.start())
                masked = f"{val[:12]}...{val[-4:]}" if len(val) > 20 else val
                detail = f"CONFIRMED | {masked}" + (f" | var={ctx}" if ctx else "")
                hits.append((asi_cat, rule_name, origin, jf.name, detail))
    return hits


def scan_js_for_llm_agentic_indicators(
    local_js: Iterable[Path],
    manifest_map: dict[str, str],
) -> tuple[set[str], set[str]]:
    """Static JS analysis for OWASP Agentic (ASI05/ASI09/ASI10) and LLM 2026 (LLM08/LLM10) indicators."""
    asi_rows: set[str] = set()
    llm_rows: set[str] = set()

    ai_context_re = re.compile(
        r"\b(?:openai|anthropic|langchain|langgraph|langfuse|llamaindex|chatcompletions|systemPrompt|system_prompt|assistant|copilot|mcp|ollama|vllm|litellm)\b",
        re.I,
    )
    sys_prompt_re = re.compile(
        r"(?:systemPrompt|system_prompt|systemInstruction|system_instruction)\s*[:=]\s*[\"'`][^\"'`]{20,}",
        re.I,
    )
    code_exec_re = re.compile(
        r"\b(?:code_interpreter|codeInterpreter|execute_code|executeCode|run_python|runPython|bash_tool|shell_tool|sandbox_exec|e2b)\b",
        re.I,
    )
    hitl_bypass_re = re.compile(
        r"\b(?:autoApprove|auto_approve|skipConfirmation|skip_confirmation)\s*[:=]\s*true\b|\b(?:requireApproval|require_approval|humanInTheLoop|human_in_the_loop)\s*[:=]\s*false\b",
        re.I,
    )
    rogue_auto_re = re.compile(
        r"\b(?:autonomousMode|autonomous_mode|autoExecute|auto_execute|selfReplicate|unboundedLoop|backgroundAgent)\b",
        re.I,
    )
    unsafe_sink_re = re.compile(
        r"\b(?:dangerouslySetInnerHTML|\.innerHTML\s*=|\beval\s*\(|new\s+Function\s*\()",
        re.I,
    )

    for jf in local_js:
        try:
            text = jf.read_bytes()[:2_097_152].decode("utf-8", errors="ignore")
        except OSError:
            continue
        if not ai_context_re.search(text):
            continue
        origin = manifest_map.get(jf.name, jf.name)
        if sys_prompt_re.search(text):
            llm_rows.add(f"LLM08\tjs-system-prompt-exposed\t{origin}\tSystem prompt literal in {jf.name}")
        if code_exec_re.search(text):
            asi_rows.add(f"ASI05\tjs-code-execution-tool\t{origin}\tCode execution/sandbox tool reference in {jf.name}")
        if hitl_bypass_re.search(text):
            asi_rows.add(f"ASI09\tjs-hitl-bypass-flag\t{origin}\tAuto-approve/HITL-disabled flag in {jf.name}")
        if rogue_auto_re.search(text):
            asi_rows.add(f"ASI10\tjs-autonomous-agent-flag\t{origin}\tAutonomous/background agent config in {jf.name}")
        if unsafe_sink_re.search(text):
            llm_rows.add(f"LLM10\tjs-unsafe-output-sink\t{origin}\tUnsafe DOM/eval sink in AI-related bundle {jf.name}")

    return asi_rows, llm_rows


CLOUD_BAAS_DB_SECRET_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    # Supabase
    ("supabase", "supabase-pat", re.compile(r"\bsbp_[a-f0-9]{40}\b")),
    ("supabase", "supabase-secret-key", re.compile(r"\bsb_secret_[A-Za-z0-9_-]{20,}\b")),
    ("supabase", "supabase-publishable-key", re.compile(r"\bsb_publishable_[A-Za-z0-9_-]{20,}\b")),
    ("supabase", "supabase-jwt-key", re.compile(r"\beyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b")),
    # Vercel / Netlify / PaaS
    ("vercel", "vercel-blob-rw-token", re.compile(r"\bvercel_blob_rw_[A-Za-z0-9_-]{16,}\b")),
    ("vercel", "vercel-token-assign", re.compile(r"(?:VERCEL_TOKEN|VERCEL_API_TOKEN|VERCEL_OIDC_TOKEN)\s*[:=]\s*[\"'`][A-Za-z0-9._-]{20,}[\"'`]")),
    ("netlify", "netlify-pat", re.compile(r"\bnfp_[A-Za-z0-9]{36,}\b")),
    ("render", "render-api-key", re.compile(r"\brnd_[A-Za-z0-9]{24,}\b")),
    ("flyio", "flyio-token", re.compile(r"\b(?:fo1_[A-Za-z0-9_-]{30,}|FlyV1\s+fm2_[A-Za-z0-9+/=_-]{30,})\b")),
    ("cloudflare", "cloudflare-api-token-assign", re.compile(r"(?:CLOUDFLARE_API_TOKEN|CF_API_TOKEN|R2_SECRET_ACCESS_KEY)\s*[:=]\s*[\"'`][A-Za-z0-9._-]{20,}[\"'`]")),
    # Online Databases & Connection Strings
    ("database", "postgres-uri", re.compile(r"\bpostgres(?:ql)?://[^\s\"'`<>@]+:[^\s\"'`<>@]+@[^\s\"'`<>]+", re.I)),
    ("database", "mysql-uri", re.compile(r"\bmysql2?://[^\s\"'`<>@]+:[^\s\"'`<>@]+@[^\s\"'`<>]+", re.I)),
    ("database", "mongodb-uri", re.compile(r"\bmongodb(?:\+srv)?://[^\s\"'`<>@]+:[^\s\"'`<>@]+@[^\s\"'`<>]+", re.I)),
    ("database", "redis-uri", re.compile(r"\brediss?://[^\s\"'`<>@]*:[^\s\"'`<>@]+@[^\s\"'`<>]+", re.I)),
    ("database", "libsql-turso-uri", re.compile(r"\blibsql://[A-Za-z0-9._-]+\.turso\.io\b", re.I)),
    ("planetscale", "planetscale-token", re.compile(r"\bpscale_(?:tkn|pw|oauth)_[A-Za-z0-9._-]{20,}\b")),
    ("neon", "neon-api-key", re.compile(r"\bnapi_[A-Za-z0-9]{32,}\b")),
    ("xata", "xata-api-key", re.compile(r"\bxau_[A-Za-z0-9]{32,}\b")),
    ("upstash", "upstash-token-assign", re.compile(r"(?:UPSTASH_REDIS_REST_TOKEN|UPSTASH_VECTOR_REST_TOKEN)\s*[:=]\s*[\"'`][A-Za-z0-9=._-]{20,}[\"'`]")),
    ("hasura", "hasura-admin-secret", re.compile(r"(?:x-hasura-admin-secret|HASURA_GRAPHQL_ADMIN_SECRET)\s*[:=]\s*[\"'`][A-Za-z0-9._-]{12,}[\"'`]", re.I)),
    # Cloud / Auth / Payments / Messaging
    ("aws", "aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("clerk", "clerk-secret-key", re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{24,}\b")),
    ("stripe", "stripe-restricted-or-webhook", re.compile(r"\b(?:rk_live_[A-Za-z0-9]{24,}|whsec_[A-Za-z0-9]{24,})\b")),
    ("resend", "resend-api-key", re.compile(r"\bre_[A-Za-z0-9_]{24,}\b")),
    ("sendgrid", "sendgrid-api-key", re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b")),
    ("posthog", "posthog-key", re.compile(r"\bph[cx]_[A-Za-z0-9]{30,}\b")),
    ("sentry", "sentry-dsn", re.compile(r"https://[a-f0-9]{32}@[a-z0-9.-]+\.ingest(?:\.[a-z]+)?\.sentry\.io/\d+", re.I)),
    ("github", "github-token", re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|gho_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("slack", "slack-token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{20,}\b")),
    ("telegram", "telegram-bot-token", re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b")),
)

CLOUD_BAAS_DB_ENDPOINT_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    # BaaS / Online DBs
    ("supabase", "supabase-project", re.compile(r"https?://[a-z0-9-]+\.supabase\.(?:co|in)(?:/[^\s\"'`<>]*)?", re.I)),
    ("firebase", "firebase-rtdb", re.compile(r"https?://[a-z0-9-]+\.(?:firebaseio\.com|firebasedatabase\.app)(?:/[^\s\"'`<>]*)?", re.I)),
    ("firebase", "firebase-hosting-storage", re.compile(r"https?://(?:[a-z0-9-]+\.(?:firebaseapp\.com|web\.app)|firebasestorage\.googleapis\.com/v0/b/[a-z0-9._-]+)", re.I)),
    ("neon", "neon-postgres-host", re.compile(r"\b[a-z0-9.-]+\.neon\.tech\b", re.I)),
    ("planetscale", "planetscale-host", re.compile(r"\b[a-z0-9.-]+\.psdb\.cloud\b", re.I)),
    ("upstash", "upstash-endpoint", re.compile(r"https?://[a-z0-9-]+\.upstash\.io(?:/[^\s\"'`<>]*)?", re.I)),
    ("convex", "convex-deployment", re.compile(r"https?://[a-z0-9-]+\.convex\.(?:cloud|site)(?:/[^\s\"'`<>]*)?", re.I)),
    ("turso", "turso-db", re.compile(r"(?:https?|libsql)://[a-z0-9.-]+\.turso\.io(?:/[^\s\"'`<>]*)?", re.I)),
    ("appwrite", "appwrite-endpoint", re.compile(r"https?://(?:cloud\.appwrite\.io|[a-z0-9.-]*appwrite[a-z0-9.-]*)/v1(?:/[^\s\"'`<>]*)?", re.I)),
    ("hasura", "hasura-graphql", re.compile(r"https?://[a-z0-9-]+\.hasura\.app(?:/[^\s\"'`<>]*)?", re.I)),
    ("cockroachdb", "cockroachdb-cloud", re.compile(r"\b[a-z0-9.-]+\.cockroachlabs\.cloud\b", re.I)),
    ("xata", "xata-db", re.compile(r"https?://[a-z0-9.-]+\.xata\.sh(?:/[^\s\"'`<>]*)?", re.I)),
    ("algolia", "algolia-search", re.compile(r"https?://[a-z0-9-]+(?:-dsn)?\.algolia(?:net)?\.(?:net|com)(?:/[^\s\"'`<>]*)?", re.I)),
    # PaaS / Hosting / Edge (Vercel & similares)
    ("vercel", "vercel-app-or-blob", re.compile(r"https?://[a-z0-9.-]+\.(?:vercel\.app|vercel-storage\.com|public\.blob\.vercel-storage\.com)(?:/[^\s\"'`<>]*)?", re.I)),
    ("netlify", "netlify-app-or-fn", re.compile(r"https?://[a-z0-9-]+\.netlify\.app(?:/[^\s\"'`<>]*)?", re.I)),
    ("cloudflare", "cloudflare-workers-pages-r2", re.compile(r"https?://[a-z0-9.-]+\.(?:workers\.dev|pages\.dev|r2\.dev|r2\.cloudflarestorage\.com)(?:/[^\s\"'`<>]*)?", re.I)),
    ("render", "render-service", re.compile(r"https?://[a-z0-9-]+\.onrender\.com(?:/[^\s\"'`<>]*)?", re.I)),
    ("railway", "railway-service", re.compile(r"https?://[a-z0-9.-]+\.(?:up\.railway\.app|railway\.app)(?:/[^\s\"'`<>]*)?", re.I)),
    ("flyio", "flyio-app", re.compile(r"https?://[a-z0-9-]+\.fly\.dev(?:/[^\s\"'`<>]*)?", re.I)),
    ("heroku", "heroku-app", re.compile(r"https?://[a-z0-9-]+\.herokuapp\.com(?:/[^\s\"'`<>]*)?", re.I)),
    ("deno", "deno-deploy", re.compile(r"https?://[a-z0-9-]+\.deno\.dev(?:/[^\s\"'`<>]*)?", re.I)),
    ("replit", "replit-app", re.compile(r"https?://[a-z0-9.-]+\.(?:repl\.co|replit\.app)(?:/[^\s\"'`<>]*)?", re.I)),
    # Cloud Storage & API Gateways
    ("aws", "aws-s3-or-apigw", re.compile(r"https?://(?:[a-z0-9.-]+\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com|s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com/[a-z0-9._-]+|[a-z0-9]+\.execute-api\.[a-z0-9-]+\.amazonaws\.com)(?:/[^\s\"'`<>]*)?", re.I)),
    ("gcp", "gcs-bucket", re.compile(r"https?://(?:storage\.googleapis\.com/[a-z0-9._-]+|[a-z0-9._-]+\.storage\.googleapis\.com)(?:/[^\s\"'`<>]*)?", re.I)),
    ("azure", "azure-blob", re.compile(r"https?://[a-z0-9-]+\.blob\.core\.windows\.net(?:/[^\s\"'`<>]*)?", re.I)),
    ("auth", "auth0-or-clerk", re.compile(r"https?://[a-z0-9.-]+\.(?:auth0\.com|clerk\.accounts\.dev)(?:/[^\s\"'`<>]*)?", re.I)),
)


def scan_js_for_cloud_baas_db(
    local_js: Iterable[Path],
    manifest_map: dict[str, str],
) -> tuple[list[tuple[str, str, str, str, str]], set[str]]:
    """Scan local JS/map bundles for Cloud/PaaS/BaaS/DB secrets, connection strings, and endpoints."""
    secret_hits: list[tuple[str, str, str, str, str]] = []
    endpoint_rows: set[str] = set()
    seen_secrets: set[tuple[str, str, str]] = set()

    for jf in local_js:
        try:
            text = jf.read_bytes()[:2_097_152].decode("utf-8", errors="ignore")
        except OSError:
            continue
        origin = manifest_map.get(jf.name, jf.name)

        for provider, rule_name, rx in CLOUD_BAAS_DB_SECRET_PATTERNS:
            for m in rx.finditer(text):
                val = m.group(0).strip()
                if is_placeholder_secret(val):
                    continue
                key = (rule_name, jf.name, val)
                if key in seen_secrets:
                    continue
                seen_secrets.add(key)
                ctx = extract_secret_context(text, m.start())
                masked = f"{val[:16]}...{val[-4:]}" if len(val) > 24 else val
                if rule_name == "supabase-jwt-key":
                    conf, jwt_meta = inspect_jwt_passive(val)
                    detail = f"{conf} | {masked} | {jwt_meta}" + (f" | var={ctx}" if ctx else "")
                else:
                    conf = "INFO" if (ctx and ctx.upper().startswith(("NEXT_PUBLIC_", "VITE_", "REACT_APP_"))) else "CONFIRMED"
                    detail = f"{conf} | {masked}" + (f" | var={ctx}" if ctx else "")
                secret_hits.append((provider, rule_name, origin, jf.name, detail))

        for provider, kind, rx in CLOUD_BAAS_DB_ENDPOINT_PATTERNS:
            for m in rx.findall(text):
                ep = str(m).strip().rstrip(".,;)]}")
                if ep:
                    endpoint_rows.add(f"{provider}\t{kind}\t{ep}\t{origin}")

    return secret_hits, endpoint_rows


def classify_cloud_baas_db_surface(
    urls: Iterable[str],
    endpoints: Iterable[str],
) -> set[str]:
    """Identify Vercel, Supabase, Firebase, online DBs, and PaaS/Cloud endpoints from collected URLs/endpoints."""
    rows: set[str] = set()
    for item in list(urls) + list(endpoints):
        s = str(item).strip()
        if not s:
            continue
        for provider, kind, rx in CLOUD_BAAS_DB_ENDPOINT_PATTERNS:
            m = rx.search(s)
            if m:
                rows.add(f"{provider}\t{kind}\t{m.group(0).rstrip('.,;)]}')}\turl-surface")
        low = s.lower()
        if "/.netlify/functions/" in low:
            rows.add(f"netlify\tnetlify-function\t{s}\turl-surface")
        if "/_next/data/" in low:
            rows.add(f"vercel\tnextjs-data-route\t{s}\turl-surface")
        if any(p in low for p in ("/rest/v1/", "/auth/v1/", "/storage/v1/", "/functions/v1/")):
            rows.add(f"supabase\tsupabase-api-path\t{s}\turl-surface")
        if "/api/collections" in low:
            rows.add(f"pocketbase\tpocketbase-api\t{s}\turl-surface")
    return rows


def extract_framework_routes_from_js(js_dir: Path) -> list[str]:
    """Extract frontend routes from Next.js (_buildManifest/_ssgManifest), Nuxt, and Vite bundles."""
    if not js_dir.is_dir():
        return []
    routes: set[str] = set()
    sorted_pages_re = re.compile(r"sortedPages\s*:\s*\[((?:\s*[\"'`][^\"'`]+[\"'`]\s*,?)+)\s*\]", re.S)
    route_str_re = re.compile(r"[\"'`](/[A-Za-z0-9_.\-\[\]/]+)[\"'`]")
    path_prop_re = re.compile(r"\bpath\s*:\s*[\"'`](/[A-Za-z0-9_.\-:\[\]/*]+)[\"'`]")

    for jf in sorted(js_dir.glob("*.js")):
        try:
            text = jf.read_bytes()[:2_097_152].decode("utf-8", errors="ignore")
        except OSError:
            continue
        for m in sorted_pages_re.findall(text):
            for r in route_str_re.findall(m):
                if len(r) <= 120:
                    routes.add(r)
        if "__BUILD_MANIFEST" in text or "__SSG_MANIFEST" in text or "createRouter" in text or "createBrowserRouter" in text:
            for r in path_prop_re.findall(text):
                if len(r) <= 120 and not r.startswith(("/_next/static/", "/static/")):
                    routes.add(r)
    return sorted(routes)


def parse_confirmed_env_vars(url: str, body: bytes) -> list[str]:
    """Parse confirmed HTTP 200 .env body into classified KEY=VALUE rows (CONFIRMED vs INFO)."""
    rows: list[str] = []
    secret_key_re = re.compile(r"(?:SECRET|KEY|TOKEN|PASS|PWD|AUTH|CRED|PRIVATE|DSN|URI|URL)", re.I)
    for raw in body.decode("utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip("\"'")
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]{1,64}$", k) or not v:
            continue
        is_pub = k.upper().startswith(("NEXT_PUBLIC_", "VITE_", "REACT_APP_", "PUBLIC_"))
        is_sec = bool(secret_key_re.search(k)) and not is_pub
        if is_sec and not is_placeholder_secret(v, min_entropy=2.5):
            conf = "CONFIRMED"
        else:
            conf = "INFO"
        masked = f"{v[:10]}...{v[-4:]}" if len(v) > 18 else v
        rows.append(f"{conf}\t{k}\t{masked}\t{url}")
    return rows


def probe_graphql_introspection(
    url: str,
    timeout: int = 8,
    extra_headers: Optional[Iterable[str]] = None,
) -> Optional[str]:
    """Validate GraphQL endpoint and check if __schema introspection is enabled (read-only query)."""
    payload = json.dumps({"query": "{__schema{queryType{name}mutationType{name}}}"}).encode("utf-8")
    req_headers = {"User-Agent": "Mozilla/5.0", "Content-Type": "application/json", "Accept": "application/json"}
    for h in extra_headers or ():
        if ":" in h:
            k, v = h.split(":", 1)
            if k.strip():
                req_headers[k.strip()] = v.strip()
    req = urllib.request.Request(url, data=payload, headers=req_headers, method="POST")
    ctx = make_permissive_ssl_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            body = resp.read(32768).decode("utf-8", errors="ignore")
    except urllib.error.HTTPError as err:
        try:
            body = err.read(16384).decode("utf-8", errors="ignore")
        except Exception:
            return None
    except Exception:
        return None
    try:
        obj = json.loads(body)
    except Exception:
        return None
    if not isinstance(obj, dict):
        return None
    data = obj.get("data")
    if isinstance(data, dict) and isinstance(data.get("__schema"), dict):
        qt = (data["__schema"].get("queryType") or {}).get("name") or "?"
        mt = (data["__schema"].get("mutationType") or {}).get("name") or "none"
        return f"CONFIRMED\tintrospection-enabled\t{url}\tqueryType={qt},mutationType={mt}"
    if isinstance(obj.get("errors"), list) and obj["errors"]:
        return f"INFO\tgraphql-detected-introspection-disabled\t{url}\terrors={len(obj['errors'])}"
    return None


def verify_cors_reflection(
    http_jsonl: Path,
    extra_headers: Optional[Iterable[str]] = None,
    max_checks: int = 40,
) -> set[str]:
    """Validate Origin reflection with ACAC=true on hosts that already returned CORS headers."""
    rows: set[str] = set()
    if not http_jsonl.exists():
        return rows
    candidates: list[str] = []
    seen: set[str] = set()
    for line in read_lines(http_jsonl):
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        url = str(rec.get("url") or "").strip()
        if not url or url in seen or int(rec.get("status_code") or 0) <= 0:
            continue
        raw_hdrs = rec.get("header")
        if not isinstance(raw_hdrs, dict):
            continue
        low_keys = {str(k).strip().lower().replace("_", "-") for k in raw_hdrs.keys()}
        if "access-control-allow-origin" in low_keys or "access-control-allow-credentials" in low_keys:
            seen.add(url)
            candidates.append(url)

    probe_origin = "https://cors-check.invalid"
    ctx = make_permissive_ssl_context()

    def _check(url: str) -> Optional[str]:
        req_headers = {"User-Agent": "Mozilla/5.0", "Origin": probe_origin}
        for h in extra_headers or ():
            if ":" in h:
                k, v = h.split(":", 1)
                if k.strip():
                    req_headers[k.strip()] = v.strip()
        req = urllib.request.Request(url, headers=req_headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=8, context=ctx) as resp:
                acao = str(resp.headers.get("Access-Control-Allow-Origin", "") or "").strip()
                acac = str(resp.headers.get("Access-Control-Allow-Credentials", "") or "").strip().lower()
        except urllib.error.HTTPError as err:
            if not err.headers:
                return None
            acao = str(err.headers.get("Access-Control-Allow-Origin", "") or "").strip()
            acac = str(err.headers.get("Access-Control-Allow-Credentials", "") or "").strip().lower()
        except Exception:
            return None
        if acao == probe_origin and acac == "true":
            return f"CONFIRMED\tcors-origin-reflected-with-credentials\t{url}\tACAO={acao};ACAC=true"
        if acao == probe_origin:
            return f"LIKELY\tcors-origin-reflected\t{url}\tACAO={acao}"
        return None

    selected = candidates[:max_checks]
    if selected:
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            for res in pool.map(_check, selected):
                if res:
                    rows.add(res)
    return rows



def mine_csp_intelligence(http_jsonl: Path) -> tuple[set[str], set[str]]:
    """Mine Content-Security-Policy headers from httpx.jsonl for hidden third-party domains and weak directives."""
    domains: set[str] = set()
    weaknesses: set[str] = set()
    if not http_jsonl.exists():
        return domains, weaknesses
    host_re = re.compile(r"^(?:https?://)?(\*?\.[a-z0-9.-]+\.[a-z]{2,}|[a-z0-9.-]+\.[a-z]{2,})(?::\d+)?(?:/.*)?$", re.I)
    for line in read_lines(http_jsonl):
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        url = str(rec.get("url") or "").strip()
        raw_hdrs = rec.get("header")
        if not url or not isinstance(raw_hdrs, dict):
            continue
        csp = ""
        for k, v in raw_hdrs.items():
            if str(k).strip().lower().replace("_", "-") == "content-security-policy":
                csp = "; ".join(str(x) for x in v) if isinstance(v, list) else str(v)
                break
        if not csp:
            continue
        for directive in csp.split(";"):
            parts = directive.strip().split()
            if len(parts) < 2:
                continue
            dname = parts[0].lower()
            vals = parts[1:]
            for tok in vals:
                t_clean = tok.strip().strip("'\"")
                if dname in ("script-src", "default-src") and t_clean.lower() in ("unsafe-inline", "unsafe-eval", "*", "data:"):
                    weaknesses.add(f"CONFIRMED\t{dname}:{t_clean.lower()}\t{url}\tPermissive CSP directive")
                if dname == "frame-ancestors" and t_clean == "*":
                    weaknesses.add(f"CONFIRMED\tframe-ancestors:*\t{url}\tWildcard framing allowed")
                m = host_re.match(t_clean)
                if m:
                    h = normalize_host(m.group(1))
                    if h and "." in h:
                        domains.add(f"{dname}\t{h}\t{url}")
    return domains, weaknesses


def parse_oidc_jwks_metadata(url: str, body: bytes) -> list[str]:
    """Extract structured OIDC discovery or JWKS metadata from confirmed HTTP 200 responses."""
    try:
        obj = json.loads(body.decode("utf-8", errors="ignore"))
    except Exception:
        return []
    if not isinstance(obj, dict):
        return []
    path_low = urllib.parse.urlparse(url).path.lower()
    rows: list[str] = []
    if path_low.endswith(".well-known/openid-configuration") and obj.get("issuer"):
        iss = str(obj.get("issuer") or "")
        grants = ",".join(str(g) for g in (obj.get("grant_types_supported") or [])[:8])
        scopes = ",".join(str(s) for s in (obj.get("scopes_supported") or [])[:10])
        jwks = str(obj.get("jwks_uri") or "")
        rows.append(f"CONFIRMED\toidc-config\t{url}\tissuer={iss};grants={grants};scopes={scopes};jwks={jwks}")
    elif path_low.endswith(".well-known/jwks.json") and isinstance(obj.get("keys"), list):
        algs = sorted({str(k.get("alg") or k.get("kty") or "?") for k in obj["keys"] if isinstance(k, dict)})
        kids = [str(k.get("kid") or "") for k in obj["keys"] if isinstance(k, dict) and k.get("kid")][:6]
        rows.append(f"CONFIRMED\tjwks\t{url}\tkeys={len(obj['keys'])};algs={','.join(algs)};kids={','.join(kids)}")
    return rows


def extract_rbac_surface_from_js(
    local_js: Iterable[Path],
    manifest_map: dict[str, str],
) -> set[str]:
    """Statically extract roles, permissions, and feature flags referenced in frontend JS bundles."""
    rows: set[str] = set()
    role_re = re.compile(r"\b(?:role|userRole|accountType)\s*===?\s*[\"'`]([a-zA-Z0-9_:-]{2,32})[\"'`]")
    perm_call_re = re.compile(r"\b(?:hasPermission|hasRole|checkPermission|canAccess|requireRole)\s*\(\s*[\"'`]([a-zA-Z0-9_.:-]{2,48})[\"'`]")
    flag_re = re.compile(r"\b(?:featureFlags?|isEnabled|enableFeature)\s*(?:\.|\[|\()\s*[\"'`]?([a-zA-Z0-9_.-]{3,40})[\"'`]?")

    for jf in local_js:
        try:
            text = jf.read_bytes()[:2_097_152].decode("utf-8", errors="ignore")
        except OSError:
            continue
        origin = manifest_map.get(jf.name, jf.name)
        for m in set(role_re.findall(text)):
            rows.add(f"role\t{m}\t{origin}\t{jf.name}")
        for m in set(perm_call_re.findall(text)):
            rows.add(f"permission\t{m}\t{origin}\t{jf.name}")
        for m in set(flag_re.findall(text)):
            if m.lower() not in ("get", "set", "has", "true", "false", "length"):
                rows.add(f"feature-flag\t{m}\t{origin}\t{jf.name}")
    return rows


def detect_environment_drift(http_jsonl: Path) -> set[str]:
    """Compare prod vs non-prod (dev/staging/qa/beta/preview) hosts for tech and security header drift."""
    rows: set[str] = set()
    if not http_jsonl.exists():
        return rows
    non_prod_re = re.compile(r"(?:^|[.-])(dev|stg|stage|staging|qa|uat|beta|sandbox|test|homolog|hml|preview)(?:[.-]|$)", re.I)
    prod_tech: set[str] = set()
    non_prod_hosts: list[tuple[str, str, set[str], bool]] = []

    for line in read_lines(http_jsonl):
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        url = str(rec.get("url") or "").strip()
        if not url or int(rec.get("status_code") or 0) <= 0:
            continue
        host = normalize_host(url)
        techs = {str(t).strip() for t in (rec.get("tech") or []) if str(t).strip()}
        raw_hdrs = rec.get("header") if isinstance(rec.get("header"), dict) else {}
        low_hdrs = {str(k).strip().lower().replace("_", "-") for k in raw_hdrs.keys()}
        missing_csp_hsts = ("content-security-policy" not in low_hdrs) and ("strict-transport-security" not in low_hdrs)
        m = non_prod_re.search(host)
        if m:
            non_prod_hosts.append((m.group(1).lower(), url, techs, missing_csp_hsts))
        else:
            prod_tech.update(techs)

    for env_tag, url, techs, weak_hdrs in non_prod_hosts:
        extra_tech = sorted(techs - prod_tech)
        notes: list[str] = []
        if extra_tech:
            notes.append(f"extra_tech={','.join(extra_tech[:5])}")
        if weak_hdrs:
            notes.append("missing_csp_and_hsts")
        rows.add(f"{env_tag}\t{url}\t{';'.join(notes) or 'non-prod-exposed'}")
    return rows


def build_asset_relationship_graph(dirs: dict[str, Path]) -> dict:
    """Build correlated asset graph (hosts, CNAMEs, IPs, TLS SANs, tech, shared IP clusters)."""
    nodes: dict[str, dict] = {}
    edges: list[dict] = []
    ip_to_hosts: dict[str, set[str]] = {}

    dns_jsonl = dirs["02_dns"] / "dnsx.jsonl"
    if dns_jsonl.exists():
        for line in read_lines(dns_jsonl):
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            host = normalize_host(str(rec.get("host") or ""))
            if not host:
                continue
            node = nodes.setdefault(host, {"type": "host", "ips": [], "cnames": [], "tech": [], "urls": []})
            for ip in rec.get("a") or []:
                ip_s = str(ip).strip()
                if ip_s:
                    if ip_s not in node["ips"]:
                        node["ips"].append(ip_s)
                    ip_to_hosts.setdefault(ip_s, set()).add(host)
                    edges.append({"from": host, "to": ip_s, "rel": "resolves_to"})
            for cn in rec.get("cname") or []:
                cn_s = normalize_host(str(cn))
                if cn_s:
                    if cn_s not in node["cnames"]:
                        node["cnames"].append(cn_s)
                    edges.append({"from": host, "to": cn_s, "rel": "cname_to"})

    http_jsonl = dirs["06_http"] / "httpx.jsonl"
    if http_jsonl.exists():
        for line in read_lines(http_jsonl):
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            url = str(rec.get("url") or "").strip()
            host = normalize_host(url)
            if not host:
                continue
            node = nodes.setdefault(host, {"type": "host", "ips": [], "cnames": [], "tech": [], "urls": []})
            if url and url not in node["urls"]:
                node["urls"].append(url)
            for t in rec.get("tech") or []:
                ts = str(t).strip()
                if ts and ts not in node["tech"]:
                    node["tech"].append(ts)

    shared_clusters = {
        ip: sorted(hosts) for ip, hosts in ip_to_hosts.items() if len(hosts) >= 2
    }
    return {
        "total_hosts": len(nodes),
        "total_edges": len(edges),
        "shared_ip_clusters": shared_clusters,
        "nodes": nodes,
        "edges": edges[:5000],
    }


def lint_openapi_security(base_url: str, body: bytes) -> list[str]:
    """Audit confirmed OpenAPI/Swagger JSON for unauthenticated write operations and sensitive schema fields."""
    try:
        obj = json.loads(body.decode("utf-8", errors="ignore"))
    except Exception:
        return []
    if not isinstance(obj, dict) or not isinstance(obj.get("paths"), dict):
        return []
    has_global_sec = bool(obj.get("security"))
    sensitive_props = {"role", "roles", "isadmin", "is_admin", "admin", "permissions", "balance", "price", "discount", "credit", "verified", "tier"}
    write_methods = {"post", "put", "patch", "delete"}
    rows: set[str] = set()
    base = base_url.rstrip("/")

    for path_key, path_item in obj["paths"].items():
        if not isinstance(path_key, str) or not isinstance(path_item, dict):
            continue
        p_norm = path_key if path_key.startswith("/") else "/" + path_key
        for method, op in path_item.items():
            ml = str(method).lower()
            if ml not in ("get", "post", "put", "patch", "delete") or not isinstance(op, dict):
                continue
            op_sec = op.get("security")
            unauth = (op_sec == []) or (op_sec is None and not has_global_sec)
            if unauth and ml in write_methods:
                rows.add(f"LIKELY\tunauth-write-op\t{ml.upper()} {base}{p_norm}\tNo security scheme declared")
            blob_props: set[str] = set()
            for prm in op.get("parameters") or []:
                if isinstance(prm, dict) and prm.get("name"):
                    blob_props.add(str(prm["name"]).lower())
            req_body = op.get("requestBody")
            if isinstance(req_body, dict):
                raw_rb = json.dumps(req_body, ensure_ascii=False).lower()
                for sp in sensitive_props:
                    if f'"{sp}"' in raw_rb:
                        blob_props.add(sp)
            hit_props = sorted(blob_props & sensitive_props)
            if hit_props:
                rows.add(f"INFO\tsensitive-input-field\t{ml.upper()} {base}{p_norm}\tfields={','.join(hit_props[:6])}")
    return sorted(rows)


def scan_internal_infra_leaks(
    local_js: Iterable[Path],
    manifest_map: dict[str, str],
    http_jsonl: Optional[Path] = None,
) -> set[str]:
    """Passively detect internal hostnames (.internal/.local/.corp), RFC1918 IPs, and internal tooling URLs."""
    rows: set[str] = set()
    internal_host_re = re.compile(r"\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]+)*\.(?:internal|local|corp|lan|intranet|private)\b", re.I)
    rfc1918_re = re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b")
    tooling_re = re.compile(r"https?://[a-z0-9.-]*(?:jira|confluence|gitlab|artifactory|jenkins|sonarqube|kibana|argocd)[a-z0-9.-]*(?:/[^\s\"'`<>]*)?", re.I)

    for jf in local_js:
        try:
            text = jf.read_bytes()[:2_097_152].decode("utf-8", errors="ignore")
        except OSError:
            continue
        origin = manifest_map.get(jf.name, jf.name)
        for h in set(internal_host_re.findall(text)):
            rows.add(f"internal-domain\t{h.lower()}\t{origin}")
        for ip in set(rfc1918_re.findall(text)):
            rows.add(f"rfc1918-ip\t{ip}\t{origin}")
        for u in set(tooling_re.findall(text)):
            rows.add(f"internal-tool-url\t{u.rstrip('.,;)]}')}\t{origin}")

    if http_jsonl is not None and http_jsonl.exists():
        for line in read_lines(http_jsonl):
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            url = str(rec.get("url") or "").strip()
            hdr_blob = json.dumps(rec.get("header") or {}, ensure_ascii=False)
            for ip in set(rfc1918_re.findall(hdr_blob)):
                rows.add(f"rfc1918-header-leak\t{ip}\t{url}")
    return rows


def inventory_third_party_scripts(
    js_urls: Iterable[str],
    csp_domains_file: Path,
    target_domain: str,
) -> set[str]:
    """Inventory external third-party script origins outside the target domain."""
    rows: set[str] = set()
    td = normalize_host(target_domain)
    for u in js_urls:
        h = normalize_host(u)
        if h and h != td and not h.endswith("." + td):
            rows.add(f"js-url\t{h}\t{u}")
    for line in read_lines(csp_domains_file):
        parts = line.split("\t")
        if len(parts) >= 3 and parts[0].strip().lower() in ("script-src", "script-src-elem"):
            h = normalize_host(parts[1])
            if h and h != td and not h.endswith("." + td):
                rows.add(f"csp-script-src\t{h}\t{parts[2]}")
    return rows


def correlate_risk_chains(dirs: dict[str, Path], asset_graph: dict) -> set[str]:
    """Correlate validated findings across layers to surface compound risk chains."""
    chains: set[str] = set()
    non_prod_re = re.compile(r"(?:^|[.-])(dev|stg|stage|staging|qa|uat|beta|sandbox|test|homolog|hml|preview)(?:[.-]|$)", re.I)

    # Chain 1: Prod + Non-prod sharing same IP cluster
    for ip, hosts in (asset_graph.get("shared_ip_clusters") or {}).items():
        non_prods = [h for h in hosts if non_prod_re.search(h)]
        prods = [h for h in hosts if not non_prod_re.search(h)]
        if non_prods and prods:
            chains.add(f"HIGH\tshared-ip-prod-nonprod\t{ip}\tprod={','.join(prods[:3])};nonprod={','.join(non_prods[:3])}")

    # Chain 2: Confirmed CORS reflection + weak cookies on same host
    cors_hosts: set[str] = set()
    for row in read_lines(dirs["06_http"] / "cors-confirmed.tsv"):
        parts = row.split("\t")
        if len(parts) >= 3 and parts[0] == "CONFIRMED":
            cors_hosts.add(normalize_host(parts[2]))
    weak_cookie_hosts: set[str] = set()
    for row in read_lines(dirs["06_http"] / "security-headers-audit.tsv"):
        parts = row.split("\t")
        if len(parts) >= 4 and "cookie-missing-" in parts[2]:
            weak_cookie_hosts.add(normalize_host(parts[3]))
    for h in sorted(cors_hosts & weak_cookie_hosts):
        chains.add(f"HIGH\tcors-plus-weak-cookie\t{h}\tConfirmed CORS reflection with weak session cookie flags")

    # Chain 3: Confirmed Cloud/BaaS secret + matching BaaS endpoint
    sec_provs: set[str] = set()
    for row in read_lines(dirs["10_secrets"] / "cloud-baas-db-secrets.tsv"):
        parts = row.split("\t")
        if len(parts) >= 5 and "CONFIRMED" in parts[4]:
            sec_provs.add(parts[0].strip().lower())
    ep_provs: set[str] = set()
    for row in read_lines(dirs["11_endpoints"] / "cloud-baas-db-endpoints.tsv"):
        parts = row.split("\t")
        if len(parts) >= 3:
            ep_provs.add(parts[0].strip().lower())
    for prov in sorted(sec_provs & ep_provs):
        chains.add(f"CRITICAL\tconfirmed-secret-plus-baas-endpoint\t{prov}\tBoth confirmed secret and live {prov} endpoint discovered")

    # Chain 4: Non-prod host + exposed panel/docs or GraphQL introspection
    drift_hosts = {normalize_host(r.split("\t")[1]) for r in read_lines(dirs["11_endpoints"] / "env-drift.tsv") if len(r.split("\t")) >= 2}
    panel_hosts = {normalize_host(r.split("\t")[2]) for r in read_lines(dirs["06_http"] / "exposed-panels-docs.tsv") if len(r.split("\t")) >= 3 and r.startswith("CONFIRMED")}
    gql_hosts = {normalize_host(r.split("\t")[2]) for r in read_lines(dirs["12_files_dirs"] / "graphql-confirmed.tsv") if len(r.split("\t")) >= 3 and r.startswith("CONFIRMED")}
    for h in sorted(drift_hosts & (panel_hosts | gql_hosts)):
        chains.add(f"HIGH\tnonprod-exposed-panel-or-graphql\t{h}\tNon-prod host exposes confirmed admin/docs panel or GraphQL introspection")

    return chains


def reconstruct_api_contracts_from_js(
    local_js: Iterable[Path],
    manifest_map: dict[str, str],
) -> list[dict]:
    """Reconstruct HTTP method, route, and JSON body keys from fetch()/axios calls in JS bundles."""
    contracts: dict[tuple[str, str], dict] = {}
    axios_re = re.compile(
        r"\baxios\.(get|post|put|patch|delete)\s*\(\s*[\"'`]([^\"'`]{2,160})[\"'`](?:\s*,\s*\{([^}]{1,400})\})?",
        re.I | re.S,
    )
    fetch_re = re.compile(
        r"\bfetch\s*\(\s*[\"'`]([^\"'`]{2,160})[\"'`]\s*,\s*\{([^}]{1,500})\}",
        re.I | re.S,
    )
    key_re = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{1,32})\s*:")
    method_re = re.compile(r"\bmethod\s*:\s*[\"'`](GET|POST|PUT|PATCH|DELETE)[\"'`]", re.I)

    def _record(method: str, route: str, keys: list[str], origin: str) -> None:
        r = route.strip()
        if not r.startswith(("/", "http://", "https://")):
            return
        k = (method.upper(), r)
        entry = contracts.setdefault(k, {"method": method.upper(), "route": r, "body_keys": [], "sources": []})
        for bk in keys:
            if bk not in entry["body_keys"] and bk.lower() not in ("headers", "method", "body", "credentials", "mode"):
                entry["body_keys"].append(bk)
        if origin not in entry["sources"] and len(entry["sources"]) < 5:
            entry["sources"].append(origin)

    for jf in local_js:
        try:
            text = jf.read_bytes()[:2_097_152].decode("utf-8", errors="ignore")
        except OSError:
            continue
        origin = manifest_map.get(jf.name, jf.name)
        for m in axios_re.finditer(text):
            meth, route, body_blob = m.group(1), m.group(2), m.group(3) or ""
            _record(meth, route, key_re.findall(body_blob)[:12], origin)
        for m in fetch_re.finditer(text):
            route, opts_blob = m.group(1), m.group(2) or ""
            mm = method_re.search(opts_blob)
            meth = mm.group(1) if mm else "GET"
            _record(meth, route, key_re.findall(opts_blob)[:12], origin)

    return sorted(contracts.values(), key=lambda c: (c["route"], c["method"]))


def scan_js_taint_candidates(
    local_js: Iterable[Path],
    manifest_map: dict[str, str],
) -> set[str]:
    """Detect source-to-sink proximity windows in JS bundles (reduces isolated-sink false positives)."""
    rows: set[str] = set()
    source_re = re.compile(
        r"\b(location\.search|location\.hash|URLSearchParams|document\.referrer|window\.name|event\.data)\b"
    )
    sink_re = re.compile(
        r"\b(innerHTML\s*=|outerHTML\s*=|dangerouslySetInnerHTML|document\.write\s*\(|location\.href\s*=|eval\s*\(|postMessage\s*\()"
    )
    for jf in local_js:
        try:
            text = jf.read_bytes()[:2_097_152].decode("utf-8", errors="ignore")
        except OSError:
            continue
        origin = manifest_map.get(jf.name, jf.name)
        for sm in source_re.finditer(text):
            win_start = max(0, sm.start() - 120)
            win_end = min(len(text), sm.end() + 400)
            window = text[win_start:win_end]
            for km in sink_re.finditer(window):
                src_name = sm.group(1)
                sink_name = km.group(1).strip().rstrip("=(")
                rows.add(f"LIKELY\t{src_name}->{sink_name}\t{jf.name}\t{origin}")
    return rows


def map_proxy_gateway_topology(http_jsonl: Path) -> set[str]:
    """Map CDN -> API Gateway -> Backend proxy chain per host from httpx.jsonl headers."""
    rows: set[str] = set()
    if not http_jsonl.exists():
        return rows
    layer_markers: tuple[tuple[str, str], ...] = (
        ("cf-ray", "Cloudflare"),
        ("x-amz-cf-id", "AWS-CloudFront"),
        ("x-vercel-id", "Vercel-Edge"),
        ("x-served-by", "Fastly/Varnish"),
        ("x-azure-ref", "Azure-FrontDoor"),
        ("x-envoy-upstream-service-time", "Envoy-Gateway"),
        ("x-kong-proxy-latency", "Kong-Gateway"),
        ("x-amzn-requestid", "AWS-APIGateway"),
        ("via", "Proxy-Via"),
    )
    for line in read_lines(http_jsonl):
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        url = str(rec.get("url") or "").strip()
        raw_hdrs = rec.get("header")
        if not url or not isinstance(raw_hdrs, dict):
            continue
        low_hdrs = {str(k).strip().lower().replace("_", "-"): str(v) for k, v in raw_hdrs.items()}
        chain: list[str] = []
        for hk, label in layer_markers:
            if hk in low_hdrs:
                chain.append(label)
        srv = low_hdrs.get("server", "").strip()
        if srv:
            chain.append(f"Server:{srv[:40]}")
        if chain:
            rows.add(f"{normalize_host(url)}\t{url}\t{' -> '.join(chain)}")
    return rows


def map_tenant_boundaries(
    urls: Iterable[str],
    endpoints: Iterable[str],
    local_js: Iterable[Path],
    manifest_map: dict[str, str],
) -> set[str]:
    """Identify multi-tenant isolation parameters and headers across URLs, endpoints, and JS."""
    rows: set[str] = set()
    tenant_param_re = re.compile(r"\b(tenant_?id|org_?id|organization_?id|workspace_?id|account_?id|project_?id)\b", re.I)
    tenant_hdr_re = re.compile(r"\b(X-Tenant-Id|X-Org-Id|X-Organization-Id|X-Workspace-Id|X-Account-Id)\b", re.I)

    for item in list(urls) + list(endpoints):
        s = str(item).strip()
        if not s:
            continue
        m = tenant_param_re.search(s)
        if m:
            rows.add(f"url-param\t{m.group(1).lower()}\t{s}")

    for jf in local_js:
        try:
            text = jf.read_bytes()[:2_097_152].decode("utf-8", errors="ignore")
        except OSError:
            continue
        origin = manifest_map.get(jf.name, jf.name)
        for hm in set(tenant_hdr_re.findall(text)):
            rows.add(f"js-header\t{hm}\t{origin}")
    return rows


def detect_shadow_apis(openapi_file: Path, endpoints_file: Path) -> set[str]:
    """Diff JS-discovered API routes against confirmed OpenAPI endpoints to flag undocumented Shadow APIs."""
    rows: set[str] = set()
    if not openapi_file.exists() or not endpoints_file.exists():
        return rows
    doc_paths: set[str] = set()
    for line in read_lines(openapi_file):
        m = URL_RE.findall(line)
        if m:
            p = urllib.parse.urlparse(m[0]).path.rstrip("/").lower()
            if p:
                doc_paths.add(p)
    if not doc_paths:
        return rows
    api_re = re.compile(r"^/(?:api|v\d+|internal|admin|graphql|rpc)/", re.I)
    for ep in read_lines(endpoints_file):
        p = urllib.parse.urlparse(ep).path if ep.startswith("http") else ep.split("?", 1)[0]
        p_norm = p.rstrip("/").lower()
        if api_re.search(p_norm) and p_norm not in doc_paths:
            rows.add(f"LIKELY\t{ep}\tUndocumented in confirmed OpenAPI/Swagger")
    return rows


def scan_realtime_protocols_from_js(
    local_js: Iterable[Path],
    manifest_map: dict[str, str],
) -> set[str]:
    """Extract WebSocket URLs, Socket.IO events, gRPC-Web services, and EventSource (SSE) endpoints from JS."""
    rows: set[str] = set()
    ws_re = re.compile(r"wss?://[^\s\"'`<>]{4,180}", re.I)
    sio_re = re.compile(r"\bsocket\.(?:emit|on)\s*\(\s*[\"'`]([a-zA-Z0-9_.:-]{2,48})[\"'`]")
    grpc_re = re.compile(r"[\"'`](/[a-z0-9_.]+\.[A-Z][A-Za-z0-9_]+/[A-Z][A-Za-z0-9_]+)[\"'`]")
    sse_re = re.compile(r"\bnew\s+EventSource\s*\(\s*[\"'`]([^\"'`]{2,160})[\"'`]")

    for jf in local_js:
        try:
            text = jf.read_bytes()[:2_097_152].decode("utf-8", errors="ignore")
        except OSError:
            continue
        origin = manifest_map.get(jf.name, jf.name)
        for u in set(ws_re.findall(text)):
            rows.add(f"websocket\t{u.rstrip('.,;)]}')}\t{origin}")
        for ev in set(sio_re.findall(text)):
            rows.add(f"socketio-event\t{ev}\t{origin}")
        for gp in set(grpc_re.findall(text)):
            rows.add(f"grpc-web\t{gp}\t{origin}")
        for se in set(sse_re.findall(text)):
            rows.add(f"sse-eventsource\t{se}\t{origin}")
    return rows


def scan_trust_boundaries_from_js(
    local_js: Iterable[Path],
    manifest_map: dict[str, str],
) -> set[str]:
    """Identify postMessage handlers, wildcard postMessage targets, and OAuth redirect_uri flows in JS."""
    rows: set[str] = set()
    pm_listen_re = re.compile(r"addEventListener\s*\(\s*[\"'`]message[\"'`]\s*,")
    pm_wild_re = re.compile(r"\.postMessage\s*\([^)]{1,180},\s*[\"'`]\*[\"'`]\s*\)")
    oauth_cb_re = re.compile(r"\b(redirect_uri|oauth_callback|callback_url)\s*[:=]\s*[\"'`]([^\"'`]{4,160})[\"'`]", re.I)

    for jf in local_js:
        try:
            text = jf.read_bytes()[:2_097_152].decode("utf-8", errors="ignore")
        except OSError:
            continue
        origin = manifest_map.get(jf.name, jf.name)
        for m in pm_listen_re.finditer(text):
            win = text[m.start():min(len(text), m.end() + 350)]
            if ".origin" not in win:
                rows.add(f"LIKELY\tpostmessage-no-origin-check\t{jf.name}\t{origin}")
        if pm_wild_re.search(text):
            rows.add(f"INFO\tpostmessage-wildcard-target\t{jf.name}\t{origin}")
        for k, v in set(oauth_cb_re.findall(text)):
            rows.add(f"INFO\t{k.lower()}\t{v}\t{origin}")
    return rows


def audit_dns_posture_and_saas(dns_jsonl: Path) -> set[str]:
    """Passively audit SPF/DMARC/CAA posture and extract SaaS verification tokens from dnsx.jsonl."""
    rows: set[str] = set()
    if not dns_jsonl.exists():
        return rows
    saas_markers: tuple[tuple[str, str], ...] = (
        ("google-site-verification=", "Google-Workspace"),
        ("atlassian-domain-verification=", "Atlassian"),
        ("stripe-verification=", "Stripe"),
        ("openai-domain-verification=", "OpenAI"),
        ("hubspot-developer-verification=", "HubSpot"),
        ("MS=ms", "Microsoft-365"),
        ("apple-domain-verification=", "Apple"),
        ("facebook-domain-verification=", "Meta"),
        ("docusign=", "DocuSign"),
        ("notion-domain-verification=", "Notion"),
        ("slack-domain-verification=", "Slack"),
        ("miro-verification=", "Miro"),
        ("figma-domain-verification=", "Figma"),
    )
    for line in read_lines(dns_jsonl):
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        host = normalize_host(str(rec.get("host") or ""))
        if not host:
            continue
        txts = [str(t) for t in (rec.get("txt") or [])]
        caas = [str(c) for c in (rec.get("caa") or [])]
        for t in txts:
            tl = t.lower()
            if tl.startswith("v=spf1") and ("+all" in tl or "?all" in tl):
                rows.add(f"CONFIRMED\tpermissive-spf\t{host}\t{t[:120]}")
            if tl.startswith("v=dmarc1") and "p=none" in tl:
                rows.add(f"INFO\tdmarc-policy-none\t{host}\t{t[:120]}")
            for prefix, saas in saas_markers:
                if prefix.lower() in tl:
                    rows.add(f"INFO\tsaas-dns-verification\t{host}\tsaas={saas}")
        if txts and not caas and host.count(".") == 1:
            rows.add(f"INFO\tmissing-caa\t{host}\tNo CAA record on apex domain")
    return rows


def audit_tls_crypto_posture(http_jsonl: Path) -> set[str]:
    """Audit TLS cipher suites, private/internal CAs, and wildcard certs shared across prod & non-prod."""
    rows: set[str] = set()
    if not http_jsonl.exists():
        return rows
    weak_cipher_re = re.compile(r"(?:RC4|3DES|DES-CBC|NULL|EXPORT|_CBC_)", re.I)
    non_prod_re = re.compile(r"(?:^|[.-])(dev|stg|stage|staging|qa|uat|beta|sandbox|homolog|hml|preview)(?:[.-]|$)", re.I)
    cert_hosts: dict[str, set[str]] = {}

    for line in read_lines(http_jsonl):
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        url = str(rec.get("url") or "").strip()
        tls = rec.get("tls")
        if not url or not isinstance(tls, dict):
            continue
        host = normalize_host(url)
        cipher = str(tls.get("cipher") or "").strip()
        if cipher and weak_cipher_re.search(cipher):
            rows.add(f"CONFIRMED\tweak-tls-cipher\t{url}\tcipher={cipher}")
        issuer_org = " ".join(str(x) for x in (tls.get("issuer_org") or [])) if isinstance(tls.get("issuer_org"), list) else str(tls.get("issuer_org") or "")
        issuer_cn = str(tls.get("issuer_cn") or "")
        if any(m in f"{issuer_org} {issuer_cn}".lower() for m in ("internal", "corp", "local", "private", "intranet")):
            rows.add(f"INFO\tinternal-ca-issuer\t{url}\tissuer={issuer_cn or issuer_org}")
        cn = str(tls.get("subject_cn") or "").strip().lower()
        if cn.startswith("*.") and host:
            cert_hosts.setdefault(cn, set()).add(host)

    for cn, hosts in cert_hosts.items():
        non_prods = [h for h in hosts if non_prod_re.search(h)]
        prods = [h for h in hosts if not non_prod_re.search(h)]
        if non_prods and prods:
            rows.add(f"LIKELY\twildcard-cert-shared-prod-nonprod\t{cn}\tprod={','.join(sorted(prods)[:3])};nonprod={','.join(sorted(non_prods)[:3])}")
    return rows


def scan_wasm_and_service_workers(
    urls: Iterable[str],
    local_js: Iterable[Path],
    manifest_map: dict[str, str],
) -> set[str]:
    """Identify WebAssembly (.wasm) modules and Service Worker registrations across URLs and JS."""
    rows: set[str] = set()
    wasm_url_re = re.compile(r"\.wasm(?:\?|$)", re.I)
    sw_url_re = re.compile(r"(?:^|/)(?:sw|service[-_]?worker|workbox-[a-z0-9.-]+)\.js(?:\?|$)", re.I)
    sw_reg_re = re.compile(r"serviceWorker\.register\s*\(\s*[\"'`]([^\"'`]{2,140})[\"'`]")
    wasm_js_re = re.compile(r"[\"'`]([^\"'`\s]{2,140}\.wasm(?:\?[^\"'`\s]*)?)[\"'`]", re.I)

    for u in urls:
        u_s = str(u).strip()
        if not u_s:
            continue
        if wasm_url_re.search(u_s):
            rows.add(f"wasm-module\t{u_s}\turl-surface")
        elif sw_url_re.search(u_s):
            rows.add(f"service-worker\t{u_s}\turl-surface")

    for jf in local_js:
        try:
            text = jf.read_bytes()[:2_097_152].decode("utf-8", errors="ignore")
        except OSError:
            continue
        origin = manifest_map.get(jf.name, jf.name)
        for m in set(sw_reg_re.findall(text)):
            rows.add(f"service-worker-register\t{m}\t{origin}")
        for m in set(wasm_js_re.findall(text)):
            rows.add(f"wasm-js-ref\t{m}\t{origin}")
    return rows


def scan_client_ml_models(
    urls: Iterable[str],
    local_js: Iterable[Path],
    manifest_map: dict[str, str],
) -> set[str]:
    """Detect client-side / Edge AI model artifacts (.onnx, .tflite, .gguf, .safetensors, tfjs, transformers.js)."""
    rows: set[str] = set()
    model_url_re = re.compile(r"\.(?:onnx|tflite|gguf|safetensors|mlmodel)(?:\?|$)|/model\.json(?:\?|$)", re.I)
    model_js_re = re.compile(r"[\"'`]([^\"'`\s]{2,160}\.(?:onnx|tflite|gguf|safetensors))[\"'`]", re.I)
    edge_ai_lib_re = re.compile(r"(?<![A-Za-z0-9_])(onnxruntime-web|@xenova/transformers|@huggingface/transformers|@tensorflow/tfjs|web-llm|mlc-ai)(?![A-Za-z0-9_])", re.I)

    for u in urls:
        u_s = str(u).strip()
        if u_s and model_url_re.search(u_s):
            rows.add(f"model-artifact-url\t{u_s}\turl-surface")

    for jf in local_js:
        try:
            text = jf.read_bytes()[:2_097_152].decode("utf-8", errors="ignore")
        except OSError:
            continue
        origin = manifest_map.get(jf.name, jf.name)
        for m in set(model_js_re.findall(text)):
            rows.add(f"model-artifact-js\t{m}\t{origin}")
        for lib in set(edge_ai_lib_re.findall(text)):
            rows.add(f"edge-ai-runtime\t{lib.lower()}\t{origin}")
    return rows


def scan_js_crypto_audit(
    local_js: Iterable[Path],
    manifest_map: dict[str, str],
) -> set[str]:
    """Statically audit JS bundles for weak client-side crypto (ECB, MD5/SHA1, static AES keys, weak RNG)."""
    rows: set[str] = set()
    ecb_re = re.compile(r"\bCryptoJS\.mode\.ECB\b|\bAES-ECB\b", re.I)
    weak_hash_re = re.compile(r"\bCryptoJS\.(MD5|SHA1)\s*\(")
    static_aes_re = re.compile(r"\bCryptoJS\.AES\.encrypt\s*\([^,]{1,120},\s*[\"'`]([^\"'`]{6,64})[\"'`]")
    weak_rng_re = re.compile(r"(?:token|nonce|secret|sessionId|csrf)[A-Za-z0-9_]{0,20}\s*[:=][^;\n]{0,80}Math\.random\s*\(", re.I)

    for jf in local_js:
        try:
            text = jf.read_bytes()[:2_097_152].decode("utf-8", errors="ignore")
        except OSError:
            continue
        origin = manifest_map.get(jf.name, jf.name)
        if ecb_re.search(text):
            rows.add(f"CONFIRMED\tweak-cipher-ecb\t{jf.name}\t{origin}")
        for h in set(weak_hash_re.findall(text)):
            rows.add(f"INFO\tweak-hash-{h.lower()}\t{jf.name}\t{origin}")
        if static_aes_re.search(text):
            rows.add(f"CONFIRMED\thardcoded-aes-key\t{jf.name}\t{origin}")
        if weak_rng_re.search(text):
            rows.add(f"LIKELY\tmath-random-security-token\t{jf.name}\t{origin}")
    return rows


def parse_mobile_deeplinks(url: str, body: bytes) -> list[str]:
    """Parse confirmed iOS apple-app-site-association and Android assetlinks.json into structured rows."""
    try:
        obj = json.loads(body.decode("utf-8", errors="ignore"))
    except Exception:
        return []
    path_low = urllib.parse.urlparse(url).path.lower()
    rows: list[str] = []
    if path_low.endswith(".well-known/apple-app-site-association") and isinstance(obj, dict):
        details = (obj.get("applinks") or {}).get("details") or []
        if isinstance(details, list):
            for d in details[:15]:
                if not isinstance(d, dict):
                    continue
                app_id = str(d.get("appID") or (d.get("appIDs") or [""])[0] or "")
                paths = d.get("paths") or []
                if app_id:
                    rows.append(f"CONFIRMED\tios-applink\t{app_id}\tpaths={','.join(str(p) for p in paths[:8])};url={url}")
    elif path_low.endswith(".well-known/assetlinks.json") and isinstance(obj, list):
        for item in obj[:15]:
            if not isinstance(item, dict):
                continue
            tgt = item.get("target") or {}
            if isinstance(tgt, dict) and tgt.get("package_name"):
                pkg = str(tgt["package_name"])
                fps = tgt.get("sha256_cert_fingerprints") or []
                fp_short = str(fps[0])[:24] + "..." if fps else "none"
                rows.append(f"CONFIRMED\tandroid-applink\t{pkg}\tfp={fp_short};url={url}")
    return rows


def scan_web3_surface_from_js(
    local_js: Iterable[Path],
    manifest_map: dict[str, str],
) -> set[str]:
    """Extract EVM addresses, Web3 RPC endpoints, and wallet signing methods from JS bundles."""
    rows: set[str] = set()
    rpc_re = re.compile(r"https?://[a-z0-9.-]*(?:infura\.io|alchemy\.com|quiknode\.pro|quicknode\.com|ankr\.com|drpc\.org)(?:/[^\s\"'`<>]*)?", re.I)
    sign_re = re.compile(r"\b(eth_sign|personal_sign|eth_signTypedData(?:_v[34])?|permit2)\b", re.I)
    evm_re = re.compile(r"\b0x[a-fA-F0-9]{40}\b")

    for jf in local_js:
        try:
            text = jf.read_bytes()[:2_097_152].decode("utf-8", errors="ignore")
        except OSError:
            continue
        origin = manifest_map.get(jf.name, jf.name)
        for u in set(rpc_re.findall(text)):
            rows.add(f"web3-rpc\t{u.rstrip('.,;)]}')}\t{origin}")
        for sm in set(sign_re.findall(text)):
            rows.add(f"wallet-sign-method\t{sm}\t{origin}")
        if rpc_re.search(text) or sign_re.search(text):
            for addr in sorted(set(evm_re.findall(text)))[:10]:
                if addr.lower() != "0x" + "0" * 40:
                    rows.add(f"evm-address\t{addr}\t{origin}")
    return rows


def scan_debug_and_mock_surface(
    local_js: Iterable[Path],
    manifest_map: dict[str, str],
) -> set[str]:
    """Detect leaked debug, mock, auth-bypass, or PII-telemetry flags in production JS bundles."""
    rows: set[str] = set()
    flag_re = re.compile(
        r"\b(bypassAuth|skipAuth|disableAuth|mockUser|REACT_APP_MOCK|NEXT_PUBLIC_MOCK)\b"
        r"|\b(debugMode|sendDefaultPii)\s*[:=]\s*true\b",
        re.I,
    )
    for jf in local_js:
        try:
            text = jf.read_bytes()[:2_097_152].decode("utf-8", errors="ignore")
        except OSError:
            continue
        origin = manifest_map.get(jf.name, jf.name)
        for m in flag_re.finditer(text):
            tag = (m.group(1) or m.group(2) or "").strip()
            if tag:
                rows.add(f"LIKELY\t{tag}\t{jf.name}\t{origin}")
    return rows


def scan_hydrated_state_leaks(
    local_js: Iterable[Path],
    manifest_map: dict[str, str],
) -> set[str]:
    """Extract hydrated client-side config/state objects (__ENV__, __CONFIG__, __INITIAL_STATE__, __NEXT_DATA__)."""
    rows: set[str] = set()
    state_re = re.compile(
        r"\b(window\.__ENV__|window\.__CONFIG__|window\.__INITIAL_STATE__|__NEXT_DATA__|__NUXT__)\s*=\s*(\{[^;]{10,600}\})",
        re.S,
    )
    for jf in local_js:
        try:
            text = jf.read_bytes()[:2_097_152].decode("utf-8", errors="ignore")
        except OSError:
            continue
        origin = manifest_map.get(jf.name, jf.name)
        for m in state_re.finditer(text):
            name = m.group(1)
            snippet = re.sub(r"\s+", " ", m.group(2))[:140]
            rows.add(f"INFO\t{name}\t{jf.name}\t{origin}\t{snippet}")
    return rows


def map_payment_and_webhook_surface(
    urls: Iterable[str],
    endpoints: Iterable[str],
    local_js: Iterable[Path],
    manifest_map: dict[str, str],
) -> set[str]:
    """Map billing, checkout, subscription, coupon, refund, and payment webhook surfaces."""
    rows: set[str] = set()
    pay_path_re = re.compile(
        r"(?:^|/)(?:checkout|billing|payment|payments|subscribe|subscription|invoices?|refund|coupon|promo|voucher|wallet|credits?|payout|webhooks?)(?:/|\?|$)",
        re.I,
    )
    gateway_re = re.compile(
        r"\b(stripe\.com|js\.stripe\.com|adyen\.com|paypal\.com|mercadopago\.com|pagar\.me|braintreegateway|paddle\.com|lemonsqueezy)\b",
        re.I,
    )
    for item in list(urls) + list(endpoints):
        s = str(item).strip()
        if not s:
            continue
        p = urllib.parse.urlparse(s).path if s.startswith("http") else s
        if pay_path_re.search(p):
            rows.add(f"billing-endpoint\t{s}\turl-surface")
    for jf in local_js:
        try:
            text = jf.read_bytes()[:2_097_152].decode("utf-8", errors="ignore")
        except OSError:
            continue
        origin = manifest_map.get(jf.name, jf.name)
        for gw in set(gateway_re.findall(text)):
            rows.add(f"payment-gateway\t{gw.lower()}\t{origin}")
    return rows


_VENDOR_CDN_HOSTS: tuple[str, ...] = (
    "cdnjs.cloudflare.com", "cdn.jsdelivr.net", "unpkg.com", "ajax.googleapis.com",
    "code.jquery.com", "googletagmanager.com", "google-analytics.com", "connect.facebook.net",
    "static.hotjar.com", "widget.intercom.io", "js.stripe.com", "www.gstatic.com",
    "challenges.cloudflare.com", "www.recaptcha.net", "cdn.segment.com", "browser.sentry-cdn.com",
    "cdn.amplitude.com", "cdn.heapanalytics.com", "js.hs-scripts.com", "static.cloudflareinsights.com",
)

_VENDOR_LIB_RE = re.compile(
    r"(?:^|/)(?:node_modules|vendor|vendors|third[-_]?party|libs?|polyfills?)/"
    r"|(?:^|[/_.-])(?:jquery|bootstrap|lodash|underscore|moment|dayjs|popper|polyfill|core-js|"
    r"babel|gtag|gtm|analytics|fbevents|hotjar|intercom|zendesk|hubspot|clarity|sentry|"
    r"datadog|recaptcha|hcaptcha|turnstile|fontawesome|slick|swiper|chart\.min|d3\.min|"
    r"three\.min|react\.production|react-dom|vue\.runtime|angular\.min|vendors~|chunk-vendors)(?:[._/-]|$)",
    re.I,
)

RECURSIVE_ASSET_EXTS: tuple[str, ...] = (
    ".js", ".mjs", ".cjs", ".map", ".json", ".txt", ".md",
    ".yaml", ".yml", ".xml", ".toml", ".ini", ".conf", ".cfg",
    ".properties", ".env", ".graphql", ".gql", ".csv", ".log",
    ".sql", ".dump", ".bak", ".bkp", ".backup", ".old", ".orig",
    ".save", ".swp", ".dist", ".sample", ".example", ".ai",
    ".pem", ".key", ".crt", ".db", ".sqlite", ".sqlite3",
    ".zip", ".tar", ".gz", ".tgz",
)


def is_vendor_or_sdk_asset(url: str) -> bool:
    """Return True if URL belongs to a third-party CDN, SDK, or common frontend library (e.g. jQuery)."""
    try:
        parsed = urllib.parse.urlparse(url.strip())
    except ValueError:
        return True
    host = normalize_host(parsed.netloc)
    if any(host == vh or host.endswith("." + vh) for vh in _VENDOR_CDN_HOSTS):
        return True
    path_low = (parsed.path or "").lower()
    return bool(_VENDOR_LIB_RE.search(path_low))


def is_target_downloadable_asset(url: str, cfg: "ReconConfig") -> bool:
    """Allow only target-owned (in-scope), non-vendor JS/JSON/TXT/MD/config assets."""
    u = str(url).strip()
    if not u.startswith(("http://", "https://")):
        return False
    host = normalize_host(u)
    if not cfg.valid_target_host(host):
        return False
    if is_vendor_or_sdk_asset(u):
        return False
    path_low = urllib.parse.urlparse(u).path.lower()
    return any(path_low.endswith(ext) for ext in RECURSIVE_ASSET_EXTS) or ".env" in path_low


def extract_recursive_asset_urls(source_url: str, text: str, cfg: "ReconConfig") -> list[str]:
    """Extract in-scope, non-vendor JS/JSON/TXT/MD/map/config URLs referenced inside a downloaded file."""
    found: set[str] = set()
    smap_re = re.compile(r"(?://[#@]|/\*[#@])\s*sourceMappingURL=([^\s*]+)")
    asset_ref_re = re.compile(
        r"[\"'`]((?:https?://[^\s\"'`<>]+|(?:/|\./|\.\./)[^\s\"'`<>]+)\.(?:js|mjs|cjs|map|json|txt|md|yaml|yml|xml|toml|ini|conf|cfg|properties|graphql|gql|csv|log|sql|dump|bak|bkp|backup|old|orig|save|swp|dist|sample|example|ai|pem|key|crt|db|sqlite|sqlite3|zip|tar|gz|tgz)(?:\?[^\s\"'`<>]*)?)[\"'`]",
        re.I,
    )
    for ref in smap_re.findall(text[-4096:]):
        r = ref.strip()
        if r and not r.lower().startswith("data:"):
            full = urllib.parse.urljoin(source_url, r)
            if is_target_downloadable_asset(full, cfg):
                found.add(full)
    for ref in asset_ref_re.findall(text):
        r = ref.strip()
        if not r or r.startswith("data:"):
            continue
        full = urllib.parse.urljoin(source_url, r)
        if is_target_downloadable_asset(full, cfg):
            found.add(full)
    return sorted(found)


def compute_priority_targets(dirs: dict[str, Path], top_n: int = 20) -> list[tuple[int, str, str]]:
    """Score and rank hosts by confirmed high-signal findings for fast triage in REPORT.md."""
    scores: dict[str, int] = {}
    reasons: dict[str, set[str]] = {}

    def _add(target_str: str, weight: int, tag: str) -> None:
        base = extract_base_url(target_str) or normalize_host(target_str)
        if not base:
            return
        scores[base] = scores.get(base, 0) + weight
        reasons.setdefault(base, set()).add(tag)

    for row in read_lines(dirs["10_secrets"] / "cloud-baas-db-secrets.tsv"):
        parts = row.split("\t")
        if len(parts) >= 5 and "CONFIRMED" in parts[4]:
            _add(parts[2], 10, f"secret:{parts[0]}")
    for row in read_lines(dirs["12_files_dirs"] / "env-extracted-vars.tsv"):
        parts = row.split("\t")
        if len(parts) >= 4 and parts[0] == "CONFIRMED":
            _add(parts[3], 10, "env-secret")
    for row in read_lines(dirs["12_files_dirs"] / "owasp-agentic-ai-live.txt"):
        m = URL_RE.findall(row)
        if m:
            _add(m[0], 8, "ai-agent-live")
    for row in read_lines(dirs["12_files_dirs"] / "graphql-confirmed.tsv"):
        parts = row.split("\t")
        if len(parts) >= 3:
            _add(parts[2], 8 if parts[0] == "CONFIRMED" else 3, "graphql")
    for row in read_lines(dirs["12_files_dirs"] / "openapi-extracted-endpoints.txt"):
        m = URL_RE.findall(row)
        if m:
            _add(m[0], 5, "openapi")
    for row in read_lines(dirs["06_http"] / "cors-confirmed.tsv"):
        parts = row.split("\t")
        if len(parts) >= 3:
            _add(parts[2], 7 if parts[0] == "CONFIRMED" else 3, "cors")
    for row in read_lines(dirs["11_endpoints"] / "dangling-cnames.tsv"):
        parts = row.split("\t")
        if len(parts) >= 2:
            _add(parts[1], 7, "dangling-cname")
    for row in read_lines(dirs["12_files_dirs"] / "public-buckets-confirmed.tsv"):
        parts = row.split("\t")
        if len(parts) >= 3:
            _add(parts[2], 10, f"public-bucket:{parts[1]}")
    for row in read_lines(dirs["06_http"] / "exposed-panels-docs.tsv"):
        parts = row.split("\t")
        if len(parts) >= 3:
            _add(parts[2], 4, f"panel:{parts[1]}")
    for row in read_lines(dirs["11_endpoints"] / "shadow-apis.tsv"):
        parts = row.split("\t")
        if len(parts) >= 2:
            _add(parts[1], 6, "shadow-api")
    for row in read_lines(dirs["10_secrets"] / "js-taint-candidates.tsv"):
        parts = row.split("\t")
        if len(parts) >= 4:
            _add(parts[3], 5, f"taint:{parts[1]}")
    for row in read_lines(dirs["11_endpoints"] / "tenant-boundaries.tsv"):
        parts = row.split("\t")
        if len(parts) >= 3:
            _add(parts[2], 4, f"tenant:{parts[1]}")

    # Exposure x Sensitivity multiplier: boost auth/api/admin/billing/ai hosts
    high_sens_re = re.compile(r"(?:auth|login|sso|admin|billing|pay|checkout|api|graphql|ai|agent|mcp|llm)", re.I)
    boosted: list[tuple[int, str, str]] = []
    for host, raw_sc in scores.items():
        mult = 1.3 if high_sens_re.search(host) else 1.0
        final_sc = int(round(raw_sc * mult))
        boosted.append((final_sc, host, ", ".join(sorted(reasons.get(host, set()))[:8])))
    boosted.sort(key=lambda x: (-x[0], x[1]))
    return boosted[:top_n]


def extract_tls_sans(http_jsonl: Path) -> list[str]:
    """Passively extract Subject Alternative Names (SANs) from httpx.jsonl TLS records."""
    if not http_jsonl.exists():
        return []
    sans: set[str] = set()
    for line in read_lines(http_jsonl):
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        tls = rec.get("tls")
        if not isinstance(tls, dict):
            continue
        raw_sans = tls.get("subject_an") or []
        if isinstance(raw_sans, str):
            raw_sans = [raw_sans]
        if isinstance(raw_sans, list):
            for s in raw_sans:
                h = normalize_host(str(s))
                if h and "." in h:
                    sans.add(h)
        cn = normalize_host(str(tls.get("subject_cn") or ""))
        if cn and "." in cn:
            sans.add(cn)
    return sorted(sans)


def detect_exposed_panels_and_docs(http_jsonl: Path) -> set[str]:
    """Passively detect exposed admin panels, observability UIs, and API docs from httpx.jsonl."""
    rows: set[str] = set()
    if not http_jsonl.exists():
        return rows
    signatures: tuple[tuple[str, str], ...] = (
        ("swagger-ui", "swagger ui"),
        ("redoc", "redoc"),
        ("graphiql", "graphiql"),
        ("grafana", "grafana"),
        ("kibana", "kibana"),
        ("prometheus", "prometheus time series"),
        ("adminer", "adminer"),
        ("phpmyadmin", "phpmyadmin"),
        ("flower", "celery flower"),
        ("jenkins", "dashboard [jenkins]"),
        ("argocd", "argo cd"),
        ("langfuse", "langfuse"),
        ("dify", "dify"),
        ("flowise", "flowise"),
        ("open-webui", "open webui"),
    )
    for line in read_lines(http_jsonl):
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        sc = int(rec.get("status_code") or 0)
        url = str(rec.get("url") or "").strip()
        if sc not in (200, 401, 403) or not url:
            continue
        title = str(rec.get("title") or "").strip()
        blob = f"{title} {' '.join(str(t) for t in (rec.get('tech') or []))}".lower()
        for kind, marker in signatures:
            if marker in blob:
                conf = "CONFIRMED" if sc == 200 else "INFO"
                rows.add(f"{conf}\t{kind}\t{url}\tstatus={sc};title={title[:60]}")
                break
    return rows


def extract_robots_and_sitemap_routes(url: str, body: bytes) -> list[str]:
    """Extract Disallow/Allow paths from robots.txt and <loc> URLs from sitemap.xml."""
    text = body.decode("utf-8", errors="ignore")
    path_low = urllib.parse.urlparse(url).path.lower()
    base = extract_base_url(url) or ""
    routes: set[str] = set()
    if path_low.endswith("robots.txt"):
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].strip()
            if line.lower().startswith(("disallow:", "allow:")):
                val = line.split(":", 1)[1].strip()
                if val and val != "/" and len(val) <= 200:
                    routes.add(f"{base}{val}" if val.startswith("/") and base else val)
    elif path_low.endswith("sitemap.xml"):
        for loc in re.findall(r"<loc>\s*(https?://[^<\s]+)\s*</loc>", text, re.I):
            routes.add(loc.strip())
    return sorted(routes)


def verify_public_buckets(
    cloud_ep_file: Path,
    extra_headers: Optional[Iterable[str]] = None,
    max_checks: int = 40,
) -> set[str]:
    """Verify if discovered S3/GCS/Azure/R2 storage URLs allow public listing (strict XML/JSON signature)."""
    rows: set[str] = set()
    if not cloud_ep_file.exists():
        return rows
    candidates: list[tuple[str, str]] = []
    seen: set[str] = set()
    for line in read_lines(cloud_ep_file):
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        prov, url = parts[0].strip().lower(), parts[2].strip()
        if prov not in ("aws", "gcp", "azure", "cloudflare") or not url.startswith("http"):
            continue
        if not any(m in url.lower() for m in ("s3", "storage.googleapis.com", "blob.core.windows.net", "r2.dev", "r2.cloudflarestorage.com")):
            continue
        parsed = urllib.parse.urlparse(url)
        root = f"{parsed.scheme}://{parsed.netloc}"
        if "storage.googleapis.com/" in url.lower() or "s3" in parsed.netloc.lower() and not parsed.netloc.lower().startswith("s3."):
            pass
        elif parsed.path and parsed.path != "/":
            seg = parsed.path.strip("/").split("/", 1)[0]
            if seg:
                root = f"{root}/{seg}"
        if "blob.core.windows.net" in root.lower():
            probe_url = f"{root}?restype=container&comp=list"
        else:
            probe_url = root
        if probe_url not in seen:
            seen.add(probe_url)
            candidates.append((prov, probe_url))

    def _check(item: tuple[str, str]) -> Optional[str]:
        prov, probe_url = item
        st, _, body = http_fetch_bytes(probe_url, max_bytes=16384, timeout=8, extra_headers=extra_headers)
        if st != 200 or not body:
            return None
        text = body.decode("utf-8", errors="ignore")
        if "<ListBucketResult" in text or "<EnumerationResults" in text or '"kind": "storage#objects"' in text:
            return f"CONFIRMED\t{prov}\t{probe_url}\tpublic-bucket-listing"
        return None

    selected = candidates[:max_checks]
    if selected:
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            for res in pool.map(_check, selected):
                if res:
                    rows.add(res)
    return rows






















































def scan_hydrated_state_leaks(
    local_js: Iterable[Path],
    manifest_map: dict[str, str],
) -> set[str]:
    """Extract hydrated client-side config/state objects (__ENV__, __CONFIG__, __INITIAL_STATE__, __NEXT_DATA__)."""
    rows: set[str] = set()
    state_re = re.compile(
        r"\b(window\.__ENV__|window\.__CONFIG__|window\.__INITIAL_STATE__|__NEXT_DATA__|__NUXT__)\s*=\s*(\{[^;]{10,600}\})",
        re.S,
    )
    for jf in local_js:
        try:
            text = jf.read_bytes()[:2_097_152].decode("utf-8", errors="ignore")
        except OSError:
            continue
        origin = manifest_map.get(jf.name, jf.name)
        for m in state_re.finditer(text):
            name = m.group(1)
            snippet = re.sub(r"\s+", " ", m.group(2))[:140]
            rows.add(f"INFO\t{name}\t{jf.name}\t{origin}\t{snippet}")
    return rows


def map_payment_and_webhook_surface(
    urls: Iterable[str],
    endpoints: Iterable[str],
    local_js: Iterable[Path],
    manifest_map: dict[str, str],
) -> set[str]:
    """Map billing, checkout, subscription, coupon, refund, and payment webhook surfaces."""
    rows: set[str] = set()
    pay_path_re = re.compile(
        r"(?:^|/)(?:checkout|billing|payment|payments|subscribe|subscription|invoices?|refund|coupon|promo|voucher|wallet|credits?|payout|webhooks?)(?:/|\?|$)",
        re.I,
    )
    gateway_re = re.compile(
        r"\b(stripe\.com|js\.stripe\.com|adyen\.com|paypal\.com|mercadopago\.com|pagar\.me|braintreegateway|paddle\.com|lemonsqueezy)\b",
        re.I,
    )
    for item in list(urls) + list(endpoints):
        s = str(item).strip()
        if not s:
            continue
        p = urllib.parse.urlparse(s).path if s.startswith("http") else s
        if pay_path_re.search(p):
            rows.add(f"billing-endpoint\t{s}\turl-surface")
    for jf in local_js:
        try:
            text = jf.read_bytes()[:2_097_152].decode("utf-8", errors="ignore")
        except OSError:
            continue
        origin = manifest_map.get(jf.name, jf.name)
        for gw in set(gateway_re.findall(text)):
            rows.add(f"payment-gateway\t{gw.lower()}\t{origin}")
    return rows


_VENDOR_CDN_HOSTS: tuple[str, ...] = (
    "cdnjs.cloudflare.com", "cdn.jsdelivr.net", "unpkg.com", "ajax.googleapis.com",
    "code.jquery.com", "googletagmanager.com", "google-analytics.com", "connect.facebook.net",
    "static.hotjar.com", "widget.intercom.io", "js.stripe.com", "www.gstatic.com",
    "challenges.cloudflare.com", "www.recaptcha.net", "cdn.segment.com", "browser.sentry-cdn.com",
    "cdn.amplitude.com", "cdn.heapanalytics.com", "js.hs-scripts.com", "static.cloudflareinsights.com",
)

_VENDOR_LIB_RE = re.compile(
    r"(?:^|/)(?:node_modules|vendor|vendors|third[-_]?party|libs?|polyfills?)/"
    r"|(?:^|[/_.-])(?:jquery|bootstrap|lodash|underscore|moment|dayjs|popper|polyfill|core-js|"
    r"babel|gtag|gtm|analytics|fbevents|hotjar|intercom|zendesk|hubspot|clarity|sentry|"
    r"datadog|recaptcha|hcaptcha|turnstile|fontawesome|slick|swiper|chart\.min|d3\.min|"
    r"three\.min|react\.production|react-dom|vue\.runtime|angular\.min|vendors~|chunk-vendors)(?:[._/-]|$)",
    re.I,
)

RECURSIVE_ASSET_EXTS: tuple[str, ...] = (
    ".js", ".mjs", ".cjs", ".map", ".json", ".txt", ".md",
    ".yaml", ".yml", ".xml", ".toml", ".ini", ".conf", ".cfg",
    ".properties", ".env", ".graphql", ".gql", ".csv", ".log",
    ".sql", ".dump", ".bak", ".bkp", ".backup", ".old", ".orig",
    ".save", ".swp", ".dist", ".sample", ".example", ".ai",
    ".pem", ".key", ".crt", ".db", ".sqlite", ".sqlite3",
    ".zip", ".tar", ".gz", ".tgz",
)


def is_vendor_or_sdk_asset(url: str) -> bool:
    """Return True if URL belongs to a third-party CDN, SDK, or common frontend library (e.g. jQuery)."""
    try:
        parsed = urllib.parse.urlparse(url.strip())
    except ValueError:
        return True
    host = normalize_host(parsed.netloc)
    if any(host == vh or host.endswith("." + vh) for vh in _VENDOR_CDN_HOSTS):
        return True
    path_low = (parsed.path or "").lower()
    return bool(_VENDOR_LIB_RE.search(path_low))


def is_target_downloadable_asset(url: str, cfg: "ReconConfig") -> bool:
    """Allow only target-owned (in-scope), non-vendor JS/JSON/TXT/MD/config assets."""
    u = str(url).strip()
    if not u.startswith(("http://", "https://")):
        return False
    host = normalize_host(u)
    if not cfg.valid_target_host(host):
        return False
    if is_vendor_or_sdk_asset(u):
        return False
    path_low = urllib.parse.urlparse(u).path.lower()
    return any(path_low.endswith(ext) for ext in RECURSIVE_ASSET_EXTS) or ".env" in path_low


def extract_recursive_asset_urls(source_url: str, text: str, cfg: "ReconConfig") -> list[str]:
    """Extract in-scope, non-vendor JS/JSON/TXT/MD/map/config URLs referenced inside a downloaded file."""
    found: set[str] = set()
    smap_re = re.compile(r"(?://[#@]|/\*[#@])\s*sourceMappingURL=([^\s*]+)")
    asset_ref_re = re.compile(
        r"[\"'`]((?:https?://[^\s\"'`<>]+|(?:/|\./|\.\./)[^\s\"'`<>]+)\.(?:js|mjs|cjs|map|json|txt|md|yaml|yml|xml|toml|ini|conf|cfg|properties|graphql|gql|csv|log|sql|dump|bak|bkp|backup|old|orig|save|swp|dist|sample|example|ai|pem|key|crt|db|sqlite|sqlite3|zip|tar|gz|tgz)(?:\?[^\s\"'`<>]*)?)[\"'`]",
        re.I,
    )
    for ref in smap_re.findall(text[-4096:]):
        r = ref.strip()
        if r and not r.lower().startswith("data:"):
            full = urllib.parse.urljoin(source_url, r)
            if is_target_downloadable_asset(full, cfg):
                found.add(full)
    for ref in asset_ref_re.findall(text):
        r = ref.strip()
        if not r or r.startswith("data:"):
            continue
        full = urllib.parse.urljoin(source_url, r)
        if is_target_downloadable_asset(full, cfg):
            found.add(full)
    return sorted(found)


def classify_agentic_ai_surface(
    urls: Iterable[str],
    endpoints: Iterable[str],
    http_jsonl: Optional[Path] = None,
) -> tuple[set[str], set[str]]:
    """Identify AI/Agentic endpoints, MCP/A2A manifests, RAG/vector DBs, and AI stacks (OWASP ASI01-ASI10)."""
    surface: set[str] = set()
    findings: set[str] = set()

    a2a_re = re.compile(r"/\.well-known/(?:agent(?:-card)?|ai-plugin)\.json(?:\?|$)", re.I)
    mcp_re = re.compile(r"(?:^|/)(?:mcp(?:/(?:sse|v\d+|messages))?|sse|model-context-protocol)(?:/|\?|$)", re.I)
    llm_api_re = re.compile(
        r"(?:/v1/(?:chat/completions|completions|models|embeddings|responses|assistants|workflows/run)"
        r"|/api/(?:tags|ps|generate|chat|v1/prediction)"
        r"|/gradio_api|/queue/join|/langserve|/litellm|/open-webui|/flowise|/dify|/langfuse)(?:/|\?|$)",
        re.I,
    )
    rce_re = re.compile(
        r"(?:^|/)(?:code[-_]?interpreter|sandbox(?:/exec)?|execute[-_]?code|run[-_]?(?:code|python|shell|bash)|repl|jupyter|kernel)(?:/|\?|$)",
        re.I,
    )
    rag_re = re.compile(
        r"(?:^|/)(?:qdrant|chromadb|milvus|weaviate|pinecone|rag|vector(?:db|store)?|embeddings|memory|collections)(?:/|\?|$)",
        re.I,
    )
    cascade_re = re.compile(
        r"(?:^|/)(?:orchestrat(?:or|ion)|multi[-_]?agent|swarm|workflows?|pipelines?|delegat(?:e|ion)|handoff)(?:/|\?|$)",
        re.I,
    )
    hitl_re = re.compile(
        r"(?:^|/)(?:approvals?|approve|confirm(?:ation)?|consent|hitl|human[-_]?in[-_]?the[-_]?loop|review[-_]?action)(?:/|\?|$)",
        re.I,
    )
    rogue_re = re.compile(
        r"(?:^|/)(?:autonomous|agent[-_]?(?:cron|scheduler|daemon|loop|worker)|background[-_]?agent)(?:/|\?|$)",
        re.I,
    )
    agent_ui_re = re.compile(r"(?:^|/)(?:(?:ai-)?agents?|copilot|assistant|chat(?:bot)?)(?:/|\?|$)", re.I)
    ai_stack_markers = (
        "ollama", "open webui", "open-webui", "dify", "flowise", "langfuse",
        "langflow", "gradio", "litellm", "vllm", "qdrant", "chromadb",
        "weaviate", "milvus", "mcp-session-id", "model context protocol",
    )

    def _inspect_item(item: str, path_str: str) -> None:
        if a2a_re.search(path_str):
            surface.add(item)
            findings.add(f"ASI07\ta2a-manifest\t{item}\tA2A/Agent manifest endpoint")
        if mcp_re.search(path_str):
            surface.add(item)
            findings.add(f"ASI04\tmcp-endpoint\t{item}\tMCP/SSE endpoint")
        if llm_api_re.search(path_str):
            surface.add(item)
            findings.add(f"ASI02\tllm-agent-api\t{item}\tLLM/Agent API endpoint")
        if rce_re.search(path_str):
            surface.add(item)
            findings.add(f"ASI05\tcode-exec-surface\t{item}\tCode execution / sandbox surface")
        if rag_re.search(path_str):
            surface.add(item)
            findings.add(f"ASI06\trag-vector-surface\t{item}\tRAG/Vector/Memory surface")
        if cascade_re.search(path_str):
            surface.add(item)
            findings.add(f"ASI08\torchestration-surface\t{item}\tMulti-agent / workflow orchestration surface")
        if hitl_re.search(path_str):
            surface.add(item)
            findings.add(f"ASI09\thitl-approval-surface\t{item}\tHuman-agent approval/consent surface")
        if rogue_re.search(path_str):
            surface.add(item)
            findings.add(f"ASI10\tautonomous-agent-surface\t{item}\tAutonomous/scheduled agent surface")
        if agent_ui_re.search(path_str):
            surface.add(item)
            findings.add(f"ASI01\tagent-interface\t{item}\tAgent/Copilot/Assistant interface")

    for u in urls:
        u_s = str(u).strip()
        if not u_s:
            continue
        try:
            parsed = urllib.parse.urlparse(u_s)
        except ValueError:
            continue
        _inspect_item(u_s, parsed.path or "")

    for ep in endpoints:
        ep_s = str(ep).strip()
        if ep_s:
            _inspect_item(ep_s, ep_s)

    if http_jsonl is not None and http_jsonl.exists():
        for line in read_lines(http_jsonl):
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            url = str(rec.get("url") or "").strip()
            if not url or int(rec.get("status_code") or 0) <= 0:
                continue
            blob = " ".join([
                str(rec.get("title") or ""),
                " ".join(str(t) for t in (rec.get("tech") or [])),
                json.dumps(rec.get("header") or {}, ensure_ascii=False),
            ]).lower()
            for marker in ai_stack_markers:
                if marker in blob:
                    surface.add(url)
                    findings.add(f"ASI04\tai-stack-detected\t{url}\tstack={marker}")
                    break

    return surface, findings


def classify_llm_2026_surface(
    urls: Iterable[str],
    endpoints: Iterable[str],
    http_jsonl: Optional[Path] = None,
) -> tuple[set[str], set[str]]:
    """Classify discovered surface against OWASP Top 10 for LLM Applications 2026 (LLM01-LLM10)."""
    surface: set[str] = set()
    findings: set[str] = set()

    prompt_params = {"prompt", "system", "instruction", "message", "messages", "query", "input", "context"}
    llm01_re = re.compile(r"(?:^|/)(?:chat|completions|prompt|ask|generate|inference|copilot|assistant|summarize|translate)(?:/|\?|$)", re.I)
    llm02_re = re.compile(r"(?:^|/)(?:v1/files|v1/batches|transcripts?|conversations?|chat[-_]?history|export[-_]?chat)(?:/|\?|$)", re.I)
    llm03_re = re.compile(r"(?:^|/)(?:v1/assistants|tools?|functions?|actions?|plugins?|workflows?/run|execute)(?:/|\?|$)", re.I)
    llm04_re = re.compile(r"(?:^|/)(?:mcp(?:/sse)?|\.well-known/ai-plugin\.json|v1/models|api/tags|langserve|litellm|flowise|dify|open-webui|gradio_api)(?:/|\?|$)", re.I)
    llm05_re = re.compile(r"(?:^|/)(?:fine[-_]?tun(?:e|ing)|train(?:ing)?|datasets?|ingest(?:ion)?|knowledge[-_]?base|documents?/upload|feedback)(?:/|\?|$)", re.I)
    llm06_re = re.compile(r"(?:^|/)(?:v1/(?:chat/completions|completions|embeddings|images|audio)|api/(?:generate|ps)|stream|batch)(?:/|\?|$)", re.I)
    llm07_re = re.compile(r"(?:^|/)(?:rag|grounding|citations?|qa|fact[-_]?check|ai[-_]?(?:search|advice|summary))(?:/|\?|$)", re.I)
    llm08_re = re.compile(r"(?:^|/)(?:system[-_]?prompt|prompts?|prompt[-_]?templates?|tool[-_]?schemas?|memory|context|\.well-known/agent(?:-card)?\.json)(?:/|\?|$)", re.I)
    llm09_re = re.compile(r"(?:^|/)(?:qdrant|chromadb|milvus|weaviate|pinecone|collections|v1/schema|embeddings|vector(?:db|store)?|similarity|retrieve)(?:/|\?|$)", re.I)
    llm10_re = re.compile(r"(?:^|/)(?:ai[-_]?(?:render|preview|html|sql|code)|markdown[-_]?render|mermaid|text2sql|nl2sql)(?:/|\?|$)", re.I)

    ai_stack_markers = (
        "ollama", "open webui", "open-webui", "dify", "flowise", "langfuse",
        "langflow", "gradio", "litellm", "vllm", "qdrant", "chromadb",
        "weaviate", "milvus", "mcp-session-id", "model context protocol",
    )

    def _inspect_item(item: str, path_str: str, query_str: str = "") -> None:
        if llm01_re.search(path_str):
            surface.add(item)
            findings.add(f"LLM01\tprompt-entry-surface\t{item}\tPrompt/Chat input surface")
        elif query_str:
            q_keys = {k.strip().lower() for k, _ in urllib.parse.parse_qsl(query_str, keep_blank_values=True) if k.strip()}
            if q_keys & prompt_params:
                surface.add(item)
                findings.add(f"LLM01\tprompt-query-param\t{item}\tPrompt-like query parameter")
        if llm02_re.search(path_str):
            surface.add(item)
            findings.add(f"LLM02\tsensitive-llm-data\t{item}\tLLM files/transcripts/history surface")
        if llm03_re.search(path_str):
            surface.add(item)
            findings.add(f"LLM03\texcessive-agency-surface\t{item}\tTools/Functions/Actions/Workflows surface")
        if llm04_re.search(path_str):
            surface.add(item)
            findings.add(f"LLM04\tllm-supply-chain\t{item}\tModel/Plugin/MCP supply chain surface")
        if llm05_re.search(path_str):
            surface.add(item)
            findings.add(f"LLM05\tpoisoning-ingest-surface\t{item}\tFine-tuning/Ingestion/Dataset surface")
        if llm06_re.search(path_str):
            surface.add(item)
            findings.add(f"LLM06\tconsumption-surface\t{item}\tInference/Embedding/Batch consumption surface")
        if llm07_re.search(path_str):
            surface.add(item)
            findings.add(f"LLM07\tmisinformation-surface\t{item}\tRAG/QA/Grounding surface")
        if llm08_re.search(path_str):
            surface.add(item)
            findings.add(f"LLM08\thidden-context-surface\t{item}\tPrompt/Template/Schema/Memory surface")
        if llm09_re.search(path_str):
            surface.add(item)
            findings.add(f"LLM09\tvector-embedding-surface\t{item}\tVector DB / Embedding surface")
        if llm10_re.search(path_str):
            surface.add(item)
            findings.add(f"LLM10\toutput-handling-surface\t{item}\tAI output render/SQL/code surface")

    for u in urls:
        u_s = str(u).strip()
        if not u_s:
            continue
        try:
            parsed = urllib.parse.urlparse(u_s)
        except ValueError:
            continue
        _inspect_item(u_s, parsed.path or "", parsed.query or "")

    for ep in endpoints:
        ep_s = str(ep).strip()
        if ep_s:
            _inspect_item(ep_s, ep_s)

    if http_jsonl is not None and http_jsonl.exists():
        for line in read_lines(http_jsonl):
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            url = str(rec.get("url") or "").strip()
            if not url or int(rec.get("status_code") or 0) <= 0:
                continue
            blob = " ".join([
                str(rec.get("title") or ""),
                " ".join(str(t) for t in (rec.get("tech") or [])),
                json.dumps(rec.get("header") or {}, ensure_ascii=False),
            ]).lower()
            for marker in ai_stack_markers:
                if marker in blob:
                    surface.add(url)
                    findings.add(f"LLM04\tai-stack-detected\t{url}\tstack={marker}")
                    break

    return surface, findings


def _extract_html_title_and_words(body: bytes) -> tuple[str, int]:
    text = body.decode("utf-8", errors="ignore")
    m = re.search(r"<title[^>]*>(.*?)</title>", text[:8192], re.I | re.S)
    title = re.sub(r"\s+", " ", m.group(1)).strip().lower()[:120] if m else ""
    words = len(re.findall(r"\S+", text[:16384]))
    return title, words


def _extract_token_set(body: bytes) -> frozenset[str]:
    """Extract normalized alphanumeric tokens (len >= 3) for fast Jaccard soft-404 comparison."""
    text = body[:16384].decode("utf-8", errors="ignore").lower()
    tokens = re.findall(r"[a-z0-9_]{3,32}", text)
    return frozenset(tokens[:500])


def _jaccard_similarity(a: frozenset[str], b: frozenset[str]) -> float:
    if not a or not b:
        return 0.0
    union_len = len(a | b)
    return (len(a & b) / union_len) if union_len else 0.0


def validate_sensitive_response(
    url: str,
    status_code: int,
    content_type: str,
    body: bytes,
    baseline: Optional[tuple] = None,
) -> tuple[bool, str]:
    """Reject soft-404 / dynamic SPA catch-all responses (SHA256, length, title, words, Jaccard) and verify signatures."""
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
        if len(baseline) >= 5:
            b_title, b_words = baseline[3], baseline[4]
            title, words = _extract_html_title_and_words(body)
            if b_title and title and title == b_title:
                return False, "soft-404-title"
            if b_words >= 30 and words >= 30 and abs(words - b_words) <= max(5, int(b_words * 0.05)):
                return False, "soft-404-words"
        if len(baseline) >= 6 and isinstance(baseline[5], frozenset) and len(baseline[5]) >= 15:
            if _jaccard_similarity(_extract_token_set(body), baseline[5]) >= 0.85:
                return False, "soft-404-jaccard"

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
    if path_low.endswith((".well-known/agent.json", ".well-known/agent-card.json")):
        try:
            obj = json.loads(text)
            ok = isinstance(obj, dict) and "name" in obj and any(
                k in obj for k in ("url", "skills", "capabilities", "version", "provider", "authentication")
            )
        except Exception:
            ok = False
        return (True, "confirmed") if ok else (False, "invalid-signature")
    if path_low.endswith(".well-known/ai-plugin.json"):
        try:
            obj = json.loads(text)
            ok = isinstance(obj, dict) and any(
                k in obj for k in ("schema_version", "name_for_model", "name_for_human", "api")
            )
        except Exception:
            ok = False
        return (True, "confirmed") if ok else (False, "invalid-signature")
    if path_low.endswith(("v1/models", "v1/assistants", "v1/files")):
        try:
            obj = json.loads(text)
            ok = isinstance(obj, dict) and (isinstance(obj.get("data"), list) or obj.get("object") == "list")
        except Exception:
            ok = False
        return (True, "confirmed") if ok else (False, "invalid-signature")
    if path_low.endswith(("api/tags", "api/ps")):
        try:
            obj = json.loads(text)
            ok = isinstance(obj, dict) and isinstance(obj.get("models"), list)
        except Exception:
            ok = False
        return (True, "confirmed") if ok else (False, "invalid-signature")
    if path_low in ("collections", "api/v1/collections") or path_low.endswith(("/collections", "/api/v1/collections")):
        try:
            obj = json.loads(text)
            ok = isinstance(obj, list) or (
                isinstance(obj, dict) and any(k in obj for k in ("result", "collections", "status"))
            )
        except Exception:
            ok = False
        return (True, "confirmed") if ok else (False, "invalid-signature")
    if path_low == "v1/schema" or path_low.endswith("/v1/schema"):
        try:
            obj = json.loads(text)
            ok = isinstance(obj, dict) and isinstance(obj.get("classes"), list)
        except Exception:
            ok = False
        return (True, "confirmed") if ok else (False, "invalid-signature")
    if path_low in ("mcp", "mcp/sse") or path_low.endswith(("/mcp", "/mcp/sse")):
        ct_low = content_type.lower()
        low = text.lower()
        ok = ("application/json" in ct_low or "text/event-stream" in ct_low) and any(
            m in low for m in ("jsonrpc", "protocolversion", "event: endpoint", "mcp", "serverinfo")
        )
        return (True, "confirmed") if ok else (False, "invalid-signature")
    if path_low.endswith(("actuator/health", "actuator/env", "actuator/mappings")):
        try:
            obj = json.loads(text)
            ok = isinstance(obj, dict) and any(k in obj for k in ("status", "activeProfiles", "propertySources", "contexts"))
        except Exception:
            ok = False
        return (True, "confirmed") if ok else (False, "invalid-signature")
    if path_low == "metrics" or path_low.endswith("/metrics"):
        ok = "# HELP " in text or "# TYPE " in text
        return (True, "confirmed") if ok else (False, "invalid-signature")
    if path_low == "healthz" or path_low.endswith("/healthz"):
        low = text.strip().lower()
        ok = low in ("ok", "healthy", "alive") or ("\"status\"" in low and len(low) < 2048)
        return (True, "confirmed") if ok else (False, "invalid-signature")
    if path_low.endswith("debug/vars"):
        try:
            obj = json.loads(text)
            ok = isinstance(obj, dict) and ("cmdline" in obj or "memstats" in obj)
        except Exception:
            ok = False
        return (True, "confirmed") if ok else (False, "invalid-signature")
    if path_low in ("graphql", "api/graphql", "v1/graphql") or path_low.endswith(("/graphql", "/api/graphql", "/v1/graphql")):
        try:
            obj = json.loads(text)
            ok = isinstance(obj, dict) and ("data" in obj or "errors" in obj)
        except Exception:
            ok = False
        return (True, "confirmed") if ok else (False, "invalid-signature")
    if path_low.endswith(".well-known/openid-configuration"):
        try:
            obj = json.loads(text)
            ok = isinstance(obj, dict) and "issuer" in obj and any(
                k in obj for k in ("authorization_endpoint", "token_endpoint", "jwks_uri")
            )
        except Exception:
            ok = False
        return (True, "confirmed") if ok else (False, "invalid-signature")
    if path_low.endswith(".well-known/jwks.json"):
        try:
            obj = json.loads(text)
            ok = isinstance(obj, dict) and isinstance(obj.get("keys"), list)
        except Exception:
            ok = False
        return (True, "confirmed") if ok else (False, "invalid-signature")
    if path_low.endswith(".well-known/apple-app-site-association"):
        try:
            obj = json.loads(text)
            ok = isinstance(obj, dict) and any(k in obj for k in ("applinks", "webcredentials", "activitycontinuation"))
        except Exception:
            ok = False
        return (True, "confirmed") if ok else (False, "invalid-signature")
    if path_low.endswith(".well-known/assetlinks.json"):
        try:
            obj = json.loads(text)
            ok = isinstance(obj, list) and any(isinstance(x, dict) and "target" in x for x in obj)
        except Exception:
            ok = False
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

    # Download recursivo (BFS ate 3 niveis) somente no escopo do alvo e sem bibliotecas/SDKs (jQuery, etc.)
    # Inclui JS, source maps (.map), JSON, TXT, MD, YAML, XML, TOML, GraphQL e configs descobertos
    js_files_dir.mkdir(parents=True, exist_ok=True)
    manifest_file = js_files_dir / "manifest.tsv"
    existing_manifest: dict[str, str] = {}
    if manifest_file.exists():
        for line in read_lines(manifest_file):
            parts = line.split("\t", 1)
            if len(parts) == 2:
                existing_manifest[parts[0]] = parts[1]

    all_discovered_urls = read_lines(cfg.dirs["08_urls"] / "all-urls-unique.txt") or read_lines(cfg.dirs["08_urls"] / "all-urls.txt")
    seed_urls: list[str] = []
    seen_urls: set[str] = set(existing_manifest.values())
    for u in live_js + all_discovered_urls:
        if u not in seen_urls and is_target_downloadable_asset(u, cfg):
            seen_urls.add(u)
            seed_urls.append(u)

    def _pick_ext(url: str) -> str:
        p_low = urllib.parse.urlparse(url).path.lower()
        if p_low.endswith(".js.map"):
            return ".js.map"
        for ext in RECURSIVE_ASSET_EXTS:
            if p_low.endswith(ext):
                return ext
        return ".txt" if ".env" in p_low else ".js"

    def _fetch_one(url: str) -> Optional[tuple[str, str, list[str]]]:
        if STOP_EVENT.is_set():
            return None
        digest = hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]
        ext = _pick_ext(url)
        fname = f"{digest}{ext}"
        dest = js_files_dir / fname
        if dest.exists() and dest.stat().st_size > 0:
            try:
                cached_text = dest.read_bytes()[:2_097_152].decode("utf-8", errors="ignore")
                return fname, url, extract_recursive_asset_urls(url, cached_text, cfg)
            except OSError:
                return fname, url, []
        status, ct, data = http_fetch_bytes(url, max_bytes=cfg.max_js_bytes + 1, timeout=15, extra_headers=cfg.headers)
        if status != 200 or not data or len(data) > cfg.max_js_bytes:
            return None
        prefix = data.lstrip()[:128].lower()
        if "text/html" in ct.lower() or prefix.startswith((b"<!doctype html", b"<html")):
            return None
        dest.write_bytes(data)
        text_body = data[:2_097_152].decode("utf-8", errors="ignore")
        child_urls = extract_recursive_asset_urls(url, text_body, cfg)
        return fname, url, child_urls

    frontier = seed_urls[: cfg.max_js_files]
    max_depth = 3
    for depth in range(max_depth):
        if not frontier or STOP_EVENT.is_set():
            break
        budget = max(0, cfg.max_js_files - len(existing_manifest))
        if budget <= 0:
            break
        batch = frontier[:budget]
        fetched_ok = 0
        next_frontier: list[str] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(10, max(2, cfg.jobs * 2))) as pool:
            for idx, res in enumerate(pool.map(_fetch_one, batch), start=1):
                if res:
                    existing_manifest[res[0]] = res[1]
                    fetched_ok += 1
                    for child in res[2]:
                        if child not in seen_urls:
                            seen_urls.add(child)
                            next_frontier.append(child)
                if idx % 25 == 0 or idx == len(batch):
                    logger.log(f"[PROGRESS] [09_js/recursive-d{depth}] {idx}/{len(batch)} verificados ({fetched_ok} salvos)")
        logger.log(
            f"[09_js/recursive] Nivel {depth}: {len(batch)} verificados -> {fetched_ok} salvos | "
            f"{len(next_frontier)} novos arquivos do alvo descobertos"
        )
        frontier = next_frontier

    write_text(
        manifest_file,
        "".join(f"{k}\t{v}\n" for k, v in sorted(existing_manifest.items())),
    )
    local_js = sorted(
        p for p in js_files_dir.iterdir()
        if p.is_file() and (p.suffix.lower() in RECURSIVE_ASSET_EXTS or p.name.endswith(".js.map"))
    )
    logger.log(f"[09_js] Arquivos do alvo baixados localmente (JS/JSON/TXT/MD/configs): {len(local_js)}")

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
        mantra_targets = [u for u in read_lines(js_urls_file) if not is_vendor_or_sdk_asset(u)]
        if not mantra_targets:
            return
        mantra_in = out_dir / "mantra-targets.txt"
        write_fresh_unique(mantra_targets[:200], mantra_in)
        mantra_timeout = 480 if cfg.profile == "deep" else (120 if cfg.profile == "fast" else 180)
        run_cmd(
            cfg, ckpt, logger, stage, "mantra",
            ["mantra"],
            output_file=mantra_out, stdin_file=mantra_in, timeout=mantra_timeout, accept_nonzero=True,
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

    ai_hits = scan_js_for_ai_secrets(local_js, manifest_map)
    ai_agentic_rows: set[str] = set()
    ai_llm_rows: set[str] = set()
    if ai_hits:
        for asi_cat, rule, origin, fname, masked in ai_hits:
            consolidated.add(f"ai-secrets\t{rule}\t{origin}\t{fname}\t{masked}")
            ai_agentic_rows.add(f"{asi_cat}\tai-provider-key\t{origin}\t{rule} ({fname})")
            ai_llm_rows.add(f"LLM02\tai-provider-key\t{origin}\t{rule} ({fname})")
    js_asi_rows, js_llm_rows = scan_js_for_llm_agentic_indicators(local_js, manifest_map)
    ai_agentic_rows.update(js_asi_rows)
    ai_llm_rows.update(js_llm_rows)
    if ai_agentic_rows:
        save_unique(ai_agentic_rows, out_dir / "owasp-agentic-ai-findings.tsv")
    if ai_llm_rows:
        save_unique(ai_llm_rows, out_dir / "owasp-llm-ai-findings.tsv")

    cloud_sec_hits, cloud_ep_rows = scan_js_for_cloud_baas_db(local_js, manifest_map)
    if cloud_sec_hits:
        cloud_sec_rows: set[str] = set()
        for prov, rule, origin, fname, masked in cloud_sec_hits:
            consolidated.add(f"cloud-baas-db\t{rule}\t{origin}\t{fname}\t{masked}")
            cloud_sec_rows.add(f"{prov}\t{rule}\t{origin}\t{fname}\t{masked}")
        save_unique(cloud_sec_rows, out_dir / "cloud-baas-db-secrets.tsv")
    if cloud_ep_rows:
        save_unique(cloud_ep_rows, out_dir / "cloud-baas-db-endpoints.tsv")
    rbac_rows = extract_rbac_surface_from_js(local_js, manifest_map)
    if rbac_rows:
        save_unique(rbac_rows, out_dir / "rbac-surface.tsv")
    infra_leaks = scan_internal_infra_leaks(local_js, manifest_map, cfg.dirs["06_http"] / "httpx.jsonl")
    if infra_leaks:
        save_unique(infra_leaks, out_dir / "internal-infra-leaks.tsv")
    taint_rows = scan_js_taint_candidates(local_js, manifest_map)
    if taint_rows:
        save_unique(taint_rows, out_dir / "js-taint-candidates.tsv")
    rt_rows = scan_realtime_protocols_from_js(local_js, manifest_map)
    if rt_rows:
        save_unique(rt_rows, out_dir / "realtime-protocols-surface.tsv")
    tb_rows = scan_trust_boundaries_from_js(local_js, manifest_map)
    if tb_rows:
        save_unique(tb_rows, out_dir / "trust-boundaries-surface.tsv")
    js_contracts = reconstruct_api_contracts_from_js(local_js, manifest_map)
    if js_contracts:
        write_text(out_dir / "api-contracts-from-js.json", json.dumps(js_contracts, indent=2, ensure_ascii=False) + "\n")
    crypto_rows = scan_js_crypto_audit(local_js, manifest_map)
    if crypto_rows:
        save_unique(crypto_rows, out_dir / "js-crypto-audit.tsv")
    web3_rows = scan_web3_surface_from_js(local_js, manifest_map)
    if web3_rows:
        save_unique(web3_rows, out_dir / "web3-surface.tsv")
    debug_rows = scan_debug_and_mock_surface(local_js, manifest_map)
    if debug_rows:
        save_unique(debug_rows, out_dir / "debug-and-mock-surface.tsv")
    hydrated_rows = scan_hydrated_state_leaks(local_js, manifest_map)
    if hydrated_rows:
        save_unique(hydrated_rows, out_dir / "hydrated-state-leaks.tsv")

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
        ("AI/LLM Secrets (regex)", len(ai_hits), consolidated_path.name),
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

    ai_surface, ai_findings = classify_agentic_ai_surface(urls, endpoints, cfg.dirs["06_http"] / "httpx.jsonl")
    write_fresh_unique(ai_surface, out_dir / "owasp-agentic-ai-surface.txt")
    if ai_findings:
        save_unique(ai_findings, out_dir / "owasp-agentic-ai-findings.tsv")
    llm_surface, llm_findings = classify_llm_2026_surface(urls, endpoints, cfg.dirs["06_http"] / "httpx.jsonl")
    write_fresh_unique(llm_surface, out_dir / "owasp-llm-ai-surface.txt")
    if llm_findings:
        save_unique(llm_findings, out_dir / "owasp-llm-ai-findings.tsv")
    cloud_surface_rows = classify_cloud_baas_db_surface(urls, endpoints)
    if cloud_surface_rows:
        save_unique(cloud_surface_rows, out_dir / "cloud-baas-db-endpoints.tsv")
    dedup_urls = deduplicate_urls_semantically(urls)
    write_fresh_unique(dedup_urls, out_dir / "urls-dedup-semantic.txt")
    smap_sources = analyze_local_sourcemaps(cfg.dirs["09_js_files"])
    if smap_sources:
        write_fresh_unique(smap_sources, out_dir / "sourcemap-sources.txt")
    fw_routes = extract_framework_routes_from_js(cfg.dirs["09_js_files"])
    if fw_routes:
        write_fresh_unique(fw_routes, out_dir / "framework-routes.txt")
    dangling_cnames = detect_dangling_cnames(cfg.dirs["02_dns"] / "dnsx.jsonl")
    if dangling_cnames:
        save_unique(dangling_cnames, out_dir / "dangling-cnames.tsv")
    cors_confirmed = verify_cors_reflection(cfg.dirs["06_http"] / "httpx.jsonl", extra_headers=cfg.headers)
    if cors_confirmed:
        save_unique(cors_confirmed, cfg.dirs["06_http"] / "cors-confirmed.tsv")
    tls_sans = extract_tls_sans(cfg.dirs["06_http"] / "httpx.jsonl")
    if tls_sans:
        write_fresh_unique(tls_sans, out_dir / "tls-san-hosts.txt")
    panels_docs = detect_exposed_panels_and_docs(cfg.dirs["06_http"] / "httpx.jsonl")
    if panels_docs:
        save_unique(panels_docs, cfg.dirs["06_http"] / "exposed-panels-docs.tsv")
    public_buckets = verify_public_buckets(out_dir / "cloud-baas-db-endpoints.tsv", extra_headers=cfg.headers)
    if public_buckets:
        save_unique(public_buckets, cfg.dirs["12_files_dirs"] / "public-buckets-confirmed.tsv")
    csp_domains, csp_weaknesses = mine_csp_intelligence(cfg.dirs["06_http"] / "httpx.jsonl")
    if csp_domains:
        save_unique(csp_domains, out_dir / "csp-discovered-domains.tsv")
    if csp_weaknesses:
        save_unique(csp_weaknesses, cfg.dirs["06_http"] / "csp-weaknesses.tsv")
    env_drift = detect_environment_drift(cfg.dirs["06_http"] / "httpx.jsonl")
    if env_drift:
        save_unique(env_drift, out_dir / "env-drift.tsv")
    tp_scripts = inventory_third_party_scripts(
        read_lines(cfg.dirs["09_js"] / "js-urls.txt"),
        out_dir / "csp-discovered-domains.tsv",
        cfg.target,
    )
    if tp_scripts:
        save_unique(tp_scripts, out_dir / "third-party-scripts.tsv")
    proxy_topo = map_proxy_gateway_topology(cfg.dirs["06_http"] / "httpx.jsonl")
    if proxy_topo:
        save_unique(proxy_topo, cfg.dirs["06_http"] / "proxy-topology.tsv")
    js_files_dir = cfg.dirs["09_js_files"]
    local_js_list = sorted(js_files_dir.glob("*.js")) if js_files_dir.is_dir() else []
    tenant_rows = map_tenant_boundaries(urls, endpoints, local_js_list, {})
    if tenant_rows:
        save_unique(tenant_rows, out_dir / "tenant-boundaries.tsv")
    dns_posture = audit_dns_posture_and_saas(cfg.dirs["02_dns"] / "dnsx.jsonl")
    if dns_posture:
        save_unique(dns_posture, cfg.dirs["02_dns"] / "dns-posture-and-saas.tsv")
    tls_crypto = audit_tls_crypto_posture(cfg.dirs["06_http"] / "httpx.jsonl")
    if tls_crypto:
        save_unique(tls_crypto, cfg.dirs["06_http"] / "tls-crypto-posture.tsv")
    wasm_sw = scan_wasm_and_service_workers(urls, local_js_list, {})
    if wasm_sw:
        save_unique(wasm_sw, out_dir / "wasm-and-sw-surface.tsv")
    client_ml = scan_client_ml_models(urls, local_js_list, {})
    if client_ml:
        save_unique(client_ml, out_dir / "client-ml-models.tsv")
    pay_rows = map_payment_and_webhook_surface(urls, endpoints, local_js_list, {})
    if pay_rows:
        save_unique(pay_rows, out_dir / "payment-and-webhook-surface.tsv")
    logger.log(
        f"[11_endpoints] Superficie Agentic/AI (OWASP ASI 2026): {len(ai_surface)} ativos | {len(ai_findings)} indicadores | "
        f"OWASP LLM 2026: {len(llm_surface)} ativos | {len(llm_findings)} indicadores | "
        f"Cloud/BaaS/DB: {len(cloud_surface_rows)} endpoints | URLs dedup: {len(dedup_urls)} | "
        f"SourceMaps: {len(smap_sources)} | Framework routes: {len(fw_routes)} | "
        f"Dangling CNAMEs: {len(dangling_cnames)} | CORS confirmados: {len(cors_confirmed)} | "
        f"TLS SANs: {len(tls_sans)} | Panels/Docs: {len(panels_docs)} | Buckets publicos: {len(public_buckets)} | "
        f"CSP domains: {len(csp_domains)} | Env drift: {len(env_drift)}"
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
    all_probe_paths = sensitive_paths + AGENTIC_SENSITIVE_PATHS + DIAGNOSTIC_SENSITIVE_PATHS
    probe_urls = [f"{base}/{p}" for base in bases for p in all_probe_paths]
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
            baselines: dict[str, tuple[int, int, str, str, int, frozenset[str]]] = {}
            openapi_endpoints: set[str] = set()
            env_vars_rows: set[str] = set()
            graphql_rows: set[str] = set()
            robots_sitemap_routes: set[str] = set()
            oidc_jwks_rows: set[str] = set()
            openapi_lint_rows: set[str] = set()
            mobile_deeplink_rows: set[str] = set()

            def _probe_baseline(base_url: str) -> tuple[str, Optional[tuple[int, int, str, str, int, frozenset[str]]]]:
                probe_u = f"{base_url}/__rb_nonexistent_{secrets.token_hex(6)}__"
                bst, _, bbody = http_fetch_bytes(probe_u, max_bytes=16384, timeout=8, extra_headers=cfg.headers)
                if bst > 0:
                    b_title, b_words = _extract_html_title_and_words(bbody)
                    return base_url, (bst, len(bbody), hashlib.sha256(bbody).hexdigest(), b_title, b_words, _extract_token_set(bbody))
                return base_url, None

            with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, max(2, cfg.jobs * 2))) as pool:
                for b_url, b_info in pool.map(_probe_baseline, hit_bases):
                    if b_info:
                        baselines[b_url] = b_info

            def _verify_hit(item: tuple[str, int, int]) -> tuple[bool, str, list[str], list[str], Optional[str], list[str], list[str], list[str], list[str]]:
                u, sc, cl = item
                st, ct, body = http_fetch_bytes(u, max_bytes=131072 if u.lower().endswith(("swagger.json", "openapi.json", "sitemap.xml")) else 16384, timeout=8, extra_headers=cfg.headers)
                if st == 0:
                    return False, "", [], [], None, [], [], [], []
                b_url = extract_base_url(u) or ""
                ok, reason = validate_sensitive_response(u, st, ct, body, baselines.get(b_url))
                u_low = u.lower()
                gql_hit = probe_graphql_introspection(u, timeout=8, extra_headers=cfg.headers) if u_low.endswith(("/graphql", "/api/graphql", "/v1/graphql")) else None
                if not ok and not gql_hit:
                    return False, "", [], [], None, [], [], [], []
                is_oa = st == 200 and u_low.endswith(("swagger.json", "openapi.json"))
                oa_eps = extract_openapi_endpoints(b_url, body) if is_oa else []
                oa_lint = lint_openapi_security(b_url, body) if is_oa else []
                ev_rows = parse_confirmed_env_vars(u, body) if (st == 200 and ".env" in u_low) else []
                rs_routes = extract_robots_and_sitemap_routes(u, body) if (st == 200 and u_low.endswith(("robots.txt", "sitemap.xml"))) else []
                oj_rows = parse_oidc_jwks_metadata(u, body) if (st == 200 and u_low.endswith((".well-known/openid-configuration", ".well-known/jwks.json"))) else []
                md_rows = parse_mobile_deeplinks(u, body) if (st == 200 and u_low.endswith((".well-known/apple-app-site-association", ".well-known/assetlinks.json"))) else []
                tag = "200 CONFIRMED" if st == 200 else str(st)
                return True, f"[{tag}] ({len(body) or cl}B) {u}", oa_eps, ev_rows, gql_hit, rs_routes, oj_rows, oa_lint, md_rows

            with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, max(2, cfg.jobs * 2))) as pool:
                for ok, formatted, oa_eps, ev_rows, gql_hit, rs_routes, oj_rows, oa_lint, md_rows in pool.map(_verify_hit, cand_hits):
                    if ok and formatted:
                        exposed.append(formatted)
                        if oa_eps:
                            openapi_endpoints.update(oa_eps)
                        if oa_lint:
                            openapi_lint_rows.update(oa_lint)
                        if ev_rows:
                            env_vars_rows.update(ev_rows)
                        if gql_hit:
                            graphql_rows.add(gql_hit)
                        if rs_routes:
                            robots_sitemap_routes.update(rs_routes)
                        if oj_rows:
                            oidc_jwks_rows.update(oj_rows)
                        if md_rows:
                            mobile_deeplink_rows.update(md_rows)
                    else:
                        rejected += 1
            if mobile_deeplink_rows:
                save_unique(mobile_deeplink_rows, out_dir / "mobile-deeplinks.tsv")
                logger.log(f"[12_files_dirs] Apps moveis / Deep Links confirmados: {len(mobile_deeplink_rows)}")
            if openapi_endpoints:
                save_unique(openapi_endpoints, out_dir / "openapi-extracted-endpoints.txt")
                logger.log(f"[12_files_dirs] Endpoints extraidos de OpenAPI/Swagger confirmados: {len(openapi_endpoints)}")
                shadow_rows = detect_shadow_apis(out_dir / "openapi-extracted-endpoints.txt", cfg.dirs["11_endpoints"] / "endpoints-from-js.txt")
                if shadow_rows:
                    save_unique(shadow_rows, cfg.dirs["11_endpoints"] / "shadow-apis.tsv")
                    logger.log(f"[12_files_dirs] Shadow APIs (no JS, ausentes no OpenAPI): {len(shadow_rows)}")
            if openapi_lint_rows:
                save_unique(openapi_lint_rows, out_dir / "openapi-security-lint.tsv")
                logger.log(f"[12_files_dirs] Alertas de seguranca em OpenAPI/Swagger: {len(openapi_lint_rows)}")
            if env_vars_rows:
                save_unique(env_vars_rows, out_dir / "env-extracted-vars.tsv")
                logger.log(f"[12_files_dirs] Variaveis extraidas de .env confirmados: {len(env_vars_rows)}")
            if graphql_rows:
                save_unique(graphql_rows, out_dir / "graphql-confirmed.tsv")
                logger.log(f"[12_files_dirs] Endpoints GraphQL validados: {len(graphql_rows)}")
            if robots_sitemap_routes:
                save_unique(robots_sitemap_routes, out_dir / "robots-sitemap-routes.txt")
                logger.log(f"[12_files_dirs] Rotas extraidas de robots.txt/sitemap.xml: {len(robots_sitemap_routes)}")
            if oidc_jwks_rows:
                save_unique(oidc_jwks_rows, out_dir / "oidc-jwks-metadata.tsv")
                logger.log(f"[12_files_dirs] Metadados OIDC/JWKS confirmados: {len(oidc_jwks_rows)}")

        write_fresh_unique(exposed, out_dir / "sensitive-live.txt")
        agentic_live: list[str] = []
        agentic_live_rows: set[str] = set()
        llm_live_rows: set[str] = set()
        for row in exposed:
            u_match = URL_RE.findall(row)
            if not u_match:
                continue
            u_path = urllib.parse.urlparse(u_match[0]).path.lower().lstrip("/")
            if any(u_path == p or u_path.endswith("/" + p) for p in AGENTIC_SENSITIVE_PATHS):
                agentic_live.append(row)
                tag = row.split(" ", 1)[0]
                if ".well-known/agent" in u_path:
                    asi, llm = "ASI07", "LLM08"
                elif ".well-known/ai-plugin.json" in u_path or u_path in ("mcp", "mcp/sse") or u_path.endswith(("/mcp", "/mcp/sse")):
                    asi, llm = "ASI04", "LLM04"
                elif u_path in ("collections", "api/v1/collections", "v1/schema") or u_path.endswith(("/collections", "/api/v1/collections", "/v1/schema")):
                    asi, llm = "ASI06", "LLM09"
                elif u_path.endswith("v1/files"):
                    asi, llm = "ASI03", "LLM02"
                elif u_path.endswith("v1/assistants"):
                    asi, llm = "ASI02", "LLM03"
                elif u_path.endswith("api/ps"):
                    asi, llm = "ASI04", "LLM06"
                else:
                    asi, llm = "ASI02", "LLM04"
                agentic_live_rows.add(f"{asi}\tagentic-endpoint-exposed\t{u_match[0]}\t{tag}")
                llm_live_rows.add(f"{llm}\tllm-endpoint-exposed\t{u_match[0]}\t{tag}")
        write_fresh_unique(agentic_live, out_dir / "owasp-agentic-ai-live.txt")
        if agentic_live_rows:
            save_unique(agentic_live_rows, out_dir / "owasp-agentic-ai-findings.tsv")
            logger.log(f"[12_files_dirs] Endpoints Agentic/AI confirmados ao vivo: {len(agentic_live)}")
        if llm_live_rows:
            save_unique(llm_live_rows, out_dir / "owasp-llm-ai-findings.tsv")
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

    # 1. Subdomain Takeover + 2. Nuclei (focused + CVE separados em paralelo)
    cname_file = cfg.dirs["02_dns"] / "cname-hosts.txt"
    takeover_in = cname_file if cname_file.exists() and count_lines(cname_file) > 0 else cfg.dirs["01_subdomains"] / "all-subdomains.txt"
    live_urls_file = cfg.dirs["06_http"] / "live-urls.txt"
    nuc_focused = out_dir / "nuclei-focused.jsonl"
    nuc_cve = out_dir / "nuclei-cve.jsonl"
    nuc_deep = out_dir / "nuclei-deep.jsonl"
    nuc_err = out_dir / "nuclei-errors.log"
    has_nuclei = live_urls_file.exists() and count_lines(live_urls_file) > 0 and command_exists("nuclei")

    def task_subzy() -> None:
        if takeover_in.exists() and count_lines(takeover_in) > 0 and command_exists("subzy"):
            run_cmd(
                cfg, ckpt, logger, stage, "subzy",
                ["subzy", "run", "--targets", str(takeover_in), "--hide_fails", "--https", "--concurrency", "20", "--timeout", "10"],
                output_file=out_dir / "subzy.txt", timeout=1800, accept_nonzero=True,
            )

    def task_takeover_py() -> None:
        tk_script = next((p for p in (SCRIPT_DIR / "takeover.py", SCRIPT_DIR / "takeover" / "takeover.py") if p.is_file()), None)
        if tk_script and takeover_in.exists() and count_lines(takeover_in) > 0:
            run_cmd(
                cfg, ckpt, logger, stage, "takeover-py",
                [find_repo_python("takeover"), str(tk_script), "-l", str(takeover_in), "-o", str(out_dir / "takeover.txt"), "-T", "3", "-v"],
                timeout=1800,
            )

    def task_nuclei_focused() -> None:
        if not has_nuclei:
            return
        run_cmd(
            cfg, ckpt, logger, stage, "nuclei-focused",
            [
                "nuclei", "-l", str(live_urls_file),
                "-tags", "exposure,misconfig,panel,takeover,token,default-login,config,backup,cors,ssl,headers,ssrf,redirect,lfi,sqli,xss,xxe,ssti,idor,auth-bypass,ai,llm,mcp,ollama",
                "-etags", "dos,fuzz,cve",
                "-s", "info,low,medium,high,critical,unknown",
                "-rl", str(cfg.nuclei_rl), "-c", str(cfg.nuclei_conc), "-bs", "10",
                "-timeout", "10", "-retries", "1", "-stats", "-si", "15", "-duc",
                "-jsonl", "-o", str(nuc_focused), "-elog", str(nuc_err), "-no-color",
                *cli_header_args(cfg.headers, "-H"),
            ],
            timeout=3600,
        )

    def task_nuclei_cve() -> None:
        if not has_nuclei or cfg.profile == "fast":
            return
        run_cmd(
            cfg, ckpt, logger, stage, "nuclei-cve",
            [
                "nuclei", "-l", str(live_urls_file),
                "-tags", "cve",
                "-etags", "dos,fuzz",
                "-s", "medium,high,critical",
                "-rl", str(cfg.nuclei_rl), "-c", str(cfg.nuclei_conc), "-bs", "10",
                "-timeout", "10", "-retries", "1", "-stats", "-si", "15", "-duc",
                "-jsonl", "-o", str(nuc_cve), "-elog", str(nuc_err), "-no-color",
                *cli_header_args(cfg.headers, "-H"),
            ],
            timeout=7200,
        )

    def task_nuclei_deep() -> None:
        if not has_nuclei or cfg.profile != "deep":
            return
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

    run_tasks_parallel(cfg, [task_subzy, task_takeover_py, task_nuclei_focused, task_nuclei_cve, task_nuclei_deep])

    if has_nuclei and not STOP_EVENT.is_set():
        all_jsonl: list[str] = read_lines(nuc_focused) + read_lines(nuc_cve) + read_lines(nuc_deep)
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
            logger.log(f"[13_vulnerabilities] Nuclei findings unicos (focused+cve+deep): {len(tsv_rows)}")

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
        ("Superficie Agentic/AI (OWASP ASI)", d["11_endpoints"] / "owasp-agentic-ai-surface.txt"),
        ("Endpoints Agentic/AI confirmados", d["12_files_dirs"] / "owasp-agentic-ai-live.txt"),
        ("Indicadores OWASP Agentic (ASI01-ASI10)", d["11_endpoints"] / "owasp-agentic-ai-findings.tsv"),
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
    ])

    asi_counts: dict[str, int] = {f"ASI{i:02d}": 0 for i in range(1, 11)}
    for row in read_lines(d["11_endpoints"] / "owasp-agentic-ai-findings.tsv"):
        code = row.split("\t", 1)[0].strip().upper()
        if code in asi_counts:
            asi_counts[code] += 1

    llm_counts: dict[str, int] = {f"LLM{i:02d}": 0 for i in range(1, 11)}
    for row in read_lines(d["11_endpoints"] / "owasp-llm-ai-findings.tsv"):
        code = row.split("\t", 1)[0].strip().upper()
        if code in llm_counts:
            llm_counts[code] += 1

    lines.extend([
        "## Superficie Agentic / AI (OWASP Top 10 for Agentic Applications 2026 — ASI01–ASI10)",
        "",
        "| Codigo | Superficie / Indicadores | Evidencia |",
        "|---|---:|---|",
        f"| **ASI01 — Agent Goal Hijack** | {asi_counts['ASI01']} | `owasp-agentic-ai-findings.tsv` |",
        f"| **ASI02 — Tool Misuse & Exploitation** | {asi_counts['ASI02']} | `owasp-agentic-ai-findings.tsv` |",
        f"| **ASI03 — Identity & Privilege Abuse** | {asi_counts['ASI03']} | `secrets-consolidated.tsv` |",
        f"| **ASI04 — Agentic Supply Chain (MCP/Stacks)** | {asi_counts['ASI04']} | `owasp-agentic-ai-findings.tsv` |",
        f"| **ASI05 — Unexpected Code Execution (RCE)** | {asi_counts['ASI05']} | `owasp-agentic-ai-findings.tsv` |",
        f"| **ASI06 — Memory & Context Poisoning (RAG/Vector)** | {asi_counts['ASI06']} | `owasp-agentic-ai-findings.tsv` |",
        f"| **ASI07 — Insecure Inter-Agent Comm. (A2A)** | {asi_counts['ASI07']} | `owasp-agentic-ai-live.txt` |",
        f"| **ASI08 — Cascading Failures (Orchestration)** | {asi_counts['ASI08']} | `owasp-agentic-ai-findings.tsv` |",
        f"| **ASI09 — Human-Agent Trust Exploitation (HITL)** | {asi_counts['ASI09']} | `owasp-agentic-ai-findings.tsv` |",
        f"| **ASI10 — Rogue Agents (Autonomous/Daemons)** | {asi_counts['ASI10']} | `owasp-agentic-ai-findings.tsv` |",
        f"| **Endpoints AI/Agentes Confirmados (200/403)** | {count_lines(d['12_files_dirs'] / 'owasp-agentic-ai-live.txt')} | `owasp-agentic-ai-live.txt` |",
        "",
        "## Superficie LLM (OWASP Top 10 for LLM Applications 2026 — LLM01–LLM10)",
        "",
        "| Codigo | Superficie / Indicadores | Evidencia |",
        "|---|---:|---|",
        f"| **LLM01 — Prompt Injection** | {llm_counts['LLM01']} | `owasp-llm-ai-findings.tsv` |",
        f"| **LLM02 — Sensitive Information Disclosure** | {llm_counts['LLM02']} | `owasp-llm-ai-findings.tsv` |",
        f"| **LLM03 — Excessive Agency** | {llm_counts['LLM03']} | `owasp-llm-ai-findings.tsv` |",
        f"| **LLM04 — Supply Chain** | {llm_counts['LLM04']} | `owasp-llm-ai-findings.tsv` |",
        f"| **LLM05 — Data and Model Poisoning** | {llm_counts['LLM05']} | `owasp-llm-ai-findings.tsv` |",
        f"| **LLM06 — Unbounded Consumption** | {llm_counts['LLM06']} | `owasp-llm-ai-findings.tsv` |",
        f"| **LLM07 — Misinformation** | {llm_counts['LLM07']} | `owasp-llm-ai-findings.tsv` |",
        f"| **LLM08 — Hidden Context Exposure** | {llm_counts['LLM08']} | `owasp-llm-ai-findings.tsv` |",
        f"| **LLM09 — Vector and Embedding Weaknesses** | {llm_counts['LLM09']} | `owasp-llm-ai-findings.tsv` |",
        f"| **LLM10 — Improper Output Handling** | {llm_counts['LLM10']} | `owasp-llm-ai-findings.tsv` |",
        "",
        "## Cloud / PaaS / BaaS / Bancos de Dados Online (Vercel, Supabase, Firebase, etc.)",
        "",
        "| Categoria | Total | Arquivo |",
        "|---|---:|---|",
        f"| **Secrets / Connection Strings (Cloud/BaaS/DB)** | {count_lines(d['10_secrets'] / 'cloud-baas-db-secrets.tsv')} | `cloud-baas-db-secrets.tsv` |",
        f"| **Endpoints / Buckets / Projetos (Vercel, Supabase, Firebase, Neon, etc.)** | {count_lines(d['11_endpoints'] / 'cloud-baas-db-endpoints.tsv')} | `cloud-baas-db-endpoints.tsv` |",
        f"| **URLs Deduplicadas Semanticamente (IDs/UUIDs)** | {count_lines(d['11_endpoints'] / 'urls-dedup-semantic.txt')} | `urls-dedup-semantic.txt` |",
        f"| **Arquivos Extraidos de Source Maps (.js.map)** | {count_lines(d['11_endpoints'] / 'sourcemap-sources.txt')} | `sourcemap-sources.txt` |",
        f"| **Endpoints Extraidos de OpenAPI / Swagger** | {count_lines(d['12_files_dirs'] / 'openapi-extracted-endpoints.txt')} | `openapi-extracted-endpoints.txt` |",
        f"| **Rotas de Frameworks (Next.js / Nuxt / Vite)** | {count_lines(d['11_endpoints'] / 'framework-routes.txt')} | `framework-routes.txt` |",
        f"| **Variaveis Extraidas de .env Confirmados** | {count_lines(d['12_files_dirs'] / 'env-extracted-vars.tsv')} | `env-extracted-vars.tsv` |",
        f"| **Endpoints GraphQL Validados (Introspeccao)** | {count_lines(d['12_files_dirs'] / 'graphql-confirmed.tsv')} | `graphql-confirmed.tsv` |",
        f"| **CORS com Reflexao de Origin Confirmada** | {count_lines(d['06_http'] / 'cors-confirmed.tsv')} | `cors-confirmed.tsv` |",
        f"| **Buckets Publicos Confirmados (S3/GCS/Azure/R2)** | {count_lines(d['12_files_dirs'] / 'public-buckets-confirmed.tsv')} | `public-buckets-confirmed.tsv` |",
        f"| **Paineis / Docs de API Expostos (Passivo)** | {count_lines(d['06_http'] / 'exposed-panels-docs.tsv')} | `exposed-panels-docs.tsv` |",
        f"| **Dominios Extraidos de TLS SANs** | {count_lines(d['11_endpoints'] / 'tls-san-hosts.txt')} | `tls-san-hosts.txt` |",
        f"| **Rotas Extraidas de robots.txt / sitemap.xml** | {count_lines(d['12_files_dirs'] / 'robots-sitemap-routes.txt')} | `robots-sitemap-routes.txt` |",
        f"| **Dominios Extraidos de CSP (Terceiros/APIs)** | {count_lines(d['11_endpoints'] / 'csp-discovered-domains.tsv')} | `csp-discovered-domains.tsv` |",
        f"| **Diretivas CSP Permissivas** | {count_lines(d['06_http'] / 'csp-weaknesses.tsv')} | `csp-weaknesses.tsv` |",
        f"| **Metadados OIDC / JWKS Confirmados** | {count_lines(d['12_files_dirs'] / 'oidc-jwks-metadata.tsv')} | `oidc-jwks-metadata.tsv` |",
        f"| **Superficie RBAC / Roles / Feature Flags (JS)** | {count_lines(d['10_secrets'] / 'rbac-surface.tsv')} | `rbac-surface.tsv` |",
        f"| **Drift de Ambientes (dev/staging/qa vs prod)** | {count_lines(d['11_endpoints'] / 'env-drift.tsv')} | `env-drift.tsv` |",
        f"| **Shadow APIs (JS vs OpenAPI)** | {count_lines(d['11_endpoints'] / 'shadow-apis.tsv')} | `shadow-apis.tsv` |",
        f"| **Candidatos Source->Sink em JS** | {count_lines(d['10_secrets'] / 'js-taint-candidates.tsv')} | `js-taint-candidates.tsv` |",
        f"| **Protocolos Real-Time (WS/Socket.IO/gRPC/SSE)** | {count_lines(d['10_secrets'] / 'realtime-protocols-surface.tsv')} | `realtime-protocols-surface.tsv` |",
        f"| **Fronteiras de Confianca (postMessage/OAuth)** | {count_lines(d['10_secrets'] / 'trust-boundaries-surface.tsv')} | `trust-boundaries-surface.tsv` |",
        f"| **Fronteiras Multi-Tenant (Params/Headers)** | {count_lines(d['11_endpoints'] / 'tenant-boundaries.tsv')} | `tenant-boundaries.tsv` |",
        f"| **Topologia de Proxies / Gateways** | {count_lines(d['06_http'] / 'proxy-topology.tsv')} | `proxy-topology.tsv` |",
        f"| **Postura DNS + SaaS Corporativo (SPF/DMARC/TXT)** | {count_lines(d['02_dns'] / 'dns-posture-and-saas.tsv')} | `dns-posture-and-saas.tsv` |",
        f"| **Postura TLS / Ciphers / Wildcard Reuso** | {count_lines(d['06_http'] / 'tls-crypto-posture.tsv')} | `tls-crypto-posture.tsv` |",
        f"| **Modulos WebAssembly (.wasm) e Service Workers** | {count_lines(d['11_endpoints'] / 'wasm-and-sw-surface.tsv')} | `wasm-and-sw-surface.tsv` |",
        f"| **Modelos de IA/ML Client-Side (ONNX/GGUF/TFJS)** | {count_lines(d['11_endpoints'] / 'client-ml-models.tsv')} | `client-ml-models.tsv` |",
        f"| **Auditoria de Criptografia Client-Side (JS)** | {count_lines(d['10_secrets'] / 'js-crypto-audit.tsv')} | `js-crypto-audit.tsv` |",
        f"| **Apps Moveis / Deep Links (iOS/Android)** | {count_lines(d['12_files_dirs'] / 'mobile-deeplinks.tsv')} | `mobile-deeplinks.tsv` |",
        f"| **Superficie Web3 / RPC / Wallets (JS)** | {count_lines(d['10_secrets'] / 'web3-surface.tsv')} | `web3-surface.tsv` |",
        f"| **Flags de Debug / Mock / Bypass em Producao (JS)** | {count_lines(d['10_secrets'] / 'debug-and-mock-surface.tsv')} | `debug-and-mock-surface.tsv` |",
        f"| **Estado Hidratado / Configs Client-Side (__ENV__/__NEXT_DATA__)** | {count_lines(d['10_secrets'] / 'hydrated-state-leaks.tsv')} | `hydrated-state-leaks.tsv` |",
        f"| **Superficie de Pagamentos / Billing / Webhooks** | {count_lines(d['11_endpoints'] / 'payment-and-webhook-surface.tsv')} | `payment-and-webhook-surface.tsv` |",
        f"| **CNAMEs Orfaos / Dangling DNS (NXDOMAIN)** | {count_lines(d['11_endpoints'] / 'dangling-cnames.tsv')} | `dangling-cnames.tsv` |",
        "",
    ])

    asset_graph = build_asset_relationship_graph(d)
    write_text(d["14_reports"] / "asset-graph.json", json.dumps(asset_graph, indent=2, ensure_ascii=False) + "\n")
    risk_chains = correlate_risk_chains(d, asset_graph)
    if risk_chains:
        save_unique(risk_chains, d["14_reports"] / "risk-chains.tsv")
        lines.extend([
            "## Cadeias de Risco Correlacionadas (Compound Findings)",
            "",
            "| Severidade | Cadeia | Alvo | Detalhe |",
            "|---|---|---|---|",
        ])
        for row in sorted(risk_chains):
            p = row.split("\t")
            if len(p) >= 4:
                lines.append(f"| **{p[0]}** | `{p[1]}` | `{p[2]}` | {p[3]} |")
        lines.append("")

    priority_targets = compute_priority_targets(d, top_n=20)
    if priority_targets:
        lines.extend([
            "## Top Ativos Priorizados (Score de Achados Confirmados)",
            "",
            "| Score | Ativo | Sinais Confirmados |",
            "|---:|---|---|",
        ])
        for sc, host, tags in priority_targets:
            lines.append(f"| {sc} | `{host}` | {tags} |")
        lines.append("")

    summary_payload = {
        "target": cfg.target,
        "run_id": cfg.run_id,
        "generated_at": now_str(),
        "owasp_web_passive": owasp_audit_counts,
        "owasp_agentic_2026": asi_counts,
        "owasp_llm_2026": llm_counts,
        "validation_metrics": {
            "cloud_baas_db_secrets": count_lines(d["10_secrets"] / "cloud-baas-db-secrets.tsv"),
            "cloud_baas_db_endpoints": count_lines(d["11_endpoints"] / "cloud-baas-db-endpoints.tsv"),
            "urls_dedup_semantic": count_lines(d["11_endpoints"] / "urls-dedup-semantic.txt"),
            "sourcemap_sources": count_lines(d["11_endpoints"] / "sourcemap-sources.txt"),
            "openapi_endpoints": count_lines(d["12_files_dirs"] / "openapi-extracted-endpoints.txt"),
            "framework_routes": count_lines(d["11_endpoints"] / "framework-routes.txt"),
            "env_extracted_vars": count_lines(d["12_files_dirs"] / "env-extracted-vars.tsv"),
            "graphql_confirmed": count_lines(d["12_files_dirs"] / "graphql-confirmed.tsv"),
            "cors_confirmed": count_lines(d["06_http"] / "cors-confirmed.tsv"),
            "public_buckets_confirmed": count_lines(d["12_files_dirs"] / "public-buckets-confirmed.tsv"),
            "exposed_panels_docs": count_lines(d["06_http"] / "exposed-panels-docs.tsv"),
            "tls_san_hosts": count_lines(d["11_endpoints"] / "tls-san-hosts.txt"),
            "robots_sitemap_routes": count_lines(d["12_files_dirs"] / "robots-sitemap-routes.txt"),
            "dangling_cnames": count_lines(d["11_endpoints"] / "dangling-cnames.tsv"),
        },
        "priority_targets": [{"score": sc, "target": host, "signals": tags} for sc, host, tags in priority_targets],
    }
    summary_path = d["14_reports"] / "SUMMARY.json"
    prev_summary_path = d["14_reports"] / "SUMMARY.prev.json"
    if summary_path.exists():
        try:
            prev_data = json.loads(summary_path.read_text(encoding="utf-8", errors="ignore"))
            write_text(prev_summary_path, json.dumps(prev_data, indent=2, ensure_ascii=False) + "\n")
            prev_metrics = prev_data.get("validation_metrics") or {}
            cur_metrics = summary_payload.get("validation_metrics") or {}
            deltas = [
                (k, int(cur_metrics[k]) - int(prev_metrics.get(k, 0)), int(cur_metrics[k]))
                for k in cur_metrics
                if int(cur_metrics[k]) != int(prev_metrics.get(k, 0))
            ]
            if deltas:
                lines.extend([
                    "## Delta vs Execucao Anterior (Continuous ASM)",
                    "",
                    "| Metrica | Variacao | Atual |",
                    "|---|---:|---:|",
                ])
                for mk, diff, cur_v in deltas:
                    sign = f"+{diff}" if diff > 0 else str(diff)
                    lines.append(f"| `{mk}` | {sign} | {cur_v} |")
                lines.append("")
        except Exception:
            pass
    write_text(summary_path, json.dumps(summary_payload, indent=2, ensure_ascii=False) + "\n")

    lines.extend([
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
        lines.extend(f"- `{t}`" for t in techs)

    # Detalhamento completo inline de todos os achados de cada ferramenta/modulo
    detailed_sections: tuple[tuple[str, Path], ...] = (
        ("URLs Vivas / Ativas (httpx)", d["06_http"] / "live-urls.txt"),
        ("Subdominios Resolvidos (DNS)", d["02_dns"] / "resolved-subdomains.txt"),
        ("IPv4 de Origem (nao-CDN)", d["03_ips"] / "origin-ips.txt"),
        ("Portas Abertas (naabu)", d["04_ports"] / "naabu-ports.txt"),
        ("Secrets Consolidados (8 motores + AI + Cloud/BaaS)", d["10_secrets"] / "secrets-consolidated.tsv"),
        ("Secrets Cloud / PaaS / BaaS / Bancos de Dados", d["10_secrets"] / "cloud-baas-db-secrets.tsv"),
        ("Endpoints Cloud / PaaS / BaaS / Bancos de Dados", d["11_endpoints"] / "cloud-baas-db-endpoints.tsv"),
        ("Arquivos Sensiveis Confirmados ao Vivo (200/403)", d["12_files_dirs"] / "sensitive-live.txt"),
        ("Variaveis Extraidas de .env Confirmados", d["12_files_dirs"] / "env-extracted-vars.tsv"),
        ("Vulnerabilidades Nuclei", d["13_vulnerabilities"] / "nuclei-findings.tsv"),
        ("Achados Dalfox (XSS)", d["13_vulnerabilities"] / "dalfox.txt"),
        ("Achados Subzy (Subdomain Takeover)", d["13_vulnerabilities"] / "subzy.txt"),
        ("CNAMEs Orfaos / Dangling DNS", d["11_endpoints"] / "dangling-cnames.tsv"),
        ("CORS com Reflexao de Origin Confirmada", d["06_http"] / "cors-confirmed.tsv"),
        ("Auditoria Passiva de Headers / Cookies / TLS", d["06_http"] / "security-headers-audit.tsv"),
        ("Endpoints Agentic / AI Confirmados ao Vivo", d["12_files_dirs"] / "owasp-agentic-ai-live.txt"),
        ("Indicadores OWASP Agentic 2026 (ASI01-ASI10)", d["11_endpoints"] / "owasp-agentic-ai-findings.tsv"),
        ("Indicadores OWASP LLM 2026 (LLM01-LLM10)", d["11_endpoints"] / "owasp-llm-ai-findings.tsv"),
        ("Endpoints GraphQL Validados (Introspeccao)", d["12_files_dirs"] / "graphql-confirmed.tsv"),
        ("Buckets Publicos Confirmados (S3/GCS/Azure/R2)", d["12_files_dirs"] / "public-buckets-confirmed.tsv"),
        ("Paineis e Docs de API Expostos", d["06_http"] / "exposed-panels-docs.tsv"),
        ("Endpoints Extraidos de OpenAPI / Swagger", d["12_files_dirs"] / "openapi-extracted-endpoints.txt"),
        ("Alertas de Seguranca OpenAPI / Swagger", d["12_files_dirs"] / "openapi-security-lint.tsv"),
        ("Shadow APIs (JS vs OpenAPI)", d["11_endpoints"] / "shadow-apis.tsv"),
        ("Metadados OIDC / JWKS Confirmados", d["12_files_dirs"] / "oidc-jwks-metadata.tsv"),
        ("Apps Moveis / Deep Links (iOS/Android)", d["12_files_dirs"] / "mobile-deeplinks.tsv"),
        ("Candidatos Source->Sink em JS", d["10_secrets"] / "js-taint-candidates.tsv"),
        ("Auditoria de Criptografia Client-Side (JS)", d["10_secrets"] / "js-crypto-audit.tsv"),
        ("Flags de Debug / Mock / Bypass em Producao (JS)", d["10_secrets"] / "debug-and-mock-surface.tsv"),
        ("Estado Hidratado / Configs Client-Side", d["10_secrets"] / "hydrated-state-leaks.tsv"),
        ("Vazamentos de Infraestrutura Interna", d["10_secrets"] / "internal-infra-leaks.tsv"),
        ("Superficie RBAC / Roles / Feature Flags (JS)", d["10_secrets"] / "rbac-surface.tsv"),
        ("Protocolos Real-Time (WS/Socket.IO/gRPC/SSE)", d["10_secrets"] / "realtime-protocols-surface.tsv"),
        ("Fronteiras de Confianca (postMessage/OAuth)", d["10_secrets"] / "trust-boundaries-surface.tsv"),
        ("Fronteiras Multi-Tenant (Params/Headers)", d["11_endpoints"] / "tenant-boundaries.tsv"),
        ("Superficie de Pagamentos / Billing / Webhooks", d["11_endpoints"] / "payment-and-webhook-surface.tsv"),
        ("Postura DNS + SaaS Corporativo (SPF/DMARC/TXT)", d["02_dns"] / "dns-posture-and-saas.tsv"),
        ("Postura TLS / Ciphers / Wildcard Reuso", d["06_http"] / "tls-crypto-posture.tsv"),
        ("Modulos WebAssembly (.wasm) e Service Workers", d["11_endpoints"] / "wasm-and-sw-surface.tsv"),
        ("Modelos de IA/ML Client-Side (ONNX/GGUF/TFJS)", d["11_endpoints"] / "client-ml-models.tsv"),
        ("Superficie Web3 / RPC / Wallets (JS)", d["10_secrets"] / "web3-surface.tsv"),
        ("Rotas de Frameworks (Next.js / Nuxt / Vite)", d["11_endpoints"] / "framework-routes.txt"),
        ("Rotas Extraidas de robots.txt / sitemap.xml", d["12_files_dirs"] / "robots-sitemap-routes.txt"),
        ("Dominios Extraidos de TLS SANs", d["11_endpoints"] / "tls-san-hosts.txt"),
        ("Topologia de Proxies / Gateways", d["06_http"] / "proxy-topology.tsv"),
        ("Drift de Ambientes (dev/staging/qa vs prod)", d["11_endpoints"] / "env-drift.tsv"),
        ("Diretivas CSP Permissivas", d["06_http"] / "csp-weaknesses.tsv"),
        ("Dominios Extraidos de CSP", d["11_endpoints"] / "csp-discovered-domains.tsv"),
        ("Scripts de Terceiros (Supply Chain)", d["11_endpoints"] / "third-party-scripts.tsv"),
        ("Source Maps (.js.map) Extraidos", d["11_endpoints"] / "sourcemap-sources.txt"),
    )

    lines.extend(["", "---", "", "## Detalhamento Completo de Todos os Achados", ""])
    any_detail = False
    for sec_title, sec_path in detailed_sections:
        items = read_lines(sec_path)
        if not items:
            continue
        any_detail = True
        lines.extend([
            f"<details>",
            f"<summary><strong>{sec_title}</strong> ({len(items)} registros — <code>{sec_path.name}</code>)</summary>",
            "",
            "```text",
            *items,
            "```",
            "",
            "</details>",
            "",
        ])
    if not any_detail:
        lines.append("_Nenhum achado detalhado registrado nesta execucao._")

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
