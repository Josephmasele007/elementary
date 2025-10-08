#!/usr/bin/env python3
"""
vpn_professional_check_enhanced.py

Enhanced VPN health/security checker for WireGuard + Integration-ready JSON output.

Features:
 - WireGuard status (wg show)
 - systemd service check (wg-quick@wg0)
 - public IP consensus via multiple services
 - optional automatic DNS leak fix (uses `resolvectl` or edits /etc/resolv.conf)
 - DNS leak detection via multiple resolvers (DoH + local resolv.conf)
 - Geo-location of the public IP (multi-service fallback)
 - Threat intel:
    * DNSBL checks (Spamhaus, SORBS, etc.)
    * AbuseIPDB lookup (requires ABUSEIPDB_API_KEY env var)
    * VirusTotal lookup (requires VT_API_KEY env var)
 - Output: pretty console + JSON file suitable for Django ingestion
 - CLI arguments and logging
 - Requires: requests, dnspython, python-dateutil
"""

from __future__ import annotations
import argparse
import json
import logging
import os
import platform
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import dns.resolver
import requests
from dateutil import tz

# -----------------------
# Configuration
# -----------------------
PUBLIC_IP_SERVICES = [
    "https://api64.ipify.org?format=text",
    "https://ifconfig.me/ip",
    "https://ipinfo.io/ip",
    "https://api.my-ip.io/ip",
]
DOH_ENDPOINTS = {
    "cloudflare": "https://cloudflare-dns.com/dns-query?name=example.com&type=A",
    "google": "https://dns.google/resolve?name=example.com&type=A",
    "quad9": "https://dns.quad9.net/dns-query?name=example.com&type=A",
}
DNSBL_PROVIDERS = [
    "zen.spamhaus.org",
    "bl.spamcop.net",
    "b.barracudacentral.org",
    "dnsbl.sorbs.net",
    "psbl.surriel.com",
]
DEFAULT_TEST_HTTP = "https://httpbin.org/get"
WG_SERVICE = "wg-quick@wg0.service"
BASELINE_FILE = Path.home() / ".vpn_professional_baseline.json"
LOG_DIR = Path.cwd() / "vpn_checks_logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)
DEFAULT_REPORT = Path.cwd() / f"vpn_enhanced_report_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.json"

# Threat intel API environment variables (optional)
ABUSEIPDB_API_KEY = os.environ.get("ABUSEIPDB_API_KEY")
VT_API_KEY = os.environ.get("VT_API_KEY")  # VirusTotal

# Logging
logger = logging.getLogger("vpn_enhanced")
logger.setLevel(logging.DEBUG)
fh = logging.FileHandler(LOG_DIR / f"vpn_enhanced_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.log")
fh.setLevel(logging.DEBUG)
ch = logging.StreamHandler(sys.stdout)
ch.setLevel(logging.INFO)
fmt = logging.Formatter("%(asctime)s - %(levelname)s - %(message)s")
fh.setFormatter(fmt)
ch.setFormatter(fmt)
logger.addHandler(fh)
logger.addHandler(ch)

# -----------------------
# Utilities
# -----------------------
def run_cmd(cmd: List[str], timeout: int = 6) -> Tuple[int, str, str]:
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return res.returncode, res.stdout.strip(), res.stderr.strip()
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except Exception as e:
        return 1, "", str(e)

def safe_get(url: str, timeout: int = 6) -> Tuple[int, Optional[str]]:
    try:
        r = requests.get(url, timeout=timeout)
        return r.status_code, r.text.strip()
    except Exception as e:
        return -1, str(e)

def now_iso_utc() -> str:
    return datetime.now(timezone.utc).isoformat()

# -----------------------
# Core checks
# -----------------------
def check_wireguard_installed() -> Dict:
    code, out, err = run_cmd(["which", "wg"])
    installed = (code == 0 and out)
    return {"installed": installed, "path": out if installed else None, "error": err if not installed else None}

def check_wg_interface() -> Dict:
    code, out, err = run_cmd(["wg", "show"])
    if code != 0 or not out:
        return {"active": False, "output": err or out}
    return {"active": True, "output": out}

def check_systemd(service: str = WG_SERVICE) -> Dict:
    code, out, err = run_cmd(["systemctl", "is-active", service])
    active = (code == 0 and out.strip() == "active")
    _, status_out, _ = run_cmd(["systemctl", "status", service], timeout=4)
    return {"service": service, "is_active": active, "status": status_out}

def get_public_ip_consensus() -> Dict:
    results = {}
    for url in PUBLIC_IP_SERVICES:
        code, text_or_err = safe_get(url, timeout=6)
        if code == 200:
            results[url] = text_or_err.strip()
        else:
            results[url] = None
    # pick first non-empty as consensus
    ips = [v for v in results.values() if v]
    consensus = ips[0] if ips else None
    return {"consensus": consensus, "all": results}

def check_dns_resolution() -> Dict:
    # Read /etc/resolv.conf to get current nameservers (if accessible)
    resolv = {"resolv_conf": None, "nameservers": []}
    try:
        with open("/etc/resolv.conf", "r") as fh:
            resolv_text = fh.read()
            resolv["resolv_conf"] = resolv_text
            for line in resolv_text.splitlines():
                if line.strip().startswith("nameserver"):
                    parts = line.strip().split()
                    if len(parts) >= 2:
                        resolv["nameservers"].append(parts[1])
    except Exception as e:
        resolv["error"] = str(e)
    # DoH checks
    doh_results = {}
    for name, doh_url in DOH_ENDPOINTS.items():
        code, text_or_err = safe_get(doh_url, timeout=6)
        doh_results[name] = {"status": code, "sample_len": len(text_or_err) if isinstance(text_or_err, str) else None}
    return {"resolv": resolv, "doh": doh_results}

def dnsbl_check(ip: str) -> Dict:
    """Check common DNSBLs by reversing the octets and querying each provider."""
    out = {}
    # only IPv4 supported here
    if not ip or ":" in ip:
        return {"skipped": True, "reason": "no ipv4"}
    reversed_ip = ".".join(reversed(ip.split(".")))
    for provider in DNSBL_PROVIDERS:
        query = f"{reversed_ip}.{provider}"
        try:
            # query A record
            answers = dns.resolver.resolve(query, "A", lifetime=6)
            listed = True
            txt = []
            try:
                txt_ans = dns.resolver.resolve(query, "TXT", lifetime=6)
                txt = [t.to_text().strip('"') for t in txt_ans]
            except Exception:
                txt = []
            out[provider] = {"listed": listed, "txt": txt}
        except dns.resolver.NXDOMAIN:
            out[provider] = {"listed": False}
        except Exception as e:
            out[provider] = {"error": str(e)}
    return out

def abuseipdb_lookup(ip: str) -> Dict:
    if not ABUSEIPDB_API_KEY:
        return {"skipped": True, "reason": "ABUSEIPDB_API_KEY not set"}
    url = "https://api.abuseipdb.com/api/v2/check"
    params = {"ipAddress": ip, "maxAgeInDays": 90}
    headers = {"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"}
    try:
        r = requests.get(url, headers=headers, params=params, timeout=10)
        return {"status": r.status_code, "json": r.json() if r.status_code == 200 else r.text}
    except Exception as e:
        return {"error": str(e)}

def virustotal_lookup(ip: str) -> Dict:
    if not VT_API_KEY:
        return {"skipped": True, "reason": "VT_API_KEY not set"}
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {"x-apikey": VT_API_KEY}
    try:
        r = requests.get(url, headers=headers, timeout=10)
        return {"status": r.status_code, "json": r.json() if r.status_code == 200 else r.text}
    except Exception as e:
        return {"error": str(e)}

def geoip_lookup(ip: str) -> Dict:
    # Try ip-api.com (no key) then ipinfo (rate-limited)
    if not ip:
        return {"skipped": True, "reason": "no ip"}
    services = [
        (f"https://ip-api.com/json/{ip}", None),
        (f"https://ipinfo.io/{ip}/json", None),
        (f"https://ipapi.co/{ip}/json", None),
    ]
    out = {}
    for url, _ in services:
        try:
            code, text_or_err = safe_get(url, timeout=6)
            if code == 200 and text_or_err:
                try:
                    out[url] = json.loads(text_or_err)
                    break
                except Exception:
                    out[url] = {"raw": text_or_err}
            else:
                out[url] = {"error": text_or_err}
        except Exception as e:
            out[url] = {"error": str(e)}
    return out

# -----------------------
# DNS fix helpers
# -----------------------
def set_system_dns_dns_over_resolvectl(nameservers: List[str]) -> Dict:
    """
    Use resolvectl (systemd-resolved) to set DNS for interface 'wg0' and globally.
    Needs root.
    """
    results = {}
    for ns in nameservers:
        code, out, err = run_cmd(["resolvectl", "dns", "wg0", ns])
        results[ns] = {"code": code, "out": out, "err": err}
    # set global fallback DNS
    code, out, err = run_cmd(["resolvectl", "dns", "--set", "wg0"] , timeout=2)  # may return error; best-effort
    return {"attempts": results, "extra": {"last": {"code": code, "out": out, "err": err}}}

def write_resolv_conf(nameservers: List[str]) -> Dict:
    """
    Overwrite /etc/resolv.conf with provided nameservers.
    Requires root and may be transient if systemd-resolved overwrites it.
    """
    path = Path("/etc/resolv.conf")
    try:
        content = "\n".join([f"nameserver {ns}" for ns in nameservers]) + "\n"
        backup = None
        if path.exists():
            backup = Path(str(path) + ".bak")
            shutil.copy2(str(path), str(backup))
        with open(path, "w") as fh:
            fh.write(content)
        return {"ok": True, "backup": str(backup) if backup else None}
    except Exception as e:
        return {"ok": False, "error": str(e)}

def fix_dns_leak(nameservers: Optional[List[str]] = None) -> Dict:
    """
    Attempt to fix DNS leak by setting secure nameservers (Cloudflare/Google).
    Tries resolvectl first, falls back to overwriting /etc/resolv.conf.
    """
    if not nameservers:
        nameservers = ["1.1.1.1", "1.0.0.1", "8.8.8.8"]
    # detect systemd-resolved
    use_resolvectl = shutil.which("resolvectl") is not None or shutil.which("systemd-resolve") is not None
    out = {"attempted": nameservers, "resolvectl": None, "resolv_conf": None}
    if use_resolvectl:
        try:
            res = set_system_dns_dns_over_resolvectl(nameservers)
            out["resolvectl"] = res
        except Exception as e:
            out["resolvectl"] = {"error": str(e)}
    # fallback
    try:
        res2 = write_resolv_conf(nameservers)
        out["resolv_conf"] = res2
    except Exception as e:
        out["resolv_conf"] = {"error": str(e)}
    return out

# -----------------------
# Report builder
# -----------------------
def build_full_report(args) -> Dict:
    report = {
        "meta": {
            "timestamp": now_iso_utc(),
            "host": platform.node(),
            "cwd": str(Path.cwd()),
            "user": os.getenv("USER"),
            "script": __file__,
        },
        "wireguard": {},
        "network": {},
        "dns": {},
        "geoip": {},
        "threatintel": {},
        "notes": [],
    }

    # WG checks
    report["wireguard"]["installed"] = check_wireguard_installed()
    report["wireguard"]["wg_show"] = check_wg_interface()
    report["wireguard"]["systemd"] = check_systemd()

    # Network & public IP
    ip_info = get_public_ip_consensus()
    report["network"]["public_ip"] = ip_info

    # DNS checks
    report["dns"]["resolution"] = check_dns_resolution()

    # If user asked to fix DNS leaks
    if args.fix_dns:
        if os.geteuid() != 0:
            report["notes"].append("DNS fix requested but script is not running as root. Skipping fix.")
        else:
            report["dns"]["fix_result"] = fix_dns_leak(args.dns_servers)

    # GeoIP
    consensus_ip = ip_info.get("consensus")
    report["geoip"] = geoip_lookup(consensus_ip)

    # Threat intel
    if consensus_ip:
        report["threatintel"]["dnsbl"] = dnsbl_check(consensus_ip)
        report["threatintel"]["abuseipdb"] = abuseipdb_lookup(consensus_ip)
        report["threatintel"]["virustotal"] = virustotal_lookup(consensus_ip)
    else:
        report["threatintel"]["skipped"] = "no consensus ip"

    # Quick HTTP test
    code, text_or_err = safe_get(DEFAULT_TEST_HTTP, timeout=8)
    report["network"]["http_test"] = {"status": code, "sample": (text_or_err[:400] if isinstance(text_or_err, str) else text_or_err)}

    # Baseline saving
    if args.save_baseline and consensus_ip:
        try:
            BASELINE_FILE.write_text(json.dumps({"public_ip": consensus_ip, "ts": now_iso_utc()}, indent=2))
            report["notes"].append(f"Baseline saved to {BASELINE_FILE}")
        except Exception as e:
            report["notes"].append(f"Could not save baseline: {e}")

    # Summary
    report["summary"] = {
        "wireguard_active": bool(report["wireguard"]["wg_show"].get("active")),
        "public_ip": consensus_ip,
        "dns_nameservers": report["dns"]["resolution"].get("resolv", {}).get("nameservers", []),
    }
    return report

# -----------------------
# CLI
# -----------------------
def parse_args():
    p = argparse.ArgumentParser(description="Enhanced VPN health & threat-intel checker")
    p.add_argument("--fix-dns", action="store_true", help="Attempt to fix DNS leak (requires root)")
    p.add_argument("--dns-servers", nargs="+", help="DNS servers to set (e.g., --dns-servers 1.1.1.1 8.8.8.8)")
    p.add_argument("--save-baseline", action="store_true", help="Save current public IP as baseline")
    p.add_argument("--report-file", default=str(DEFAULT_REPORT), help="JSON report path")
    return p.parse_args()

def main():
    args = parse_args()
    logger.info("Starting enhanced VPN check...")
    try:
        report = build_full_report(args)
    except Exception as e:
        logger.exception("Unhandled exception while building report")
        report = {"error": str(e), "ts": now_iso_utc()}

    # Write JSON report
    try:
        with open(args.report_file, "w") as fh:
            json.dump(report, fh, indent=2)
        logger.info(f"Saved JSON report to {args.report_file}")
    except Exception as e:
        logger.error(f"Failed to save report: {e}")

    # Print a concise summary for quick consumption
    s = report.get("summary", {})
    logger.info("=== QUICK SUMMARY ===")
    logger.info(f"WireGuard active: {s.get('wireguard_active')}")
    logger.info(f"Public IP: {s.get('public_ip')}")
    logger.info(f"DNS servers: {s.get('dns_nameservers')}")
    if report.get("threatintel", {}).get("dnsbl"):
        # print a short DNSBL summary
        dnsbl = report["threatintel"]["dnsbl"]
        flagged = {p: v for p, v in dnsbl.items() if v.get("listed")}
        if flagged:
            logger.warning("DNSBL flag(s) detected: " + ", ".join(flagged.keys()))
        else:
            logger.info("No DNSBL listings found.")
    # Exit code: 0 ok, 1 suspicious
    suspicious = False
    if not s.get("wireguard_active"):
        suspicious = True
    if report.get("threatintel", {}).get("dnsbl"):
        dnsbl = report["threatintel"]["dnsbl"]
        if any(v.get("listed") for v in dnsbl.values()):
            suspicious = True
    # provide machine-readable output to stdout as well for Django ingestion
    print(json.dumps({"summary": s, "ts": now_iso_utc()}, indent=2))
    sys.exit(1 if suspicious else 0)

if __name__ == "__main__":
    main()
