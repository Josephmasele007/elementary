#!/usr/bin/env python3
"""
vpn_professional_check.py

Professional WireGuard/VPN health & security checker designed for use
before/while integrating with partner VPNs (e.g., Tigo Secure).

Features:
 - WireGuard status (wg show)
 - systemd service status for wg-quick
 - public IP checks (multiple services), with baseline detection
 - DNS leak test using multiple DoH endpoints
 - route / iptables / firewall (ufw) checks
 - mutual TLS test (if certs supplied)
 - basic intrusion indicators (recent /var/log/auth.log failures)
 - output: console + structured JSON report + file logging
 - requires python3, requests package. Some checks need sudo/root.

Usage:
    python3 vpn_professional_check.py --report-file vpn_report.json
    sudo python3 vpn_professional_check.py --detailed --report-file /var/log/zenopay/vpn_report.json

Note:
 - Do NOT store secrets or keys in this file.
 - Running some checks (auth log parsing, wg show) may require root permissions.
"""

from __future__ import annotations
import argparse
import json
import logging
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import requests

# --- CONFIG ---
PUBLIC_IP_SERVICES = [
    "https://api64.ipify.org?format=text",
    "https://ifconfig.me/ip",
    "https://ipinfo.io/ip",
]
DOH_ENDPOINTS = {  # simple DoH JSON endpoints used for DNS leak testing
    "cloudflare": "https://cloudflare-dns.com/dns-query?name=example.com&type=A",
    "google": "https://dns.google/resolve?name=example.com&type=A",
    "quad9": "https://dns.quad9.net/dns-query?name=example.com&type=A",
}
DEFAULT_TEST_HTTP = "https://httpbin.org/get"
WG_SYSTEMD_SERVICE = "wg-quick@wg0.service"  # adjust if you use different name
BASELINE_FILE = Path.home() / ".vpn_professional_baseline.json"
LOG_DIR = Path.cwd() / "vpn_checks_logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)
DEFAULT_LOG_FILE = LOG_DIR / f"vpn_check_{datetime.utcnow().strftime('%Y%m%dT%H%M%SZ')}.log"

# --- Logging setup ---
logger = logging.getLogger("vpn_professional_check")
logger.setLevel(logging.DEBUG)
fh = logging.FileHandler(str(DEFAULT_LOG_FILE))
fh.setLevel(logging.DEBUG)
ch = logging.StreamHandler(sys.stdout)
ch.setLevel(logging.INFO)
formatter = logging.Formatter("%(asctime)s - %(levelname)s - %(message)s")
fh.setFormatter(formatter)
ch.setFormatter(formatter)
logger.addHandler(fh)
logger.addHandler(ch)


# -----------------------
# Helpers / small utils
# -----------------------
def run_cmd(cmd: List[str], timeout: int = 6) -> Tuple[int, str, str]:
    """Run a shell command safely and return (code, stdout, stderr)."""
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return result.returncode, result.stdout.strip(), result.stderr.strip()
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except Exception as e:
        return 1, "", str(e)


def safe_requests_get(url: str, timeout: int = 6, verify: bool = True, headers: Optional[dict] = None) -> Tuple[int, Optional[str], Optional[dict]]:
    """Wrap requests.get with safe exception handling. Returns (status_code or -1, text or None, json or None)"""
    try:
        r = requests.get(url, timeout=timeout, verify=verify, headers=headers)
        text = r.text if r.text else None
        json_body = None
        try:
            json_body = r.json()
        except Exception:
            json_body = None
        return r.status_code, text, json_body
    except requests.exceptions.SSLError as e:
        return -2, None, {"error": "ssl_error", "detail": str(e)}
    except requests.exceptions.RequestException as e:
        return -1, None, {"error": "request_exception", "detail": str(e)}


# -----------------------
# Core checks
# -----------------------
def check_wireguard_installed() -> Dict:
    code, out, err = run_cmd(["which", "wg"])
    installed = (code == 0 and out)
    logger.debug(f"check_wireguard_installed -> code={code}, out={out}, err={err}")
    return {"installed": installed, "wg_path": out if installed else None, "error": err if not installed else None}


def check_wg_interface(show_raw: bool = False) -> Dict:
    # runs 'wg show' to confirm presence
    code, out, err = run_cmd(["wg", "show"])
    if code != 0:
        logger.info("WireGuard not active or wg command returned error.")
        return {"active": False, "output": err or out}
    # output present
    logger.debug(f"wg show output:\n{out}")
    return {"active": True, "output": out if show_raw else None}


def check_systemd_service(service_name: str = WG_SYSTEMD_SERVICE) -> Dict:
    code, out, err = run_cmd(["systemctl", "is-active", service_name])
    active = (code == 0 and out.strip() == "active")
    code2, out2, err2 = run_cmd(["systemctl", "status", service_name], timeout=4)
    return {"service": service_name, "is_active": active, "status_short": out.strip(), "status_full": out2 or err2}


def get_public_ip() -> Dict:
    """Query multiple IP endpoints and return consistent result or list."""
    ips = {}
    for url in PUBLIC_IP_SERVICES:
        code, text, _ = safe_requests_get(url, timeout=6)
        if code > 0 and text:
            ips[url] = text.strip()
        else:
            ips[url] = None
    # choose the most common non-empty ip
    values = [v for v in ips.values() if v]
    consensus = None
    if values:
        # naive majority: pick first
        consensus = values[0]
    logger.debug(f"Public IP services results: {ips}")
    return {"consensus_ip": consensus, "all": ips}


def check_dns_leak() -> Dict:
    """Perform simple DNS leak test using DNS-over-HTTPS endpoints to see which resolver answers."""
    results = {}
    headers = {"Accept": "application/dns-json"}  # for google/dns
    for provider, url in DOH_ENDPOINTS.items():
        code, text, json_body = safe_requests_get(url, timeout=6, verify=True, headers=headers)
        results[provider] = {"status": code, "text_len": len(text) if text else 0, "json": json_body}
    logger.debug(f"DNS leak results: {results}")
    return results


def check_routes() -> Dict:
    code, out, err = run_cmd(["ip", "route"], timeout=4)
    if code != 0:
        return {"ok": False, "error": err}
    return {"ok": True, "routes": out.splitlines()}


def check_firewall_ufw() -> Dict:
    code, out, err = run_cmd(["ufw", "status"], timeout=4)
    if code != 0:
        return {"present": False, "error": err}
    return {"present": True, "status": out}


def list_listening_ports() -> Dict:
    # Use ss to list listening TCP & UDP ports (safer than netstat)
    code, out, err = run_cmd(["ss", "-tuln"], timeout=4)
    if code != 0:
        return {"ok": False, "error": err}
    return {"ok": True, "ss": out.splitlines()}


def check_recent_auth_failures(log_path: str = "/var/log/auth.log", lines: int = 200) -> Dict:
    """Look for 'failed' or 'invalid' attempts in auth.log as a simple intrusion indicator."""
    if not os.path.exists(log_path):
        return {"checked": False, "reason": f"{log_path} not found (maybe not root or different distro)"}
    try:
        code, out, err = run_cmd(["tail", f"-n{lines}", log_path], timeout=4)
        suspicious = []
        for ln in out.splitlines():
            low = ln.lower()
            if "failed" in low or "invalid" in low or "authentication failure" in low:
                suspicious.append(ln)
        return {"checked": True, "suspicious_lines": suspicious[:50], "count": len(suspicious)}
    except Exception as e:
        return {"checked": False, "error": str(e)}


def mutual_tls_test(url: str, client_cert: Optional[str], client_key: Optional[str], ca_bundle: Optional[str]) -> Dict:
    """
    Attempt a mutual TLS request if certs provided.
    - client_cert/key: paths (or client_cert as combined cert+key)
    - ca_bundle: path to CA to verify server
    """
    if not url:
        return {"skipped": True, "reason": "no url provided"}
    if not (client_cert and client_key):
        # requests can accept a single file with both cert+key
        if client_cert and not client_key:
            cert_arg = client_cert
        else:
            return {"skipped": True, "reason": "client cert/key not provided"}
    else:
        cert_arg = (client_cert, client_key)
    try:
        r = requests.get(url, timeout=10, cert=cert_arg, verify=ca_bundle or True)
        return {"status_code": r.status_code, "ok": r.ok, "text_len": len(r.text)}
    except Exception as e:
        logger.warning(f"Mutual TLS test failed: {e}")
        return {"error": str(e)}


# -----------------------
# Baseline handling
# -----------------------
def load_baseline() -> dict:
    if BASELINE_FILE.exists():
        try:
            return json.loads(BASELINE_FILE.read_text())
        except Exception:
            return {}
    return {}


def save_baseline(data: dict):
    try:
        BASELINE_FILE.write_text(json.dumps(data, indent=2))
        logger.info(f"Saved baseline to {BASELINE_FILE}")
    except Exception as e:
        logger.warning(f"Could not save baseline: {e}")


# -----------------------
# Report builder
# -----------------------
def build_report(args) -> dict:
    start = datetime.utcnow().isoformat() + "Z"
    report = {
        "meta": {
            "timestamp": start,
            "hostname": os.uname().nodename,
            "user": os.getlogin() if hasattr(os, "getlogin") else None,
            "cwd": str(Path.cwd()),
        },
        "checks": {},
    }

    # wireguard installed & interface
    report["checks"]["wireguard_installed"] = check_wireguard_installed()
    report["checks"]["wg_interface"] = check_wg_interface(show_raw=args.raw_wg)
    report["checks"]["systemd_service"] = check_systemd_service(args.wg_systemd_service)

    # Public IP
    ip_info = get_public_ip()
    report["checks"]["public_ip"] = ip_info

    # Baseline comparison
    baseline = load_baseline()
    previous_ip = baseline.get("public_ip")
    report["baseline_previous_ip"] = previous_ip
    if previous_ip and ip_info["consensus_ip"] and previous_ip != ip_info["consensus_ip"]:
        report["baseline_change"] = {"changed": True, "old": previous_ip, "current": ip_info["consensus_ip"]}
        logger.warning("Public IP changed compared to baseline")
    else:
        report["baseline_change"] = {"changed": False}

    # DNS leak
    report["checks"]["dns_leak"] = check_dns_leak()
    # routes & firewall & listening ports
    report["checks"]["routes"] = check_routes()
    report["checks"]["ufw"] = check_firewall_ufw()
    report["checks"]["listening_ports"] = list_listening_ports()

    # auth log suspicious
    report["checks"]["auth_suspicious"] = check_recent_auth_failures()

    # quick http test via default endpoint
    code, text, _ = safe_requests_get(DEFAULT_TEST_HTTP, timeout=8)
    report["checks"]["test_http"] = {"status": code, "text_snippet": (text or "")[:200] if text else None}

    # mutual-tls (if provided)
    if args.mtls_url:
        report["checks"]["mtls"] = mutual_tls_test(args.mtls_url, args.mtls_client_cert, args.mtls_client_key, args.mtls_ca)
    else:
        report["checks"]["mtls"] = {"skipped": True, "reason": "no mtls test url provided"}

    # persist baseline if requested
    if args.save_baseline:
        new_baseline = {"public_ip": ip_info["consensus_ip"], "timestamp": datetime.utcnow().isoformat() + "Z"}
        save_baseline(new_baseline)

    report["summary"] = {
        "wireguard_active": report["checks"]["wg_interface"]["active"],
        "public_ip": ip_info["consensus_ip"],
        "dns_leak_suspected": any((report["checks"]["dns_leak"][p]["status"] in (-1, -2) or not report["checks"]["dns_leak"][p]["json"]) for p in report["checks"]["dns_leak"]),
    }
    return report


# -----------------------
# CLI & main
# -----------------------
def parse_args():
    p = argparse.ArgumentParser(description="Professional WireGuard/VPN health & security checker")
    p.add_argument("--raw-wg", action="store_true", help="Include raw 'wg show' output in report")
    p.add_argument("--wg-systemd-service", default=WG_SYSTEMD_SERVICE, help="systemd service name for wg (default: wg-quick@wg0.service)")
    p.add_argument("--mtls-url", default=None, help="URL to test mutual TLS against (optional)")
    p.add_argument("--mtls-client-cert", default=None, help="Path to client cert (PEM). If combined with key, set only this.")
    p.add_argument("--mtls-client-key", default=None, help="Path to client key (PEM). If omitted and cert contains key, pass only cert.")
    p.add_argument("--mtls-ca", default=None, help="Path to CA bundle to verify server")
    p.add_argument("--report-file", default="vpn_professional_report.json", help="Where to save JSON report")
    p.add_argument("--save-baseline", action="store_true", help="Save current public IP as baseline (~/.vpn_professional_baseline.json)")
    p.add_argument("--detailed", action="store_true", help="Enable extra detailed checks (may require sudo)")
    return p.parse_args()


def main():
    args = parse_args()
    logger.info("Starting VPN professional checks...")
    try:
        report = build_report(args)
    except Exception as e:
        logger.exception("Unhandled exception while running checks")
        report = {"error": str(e)}

    # write JSON report
    try:
        with open(args.report_file, "w") as fhp:
            json.dump(report, fhp, indent=2)
        logger.info(f"Saved report to {args.report_file}")
    except Exception as e:
        logger.error(f"Could not save report to {args.report_file}: {e}")

    # Print short summary
    logger.info("=== SUMMARY ===")
    s = report.get("summary", {})
    logger.info(f"WireGuard active: {s.get('wireguard_active')}")
    logger.info(f"Public IP: {s.get('public_ip')}")
    logger.info(f"DNS leak suspected: {s.get('dns_leak_suspected')}")
    logger.info(f"Report file: {os.path.abspath(args.report_file)}")
    logger.info(f"Log file: {DEFAULT_LOG_FILE}")

    # exit code: non-zero on suspicious conditions
    suspicious = False
    if not s.get("wireguard_active"):
        suspicious = True
    if s.get("dns_leak_suspected"):
        suspicious = True
    sys.exit(1 if suspicious else 0)


if __name__ == "__main__":
    main()
