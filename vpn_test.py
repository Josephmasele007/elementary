import os
import requests

def get_ip_from_services():
    services = [
        "https://ifconfig.me/ip",
        "https://ipinfo.io/ip",
        "https://api64.ipify.org?format=text",
    ]
    for url in services:
        try:
            ip = requests.get(url, timeout=5).text.strip()
            if ip:
                return ip, url
        except Exception:
            continue
    return None, None

def check_wireguard_status():
    print("🔍 Checking WireGuard status...")
    result = os.popen("sudo wg show").read().strip()
    if not result:
        print("❌ WireGuard is not active or no tunnels configured.")
        return False
    print("✅ WireGuard interface detected:\n")
    print(result)
    return True

def test_vpn_connectivity():
    print("🌐 Testing external connectivity...")
    ip, src = get_ip_from_services()
    if not ip:
        print("⚠️ Could not reach any IP services.")
        return
    print(f"My public IP: {ip}  (via {src})")
    print("✅ Request successful — internet working fine.")

if __name__ == "__main__":
    print("🔍 Testing VPN connectivity via WireGuard...\n")
    vpn_active = check_wireguard_status()
    test_vpn_connectivity()
    if not vpn_active:
        print("\n💡 Tip: Start your WireGuard VPN using:")
        print("   sudo wg-quick up <your-config-name>")
