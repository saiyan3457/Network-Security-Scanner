# Optional Scapy helpers (requires elevated privileges for some actions)
from scapy.all import ARP, Ether, srp

def arp_scan(cidr):
    """Return list of (ip, mac) discovered on the LAN via ARP scan."""
    packet = Ether(dst="ff:ff:ff:ff:ff:ff")/ARP(pdst=cidr)
    answered, _ = srp(packet, timeout=2, verbose=False)
    results = []
    for sent, received in answered:
        results.append({"ip": received.psrc, "mac": received.hwsrc})
    return results
