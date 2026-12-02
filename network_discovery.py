"""
network_discovery.py
======================
Finds the sender's / receiver's IP address automatically, WITHOUT it
being configured beforehand in common/config.py -- addressing the
"attacker doesn't know the IP in advance" part of the brief.

What this is: a plain TCP "connect scan" of your own local subnet,
checking which host has a given port open. This is standard, legitimate
network reconnaissance (the same idea as `nmap -p <port> 192.168.1.0/24`)
and only works on a network you are ALREADY connected to -- it does not
crack any password or get you onto a network you are not already on.

What this is NOT: a way onto a network you are not already joined to.
Run it only on a subnet your team already controls.

How to use it in the live demo
-------------------------------
1. MITM laptop joins the team's own test network.
2. Run this script to find which host on that subnet is listening on
   the sender's expected port -- this is the receiver.py / mitm.py style
   listening port, e.g. 12347 -- WITHOUT needing its IP typed into
   config.py first.
3. Feed the discovered IP into mitm.py's --receiver-ip (or into
   sender.py's --target-ip on the sender's own laptop) instead of a
   hard-coded address.

Usage:
    python network_discovery.py --port 12347
    python network_discovery.py --port 12347 --subnet 192.168.1.0/24
"""
from __future__ import annotations

import argparse
import ipaddress
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed


def get_local_subnet() -> str:
    """Guess the /24 subnet of this machine's default network interface,
    by opening a dummy UDP socket (sends no packets) to read back the
    local IP the OS would use to reach the internet."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
    finally:
        s.close()
    network = ipaddress.ip_network(f"{local_ip}/24", strict=False)
    return str(network)


def probe_host(ip: str, port: int, timeout: float = 0.3) -> bool:
    """True if `ip:port` accepts a TCP connection (i.e. something is
    listening -- in our case, sender.py/mitm.py/receiver.py)."""
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def scan_subnet(subnet: str, port: int, max_workers: int = 100) -> list[str]:
    network = ipaddress.ip_network(subnet, strict=False)
    hosts = [str(h) for h in network.hosts()]
    found = []
    print(f"[*] Scanning {len(hosts)} addresses in {subnet} for an open port {port} ...")
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(probe_host, ip, port): ip for ip in hosts}
        for future in as_completed(futures):
            ip = futures[future]
            if future.result():
                print(f"[+] Found a listener: {ip}:{port}")
                found.append(ip)
    return found


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="CS401 project - discover the sender/receiver IP by scanning the local subnet")
    parser.add_argument("--port", type=int, required=True,
                         help="The port the target program is listening on "
                              "(e.g. config.PORT_SENDER_TO_MITM or config.PORT_MITM_TO_RECEIVER)")
    parser.add_argument("--subnet", default=None,
                         help="CIDR subnet to scan, e.g. 192.168.1.0/24. "
                              "Omit to auto-detect your own /24 subnet.")
    args = parser.parse_args()

    subnet = args.subnet or get_local_subnet()
    results = scan_subnet(subnet, args.port)

    if not results:
        print(f"\n[!] No host on {subnet} is listening on port {args.port} yet.\n"
              f"    Make sure the target program (sender.py/receiver.py) is already "
              f"running and listening before you scan.")
        sys.exit(1)

    print(f"\n[+] Candidate IP(s): {', '.join(results)}")
