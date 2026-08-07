#!/usr/bin/env python3
"""Generate a synthetic DNS-tunneling PCAP that triggers
analyzer/dns_anomaly.py. 60 TXT queries to <random-58-char>.tunnel.test
at ~2/s — high entropy, long labels, mostly TXT → flagged as
DNS_TUNNELING.
"""
from __future__ import annotations
import random, string, struct
from pathlib import Path

from scapy.all import Ether, IP, UDP, DNS, DNSQR, wrpcap

# scripts/ lives one level below the project root.
OUT     = (Path(__file__).resolve().parents[1]
           / "PCAP_data" / "0_dns_tunnel_20260602.pcap")
CLIENT  = "192.168.42.10"
RESOLVR = "192.168.42.1"
ZONE    = "tunnel.test"

random.seed(7)

def rand_label(n: int) -> str:
    return ''.join(random.choices(string.ascii_lowercase + string.digits, k=n))

def main():
    pkts = []
    t0 = 1717000000.0
    txid = 1000
    for i in range(60):
        label = rand_label(58)
        qname = f"{label}.{ZONE}"
        dns_q = DNS(id=txid + i, qr=0, rd=1,
                    qd=DNSQR(qname=qname, qtype="TXT"))
        pkt = (Ether() /
               IP(src=CLIENT, dst=RESOLVR, ttl=64) /
               UDP(sport=33000 + i, dport=53) /
               dns_q)
        # scapy lets us set the timestamp via the time attribute
        pkt.time = t0 + i * 0.5     # 2 queries per second → 120 q/min
        pkts.append(pkt)

    wrpcap(OUT, pkts)
    print(f"wrote {len(pkts)} DNS-tunnel queries → {OUT}")
    print(f"  zone={ZONE}  label-length=58  qtype=TXT  rate≈120 q/min")

if __name__ == "__main__":
    main()
