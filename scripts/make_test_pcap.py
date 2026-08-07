#!/usr/bin/env python3
"""Generate a synthetic HTTP-download PCAP containing the EICAR antivirus
test file. Drop the resulting PCAP into PCAP_data/ to exercise the full
pipeline (Zeek file extraction → file_intel VT lookup → 🦠 IOC badge).

EICAR is the standard industry test pattern — completely benign, but
every antivirus engine flags it on sight. Perfect for end-to-end demos
without touching real malware.
"""
from __future__ import annotations

from pathlib import Path

from scapy.all import Ether, IP, TCP, Raw, wrpcap

# scripts/ lives one level below the project root.
OUT = (Path(__file__).resolve().parents[1]
       / "PCAP_data" / "eicar_test_20260602.pcap")

CLIENT = "192.168.42.10"
SERVER = "203.0.113.50"
SPORT  = 54321
DPORT  = 80

EICAR = (b"X5O!P%@AP[4\\PZX54(P^)7CC)7}"
         b"$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")

HTTP_REQ = (
    b"GET /eicar.com HTTP/1.1\r\n"
    b"Host: " + SERVER.encode() + b"\r\n"
    b"User-Agent: curl/8.5.0\r\n"
    b"Accept: */*\r\n"
    b"\r\n"
)
HTTP_RESP = (
    b"HTTP/1.1 200 OK\r\n"
    b"Server: nginx\r\n"
    b"Content-Type: application/octet-stream\r\n"
    b"Content-Length: " + str(len(EICAR)).encode() + b"\r\n"
    b"Content-Disposition: attachment; filename=\"eicar.com\"\r\n"
    b"Connection: close\r\n"
    b"\r\n"
) + EICAR

def _pkt(src, sport, dst, dport, seq, ack, flags, payload=b""):
    return (Ether() /
            IP(src=src, dst=dst, ttl=64) /
            TCP(sport=sport, dport=dport, seq=seq, ack=ack, flags=flags,
                window=64240) /
            (Raw(payload) if payload else Raw()))

def main():
    # Stream: client → server, client_seq tracked in c_seq; server in s_seq.
    c_seq = 1000
    s_seq = 5000

    pkts = []

    # 3-way handshake
    pkts.append(_pkt(CLIENT, SPORT, SERVER, DPORT, c_seq, 0, "S"))
    pkts.append(_pkt(SERVER, DPORT, CLIENT, SPORT, s_seq, c_seq + 1, "SA"))
    pkts.append(_pkt(CLIENT, SPORT, SERVER, DPORT, c_seq + 1, s_seq + 1, "A"))
    c_seq += 1
    s_seq += 1

    # GET request (client → server)
    pkts.append(_pkt(CLIENT, SPORT, SERVER, DPORT,
                     c_seq, s_seq, "PA", HTTP_REQ))
    c_seq += len(HTTP_REQ)

    # Server ACK
    pkts.append(_pkt(SERVER, DPORT, CLIENT, SPORT, s_seq, c_seq, "A"))

    # HTTP response (server → client) — split into ~1400 B segments so it
    # looks like a normal TCP stream. The EICAR body is small enough to
    # fit in one segment but we split the header + body anyway for realism.
    seg_size = 1400
    resp = HTTP_RESP
    for i in range(0, len(resp), seg_size):
        chunk = resp[i:i + seg_size]
        pkts.append(_pkt(SERVER, DPORT, CLIENT, SPORT,
                         s_seq, c_seq, "PA", chunk))
        s_seq += len(chunk)
        # Client ACK after each segment
        pkts.append(_pkt(CLIENT, SPORT, SERVER, DPORT, c_seq, s_seq, "A"))

    # FIN from server, then client
    pkts.append(_pkt(SERVER, DPORT, CLIENT, SPORT, s_seq, c_seq, "FA"))
    s_seq += 1
    pkts.append(_pkt(CLIENT, SPORT, SERVER, DPORT, c_seq, s_seq, "FA"))
    c_seq += 1
    pkts.append(_pkt(SERVER, DPORT, CLIENT, SPORT, s_seq, c_seq, "A"))

    wrpcap(OUT, pkts)
    print(f"wrote {len(pkts)} packets · {OUT}")
    print(f"EICAR body: {len(EICAR)} bytes  sha256=275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")

if __name__ == "__main__":
    main()
