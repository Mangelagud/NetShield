#!/usr/bin/env python3
"""
Lector/analizador de un .pcap que detecta indicadores de ARP spoofing.

Lee el formato binario pcap (link type Ethernet) con la libreria estandar,
disecciona las tramas ARP y reporta los IoC clasicos:
  1. Una misma IP mapeada a dos o mas MAC distintas (conflicto IP<->MAC).
  2. ARP replies no solicitadas (opcode 2 sin un who-has previo que las pida).
  3. ARP gratuito (sender IP == target IP) en replies.

Uso:
    python3 detectar_arp_spoofing.py envenenamiento_arp.pcap
"""
import struct
import sys
from collections import defaultdict

def mac_str(b):  return ":".join(f"{x:02x}" for x in b)
def ip_str(b):   return ".".join(str(x) for x in b)

def read_pcap(path):
    with open(path, "rb") as fh:
        gh = fh.read(24)
        if len(gh) < 24:
            raise ValueError("Cabecera pcap incompleta")
        magic = struct.unpack("<I", gh[:4])[0]
        if magic == 0xa1b2c3d4:
            endian = "<"
        elif magic == 0xd4c3b2a1:
            endian = ">"
        else:
            raise ValueError(f"Magic pcap desconocido: {magic:#x}")
        linktype = struct.unpack(endian + "I", gh[20:24])[0]
        if linktype != 1:
            print(f"[!] Aviso: linktype {linktype} (se esperaba 1=Ethernet)")
        pkts = []
        while True:
            rec = fh.read(16)
            if len(rec) < 16:
                break
            sec, usec, caplen, _orig = struct.unpack(endian + "IIII", rec)
            data = fh.read(caplen)
            pkts.append((sec + usec / 1e6, data))
    return pkts

def parse_arp(data):
    # Ethernet: dst(6) src(6) ethertype(2)
    if len(data) < 14:
        return None
    ethertype = struct.unpack(">H", data[12:14])[0]
    if ethertype != 0x0806:  # ARP
        return None
    arp = data[14:]
    if len(arp) < 28:
        return None
    oper = struct.unpack(">H", arp[6:8])[0]
    sha = arp[8:14];  spa = arp[14:18]
    tha = arp[18:24]; tpa = arp[24:28]
    return {
        "eth_src": mac_str(data[6:12]),
        "eth_dst": mac_str(data[0:6]),
        "op": oper,                       # 1=request, 2=reply
        "sha": mac_str(sha), "spa": ip_str(spa),
        "tha": mac_str(tha), "tpa": ip_str(tpa),
    }

def analyze(path):
    pkts = read_pcap(path)
    ip_to_macs = defaultdict(set)
    pending_requests = set()   # (solicitante_spa, objetivo_tpa) de los who-has vistos
    unsolicited = []
    gratuitous = []
    arp_count = 0

    print(f"== Analisis de {path} ==\n")
    print(f"{'#':>2}  {'op':<8} {'sender IP':<15} {'sender MAC':<18} {'target IP':<15}")
    print("-" * 70)
    for i, (_ts, data) in enumerate(pkts, 1):
        a = parse_arp(data)
        if not a:
            continue
        arp_count += 1
        opname = {1: "request", 2: "reply"}.get(a["op"], str(a["op"]))
        print(f"{i:>2}  {opname:<8} {a['spa']:<15} {a['sha']:<18} {a['tpa']:<15}")

        ip_to_macs[a["spa"]].add(a["sha"])

        if a["op"] == 1:  # who-has: registra la peticion
            pending_requests.add((a["spa"], a["tpa"]))
        elif a["op"] == 2:  # reply
            # gratuito: sender IP == target IP
            if a["spa"] == a["tpa"]:
                gratuitous.append((i, a))
            # no solicitada: no hubo un who-has del objetivo pidiendo esta IP
            if (a["tpa"], a["spa"]) not in pending_requests:
                unsolicited.append((i, a))

    print("\n== Indicadores de compromiso (IoC) ==\n")

    # IoC 1: IP con multiples MAC
    conflicts = {ip: macs for ip, macs in ip_to_macs.items() if len(macs) > 1}
    if conflicts:
        print("[IoC-1] Conflicto IP<->MAC (una IP con varias MAC):")
        for ip, macs in conflicts.items():
            print(f"        {ip}  ->  {', '.join(sorted(macs))}")
    else:
        print("[IoC-1] Sin conflictos IP<->MAC.")

    # IoC 2: replies no solicitadas
    print()
    if unsolicited:
        print(f"[IoC-2] {len(unsolicited)} ARP reply(s) NO solicitada(s):")
        for i, a in unsolicited:
            print(f"        trama {i}: {a['spa']} is-at {a['sha']} (dst {a['eth_dst']})")
    else:
        print("[IoC-2] Sin replies no solicitadas.")

    # IoC 3: ARP gratuito
    print()
    if gratuitous:
        print(f"[IoC-3] {len(gratuitous)} ARP gratuito(s) (sender IP == target IP):")
        for i, a in gratuitous:
            print(f"        trama {i}: {a['spa']} is-at {a['sha']}")
    else:
        print("[IoC-3] Sin ARP gratuito.")

    print(f"\nTotal tramas ARP analizadas: {arp_count}")
    veredicto = "SOSPECHA DE ARP SPOOFING" if (conflicts or unsolicited) else "sin indicios"
    print(f"Veredicto: {veredicto}")

if __name__ == "__main__":
    p = sys.argv[1] if len(sys.argv) > 1 else "envenenamiento_arp.pcap"
    analyze(p)
