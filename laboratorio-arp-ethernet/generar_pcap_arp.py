#!/usr/bin/env python3
"""
Generador de un archivo .pcap sintetico que ilustra un envenenamiento ARP.

NO toca ninguna interfaz de red: escribe directamente el formato binario
pcap (link type Ethernet) usando solo la libreria estandar. El resultado
se puede abrir en Wireshark / tshark / tcpdump -r.

Escenario (red aislada 192.168.56.0/24):
    Victima  : 192.168.56.10  MAC aa:aa:aa:aa:aa:01
    Gateway  : 192.168.56.1   MAC bb:bb:bb:bb:bb:01   (MAC REAL)
    Atacante : 192.168.56.66  MAC cc:cc:cc:cc:cc:66   (MAC MALICIOSA)

Secuencia:
    1. Trafico ARP legitimo: la victima pregunta por el gateway y el gateway
       responde con su MAC real  -> linea base sana.
    2. Envenenamiento: el atacante envia ARP replies NO solicitadas diciendo
       que 192.168.56.1 (el gateway) esta en SU MAC cc:cc:cc:cc:cc:66, y
       ademas envenena al gateway diciendo que la victima esta en su MAC.

Indicadores de compromiso que quedan grabados en el pcap:
    - La IP 192.168.56.1 aparece con DOS MAC distintas (bb:...:01 y cc:...:66).
    - Hay ARP replies (opcode 2) sin un who-has (opcode 1) que los pida:
      respuestas ARP no solicitadas / gratuitas.
"""
import struct
import time
import sys

# ------------------------------------------------------------------ helpers
def mac_to_bytes(mac: str) -> bytes:
    return bytes(int(b, 16) for b in mac.split(":"))

def ip_to_bytes(ip: str) -> bytes:
    return bytes(int(o) for o in ip.split("."))

def eth_header(dst_mac: str, src_mac: str, ethertype: int = 0x0806) -> bytes:
    # 0x0806 = ARP
    return mac_to_bytes(dst_mac) + mac_to_bytes(src_mac) + struct.pack(">H", ethertype)

def arp_packet(op: int, sha: str, spa: str, tha: str, tpa: str) -> bytes:
    """Construye un mensaje ARP sobre Ethernet/IPv4.
    op: 1=request (who-has), 2=reply (is-at)
    sha/spa: sender hardware/protocol address
    tha/tpa: target hardware/protocol address
    """
    htype = struct.pack(">H", 1)       # Ethernet
    ptype = struct.pack(">H", 0x0800)  # IPv4
    hlen  = struct.pack("B", 6)
    plen  = struct.pack("B", 4)
    oper  = struct.pack(">H", op)
    body = (htype + ptype + hlen + plen + oper
            + mac_to_bytes(sha) + ip_to_bytes(spa)
            + mac_to_bytes(tha) + ip_to_bytes(tpa))
    return body

def frame(dst_mac, src_mac, op, sha, spa, tha, tpa) -> bytes:
    f = eth_header(dst_mac, src_mac) + arp_packet(op, sha, spa, tha, tpa)
    # Ethernet minimo 60 bytes (sin FCS); rellenar con ceros
    if len(f) < 60:
        f += b"\x00" * (60 - len(f))
    return f

# ------------------------------------------------------------------ pcap I/O
PCAP_MAGIC = 0xa1b2c3d4          # microsegundos, big/little segun endianness
LINKTYPE_ETHERNET = 1

def pcap_global_header() -> bytes:
    return struct.pack("<IHHiIII",
                       PCAP_MAGIC,  # magic
                       2, 4,        # version major/minor
                       0,           # thiszone
                       0,           # sigfigs
                       65535,       # snaplen
                       LINKTYPE_ETHERNET)

def pcap_record(data: bytes, ts: float) -> bytes:
    sec = int(ts)
    usec = int((ts - sec) * 1_000_000)
    return struct.pack("<IIII", sec, usec, len(data), len(data)) + data

# ------------------------------------------------------------------ hosts
VICT_IP, VICT_MAC   = "192.168.56.10", "aa:aa:aa:aa:aa:01"
GW_IP,   GW_MAC     = "192.168.56.1",  "bb:bb:bb:bb:bb:01"   # MAC real
ATK_IP,  ATK_MAC    = "192.168.56.66", "cc:cc:cc:cc:cc:66"   # MAC maliciosa
BCAST = "ff:ff:ff:ff:ff:ff"
ZERO  = "00:00:00:00:00:00"

def build_packets():
    """Devuelve lista de (descripcion, frame, delta_t)."""
    pkts = []
    # --- Fase 1: ARP legitimo (linea base sana) ---
    # Victima pregunta: who-has 192.168.56.1? (broadcast)
    pkts.append(("LEGIT  request: victima who-has gateway",
                 frame(BCAST, VICT_MAC, 1, VICT_MAC, VICT_IP, ZERO, GW_IP), 0.0))
    # Gateway responde: 192.168.56.1 is-at bb:bb:bb:bb:bb:01 (unicast, SOLICITADA)
    pkts.append(("LEGIT  reply:   gateway is-at MAC_REAL (solicitada)",
                 frame(VICT_MAC, GW_MAC, 2, GW_MAC, GW_IP, VICT_MAC, VICT_IP), 0.002))

    # --- Fase 2: envenenamiento ARP ---
    # Atacante -> victima: "192.168.56.1 is-at cc:cc:cc:cc:cc:66"  (NO solicitada)
    pkts.append(("ATTACK reply:   gateway is-at MAC_ATACANTE (NO solicitada)",
                 frame(VICT_MAC, ATK_MAC, 2, ATK_MAC, GW_IP, VICT_MAC, VICT_IP), 1.000))
    # Atacante -> gateway: "192.168.56.10 is-at cc:cc:cc:cc:cc:66" (NO solicitada)
    pkts.append(("ATTACK reply:   victima is-at MAC_ATACANTE (NO solicitada)",
                 frame(GW_MAC, ATK_MAC, 2, ATK_MAC, VICT_IP, GW_MAC, GW_IP), 1.050))
    # Gratuitous ARP broadcast reforzando el envenenamiento del gateway
    pkts.append(("ATTACK gratuitous: broadcast gateway is-at MAC_ATACANTE",
                 frame(BCAST, ATK_MAC, 2, ATK_MAC, GW_IP, BCAST, GW_IP), 1.100))
    # Repeticion periodica (los ataques suelen reenviar para mantener el poison)
    pkts.append(("ATTACK reply:   gateway is-at MAC_ATACANTE (reenvio)",
                 frame(VICT_MAC, ATK_MAC, 2, ATK_MAC, GW_IP, VICT_MAC, VICT_IP), 3.000))
    pkts.append(("ATTACK reply:   victima is-at MAC_ATACANTE (reenvio)",
                 frame(GW_MAC, ATK_MAC, 2, ATK_MAC, VICT_IP, GW_MAC, GW_IP), 3.050))
    return pkts

def main(path="envenenamiento_arp.pcap"):
    pkts = build_packets()
    base = time.time()
    with open(path, "wb") as fh:
        fh.write(pcap_global_header())
        t = 0.0
        for _desc, data, dt in pkts:
            t += dt
            fh.write(pcap_record(data, base + t))
    print(f"[+] Escrito {path} con {len(pkts)} tramas ARP.\n")
    print("Resumen de tramas:")
    for i, (desc, _d, _dt) in enumerate(pkts, 1):
        print(f"  {i:>2}. {desc}")
    print("\nIndicadores de compromiso presentes en el pcap:")
    print(f"  * IP {GW_IP} mapeada a DOS MAC: {GW_MAC} (real) y {ATK_MAC} (atacante)")
    print("  * ARP replies (opcode 2) sin who-has previo -> respuestas no solicitadas")
    print("  * Gratuitous ARP en broadcast re-anunciando el gateway")

if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "envenenamiento_arp.pcap"
    main(out)
