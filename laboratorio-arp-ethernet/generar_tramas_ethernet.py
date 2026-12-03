#!/usr/bin/env python3
"""
Genera un .pcap con tramas Ethernet de ejemplo para estudiar el FORMATO de la
trama y el relleno (padding). Python puro, sin tocar ninguna red.

Incluye:
  1. Trama Ethernet II normal (IPv4, EtherType 0x0800) con payload amplio.
  2. Trama con etiqueta 802.1Q (VLAN, EtherType 0x8100) -> para localizar la etiqueta.
  3. Trama de CARGA MINIMA: payload corto que obliga a RELLENO (padding) hasta
     los 60 bytes minimos (sin FCS) de Ethernet. Aqui el relleno se escribe con
     CEROS, que es lo CORRECTO segun el estandar y lo que el relleno DEBERIA
     contener (en contraste con CVE-2003-0001 / Etherleak).
  4. Trama de carga minima con relleno "sucio" SIMULADO: bytes no-cero que
     imitan lo que haria un driver vulnerable (Etherleak) al no limpiar el buffer.
     Es una simulacion didactica, NO datos reales de memoria.

Formato de trama Ethernet II (lo que se graba en el pcap, sin preambulo ni FCS):
    [ MAC destino 6 ][ MAC origen 6 ][ EtherType 2 ][ payload >=46 (con padding) ]
Con 802.1Q se insertan 4 bytes (TPID 0x8100 + TCI) antes del EtherType real.
"""
import struct, sys, time

def mac(b):  return bytes(int(x,16) for x in b.split(":"))
def ipb(s):  return bytes(int(o) for o in s.split("."))

PCAP_MAGIC = 0xa1b2c3d4
def pcap_gh():
    return struct.pack("<IHHiIII", PCAP_MAGIC, 2,4, 0,0, 65535, 1)  # 1 = Ethernet
def pcap_rec(data, ts):
    s=int(ts); u=int((ts-s)*1e6)
    return struct.pack("<IIII", s,u,len(data),len(data)) + data

# Hosts de ejemplo (red aislada)
A_MAC="aa:aa:aa:aa:aa:01"; A_IP="192.168.56.10"
B_MAC="bb:bb:bb:bb:bb:02"; B_IP="192.168.56.20"

MIN_ETH = 60   # minimo sin FCS (con FCS serian 64)

def ipv4(src, dst, payload, proto=17):
    # Cabecera IPv4 minima (20 bytes) + payload
    ver_ihl = 0x45
    total = 20 + len(payload)
    hdr = struct.pack(">BBHHHBBH4s4s",
        ver_ihl, 0, total, 0x1234, 0x4000, 64, proto, 0, ipb(src), ipb(dst))
    # checksum simplificado a 0 (didactico; Wireshark lo marcara, no afecta al estudio del relleno)
    return hdr + payload

def eth2(dst, src, ethertype, payload, pad_byte=None):
    frame = mac(dst)+mac(src)+struct.pack(">H", ethertype)+payload
    if len(frame) < MIN_ETH and pad_byte is not None:
        frame += bytes([pad_byte])*(MIN_ETH-len(frame))
    elif len(frame) < MIN_ETH:
        frame += b"\x00"*(MIN_ETH-len(frame))
    return frame

def eth2_vlan(dst, src, vid, ethertype, payload):
    # 802.1Q: TPID 0x8100 + TCI(PCP 3b, DEI 1b, VID 12b)
    tci = (0 << 13) | (0 << 12) | (vid & 0x0FFF)
    tag = struct.pack(">HH", 0x8100, tci)
    frame = mac(dst)+mac(src)+tag+struct.pack(">H", ethertype)+payload
    if len(frame) < MIN_ETH:
        frame += b"\x00"*(MIN_ETH-len(frame))
    return frame

def build():
    pkts=[]
    # 1. Trama normal con payload grande (no necesita relleno)
    big = ipv4(A_IP, B_IP, b"PAYLOAD-NORMAL-" + b"X"*40)
    pkts.append(("Ethernet II normal (EtherType 0x0800, sin padding)",
                 eth2(B_MAC, A_MAC, 0x0800, big), 0.0))
    # 2. Trama con etiqueta 802.1Q (VLAN 100)
    v = ipv4(A_IP, B_IP, b"PAYLOAD-VLAN-100")
    pkts.append(("Ethernet + 802.1Q VLAN 100 (TPID 0x8100, EtherType interno 0x0800)",
                 eth2_vlan(B_MAC, A_MAC, 100, 0x0800, v), 0.01))
    # 3. CARGA MINIMA con relleno CORRECTO (ceros)
    tiny = ipv4(A_IP, B_IP, b"HI")   # payload muy corto -> necesita padding
    pkts.append(("Carga minima, relleno CORRECTO con ceros (estandar)",
                 eth2(B_MAC, A_MAC, 0x0800, tiny, pad_byte=0x00), 0.02))
    # 4. CARGA MINIMA con relleno SUCIO simulado (imita Etherleak / CVE-2003-0001)
    pkts.append(("Carga minima, relleno SUCIO simulado (imita CVE-2003-0001)",
                 eth2(B_MAC, A_MAC, 0x0800, tiny, pad_byte=0x41), 0.03))  # 0x41='A'
    return pkts

def main(path):
    pkts=build(); base=time.time()
    with open(path,"wb") as f:
        f.write(pcap_gh()); t=0.0
        for _d,data,dt in pkts:
            t+=dt; f.write(pcap_rec(data, base+t))
    print(f"[+] Escrito {path} con {len(pkts)} tramas.\n")
    for i,(d,data,_dt) in enumerate(pkts,1):
        print(f"  {i}. {d}  [{len(data)} bytes]")
    print("\nNota: el relleno 'sucio' usa 0x41 ('A') de forma SIMULADA; un driver")
    print("real vulnerable a Etherleak filtraria aqui restos de memoria del kernel.")

if __name__=="__main__":
    main(sys.argv[1] if len(sys.argv)>1 else "tramas_ethernet.pcap")
