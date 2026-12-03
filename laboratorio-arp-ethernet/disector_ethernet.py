#!/usr/bin/env python3
"""
Disector de tramas Ethernet desde un .pcap (link type Ethernet), con libreria
estandar. Para cada trama muestra:
  - MAC destino y MAC origen
  - etiqueta 802.1Q si existe (TPID 0x8100, VID)
  - EtherType
  - longitud total y, si aplica, los bytes de RELLENO (padding) con un dictamen
    sobre si estan limpios (ceros) o "sucios" (posible fuga tipo Etherleak).

Uso:  python3 disector_ethernet.py tramas_ethernet.pcap
"""
import struct, sys

def macs(b): return ":".join(f"{x:02x}" for x in b)

def read_pcap(path):
    with open(path,"rb") as f:
        gh=f.read(24)
        magic=struct.unpack("<I",gh[:4])[0]
        en="<" if magic==0xa1b2c3d4 else ">"
        pkts=[]
        while True:
            r=f.read(16)
            if len(r)<16: break
            _s,_u,cap,_o=struct.unpack(en+"IIII",r)
            pkts.append(f.read(cap))
    return pkts

ETHERTYPE = {0x0800:"IPv4", 0x0806:"ARP", 0x86dd:"IPv6", 0x8100:"802.1Q"}

def diseccionar(data, idx):
    print(f"\n=== Trama #{idx}  ({len(data)} bytes) ===")
    dst, src = data[0:6], data[6:12]
    print(f"  MAC destino : {macs(dst)}")
    print(f"  MAC origen  : {macs(src)}")
    off = 12
    tpid = struct.unpack(">H", data[off:off+2])[0]
    vlan_len = 0
    if tpid == 0x8100:
        tci = struct.unpack(">H", data[off+2:off+4])[0]
        pcp = (tci >> 13) & 0x7; dei = (tci >> 12) & 1; vid = tci & 0x0FFF
        print(f"  802.1Q      : TPID=0x8100  PCP={pcp} DEI={dei} VID={vid}")
        off += 4; vlan_len = 4
    etype = struct.unpack(">H", data[off:off+2])[0]
    print(f"  EtherType   : 0x{etype:04x} ({ETHERTYPE.get(etype,'desconocido')})")
    off += 2

    # Para IPv4 podemos calcular el tamano real del payload L3 y deducir el padding.
    payload = data[off:]
    if etype == 0x0800 and len(payload) >= 20:
        total_len = struct.unpack(">H", payload[2:4])[0]   # campo Total Length de IPv4
        l3 = payload[:total_len] if total_len <= len(payload) else payload
        padding = payload[len(l3):]
        print(f"  IPv4 total-length declarado: {total_len} bytes")
        print(f"  Payload L3 real            : {len(l3)} bytes")
        if padding:
            limpio = all(b == 0 for b in padding)
            muestra = " ".join(f"{b:02x}" for b in padding[:16])
            print(f"  RELLENO (padding)          : {len(padding)} bytes -> {muestra}"
                  + (" ..." if len(padding) > 16 else ""))
            if limpio:
                print("    Dictamen: LIMPIO (todo ceros). Correcto segun el estandar.")
            else:
                print("    Dictamen: SUCIO (bytes no-cero). Indicador tipo Etherleak")
                print("              (CVE-2003-0001): el relleno DEBERIA ser ceros.")
        else:
            print("  RELLENO (padding)          : ninguno (payload >= 46 bytes)")
    else:
        print(f"  (payload de {len(payload)} bytes; diseccion L3 omitida)")

def main(path):
    pkts = read_pcap(path)
    print(f"Disector Ethernet - {path} - {len(pkts)} tramas")
    for i,p in enumerate(pkts,1):
        diseccionar(p, i)

if __name__=="__main__":
    main(sys.argv[1] if len(sys.argv)>1 else "tramas_ethernet.pcap")
