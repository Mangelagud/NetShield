#!/usr/bin/env python3
"""
Calculadora del FACTOR DE AMPLIFICACION para servicios UDP de prueba.

Factor de amplificacion de ancho de banda (BAF) = bytes_respuesta / bytes_solicitud

Incluye:
  - Medicion en vivo contra TU servicio de prueba (udp_servidor.py).
  - Tabla comparativa con las cifras publicadas de vectores reales para
    contrastar (NTP monlist, memcached, DNS, etc.).

Uso:
    # medir contra el servicio propio (debe estar corriendo udp_servidor.py):
    python3 factor_amplificacion.py --host 127.0.0.1 --port 9999
    # solo mostrar la tabla de referencia:
    python3 factor_amplificacion.py --tabla
"""
import socket, sys, argparse

# Cifras PUBLICAS de referencia (orden de magnitud, segun fuentes citadas en el
# informe). Sirven para CONTRASTAR con el servicio de prueba propio.
REFERENCIA = [
    # (servicio, puerto, factor tipico, nota)
    ("DNS (ANY)",        53,    "~28-54x",   "resolver abierto"),
    ("NTP monlist",      123,   "~557x (hasta ~5500x)", "CVE-2013-5211"),
    ("SSDP",             1900,  "~30x",      "UPnP"),
    ("memcached",        11211, "~10000-51000x", "CVE-2018-1000115 (Memcrashed)"),
    ("CharGen",          19,    "~358x",     "servicio legado"),
]

def medir(host, port, timeout=2.0):
    pruebas = [b"PING", b"TIME", b"LIST"]
    print(f"== Medicion en vivo contra {host}:{port} ==\n")
    print(f"{'peticion':<10} {'req(B)':>7} {'resp(B)':>9} {'factor':>10}")
    print("-" * 40)
    resultados = []
    for p in pruebas:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        try:
            s.connect((host, port))
            s.send(p)
            data = s.recv(65535)
            f = len(data) / max(len(p), 1)
            resultados.append((p.decode(), len(p), len(data), f))
            print(f"{p.decode():<10} {len(p):>7} {len(data):>9} {'x'+format(f,'.1f'):>10}")
        except ConnectionRefusedError:
            print(f"{p.decode():<10} {'-':>7} {'-':>9} {'ICMP unreach':>10}")
        except socket.timeout:
            print(f"{p.decode():<10} {'-':>7} {'-':>9} {'timeout':>10}")
        finally:
            s.close()
    if resultados:
        peor = max(resultados, key=lambda r: r[3])
        print(f"\nFactor maximo observado en el servicio propio: "
              f"x{peor[3]:0.1f}  (peticion {peor[0]!r})")
    return resultados

def tabla_referencia():
    print("\n== Cifras publicas de referencia (para contraste) ==\n")
    print(f"{'servicio':<16} {'puerto':>6} {'factor':>22}  nota")
    print("-" * 70)
    for serv, port, factor, nota in REFERENCIA:
        print(f"{serv:<16} {port:>6} {factor:>22}  {nota}")
    print("\nInterpretacion: cuanto mayor el factor, mas 'rentable' es el vector")
    print("para un ataque de reflexion/amplificacion con IP de origen suplantada.")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=9999)
    ap.add_argument("--tabla", action="store_true", help="solo mostrar tabla de referencia")
    a = ap.parse_args()
    if not a.tabla:
        medir(a.host, a.port)
    tabla_referencia()

if __name__ == "__main__":
    main()
