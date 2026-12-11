#!/usr/bin/env python3
"""
Cliente UDP propio para el laboratorio (Sesion 6: UDP e integracion).

Demuestra:
  1. Ausencia de handshake: envia el datagrama y queda a la espera; no hay
     establecimiento de conexion como en TCP.
  2. Calculo del FACTOR DE AMPLIFICACION por peticion: imprime bytes enviados,
     bytes recibidos y el cociente resp/req.
  3. ICMP "puerto inalcanzable": si apuntas a un puerto donde NO hay servidor,
     el SO del destino envia un ICMP port-unreachable y aqui veras un timeout o
     un error de conexion (ConnectionRefusedError en Linux para sockets UDP
     conectados). Captura con:  tcpdump -i lo -n icmp   (o la interfaz del lab)

Uso:
    python3 udp_cliente.py [host] [puerto] [mensaje]
    # ejemplos:
    python3 udp_cliente.py 127.0.0.1 9999 PING
    python3 udp_cliente.py 127.0.0.1 9999 LIST      # respuesta grande -> factor alto
    python3 udp_cliente.py 127.0.0.1 9998 PING      # puerto cerrado -> ICMP unreachable
"""
import socket, sys

def main(host="127.0.0.1", port=9999, message="PING"):
    payload = message.encode()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3.0)
    # 'connect' en UDP solo fija el destino; NO hay handshake. Permite recibir
    # el ICMP port-unreachable como ConnectionRefusedError en Linux.
    s.connect((host, port))
    print(f"[cliente UDP] -> {host}:{port}  enviando {len(payload)} bytes: {message!r}")
    try:
        s.send(payload)
        data = s.recv(65535)
        factor = len(data) / max(len(payload), 1)
        print(f"[cliente UDP] <- recibidos {len(data)} bytes")
        print(f"[cliente UDP] FACTOR DE AMPLIFICACION = {len(data)}/{len(payload)} "
              f"= x{factor:0.1f}")
        vista = data[:60] + (b"..." if len(data) > 60 else b"")
        print(f"[cliente UDP] respuesta (recorte): {vista!r}")
    except ConnectionRefusedError:
        print("[cliente UDP] ICMP 'puerto inalcanzable': no hay servidor en ese puerto.")
    except socket.timeout:
        print("[cliente UDP] timeout: sin respuesta (puerto filtrado o host caido).")
    finally:
        s.close()

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 9999
    m = sys.argv[3] if len(sys.argv) > 3 else "PING"
    main(h, p, m)
