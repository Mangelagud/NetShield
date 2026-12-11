#!/usr/bin/env python3
"""
Servidor UDP propio para el laboratorio (Sesion 6: UDP e integracion).

Objetivos didacticos que ilustra:
  1. UDP NO tiene handshake: el servidor simplemente queda a la escucha y
     responde a cualquier datagrama que llegue, sin establecer conexion.
  2. Es un "servicio de prueba" con respuestas de DISTINTO tamano, para poder
     calcular el FACTOR DE AMPLIFICACION (bytes de respuesta / bytes de solicitud).
     - peticion "PING"  -> respuesta corta
     - peticion "LIST"  -> respuesta MUY grande (imita el 'monlist' de NTP)
  3. Si el servidor NO esta escuchando en un puerto, el SO responde con un
     ICMP "port unreachable" (puerto inalcanzable). Para observarlo, apaga este
     servidor y lanza el cliente contra el puerto cerrado mientras capturas ICMP.

USO SEGURO: unir solo a 127.0.0.1 (localhost) o a la IP de la red AISLADA del
laboratorio. NUNCA exponer este servicio a una red real: su respuesta grande a
una peticion pequena es exactamente el patron que se abusa en los ataques de
amplificacion (reflection DDoS).

Uso:
    python3 udp_servidor.py [host] [puerto]      # por defecto 127.0.0.1 9999
"""
import socket, sys

def main(host="127.0.0.1", port=9999):
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind((host, port))
    print(f"[servidor UDP] escuchando en {host}:{port}  (Ctrl-C para salir)")
    print("[servidor UDP] sin handshake: respondo a cualquier datagrama\n")
    # Respuesta grande simulada (imita la respuesta enorme de NTP monlist):
    big = b"REGISTRO;" * 600            # ~5400 bytes
    try:
        while True:
            data, addr = srv.recvfrom(65535)
            msg = data.strip().upper()
            if msg == b"PING":
                resp = b"PONG"
            elif msg == b"LIST":
                resp = b"LIST-RESULT:" + big   # respuesta desproporcionada
            elif msg == b"TIME":
                resp = b"TIME:2026-12-03T00:00:00Z"
            else:
                resp = b"ECHO:" + data
            srv.sendto(resp, addr)
            factor = len(resp) / max(len(data), 1)
            print(f"  de {addr[0]}:{addr[1]:<5}  req={len(data):>5}B  "
                  f"resp={len(resp):>6}B  factor x{factor:0.1f}")
    except KeyboardInterrupt:
        print("\n[servidor UDP] detenido")
    finally:
        srv.close()

if __name__ == "__main__":
    h = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 9999
    main(h, p)
