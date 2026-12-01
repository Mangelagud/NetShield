
from scapy.all import ARP, Ether, srp, conf

# Habilitar Npcap
conf.use_pcap = True

# Identificador NPF obtenido anteriormente
interfaz = r"\Device\NPF_{1D140268-0ACA-4314-A582-FDE595AD501B}"

ip_celular = "192.168.80.13"

print("NETSHIELD - PRUEBA ARP")
print("Interfaz:", interfaz)
print("Buscando:", ip_celular)

paquete = (
    Ether(dst="ff:ff:ff:ff:ff:ff")
    / ARP(pdst=ip_celular)
)

respuestas = srp(
    paquete,
    iface=interfaz,
    timeout=5,
    retry=2,
    verbose=True
)[0]

if respuestas:

    for enviado, recibido in respuestas:
        print("\nDISPOSITIVO ENCONTRADO")
        print("IP:", recibido.psrc)
        print("MAC:", recibido.hwsrc)

else:
    print("\nNo se recibió respuesta ARP.")
