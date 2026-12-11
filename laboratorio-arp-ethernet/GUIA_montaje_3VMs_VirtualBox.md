# Guía de montaje: laboratorio ARP con 3 VMs en VirtualBox

Entorno aislado para practicar y demostrar ARP spoofing, detección y mitigación.

## Topología

Red aislada `192.168.56.0/24`, SIN salida a internet ni a la red real:

| VM | Rol | IP | Función |
|----|-----|----|---------|
| vm-gateway  | Puerta de enlace legítima | 192.168.56.1  | identidad que se suplanta |
| vm-victima  | Host objetivo             | 192.168.56.10 | donde se observa la caché ARP envenenada |
| vm-atacante | Atacante + monitor        | 192.168.56.66 | lanza el ataque y corre arpwatch/tcpdump |

Las MAC reales las asigna VirtualBox; lo que importa es el PATRÓN de los IoC.

## Paso 0 — Requisitos
- VirtualBox instalado.
- ISO de Linux ligera: Ubuntu Server 24.04 o Debian 12.
- ~1 GB RAM y ~8 GB disco por VM (Server).

## Paso 1 — Red aislada ("Red interna")
Usar **Red Interna (Internal Network)**: las VMs se ven entre sí pero NO con el
host ni con internet. Basta con dar el MISMO nombre de red interna a las tres
VMs. Usaremos `arplab`. EVITAR el modo Bridge (expondría el ataque a la red
física) y NAT para la interfaz del laboratorio.

## Paso 2 — Crear las 3 VMs
Para cada una: Máquina > Nueva > Linux > RAM 1024 MB > disco VDI dinámico 8–10 GB
> montar la ISO en Almacenamiento > instalar SO mínimo con usuario sudo.
Atajo: instala UNA, apágala y usa Máquina > Clonar (clon enlazado) dos veces,
marcando "Generar nuevas direcciones MAC".

## Paso 3 — Conectar cada VM a la red interna `arplab`
Con la VM apagada: Configuración > Red > Adaptador 1:
- Habilitar adaptador: sí
- Conectado a: Red interna
- Nombre: arplab  (igual en las tres)
- En Avanzadas, anota la Dirección MAC de cada VM.

## Paso 4 — IP estática en cada VM
La red interna no tiene DHCP. Con netplan (`/etc/netplan/01-arplab.yaml`):

    network:
      version: 2
      ethernets:
        enp0s3:            # verifica el nombre real con: ip link
          dhcp4: no
          addresses: [192.168.56.1/24]   # .10 en víctima, .66 en atacante

Aplicar:  sudo netplan apply  &&  ip addr show

Alternativa ifupdown (/etc/network/interfaces):
    auto enp0s3
    iface enp0s3 inet static
        address 192.168.56.10
        netmask 255.255.255.0
    # luego: sudo systemctl restart networking

## Paso 5 — Verificar conectividad y línea base ARP
Desde vm-victima:
    ping -c2 192.168.56.1
    ping -c2 192.168.56.66
    ip neigh show        # anota la MAC REAL del gateway (línea base sana)

## Paso 6 — Instalar herramientas (atacante y víctima, o las tres)
    sudo apt update
    sudo apt install -y tcpdump arpwatch iproute2 dsniff net-tools
dsniff incluye arpspoof (herramienta del envenenamiento).

## Paso 7 — Observar ARP legítimo (Actividad 1)
Monitor en vm-atacante:
    sudo tcpdump -i enp0s3 -e -n arp
En vm-victima:
    ip neigh flush all
    ping -c1 192.168.56.1
    ip neigh show
Verás who-has (broadcast) + reply is-at MAC_real (unicast).

## Paso 8 — arpwatch (Actividad 3, detección)
En vm-atacante:
    sudo arpwatch -i enp0s3
    sudo journalctl -f | grep -i arpwatch

## Paso 9 — Envenenamiento ARP en vivo (Actividad 2)
En vm-atacante:
    sudo sysctl -w net.ipv4.ip_forward=1
    sudo arpspoof -i enp0s3 -t 192.168.56.10 192.168.56.1   # a la víctima: "soy el gateway"
    sudo arpspoof -i enp0s3 -t 192.168.56.1 192.168.56.10   # al gateway: "soy la víctima"
Capturar el efecto:
    sudo tcpdump -i enp0s3 -w ataque_real.pcap arp

## Paso 10 — Comprobar efecto e indicadores (Actividad 2)
En vm-victima:
    ip neigh show 192.168.56.1     # la MAC del gateway habrá CAMBIADO -> IoC en el host
arpwatch mostrará "changed ethernet address" y "flip flop".
Analizar el pcap con la herramienta del lab:
    python3 detectar_arp_spoofing.py ataque_real.pcap
Debe reportar: IP con dos MAC + replies no solicitadas = sospecha de ARP spoofing.

## Paso 11 — Contramedidas (Actividad 4)
Detén el ataque (Ctrl-C) y en vm-victima:
    sudo ip neigh replace 192.168.56.1 lladdr <MAC_REAL_GATEWAY> dev enp0s3 nud permanent
    ip neigh show 192.168.56.1     # PERMANENT
    sudo sysctl -w net.ipv4.conf.all.arp_ignore=1
    sudo sysctl -w net.ipv4.conf.all.arp_announce=2
Relanza el ataque: la caché de la víctima ya NO cambia -> mitigación demostrada.

## Paso 12 — Limpieza
    # atacante
    sudo sysctl -w net.ipv4.ip_forward=0
    # víctima
    sudo ip neigh flush all
    sudo sysctl -w net.ipv4.conf.all.arp_ignore=0
    sudo sysctl -w net.ipv4.conf.all.arp_announce=0

## Checklist de seguridad
- [ ] Las 3 VMs en Red interna `arplab`, nunca Bridge.
- [ ] Ninguna VM con otra interfaz hacia la red real durante el ataque.
- [ ] El envenenamiento solo entre .1, .10 y .66.
- [ ] Al terminar: ip_forward=0 y cachés limpias.
