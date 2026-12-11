# Laboratorio ARP: ausencia de autenticación, detección y mitigación

Material de apoyo. La parte de ataque/arpwatch en vivo se hace en la **red
aislada del laboratorio con el docente**; aquí se genera y analiza el `.pcap`
y se preparan los entregables, sin tocar ninguna red real.

## Contenido

| Archivo | Para qué sirve |
|---|---|
| `generar_pcap_arp.py` | Crea `envenenamiento_arp.pcap` (Python puro, sin dependencias). |
| `detectar_arp_spoofing.py` | Lee el pcap y reporta los IoC automáticamente. |
| `envenenamiento_arp.pcap` | Captura sintética con envenenamiento ARP. Ábrela en Wireshark. |
| `ENTREGABLE_indicadores_de_compromiso.md` | Lista de IoC (entregable 1). |
| `ENTREGABLE_politica_de_mitigacion.md` | Política de mitigación de 1 página (entregable 2). |
| `GUIA_montaje_3VMs_VirtualBox.md` | Montaje del lab en 3 VMs aisladas. |
| `GUIA_PacketTracer_DAI_PortSecurity.md` | Demo de port security + DHCP snooping + DAI en Cisco Packet Tracer. |
| `generar_tramas_ethernet.py` | Crea `tramas_ethernet.pcap` (normal, 802.1Q, carga mínima con relleno). |
| `disector_ethernet.py` | Disecciona MAC/EtherType/802.1Q y evalúa el relleno. |
| `tramas_ethernet.pcap` | Capturas de ejemplo para el estudio del formato de trama. |
| `ENTREGABLE_informe_trama_ethernet.md` | Informe de trama Ethernet + comparación con CVE (entregable parte 2). |
| `udp_servidor.py` / `udp_cliente.py` | Cliente/servidor UDP propios: sin handshake, ICMP unreachable, amplificación. |
| `factor_amplificacion.py` | Mide el factor de amplificación del servicio propio y lo contrasta con cifras públicas. |
| `ENTREGABLE_informe_integrador_udp.md` | Informe integrador final: UDP, amplificación, matriz CVE/CWE/control (Sesión 6). |
| `md_a_pdf.py` | Conversor Markdown→PDF en Python puro (genera los `*.pdf`). |

Todos los entregables tienen su versión `.pdf` junto al `.md`.

## Pasos del laboratorio

### 1. Observar ARP y la tabla de vecinos (en el host del lab)
```bash
ip neigh show                 # caché ARP (REACHABLE/STALE/PERMANENT)
sudo tcpdump -i eth0 -e -n arp
ping -c1 192.168.56.1          # fuerza una resolución ARP para verla
```

### 2. Generar el pcap e identificar indicadores
```bash
python3 generar_pcap_arp.py envenenamiento_arp.pcap
python3 detectar_arp_spoofing.py envenenamiento_arp.pcap
# En Wireshark: filtros  arp.opcode==2  y  arp.duplicate-address-detected
```
Indicadores clave: una IP con **dos MAC** y **replies no solicitadas**.

### 3. Demostración con el docente (arpwatch)
```bash
sudo arpwatch -i eth0
sudo journalctl -f -u arpwatch   # buscar "changed ethernet address" / "flip flop"
```

### 4. Contramedidas
```bash
# Entrada estática
sudo ip neigh replace 192.168.56.1 lladdr bb:bb:bb:bb:bb:01 dev eth0 nud permanent
# Endurecimiento
sudo sysctl -w net.ipv4.conf.all.arp_ignore=1
sudo sysctl -w net.ipv4.conf.all.arp_announce=2
```
DAI + DHCP snooping: estudio conceptual (se configura en el switch gestionado).

## Pregunta de discusión
**¿Por qué no hay un CVE emblemático de ARP spoofing y qué implica para la
gestión de riesgos?** — ver sección al final del README o el apartado en clase.
