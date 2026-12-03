# Política de Mitigación de ARP Spoofing (una página)

**Alcance:** redes LAN de la organización (segmentos de acceso con hosts Linux
y switches gestionados). **Objetivo:** reducir la probabilidad y el impacto del
envenenamiento de caché ARP, dado que ARP (RFC 826) no ofrece autenticación.

## 1. Principio rector
ARP confía en cualquier respuesta. Como no se puede "arreglar" el protocolo,
la defensa es **en profundidad**: endurecer el host, fijar mapeos críticos,
validar ARP en el switch y monitorizar de forma continua.

## 2. Controles en el switch (primera línea, preferente)
- **DHCP snooping** activado en todos los VLAN de acceso: el switch marca los
  puertos de servidores DHCP como *trusted* y aprende los pares IP↔MAC↔puerto
  de los leases legítimos.
- **Dynamic ARP Inspection (DAI)**: el switch inspecciona cada ARP y descarta
  los que no concuerdan con la tabla de DHCP snooping (o con ACL ARP estáticas
  para hosts de IP fija). Limitar la tasa de ARP por puerto (rate-limit) para
  frenar ráfagas de envenenamiento.
- **Port security**: limitar nº de MAC por puerto; alertar ante MAC nuevas.

## 3. Controles en el host (defensa complementaria)
- **Entradas ARP estáticas** para destinos críticos (gateway, servidores clave):
  ```bash
  sudo ip neigh replace 192.168.56.1 lladdr bb:bb:bb:bb:bb:01 dev eth0 nud permanent
  ```
  Una entrada `PERMANENT` deja de aceptar replies para esa IP.
- **Endurecimiento sysctl** (persistente en `/etc/sysctl.d/99-arp.conf`):
  ```
  net.ipv4.conf.all.arp_ignore = 1     # responder solo si la IP está en la interfaz receptora
  net.ipv4.conf.all.arp_announce = 2   # anunciarse siempre con la mejor IP local de la subred
  ```
  Reduce fugas de mapeos y respuestas indebidas que facilitan el spoofing.
- Preferir servicios con **cifrado/autenticación de extremo a extremo** (TLS,
  SSH, VPN) para que un MITM por ARP no derive en lectura/alteración de datos.

## 4. Detección y monitorización
- **arpwatch** en segmentos sensibles; alertar ante `changed ethernet address`
  y `flip flop`.
- Regla SIEM/IDS: una IP con **≥2 MAC** en una ventana corta, o **replies sin
  request**, genera incidente. (Script `detectar_arp_spoofing.py` como base.)
- Correlacionar con la tabla de **DHCP snooping** y el inventario de activos.

## 5. Respuesta a incidentes
1. Identificar el puerto de switch de la MAC atacante (tabla MAC/CAM).
2. Aislar el puerto (shutdown) y retirar el equipo de la red.
3. Limpiar cachés ARP de los hosts afectados (`ip neigh flush all`).
4. Registrar IoC, revisar logs de DAI/arpwatch y documentar lecciones.

## 6. Matriz de controles

| Control                 | Capa    | Previene       | Detecta | Notas                       |
|-------------------------|---------|----------------|---------|-----------------------------|
| DAI + DHCP snooping     | Switch  | ✔              | ✔       | control más efectivo        |
| ARP estático            | Host    | ✔              | —       | no escala; solo IP críticas |
| arp_ignore/arp_announce | Host    | parcial        | —       | endurecimiento, no barrera  |
| arpwatch / SIEM         | Red     | —              | ✔       | alerta temprana             |
| TLS/SSH/VPN             | App/Red | mitiga impacto | —       | limita el valor del MITM    |

Leyenda: ✔ = sí · — = no · parcial = cobertura limitada.

**Revisión:** anual o tras cualquier incidente ARP.
