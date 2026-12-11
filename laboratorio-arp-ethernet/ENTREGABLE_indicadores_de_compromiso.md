# Indicadores de Compromiso (IoC) de ARP Spoofing

Laboratorio: Ausencia de autenticación en ARP — detección y mitigación.
Red de prácticas: `192.168.56.0/24` (aislada).

## Resumen del escenario

| Rol      | IP             | MAC real            | Observación                 |
|----------|----------------|---------------------|-----------------------------|
| Víctima  | 192.168.56.10  | aa:aa:aa:aa:aa:01   | host objetivo               |
| Gateway  | 192.168.56.1   | bb:bb:bb:bb:bb:01   | puerta de enlace legítima   |
| Atacante | 192.168.56.66  | cc:cc:cc:cc:cc:66   | suplanta gateway y víctima  |

## Lista de indicadores de compromiso

1. **Una misma IP mapeada a dos (o más) MAC distintas.**
   En la captura, `192.168.56.1` aparece con `bb:bb:bb:bb:bb:01` (real) y
   `cc:cc:cc:cc:cc:66` (atacante). Es el indicador más fiable.

2. **Respuestas ARP no solicitadas (unsolicited replies).**
   ARP reply (opcode 2) que no corresponde a ningún `who-has` (opcode 1)
   previo. El atacante "responde" a preguntas que nadie hizo.

3. **ARP gratuito (gratuitous ARP) anómalo.**
   Reply con `sender IP == target IP`, normalmente en broadcast, re-anunciando
   el gateway. Legítimo al arrancar un host; sospechoso si es repetitivo o
   cambia la MAC de una IP ya conocida.

4. **Volumen/periodicidad anómala de ARP replies.**
   El envenenamiento se reenvía cada pocos segundos para "mantener" la caché
   envenenada antes de que expire. Ráfagas regulares de replies = señal.

5. **Cambio ("flip-flop") de la MAC de una IP en la caché/arpwatch.**
   `ip neigh` muestra la MAC del gateway cambiada; `arpwatch` registra
   `changed ethernet address` y `flip flop` para esa IP.

6. **La MAC del atacante aparece asociada a varias IP a la vez.**
   `cc:cc:cc:cc:cc:66` reclama ser el gateway *y* la víctima — una sola MAC
   para múltiples IP de infraestructura es muy sospechoso.

7. **Discrepancia con la tabla DHCP snooping / inventario.**
   El par IP↔MAC observado no coincide con el lease DHCP legítimo ni con el
   inventario de activos.

## Cómo se reproducen y verifican en este laboratorio

```bash
# 1. Generar el pcab sintético de envenenamiento
python3 generar_pcap_arp.py envenenamiento_arp.pcap

# 2. Detectar automáticamente los IoC
python3 detectar_arp_spoofing.py envenenamiento_arp.pcap

# 3. (En Wireshark) filtros útiles:
#    arp.opcode == 2                  -> ver solo replies
#    arp.duplicate-address-detected   -> Wireshark marca IP con 2 MAC
#    arp.isgratuitous == 1            -> ARP gratuito
```

En Wireshark, el propio disector marca el conflicto con el aviso
**"duplicate IP address detected"**, que corresponde directamente al IoC-1.
