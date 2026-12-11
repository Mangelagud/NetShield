# Guía Packet Tracer: port security, DHCP snooping y Dynamic ARP Inspection

Complemento de la sesión de ARP. Packet Tracer **no** ejecuta los ataques ni los
scripts del laboratorio (eso va en las VMs/PCs Linux), pero **sí** permite montar
y ver funcionar las **contramedidas de switch** que el resto del entorno no puede:
port security, DHCP snooping y Dynamic ARP Inspection (DAI).

> Versión recomendada: Cisco Packet Tracer 8.x. Los comandos son IOS estándar.

## 1. Topología

```
                 +------------------+
   PC-DHCP  -----| Fa0/1   (trusted)|
 (servidor DHCP) |                  |
                 |   Switch 2960    |
   PC-A     -----| Fa0/2 (untrusted)|
 (cliente)       |                  |
   PC-ATK   -----| Fa0/3 (untrusted)|
 (atacante)      +------------------+
```

Componentes a arrastrar al lienzo:
- **1 switch** 2960 (soporta DAI y DHCP snooping).
- **3 PC** (End Devices): `PC-DHCP`, `PC-A`, `PC-ATK`.
- Cables **cobre directo** (Copper Straight-Through) de cada PC al switch.

Puertos sugeridos: PC-DHCP→Fa0/1, PC-A→Fa0/2, PC-ATK→Fa0/3.

## 2. Configurar el servidor DHCP (PC-DHCP)

En Packet Tracer puedes usar un **Server** en lugar de un PC para el DHCP, o
configurar el pool en el propio switch. Opción con **Server**:

1. Arrastra un dispositivo **Server** y conéctalo a Fa0/1.
2. Pestaña **Desktop → IP Configuration**: IP estática `192.168.56.2`,
   máscara `255.255.255.0`.
3. Pestaña **Services → DHCP**:
   - Pool name: `LAB`
   - Default Gateway: `192.168.56.1`
   - Start IP: `192.168.56.10`
   - Subnet Mask: `255.255.255.0`
   - Maximum Users: `50`
   - **On** para activar el servicio.

Pon `PC-A` y `PC-ATK` en **DHCP** (IP Configuration → DHCP) para que pidan
dirección. Deben recibir IP del rango `192.168.56.10+`.

## 3. DHCP snooping (base para DAI)

En la CLI del switch (pestaña **CLI**):

```
enable
configure terminal

! Activar DHCP snooping global y en la VLAN
ip dhcp snooping
ip dhcp snooping vlan 1

! El puerto del servidor DHCP es de CONFIANZA (trusted)
interface FastEthernet0/1
 ip dhcp snooping trust
 exit

! (opcional) limitar tasa de DHCP en puertos de cliente
interface range FastEthernet0/2 - 3
 ip dhcp snooping limit rate 10
 exit

end
write memory
```

Verificación:
```
show ip dhcp snooping
show ip dhcp snooping binding    ! tabla IP<->MAC<->puerto<->VLAN aprendida de los leases
```
Tras renovar DHCP en PC-A y PC-ATK, la **binding table** debe listar sus pares
IP↔MAC. Esa tabla es la "verdad" que DAI usará para validar el ARP.

## 4. Dynamic ARP Inspection (DAI)

```
configure terminal

! Inspeccionar ARP en la VLAN del laboratorio
ip arp inspection vlan 1

! El puerto del servidor/infra se marca de confianza (no se inspecciona)
interface FastEthernet0/1
 ip arp inspection trust
 exit

! (opcional) validaciones adicionales de coherencia
ip arp inspection validate src-mac dst-mac ip

end
write memory
```

Cómo funciona: en los puertos **no confiables** (Fa0/2, Fa0/3), el switch
compara cada ARP con la binding table de DHCP snooping. Si una trama ARP dice
"IP X está en MAC Y" pero la binding table no lo confirma, el switch **descarta**
la trama y registra el evento.

Verificación:
```
show ip arp inspection
show ip arp inspection statistics      ! cuenta ARP descartados (drops)
```

## 5. Demostrar el efecto (en Simulation Mode)

Packet Tracer no tiene `arpspoof`, pero puedes **provocar ARP manualmente** y ver
la inspección actuar:

1. Pasa a **Simulation Mode** (abajo a la derecha), filtra por **ARP**.
2. Desde `PC-A`, abre **Desktop → Command Prompt** y haz `ping 192.168.56.10`
   (otra IP del rango): verás la petición/respuesta ARP legítima pasar.
3. Con DAI activo, el ARP que coincide con la binding table se **reenvía**; un
   ARP incoherente se marca como **descartado** en el panel de eventos.
4. Revisa `show ip arp inspection statistics` para ver el contador de drops.

> Si quieres ver un "ataque", crea un escenario donde `PC-ATK` tenga IP estática
> que no coincida con su lease y genere tráfico: DAI lo descartará en Fa0/3.

## 6. Port security (límite de MAC por puerto)

Complementa a DAI frenando el **MAC flooding**:

```
configure terminal
interface range FastEthernet0/2 - 3
 switchport mode access
 switchport port-security
 switchport port-security maximum 1
 switchport port-security mac-address sticky
 switchport port-security violation shutdown
 exit
end
write memory
```

Verificación:
```
show port-security
show port-security interface FastEthernet0/2
show port-security address
```
Si un puerto ve más MAC de las permitidas (como haría un ataque de inundación),
`violation shutdown` apaga el puerto (estado *err-disabled*).

## 7. Qué cubre y qué NO cubre esta parte

| Actividad del taller | ¿Packet Tracer? |
|---|---|
| DAI + DHCP snooping (estudio conceptual de la sesión ARP) | ✅ sí, funcional |
| Port security / MAC flooding (sesión Ethernet) | ✅ sí |
| Ver trama Ethernet y tabla MAC (Simulation Mode / `show mac address-table`) | ✅ sí |
| Ataque real con arpspoof, arpwatch, tcpdump, scripts Python | ❌ no (usar VMs/PCs Linux) |
| Relleno de trama / Etherleak, `uname -r`/`ethtool -i`, amplificación UDP | ❌ no |

**Resumen:** usa Packet Tracer para la demo de **controles de switch** (DAI,
DHCP snooping, port security); el resto del taller se queda en el entorno Linux
(3 VMs o PCs + switch).

## Comandos `show` útiles (resumen)

```
show mac address-table              ! tabla de aprendizaje MAC del switch
show ip dhcp snooping               ! estado y puertos trusted
show ip dhcp snooping binding       ! tabla IP<->MAC aprendida
show ip arp inspection              ! estado de DAI por VLAN
show ip arp inspection statistics   ! ARP aceptados / descartados
show port-security                  ! resumen de port security
```
