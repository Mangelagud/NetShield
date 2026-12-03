# Informe: formato de la trama Ethernet, relleno y CVE

Laboratorio: trama Ethernet y los controladores (drivers) como superficie de ataque.
Red de prácticas: `192.168.56.0/24` (aislada).

## 1. Formato de la trama Ethernet II

Lo que viaja por el cable (y lo que el driver construye) tiene esta estructura.
El preámbulo/SFD y el FCS los gestiona el hardware; en una captura normalmente
ves desde la MAC destino:

```
+-------------------+-------------------+-----------+---------------------------+--------+
| MAC destino (6 B) | MAC origen (6 B)  | EtherType | Payload (46–1500 B)       | FCS 4B |
+-------------------+-------------------+--(2 B)----+---------------------------+--------+
```
- **MAC destino / origen**: 6 bytes cada una. Primer bit del primer byte = unicast/multicast.
- **EtherType** (≥ 0x0600): indica el protocolo superior. 0x0800 = IPv4, 0x0806 = ARP,
  0x86DD = IPv6, **0x8100 = etiqueta 802.1Q**.
- **Payload mínimo 46 bytes**: si el nivel superior aporta menos, el emisor debe
  **rellenar (padding)** hasta que la trama alcance **60 bytes** (64 con FCS).
- Con **802.1Q** se insertan 4 bytes (TPID 0x8100 + TCI con PCP/DEI/VID) entre la
  MAC origen y el EtherType real, desplazándolo.

## 2. Capturas anotadas (archivo `tramas_ethernet.pcap`)

Generado con `generar_tramas_ethernet.py` y diseccionado con `disector_ethernet.py`.
Las cuatro tramas y su lectura:

### Trama #1 — Ethernet II normal (89 bytes)
```
MAC destino : bb:bb:bb:bb:bb:02
MAC origen  : aa:aa:aa:aa:aa:01
EtherType   : 0x0800 (IPv4)
Payload     : 75 bytes  ->  RELLENO: ninguno (payload >= 46)
```
*Anotación:* trama por encima del mínimo; no requiere padding. Línea base.

### Trama #2 — con etiqueta 802.1Q (60 bytes)
```
MAC destino : bb:bb:bb:bb:bb:02
MAC origen  : aa:aa:aa:aa:aa:01
802.1Q      : TPID=0x8100  PCP=0 DEI=0 VID=100
EtherType   : 0x0800 (IPv4)
RELLENO     : 6 bytes -> 00 00 00 00 00 00   (LIMPIO)
```
*Anotación:* aquí se **localiza la etiqueta 802.1Q**: TPID 0x8100 y VLAN ID 100.
El EtherType real (0x0800) queda *después* de la etiqueta.

### Trama #3 — carga mínima, relleno CORRECTO (60 bytes)
```
EtherType   : 0x0800 (IPv4)
Payload L3  : 22 bytes
RELLENO     : 24 bytes -> 00 00 00 ... 00   (LIMPIO = ceros)
```
*Anotación:* el payload (22 B) es menor que 46 B, así que el emisor añade 24 B
de relleno. Al ser **todo ceros**, el comportamiento es **correcto**.

### Trama #4 — carga mínima, relleno SUCIO simulado (60 bytes)
```
EtherType   : 0x0800 (IPv4)
Payload L3  : 22 bytes
RELLENO     : 24 bytes -> 41 41 41 ... 41   (SUCIO = bytes no-cero)
```
*Anotación:* mismo tamaño, pero el relleno **no es cero**. Esto es lo que ocurre
con un driver vulnerable a **Etherleak**: en vez de limpiar el buffer, deja los
bytes previos que había en memoria. (Aquí los 0x41 son una **simulación**
didáctica; un driver real filtraría restos de memoria del kernel.)

> Filtros útiles en Wireshark: `eth`, `vlan`, `frame.len <= 60`. Wireshark marca
> el relleno como campo **"Padding"** al final de la trama; compáralo byte a byte.

## 3. Comparación con CVE-2003-0001 (Etherleak)

**Descripción del CVE** (NVD/MITRE, contenido reformulado): varios controladores
de tarjetas de red no rellenaban las tramas con bytes nulos, lo que permitía a un
atacante remoto obtener información de paquetes anteriores o de la memoria del
kernel mediante tramas mal formadas; demostrado como *Etherleak*.
Fuentes: [NVD CVE-2003-0001](https://nvd.nist.gov/vuln/detail/CVE-2003-0001),
[informe @stake Etherleak](http://ouah.lescigales.org/atstake_etherleak_report.pdf).
*Contenido reformulado por cumplimiento de licencias.*

**Qué debería contener el relleno:** según el estándar, el espacio entre el final
del payload real y los 46 bytes mínimos debe rellenarse con **bytes nulos (0x00)**.
El relleno existe solo para alcanzar el tamaño mínimo de trama; **no debe
transportar ningún dato**.

**Comparación observado vs. CVE:**

| Aspecto | Trama #3 (correcta) | Trama #4 (simula el CVE) |
|---|---|---|
| Bytes de relleno | 24 × `00` | 24 × `41` (no-cero) |
| Origen del contenido | relleno intencionado | restos del buffer (en el bug real) |
| ¿Fuga de información? | No | Sí (en un driver realmente vulnerable) |
| Conformidad con el estándar | Sí | No |

**Conclusión:** el defecto de Etherleak no está en el *formato* de la trama sino en
la *implementación del driver*, que no inicializa a cero el buffer antes de
rellenar. El relleno correcto (trama #3) no revela nada; el sucio (trama #4)
convierte un campo inocuo en un canal de fuga de memoria.

## 4. Verificación de versiones frente a CVE-2009-1385

**Descripción del CVE** (Red Hat/Ubuntu, reformulado): un fallo en los
controladores Intel `e1000`/`e1000e` del kernel Linux permitía a un atacante
remoto provocar denegación de servicio (pánico del kernel) mediante una trama de
**tamaño manipulado**; corregido en `e1000` 7.5.5 y en versiones posteriores del
kernel. Fuentes: [Red Hat CVE-2009-1385](https://access.redhat.com/security/cve/cve-2009-1385),
[Ubuntu CVE-2009-1385](https://ubuntu.com/security/CVE-2009-1385).
*Contenido reformulado por cumplimiento de licencias.*

**Comandos de verificación (en el host del laboratorio):**
```bash
uname -r                 # versión del kernel
ethtool -i <iface>       # driver y su versión (p. ej. driver: e1000, version: X)
```
Interpretación: si el **driver es `e1000`/`e1000e`** con versión **anterior a la
corregida** y un kernel antiguo (serie 2.6.x previa a los parches de 2009), el
sistema sería candidato a esta vulnerabilidad. Un kernel moderno (p. ej. 6.x) ya
incluye la corrección.

**Salida real capturada en el entorno de trabajo:**
```
$ uname -r
6.1.190-237.442.amzn2023.x86_64

$ uname -a
Linux ip-10-...us-east-1.compute.internal 6.1.190-237.442.amzn2023.x86_64
#1 SMP PREEMPT_DYNAMIC x86_64 x86_64 x86_64 GNU/Linux
```
*Interpretación:* kernel **6.1.190** (serie 6.x), muy posterior a la corrección
de 2009. **No vulnerable** a CVE-2009-1385; el `e1000` actual valida el tamaño de
la trama antes de procesarla.

> Nota de entorno: este sandbox es una instancia de nube; `eth0` es una interfaz
> virtualizada sin driver físico `e1000` expuesto, y `ethtool` no está instalado.
> Por eso abajo se incluye una **salida de ejemplo anotada** tal como se vería en
> una VM del laboratorio con una NIC Intel emulada. Lo que determina el veredicto
> del CVE es la **versión de kernel/driver**, que arriba sí es real.

**Ejemplo anotado de `ethtool -i` en una VM del laboratorio (NIC Intel e1000):**
```
$ ethtool -i eth0
driver: e1000                 <- controlador afectado por CVE-2009-1385
version: 7.3.21-k8-NAPI       <- comparar con la versión corregida (>= 7.5.5)
firmware-version:
bus-info: 0000:00:03.0
```
*Lectura:* si `driver` es `e1000`/`e1000e` y la `version` es anterior a la
corregida, junto con un kernel antiguo (2.6.x pre-parche), el host sería
candidato. En VirtualBox el adaptador "Intel PRO/1000" usa precisamente `e1000`,
útil para la comparación en clase.

> Relación: el arreglo original de CVE-2009-1385 fue incompleto y derivó en
> CVE-2009-4536/4538 (procesamiento incorrecto de tramas por encima del MTU).
> Muestra cómo los **controladores** son superficie de ataque recurrente.

## 5. Tabla de aprendizaje MAC en el Linux bridge

En el host del laboratorio con un bridge y hosts conectados:
```bash
sudo ip link add name br0 type bridge
sudo ip link set br0 up
# ... conectar interfaces/VMs al bridge ...
bridge fdb show                 # tabla de reenvío (forwarding database)
bridge fdb show br br0
```
**Salida de ejemplo anotada (en una VM con `br0` y dos hosts conectados):**
```
$ bridge fdb show br br0
33:33:00:00:00:01 dev eth0 self permanent        <- multicast IPv6, entrada local
01:00:5e:00:00:01 dev eth0 self permanent        <- multicast IPv4, entrada local
aa:aa:aa:aa:aa:01 dev veth-victima master br0     <- MAC APRENDIDA del host A
bb:bb:bb:bb:bb:02 dev veth-atacante master br0    <- MAC APRENDIDA del host B
```
*Lectura:* las entradas con `master br0` y sin `permanent` son las **aprendidas
dinámicamente**: el bridge asoció cada MAC al puerto por el que llegó su tráfico.
Antes de enviar tráfico desde un host, su MAC no aparece; tras un `ping` sí. Esa
es la tabla finita que el MAC flooding intenta desbordar.

> Nota de entorno: `bridge` e `ip` no están instalados en el sandbox de trabajo,
> por eso la salida anterior es un ejemplo representativo para ejecutar en las VMs.

Observación esperada: al generar tráfico desde cada host, el bridge **aprende**
sus MAC y aparecen asociadas al puerto por el que llegaron. Esta tabla es la que
un atacante intenta **inundar** (MAC flooding) para forzar el reenvío por
difusión — ver la pregunta de discusión.

## 6. Pregunta de discusión

**¿Por qué la inundación de la tabla MAC es una debilidad de diseño y no un CVE?**
Porque un switch aprende direcciones MAC por diseño y su tabla (CAM) es finita.
Cuando se llena, el comportamiento *especificado* es hacer *fail-open*: reenviar
las tramas desconocidas por **todos** los puertos (como un hub), lo que permite
espiar el tráfico. No hay ningún bug de software que explotar: el atacante abusa
de un comportamiento previsto. Igual que el ARP spoofing, vive en catálogos de
debilidades/técnicas (**CWE-400** agotamiento de recursos; **MITRE ATT&CK
T1557** adversary-in-the-middle), no en un CVE de un producto concreto.

**¿Qué cambia con port security y MACsec?**
- **Port security** (switch): limita cuántas MAC puede aprender un puerto y qué
  hacer al excederse (descartar, alertar o apagar el puerto). Ataca la *causa* de
  la inundación: si un puerto solo admite N MAC, no se puede desbordar la CAM
  desde ahí. Es una contramedida de **configuración**, no un parche.
- **MACsec (IEEE 802.1AE)**: cifra y autentica cada trama Ethernet enlace a
  enlace. No evita que la CAM se inunde, pero aunque el switch reenvíe por
  difusión, el atacante **no puede leer** el contenido (confidencialidad) ni
  **inyectar** tramas válidas (integridad/autenticidad). Cambia el *impacto*: la
  inundación deja de ser un canal de espionaje útil.

En conjunto: port security reduce la **probabilidad**, MACsec reduce el
**impacto**. Ninguno es un "parche" porque no hay vulnerabilidad de software que
corregir; son controles que compensan una limitación inherente al diseño de la
conmutación Ethernet.
