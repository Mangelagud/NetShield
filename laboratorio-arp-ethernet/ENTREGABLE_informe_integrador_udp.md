# Informe técnico integrador — UDP, amplificación y suplantación de origen

Sesión 6 del taller "Vulnerabilidades en protocolos de red". Consolida ARP,
trama Ethernet y UDP. Todas las pruebas se hacen en entorno aislado / localhost.

## 1. UDP: por qué es terreno fértil para el abuso

UDP no tiene **handshake** ni estado de conexión: un servidor responde a
cualquier datagrama que llegue, sin verificar que el emisor sea quien dice ser.
Dos consecuencias directas:

- **Suplantación de origen (IP spoofing) trivial:** como no hay saludo de tres
  vías (a diferencia de TCP), un atacante puede poner en el campo *IP origen* la
  dirección de la víctima. El servicio responderá **a la víctima**, no al
  atacante. Esto es la base de los ataques de **reflexión**.
- **Amplificación:** si la respuesta es mucho mayor que la petición, el atacante
  multiplica el tráfico que cae sobre la víctima con poco ancho de banda propio.

### Observación del handshake ausente y del ICMP "puerto inalcanzable"

Con `udp_servidor.py` y `udp_cliente.py` (medición real en localhost):

```
### PING (respuesta corta) ###
[cliente] -> 127.0.0.1:9999  envia 4B 'PING'
[cliente] <- 4B   FACTOR AMPLIFICACION = 4/4 = x1.0

### LIST (respuesta grande) ###
[cliente] -> 127.0.0.1:9999  envia 4B 'LIST'
[cliente] <- 5412B   FACTOR AMPLIFICACION = 5412/4 = x1353.0

### puerto 9998 CERRADO -> ICMP ###
[cliente] -> 127.0.0.1:9998  envia 4B 'PING'
[cliente] ICMP 'puerto inalcanzable' (no hay servidor en ese puerto)
```

*Lectura:*
- No hubo establecimiento de conexión: el cliente envió y recibió sin saludo.
- Contra un puerto **sin servicio**, el SO destino devolvió un **ICMP port
  unreachable**; en el socket UDP "conectado" de Linux se observa como
  `ConnectionRefusedError`. Captúralo con `tcpdump -i lo -n icmp`.

## 2. Factor de amplificación del servicio de prueba

**Definición:** `factor = bytes_respuesta / bytes_solicitud` (BAF, Bandwidth
Amplification Factor).

Medido contra el servicio propio con `factor_amplificacion.py`:

| petición | req (B) | resp (B) | factor  |
|----------|---------|----------|---------|
| PING     | 4       | 4        | x1.0    |
| TIME     | 4       | ~25      | ~x6     |
| LIST     | 4       | 5412     | **x1353** |

La petición `LIST` imita el comportamiento del `monlist` de NTP: una solicitud
diminuta que provoca una respuesta enorme. Ese desequilibrio es el núcleo del
abuso.

## 3. Contraste con cifras públicas (NTP y memcached)

*Contenido reformulado por cumplimiento de licencias; cifras según las fuentes.*

- **NTP monlist — CVE-2013-5211.** La función `monlist` del demonio `ntpd`
  (puerto UDP 123) devuelve una lista de las últimas ~600 direcciones que se
  conectaron. Una petición de ~8 bytes puede generar respuestas amplificadas
  **cientos de veces** (referencias citan ~557× típico y hasta ~5500×). Explotada
  en ataques reales a finales de 2013.
  Fuentes: [CISA](https://www.cisa.gov/news-events/alerts/2014/01/13/ntp-amplification-attacks-using-cve-2013-5211),
  [Cisco](https://sec.cloudapps.cisco.com/security/center/resources/network_time_protocol_amplification_ddos.html).

- **memcached — CVE-2018-1000115 ("Memcrashed").** El soporte UDP de memcached
  (puerto 11211) permitía respuestas desproporcionadas con origen suplantado;
  se reportaron factores de **hasta ~51000×**. Originó el ataque récord de
  1.3–1.7 Tbps contra GitHub en 2018.
  Fuentes: [SUSE](https://www.suse.com/support/kb/doc/?id=000019137),
  [Red Hat](https://access.redhat.com/kb/3369081).

**Comparación con el servicio de prueba:**

| Servicio | Puerto | Factor | Observación |
|----------|--------|--------|-------------|
| Servicio propio (LIST) | 9999 | ~x1353 (medido) | reproduce el patrón a escala de laboratorio |
| NTP monlist | 123 | ~x557 (hasta ~5500) | CVE-2013-5211 |
| memcached | 11211 | ~x10000–51000 | CVE-2018-1000115 |
| DNS (ANY) | 53 | ~x28–54 | resolver abierto |

El servicio de prueba, pese a ser un juguete, ya alcanza un factor mayor que un
resolver DNS abierto: muestra lo fácil que es crear un amplificador por descuido.

## 4. Matriz CVE — capa, causa raíz (CWE) y control

| CVE | Protocolo / capa | Mecanismo | Causa raíz (CWE) | Control principal |
|-----|------------------|-----------|------------------|-------------------|
| CVE-2013-5211 | NTP / UDP (aplicación sobre L4) | `monlist` responde enorme a petición mínima | CWE-406 amplificación de red / CWE-400 agotamiento de recursos | deshabilitar `monlist`, actualizar ntpd, RRL, BCP 38 |
| CVE-2018-1000115 | memcached / UDP (L4) | respuesta desproporcionada vía UDP con origen suplantado | CWE-406 amplificación de red | deshabilitar UDP en memcached, bind a localhost, BCP 38 |
| CVE-2003-0001 (Etherleak) | Ethernet (L2) | relleno de trama no inicializado filtra memoria | CWE-200 exposición de información | driver que rellena con ceros / actualizar driver |
| CVE-2009-1385 | driver e1000 / Ethernet (L2) | trama de tamaño manipulado causa pánico | CWE-20 validación de entrada inadecuada | actualizar kernel/driver (e1000 >= 7.5.5) |

*(ARP spoofing y MAC flooding se incluyen como debilidades de diseño sin CVE:
CWE-290 spoofing de autenticación y CWE-400 agotamiento de recursos; controles:
DAI+DHCP snooping, entradas estáticas, port security, MACsec.)*

## 5. Controles contra amplificación y suplantación de origen

- **BCP 38 / RFC 2827 (filtrado de ingreso):** el operador de red descarta en su
  borde los paquetes cuya IP de **origen** no pertenece al rango que sale por esa
  interfaz. Ataca la raíz del problema: sin poder falsear el origen, no hay
  reflexión. Es el control más eficaz, pero depende de cada operador.
- **Limitación de tasa de respuestas (RRL):** el servicio limita cuántas
  respuestas idénticas emite por unidad de tiempo, reduciendo su utilidad como
  amplificador.
- **Desactivar UDP innecesario / cerrar servicios expuestos:** p. ej. deshabilitar
  el soporte UDP de memcached o `monlist` en NTP, y no exponer estos puertos a
  Internet.
- **Puertos de origen aleatorios (SADDNS / aleatorización):** dificulta que un
  atacante acierte el estado de una transacción UDP (p. ej. envenenamiento de
  caché DNS off-path). Complementa, no sustituye, al filtrado de origen.

## 6. Pregunta de discusión

**¿Dónde debe aplicarse el filtrado contra la suplantación de origen y por qué
su adopción es parcial?**

El filtrado de origen (BCP 38) debe aplicarse lo **más cerca posible del
emisor**: en el borde de la red de acceso del propio proveedor (ISP) o en el
router de salida de cada organización, donde todavía se sabe qué rango de IP es
legítimo para ese enlace. Cuanto más lejos del origen, más difícil distinguir una
IP falsa de una real.

Su adopción es **parcial** por un problema de incentivos, no técnico:
- Quien **despliega** el filtro (el ISP de origen) **no sufre** el ataque; la
  víctima está en otra red. El beneficio es para terceros, el coste y el riesgo
  de configuración son para quien filtra. Es un clásico problema de
  externalidad / "bien común".
- Implica coste operativo, posibilidad de bloquear tráfico legítimo con
  multihoming o rutas asimétricas, y hardware que lo soporte a escala.
- No hay obligación universal que lo imponga, solo recomendación (BCP).

**Implicación para la gestión de riesgos:** como ningún actor individual puede
eliminar la suplantación por su cuenta, la defensa debe ser **en capas** y asumir
que el spoofing seguirá existiendo: endurecer los propios servicios (no ser un
amplificador), limitar tasas, cerrar UDP innecesario y contratar mitigación DDoS,
en lugar de confiar en que toda la Internet filtre su origen.

## 7. Guion de presentación (10 min por equipo)

1. (1 min) UDP sin handshake: demo con `udp_cliente.py` + ICMP unreachable.
2. (2 min) Factor de amplificación del servicio propio (tabla de la sección 2).
3. (2 min) Contraste con NTP y memcached (sección 3) y por qué importan los CVE.
4. (2 min) Matriz CVE: capa / CWE / control (sección 4).
5. (2 min) Controles: BCP 38, RRL, cierre de UDP, aleatorización (sección 5).
6. (1 min) Pregunta de discusión: dónde filtrar y por qué la adopción es parcial.
