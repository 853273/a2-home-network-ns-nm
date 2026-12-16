# Práctica 2 — Tu Red Doméstica, Vista desde el Cable
## Informe de Network Management (NM)

- **Asignatura:** Network Management (NM)
- **Autor:** Diego Salbidea Presa
- **Fecha:** Diciembre de 2026
- **Ventana de captura:** 14-12-2026, 02:47:54 UTC – 12:36:30 UTC (03:47:54 – 13:36:30 CET, hora local de España)
- **Duración total:** 9 horas y 48 minutos (588 minutos)
- **Entorno Elastic:** `d12-elastic-153` (Fleet Server, integraciones `zeek 5.0.1` y `suricata 2.27.1`, *namespace* `home`, Kibana Alerting)

> **Declaración de privacidad y ética:** Se obtuvo consentimiento informado por escrito de todos los residentes de la vivienda antes de iniciar la captura, cubriendo el análisis local, la ingesta exclusiva en nuestra máquina de laboratorio `d12-elastic-153` a través de Guacamole y el uso de asistentes de IA para redactar consultas. En cumplimiento estricto de la Sección 13, este informe describe **dispositivos, no personas**: todos los nombres de host personales han sido anonimizados (`phone-1`, `laptop-1`, `pc-1`, etc.), los destinos de dispositivos personales se muestran únicamente como **categorías** (nunca listados de sitios visitados por una persona), no se adjuntan ficheros `pcap`, logs en bruto ni el archivo `home-logs.zip`, y todos los datos del hogar en `d12-elastic-153` (`/var/lib/a2-data`, `/root/home-logs.zip`, `logs-*-home`, `home-devices`, `home-traffic`) serán eliminados al finalizar la asignatura.

---

## 1. Resumen de la Captura (Partes 1–4)

### 1.1 Entorno y Configuración de la Captura
- **Equipo de captura:** Ordenador de sobremesa (torre por piezas con placa base ASUS, `ASUSTek Computer Inc.`, MAC `cc:28:aa:da:e6:f0`), arrancado con **Ubuntu 24.04 Live USB** mediante **Ventoy 1.1.18** (particionamiento GPT, *Secure Boot* activado tras registrar la clave MOK `ENROLL_THIS_KEY_IN_MOKMANAGER.cer`).
- **Conexión física a la red:** Conectado por **cable Ethernet (`enp3s0`) al puerto Ethernet del repetidor Wi-Fi TP-Link `RE505X`**, evitando emplear una interfaz inalámbrica en el nodo pasarela y garantizando estabilidad física durante casi 10 horas.
- **Red doméstica y router del ISP:** Subred IPv4 `192.168.1.0/24` (junto con prefijo IPv6 delegado `2a0c:5a81:820c:b000::/64`). El router principal es una pasarela residencial **ZTE** (`d8:e8:44:b3:f0:30`, IPv4 `192.168.1.1`, enlace local IPv6 `fe80::1`) suministrada por **Digi Spain**.
- **Configuración como pasarela (`a2-gateway.sh`):**
  - Se desactivó el servidor DHCP IPv4 del router; el equipo de captura fijó `192.168.1.145/24`, activó el reenvío IPv4 (`ip_forward=1`), deshabilitó redirecciones ICMP (`send_redirects=0`), configuró NAT *masquerade* en `nftables` y arrancó `dnsmasq` concediendo *leases* de 30 minutos (`192.168.1.153`–`192.168.1.242`) con `192.168.1.145` como puerta de enlace y servidor DNS.
  - Se ejecutaron en paralelo **Zeek** (`-C`, `mac-logging`, formato JSON), **Suricata 7.0.3** (reglas *Emerging Threats Open*, `-k none`), **tcpdump** (anillo de 20 × 1 GB) y el contador por minuto `rx_bytes` (`traffic.csv`), bajo `systemd-inhibit` para impedir la suspensión.

### 1.2 Calidad de la Captura y Resumen del Conjunto de Datos
La captura transcurrió sin interrupciones durante **9 h 48 min**, abarcando madrugada (`03:47–07:00 CET`), mañana y mediodía (`07:00–13:36 CET`).

| Métrica | Valor medido | Fuente |
|---|---|---|
| Paquetes capturados | **373.534** paquetes (un único archivo `home-00.pcap`, **269,2 MB**) | `tcpdump.out` |
| Paquetes descartados | **0** (`tcpdump`), **0 (0,00%)** (`Zeek`), **0 (0,00%)** (`Suricata`) | `*.out` |
| Pérdida TCP en Zeek | **0,0000%** en los 41 intervalos de 15 minutos | `zeek/capture_loss.log` |
| Total `rx_bytes` contado | **252,96 MB** en **588 minutos** (media `0,06 Mbps`, p95 `0,09 Mbps`, pico `4,27 Mbps`) | `traffic.csv` |
| Registros Zeek generados | `11.739` `conn`, `21.766` `dns`, `1.577` `ssl`, `386` `quic`, `208` `http`, `75` `dhcp`, `151` `files` | `zeek/*.log` |
| Registros Suricata (`eve.json`) | `22.452` líneas totales (**18.039** eventos no-`stats`, incluyendo **32** alertas) | `suricata/eve.json` |
| Dispositivos con *lease* DHCP | **7 MACs únicas** (`phone-1`, `laptop-1`, `extender-1`, `phone-2`, `pc-1`, `bulb-1`, `iot-tuya-1`) | `dnsmasq.log` |

### 1.3 Incidencias Operativas Detectadas
1. **Arranque Ventoy y migración de dispositivos:** En el primer arranque se registró la clave MOK para *Secure Boot*. Tras apagar el DHCP del router Digi, los equipos principales se reconectaron manualmente al Wi-Fi para forzar su migración inmediata al equipo de captura.
2. **Seis `DHCPDECLINE` consecutivos de `phone-1`:** Entre las `02:48:13` y las `02:49:33 UTC`, `phone-1` (`04:13:7a:c8:c0:59`) rechazó seis IPs consecutivas (`.231`–`.236`) antes de fijar `192.168.1.237` a las `02:49:47 UTC`. Esto generó una reutilización posterior de `.236` por `extender-1`, un detalle clave al construir el índice *lookup* en la Parte 8.
3. **IPv6 SLAAC + RDNSS activo en el router del ISP:** El router Digi continuó anunciando `2a0c:5a81:820c:b000::/64` y servidores DNS IPv6 por RDNSS (`2a0c:5a80:0:2::1`, `2a0c:5a84:0:2::1`, `fe80::1`). Los dispositivos de doble pila enviaron tráfico IPv6 directamente al router, y el propio tráfico IPv6 del equipo de captura (`13,01 MB`) apareció en `conn.log` al no estar excluido por el filtro BPF IPv4.
4. **Proxy MAC de Capa 2 en `extender-1` (`RE505X`):** El repetidor sustituye la dirección MAC origen de los clientes Wi-Fi conectados a través de él por su propia MAC (`e4:43:cf:fa:d7:6c`), un hallazgo determinante en el diseño del inventario y de las consultas de la Parte 8.
5. **Devolución ordenada de la red:** A las `12:36 UTC` se ejecutó `a2-gateway.sh stop`, se reactivó el servidor DHCP del router con su configuración original, se recuperaron los *leases* y se finalizó con `a2-gateway.sh finish` sin incidencias.

---

## 2. Mapa de Cobertura — Qué No Vio el Equipo de Captura (Parte 5)

Un punto de observación solo mide aquello que lo atraviesa. La Tabla 1 detalla los **12 dispositivos domésticos** observados (7 con *lease* DHCP del equipo de captura y 5 dispositivos domóticos detectados únicamente por tráfico L2/mDNS/difusión), además de los 2 nodos de infraestructura (`isp-router` y `capture-pc`).

### Tabla 1 — Mapa de Cobertura de la Red Doméstica

| Dispositivo (Anonimizado) | Conexión | Dirección(es) vista(s) | ¿A través del equipo de captura (IPv4)? | Por qué no / Desde cuándo (UTC / CET) |
|---|---|---|---|---|
| `phone-1` | Wi-Fi | `192.168.1.237` (rechazó `.231`–`.236`) | **Sí**, desde `02:48 UTC` (`03:48 CET`) | Reconectado al inicio; tráfico IPv6 y DNS IPv6 sortearon la pasarela |
| `laptop-1` | Wi-Fi | `192.168.1.174` (antigua `.149`) | **Sí**, desde `02:54 UTC` (`03:54 CET`) | Despertó de madrugada y se unió; activo `02:54–03:50 UTC` |
| `extender-1` (`RE505X`) | Wi-Fi | `192.168.1.236` (antigua `.143`) | **Sí**, desde `04:34 UTC` (`05:34 CET`) | Se unió al expirar su *lease* (`DHCPNAK` en `.143`); visible vía TDP antes |
| `phone-2` | Wi-Fi | `192.168.1.180` (antigua `.135`) | **Sí**, desde `06:00 UTC` (`07:00 CET`) | Se unió a las `06:00 UTC` al reconectar; activo `06:00–06:42 UTC` |
| `pc-1` | Wi-Fi | `192.168.1.188` (antigua `.146`) | **Sí**, desde `06:10 UTC` (`07:10 CET`) | Encendido por la mañana; activo `06:10–06:34 UTC` |
| `bulb-1` (`Tapo L530`) | Wi-Fi | `192.168.1.205` (antigua `.80`) | **Sí**, desde `07:39 UTC` (`08:39 CET`) | Encendida/reconectada por la mañana; activa `07:39–07:45 UTC` |
| `iot-tuya-1` (`wlan0`, bombilla) | Wi-Fi | `192.168.1.182` (antigua `.137`) | **Sí**, desde `10:52 UTC` (`11:52 CET`) | Mantuvo `.137` de noche (UDP `6667` visible); se unió al renovar *lease* |
| `tv-living-room` (TCL Smart TV) | Cable Ethernet | `192.168.1.128` | **No** (solo L2/mDNS + Cast local) | Mantuvo el *lease* previo del router durante toda la captura |
| `chromecast-bedroom` | Wi-Fi | `192.168.1.130` | **No** (solo L2/mDNS) | Mantuvo el *lease* previo del router durante toda la captura |
| `speaker-echo` (Amazon Echo) | Wi-Fi | `192.168.1.131` | **No** (L2/mDNS + DNS/TLS parcial) | Mantuvo el *lease* del router; usa IPv6 y DNS fijo `8.8.8.8` |
| `nest-hub` (Google Nest Hub) | Wi-Fi | `192.168.1.132` | **No** (solo L2/mDNS/difusiones UDP) | Mantuvo el *lease* previo del router durante toda la captura |
| `speaker-google-home` | Wi-Fi | `192.168.1.134` | **No** (solo L2/mDNS/difusiones UDP) | Mantuvo el *lease* previo del router durante toda la captura |

### Revisión de las Siete Brechas de Visibilidad (Impacto en Gestión y Capacidad)
1. **Dispositivos que nunca se unieron:** Cinco equipos domóticos (`.128`, `.130`, `.131`, `.132`, `.134`) mantuvieron el *lease* del router durante toda la captura; su tráfico externo (por ejemplo, la descarga de vídeo por parte de `tv-living-room`) no quedó contabilizado en `traffic.csv` ni en Zeek.
2. **Direcciones IP fijas manuales:** No existen dispositivos adicionales con IP estática configurada manualmente en la vivienda fuera de los 12 equipos identificados.
3. **Bypass por IPv6 (brecha crítica para el informe de capacidad):** El router Digi anunció IPv6 SLAAC (`2a0c:5a81:820c:b000::/64`) y RDNSS. Todo el tráfico IPv6 de dispositivos de doble pila (`phone-1`, `phone-2`, `pc-1`, `laptop-1`, `speaker-echo`) cursó directamente hacia `fe80::1`, **subestimando el consumo total real** en las métricas de capacidad de la Parte 7.
4. **Tráfico interno de la vivienda (LAN–LAN):** El tráfico unicast entre dos equipos de `192.168.1.0/24` no suele atravesar la pasarela (salvo las sesiones locales Google Cast desde `phone-1` hacia `.128`/`.134` y las difusiones mDNS/SSDP/TDP/Tuya).
5. **Otras redes:** El repetidor `RE505X` trabaja en Capa 2 (misma subred), pero el tráfico sobre datos móviles (4G/5G) queda fuera del alcance.
6. **Qué oculta el cifrado:** El contenido de sesiones TLS/QUIC/MQTTS está cifrado; `iot-tuya-1` omite el SNI en TLS y `phone-1` utiliza Apple iCloud Private Relay (`mask.icloud.com`).
7. **Horas no cubiertas:** La captura registró de **03:47 a 13:36 CET de un lunes** (madrugada y mañana), dejando fuera la **tarde y la franja nocturna de mayor demanda doméstica (13:36–03:47 CET)**, donde suele concentrarse el streaming 4K, las descargas y el ocio concurrente.

### Validación Experimental del Mapa de Cobertura
- **Test de velocidad en `phone-1` (`11:52 CET` durante la captura: `71 Mbps`; `13:38 CET` de vuelta en el router, mismo lugar: `62 Mbps`):** Entre las `10:52:05` y `10:52:25 UTC`, `phone-1` solo registró `8` microconexiones TLS IPv4 (`0,036 MB`) hacia nodos *fast.com* (`ipv6-c003-mad001-digies-isp.1.oca.nflxvideo.net`), y `traffic.csv` marcó únicamente `2,10 Mbps` en ese minuto. Esto demuestra que la transferencia real de `71 Mbps` cursó por **IPv6 directamente al router Digi** (Brecha 3).
- **Envío de vídeo por Google Cast desde `phone-1` a `tv-living-room` (~`11:53–12:02 CET`):** Se capturó el control local desde `phone-1` hacia `tv-living-room:8009`, pero no la descarga del vídeo en la TV, validando la Brecha 1.
- **Control por voz de una bombilla mediante `speaker-google-home` (`12:52 CET`):** No apareció tráfico de control hacia la nube en `11:52 UTC`, confirmando conjuntamente las Brechas 1 y 4.

---

## 3. Respuestas a las Preguntas del Enunciado (Preguntas 1–4)

### Pregunta 1 (Parte 2 — El Portátil como Router)
1. **Sin NAT, ¿qué mitad de una conversación entre un teléfono y un servidor web pasaría por el portátil y cuál no? ¿Por qué?**
   - Pasaría la **mitad saliente** (`teléfono → portátil → router → Internet`), porque el teléfono aprende por DHCP que su puerta de enlace es el portátil (`192.168.1.145`).
   - La **mitad de vuelta** (`Internet → router → teléfono`) **no** pasaría: como el router y el teléfono comparten la subred `192.168.1.0/24`, el router entregaría los paquetes de retorno directamente al teléfono por Capa 2 (ARP). El NAT *masquerade* reescribe la IP origen a `192.168.1.145` para forzar el retorno a través del equipo de captura.
2. **Un dispositivo con IP fija configurada manualmente (con el router como gateway), ¿pasa por el portátil? ¿Qué habría que cambiar?**
   - **No.** Al no usar DHCP mantiene `192.168.1.1` como *gateway* y DNS. Para observarlo habría que editar manualmente su puerta de enlace y DNS hacia `192.168.1.145` (o pasarlo temporalmente a DHCP) y revertirlo al terminar.
3. **Con DNS seguro (DoH), ¿qué ve el portátil de los nombres que busca un navegador y dónde más puede encontrarse el nombre del sitio?**
   - El portátil no ve las consultas DNS en puerto 53 porque viajan cifradas sobre HTTPS/QUIC (`443`) hacia el resolvedor DoH. No obstante, el nombre sigue visible en el **SNI de TLS/QUIC** (`ssl.log`/`quic.log`, salvo uso de ECH), en los campos **CN/SAN del certificado X.509** (en TLS 1.2), en la cabecera **`Host` HTTP** y en el ASN/DNS inverso de la IP destino.
4. **Si el ISP proporciona IPv6, ¿pasa ese tráfico por el portátil? ¿Cómo comprobar si la red tiene IPv6?**
   - **No.** Los clientes autoconfiguran su puerta de enlace IPv6 (y DNS mediante RDNSS) directamente a partir de los anuncios **ICMPv6 Router Advertisement (SLAAC)** del router, al margen del DHCP IPv4. Se comprueba ejecutando `ip -6 route show default` (si devuelve `default via fe80::...`, hay IPv6). En nuestra casa **sí hay IPv6 activo** (`2a0c:5a81:820c:b000::/64` anunciado por `fe80::1`).

### Pregunta 2 (Parte 3 — Captura)
1. **¿Qué se vería en Zeek si el filtro BPF no excluyese el tramo portátil↔Internet y por qué cada conexión aparecería duplicada?**
   - Al usar una única interfaz (`enp3s0`), cada paquete reenviado la cruza dos veces: primero en el tramo `dispositivo ↔ equipo de captura` (IP real del cliente) y luego, tras el NAT, en `equipo de captura ↔ router` (`192.168.1.145`). Sin el filtro, Zeek duplicaría todas las conexiones y sumaría el tráfico de toda la casa bajo la IP del equipo de captura junto con su propio tráfico.
2. **Tras una captura de 12 horas, ¿qué contiene el `pcap` y qué contienen los logs de Zeek? ¿Por qué conservar ambos?**
   - Los **logs de Zeek** guardan metadatos compactos (unos pocos MB) de **toda** la captura sin pérdida por rotación. El **búfer circular `pcap`** (`20 × 1 GB`) guarda todos los paquetes completos (cabeceras + carga útil) de toda la sesión si no llena 20 GB (en nuestro caso `269,2 MB`), o de los últimos 20 GB en redes muy cargadas. Conservar ambos permite realizar analítica rápida y agregaciones temporales sobre Zeek/Elastic mientras el `pcap` respalda auditorías a nivel de paquete.

### Pregunta 3 (Parte 4 — Devolver la Red)
1. **¿Por qué debe activarse el DHCP del router antes de ejecutar `finish`? ¿Qué ocurre a un teléfono con *lease* del portátil si se ejecuta `finish` justo tras `stop`?**
   - `stop` detiene la captura y deja de entregar nuevos *leases*, pero mantiene el reenvío y DNS activos mientras los clientes renuevan frente al router (≤ 30 min). Si se ejecuta `finish` inmediatamente (o antes de reactivar el DHCP del router), el equipo desactiva `ip_forward`, borra NAT y para `dnsmasq`, dejando al teléfono **sin salida a Internet ni DNS** hasta que expire su *lease* o reconecte el Wi-Fi (y si el DHCP del router sigue apagado, ni siquiera podrá obtener IP nueva).

### Pregunta 4 (Parte 5 — Mapa de Cobertura y Alternativas)
1. **¿Qué dispositivos, horas y tipos de tráfico faltan en tu mapa de cobertura y qué conclusiones limitan?**
   - Faltan el tráfico externo de los 5 equipos domóticos sin *lease* (`.128`, `.130`, `.131`, `.132`, `.134`), todo el tráfico IPv6 externo de los equipos de doble pila, el tramo horario de tarde y noche (`13:36–03:47 CET`) y el tráfico móvil/LAN unicast. Esto limita directamente la precisión absoluta del dimensionamiento de capacidad (Parte 7), que debe interpretarse como una **cota inferior del consumo matutino en IPv4**.
2. **En una casa, un switch del salón espeja el puerto hacia el router y los teléfonos usan el Wi-Fi propio del router. ¿Qué tráfico ve el portátil en el puerto espejo y cuál no?**
   - **Ve** el tráfico de los dispositivos conectados a ese switch hacia/desde el router, Internet o los teléfonos Wi-Fi del router. **No ve** el tráfico directo entre los teléfonos Wi-Fi del router e Internet, ni entre dos teléfonos del Wi-Fi del router, ni el tráfico local entre dos puertos del switch que no sube hacia el puerto troncal espejado.
3. **¿Por qué espejar el cable entre la ONT de fibra y el router doméstico sirve de poco para perfilar dispositivos?**
   - Porque en el lado WAN el router ya ha aplicado **NAT** (y encapsulación PPPoE/VLAN): todo el hogar aparece tras una única IP pública WAN y las direcciones MAC/IP locales desaparecen, haciendo imposible atribuir flujos a cada dispositivo.
4. **Frente al método de pasarela, ¿qué ve mejor el *port mirroring* y qué cambia en el hogar?**
   - **Ve mejor:** captura pasivamente **IPv6**, equipos con **IP estática** y dispositivos que **no renuevan DHCP**, sin introducir cuello de botella ni punto único de fallo. **Qué cambia en el hogar:** nada en la configuración lógica (no se toca el DHCP del router, no cambian IPs ni *gateways*, no hay cortes).

---

## 4. El Hogar en Elastic e Informe de Capacidad (Parte 7)

### 4.1 Empaquetado, Ingesta y Conservación de Datos en `d12-elastic-153`
1. **Empaquetado sin paquetes (`pcap`):** Desde la carpeta de análisis en Windows se generó `home-logs.zip` (**3,59 MB**, excluyendo `pcap`) mediante `tar -a -c -f home-logs.zip --exclude=pcap a2-data`, subiéndose únicamente a `/root` en `d12-elastic-153` a través de Guacamole y descomprimiéndose en `/var/lib/a2-data`.
2. **Integraciones Fleet (`home-zeek` y `home-suricata`):** Se añadieron ambas integraciones (`zeek 5.0.1` y `suricata 2.27.1`) a la política `fleet-server-policy` con el *namespace* **`home`**, manteniendo el tráfico doméstico completamente aislado de los *data streams* del laboratorio.
3. **Verificación de conteos y desvinculación de la política ILM `lab-7d`:** Una vez completada la ingesta, se contrastaron los conteos de `FROM logs-*-home | STATS docs = COUNT(*) BY data_stream.dataset | SORT docs DESC` frente a las líneas reales en disco (`wc -l`) y se retiró inmediatamente la política ILM de 7 días (`POST /.ds-logs-*-home-*/_ilm/remove` → `"has_failures":false`; verificación posterior con `_ilm/explain` → **`0` índices gestionados**), garantizando la conservación de los datos históricos mientras dure la asignatura.

| Data Stream / Índice (`namespace: home`) | Líneas en disco (`a2-data`) | Documentos en Elastic | Verificación |
|---|---:|---:|---|
| `logs-zeek.dns-home` (`zeek.dns`) | `21.766` | **21.766** | Coincidencia exacta 1:1 |
| `logs-suricata.eve-home` (`suricata.eve`) | `22.452` (`18.039` no-`stats`) | **18.039** | Correcto: los `4.413` eventos `stats` no se indexan |
| `logs-zeek.connection-home` (`zeek.connection`) | `11.739` | **11.739** | Coincidencia exacta 1:1 con `wc -l conn.log` |
| `logs-zeek.ssl-home` (`zeek.ssl`) | `1.577` | **1.577** | Coincidencia exacta 1:1 |
| `logs-zeek.http-home` (`zeek.http`) | `208` | **208** | Coincidencia exacta 1:1 |
| `logs-zeek.files-home` (`zeek.files`) | `151` | **151** | Coincidencia exacta 1:1 |
| `logs-zeek.dhcp-home` (`zeek.dhcp`) | `75` | **75** | Coincidencia exacta 1:1 |
| `home-traffic` (carga `_bulk` de `traffic.csv`) | `588` (sin cabecera) | **588** | `errors: false`, 1 documento por minuto |

![Figura 1 — Estado de agentes en Kibana Fleet (s853273-d12-elastic-153 en Fleet Server policy rev. 6, Healthy) tras desplegar las integraciones home-zeek y home-suricata](figures/fig1_fleet_agents.png)

### 4.2 Medición de Capacidad: Contador (`home-traffic`) frente a Zeek
Se creó el índice `home-traffic` (`@timestamp`, `bytes`, `capture`) y se cargaron mediante `_bulk` los **588 documentos** de `traffic.csv` (`2026-12-14T02:48:54Z` – `2026-12-14T12:35:57Z`, sumando **252,96 MB** totales). A continuación se comparó la capacidad medida por el contador frente a la estimada mediante ES|QL sobre `logs-zeek.connection-home` (donde la integración oficial `zeek 5.0.1` mapea `orig_ip_bytes` y `resp_ip_bytes` a `source.bytes` y `destination.bytes`, sumando **257,78 MB** en 590 minutos con actividad).

![Figura 2 — Capacidad medida por minuto y curva de percentiles desde home-traffic](figures/fig5_nm_capacity_timeline.png)

#### Resumen Comparativo de Capacidad en ES|QL (Mbit/s)

| Fuente de medición (consulta) | Minutos | Media (Mbps) | p95 (Mbps) | Pico (Mbps) | Volumen total |
|---|---:|---:|---:|---:|---:|
| **Contador interfaz (`home-traffic`, 7.2 — fiable)** | **588** | **0,06** | **0,09** | **4,27** | **252,96 MB** |
| **Zeek (`logs-zeek.connection-home`, 7.6)** | **590** | **0,06** | **0,09** | **4,91** | **257,78 MB** |
| **Zeek IPv4→Internet: Descarga (`7.8`, `destination.bytes`)** | **72** *(activos)* | `0,373` | `2,943` | **4,74** | **201,56 MB (93,9%)** |
| **Zeek IPv4→Internet: Subida (`7.8`, `source.bytes`)** | **72** *(activos)* | `0,024` | `0,118` | **0,36** | **13,03 MB (6,1%)** |

*(Nota: en la consulta `7.8`, al filtrar únicamente conexiones IPv4 desde `192.168.1.0/24` hacia Internet, solo `72` de los `588` minutos presentan actividad externa, por lo que la media y el p95 de esas dos filas se calculan sobre minutos activos hacia Internet, mientras que `7.2` y `7.6` cubren todo el periodo de captura.)*

#### Top 5 Minutos de Mayor Carga (`home-traffic`, Consulta `7.4`)

| # | Timestamp UTC (CET) | Captura | Tasa (`home-traffic`) | Causa identificada en los logs |
|---:|---|---|---:|---|
| 1 | `2026-12-14T06:11:55Z` (`07:11 CET`) | `capture-20261214-0247` | **4,27 Mbps** (`32,01 MB`) | `pc-1`: descarga de actualizaciones Windows/Lenovo y Defender |
| 2 | `2026-12-14T06:17:55Z` (`07:17 CET`) | `capture-20261214-0247` | **3,29 Mbps** (`24,69 MB`) | `pc-1`: descargas educativas y sincronización de aplicaciones |
| 3 | `2026-12-14T06:16:55Z` (`07:16 CET`) | `capture-20261214-0247` | **3,07 Mbps** (`23,00 MB`) | `pc-1`: actualizaciones de SO y plataforma universitaria |
| 4 | `2026-12-14T06:30:55Z` (`07:30 CET`) | `capture-20261214-0247` | **2,59 Mbps** (`19,42 MB`) | `pc-1`: tráfico de servicios GPU/juegos y nube de fabricante |
| 5 | `2026-12-14T11:18:56Z` (`12:18 CET`) | `capture-20261214-0247` | **2,48 Mbps** (`18,57 MB`) | `phone-1`: sesión de streaming de vídeo |

#### Distribución Horaria (`home-traffic`, Consulta `7.5`)

| Hora UTC | Hora CET | Volumen (MB) | Interpretación operativa |
|---|---|---:|---|
| `02:00Z` *(12 min)* | `03:00` | `13,2` | Despertar nocturno de `laptop-1` (actualización antivirus) |
| `03:00Z` | `04:00` | `3,9` | Segundo despertar breve de `laptop-1` + tráfico de fondo |
| `04:00Z` | `05:00` | `1,9` | Reposo nocturno (difusiones IoT y *keepalives* de `extender-1`) |
| `05:00Z` | `06:00` | `2,0` | Reposo nocturno |
| **`06:00Z` (Hora punta)** | **`07:00`** | **`141,4`** | **Pico matutino (`55,9%` del total):** `pc-1`, `phone-1` y `phone-2` |
| `07:00Z` | `08:00` | `1,9` | Reposo matutino (encendido breve de `bulb-1`) |
| `08:00Z` | `09:00` | `2,1` | Reposo matutino |
| `09:00Z` | `10:00` | `1,9` | Reposo matutino |
| `10:00Z` | `11:00` | `28,0` | Uso de `phone-1` (streaming, Cast local y test de velocidad) |
| `11:00Z` | `12:00` | `54,2` | Segunda franja más activa: sesiones largas de streaming en `phone-1` |
| `12:00Z` *(36 min)* | `13:00` | `2,6` | Cierre de captura y devolución ordenada de la red |

![Figura 3 — Comparación contador vs Zeek en sesiones largas (11:17–11:23 UTC) y asimetría descarga/subida](figures/fig6_nm_counter_vs_zeek.png)

### 4.3 Informe de Capacidad: Adecuación del Plan Contratado y Pruebas de Velocidad

- **Plan contratado frente al uso medido:** La vivienda tiene contratada una línea de fibra óptica simétrica con **Digi Spain de `1 Gbps` (`1.000 Mbps` de bajada y `1.000 Mbps` de subida)**. Frente a esa capacidad nominal, el consumo IPv4 medido durante las 9 h 48 min fue extraordinariamente reducido:
  - **Media (`home-traffic`):** `0,06 Mbps` → **`0,006%`** del enlace contratado.
  - **Percentil 95 (`p95`):** `0,09 Mbps` → **`0,009%`** del enlace contratado (menos de una centésima parte del 1%).
  - **Pico absoluto (`home-traffic`):** `4,27 Mbps` (`06:11:55Z` / `07:11 CET`) → **`0,43%`** de los `1.000 Mbps` contratados.
  - **Hora punta y asimetría (`7.5` y `7.8`):** La hora más activa fue **`06:00–06:59 UTC` (`07:00–07:59 CET`)** con **`141,4 MB`** (`0,314 Mbps` de media horaria). Separando sentidos con Zeek (`IPv4 → Internet`, `72` minutos activos), la **descarga** acumuló **`201,56 MB` (`93,9%`, pico `4,74 Mbps` = `0,47%` de bajada)** frente a **`13,03 MB` de subida (`6,1%`, pico `0,36 Mbps` = `0,036%` de subida)**.
- **¿Es adecuado el plan? Recomendación y grado de confianza tras un solo día:**
  - **Diagnóstico:** Con los datos medidos (`p95 = 0,09 Mbps`, `pico = 4,27 Mbps` frente a `1.000 Mbps` simétricos), el plan de **1 Gbps es muy superior a la necesidad real observada** (sobredimensionado en más de dos órdenes de magnitud respecto al tráfico sostenido). Incluso los propios tests de velocidad por Wi-Fi en `phone-1` (`62–71 Mbps`) muestran que, para los dispositivos inalámbricos detrás del repetidor `RE505X`, el cuello de botella práctico está en la red Wi-Fi doméstica (`6,2%–7,1%` de la fibra), no en el enlace con el ISP.
  - **Recomendación:** No existe ninguna necesidad de mantener `1 Gbps` por tráfico cotidiano sostenido; **bajar al escalón básico de fibra simétrica de Digi (`300/300 Mbps` o `500/500 Mbps`)** cubriría con holgura tanto el uso normal como descargas puntuales o varios flujos 4K simultáneos, reduciendo el coste mensual. La única justificación técnica para conservar `1 Gbps` sería realizar con frecuencia descargas masivas por cable Ethernet (p. ej., juegos de decenas de GB o copias de seguridad en la nube a máxima velocidad) o si la diferencia de precio en la oferta actual resultase despreciable.
  - **Nivel de confianza (bajo-moderado tras una sola captura parcial):** No conviene tomar una decisión definitiva basándose únicamente en estas 9,8 horas por **tres razones técnicas demostradas en el mapa de cobertura**: **(1)** falta la franja de **tarde y noche (`13:36–03:47 CET`)**, cuando coincide el streaming en la Smart TV, videoconferencias o descargas pesadas; **(2)** **el tráfico IPv6 sorteó la pasarela**, de modo que parte del tráfico real de Google, YouTube, iCloud y del propio test de velocidad no figura en `home-traffic`; y **(3)** los **5 equipos domóticos** (en especial `tv-living-room`, conectada por Ethernet) conservaron el *lease* del router. Para dimensionar con alta confianza sería necesario capturar al menos **7 días completos** (incluyendo fin de semana) mediante *port mirroring* (que incluye IPv6 y todos los dispositivos).
- **Qué dicen las dos pruebas de velocidad sobre el equipo como pasarela:**
  - Durante la captura (`11:52 CET`, con `phone-1` usando `192.168.1.145` como pasarela IPv4): **`71 Mbps`** en *fast.com* (`7,1%` del enlace de `1 Gbps`).
  - Después de devolver la red al router (`13:38 CET`, mismo punto de la casa): **`62 Mbps`** (`6,2%` del enlace de `1 Gbps`).
  - A primera vista, obtener `71 Mbps` durante la captura frente a `62 Mbps` después indica que **la experiencia del usuario no sufrió cuello de botella** (diferencia dentro de la variabilidad habitual del Wi-Fi a través del repetidor `RE505X`, que además limita un cliente móvil muy por debajo de `1 Gbps`). Sin embargo, la inspección cruzada de `home-traffic` (`2,10 Mbps` en ese minuto) y `ssl.log` (`0,036 MB` IPv4 hacia `ipv6-c003-mad001-digies-isp.1.oca.nflxvideo.net`) revela un hallazgo fundamental: **el test de velocidad se ejecutó por IPv6 directamente hacia el router Digi**, evitando pasar por el equipo de captura. Por tanto, estos dos tests confirman que la red mantuvo intacta su velocidad Wi-Fi/IPv6 y validan la brecha de IPv6, aunque **no estresaron el plano de reenvío IPv4+NAT del equipo de captura** (cuya capacidad sobrada por cable Ethernet Gigabit frente a un pico de `4,27 Mbps` no limitó en absoluto el `p95` medido).

### 4.4 Respuestas a la Pregunta 6 (Parte 7 — Capacidad)
1. **El contador solo suma los bytes que el portátil *recibe* (`rx_bytes`). ¿Por qué representa el tráfico total del hogar en ambos sentidos y no la mitad?**
   - Porque el equipo de captura actúa como pasarela en una **única interfaz (`enp3s0`)**. Cada byte de **subida** del hogar entra a la interfaz procedente del dispositivo (`dispositivo → enp3s0`, sumando en `rx_bytes` antes de reenviarse al router), y cada byte de **bajada** entra a la interfaz procedente del router (`router → enp3s0`, sumando también en `rx_bytes` antes de reenviarse al dispositivo). Por tanto, cada flujo doméstico en ambos sentidos entra exactamente una vez por `rx_bytes` (si sumáramos `rx_bytes + tx_bytes` estaríamos duplicando todo el tráfico).
2. **El p95 y el pico del contador y los estimados desde Zeek difieren. ¿En cuál confías para el informe de capacidad y por qué difieren?**
   - **Confío en el contador de interfaz (`home-traffic`)** para el dimensionamiento de capacidad. Aunque en nuestra captura la media (`0,06 Mbps`) y el `p95` (`0,09 Mbps`) coinciden al redondear a dos decimales, **el pico de Zeek (`4,91 Mbps`) supera ampliamente el pico real del contador (`4,27 Mbps`)** y se desplaza a otra hora (`11:18 UTC` en lugar de `06:11 UTC`). Las tres causas son:
     1. **Timestamp de inicio en conexiones largas (causa principal):** Zeek solo escribe el registro en `conn.log` cuando la conexión termina, pero lo fecha con su **instante de inicio (`ts`)**. En nuestra captura (Figura 3 izquierda), entre las `11:18:29` y las `11:18:54 UTC`, `phone-1` abrió 8 sesiones TLS/QUIC de streaming que duraron entre `124` y `275 s` (`2–4,5 min`). Zeek acumuló todos sus `36,80 MB` (bytes IP) en el único minuto `11:18:00Z` creando un **pico artificial de `4,91 Mbps`**, mientras que `home-traffic` repartió fielmente esa carga real entre `11:18` (`2,48 Mbps`) y `11:22` (`1,59 Mbps`).
     2. **Nivel de contabilidad de bytes:** `rx_bytes` mide tramas completas recibidas en la interfaz de red en tiempo real (incluyendo ARP y cabeceras Ethernet), mientras que Elastic Zeek (`source.bytes + destination.bytes`) suma `orig_ip_bytes + resp_ip_bytes` por conexión cerrada (sumando `257,78 MB` frente a los `252,96 MB` de `home-traffic`, donde también se incluye el tráfico bidireccional IPv6 del propio `capture-pc` visto por Zeek).
     3. **Minutos inactivos y alineación de ventana:** `home-traffic` registra exactamente una muestra cada 60 s (`588` documentos), mientras que `BUCKET(@timestamp, 1 minute)` sobre Zeek crea `590` cubos alineados al segundo `:00` solo en los minutos en que arranca alguna conexión.
3. **El plan de Internet se comercializa por separado en descarga y subida, pero el contador suma ambos sentidos. ¿Cómo separar descarga y subida con los datos de Zeek?**
   - Filtrando en `logs-zeek.connection-home` las conexiones originadas dentro de la LAN doméstica (`CIDR_MATCH(source.ip, "192.168.1.0/24")`) hacia destinos externos (`NOT CIDR_MATCH(destination.ip, "192.168.1.0/24", "224.0.0.0/4", "255.255.255.255/32")`). En esas conexiones salientes, **`source.bytes`** representa la **subida** (del hogar hacia Internet) y **`destination.bytes`** la **descarga** (de Internet hacia el hogar). En nuestra captura (consulta `7.8` de `nm-queries.esql`, `72` minutos activos), el reparto IPv4→Internet fue **`201,56 MB` de descarga (`93,9%`, pico `4,74 Mbps`)** frente a **`13,03 MB` de subida (`6,1%`, pico `0,36 Mbps`)**.
4. **Durante la captura todo el tráfico pasó por tu equipo. ¿Pudo el propio equipo limitar el tráfico reduciendo el p95 medido? Usa los dos tests de velocidad.**
   - **No.** En primer lugar, el equipo de captura era una torre de sobremesa conectada por **cable Ethernet Gigabit (`enp3s0`)**, con una capacidad de reenvío cientos de veces superior al pico medido (`4,27 Mbps`) y al `p95` (`0,09 Mbps`), y `0` paquetes descartados en `tcpdump`, Zeek y Suricata. En segundo lugar, las dos pruebas de velocidad en `phone-1` dieron **`71 Mbps` durante la captura** frente a **`62 Mbps` de vuelta al router**, demostrando ausencia de degradación perceptible (aunque, como verificamos en la Sección 4.3, el test cursó por IPv6 directamente al router Digi, lo que refuerza que la limitación de nuestro `p95` no fue un cuello de botella del equipo sino el *bypass* de tráfico IPv6 y la franja horaria matutina).
5. **¿Por qué dimensionar un enlace usando el p95 y no la media ni el pico? En una captura de 12 horas, ¿cuántos minutos quedan por encima del p95?**
   - La **media** (`0,06 Mbps`) suaviza en exceso la actividad real porque una red doméstica permanece ociosa la mayor parte del tiempo (subdimensiona el enlace). El **pico** (`4,27 Mbps`) sobredimensiona por un único minuto excepcional o una descarga puntual que el usuario tolera que tarde unos segundos más. El **p95** descarta el 5% de minutos más extremos pero garantiza capacidad suficiente para el 95% del tiempo operativo habitual.
   - En una captura de **12 horas** (`720 minutos`), el 5% corresponde a **`720 × 0,05 = 36 minutos`** por encima del p95. *(En nuestra captura de 588 minutos, exactamente `30 minutos` —el 5,1%— superaron `0,090 Mbps`.)*

---

## 5. Inventario de Dispositivos y Dos Alertas en Kibana (Parte 8)

### 5.1 Construcción del Inventario como Índice *Lookup* (`home-devices`)
A partir de los registros `DHCPACK` de `/var/lib/a2-data/dnsmasq.log` y de todos los pares `(source.mac, source.ip)` observados en `logs-zeek.connection-home`, se identificaron exactamente **14 direcciones MAC únicas**: **7 dispositivos con *lease* DHCP**, **5 dispositivos domóticos sin *lease*** (visibles en tráfico local L2/mDNS/difusiones) y **2 nodos de infraestructura** (`isp-router` y `capture-pc`).

Se creó el índice `home-devices` con `"index.mode": "lookup"` y campos `source.ip` (`ip`), `device.mac`, `device.name` y `device.type` (`keyword`). Siguiendo las reglas del enunciado:
- **Una línea por dirección IP única** (`21` filas en el inventario completo): `extender-1` tiene 2 filas (`.236` y `.143`), `iot-tuya-1` tiene 2 filas (`.182` y `.137`) y `phone-1` tiene 6 filas (`.237` definitiva más `.231`–`.235` de sus rechazos `DHCPDECLINE`).
- **Prevención de colisión en `source.ip`:** Aunque `phone-1` rechazó brevemente `.236` (1 conexión), dicha dirección fue asignada después a `extender-1` durante 8 horas (`2.075` conexiones). Por tanto, `192.168.1.236` se asigna **únicamente** a `extender-1` para garantizar que la clave `source.ip` sea única y no provoque duplicación (*fan-out*) en el `LOOKUP JOIN ON source.ip`.
- **Anonimización estricta (Regla 13):** Ningún `device.name` contiene nombres propios.

| `device.name` | `device.type` | `device.mac` | Dirección(es) `source.ip` en `home-devices` | Carga inicial / Final |
|---|---|---|---|---|
| `isp-router` | `router` | `d8:e8:44:b3:f0:30` | `192.168.1.1` | Inicial + Final |
| `capture-pc` | `pc` | `cc:28:aa:da:e6:f0` | `192.168.1.145` | Inicial + Final |
| `pc-1` | `pc` | `54:8d:5a:15:0b:3a` | `192.168.1.188` | Inicial + Final |
| `phone-1` | `phone` | `04:13:7a:c8:c0:59` | `192.168.1.237`, `.231`–`.235` | Inicial + Final |
| `laptop-1` | `laptop` | `0c:0f:d8:df:88:c7` | `192.168.1.174` | Inicial + Final |
| `phone-2` | `phone` | `5e:b1:a0:de:9a:e8` | `192.168.1.180` | Inicial + Final |
| `extender-1` | `network` | `e4:43:cf:fa:d7:6c` | `192.168.1.236`, `192.168.1.143` | Inicial + Final |
| `iot-tuya-1` | `iot` | `70:89:76:b0:73:49` | `192.168.1.182`, `192.168.1.137` | Inicial + Final |
| `bulb-1` | `iot` | `d8:44:89:5c:80:bd` | `192.168.1.205` | Inicial + Final |
| `tv-living-room` | `tv` | `48:87:b8:a0:6e:51` | `192.168.1.128` | Añadido tras Alerta 1 |
| `chromecast-bedroom` | `media` | `3a:75:6a:63:70:c7` | `192.168.1.130` | Añadido tras Alerta 1 |
| `speaker-echo` | `iot` | `0c:dc:91:86:7c:bf` | `192.168.1.131` | Añadido tras Alerta 1 |
| `nest-hub` | `iot` | `dc:e5:5b:73:e1:4a` | `192.168.1.132` | Añadido tras Alerta 1 |
| `speaker-google-home` | `iot` | `00:f6:20:f6:47:64` | `192.168.1.134` | Añadido tras Alerta 1 |

### 5.2 ¿Quién Usa la Red? (Consultas Enriquecidas con `LOOKUP JOIN`)
Al enriquecer `logs-zeek.connection-home` mediante `LOOKUP JOIN home-devices ON source.ip` en Elastic (`nm-queries.esql`, consultas `8.2` y `8.3`), el consumo de toda la vivienda queda atribuido de forma directa por dispositivo y por tipo:

#### Tráfico por Dispositivo (`8.2`)

| `device.name` | `device.type` | Conexiones | Volumen en Elastic (MB) | Franja principal (CET) | Uso principal (categorías / nube IoT) |
|---|---|---:|---:|---|---|
| `pc-1` | `pc` | `535` | **114,59** | `07:10–07:34` | Actualizaciones SO/seguridad (54%), educación (31%), productividad/nube (9%), GPU/juegos (6%) |
| `phone-1` | `phone` | `982` | **91,74** | `07:00`, `11:00–13:00` | Streaming vídeo/audio (71%), educación (11%), redes sociales (9%), Cast local (6%), Apple/iCloud (2%) |
| `null` *(sin IPv4 en inventario)* | `null` | `3.858` | **18,47** | Todo el periodo | IPv6 global de `capture-pc` (`14,85 MB`) + enlace local `fe80::` / `0.0.0.0` / `::` (desglose en Preg. 7.3) |
| `laptop-1` | `laptop` | `34` | **11,85** | `03:54` y `04:50` | Despertar nocturno Windows Modern Standby: actualización antivirus (99%), cliente de juegos y SO |
| `phone-2` | `phone` | `110` | **7,50** | `07:00–07:42` | Redes sociales y mensajería (65%), web/apps (24%), servicios Apple/iCloud (7%) |
| `extender-1` | `network` | `2.530` | **5,74** | Continuo (24 h) | *Keepalives* ICMP a pasarela, difusión TP-Link TDP (`UDP 20002`) y renovaciones DHCP |
| `tv-living-room` | `tv` | `534` | **4,69** | Continuo (24 h) | Difusiones locales UDP `6537`, mDNS `_googlecast` / `_androidtvremote2` |
| `speaker-google-home` | `iot` | `1.341` | **0,97** | Continuo (24 h) | Sondeo LAN domótico cada `60 s` (`UDP 9478`/`9999`) y mDNS |
| `nest-hub` | `iot` | `1.156` | **0,82** | Continuo (24 h) | Sondeo LAN domótico cada `60 s` y servicios *Thread Border Router* |
| `chromecast-bedroom` | `media` | `502` | **0,69** | Continuo (24 h) | Descubrimiento mDNS `_googlecast` y Spotify Connect (`UDP 57621`) |
| `iot-tuya-1` | `iot` | `20` | **0,59** | Continuo + `11:52` | Difusión Tuya (`UDP 6667`) y nube `m3-eu.lifeaiot.com` / `a3-eu.lifeaiot.com` (sin SNI) |
| `speaker-echo` | `iot` | `114` | **0,09** | Continuo | Nube Amazon Alexa (`avs-alexa-14-na.amazon.com`, `api.amazon.com`), mDNS y DNS `8.8.8.8` |
| `bulb-1` | `iot` | `8` | **0,02** | `08:39–08:45` | Nube TP-Link (`*.iot.i.tplinknbu.com`) y `pool.ntp.org` |
| `isp-router` / `capture-pc` | `router` / `pc` | `1` / `14` | **0,00** / **0,00** | Continuo | Infraestructura (tráfico IPv4 del equipo de captura excluido por filtro BPF) |

#### Tráfico Agregado por Tipo de Dispositivo (`8.3`)

| `device.type` | `pc` | `phone` | `null` | `laptop` | `network` | `tv` | `iot` | `media` | `router` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Volumen (MB)** | **114,59** | **99,25** | `18,47` | **11,85** | `5,74` | `4,69` | `2,50` | `0,69` | `0,00` |
| **Conexiones** | `549` | `1.092` | `3.858` | `34` | `2.530` | `534` | `2.639` | `502` | `1` |

Los equipos de usuario (`pc` `114,59 MB`, `phone` `99,25 MB` y `laptop` `11,85 MB` = `225,69 MB`) concentran el **`94,3%` del volumen atribuido a dispositivos inventariados** con solo el **`21,3%` de sus conexiones** (`1.675` de `7.881`). En cambio, la infraestructura y domótica (`iot`, `network`, `tv`, `media` = `13,62 MB`) generan el **`78,7%` de las conexiones** (`6.205`) con tráfico mínimo de control y descubrimiento (Figura 4).

![Figura 4 — Visualización ES|QL en Kibana del tráfico por device.type y dispositivo anonimizado (14-12-2026)](figures/fig2_device_traffic_esql.png)

#### Top 20 de Nombres de Servidor TLS (`logs-zeek.ssl-home` + `LOOKUP JOIN`, Consulta `8.5`)
Respetando estrictamente la Regla 13 (los destinos de dispositivos personales se muestran por categoría/servicio de fabricante y nunca como listado de sitios web visitados por una persona):

| Puesto(s) | `device.name` | Categoría / Servidor técnico (`zeek.ssl.server.name`) | Conexiones (`n`) |
|---|---|---|---:|
| 1 | `phone-1` | `null` *(TLS sin SNI — sesiones locales Google Cast hacia TV y altavoces en `8009`/`32226`)* | **451** |
| 2, 3, 4, 8, 9 | `null` *(IPv6 `capture-pc`)* | Servicios web y telemetría del navegador Firefox/Google en la sesión Ubuntu Live (`5` dominios) | **299** (`132`+`61`+`58`+`26`+`22`) |
| 5, 11 | `pc-1` (`40`) / `phone-1` (`21`) | Plataforma educativa universitaria | **61** |
| 6, 7, 10, 14–17, 20 | `pc-1` | Telemetría, actualizaciones y servicios de fabricantes de SO/software/GPU (Microsoft Windows & Delivery Optimization, Adobe, NVIDIA) (`8` dominios) | **158** (`32`+`28`+`22`+`19`+`18`+`17`+`12`+`10`) |
| 12, 19 | `phone-1` | Servicios de localización y Wi-Fi de Apple (`gs-loc.apple.com`, `wps.apple.com`) | **31** (`21`+`10`) |
| 13 | `phone-1` | CDN de streaming de vídeo / red social | **20** |
| 18 | `iot-tuya-1` | `null` *(TLS 1.2 sin extensión SNI hacia su nube domótica `a3-eu.lifeaiot.com`)* | **10** |

![Figura 5 — Uso por dispositivo mediante LOOKUP JOIN por IP frente a la distorsión al unir por MAC](figures/fig7_nm_inventory_traffic.png)

### 5.3 Diseño y Calibración de las Dos Reglas de Alerta en Kibana
Se crearon dos reglas de tipo **Elasticsearch query (ES|QL)** en *Stack Management → Rules*, evaluadas cada **1 minuto** sobre una ventana de **30 días** (campo `@timestamp`) y conectadas al índice `lab-alerts` con acciones en *On status changes* (`fired` y `recovered`), como muestra la Figura 6 (capturada durante la fase de validación activa antes de su desactivación final):

1. **`home-unknown-device` (severidad `high`):** Detecta cualquier dirección `source.mac` presente en `logs-zeek.connection-home` cuya unión `LOOKUP JOIN home-devices ON device.mac` devuelva `device.name IS NULL`, listando todas las MACs no inventariadas en `message`.
2. **`home-night-traffic` (severidad `warning`):** Detecta cualquier dispositivo que supere **`10 MB`** durante la franja nocturna **`00:00–05:59 UTC` (`01:00–06:59 CET`)**. Como refleja la Figura 7, en nuestro hogar todos los equipos inventariados en reposo permanecen por debajo de `5,13 MB` (`extender-1` `5,13 MB`, `tv-living-room` `3,26 MB`, resto de IoT `< 0,6 MB`), por lo que el umbral de `10 MB` separa limpiamente el ruido de fondo nocturno del despertar automático de **`laptop-1` (`11,85 MB`, redondeado a `11,9 MB` en ES|QL)**. *(Nota técnica: en la plantilla Mustache de la acción `fired` se corrigió la falta de una llave de apertura presente en el enunciado: `{{#context.hits}}{{_source.device.name}}: {{_source.mb}} MB; {{/context.hits}}`.)*

![Figura 6 — Reglas home-night-traffic y home-unknown-device configuradas y ejecutándose correctamente en Kibana (Stack Management → Rules, antes de su desactivación final)](figures/fig3_kibana_rules.png)

![Figura 7 — Calibración de la regla home-night-traffic con los datos reales en Elastic](figures/fig8_nm_night_threshold.png)

### 5.4 Ciclo de Vida Completo: Disparo (`fired`), Remediación y Recuperación (`recovered`)
Para demostrar el ciclo completo de detección, investigación y resolución en un NOC sobre datos reales, el inventario se cargó inicialmente con las `16` filas obtenidas de `dnsmasq.log` (`7` equipos DHCP + `isp-router` + `capture-pc`), dejando fuera los `5` equipos domóticos sin *lease*. La consulta `FROM lab-alerts | WHERE rule.name LIKE "home-*" | KEEP @timestamp, event.action, rule.name, alert.value, message | SORT @timestamp` registró exactamente las **4 transiciones completas**:

| `@timestamp` (UTC) | `event.action` | `rule.name` | `alert.value` | `message` (salida real de `lab-alerts`) |
|---|---|---|---:|---|
| `2026-12-16T17:26:42.110Z` | **`fired`** | `home-unknown-device` | `5.0` | `dc:e5:5b:73:e1:4a 48:87:b8:a0:6e:51 00:f6:20:f6:47:64 3a:75:6a:63:70:c7 0c:dc:91:86:7c:bf` |
| `2026-12-16T17:32:11.360Z` | **`fired`** | `home-night-traffic` | `2.0` | `: 10.5 MB; laptop-1: 11.9 MB;` |
| `2026-12-16T17:34:31.283Z` | **`recovered`** | `home-unknown-device` | `0.0` | `All MAC addresses are now inventoried in home-devices` |
| `2026-12-16T17:37:11.139Z` | **`recovered`** | `home-night-traffic` | `0.0` | `No device exceeds the night traffic threshold` |

![Figura 8 — Ciclo de vida completo (fired → recovered) de home-unknown-device y home-night-traffic consultado con ES|QL en Kibana Discover sobre lab-alerts](figures/fig4_lab_alerts_lifecycle.png)

**Análisis operativo de las transiciones:**
1. **`home-unknown-device` (`fired` a las `17:26:42Z` → `recovered` a las `17:34:31Z`):** La regla detectó con precisión las **5 MACs domóticas sin *lease*** (`nest-hub`, `tv-living-room`, `speaker-google-home`, `chromecast-bedroom`, `speaker-echo`). Tras identificarlas y recargar `home-devices` con las `21` filas completas (`14` MACs), la alerta recuperó automáticamente en el siguiente ciclo de evaluación.
2. **`home-night-traffic` (`fired` a las `17:32:11Z` → `recovered` a las `17:37:11Z`):** A las `17:32:11Z` —cuando todavía estaba cargado el inventario inicial incompleto— la regla disparó con `alert.value = 2.0`: además de **`laptop-1: 11.9 MB`** (su actualización antivirus nocturna), el grupo `device.name = null` (cadena vacía antes de `: 10.5 MB;` en Mustache) superó los `10 MB` porque en ese instante sumaba tanto el tráfico IPv6 nocturno (`6,45 MB`) como las difusiones nocturnas de los 5 equipos domóticos aún sin inventariar (`3,26 + 0,31 + 0,26 + 0,24 + 0,01 = 4,08 MB`; total **`10,53 MB`**). Al completar el inventario (bajando `null` a `6,45 MB`, por debajo de `10 MB`) y ajustar el umbral de la regla a **`15 MB`** tras validar que los `11,9 MB` de `laptop-1` correspondían a mantenimiento legítimo de antivirus, `home-night-traffic` pasó limpiamente a **`recovered`** a las `17:37:11Z`.
3. **Limpieza:** Verificadas las 4 entradas en `lab-alerts`, **ambas reglas se desactivaron en Kibana** para no consumir recursos cada minuto.

### 5.5 Respuestas a la Pregunta 7 (Parte 8 — Inventario y Alertas)

#### 7.1 El inventario tiene una fila por dirección IP, pero la regla 1 une por MAC. ¿Por qué no unir también el tráfico por MAC? ¿Qué ocurre a un dispositivo con dos filas al hacerlo?
Ejecutar `LOOKUP JOIN home-devices ON device.mac` sobre el tráfico (consulta `8.6` en `d12-elastic-153`, Figura 5 derecha) produce **tres efectos combinados** que invalidan los totales por dispositivo:

| `device.name` | Filas en `home-devices` | JOIN por `source.ip` (`8.2`) | JOIN por `device.mac` (`8.6`) | Causa exacta de la diferencia |
|---|---:|---:|---:|---|
| `extender-1` | `2` (`.236`, `.143`) | `5,74 MB` (`2.530` con.) | **`235,24 MB`** (`6.314` con.) | Proxy MAC (`117,62 MB` ajenos) **× 2 filas** (*fan-out*) |
| `phone-1` | `6` (`.237`, `.231`–`.235`) | `91,74 MB` (`982` con.) | **`183,30 MB`** (`4.674` con.) | Tráfico con MAC propia (`30,55 MB`) **× 6 filas** (*fan-out*) |
| `pc-1` | `1` (`.188`) | `114,59 MB` (`535` con.) | **`69,42 MB`** (`299` con.) | Pierde `45,17 MB` reescritos por el proxy MAC de `extender-1` |
| `capture-pc` | `1` (`.145`) | `0,00 MB` (`14` con.) | **`14,95 MB`** (`685` con.) | Absorbe su tráfico IPv6 global y *link-local* (`14,85 + 0,09 MB`) |
| `phone-2` | `1` (`.180`) | `7,50 MB` (`110` con.) | **`2,17 MB`** (`97` con.) | Pierde `5,33 MB` reescritos por el proxy MAC de `extender-1` |
| `tv-living-room` / IoT Google | `1` cada uno | `4,69` / `0,97` / `0,82` / `0,69 MB` | **`5,29`** / **`1,98`** / **`1,66`** / **`1,35 MB`** | Incorporan sus sesiones IPv6 *link-local* (`fe80::`) antes en `null` |
| `iot-tuya-1` | `2` (`.182`, `.137`) | `0,59 MB` (`20` con.) | **`1,17 MB`** (`36` con.) | **Duplica** tráfico y conexiones por tener 2 filas IP (*fan-out* ×2) |

En resumen: **(a)** cualquier dispositivo que saltó de IP DHCP y tiene *k* filas en el índice *lookup* **multiplica su tráfico por *k*** (*fan-out* cartesiano: `×2` en `iot-tuya-1` y `extender-1`, `×6` en `phone-1`); **(b)** el **proxy MAC de Capa 2 de `extender-1`** roba tráfico de `pc-1`, `phone-1`, `phone-2` y `bulb-1` y lo duplica hasta `235,24 MB`; y **(c)** aunque unir por MAC recupera el tráfico IPv6 *link-local*/global de equipos con una sola fila (`capture-pc`, `tv-living-room`, altavoces), el *fan-out* y el proxy MAC corrompen las métricas agregadas. En la Regla 1 (`home-unknown-device`) unir por MAC sí es seguro porque solo filtra **ausencia** (`WHERE device.name IS NULL`) y agrupa por `source.mac`.

#### 7.2 Muchos teléfonos usan una MAC aleatoria por red Wi-Fi y algunos la cambian periódicamente. ¿Qué implica esto para la regla 1 y para un inventario basado en MACs?
En nuestra propia casa **`phone-2`** (`5e:b1:a0:de:9a:e8`) y **`chromecast-bedroom`** (`3a:75:6a:63:70:c7`) ya emplean MACs administradas localmente (bit 2 del primer octeto activo). Si un teléfono rota su dirección Wi-Fi privada periódicamente (como hace iOS/Android en modo *rotación*), cada rotación dispara un **falso positivo en `home-unknown-device`**, genera fatiga de alertas y deja entradas huérfanas en un inventario basado solo en MAC. En un NOC real hay que combinar la MAC con otras señales (autenticación 802.1X/RADIUS, certificados de dispositivo, perfiles DHCP/mDNS o desactivar la rotación de MAC en la red doméstica de confianza).

#### 7.3 El tráfico por dispositivo muestra una fila con `device.name = null`. ¿Qué conexiones son esas? ¿Hay algún dispositivo olvidado?
El desglose exacto en Elastic (`nm-queries.esql` consulta `8.7`: **`18,47 MB`**, **`3.858` conexiones**) demuestra que **NO falta ningún dispositivo doméstico** en `home-devices`; el `100%` corresponde a direcciones no-IPv4-LAN de equipos ya inventariados o paquetes especiales:

| Dirección `source.ip` (en `device.name = null`) | `source.mac` (equipo conocido) | Conexiones | Volumen (MB) | Explicación |
|---|---|---:|---:|---|
| `2a0c:5a81:820c:b000:31e1:bdb2:bb07:6d47` | `cc:28:aa:da:e6:f0` (`capture-pc`) | `474` | **14,852** | **80,4% de `null`:** IPv6 global de Ubuntu/Firefox en el equipo de captura |
| `fe80::2f6:20ff:fef6:4764` | `00:f6:20:f6:47:64` (`speaker-google-home`) | `494` | `1,004` | IPv6 *link-local* (mDNS IPv6 / NDP) |
| `fe80::50ee:18b9:ea3c:3c4c` | `dc:e5:5b:73:e1:4a` (`nest-hub`) | `680` | `0,834` | IPv6 *link-local* (mDNS / Thread / NDP) |
| `fe80::3875:6aff:fe63:70c7` | `3a:75:6a:63:70:c7` (`chromecast-bedroom`) | `489` | `0,661` | IPv6 *link-local* (mDNS / NDP) |
| `fe80::7df2:5c6c:715b:f478` | `48:87:b8:a0:6e:51` (`tv-living-room`) | `455` | `0,602` | IPv6 *link-local* (mDNS / NDP) |
| `fe80::1` | `d8:e8:44:b3:f0:30` (`isp-router`) | `592` | `0,156` | Anuncios ICMPv6 *Router Advertisement* + NDP del router Digi |
| `2a0c:...7cbf` y `fe80::...7cbf` | `0c:dc:91:86:7c:bf` (`speaker-echo`) | `276` | `0,115` | Tráfico IPv6 global y *link-local* de Amazon Echo |
| Resto de `fe80::` / `2a0c::` de equipos conocidos | `capture-pc`, `pc-1`, `phone-1`, `phone-2`, `laptop-1` | `351` | `0,213` | Tráfico IPv6 *link-local* / temporal SLAAC |
| `0.0.0.0`, `169.254.x.x`, `::` y 3 IPs externas | Equipos conocidos / respuestas *mid-stream* | `47` | `0,037` | Arranque DHCP (`0.0.0.0`), APIPA (`169.254.124.231`), DAD (`::`) y respuestas tardías (`8.8.8.8`, `208.184.77.210`, `74.125.71.188`) |

#### 7.4 ¿Por qué una regla sobre estos datos necesita una ventana de 30 días, y qué cambiaría (ventana, frecuencia y recuperación) si la captura alimentase Elastic en tiempo real?
Porque los documentos indexados tienen marcas de tiempo históricas del día de la captura (`14-12-2026`), no de los últimos minutos; una ventana corta (p. ej., 5 minutos) devolvería siempre 0 resultados y la regla jamás evaluaría la captura. En un **NOC en tiempo real** cambiarían tres parámetros: **(a) Ventana temporal:** pasaría a **5–15 minutos** para `home-unknown-device` (detección rápida de intrusos) y a **1 hora o la franja nocturna en curso** para `home-night-traffic`; **(b) Frecuencia (*schedule*):** cada `1–5 min` para dispositivos desconocidos y cada `15–30 min` para tráfico nocturno acumulado (reduciendo carga en el clúster); **(c) Recuperación (*recovery*):** en modo *live*, `home-unknown-device` recuperaría bien al añadir la MAC al inventario o bien cuando el intruso deje de generar tráfico fuera de la ventana deslizante (lo que exige conservar el histórico en `lab-alerts` para no perder incidentes breves), y `home-night-traffic` recuperaría automáticamente al terminar la franja nocturna o al bajar la tasa de la ventana.

#### 7.5 ¿Cómo elegiste el horario y el umbral de la regla 2 a partir de tus datos? ¿Qué actividad normal del hogar la dispararía igualmente (falso positivo)?
- **Horario (`HOUR_OF_DAY < 6` UTC = `01:00–06:59 CET`):** Corresponde exactamente a la franja real de descanso de la vivienda (la actividad humana matutina empezó a las `07:00 CET` / `06:00 UTC` con `phone-2` y `pc-1`, y la captura comenzó a las `03:47 CET`).
- **Umbral (`> 10 MB`):** En esa franja nocturna (Figura 7), todos los dispositivos ociosos y domóticos inventariados permanecieron por debajo de `5,13 MB` (`extender-1` `5,13 MB`, `tv-living-room` `3,26 MB`, `iot-tuya-1` `0,56 MB`, altavoces Google `≤ 0,31 MB`), mientras que `laptop-1` alcanzó **`11,85 MB` (`11,9 MB`)**. Fijar `10 MB` evita el ruido de fondo continuo y detecta cualquier transferencia sustancial nocturna.
- **Falsos positivos en actividad normal del hogar:** Exactamente lo ocurrido con `laptop-1` —**actualizaciones automáticas nocturnas de SO/antivirus** (*Windows Update*, *McAfee*, parches de consolas/Steam, copias de seguridad automáticas de iCloud/Google Fotos al enchufar el móvil de noche) o un residente trasnochando viendo un episodio en streaming (que supera `10 MB` en menos de 15 segundos).

---

## 6. Registro de Uso de IA (Sección 14)

Para la parte de Gestión de Red se utilizó un asistente de IA como apoyo en la redacción de consultas ES|QL, la preparación de los scripts de carga del índice *lookup*, la depuración de las reglas de alerta en Kibana y la generación de gráficas. Todos los comandos fueron ejecutados y verificados personalmente en el entorno remoto (`d12-elastic-153` y Kibana), ajustando cada discrepancia frente a los ficheros reales de la captura:

| # | Fase / Tarea abordada | Limitación o error en el planteamiento inicial | Verificación humana y corrección aplicada |
| :--- | :--- | :--- | :--- |
| 1 | **Construcción del índice *lookup* `home-devices.csv`** | Al extraer todas las parejas `(ip, mac)` de `dnsmasq.log`, la IP `.236` aparecía duplicada (`phone-1` tras un `DHCPDECLINE` y `extender-1` durante 8 horas), lo que habría provocado duplicación (*fan-out*) en las 2.075 conexiones de `extender-1`. | Audité la unicidad de la clave `source.ip` antes de la carga `_bulk` en `d12-elastic-153` y asigné `192.168.1.236` exclusivamente a `extender-1`. |
| 2 | **Comparación de pico: `home-traffic` vs. Zeek en Elastic** | La estimación local inicial usaba `orig_bytes` (`4,58 Mbps`), pero al ejecutar la consulta 7.6 en Elastic el pico subió a `4,91 Mbps` en el minuto `11:18 UTC` frente a los `4,27 Mbps` reales (`06:11 UTC`). | Contrastando la salida real de `d12-elastic-153` con `conn.log`, confirmé que `zeek 5.0.1` mapea bytes IP (`orig_ip_bytes`/`resp_ip_bytes`) e imputa 8 sesiones largas de `phone-1` (`36,80 MB`) a su único minuto de inicio. |
| 3 | **Plantilla Mustache de la Regla 2 (`home-night-traffic`)** | La plantilla proporcionada en el enunciado contenía una errata sintáctica (`{#context.hits}` con una sola llave de apertura) que impedía renderizar el dispositivo y los MB en `lab-alerts`. | Al configurar y probar las reglas en Kibana corregí la sintaxis a `{{#context.hits}}...{{/context.hits}}`, verificando su renderizado real en el índice de alertas. |
| 4 | **Interpretación de las pruebas de velocidad (`71` vs. `62 Mbps`)** | Una lectura directa de ambos tests sugería que la pasarela IPv4 había cursado `71 Mbps` sin cuello de botella. | Al cruzar la hora exacta del test (`10:52 UTC`) en `home-traffic` (`2,10 Mbps`) y `ssl.log` (`0,036 MB` IPv4 hacia nodo `ipv6-...oca.nflxvideo.net`), comprobé que la transferencia cursó por IPv6 directamente al router Digi. |
| 5 | **Experimento Q7.1 (`LOOKUP JOIN ON device.mac`)** | La explicación preliminar solo contemplaba la duplicación en equipos con dos filas IP. | Al ejecutar la consulta 8.6 en Elastic medí los tres efectos simultáneos: *fan-out* (`phone-1` ×6 hasta `183,30 MB`, `iot-tuya-1` ×2), *proxy* MAC de `extender-1` (`5,74` → `235,24 MB`) y absorción de IPv6 (`capture-pc` `0` → `14,95 MB`). |
| 6 | **Diseño de prueba realista de alertas (`fired` → `recovered`)** | Cargar las 14 MACs desde el inicio habría impedido que `home-unknown-device` se disparase de forma natural. | Ejecuté la carga en dos fases en `d12-elastic-153`: primero los equipos DHCP (disparando la alerta sobre los 5 dispositivos domóticos reales sin *lease*) y después el inventario completo de 21 filas para validar la recuperación real. |
| 7 | **Diagnóstico de `alert.value = 2.0` en `home-night-traffic`** | La previsión inicial era `alert.value = 1.0` solo por `laptop-1` (`11,9 MB`), ya que el tráfico IPv6 nocturno en `null` era `6,45 MB` (`< 10 MB`). | Revisando la marca temporal exacta en Kibana (`17:32:11Z`, dos minutos antes de dar de alta los 5 equipos domóticos), comprobé que sus `4,08 MB` nocturnos se habían sumado temporalmente a `null` (`6,45 + 4,08 = 10,53 MB`), demostrando cómo un inventario incompleto afecta a las alertas basadas en `LOOKUP JOIN`. |
