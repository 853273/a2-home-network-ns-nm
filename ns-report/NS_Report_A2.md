# Práctica 2 — Tu Red Doméstica, Vista desde el Cable
## Informe de Network Security (NS)

- **Asignatura:** Network Security (NS)
- **Autor:** Diego Salbidea Presa
- **Fecha:** Diciembre de 2026
- **Ventana de captura:** 14-12-2026, 02:47:54 UTC – 12:36:30 UTC (03:47:54 – 13:36:30 CET, hora local de España)
- **Duración total:** 9 horas y 48 minutos (588 minutos)

> **Declaración de privacidad y ética:** Se obtuvo consentimiento informado por escrito de todos los residentes de la vivienda antes de iniciar la captura, cubriendo tanto el análisis local como el uso de asistentes de IA para redactar consultas. En cumplimiento estricto de las reglas de la práctica (Sección 13), este informe describe **dispositivos, no personas**: todos los nombres de host que contenían nombres propios han sido anonimizados (`phone-1`, `laptop-1`, etc.), se han eliminado identificadores locales únicos de mDNS, los destinos de los dispositivos personales se presentan únicamente por **categorías** (nunca listados de sitios visitados) y no se adjuntan capturas `pcap`, logs en bruto ni formularios de consentimiento.

---

## 1. Resumen de la Captura (Partes 1–4)

### 1.1 Entorno y Configuración de la Captura
- **Equipo de captura:** Ordenador de sobremesa (torre por piezas con placa base ASUS, `ASUSTek Computer Inc.`, MAC `cc:28:aa:da:e6:f0`), arrancado con **Ubuntu 24.04 Live USB** mediante **Ventoy 1.1.18** (particionamiento GPT, *Secure Boot* activado tras registrar la clave MOK de Ventoy).
- **Conexión física a la red:** Conectado mediante **cable Ethernet (`enp3s0`) al puerto Ethernet del repetidor Wi-Fi TP-Link `RE505X`**, evitando el uso de interfaz inalámbrica en el equipo de captura y asegurando estabilidad física durante las casi 10 horas de registro.
- **Red doméstica y router del ISP:** Subred IPv4 `192.168.1.0/24` (junto con prefijo IPv6 delegado `2a0c:5a81:820c:b000::/64`). El router principal es una pasarela residencial **ZTE** (`d8:e8:44:b3:f0:30`, IPv4 `192.168.1.1`, enlace local IPv6 `fe80::1`) suministrada por **Digi Spain**.
- **Configuración como pasarela (`a2-gateway.sh`):**
  - Se desactivó el servidor DHCP IPv4 del router; el equipo de captura fijó su dirección `192.168.1.145/24`, activó el reenvío IPv4 (`ip_forward=1`), deshabilitó redirecciones ICMP (`send_redirects=0`), aplicó NAT *masquerade* mediante `nftables` para tráfico externo y arrancó `dnsmasq` concediendo *leases* de 30 minutos (`192.168.1.153`–`192.168.1.242`) con `192.168.1.145` como puerta de enlace y servidor DNS.
  - Se ejecutaron en paralelo **Zeek** (`-C` para ignorar sumas de comprobación por *offloading*, `mac-logging`, salida JSON), **Suricata 7.0.3** (reglas *Emerging Threats Open*, `-k none`), **tcpdump** (búfer circular de 20 × 1 GB) y el contador por minuto `rx_bytes` (`traffic.csv`), protegidos contra suspensión mediante `systemd-inhibit`.

### 1.2 Calidad de la Captura y Resumen del Conjunto de Datos
La captura transcurrió de forma ininterrumpida durante **9 h 48 min**, abarcando tanto la madrugada (`03:47–07:00 CET`) como la mañana y el mediodía (`07:00–13:36 CET`).

| Métrica | Valor medido | Fuente |
|---|---|---|
| Paquetes capturados | **373.534** paquetes (un único archivo `home-00.pcap`, **269,2 MB**) | `tcpdump.out` |
| Paquetes descartados | **0** descartados (`tcpdump`), **0 (0,00%)** (`Zeek`), **0 (0,00%)** (`Suricata`) | `*.out` |
| Pérdida TCP en Zeek | **0,0000%** en los 41 intervalos de 15 minutos | `zeek/capture_loss.log` |
| Total `rx_bytes` contado | **252,96 MB** en 588 minutos (media `0,057 Mbps`, pico `4,268 Mbps`) | `traffic.csv` |
| Registros Zeek generados | `11.739` `conn`, `21.766` `dns`, `1.577` `ssl`, `386` `quic`, `208` `http`, `75` `dhcp`, `151` `files`, `1` `pe` | `zeek/*.log` |
| Alertas de Suricata | **32 alertas** repartidas en **10 firmas distintas** | `suricata/eve.json` |
| Dispositivos con *lease* DHCP | **7 MACs únicas** (`phone-1`, `laptop-1`, `extender-1`, `phone-2`, `pc-1`, `bulb-1`, `iot-tuya-1`) | `dnsmasq.log` |

### 1.3 Observaciones Operativas e Incidencias Detectadas
1. **Seis mensajes `DHCPDECLINE` consecutivos de `phone-1` al inicio:** Entre las `02:48:13` y las `02:49:33 UTC`, `phone-1` (`04:13:7a:c8:c0:59`) aceptó y rechazó seis direcciones IP consecutivas (`.231` a `.236`) antes de estabilizarse en `192.168.1.237` a las `02:49:47 UTC`. La inspección de `home-00.pcap` confirma que el teléfono ejecutó sondas ARP de detección de dirección duplicada tras cada `DHCPACK` hasta fijar `.237`.
2. **IPv6 SLAAC + RDNSS activo sorteando el equipo de captura:** Aunque el servidor DHCP IPv4 del router se desactivó, el router continuó emitiendo **301 anuncios de router ICMPv6 (*Router Advertisements*)** anunciando el prefijo `2a0c:5a81:820c:b000::/64` y **servidores DNS IPv6 mediante RDNSS** (`2a0c:5a80:0:2::1`, `2a0c:5a84:0:2::1`, `fe80::1`). Como resultado, los dispositivos de doble pila enviaron tráfico IPv6 y la mayoría de sus consultas DNS directamente al router (detallado en la Sección 5.2). Asimismo, dado que el filtro BPF de `a2-gateway.sh` solo excluye la IPv4 del equipo de captura (`192.168.1.145`), su propio tráfico IPv6 (`2a0c:5a81:820c:b000:31e1:bdb2:bb07:6d47`, `13,01 MB`) quedó registrado y se excluyó explícitamente de los totales domésticos.
3. **Reescritura de MAC en Capa 2 por el repetidor TP-Link `RE505X`:** El extensor Wi-Fi (`e4:43:cf:fa:d7:6c`) opera en modo puente inalámbrico 802.11 de 3 direcciones, sustituyendo la MAC origen de las tramas de los clientes conectados a través de él por su propia MAC. Esto provocó que `orig_l2_addr = e4:43:cf:fa:d7:6c` apareciese en el **40%** del tráfico de `pc-1`, el **73%** de `phone-1` y el **72%** de `phone-2` en `conn.log` — un matiz esencial al elegir entre agrupar tráfico por IP o por MAC.
4. **Devolución ordenada de la red:** A las `12:36 UTC` se ejecutó `a2-gateway.sh stop` (deteniendo la captura pero manteniendo enrutamiento y DNS), se reactivó el servidor DHCP del router con su configuración original, los dispositivos recuperaron sus *leases* del router y `a2-gateway.sh finish` devolvió el equipo de captura a modo cliente normal sin cortes prolongados.
5. **Arranque Ventoy y migración manual de clientes:** Durante el primer arranque desde el USB con Ventoy fue necesario registrar la clave MOK para *Secure Boot* (`ENROLL_THIS_KEY_IN_MOKMANAGER.cer`). Asimismo, tras desactivar el servidor DHCP del router Digi, fue necesario reconectar manualmente el Wi-Fi de los dispositivos principales para forzar la solicitud inmediata de *lease* frente al equipo de captura.

---

## 2. Mapa de Cobertura — Qué No Vio el Equipo de Captura (Parte 5)

Un punto de captura únicamente observa el tráfico que lo atraviesa. La Tabla 1 recoge los **12 dispositivos domésticos** detectados (7 que obtuvieron *lease* DHCP del equipo de captura y 5 dispositivos domóticos observados exclusivamente mediante tráfico local L2/mDNS/difusión con *leases* antiguos del router), excluyendo el equipo de captura (`192.168.1.145`, `cc:28:aa:da:e6:f0`) y el router del ISP (`192.168.1.1`, `d8:e8:44:b3:f0:30`).

### Tabla 1 — Mapa de Cobertura de la Red Doméstica

| Dispositivo (Anonimizado) | Conexión | Dirección(es) vista(s) | ¿A través del equipo de captura (IPv4)? | Por qué no / Desde cuándo (UTC / CET) |
|---|---|---|---|---|
| `phone-1` | Wi-Fi | `192.168.1.237` (rechazó `.231`–`.236`) | **Sí**, desde `02:48 UTC` (`03:48 CET`) | Reconectado al inicio; tráfico IPv6 y DNS IPv6 sortearon la pasarela |
| `laptop-1` | Wi-Fi | `192.168.1.174` (antigua `.149`) | **Sí**, desde `02:54 UTC` (`03:54 CET`) | Despertó de madrugada y se unió; activo solo `02:54–03:50 UTC` |
| `extender-1` (`RE505X`) | Wi-Fi | `192.168.1.236` (antigua `.143`) | **Sí**, desde `04:34 UTC` (`05:34 CET`) | Se unió al expirar su *lease* (`DHCPNAK` en `.143`); visible vía TDP antes |
| `phone-2` | Wi-Fi | `192.168.1.180` (antigua `.135`) | **Sí**, desde `06:00 UTC` (`07:00 CET`) | Se unió a las `06:00 UTC` al reconectar; activo `06:00–06:42 UTC` |
| `pc-1` | Wi-Fi | `192.168.1.188` (antigua `.146`) | **Sí**, desde `06:10 UTC` (`07:10 CET`) | Encendido por la mañana; activo `06:10–06:34 UTC` |
| `bulb-1` (`Tapo L530`) | Wi-Fi | `192.168.1.205` (antigua `.80`) | **Sí**, desde `07:39 UTC` (`08:39 CET`) | Encendida/reconectada por la mañana; activa `07:39–07:45 UTC` |
| `iot-tuya-1` (`wlan0`, bombilla) | Wi-Fi | `192.168.1.182` (antigua `.137`) | **Sí**, desde `10:52 UTC` (`11:52 CET`) | Mantuvo `.137` de noche (UDP 6667 visible); se unió al renovar *lease* |
| `tv-living-room` (TCL Smart TV) | Cable Ethernet | `192.168.1.128` | **No** (solo L2/mDNS + 1 flujo TLS) | Mantuvo el *lease* previo del router durante toda la captura |
| `chromecast-bedroom` | Wi-Fi | `192.168.1.130` | **No** (solo L2/mDNS) | Mantuvo el *lease* previo del router durante toda la captura |
| `speaker-echo` (Amazon Echo) | Wi-Fi | `192.168.1.131` | **No** (L2/mDNS + DNS/TLS parcial) | Mantuvo el *lease* del router; usa IPv6 y DNS fijo `8.8.8.8` |
| `nest-hub` (Google Nest Hub) | Wi-Fi | `192.168.1.132` | **No** (solo L2/mDNS/difusiones UDP) | Mantuvo el *lease* previo del router durante toda la captura |
| `speaker-google-home` | Wi-Fi | `192.168.1.134` | **No** (solo L2/mDNS/difusiones UDP) | Mantuvo el *lease* previo del router durante toda la captura |

### Revisión Explícita de las Siete Brechas de Visibilidad
1. **Dispositivos que nunca se unieron:** Cinco dispositivos domóticos (`.128`, `.130`, `.131`, `.132`, `.134`) conservaron sus *leases* del router durante toda la captura. Aunque sus difusiones de Capa 2 (mDNS, SSDP, descubrimiento Google Cast, UDP `6537`/`9478`/`9999`) fueron visibles en el dominio de difusión compartido, su tráfico hacia Internet salió directamente por `192.168.1.1`.
2. **Direcciones IP fijas manuales y otros dispositivos:** No existen otros dispositivos activos en la vivienda fuera de los 12 listados en la Tabla 1, ni dispositivos con dirección IP fija configurada manualmente apuntando al router.
3. **Bypass por IPv6 (brecha principal confirmada):** El paquete `#135` de `home-00.pcap` demuestra que el router del ISP anunció el prefijo `2a0c:5a81:820c:b000::/64` junto con servidores RDNSS (`2a0c:5a80:0:2::1`, `2a0c:5a84:0:2::1`, `fe80::1`). Todos los equipos de doble pila (`phone-1`, `phone-2`, `pc-1`, `laptop-1`, `speaker-echo`) obtuvieron direcciones IPv6 globales y enviaron sus conexiones IPv6 y consultas DNS IPv6 directamente a `fe80::1`. Por tanto, **los volúmenes medidos reflejan únicamente el tráfico IPv4**; el consumo real total en servicios compatibles con IPv6 (Google, YouTube, iCloud) fue superior.
4. **Tráfico interno de la vivienda (LAN a LAN):** El tráfico unicast entre dos dispositivos de `192.168.1.0/24` normalmente no atraviesa la pasarela. Sí se capturó el tráfico multicast/broadcast (mDNS, SSDP, TDP, Tuya UDP `6667`) y, de forma reseñable, las sesiones TLS locales de Google Cast desde `phone-1` hacia `.128:8009`, `.134:8009` y `.134:32226` sí cruzaron `enp3s0` (provocando alertas de flujo por duplicación de paquetes).
5. **Otras redes:** El TP-Link `RE505X` actúa como extensor de Capa 2 en la misma subred (no como un segundo router con NAT), de modo que el tráfico de sus clientes sí fue capturado (con reescritura de MAC). Cualquier tráfico cursado por datos móviles (4G/5G) o redes invitadas queda fuera de cobertura.
6. **Qué oculta el cifrado:** El contenido de las sesiones HTTPS/TLS (`1.577`), QUIC (`386`) y MQTTS (`8883`) está cifrado; únicamente son visibles los metadatos (IPs, puertos, bytes, tiempos y SNI/certificados en claro). Además, `iot-tuya-1` omite por completo el campo SNI en TLS y `phone-1` empleó Apple iCloud Private Relay (`mask.icloud.com`), ocultando los destinos tunelizados.
7. **Horas no cubiertas:** La captura cubrió de **03:47 a 13:36 CET de un lunes** (noche y mañana), quedando fuera la **tarde y la franja nocturna de mayor actividad (13:36–03:47 CET)**. Por ello no pueden extrapolarse hábitos de entretenimiento vespertino ni el consumo diario completo.

### Validación Experimental del Mapa de Cobertura con Eventos Reales
Tres acciones controladas realizadas durante la mañana confirman empíricamente los límites exactos de visibilidad del punto de captura:
- **Prueba de velocidad en `phone-1` (`11:52 CET` durante la captura: `71 Mbps`; `13:38 CET` ya devuelta la red al router, desde el mismo punto de la casa: `62 Mbps`):** Exactamente entre las **`10:52:05` y `10:52:25 UTC` (`11:52:05–11:52:25 CET`)**, `phone-1` registró únicamente `8` microconexiones TLS IPv4 (`0,036 MB` en total) hacia los nodos Open Connect de Digi Spain usados por *fast.com* (`ipv6-c003-mad001-digies-isp.1.oca.nflxvideo.net` y `ipv6-c004-bcn001-digies-isp.1.oca.nflxvideo.net`), mientras que `traffic.csv` no mostró ningún pico cercano a `71 Mbps` en ese minuto (`2,10 Mbps` de media). Esto demuestra de forma directa la **Brecha 3 (bypass IPv6)**: la transferencia masiva del test de velocidad cursó por **IPv6 directamente hacia el router Digi (`fe80::1`)**, sorteando por completo la pasarela IPv4 (lo que además explica que el resultado durante la captura, `71 Mbps`, no sufriera cuello de botella frente a los `62 Mbps` posteriores sobre el router, dentro de la variabilidad normal del Wi-Fi).
- **Envío de vídeo por Google Cast desde `phone-1` hacia `tv-living-room` (~`11:53–12:02 CET` / `10:53–11:02 UTC`):** En los logs queda perfectamente reflejado el inicio de la sesión desde `phone-1` (`10:56:21 UTC`, conexión QUIC/TLS a la plataforma de vídeo) seguido de `451` sesiones locales Google Cast TLS (`10:57:20–11:02:18 UTC`, `4,84 MB`) hacia `tv-living-room:8009` y `speaker-google-home:8009/32226` (causando las 14 alertas `SURICATA STREAM`). En cambio, la descarga real del flujo de vídeo por parte de `tv-living-room` **no aparece**, confirmando la Brecha 1: al conservar su *lease* del router (`192.168.1.1`), la TV descargó el vídeo directamente a través del router Digi sin pasar por la torre de captura.
- **Encendido y apagado de una bombilla mediante `speaker-google-home` (`12:52 CET` / `11:52 UTC`):** A esa hora exacta (`11:50–11:55 UTC`) no se registra ningún tráfico de control hacia la nube en `conn.log`, validando conjuntamente la Brecha 1 y la Brecha 4: `speaker-google-home` (`.134`) envió el comando de voz directamente por el router Digi (al mantener *lease* antiguo), y el control local hacia la bombilla dentro de la LAN (o mediante un dispositivo cuyo *lease* de 30 min ya había expirado, como `bulb-1` `.205`, mientras `iot-tuya-1` `.182` sí registró actividad MQTTS/HTTPS con su nube a las `10:52 UTC` / `11:52 CET` y a las `12:35 UTC` / `13:35 CET`) no atravesó la pasarela.

---

## 3. Respuestas a las Preguntas del Enunciado (Preguntas 1–5)

### Pregunta 1 (Parte 2 — El Portátil como Router)
1. **Sin NAT, ¿qué mitad de una conversación entre un teléfono y un servidor web pasaría por el portátil y cuál no? ¿Por qué?**
   - Pasaría la **mitad saliente** (`teléfono → portátil → router → Internet`), porque el teléfono aprende mediante DHCP que su puerta de enlace predeterminada es el portátil (`192.168.1.145`).
   - La **mitad de vuelta** (`Internet → router → teléfono`) **no** pasaría por el portátil: al estar el teléfono y el router en la misma subred de Capa 2 (`192.168.1.0/24`), el router entregaría las respuestas directamente al teléfono mediante ARP. Al activar NAT (*masquerade*), el portátil reescribe la IP origen a `192.168.1.145`, obligando al router a devolver todas las respuestas al portátil para que Zeek y Suricata observen ambos sentidos.
2. **Un dispositivo con IP fija configurada manualmente (con el router como gateway), ¿pasa por el portátil? ¿Qué habría que cambiar?**
   - **No.** Al no solicitar configuración por DHCP, conserva `192.168.1.1` como puerta de enlace y servidor DNS. Para capturarlo habría que cambiar manualmente en su configuración de red tanto el *gateway* como el servidor DNS a `192.168.1.145` (o pasarlo temporalmente a DHCP) y revertirlo al finalizar.
3. **Con DNS seguro (DoH), ¿qué ve el portátil de los nombres que busca un navegador y dónde más puede encontrarse el nombre del sitio?**
   - Con DoH, las resoluciones viajan cifradas sobre HTTPS (TCP/443 o QUIC/UDP 443) hacia el resolvedor DoH (p. ej., `dns.google`, `cloudflare-dns.com`), por lo que el portátil **no ve consultas DNS en puerto 53**.
   - Sin embargo, el nombre del sitio sigue pudiendo observarse en: **(a)** el campo **TLS SNI** en claro (`ssl.log`) o **QUIC Initial SNI** (`quic.log`) al conectar con el servidor destino (salvo que se utilice *Encrypted Client Hello / ECH*), **(b)** los campos **CN / SAN del certificado X.509** (`x509.log`, visibles en TLS 1.2; cifrados en TLS 1.3), **(c)** la cabecera **`Host` en HTTP** sin cifrar (`http.log`) y **(d)** la resolución inversa / ASN de la IP destino.
4. **Si el ISP proporciona IPv6, ¿pasa ese tráfico por el portátil? ¿Cómo comprobar si la red tiene IPv6?**
   - **No.** Los clientes IPv6 autoconfiguran su puerta de enlace predeterminada (y habitualmente los servidores DNS mediante RDNSS) directamente a partir de los anuncios **ICMPv6 Router Advertisement (SLAAC)** del router, al margen del DHCP IPv4.
   - Se comprueba con `ip -6 route show default` (si devuelve `default via fe80::...`, hay IPv6 activo). En nuestra vivienda **hay IPv6 activo**: el paquete `#135` de `home-00.pcap` confirma que el router ZTE (`fe80::1`) anuncia `2a0c:5a81:820c:b000::/64` y tres servidores DNS IPv6 por RDNSS.

### Pregunta 2 (Parte 3 — Captura)
1. **¿Qué se vería en Zeek si el filtro BPF no excluyese el tramo portátil↔Internet y por qué cada conexión aparecería duplicada?**
   - Al emplear el portátil una **única interfaz (`enp3s0`)**, cada paquete reenviado la cruza **dos veces**: primero entre el dispositivo y el portátil (IP real del equipo, p. ej. `192.168.1.188 ↔ servidor`) y después, tras el NAT *masquerade*, entre el portátil y el router (`192.168.1.145 ↔ servidor`). Sin ese filtro, Zeek registraría **cada conexión por duplicado**, doblando el volumen y mezclando el tráfico de toda la casa bajo la única IP del portátil junto con su propio tráfico.
2. **Tras una captura de 12 horas, ¿qué contiene el `pcap` y qué contienen los logs de Zeek? ¿Por qué conservar ambos?**
   - Los **logs de Zeek** almacenan metadatos estructurados y compactos (pocos MB) de **toda** la captura: conexiones, consultas DNS, handshakes TLS/QUIC, peticiones HTTP, hashes de ficheros y *leases* DHCP.
   - El **búfer circular `pcap`** (`20 × 1 GB`) guarda **todos los paquetes completos** (cabeceras y carga útil) de toda la sesión (como en nuestro caso, `269,2 MB` en un único archivo) o de los **últimos 20 GB** en redes muy cargadas donde se sobrescriben los ficheros más antiguos.
   - Conservar **ambos** es complementario: Zeek permite consultas SQL rápidas sobre horas enteras sin perder histórico si el anillo `pcap` rota, mientras que el `pcap` permite verificar detalles a nivel de paquete (cabeceras HTTP completas, flags TCP, cambios de MAC en Capa 2, opciones RDNSS en ICMPv6, extracción de ficheros en NetworkMiner/Wireshark) ausentes en los resúmenes.

### Pregunta 3 (Parte 4 — Devolver la Red)
1. **¿Por qué debe activarse el DHCP del router antes de ejecutar `finish`? ¿Qué ocurre a un teléfono con *lease* del portátil si se ejecuta `finish` justo tras `stop`?**
   - Mientras un dispositivo conserva el *lease* del portátil, su puerta de enlace y DNS siguen siendo `192.168.1.145`. `stop` deja de entregar nuevos *leases* pero mantiene el reenvío y DNS activos para que los equipos vuelvan al router de forma transparente al renovar (en ≤30 min).
   - Si se ejecuta `finish` inmediatamente después de `stop` (o con el DHCP del router todavía apagado), el portátil desactiva `ip_forward`, borra las reglas NAT y detiene `dnsmasq`. El teléfono **pierde instantáneamente la salida a Internet y la resolución DNS** hasta que expire su *lease* o el usuario reconecte el Wi-Fi; y si el DHCP del router aún no estuviera encendido, ni siquiera podría obtener dirección IP al reconectar.

### Pregunta 4 (Parte 5 — Mapa de Cobertura y Alternativas)
1. **¿Qué dispositivos, horas y tipos de tráfico faltan en tu mapa de cobertura y qué conclusiones limitan?**
   - Faltan: **(a)** el tráfico hacia Internet de los 5 dispositivos domóticos que no renovaron *lease* (`.128`, `.130`, `.131`, `.132`, `.134`), **(b)** todo el tráfico de Internet IPv6 y las consultas DNS por RDNSS de equipos de doble pila, **(c)** la franja de tarde y noche (`13:36–03:47 CET`) y **(d)** tráfico unicast LAN-LAN o por red móvil.
   - Conclusiones limitadas: no podemos afirmar el volumen total diario en doble pila, no podemos perfilar las nubes externas contactadas por la Smart TV/Chromecast/altavoces Google y no podemos extrapolar el comportamiento matutino a la franja nocturna de ocio.
2. **En una casa, un switch del salón espeja el puerto hacia el router y los teléfonos usan el Wi-Fi propio del router. ¿Qué tráfico ve el portátil en el puerto espejo y cuál no?**
   - **Ve** todo el tráfico que cruza ese switch hacia/desde el router o Internet (equipos cableados al switch o conectados a un punto de acceso colgado del switch, así como sus comunicaciones con equipos Wi-Fi del router).
   - **No ve** el tráfico entre los teléfonos conectados al Wi-Fi del router e Internet, ni el tráfico directo entre dos teléfonos en el Wi-Fi del router, ni el tráfico local entre dos puertos del switch del salón que nunca sale hacia el enlace troncal espejado.
3. **¿Por qué espejar el cable entre la ONT de fibra y el router doméstico sirve de poco para perfilar dispositivos?**
   - Porque en la interfaz WAN hacia la ONT el router ya ha aplicado **NAT (masquerade)** (y encapsulación WAN/PPPoE/VLAN). Todos los equipos del hogar aparecen ocultos tras la **única dirección IP pública WAN** y sus MACs locales y nombres DHCP desaparecen, impidiendo atribuir los flujos a dispositivos individuales.
4. **Frente al método de pasarela, ¿qué ve mejor el *port mirroring* y qué cambia en el hogar?**
   - **Ve mejor:** captura de forma pasiva tráfico **IPv6**, equipos con **IP estática** y dispositivos que **nunca renuevan DHCP**, sin el cuello de botella de una interfaz única ni riesgo de dejar sin Internet a la vivienda si el portátil se apaga.
   - **Qué cambia en el hogar:** **nada** a nivel lógico/L3 — no hay que desactivar DHCP, no cambian IPs ni puertas de enlace, no hay microcortes ni espera de recuperación (solo requiere conectar el cable al puerto espejo del switch).

### Pregunta 5 (Parte 6 — DuckDB y Suricata)
1. **Cuando un dispositivo aparece con dos direcciones (como `a2-client-linux` en el ejemplo, o `phone-1`, `iot-tuya-1` y `extender-1` en nuestra captura), ¿qué ocurrió y cómo afecta a "tráfico por dispositivo" si se agrupa por IP?**
   - El equipo recibió una **IP distinta** a lo largo de la captura: al migrar del *lease* del router al del portátil (`iot-tuya-1`: `.137 → .182`; `extender-1`: `.143 → .236`), por reintentos `DHCPDECLINE` (`phone-1`: `.231–.236 → .237`) o tras expirar un *lease*.
   - Agrupar únicamente por IP divide el tráfico de un mismo dispositivo en varias filas, subestimando su consumo. *(En nuestra captura descubrimos además el problema inverso: agrupar ciegamente por `orig_l2_addr` tampoco funciona porque el repetidor `RE505X` reescribe las MACs de los clientes con `e4:43:cf:fa:d7:6c`.)*
2. **¿Qué son `0.0.0.0` y `fe80::...` con ~0 MB en la consulta de tráfico por dispositivo?**
   - `0.0.0.0` es la **dirección IPv4 sin especificar** empleada durante el arranque DHCP (`DHCPDISCOVER` / `DHCPREQUEST` hacia `255.255.255.255:67`) antes de recibir una IP (11 conexiones, `0,020 MB`).
   - `fe80::...` son **direcciones IPv6 de enlace local** (`fe80::/10`), autoconfiguradas en toda interfaz IPv6 para protocolos locales no enrutables como *Neighbor Discovery* (ICMPv6 NDP/RA), mDNS (`ff02::fb:5353`) y DHCPv6.
3. **La mayoría de alertas de Suricata en una captura doméstica son `SURICATA Applayer Wrong direction first Data` o alertas `SURICATA STREAM`. ¿Significan un ataque? ¿Qué indican sobre el punto de captura?**
   - **No indican un ataque.** Reflejan **artefactos del punto de captura y del seguimiento de flujos TCP**: conexiones ya abiertas al iniciar la captura (*mid-stream*), *checksum offloading*, retransmisiones Wi-Fi o —como comprobamos directamente en nuestra captura— **paquetes duplicados en tráfico LAN-LAN reenviado sin NAT** (`phone-1 → .128:8009` y `.134:8009/32226` cruzando `enp3s0` dos veces con idéntica cuádrupla IP/puerto, disparando 14 alertas `SURICATA STREAM Packet with invalid timestamp`). Indican que el analista debe entender la topología del punto de observación antes de interpretar alertas de motor de flujo como intrusiones.

---

## 4. Inventario y Perfiles de Dispositivos (Parte 6 — Nivel Minimum)

### 4.1 Inventario Completo de Dispositivos
Los 12 dispositivos domésticos observados (más los 2 nodos de infraestructura excluidos de los totales) se cruzaron entre `dnsmasq.log`, DuckDB (`home-queries.sql` consultas `A1`, `B1`, `B5`), registros OUI del IEEE, logs de Zeek (`http.log`, `software.log`, `ssl.log`, `dns.log`) y NetworkMiner (`home-00.pcap`).

| ID Anonimizado | Dirección MAC | Fabricante (OUI IEEE) | IPv4 vista(s) | ¿Entró por DHCP? | Tráfico total (IPv4) | Identificación y Evidencia Clave |
|---|---|---|---|---|---|---|
| **`pc-1`** | `54:8d:5a:15:0b:3a` | Intel Corporate | `192.168.1.188` | Sí (`06:10 UTC`) | **109,76 MB** (`535` con.) | **PC/Portátil Windows Lenovo.** Hostname DHCP de Windows anonimizado; `Microsoft-Delivery-Optimization/10.0`, `filedownload.csw.lenovo.com`, Adobe, Autodesk, Overwolf, NVIDIA, plataforma universitaria. |
| **`phone-1`** | `04:13:7a:c8:c0:59` | Apple, Inc. | `192.168.1.237` (`.231–.236`) | Sí (`02:48 UTC`) | **80,41 MB** (`974` con.) | **Apple iPhone.** OUI de Apple; User-Agent iOS Safari/GSA; servicios Apple push/ubicación/iCloud Private Relay; mDNS `_companion-link`, `_airplay`; vídeo, redes sociales, portal universitario y Google Cast local. |
| **`laptop-1`** | `0c:0f:d8:df:88:c7` | GSD Viet Nam Tech. (Wi-Fi) | `192.168.1.174` | Sí (`02:54 UTC`) | **11,50 MB** (`34` con.) | **Portátil Windows.** Hostname DHCP anonimizado; Microsoft NCSI; actualización de McAfee (`11,40 MB`); `Valve/Steam HTTP Client 1.0`; servicio mDNS de cliente Spotify de escritorio. |
| **`phone-2`** | `5e:b1:a0:de:9a:e8` | Aleatoria (Admin. local) | `192.168.1.180` | Sí (`06:00 UTC`) | **7,19 MB** (`110` con.) | **Apple iPhone (MAC privada Wi-Fi).** DHCP genérico de iPhone; bit de administración local activo (`5e`); dominios Apple `gdmf`/`wps`/`guzzoni` (Siri); mDNS `_companion-link`, `_raop`. |
| **`extender-1`** | `e4:43:cf:fa:d7:6c` | TP-Link Systems Inc. | `192.168.1.236` (ant. `.143`) | Sí (`04:34 UTC`) | **3,25 MB** (`2.076` con.) | **Repetidor Wi-Fi 6 TP-Link RE505X.** DHCP `RE505X`; OUI TP-Link; difusión UDP `20002` (TDP) cada `14,18 s`; ping ICMP continuo a la pasarela; proxy MAC en Capa 2. |
| **`iot-tuya-1`** | `70:89:76:b0:73:49` | Tuya Smart Inc. | `192.168.1.182` (ant. `.137`) | Sí (`10:52 UTC`) | **0,022 MB** (`19` con.)* | **Bombilla inteligente Tuya Smart (IoT).** OUI Tuya; DHCP `wlan0`; difusión local Tuya UDP `6667` (`0,483 MB` como `.137`); `m3-eu.lifeaiot.com` (MQTTS `8883`) y `a3-eu.lifeaiot.com` (`443`, sin SNI). |
| **`bulb-1`** | `d8:44:89:5c:80:bd` | TP-Link Systems Inc. | `192.168.1.205` (ant. `.80`) | Sí (`07:39 UTC`) | **0,019 MB** (`8` con.) | **Bombilla inteligente TP-Link Tapo L530.** DHCP `L530`; OUI TP-Link; `security.iot.i.tplinknbu.com` y `euw1-device-cloudgateway.iot.i.tplinknbu.com` (CA privada de TP-Link); `pool.ntp.org`. |
| **`tv-living-room`** | `48:87:b8:a0:6e:51` | TCL King Electrical | `192.168.1.128` | No (*lease* previo) | *4,16 MB (L2/local)* | **Smart TV TCL (Android TV).** OUI TCL; servicios mDNS `_googlecast` y `_androidtvremote2` con identificador de estancia; difusión UDP `6537`; destino Cast en TCP `8009`. |
| **`speaker-google-home`** | `00:f6:20:f6:47:64` | Google, Inc. | `192.168.1.134` | No (*lease* previo) | *0,83 MB (L2/local)* | **Altavoz inteligente Google Home.** OUI Google; anuncio mDNS autoritativo `_googlecast` / `_googlezone` de altavoz y grupo Cast; sondeo LAN UDP `9478` y `9999` cada `60 s`; puertos Cast `8009`/`32226`. |
| **`nest-hub`** | `dc:e5:5b:73:e1:4a` | Google, Inc. | `192.168.1.132` | No (*lease* previo) | *0,69 MB (L2/local)* | **Google Nest Hub (Fuchsia OS).** OUI Google; anuncio mDNS autoritativo `_googlecast` sobre Fuchsia OS y servicios Thread Border Router (`_meshcop`, `_trel`); sondeo LAN UDP `9478`/`9999`. |
| **`chromecast-bedroom`** | `3a:75:6a:63:70:c7` | Aleatoria (Admin. local) | `192.168.1.130` | No (*lease* previo) | *0,57 MB (L2/local)* | **Google Chromecast HD.** Anuncio mDNS autoritativo `_googlecast` con etiqueta de estancia y descubrimiento local de Spotify Connect (`UDP 57621`). |
| **`speaker-echo`** | `0c:dc:91:86:7c:bf` | Amazon Technologies | `192.168.1.131` | No (*lease* previo) | *0,07 MB (L2/parcial)* | **Altavoz Amazon Echo (Alexa).** OUI Amazon; HTTP `acsechocaptiveportal.com`; TLS `avs-alexa-14-na.amazon.com`, `api.amazon.com`; mDNS `_matterc`, `_spotify-connect`; DNS directo a `8.8.8.8`. |
| *Excluido: `capture-laptop`* | `cc:28:aa:da:e6:f0` | ASUSTek Computer | `192.168.1.145` + IPv6 | Pasarela | *13,01 MB (fuga IPv6)* | **Equipo de captura (torre con placa base ASUS, Ubuntu 24.04 Live).** Excluido según advertencia de la Sección 9.2 (aparece con respuestas DNS y tráfico IPv6 de navegador/comprobaciones de Ubuntu). |
| *Excluido: `isp-router`* | `d8:e8:44:b3:f0:30` | ZTE Corporation | `192.168.1.1` / `fe80::1` | Superior | *0,04 MB (RA/NDP)* | **Router ZTE de Digi Spain.** Pasarela IPv4 superior y servidor IPv6 SLAAC/RDNSS. |

*Nota: `iot-tuya-1` transmitió adicionalmente `0,483 MB` de difusiones LAN UDP `6667` con su dirección anterior (`192.168.1.137`) antes de renovar *lease* a las `10:52 UTC`.*

![Tráfico por dispositivo DHCP y distorsión por proxy MAC L2 del RE505X](figures/fig1_traffic_by_device.png)

![Distribución horaria del tráfico por dispositivo DHCP](figures/fig2_hourly_activity.png)

### 4.2 Perfiles de Comportamiento por Dispositivo

1. **`pc-1` (`192.168.1.188`, Intel Corporate — PC/Portátil Windows Lenovo)**
   - **Volumen y horario:** Mayor consumidor IPv4 con **109,76 MB** (`7,19 MB` subida / `102,56 MB` bajada, `535` conexiones), concentrados en una única ventana matutina de 24 minutos (**`06:10–06:34 UTC` / `07:10–07:34 CET`**).
   - **Categorías de destino (DuckDB `B4`):** Actualizaciones de SO y seguridad (**59,28 MB**, 54% — Windows Delivery Optimization, actualizaciones de fabricante Lenovo, parche delta de Windows Defender), Universidad / Educación (**34,07 MB**, 31%), Productividad y nube de fabricantes (**9,57 MB**, 9% — Microsoft, Adobe, Autodesk), Videojuegos y GPU (**6,09 MB**, 6% — Overwolf, NVIDIA), Publicidad y telemetría (**0,24 MB**).
   - **Nota de seguridad:** Ejecuta un entorno **Java 1.8.0_281** obsoleto (`software.log` y alerta de Suricata) y descarga parches de Windows Defender sobre HTTP puerto 80 sin cifrar (binario PE firmado digitalmente, analizado en la Sección 6).

2. **`phone-1` (`192.168.1.237`, Apple, Inc. — iPhone)**
   - **Volumen y horario:** Segundo mayor consumidor con **80,41 MB** (`4,05 MB` subida / `76,36 MB` bajada, `974` conexiones). Prácticamente inactivo de madrugada (`0,003 MB` entre `02:48` y `04:00 UTC`), con actividad a primera hora (**`06:00 UTC` / `07:00 CET`**: `14,44 MB`) y a media mañana (**`10:00–12:00 UTC` / `11:00–13:00 CET`**: `65,97 MB`).
   - **Categorías de destino (`B4`):** Streaming de vídeo y audio (**57,14 MB**, 71%), Universidad / Educación (**8,83 MB**, 11%), Redes sociales y mensajería (**7,27 MB**, 9%), Envío local mediante Google Cast TLS (**4,84 MB**, 6% — `451` conexiones hacia `tv-living-room` y `speaker-google-home`), Servicios de sistema Apple e iCloud (**1,50 MB**, 2%), Publicidad y telemetría (**0,14 MB**).
   - **Nota de privacidad/seguridad:** Emplea Apple iCloud Private Relay (`mask.icloud.com`) y descubrimiento DDR (`_dns.resolver.arpa`); el `73%` (`58,31 MB`) de su tráfico llegó con la MAC de `extender-1` al estar asociado al repetidor Wi-Fi.

3. **`laptop-1` (`192.168.1.174`, GSD Viet Nam Tech. — Portátil Windows)**
   - **Volumen y horario:** **11,50 MB** (`0,03 MB` subida / `11,47 MB` bajada, `34` conexiones), registrados **exclusivamente de madrugada** en dos breves despertares automáticos a las **`02:54 UTC` (`03:54 CET`, `11,43 MB`)** y **`03:50 UTC` (`04:50 CET`, `0,08 MB`)**.
   - **Categorías de destino (`B4`):** Actualizaciones de SO y seguridad (**11,41 MB**, 99,2% — actualización de definiciones de antivirus McAfee), Videojuegos (**0,07 MB** — comprobación del cliente Steam), Productividad/conectividad de SO (**0,02 MB** — Microsoft NCSI y telemetría).

4. **`phone-2` (`192.168.1.180`, MAC aleatoria — Apple iPhone)**
   - **Volumen y horario:** **7,19 MB** (`0,67 MB` subida / `6,52 MB` bajada, `110` conexiones), activo únicamente en una ventana matutina (**`06:00–06:42 UTC` / `07:00–07:42 CET`**).
   - **Categorías de destino (`B4`):** Redes sociales y mensajería (**4,69 MB**, 65%), Otros servicios web y aplicaciones (**1,71 MB**, 24%), Servicios de sistema Apple e iCloud (**0,51 MB**, 7%), Streaming de vídeo (**0,10 MB**), Actualizaciones de SO (**0,09 MB**), Publicidad y telemetría (**0,04 MB**).
   - **Nota de privacidad:** Utiliza **Dirección Wi-Fi privada** de iOS (MAC aleatoria `5e:b1:a0:de:9a:e8`) y envió **cero** consultas DNS IPv4 al puerto 53 (`44` SNIs TLS/QUIC únicos resueltos íntegramente por IPv6 RDNSS).

5. **`extender-1` (`192.168.1.236` / `.143`, TP-Link RE505X — Repetidor Wi-Fi 6)**
   - **Volumen y horario:** **3,25 MB** (`2.076` conexiones como `.236` entre `04:34` y `12:36 UTC`, más `454` conexiones como `.143` entre `02:47` y `04:34 UTC`), operativo las 24 horas.
   - **Comportamiento:** No realizó **ninguna conexión propia hacia Internet** (`0` DNS, `0` TLS, `0` HTTP). Todo su tráfico propio se compone de **(a)** *keepalives* ICMP Echo continuos hacia su puerta de enlace (`192.168.1.145`, `3,225 MB` durante `28.904 s`), **(b)** difusiones del *TP-Link Discovery Protocol* (`UDP 20002 → 192.168.1.255`) cada `14,18 s` y **(c)** renovaciones DHCP cada `15 min` (`900 s`). Además actuó como proxy MAC en Capa 2 para clientes inalámbricos, atribuyendo `110,25 MB` de 11 IPs distintas a su MAC `e4:43:cf:fa:d7:6c`.

6. **`iot-tuya-1` (`192.168.1.182` / `.137`, Tuya Smart Inc. — Bombilla inteligente IoT)**
   - **Volumen y horario:** **0,022 MB** (`19` conexiones como `.182` entre `10:52` y `12:35 UTC`), más `0,483 MB` en difusiones LAN UDP `6667` como `.137` durante la noche.
   - **Servidores del dispositivo y comportamiento:** Pila IoT solo IPv4 (`100%` de su DNS pasó por el equipo de captura). Resolvió `m3-eu.lifeaiot.com` (AWS Fráncfort, **MQTTS TCP/8883**) y `a3-eu.lifeaiot.com` (**HTTPS TCP/443**) para control domótico en la nube, además de difusiones locales Tuya (`UDP 6667 → 255.255.255.255`). **Detalle destacable:** sus 10 conexiones TLS 1.2 **omitieron la extensión SNI** (`server_name = NULL`), de modo que el registro DNS fue la única vía para conocer sus dominios destino.

7. **`bulb-1` (`192.168.1.205`, TP-Link Tapo L530 — Bombilla inteligente Wi-Fi)**
   - **Volumen y horario:** **0,019 MB** (`8` conexiones), activa brevemente entre **`07:39` y `07:45 UTC` (`08:39–08:45 CET`)** al encenderse por la mañana.
   - **Servidores del dispositivo y comportamiento:** Pila IoT solo IPv4 (`100%` de su DNS pasó por el equipo de captura). Sincronizó reloj contra `pool.ntp.org` (`UDP 123`) y contactó con la nube europea de TP-Link (`security.iot.i.tplinknbu.com` y `euw1-device-cloudgateway.iot.i.tplinknbu.com` en TCP/443). Generó dos avisos `SSL::Invalid_Server_Cert` en Zeek porque TP-Link firma sus servidores IoT con una **CA interna privada** (`CN=TP-LINK CA P1, DC=tp-link, DC=com, DC=cn`) fijada en el firmware de la bombilla.

8. **Dispositivos domóticos sin *lease* DHCP observados localmente (`.128`, `.130`, `.131`, `.132`, `.134`)**
   - Sin llegar a renovar *lease* en el equipo de captura, la escucha pasiva de tramas L2/mDNS/SSDP/UDP permitió identificar un ecosistema domótico completo: una **Smart TV TCL Android TV** (`192.168.1.128`, con difusiones continuas en `UDP 6537`), un **Google Chromecast HD** (`192.168.1.130`), un **Google Nest Hub** con Fuchsia OS y rol de *Thread Border Router* (`192.168.1.132`), un **altavoz Google Home** (`192.168.1.134`, sondeando la LAN cada `60 s` por `UDP 9478` y `9999` para descubrir bombillas/enchufes inteligentes) y un **Amazon Echo** (`192.168.1.131`, contactando con `avs-alexa-14-na.amazon.com`, `api.amazon.com`, `acsechocaptiveportal.com` y consultando DNS fijo `8.8.8.8`).

### 4.3 Verificación Cruzada con NetworkMiner
Además del análisis SQL en DuckDB, se cargó el fichero `home-00.pcap` (`269,2 MB`) en **NetworkMiner 3.2** (pestaña *Hosts*, ordenada de forma ascendente por dirección IP; Figura 5) para contrastar de manera independiente el inventario, los fabricantes OUI, la huella de sistema operativo (*OS fingerprinting*) y las sesiones reconstruidas (`570` hosts totales entre internos y externos, `1.521` sesiones, `767` ficheros/certificados y `131.295` registros DNS/mDNS).

![Vista de hosts locales en NetworkMiner 3.2 sobre home-00.pcap con nombres personales anonimizados](figures/fig5_nm_hosts.png)

La inspección visual de la Figura 5 confirma cuatro aspectos clave de nuestro análisis en DuckDB:
- **Corroboración del *OS fingerprinting*:** NetworkMiner clasifica correctamente `pc-1` (`.188`) y `laptop-1` (`.174` / `.149`) como **Windows**, `extender-1` (`.143` / `.236`, `RE505X`) como **Linux** (firmware embebido), `phone-1` (`.237`) como **Apple_iOS**, y las bombillas IoT `iot-tuya-1` (`.182`, `wlan0`) y `bulb-1` (`.205`, `L530`) como **Other** (pilas embebidas RTOS). De forma ilustrativa, `phone-2` (`.180`, `[iPhone]`) aparece inferido como **MacOS**, un falso positivo clásico del *fingerprinting* pasivo porque iOS y macOS comparten la pila TCP/IP Darwin/XNU.
- **Evidencia visual de cambios de IP y reutilización:** Aparecen listadas las direcciones antiguas observadas en `DHCPNAK` y difusiones previas (`.135`, `.136`, `.137`, `.143`, `.149`), así como toda la secuencia de rechazos `DHCPDECLINE` de `phone-1` (`.231`–`.237`). En `192.168.1.236` coexisten además el intento previo de `phone-1` (anonimizado) y `[RE505X] (Linux)`, ilustrando directamente la reutilización de direcciones analizada en la Pregunta 5.1.
- **Confirmación de los 5 equipos domóticos sin *lease*:** Se aprecian sus perfiles locales en `.128` (`[Android.local]`, Smart TV TCL), `.130` (Chromecast HD Android), `.131` (`[none.local]`, Amazon Echo), `.132` (Google Nest Hub sobre Fuchsia OS) y `.134` (Google Home).
- **Verificación de la advertencia de la Sección 9.2 (`192.168.1.145`):** La entrada del equipo de captura acumula nombres de otros equipos por haber respondido a sus consultas DNS y solicitudes DHCP (anonimizados en la captura), confirmando que debe excluirse del inventario de dispositivos domésticos y que toda asignación de nombres debe contrastarse contra la vista `devices` de `dnsmasq.log`.

Como ejemplo de perfil expandido en detalle, la Figura 6 muestra la ficha completa de **`bulb-1`** (`192.168.1.205`, `L530`) en NetworkMiner:

![Perfil expandido de bulb-1 (TP-Link Tapo L530, 192.168.1.205) en NetworkMiner 3.2](figures/fig6_nm_bulb.png)

Este perfil ilustra perfectamente el valor de cruzar múltiples evidencias frente a una única firma automática:
- **Identidad y conectividad confirmadas:** Fabricante OUI `TP-Link Systems Inc` (`MAC Age: 2024-01-17`), hostname `L530`, puerta de enlace `192.168.1.145`, `TTL = 255` (típico de pilas IoT embebidas a 0 saltos), `0` puertos TCP abiertos y `0` sesiones entrantes. Además, NetworkMiner asocia la misma MAC (`d8:44:89:5c:80:bd`) con su IP anterior `192.168.1.80` (solicitada antes de obtener `.205`).
- **Coincidencia exacta de tráfico y destinos con DuckDB:** `38` paquetes enviados (`9.492 B`) y `47` recibidos (`13.881 B`), `2` sesiones salientes TLS 1.2 (`JA4: t12d270700_a39223101a3f_7b0ba9b4cf08`) hacia la infraestructura europea de TP-Link en AWS Irlanda (`euw1-device-cloudgateway.iot.i.tplinknbu.com` en `34.250.65.18:443` y `security.iot.i.tplinknbu.com` en `108.132.126.28:443`), y exactamente los mismos `3` dominios DNS resueltos (`security.iot.i.tplinknbu.com`, `pool.ntp.org` y `euw1-device-cloudgateway.iot.i.tplinknbu.com`).
- **Limitación del *fingerprinting* automático aislado:** La firma *Satori DHCP* clasifica erróneamente la bombilla como `Eye-Fi Wireless Memory Card` porque los dispositivos IoT embebidos suelen compartir listas mínimas de opciones DHCP; solo la triangulación con el OUI de TP-Link, el hostname `L530` y los servidores cloud `*.tplinknbu.com` permite identificarla con certeza.

### 4.4 Análisis de Alertas de Suricata
Suricata 7.0.3 (*Emerging Threats Open*) generó **32 alertas** repartidas en **10 firmas** (`home-queries.sql` consulta `A5`). La Tabla 2 resume cada firma y evalúa si supone un riesgo real.

| N.º | Sev | Firma de Suricata | Flujo(s) | Significado y Evaluación de Riesgo |
|---:|---:|---|---|---|
| **14** | 3 | `SURICATA STREAM Packet with invalid timestamp` | `phone-1 → tv-living-room:8009` (4), `speaker-google-home:8009` (3), `:32226` (7) | **Artefacto benigno de captura.** Tráfico local Google Cast TLS reenviado por `enp3s0` sin NAT generó paquetes duplicados con marcas temporales TCP desajustadas. No es un ataque. |
| **6** | 3 | `ET INFO Microsoft Connection Test` | `pc-1` (4), `laptop-1` (2) → Akamai/MS HTTP `:80` | **Comportamiento benigno del SO.** Sonda estándar Windows NCSI (`www.msftconnecttest.com`) al conectarse al Wi-Fi. |
| **3** | 2 | `ET HUNTING Observed AutoDesk Domain in TLS SNI (api.autodesk.com)` | `pc-1 → 34.160.78.217:443` | **Benigno (software instalado).** Servicio legítimo de licenciamiento de Autodesk en `pc-1`; etiquetado como `HUNTING` solo por monitorizar APIs cloud. |
| **2** | 2 | `ET INFO Vulnerable Java Version 1.8.x Detected` | `pc-1 → 23.11.41.157:80` (`ocsp.digicert.com`) | **Hallazgo real de higiene (Riesgo medio).** No es un ataque activo (son 4 comprobaciones OCSP legítimas a DigiCert), **pero** demuestra que `pc-1` mantiene instalado **Java `1.8.0_281`** (enero de 2021, sin parches de seguridad de los últimos 5 años). **Recomendación:** actualizar o desinstalar JRE 8 en `pc-1`. |
| **2** | 3 | `ET INFO External IP Address Lookup Domain (ipify.org) in TLS SNI` | `phone-1 → 104.26.12.205:443` | **Benigno.** Consulta habitual de IP pública por SDKs móviles (`api.ipify.org`); monitorizada porque cierto malware también consulta la IP externa. |
| **1** | 1 | `ET USER_AGENTS Steam HTTP Client User-Agent` | `laptop-1 → 2.20.71.216:80` (`steamconnecttest.com`) | **Benigno en red doméstica.** La prioridad 1 (`Corporate Privacy Violation`) está pensada para políticas corporativas, no domésticas; comprobación normal de Steam. |
| **1** | 3 | `ET INFO Packed Executable Download` | `5.188.126.61:80 → pc-1:55233` | **Benigno (verificado hasta los paquetes en la Sección 6).** Parche delta legítimo y firmado de Windows Defender (`am_delta_patch_1.465.39.0_...exe`) descargado vía Microsoft Delivery Optimization sobre HTTP. |
| **1** | 3 | `ET INFO STUN Binding Request On Non-Standard High Port` | `phone-1 → 74.125.250.129:19302` | **Benigno.** Servidor STUN oficial de Google (`stun.l.google.com:19302`) usado para atravesar NAT en llamadas/aplicaciones WebRTC. |
| **1** | 3 | `SURICATA STREAM CLOSEWAIT FIN out of window` | `phone-2 → 23.211.15.138:443` | **Artefacto TCP benigno.** Paquete FIN ligeramente fuera de ventana al cerrar conexión sobre Wi-Fi. |
| **1** | 3 | `SURICATA STREAM excessive retransmissions` | `phone-1 → 71.18.240.1:443` | **Artefacto Wi-Fi benigno.** Retransmisiones habituales por pérdida inalámbrica (posible itinerancia entre router y `RE505X`). |

**Veredicto global:** **Ningún indicio de malware ni compromiso.** El único hallazgo de seguridad accionable es la presencia de **Java 1.8.0_281** obsoleto expuesto en la cabecera HTTP `User-Agent` en `pc-1`, junto con la descarga en HTTP plano de actualizaciones de Windows (mitigada por firma criptográfica Authenticode).

---

## 5. Hallazgos en Profundidad (Parte 6 — Nivel Standard)

### 5.1 Actividad Nocturna (02:47–06:00 UTC / 03:47–07:00 CET)
El análisis de la franja nocturna mientras todos los residentes dormían (`home-queries.sql` consultas `C1` y `C2`) reveló cuatro tipos de actividad desatendida:

1. **Despertar nocturno automático de un portátil Windows (`laptop-1`, `11,50 MB`):** Sin intervención humana, `laptop-1` (`192.168.1.174`) despertó de suspensión dos veces: a las **`03:54 CET`** (`02:54 UTC`) y a las **`04:50 CET`** (`03:50 UTC`). En el primer despertar realizó comprobación Windows NCSI, envió telemetría a Microsoft (`v10.events.data.microsoft.com`, `settings-win.data.microsoft.com`) y descargó **`11,40 MB`** de definiciones antivirus desde `download.mcafee.com`. En el segundo, el cliente Steam en segundo plano contactó con `steamconnecttest.com`, `api.steampowered.com` y servidores de Valve en Madrid y Fráncfort (`cmp1-mad1.steamserver.net`, `cmp2-fra2.steamserver.net`) comprobando actualizaciones (`0,08 MB`). Corresponde a mantenimiento programado bajo **Windows Modern Standby**.
2. ***Keepalives* continuos de infraestructura (`extender-1`, `3,23 MB`):** Tras renovar su *lease* a las `05:34 CET` (`04:34 UTC`), el repetidor TP-Link `RE505X` inició un ping ICMP continuo a la pasarela (`192.168.1.145`) para verificar conectividad superior, además de sus difusiones TDP UDP `20002` cada `14,18 s`.
3. **Ruido LAN constante de domótica en reposo (~`4,6 MB` en difusiones locales):** Incluso inactivos, los equipos inteligentes anunciaron su presencia y sondearon la LAN continuamente: `tv-living-room` emitió `2,86 MB` por UDP `6537`, `iot-tuya-1` (aún en `.137`) emitió `0,48 MB` por UDP `6667` y los tres equipos Google Cast (`.130`, `.132`, `.134`) generaron tráfico constante mDNS y UDP `9478`/`9999` (`~0,20–0,27 MB` cada uno).
4. **Teléfono en reposo (`phone-1`, `0,003 MB`) y fuga IPv6 del equipo de captura (`4,69 MB`):** `phone-1` permaneció prácticamente en silencio en IPv4 durante la madrugada (`12` paquetes DHCP/DNS, `0,003 MB`), mientras que el navegador abierto y las comprobaciones de Ubuntu en el equipo de captura generaron `4,69 MB` sobre IPv6 (excluidos de los totales del hogar).

### 5.2 Nombres — DNS frente a SNI TLS/QUIC (y el Hallazgo IPv6 RDNSS)
La comparación entre consultas DNS estándar (`dns.log`, puerto 53) y nombres de servidor TLS/QUIC (`ssl.log` y `quic.log`, consulta DuckDB `C3`) mostró una asimetría muy marcada (Figura 3):

| Dispositivo | Pila de red | SNIs TLS/QUIC únicos | Consultas DNS IPv4 (53) únicas | SNIs nunca pedidos por DNS IPv4 |
|---|---|---:|---:|---:|
| `phone-1` (`.237`) | Doble pila (iOS) | **114** | 13 | **111** (97,4%) |
| `pc-1` (`.188`) | Doble pila (Win) | **84** | 2 | **83** (98,8%) |
| `phone-2` (`.180`) | Doble pila (iOS) | **44** | 0 | **44** (100,0%) |
| `laptop-1` (`.174`) | Doble pila (Win) | **9** | 5 | **6** (66,7%) |
| `bulb-1` (`.205`) | IoT solo IPv4 | **2** | 3 | **0** (0,0%) |
| `iot-tuya-1` (`.182`) | IoT solo IPv4 | **0** *(sin SNI)* | 2 | **0** (0,0%) |

![Brecha de visibilidad DNS: SNIs TLS/QUIC frente a consultas DNS IPv4](figures/fig3_dns_vs_sni.png)

**Explicación de la causa raíz (verificada en `home-00.pcap` y `home-queries.sql` `C4`/`C5`):**
1. **Bypass mediante IPv6 RDNSS (causa principal):** Inicialmente, observar un 97–100% de SNIs sin consulta DNS previa en puerto 53 sugería uso masivo de DoH. Sin embargo, la consulta `C4` encontró **cero conexiones DoT (puerto 853)** y **cero conexiones a resolvedores DoH estándar** (`1.1.1.1`, `8.8.8.8`, `dns.google`, `cloudflare-dns.com`). Al inspeccionar el **paquete `#135`** de `home-00.pcap` apareció la causa real: el router del ISP (`fe80::1`) emitió **ICMPv6 Router Advertisements con Opción 25 (RDNSS, RFC 8106)** anunciando `2a0c:5a80:0:2::1`, `2a0c:5a84:0:2::1` y `fe80::1`. Los sistemas operativos modernos de doble pila (Windows e iOS) prefirieron esos servidores DNS IPv6 —enviando las consultas directamente al router por IPv6— y encaminaron después las conexiones TLS/QUIC IPv4 a través del equipo de captura.
2. **Demostración por contraste (dispositivos IoT solo IPv4):** Tanto `bulb-1` (`L530`) como `iot-tuya-1` (`wlan0`) carecen de pila IPv6, por lo que **el 100% de sus consultas DNS** pasaron por el servidor DNS IPv4 del equipo de captura (`192.168.1.145`). Además, `iot-tuya-1` ilustra el **caso límite opuesto**: consultó `m3-eu.lifeaiot.com` y `a3-eu.lifeaiot.com` por DNS IPv4 en claro, pero **omitió el campo SNI** en sus 10 handshakes TLS 1.2 (`C5`).
3. **DNS seguro / Private Relay y DNS externo fijo:** `phone-1` consultó `_dns.resolver.arpa` (RFC 9462 DDR) y `mask-api.icloud.com`, y abrió sesiones TLS hacia `mask.icloud.com` (**Apple iCloud Private Relay**). Por otro lado, `speaker-echo` (`10` consultas), `speaker-google-home` (`2`), `phone-1` (`1`) y `pc-1` (`1`) enviaron consultas esporádicas en claro al puerto 53 directamente hacia **Google Public DNS** (`8.8.8.8` / `8.8.4.4`) configurado de forma fija.

### 5.3 Ritmos — Conexiones Periódicas
Aplicando funciones ventana SQL (`LAG(ts) OVER (...)`, consultas DuckDB `C6` y `C7`), se identificaron varios ritmos automatizados de alta precisión (Figura 4):

| Dispositivo | Destino y Protocolo | Eventos | Mediana | Desv. típ. | Duración | Explicación |
|---|---|---:|---:|---:|---:|---|
| **`extender-1`** (`.143` + `.236`) | `192.168.1.255:20002` (UDP) | **2.492** | **14,18 s** | **0,02 s** | 9,80 h | **TP-Link Discovery Protocol (TDP).** Difusión LAN fija de 326 bytes anunciando el RE505X a la app Tether y nodos OneMesh con *jitter* casi nulo (`14,15–14,32 s`). |
| **`speaker-google-home`** (`.134`) | `255.255.255.255:9478` y `:9999` (UDP) | **441 / 399** | **60,03 s** | 31,4 s* | 9,79 h | **Sondeo local domótico.** Google Home escanea la LAN cada 60 s buscando dispositivos TP-Link Kasa/Tapo (`9999`) y domótica/Matter (`9478`). (*La desviación refleja armónicos exactos de `120 s` cuando Zeek agrupa dos sondas consecutivas.) |
| **`nest-hub`** (`.132`) | `255.255.255.255:9478` y `:9999` (UDP) | **347 / 338** | **60,09 s** | 53,9 s* | 9,78 h | Mismo bucle de descubrimiento domótico LAN cada 60 s que `speaker-google-home`. |
| **`extender-1`** (`.236`) | `192.168.1.145:67` (DHCP) | **34** | **902,1 s** | — | 8,02 h | **Renovación T1 RFC 2131.** Temporizador exacto de `15 minutos` (`900 s`) = 50% de la duración de 30 min configurada en `dnsmasq`. |
| **`capture-laptop`** (IPv6) | `accounts.google.com` (`443`), NTP (`123`) | **58 / 36** | **600,6 s / 2048,2 s** | 0,3 s / 248 s | 9,5 h | Refresco periódico de sesión en Firefox (`10 min` exactos) e intervalo máximo de `systemd-timesyncd` en Ubuntu (`2^11 = 2048 s`). |

![Ritmos periódicos: difusión TDP de RE505X y sondeo LAN de Google Home](figures/fig4_rhythms.png)

---

## 6. Hallazgo Avanzado — Seguimiento de una Alerta hasta los Paquetes

Para verificar la alerta más llamativa —**`ET INFO Packed Executable Download`** (`5.188.126.61:80 → 192.168.1.188:55233` a las `06:10:50 UTC`)— se realizó un rastreo completo desde Suricata y cuatro logs de Zeek hasta los paquetes `#56004–#56025` de `home-00.pcap`.

### Paso 1: Correlación de Metadatos en DuckDB (`home-queries.sql` consulta `D1`)
Cruzando `eve` → `conn` → `http` → `files` → `pe` mediante el UID `C4Piod3YRX7M7VnbI5` se obtuvo:
- **Petición HTTP:** Dos peticiones `GET` contra `4.au.download.windowsupdate.com` sobre `/d/msdownload/update/software/defu/2026/12/am_delta_patch_1.465.39.0_511d468a71dacb789399b4efb441e3f6b0218b77.exe` con `User-Agent: Microsoft-Delivery-Optimization/10.0`, devolviendo `HTTP 206 Partial Content` (`2` bytes y después `1.048.576` bytes).
- **Metadatos del fichero y cabecera PE (`fuid = FUWYVf4MfJvzhXCiol`):** `application/x-dosexec`, tamaño total `1.444.264` bytes, SHA-256 `f32424c94ead4e9dcdca6bd17265c7198129365b47e07fa3779d7e730be47b14`, **ejecutable Windows 10 GUI de 64 bits (AMD64)**, compilado el `14-12-2026 00:58:59 UTC` (solo 5 horas antes), con **`has_cert_table = true`** (firmado con Authenticode) y secciones estándar (`.text`, `.rdata`, `.data`, `.pdata`, `.rsrc`, `.reloc`).
- **Anomalía llamativa en `conn.log`:** Zeek registró `orig_l2_addr = e4:43:cf:fa:d7:6c` (**la MAC de `extender-1`**), pese a que `id.orig_h` era `192.168.1.188` (`pc-1`).

### Paso 2: Qué Añaden los Paquetes en Bruto de `home-00.pcap`
La inspección de los 783 paquetes de este flujo TCP (`home-00.pcap`, paquetes `#56004–#56025`, filtro Wireshark `ip.addr == 5.188.126.61 && tcp.port == 55233`) aportó **cuatro evidencias forenses invisibles en los resúmenes de Zeek y Suricata**:

1. **Por qué `response_body_len` fue de `2` bytes (Paquetes `#56010` y `#56014`):** `pc-1` envió primero `Range: bytes=0-1` para comprobar soporte de descargas parciales; el servidor respondió `HTTP/1.1 206 Partial Content`, `Content-Range: bytes 0-1/1444264` y el cuerpo literal de 2 bytes **`MZ`** (firma mágica DOS/PE). Acto seguido (`#56017`) solicitó el primer bloque de 1 MiB (`Range: bytes=0-1048575`), cuya carga comenzó con la cabecera PE completa (`#56019`), disparando la firma de Suricata.
2. **Cabeceras de caché CDN y trazabilidad de Microsoft (`#56014`, `#56019`):** Las cabeceras HTTP completas expusieron el vector de correlación de Microsoft (`MS-CV: oyz1oSiTIEeO5yP5.1.1.3.2.6.2.1.1`) y cabeceras de borde CDN europeo (`Server: nginx`, `X-ID: md2-hw-edge-gc12` —nodo de Madrid—, `X-ID-SHIELD: fra8-hw-edge-gc12` —escudo de Fráncfort—, `X-CCC: ES`, `Cache: HIT`, `Last-Modified: Mon, 14 Dec 2026 02:43:52 GMT`). Esto explica *por qué* Microsoft distribuye parches delta de Defender sobre HTTP puerto 80: para permitir almacenamiento en cachés CDN/ISP, delegando la integridad en la **firma criptográfica Authenticode** en lugar de TLS.
3. **Cambio de dirección MAC en mitad del handshake TCP (`#56004` vs `#56009`):**
   - `pkt #56004` (`06:10:50.631 UTC`, `SYN`): MAC origen **`e4:43:cf:fa:d7:6c`** (`extender-1` RE505X).
   - `pkt #56009` (`06:10:50.658 UTC`, `ACK`) y `pkt #56010` (`HTTP GET`): MAC origen **`54:8d:5a:15:0b:3a`** (tarjeta Intel real de `pc-1`).
   Dado que `mac-logging` en Zeek guarda únicamente la MAC del **paquete SYN inicial** como `orig_l2_addr`, esta prueba a nivel de paquete explica con exactitud por qué `43,51 MB` de `pc-1` y `58,31 MB` de `phone-1` aparecieron atribuidos al `RE505X` en `conn.log`.
4. **Confirmación de falso positivo:** La conjunción de cabeceras CDN, token `MS-CV`, tabla de certificados Authenticode y nomenclatura oficial de actualización delta confirma que la alerta corresponde a una **actualización legítima**, no a malware.

---

## 7. Registro de Uso de IA (Sección 14)

Durante el análisis de la captura se empleó un asistente de IA como apoyo para redactar las consultas SQL de DuckDB, automatizar las gráficas en Python y estructurar el informe. Todas las hipótesis propuestas por el asistente fueron ejecutadas, auditadas y corregidas por el autor contrastándolas directamente con `home-00.pcap`, `dnsmasq.log`, los logs de Zeek/Suricata y NetworkMiner:

| # | Fase / Tarea abordada | Limitación o error en el planteamiento inicial | Verificación humana y corrección aplicada |
| :--- | :--- | :--- | :--- |
| 1 | **Construcción de la vista `devices` en SQL** | El borrador SQL generado por la IA extraía las concesiones desde `zeek/dhcp.log`, donde Zeek dejó vacío `assigned_addr` en el primer intercambio de `pc-1`, desplazando su hora de entrada de `06:10` a `06:26 UTC`. | Al contrastar las horas con `dnsmasq.log` y la actividad real en casa, detecté el desfase y pedí reescribir la vista `devices` leyendo directamente los `DHCPACK` de `dnsmasq.log`. |
| 2 | **Filtrado horario nocturno en DuckDB** | La función `to_timestamp(ts)` heredaba la zona horaria local de Windows (CET), provocando que el desplazamiento manual `+3600` mostrara UTC+2 y desajustara el filtro nocturno. | Al revisar las marcas temporales frente a los registros reales de encendido de equipos, identifiqué el problema de zona horaria y fijé `SET TimeZone = 'UTC';` al inicio de `home-queries.sql`. |
| 3 | **Clasificación de dominios en consulta B4 y C4** | La consulta sugerida con `SIMILAR TO` interpretaba `%` de forma literal en DuckDB, enviando todos los dominios a la categoría `Other` y ocultando `mask.icloud.com` en C4. | Tras revisar los resultados inesperados de la tabla de salida, sustituí `SIMILAR TO` por expresiones regulares estándar (`regexp_matches(domain, '...')`) y volví a verificar los totales. |
| 4 | **Atribución de tráfico por MAC (`orig_l2_addr`)** | Agrupar el volumen por MAC origen asignaba falsamente `110,25 MB` al repetidor Wi-Fi TP-Link RE505X (`extender-1`). | Conociendo la topología física de la vivienda y observando 11 IPs distintas bajo su MAC (junto con los paquetes `#56004` vs. `#56009` en `home-00.pcap`), confirmé que actúa como *proxy* MAC en Capa 2 y reorienté el análisis agrupando por IP (cuantificando el *proxy* MAC en B2). |
| 5 | **Diagnóstico de ~250 SNIs sin DNS previo (puerto 53)** | La hipótesis inicial apuntaba a un uso masivo de DNS sobre HTTPS (DoH), pero la consulta C4 arrojó `0` conexiones a resolvedores DoH conocidos. | Inspeccioné manualmente `home-00.pcap` (paquete `#135`) y localicé anuncios ICMPv6 *Router Advertisement* con RDNSS del router Digi, demostrando que los clientes resolvían nombres por DNS IPv6 saltándose `dnsmasq`. |
| 6 | **Evaluación de alerta `ET INFO Packed Executable Download`** | Evaluada de forma aislada, la alerta sobre `5.188.126.61:80` sugería una posible descarga maliciosa en `pc-1`. | Seguí manualmente el UID de sesión a través de `http.log`, `files.log`, `pe.log` y los paquetes `#56010–#56019` del `.pcap`, comprobando que se trataba de una actualización delta legítima y firmada de Windows Defender (`4.au.download.windowsupdate.com`). |
| 7 | **Auditoría de privacidad y anonimización (Regla 13)** | Los primeros borradores arrastraban nombres literales de host (`DESKTOP-NVTNDPK`) y etiquetas mDNS de estancias del hogar. | Revisé manualmente todas las tablas, gráficas, consultas SQL y capturas de NetworkMiner, sustituyendo cualquier identificador real por alias genéricos (`phone-1`, `laptop-1`, etc.) y agrupando los destinos personales por categorías. |
