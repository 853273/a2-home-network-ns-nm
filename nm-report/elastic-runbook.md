# Guía de Ejecución en Guacamole (`d12-elastic-153` y Kibana) — Partes 7 y 8 (NM)

> `a2\home-logs.zip` (3,59 MB, sin `pcap`) **ya está generado y listo para subir**.
> Sigue estos pasos en orden y guarda/copia las salidas de consola (y capturas si quieres incluirlas en el informe) para completar las cifras exactas de Elastic en `NM_Report_A2.md`.

---

## Paso 1 — Subir `home-logs.zip` a `d12-elastic-153` (Parte 7, Paso 2)
1. Abre la conexión SSH a `d12-elastic-153` en Guacamole.
2. Pulsa `Ctrl+Alt+Shift` → *Devices* → doble clic en `root` → **Upload Files** → selecciona `a2\home-logs.zip`.
3. Cierra el menú con `Ctrl+Alt+Shift` y ejecuta en la terminal de `d12-elastic-153`:

```bash
cd /root
unzip -o home-logs.zip -d /var/lib/
ls -la /var/lib/a2-data /var/lib/a2-data/capture-20261214-0247
```

---

## Paso 2 — Arrancar el stack, añadir integraciones Zeek y Suricata, y quitar ILM `lab-7d` (Parte 7, Paso 3)

Arranca el stack como en Lab 5 y carga las funciones de ayuda:

```bash
source ~/lab5.sh

kb -X POST $KB/api/fleet/package_policies -d '{
  "name": "home-zeek", "namespace": "home",
  "policy_id": "fleet-server-policy",
  "package": {"name": "zeek", "version": "5.0.1"},
  "inputs": {"zeek-logfile": {"vars": {
    "base_paths": ["/var/lib/a2-data/capture-*/zeek"]}}}}' | jq .item.name

kb -X POST $KB/api/fleet/epm/packages/suricata/2.27.1 -d '{}' > /dev/null

kb -X POST $KB/api/fleet/package_policies -d '{
  "name": "home-suricata", "namespace": "home",
  "policy_id": "fleet-server-policy",
  "package": {"name": "suricata", "version": "2.27.1"},
  "inputs": {"suricata-logfile": {"streams": {"suricata.eve": {"vars": {
    "paths": ["/var/lib/a2-data/capture-*/suricata/eve.json"]}}}}}}' | jq .item.name
```

Espera 2–3 minutos y comprueba los conteos:

```bash
esql 'FROM logs-*-home | STATS docs = COUNT(*) BY data_stream.dataset | SORT docs DESC'
wc -l /var/lib/a2-data/capture-*/zeek/conn.log
```
*Valores esperados:* `zeek.connection = 11739`, `zeek.dns = 21766`, `zeek.ssl = 1577`, `zeek.http = 208`, `zeek.dhcp = 75`, `zeek.files = 151`, `suricata.eve ≈ 18039` (sin eventos `stats`).

**¡CRÍTICO! Quitar la política ILM `lab-7d` en cuanto los conteos cuadren:**

```bash
es -X POST "$ES/.ds-logs-*-home-*/_ilm/remove" | jq -c
es "$ES/.ds-logs-*-home-*/_ilm/explain" | jq '[.indices[] | select(.managed)] | length'
```
Debe devolver `"has_failures":false` y `0`.

---

## Paso 3 — Cargar `home-traffic` y ejecutar consultas de capacidad (Parte 7, Pasos 4–5)

```bash
es -X PUT "$ES/home-traffic" -d '{"mappings": {"properties": {
  "@timestamp": {"type": "date"}, "bytes": {"type": "long"},
  "capture": {"type": "keyword"}}}}'; echo

for f in /var/lib/a2-data/capture-*/traffic.csv; do
  c=$(basename "$(dirname "$f")")
  tail -n +2 "$f" | awk -F, -v c="$c" '{print "{\"index\":{}}";
    printf "{\"@timestamp\":\"%s\",\"bytes\":%s,\"capture\":\"%s\"}\n", $1, $2, c}'
done > home-traffic.ndjson

es -X POST "$ES/home-traffic/_bulk?refresh=true" \
  --data-binary @home-traffic.ndjson | jq -c '{errors, n: (.items | length)}'
```
*Esperado:* `{"errors":false,"n":588}`.

Ahora ejecuta las consultas de capacidad y copia la salida:

```bash
echo "=== 7.2 home-traffic summary ==="
esql 'FROM home-traffic
  | EVAL mbps = bytes * 8 / 60 / 1000000.0
  | STATS minutes = COUNT(*), avg = ROUND(AVG(mbps), 2),
          p95 = ROUND(PERCENTILE(mbps, 95), 2), peak = ROUND(MAX(mbps), 2)'

echo "=== 7.4 top 5 minutes (home-traffic) ==="
esql 'FROM home-traffic | EVAL mbps = ROUND(bytes * 8 / 60 / 1000000.0, 2)
  | SORT mbps DESC | KEEP @timestamp, capture, mbps | LIMIT 5'

echo "=== 7.5 hourly MB (home-traffic) ==="
esql 'FROM home-traffic
  | STATS mb = ROUND(SUM(bytes) / 1000000.0, 1)
    BY hour = BUCKET(@timestamp, 1 hour) | SORT hour'

echo "=== 7.6 Zeek capacity comparison ==="
esql 'FROM logs-zeek.connection-home
  | EVAL b = COALESCE(source.bytes, 0) + COALESCE(destination.bytes, 0)
  | STATS bytes = SUM(b) BY minute = BUCKET(@timestamp, 1 minute)
  | EVAL mbps = bytes * 8 / 60 / 1000000.0
  | STATS minutes = COUNT(*), avg = ROUND(AVG(mbps), 2),
          p95 = ROUND(PERCENTILE(mbps, 95), 2), peak = ROUND(MAX(mbps), 2)'

echo "=== 7.7 Top 5 Zeek minutes ==="
esql 'FROM logs-zeek.connection-home
  | EVAL b = COALESCE(source.bytes, 0) + COALESCE(destination.bytes, 0)
  | STATS bytes = SUM(b) BY minute = BUCKET(@timestamp, 1 minute)
  | EVAL mbps = ROUND(bytes * 8 / 60 / 1000000.0, 2)
  | SORT mbps DESC | LIMIT 5'

echo "=== 7.8 Download vs Upload split (Zeek IPv4->Internet) ==="
esql 'FROM logs-zeek.connection-home
  | WHERE CIDR_MATCH(source.ip, "192.168.1.0/24")
      AND NOT CIDR_MATCH(destination.ip, "192.168.1.0/24", "224.0.0.0/4", "255.255.255.255/32")
  | STATS up_bytes = SUM(COALESCE(source.bytes, 0)),
          dn_bytes = SUM(COALESCE(destination.bytes, 0))
    BY minute = BUCKET(@timestamp, 1 minute)
  | EVAL up_mbps = up_bytes * 8 / 60 / 1000000.0,
         dn_mbps = dn_bytes * 8 / 60 / 1000000.0
  | STATS active_minutes = COUNT(*),
          up_total_mb = ROUND(SUM(up_bytes) / 1000000.0, 2),
          dn_total_mb = ROUND(SUM(dn_bytes) / 1000000.0, 2),
          up_avg = ROUND(AVG(up_mbps), 3), up_p95 = ROUND(PERCENTILE(up_mbps, 95), 3), up_peak = ROUND(MAX(up_mbps), 2),
          dn_avg = ROUND(AVG(dn_mbps), 3), dn_p95 = ROUND(PERCENTILE(dn_mbps, 95), 3), dn_peak = ROUND(MAX(dn_mbps), 2)'
```

---

## Paso 4 — Crear el índice lookup `home-devices` (Parte 8, Pasos 1–2)

Primero comprueba el formato exacto de `source.mac` en Elastic (minúsculas con `:` o mayúsculas con `-`):

```bash
esql 'FROM logs-zeek.connection-home | WHERE source.mac IS NOT NULL
  | STATS conns = COUNT(*), first_seen = MIN(@timestamp)
    BY source.mac, source.ip
  | SORT conns DESC | LIMIT 15'
```
*(Si `source.mac` apareciera en formato `AA-BB-CC-DD-EE-FF`, avísame antes de cargar el CSV; en `zeek 5.0.1` del enunciado aparece en minúsculas con `:` como `bc:24:11:78:4c:59`.)*

Crea el índice `home-devices`:

```bash
es -X PUT "$ES/home-devices" -d '{
  "settings": { "index.mode": "lookup", "number_of_replicas": 0 },
  "mappings": { "properties": {
    "source.ip":   { "type": "ip" },
    "device.mac":  { "type": "keyword" },
    "device.name": { "type": "keyword" },
    "device.type": { "type": "keyword" } } } }'; echo
```

**Carga inicial (solo los 7 equipos DHCP + router + equipo de captura — 16 filas):**
Dejamos fuera intencionadamente los 5 equipos domóticos sin *lease* DHCP para que la regla `home-unknown-device` se dispare de forma realista en el Paso 6, y luego los añadimos para ver su recuperación (`recovered`).

```bash
cat > /root/home-devices-initial.csv <<'EOF'
192.168.1.1,d8:e8:44:b3:f0:30,isp-router,router
192.168.1.145,cc:28:aa:da:e6:f0,capture-pc,pc
192.168.1.188,54:8d:5a:15:0b:3a,pc-1,pc
192.168.1.237,04:13:7a:c8:c0:59,phone-1,phone
192.168.1.231,04:13:7a:c8:c0:59,phone-1,phone
192.168.1.232,04:13:7a:c8:c0:59,phone-1,phone
192.168.1.233,04:13:7a:c8:c0:59,phone-1,phone
192.168.1.234,04:13:7a:c8:c0:59,phone-1,phone
192.168.1.235,04:13:7a:c8:c0:59,phone-1,phone
192.168.1.174,0c:0f:d8:df:88:c7,laptop-1,laptop
192.168.1.180,5e:b1:a0:de:9a:e8,phone-2,phone
192.168.1.236,e4:43:cf:fa:d7:6c,extender-1,network
192.168.1.143,e4:43:cf:fa:d7:6c,extender-1,network
192.168.1.182,70:89:76:b0:73:49,iot-tuya-1,iot
192.168.1.137,70:89:76:b0:73:49,iot-tuya-1,iot
192.168.1.205,d8:44:89:5c:80:bd,bulb-1,iot
EOF

jq -R -c 'split(",") | {index: {}},
  {"source.ip": (if .[0] == "" then null else .[0] end),
   "device.mac": .[1], "device.name": .[2], "device.type": .[3]}' \
  /root/home-devices-initial.csv > /root/home-devices.ndjson

es -X POST "$ES/home-devices/_bulk?refresh=true" \
  --data-binary @/root/home-devices.ndjson | jq -c '{errors, n: (.items | length)}'
```

---

## Paso 5 — Crear las dos reglas en Kibana (Parte 8, Paso 4)

En Kibana: **Stack Management → Rules → Create rule** (tipo **Elasticsearch query**, lenguaje **ES|QL**, campo temporal **`@timestamp`**, comprobar cada **1 minute**, ventana temporal **30 days**, conector **`lab-alerts`** en *On status changes* para *query matched/fired* y *recovered*).

### Regla 1: `home-unknown-device`
- **ES|QL:**
```sql
FROM logs-zeek.connection-home
| WHERE source.mac IS NOT NULL
| EVAL device.mac = source.mac
| LOOKUP JOIN home-devices ON device.mac
| WHERE device.name IS NULL
| STATS first_seen = MIN(@timestamp), conns = COUNT(*) BY source.mac
```
- **Condición:** `IS ABOVE 0`
- **Documento `fired` (`lab-alerts`):**
```json
{ "event.provider": "kibana", "event.action": "fired",
  "rule.name": "{{rule.name}}", "alert.severity": "high",
  "alert.value": "{{context.value}}",
  "message": "{{#context.hits}}{{_source.source.mac}} {{/context.hits}}" }
```
- **Documento `recovered` (`lab-alerts`):**
```json
{ "event.provider": "kibana", "event.action": "recovered",
  "rule.name": "{{rule.name}}", "alert.severity": "high",
  "alert.value": "0",
  "message": "All MAC addresses are now inventoried in home-devices" }
```

### Regla 2: `home-night-traffic`
- **ES|QL:**
```sql
FROM logs-zeek.connection-home
| WHERE DATE_EXTRACT("HOUR_OF_DAY", @timestamp) < 6
| LOOKUP JOIN home-devices ON source.ip
| EVAL mb = (COALESCE(source.bytes, 0) + COALESCE(destination.bytes, 0)) / 1000000.0
| STATS mb = ROUND(SUM(mb), 1) BY device.name
| WHERE mb > 10
```
- **Condición:** `IS ABOVE 0`
- **Documento `fired` (`lab-alerts`)** *(ojo: en el enunciado faltaba una llave `{` en `{{#context.hits}}`, aquí está corregido)*:
```json
{ "event.provider": "kibana", "event.action": "fired",
  "rule.name": "{{rule.name}}", "alert.severity": "warning",
  "alert.value": "{{context.value}}",
  "message": "{{#context.hits}}{{_source.device.name}}: {{_source.mb}} MB; {{/context.hits}}" }
```
- **Documento `recovered` (`lab-alerts`):**
```json
{ "event.provider": "kibana", "event.action": "recovered",
  "rule.name": "{{rule.name}}", "alert.severity": "warning",
  "alert.value": "0",
  "message": "No device exceeds the night traffic threshold" }
```

---

## Paso 6 — Disparo (`fired`), remediación y recuperación (`recovered`) (Parte 8, Paso 5)

1. Espera ~1–2 minutos a que ambas reglas se disparen y comprueba `lab-alerts`:
```bash
esql 'FROM lab-alerts | WHERE rule.name LIKE "home-*"
  | KEEP @timestamp, event.action, rule.name, alert.value, message
  | SORT @timestamp'
```
*Esperado:*
- `home-unknown-device` (`fired`, `alert.value = 5`): lista las 5 MACs de los dispositivos domóticos sin *lease* (`48:87:b8:a0:6e:51`, `3a:75:6a:63:70:c7`, `0c:dc:91:86:7c:bf`, `dc:e5:5b:73:e1:4a`, `00:f6:20:f6:47:64`).
- `home-night-traffic` (`fired`, `alert.value = 1`): `laptop-1: 11.5 MB;` (o `11.9 MB;`).

2. **Remedia `home-unknown-device`** cargando el inventario completo (21 filas, las 14 MACs):
```bash
cat > /root/home-devices.csv <<'EOF'
192.168.1.1,d8:e8:44:b3:f0:30,isp-router,router
192.168.1.145,cc:28:aa:da:e6:f0,capture-pc,pc
192.168.1.188,54:8d:5a:15:0b:3a,pc-1,pc
192.168.1.237,04:13:7a:c8:c0:59,phone-1,phone
192.168.1.231,04:13:7a:c8:c0:59,phone-1,phone
192.168.1.232,04:13:7a:c8:c0:59,phone-1,phone
192.168.1.233,04:13:7a:c8:c0:59,phone-1,phone
192.168.1.234,04:13:7a:c8:c0:59,phone-1,phone
192.168.1.235,04:13:7a:c8:c0:59,phone-1,phone
192.168.1.174,0c:0f:d8:df:88:c7,laptop-1,laptop
192.168.1.180,5e:b1:a0:de:9a:e8,phone-2,phone
192.168.1.236,e4:43:cf:fa:d7:6c,extender-1,network
192.168.1.143,e4:43:cf:fa:d7:6c,extender-1,network
192.168.1.182,70:89:76:b0:73:49,iot-tuya-1,iot
192.168.1.137,70:89:76:b0:73:49,iot-tuya-1,iot
192.168.1.205,d8:44:89:5c:80:bd,bulb-1,iot
192.168.1.128,48:87:b8:a0:6e:51,tv-living-room,tv
192.168.1.130,3a:75:6a:63:70:c7,chromecast-bedroom,media
192.168.1.131,0c:dc:91:86:7c:bf,speaker-echo,iot
192.168.1.132,dc:e5:5b:73:e1:4a,nest-hub,iot
192.168.1.134,00:f6:20:f6:47:64,speaker-google-home,iot
EOF

es -X POST "$ES/home-devices/_delete_by_query?refresh=true" -d '{"query": {"match_all": {}}}' | jq -c '{deleted}'
jq -R -c 'split(",") | {index: {}},
  {"source.ip": (if .[0] == "" then null else .[0] end),
   "device.mac": .[1], "device.name": .[2], "device.type": .[3]}' \
  /root/home-devices.csv > /root/home-devices.ndjson
es -X POST "$ES/home-devices/_bulk?refresh=true" \
  --data-binary @/root/home-devices.ndjson | jq -c '{errors, n: (.items | length)}'
```

3. **Remedia `home-night-traffic`** (opcional pero recomendable para ver también su `recovered`): edita la regla en Kibana cambiando `WHERE mb > 10` a `WHERE mb > 15` (ajustando el umbral por encima de la actualización nocturna legítima de McAfee de `11,5–11,9 MB`).
4. Espera ~1–2 minutos y vuelve a ejecutar `lab-alerts`:
```bash
esql 'FROM lab-alerts | WHERE rule.name LIKE "home-*"
  | KEEP @timestamp, event.action, rule.name, alert.value, message
  | SORT @timestamp'
```
5. **Desactiva ambas reglas** en Kibana (*Stack Management → Rules → Disable*) para que no sigan corriendo cada minuto.

---

## Paso 7 — Consultas finales de Parte 8 (Paso 3 y Preguntas 7.1 / 7.3) sobre el inventario completo

```bash
echo "=== 8.2 Traffic by device (LOOKUP JOIN ON source.ip) ==="
esql 'FROM logs-zeek.connection-home
  | LOOKUP JOIN home-devices ON source.ip
  | EVAL mb = (COALESCE(source.bytes, 0) + COALESCE(destination.bytes, 0)) / 1000000.0
  | STATS mb = ROUND(SUM(mb), 2), conns = COUNT(*) BY device.name, device.type
  | SORT mb DESC'

echo "=== 8.3 Traffic by device.type ==="
esql 'FROM logs-zeek.connection-home
  | LOOKUP JOIN home-devices ON source.ip
  | EVAL mb = (COALESCE(source.bytes, 0) + COALESCE(destination.bytes, 0)) / 1000000.0
  | STATS mb = ROUND(SUM(mb), 2), conns = COUNT(*) BY device.type
  | SORT mb DESC'

echo "=== 8.5 Top 20 TLS SNI by device ==="
esql 'FROM logs-zeek.ssl-home
  | LOOKUP JOIN home-devices ON source.ip
  | STATS n = COUNT(*) BY device.name, zeek.ssl.server.name
  | SORT n DESC | LIMIT 20'

echo "=== 8.6 Q7.1 Experiment: LOOKUP JOIN ON device.mac ==="
esql 'FROM logs-zeek.connection-home
  | WHERE source.mac IS NOT NULL
  | EVAL device.mac = source.mac
  | LOOKUP JOIN home-devices ON device.mac
  | EVAL mb = (COALESCE(source.bytes, 0) + COALESCE(destination.bytes, 0)) / 1000000.0
  | STATS mb = ROUND(SUM(mb), 2), conns = COUNT(*) BY device.name, device.type
  | SORT mb DESC'

echo "=== 8.7 Q7.3 Breakdown of device.name = null ==="
esql 'FROM logs-zeek.connection-home
  | LOOKUP JOIN home-devices ON source.ip
  | WHERE device.name IS NULL
  | EVAL mb = (COALESCE(source.bytes, 0) + COALESCE(destination.bytes, 0)) / 1000000.0
  | STATS mb = ROUND(SUM(mb), 3), conns = COUNT(*) BY source.ip, source.mac
  | SORT mb DESC | LIMIT 15'
```
