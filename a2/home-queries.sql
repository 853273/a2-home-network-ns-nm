-- ============================================================================
-- Assignment 2 (Network Security) — Home Network Analysis Queries (DuckDB)
-- Run from the a2/ folder:
--   .\duckdb.exe home.duckdb
--   .read home-queries.sql
-- ============================================================================

-- Force UTC so to_timestamp(ts) always formats consistently in UTC
-- (Spain winter local time CET = UTC+1, obtained by adding 3600 seconds)
SET TimeZone = 'UTC';

-- ----------------------------------------------------------------------------
-- 0. VIEWS OVER ZEEK AND SURICATA LOGS
-- ----------------------------------------------------------------------------
CREATE OR REPLACE VIEW conn AS
SELECT * FROM read_json_auto('a2-data/capture-*/zeek/conn.log', union_by_name=true);

CREATE OR REPLACE VIEW dns AS
SELECT * FROM read_json_auto('a2-data/capture-*/zeek/dns.log', union_by_name=true);

CREATE OR REPLACE VIEW ssl AS
SELECT * FROM read_json_auto('a2-data/capture-*/zeek/ssl.log', union_by_name=true);

CREATE OR REPLACE VIEW quic AS
SELECT * FROM read_json_auto('a2-data/capture-*/zeek/quic.log', union_by_name=true);

CREATE OR REPLACE VIEW http AS
SELECT * FROM read_json_auto('a2-data/capture-*/zeek/http.log', union_by_name=true);

CREATE OR REPLACE VIEW dhcp AS
SELECT * FROM read_json_auto('a2-data/capture-*/zeek/dhcp.log', union_by_name=true);

CREATE OR REPLACE VIEW files AS
SELECT * FROM read_json_auto('a2-data/capture-*/zeek/files.log', union_by_name=true);

CREATE OR REPLACE VIEW pe AS
SELECT * FROM read_json_auto('a2-data/capture-*/zeek/pe.log', union_by_name=true);

CREATE OR REPLACE VIEW ntp AS
SELECT * FROM read_json_auto('a2-data/capture-*/zeek/ntp.log', union_by_name=true);

CREATE OR REPLACE VIEW notice AS
SELECT * FROM read_json_auto('a2-data/capture-*/zeek/notice.log', union_by_name=true);

CREATE OR REPLACE VIEW eve AS
SELECT * FROM read_json_auto('a2-data/capture-*/suricata/eve.json', union_by_name=true, maximum_object_size=33554432);

-- View of every DHCP lease granted by the capture laptop (parsed from dnsmasq.log DHCPACK lines)
CREATE OR REPLACE VIEW devices AS
WITH raw AS (
    SELECT column0 AS line
    FROM read_csv('a2-data/dnsmasq.log', delim='\x00', header=false, columns={'column0': 'VARCHAR'})
    WHERE column0 LIKE '%DHCPACK(%'
),
parsed AS (
    SELECT
        regexp_extract(line, '^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})', 1) AS ts_str,
        regexp_extract(line, 'DHCPACK\([^)]+\)\s+(\S+)\s+(\S+)\s*(.*)$', 1) AS ip,
        lower(regexp_extract(line, 'DHCPACK\([^)]+\)\s+(\S+)\s+(\S+)\s*(.*)$', 2)) AS mac,
        NULLIF(trim(regexp_extract(line, 'DHCPACK\([^)]+\)\s+(\S+)\s+(\S+)\s*(.*)$', 3)), '') AS name
    FROM raw
)
SELECT
    mac,
    ip,
    COALESCE(name, '(unnamed)') AS name,
    MIN(ts_str) AS first_lease_utc,
    MAX(ts_str) AS last_lease_utc,
    COUNT(*) AS ack_count
FROM parsed
WHERE ip != ''
GROUP BY mac, ip, COALESCE(name, '(unnamed)')
ORDER BY first_lease_utc;

-- ============================================================================
-- PART A — BASE QUERIES (Section 9.3)
-- ============================================================================

-- A1. Devices that obtained a DHCP lease from the laptop
SELECT '=== A1. DHCP DEVICES ===' AS section;
SELECT * FROM devices;

-- A2. Traffic per source IP address (payload MB and IP MB)
SELECT '=== A2. TRAFFIC PER DEVICE (BY ORIGIN IP) ===' AS section;
SELECT
    "id.orig_h" AS ip,
    COUNT(*) AS conns,
    ROUND(SUM(COALESCE(orig_bytes, 0)) / 1e6, 3) AS upload_mb,
    ROUND(SUM(COALESCE(resp_bytes, 0)) / 1e6, 3) AS download_mb,
    ROUND(SUM(COALESCE(orig_bytes, 0) + COALESCE(resp_bytes, 0)) / 1e6, 3) AS total_mb,
    strftime(to_timestamp(MIN(ts)), '%H:%M:%S') AS first_seen_utc,
    strftime(to_timestamp(MAX(ts)), '%H:%M:%S') AS last_seen_utc
FROM conn
GROUP BY "id.orig_h"
ORDER BY total_mb DESC
LIMIT 25;

-- A3. Top 5 TLS server names (SNI) per device
SELECT '=== A3. TOP 5 TLS SERVER NAMES PER DEVICE ===' AS section;
WITH ranked AS (
    SELECT
        "id.orig_h" AS ip,
        server_name,
        COUNT(*) AS conns,
        ROW_NUMBER() OVER (PARTITION BY "id.orig_h" ORDER BY COUNT(*) DESC) AS rn
    FROM ssl
    WHERE server_name IS NOT NULL
    GROUP BY "id.orig_h", server_name
)
SELECT ip, server_name, conns
FROM ranked
WHERE rn <= 5
ORDER BY ip, rn;

-- A4. Activity per hour (UTC and Spain local time UTC+1) across all devices
SELECT '=== A4. ACTIVITY PER HOUR (ALL TRAFFIC) ===' AS section;
SELECT
    strftime(to_timestamp(ts), '%Y-%m-%d %H:00') AS hour_utc,
    strftime(to_timestamp(ts + 3600), '%H:00') AS hour_cet,
    COUNT(*) AS conns,
    ROUND(SUM(COALESCE(orig_bytes, 0) + COALESCE(resp_bytes, 0)) / 1e6, 3) AS total_mb
FROM conn
GROUP BY hour_utc, hour_cet
ORDER BY hour_utc;

-- A5. Suricata alerts summary
SELECT '=== A5. SURICATA ALERTS SUMMARY ===' AS section;
SELECT
    alert.signature AS signature,
    alert.category AS category,
    alert.severity AS severity,
    COUNT(*) AS alerts,
    STRING_AGG(DISTINCT src_ip || ' -> ' || dest_ip || ':' || CAST(dest_port AS VARCHAR), ', ') AS flows
FROM eve
WHERE event_type = 'alert'
GROUP BY alert.signature, alert.category, alert.severity
ORDER BY alerts DESC;

-- ============================================================================
-- PART B — MINIMUM LEVEL: FULL INVENTORY, HOURLY BREAKDOWN, MAC PROXY EFFECT
-- ============================================================================

-- B1. All local Layer-2 MAC addresses observed in conn.log (including non-DHCP devices)
SELECT '=== B1. ALL OBSERVED MACs & THEIR IPs (INCL. NON-DHCP DEVICES) ===' AS section;
SELECT
    lower(orig_l2_addr) AS mac,
    COUNT(*) AS conns,
    ROUND(SUM(COALESCE(orig_bytes, 0) + COALESCE(resp_bytes, 0)) / 1e6, 3) AS total_mb,
    strftime(to_timestamp(MIN(ts)), '%H:%M:%S') AS first_utc,
    strftime(to_timestamp(MAX(ts)), '%H:%M:%S') AS last_utc,
    STRING_AGG(DISTINCT "id.orig_h", ', ' ORDER BY "id.orig_h") AS ips_seen
FROM conn
WHERE orig_l2_addr IS NOT NULL
GROUP BY lower(orig_l2_addr)
ORDER BY total_mb DESC;

-- B2. Quantifying the TP-Link RE505X L2 MAC-proxy effect (traffic per IP split by own MAC vs extender MAC)
SELECT '=== B2. EXTENDER L2 MAC-PROXY IMPACT PER DEVICE IP ===' AS section;
WITH ext AS (
    SELECT lower(mac) AS ext_mac
    FROM devices
    WHERE name = 'RE505X'
    LIMIT 1
)
SELECT
    c."id.orig_h" AS ip,
    COUNT(*) FILTER (WHERE lower(c.orig_l2_addr) != e.ext_mac) AS own_mac_conns,
    ROUND(SUM(COALESCE(c.orig_bytes, 0) + COALESCE(c.resp_bytes, 0)) FILTER (WHERE lower(c.orig_l2_addr) != e.ext_mac) / 1e6, 3) AS own_mac_mb,
    COUNT(*) FILTER (WHERE lower(c.orig_l2_addr) = e.ext_mac) AS extender_mac_conns,
    ROUND(SUM(COALESCE(c.orig_bytes, 0) + COALESCE(c.resp_bytes, 0)) FILTER (WHERE lower(c.orig_l2_addr) = e.ext_mac) / 1e6, 3) AS extender_mac_mb
FROM conn c, ext e
WHERE c."id.orig_h" LIKE '192.168.1.%'
  AND c."id.orig_h" NOT IN ('192.168.1.236', '192.168.1.143')
GROUP BY c."id.orig_h"
HAVING extender_mac_conns > 0
ORDER BY (COALESCE(own_mac_mb, 0) + COALESCE(extender_mac_mb, 0)) DESC;

-- B3. Hourly traffic (MB) and connection count per DHCP-leased device
SELECT '=== B3. HOURLY ACTIVITY PER DHCP DEVICE ===' AS section;
SELECT
    "id.orig_h" AS ip,
    strftime(to_timestamp(ts), '%H') AS hour_utc,
    strftime(to_timestamp(ts + 3600), '%H') AS hour_cet,
    COUNT(*) AS conns,
    ROUND(SUM(COALESCE(orig_bytes, 0) + COALESCE(resp_bytes, 0)) / 1e6, 3) AS total_mb
FROM conn
WHERE "id.orig_h" IN (SELECT DISTINCT ip FROM devices)
GROUP BY "id.orig_h", hour_utc, hour_cet
ORDER BY "id.orig_h", hour_utc;

-- B4. Destination categories per DHCP device (joining conn with ssl, quic, and http)
SELECT '=== B4. DESTINATION CATEGORIES PER DEVICE ===' AS section;
WITH labeled AS (
    SELECT
        c.uid,
        c."id.orig_h" AS ip,
        c."id.resp_h" AS resp_h,
        c."id.resp_p" AS resp_p,
        c.proto,
        c.service,
        COALESCE(c.orig_bytes, 0) + COALESCE(c.resp_bytes, 0) AS bytes,
        LOWER(COALESCE(s.server_name, q.server_name, h.host)) AS domain
    FROM conn c
    LEFT JOIN (SELECT uid, ANY_VALUE(server_name) AS server_name FROM ssl WHERE server_name IS NOT NULL GROUP BY uid) s ON c.uid = s.uid
    LEFT JOIN (SELECT uid, ANY_VALUE(server_name) AS server_name FROM quic WHERE server_name IS NOT NULL GROUP BY uid) q ON c.uid = q.uid
    LEFT JOIN (SELECT uid, ANY_VALUE(host) AS host FROM http WHERE host IS NOT NULL GROUP BY uid) h ON c.uid = h.uid
    WHERE c."id.orig_h" IN (SELECT DISTINCT ip FROM devices)
)
SELECT
    ip,
    CASE
        WHEN domain IS NULL AND (resp_p IN (53, 67, 123, 1900, 5353, 6667, 20002) OR proto = 'icmp') THEN 'Network / Local Control'
        WHEN domain IS NULL AND resp_h LIKE '192.168.1.%' AND resp_p IN (8009, 32226) THEN 'Local Casting (Google Cast TLS)'
        WHEN domain IS NULL THEN 'Encrypted / Direct IP (No SNI)'
        WHEN regexp_matches(domain, 'windowsupdate|delivery\.mp\.microsoft|mcafee|lenovo|gdmf\.apple|ocsp\.|crl\.|update') THEN 'OS & Software Updates / Security'
        WHEN regexp_matches(domain, 'tiktok|nflx|netflix|youtube|googlevideo|spotify') THEN 'Video & Audio Streaming'
        WHEN regexp_matches(domain, 'unizar\.es|moodle') THEN 'University / Education'
        WHEN regexp_matches(domain, 'instagram|fbcdn|whatsapp|twitter|twimg|x\.com|snap|blablacar') THEN 'Social Media & Messaging'
        WHEN regexp_matches(domain, 'steam|overwolf|nvidia|niantic') THEN 'Gaming & GPU Services'
        WHEN regexp_matches(domain, 'adobe|autodesk|hpsmart|microsoft\.com|live\.com|msftconnecttest|msedge') THEN 'Productivity & Vendor Cloud'
        WHEN regexp_matches(domain, 'apple\.com|icloud\.com|aaplimg\.com|apple-dns|edge\.apple') THEN 'Apple OS & iCloud Services'
        WHEN regexp_matches(domain, 'tplinknbu|lifeaiot|ntp\.org') THEN 'IoT & Smart-Home Cloud'
        WHEN regexp_matches(domain, 'doubleclick|googlesyndication|analytics|telemetry|omtrdc|datadome|sstats\.|events\.data|events\.gfe') THEN 'Advertising & Telemetry'
        ELSE 'Other Web / App Services'
    END AS category,
    COUNT(*) AS conns,
    ROUND(SUM(bytes) / 1e6, 3) AS total_mb
FROM labeled
GROUP BY ip, category
ORDER BY ip, total_mb DESC;

-- B5. Identifying non-DHCP local devices via authoritative mDNS announcements (port 5353)
SELECT '=== B5. NON-DHCP LOCAL DEVICES IDENTIFIED VIA mDNS ===' AS section;
SELECT
    "id.orig_h" AS ip,
    COUNT(*) AS mdns_packets,
    LIST(DISTINCT query ORDER BY query)[:5] AS sample_mdns_names
FROM dns
WHERE "id.resp_p" = 5353
  AND "id.orig_h" LIKE '192.168.1.%'
  AND "id.orig_h" NOT IN (SELECT DISTINCT ip FROM devices)
GROUP BY "id.orig_h"
ORDER BY "id.orig_h";

-- ============================================================================
-- PART C — STANDARD LEVEL: NIGHT ACTIVITY, NAMES (DNS vs SNI), RHYTHMS
-- ============================================================================

-- C1. Night activity (02:47–06:00 UTC = 03:47–07:00 CET)
SELECT '=== C1. NIGHT ACTIVITY (02:47 - 06:00 UTC / 03:47 - 07:00 CET) ===' AS section;
SELECT
    "id.orig_h" AS ip,
    COUNT(*) AS conns,
    ROUND(SUM(COALESCE(orig_bytes, 0)) / 1e6, 3) AS up_mb,
    ROUND(SUM(COALESCE(resp_bytes, 0)) / 1e6, 3) AS dn_mb,
    ROUND(SUM(COALESCE(orig_bytes, 0) + COALESCE(resp_bytes, 0)) / 1e6, 3) AS total_mb,
    STRING_AGG(DISTINCT COALESCE(service, proto || '/' || CAST("id.resp_p" AS VARCHAR)), ', ') AS services
FROM conn
WHERE strftime(to_timestamp(ts), '%H') IN ('02', '03', '04', '05')
GROUP BY "id.orig_h"
HAVING total_mb >= 0.01 OR "id.orig_h" IN (SELECT DISTINCT ip FROM devices)
ORDER BY total_mb DESC;

-- C2. Night activity breakdown of laptop-1 (192.168.1.174) — biggest overnight talker
SELECT '=== C2. OVERNIGHT CONNECTIONS OF LAPTOP-1 (192.168.1.174) ===' AS section;
SELECT
    strftime(to_timestamp(c.ts), '%H:%M:%S') AS time_utc,
    strftime(to_timestamp(c.ts + 3600), '%H:%M:%S') AS time_cet,
    c."id.resp_h" AS dest_ip,
    c."id.resp_p" AS dest_port,
    COALESCE(s.server_name, h.host, c.service) AS target,
    ROUND((COALESCE(c.orig_bytes, 0) + COALESCE(c.resp_bytes, 0)) / 1e6, 3) AS total_mb
FROM conn c
LEFT JOIN (SELECT uid, ANY_VALUE(server_name) AS server_name FROM ssl GROUP BY uid) s ON c.uid = s.uid
LEFT JOIN (SELECT uid, ANY_VALUE(host) AS host FROM http GROUP BY uid) h ON c.uid = h.uid
WHERE c."id.orig_h" = '192.168.1.174'
ORDER BY total_mb DESC
LIMIT 12;

-- C3. Names: Compare standard DNS (port 53) queries vs TLS/QUIC SNI per device
SELECT '=== C3. DNS (PORT 53) vs TLS/QUIC SNI COMPARISON PER DEVICE ===' AS section;
WITH all_sni AS (
    SELECT "id.orig_h" AS ip, LOWER(server_name) AS domain FROM ssl WHERE server_name IS NOT NULL
    UNION
    SELECT "id.orig_h" AS ip, LOWER(server_name) AS domain FROM quic WHERE server_name IS NOT NULL
),
dns53 AS (
    SELECT DISTINCT "id.orig_h" AS ip, RTRIM(LOWER(query), '.') AS domain
    FROM dns
    WHERE "id.resp_p" = 53 AND query IS NOT NULL
)
SELECT
    COALESCE(s.ip, d.ip) AS ip,
    COUNT(DISTINCT s.domain) AS unique_tls_quic_snis,
    COUNT(DISTINCT d.domain) AS unique_dns53_queries,
    COUNT(DISTINCT s.domain) FILTER (WHERE d.domain IS NULL) AS snis_never_asked_via_dns53
FROM all_sni s
FULL OUTER JOIN dns53 d ON s.ip = d.ip AND s.domain = d.domain
GROUP BY COALESCE(s.ip, d.ip)
ORDER BY snis_never_asked_via_dns53 DESC, unique_dns53_queries DESC;

-- C4. Check for bypass DNS (external port 53, DoT port 853, DoH / Apple Private Relay)
SELECT '=== C4. EXTERNAL DNS, DoT (853), AND PRIVATE RELAY / DoH INDICATORS ===' AS section;
SELECT 'external_dns_53' AS indicator, "id.orig_h" AS ip, "id.resp_h" AS target, COUNT(*) AS conns
FROM conn
WHERE "id.resp_p" = 53 AND "id.resp_h" != '192.168.1.145'
GROUP BY "id.orig_h", "id.resp_h"
UNION ALL
SELECT 'dot_853', "id.orig_h", "id.resp_h", COUNT(*)
FROM conn
WHERE "id.resp_p" = 853
GROUP BY "id.orig_h", "id.resp_h"
UNION ALL
SELECT 'doh_or_private_relay_sni', "id.orig_h", server_name, COUNT(*)
FROM ssl
WHERE regexp_matches(LOWER(server_name), 'dns\.google|cloudflare-dns|quad9|doh\.|dns\.apple|mask\.icloud|nextdns')
GROUP BY "id.orig_h", server_name
ORDER BY indicator, conns DESC;

-- C5. Check TLS connections WITHOUT SNI (e.g., IoT device 192.168.1.182 & local Google Cast)
SELECT '=== C5. TLS CONNECTIONS WITHOUT SNI ===' AS section;
SELECT
    "id.orig_h" AS ip,
    "id.resp_h" AS dest_ip,
    "id.resp_p" AS dest_port,
    version,
    validation_status,
    COUNT(*) AS conns
FROM ssl
WHERE server_name IS NULL
GROUP BY "id.orig_h", "id.resp_h", "id.resp_p", version, validation_status
ORDER BY conns DESC;

-- C6. Rhythms: Periodic connections using LAG() inter-arrival time analysis
SELECT '=== C6. RHYTHMS — REGULAR PERIODIC CONNECTIONS ===' AS section;
WITH ordered AS (
    SELECT
        "id.orig_h" AS ip,
        "id.resp_h" AS dest_ip,
        "id.resp_p" AS dest_port,
        proto,
        ts,
        ts - LAG(ts) OVER (PARTITION BY "id.orig_h", "id.resp_h", "id.resp_p", proto ORDER BY ts) AS delta_s
    FROM conn
    WHERE "id.resp_p" NOT IN (5353, 1900)
      AND "id.orig_h" LIKE '192.168.1.%'
)
SELECT
    ip,
    dest_ip,
    dest_port,
    proto,
    COUNT(*) + 1 AS total_events,
    ROUND(MEDIAN(delta_s), 2) AS median_interval_s,
    ROUND(AVG(delta_s), 2) AS mean_interval_s,
    ROUND(STDDEV(delta_s), 2) AS stddev_s,
    ROUND(MIN(delta_s), 2) AS min_s,
    ROUND(MAX(delta_s), 2) AS max_s,
    ROUND((MAX(ts) - MIN(ts)) / 3600.0, 2) AS span_hours
FROM ordered
WHERE delta_s >= 1.0
GROUP BY ip, dest_ip, dest_port, proto
HAVING COUNT(*) >= 10
   AND STDDEV(delta_s) / NULLIF(AVG(delta_s), 0) < 0.6
ORDER BY total_events DESC;

-- C7. Rhythms on TLS/QUIC SNI (e.g., capture laptop IPv6 periodic beacons)
SELECT '=== C7. RHYTHMS — PERIODIC TLS SNI BEACONS ===' AS section;
WITH ordered_ssl AS (
    SELECT
        "id.orig_h" AS ip,
        server_name,
        ts,
        ts - LAG(ts) OVER (PARTITION BY "id.orig_h", server_name ORDER BY ts) AS delta_s
    FROM ssl
    WHERE server_name IS NOT NULL
)
SELECT
    ip,
    server_name,
    COUNT(*) + 1 AS total_events,
    ROUND(MEDIAN(delta_s), 1) AS median_interval_s,
    ROUND(STDDEV(delta_s), 1) AS stddev_s,
    ROUND((MAX(ts) - MIN(ts)) / 3600.0, 2) AS span_hours
FROM ordered_ssl
WHERE delta_s >= 5.0
GROUP BY ip, server_name
HAVING COUNT(*) >= 10
   AND STDDEV(delta_s) / NULLIF(AVG(delta_s), 0) < 0.5
ORDER BY total_events DESC;

-- ============================================================================
-- PART D — ADVANCED LEVEL: CORRELATING SURICATA ALERT TO ZEEK & PCAP
-- ============================================================================

-- D1. Full correlation of "ET INFO Packed Executable Download" across eve -> conn -> http -> files -> pe
SELECT '=== D1. ADVANCED — PACKED EXECUTABLE DOWNLOAD CORRELATION ===' AS section;
SELECT
    strftime(to_timestamp(c.ts), '%Y-%m-%d %H:%M:%S') AS time_utc,
    c.uid,
    c."id.orig_h" AS client_ip,
    c."id.orig_p" AS client_port,
    c.orig_l2_addr AS zeek_orig_mac,
    c."id.resp_h" AS server_ip,
    c."id.resp_p" AS server_port,
    h.host,
    h.method,
    h.uri,
    h.user_agent,
    h.status_code,
    h.response_body_len,
    f.fuid,
    f.mime_type,
    f.total_bytes,
    f.sha256,
    p.os AS pe_os,
    p.machine AS pe_arch,
    p.has_cert_table AS pe_signed,
    strftime(to_timestamp(p.compile_ts), '%Y-%m-%d %H:%M:%S') AS pe_compile_utc
FROM conn c
JOIN http h ON c.uid = h.uid
LEFT JOIN files f ON c.uid = f.uid AND f.mime_type = 'application/x-dosexec'
LEFT JOIN pe p ON f.fuid = p.id
WHERE c."id.resp_h" = '5.188.126.61' AND c."id.orig_p" = 55233
ORDER BY h.ts;

-- D2. Correlating "ET INFO Vulnerable Java Version 1.8.x Detected" in http.log
SELECT '=== D2. VULNERABLE JAVA 1.8.x HTTP REQUESTS ===' AS section;
SELECT
    strftime(to_timestamp(ts), '%H:%M:%S') AS time_utc,
    "id.orig_h" AS client_ip,
    "id.resp_h" AS server_ip,
    host,
    method,
    uri,
    user_agent,
    status_code,
    resp_mime_types
FROM http
WHERE user_agent LIKE 'Java/%'
ORDER BY ts;
