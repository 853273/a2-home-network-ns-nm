# Práctica 2 — Tu Red Doméstica, Vista desde el Cable (NS & NM)

Repositorio con los entregables completos de la **Práctica 2** para las asignaturas de **Network Security (NS)** y **Network Management (NM)**, basados en una captura doméstica continua de **9 h 48 min** (14-12-2026, `02:47:54`–`12:36:30 UTC` / `03:47:54`–`13:36:30 CET`).

---

## Entregables principales

### Network Security (NS) — Partes 1–6
- **Informe PDF (incluye Registro de Uso de IA en la Sección 7):** [`ns-report/NS_Report_A2.pdf`](ns-report/NS_Report_A2.pdf)
- **Fuente Markdown:** [`ns-report/NS_Report_A2.md`](ns-report/NS_Report_A2.md)
- **Consultas SQL (DuckDB, A1–D2):** [`a2/home-queries.sql`](a2/home-queries.sql)
- **Figuras:** [`ns-report/figures/`](ns-report/figures/)

### Network Management (NM) — Partes 1–5, 7 y 8
- **Informe PDF (incluye Registro de Uso de IA en la Sección 6):** [`nm-report/NM_Report_A2.pdf`](nm-report/NM_Report_A2.pdf)
- **Fuente Markdown:** [`nm-report/NM_Report_A2.md`](nm-report/NM_Report_A2.md)
- **Consultas ES|QL y definiciones de reglas de alerta en Kibana:** [`nm-report/nm-queries.esql`](nm-report/nm-queries.esql)
- **Inventario *lookup* anonimizado (`home-devices`):** [`a2/home-devices.csv`](a2/home-devices.csv) (y carga inicial de prueba [`a2/home-devices-initial.csv`](a2/home-devices-initial.csv))
- **Capturas de Kibana y gráficas:** [`nm-report/figures/`](nm-report/figures/)

### Scripts y material auxiliar
- Script de pasarela y captura: [`a2/a2-gateway.sh`](a2/a2-gateway.sh)
- Guía de ejecución en `d12-elastic-153` / Kibana: [`nm-report/elastic-runbook.md`](nm-report/elastic-runbook.md)
- Scripts de compilación de PDFs: [`ns-report/build_pdf.py`](ns-report/build_pdf.py) y [`nm-report/build_pdf.py`](nm-report/build_pdf.py)

---

## Privacidad y exclusión de datos crudos (Regla 13)

En cumplimiento estricto de la Sección 13 del enunciado:
- Todos los nombres de dispositivos y capturas están **anonimizados** (`pc-1`, `phone-1`, `laptop-1`, `phone-2`, etc.) y los destinos de equipos personales se presentan únicamente por categorías.
- El archivo [`.gitignore`](.gitignore) bloquea expresamente todo tráfico crudo, logs y datos privados (`a2-data/`, `*.pcap`, `home-logs.zip`, `eve.json`, `dnsmasq.*`, `traffic.csv`, `*.log`, `out-*.txt`, `*.duckdb`, `duckdb.exe`, `*.iso`, `ventoy-*`), que **no** forman parte de este repositorio.
