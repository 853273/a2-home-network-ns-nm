"""Convert NM_Report_A2.md into styled HTML and print-ready PDF using Chrome/Edge."""
import html, os, re, subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
MD_PATH = os.path.join(HERE, "NM_Report_A2.md")
HTML_PATH = os.path.join(HERE, "NM_Report_A2.html")
PDF_PATH = os.path.join(HERE, "NM_Report_A2.pdf")


def inline_md(text: str) -> str:
    t = html.escape(text)
    # Protect code spans so '*' inside backticks (e.g. logs-*-home, COUNT(*)) is never parsed as italic/bold
    code_spans = []
    def _save_code(m):
        code_spans.append(f"<code>{m.group(1)}</code>")
        return f"\x00CODE{len(code_spans) - 1}\x00"
    t = re.sub(r"`([^`]+)`", _save_code, t)
    t = re.sub(r"\*\*\*(.+?)\*\*\*", r"<strong><em>\1</em></strong>", t)
    t = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", t)
    t = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<em>\1</em>", t)
    for idx, span in enumerate(code_spans):
        t = t.replace(f"\x00CODE{idx}\x00", span)
    return t


def md_to_html(md_text: str) -> str:
    lines = md_text.splitlines()
    out = []
    i = 0
    in_ul = False
    in_ol = False

    def close_lists():
        nonlocal in_ul, in_ol
        if in_ul:
            out.append("</ul>")
            in_ul = False
        if in_ol:
            out.append("</ol>")
            in_ol = False

    while i < len(lines):
        line = lines[i]
        stripped = line.strip()

        # Fenced code block
        if stripped.startswith("```"):
            close_lists()
            code_lines = []
            i += 1
            while i < len(lines) and not lines[i].strip().startswith("```"):
                code_lines.append(html.escape(lines[i]))
                i += 1
            i += 1  # skip closing ```
            out.append("<pre><code>" + "\n".join(code_lines) + "</code></pre>")
            continue

        if not stripped:
            j = i + 1
            while j < len(lines) and not lines[j].strip():
                j += 1
            if in_ol and j < len(lines) and re.match(r"^\d+\.\s+", lines[j].strip()):
                i += 1
                continue
            close_lists()
            i += 1
            continue

        if stripped == "---":
            close_lists()
            out.append("<hr/>")
            i += 1
            continue

        m_img = re.match(r"^!\[([^\]]*)\]\(([^)]+)\)$", stripped)
        if m_img:
            close_lists()
            alt, src = m_img.groups()
            out.append(
                f'<figure><img src="{html.escape(src)}" alt="{html.escape(alt)}"/>'
                f'<figcaption>{html.escape(alt)}</figcaption></figure>'
            )
            i += 1
            continue

        m_h = re.match(r"^(#{1,4})\s+(.*)$", stripped)
        if m_h:
            close_lists()
            lvl = len(m_h.group(1))
            out.append(f"<h{lvl}>{inline_md(m_h.group(2))}</h{lvl}>")
            i += 1
            continue

        if stripped.startswith("> "):
            close_lists()
            bq_lines = []
            while i < len(lines) and lines[i].strip().startswith("> "):
                bq_lines.append(lines[i].strip()[2:])
                i += 1
            body = " ".join(bq_lines)
            cls = "callout-warn" if ("PENDIENTE" in body or "ACTION" in body) else "callout"
            out.append(f'<blockquote class="{cls}">{inline_md(body)}</blockquote>')
            continue

        if stripped.startswith("|") and i + 1 < len(lines) and re.match(r"^\|[\s:\-\|]+\|$", lines[i + 1].strip()):
            close_lists()
            headers = [c.strip() for c in stripped.strip("|").split("|")]
            aligns_raw = [c.strip() for c in lines[i + 1].strip().strip("|").split("|")]
            aligns = []
            for a in aligns_raw:
                if a.endswith(":") and a.startswith(":"):
                    aligns.append("center")
                elif a.endswith(":"):
                    aligns.append("right")
                else:
                    aligns.append("left")
            out.append("<table><thead><tr>")
            for idx, h in enumerate(headers):
                al = aligns[idx] if idx < len(aligns) else "left"
                out.append(f'<th style="text-align:{al}">{inline_md(h)}</th>')
            out.append("</tr></thead><tbody>")
            i += 2
            while i < len(lines) and lines[i].strip().startswith("|"):
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                out.append("<tr>")
                for idx, c in enumerate(cells):
                    al = aligns[idx] if idx < len(aligns) else "left"
                    out.append(f'<td style="text-align:{al}">{inline_md(c)}</td>')
                out.append("</tr>")
                i += 1
            out.append("</tbody></table>")
            continue

        m_ul = re.match(r"^[-*]\s+(.*)$", stripped)
        if m_ul:
            if in_ol:
                out.append("</ol>")
                in_ol = False
            if not in_ul:
                out.append("<ul>")
                in_ul = True
            item_parts = [inline_md(m_ul.group(1))]
            i += 1
            while i < len(lines) and (lines[i].startswith("  ") or lines[i].startswith("\t")):
                sub = lines[i].strip()
                if sub.startswith("- "):
                    item_parts.append(f"<br/>&bull; {inline_md(sub[2:])}")
                else:
                    item_parts.append(" " + inline_md(sub))
                i += 1
            out.append(f"<li>{''.join(item_parts)}</li>")
            continue

        m_ol = re.match(r"^\d+\.\s+(.*)$", stripped)
        if m_ol:
            if in_ul:
                out.append("</ul>")
                in_ul = False
            if not in_ol:
                out.append("<ol>")
                in_ol = True
            item_parts = [inline_md(m_ol.group(1))]
            i += 1
            while i < len(lines) and (lines[i].startswith("   ") or lines[i].startswith("\t")):
                sub = lines[i].strip()
                if sub.startswith("- ") or re.match(r"^\d+\.\s+", sub):
                    cleaned = re.sub(r"^(- |\d+\.\s+)", "", sub)
                    item_parts.append(f"<br/>&bull; {inline_md(cleaned)}")
                else:
                    item_parts.append(" " + inline_md(sub))
                i += 1
            out.append(f"<li>{''.join(item_parts)}</li>")
            continue

        close_lists()
        para = [stripped]
        i += 1
        while i < len(lines):
            nxt = lines[i].strip()
            if not nxt or nxt.startswith(("#", "> ", "|", "- ", "* ", "![", "```")) or nxt == "---" or re.match(r"^\d+\.\s+", nxt):
                break
            para.append(nxt)
            i += 1
        out.append(f"<p>{inline_md(' '.join(para))}</p>")

    close_lists()
    return "\n".join(out)


CSS = """
@page { size: A4; margin: 16mm 15mm 18mm 15mm; }
body {
  font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, Arial, sans-serif;
  font-size: 9.7pt;
  line-height: 1.47;
  color: #1e293b;
  max-width: 920px;
  margin: 0 auto;
  padding: 12px 20px;
}
h1 { font-size: 19pt; color: #0f172a; margin: 0 0 4px 0; border-bottom: 2.5px solid #2563eb; padding-bottom: 6px; }
h2 { font-size: 13.5pt; color: #1e3a8a; margin-top: 22px; margin-bottom: 8px; border-bottom: 1px solid #cbd5e1; padding-bottom: 3px; page-break-after: avoid; }
h3 { font-size: 11pt; color: #0f172a; margin-top: 14px; margin-bottom: 5px; page-break-after: avoid; }
h4 { font-size: 10pt; color: #334155; margin-top: 10px; margin-bottom: 4px; page-break-after: avoid; }
p { margin: 6px 0 8px 0; text-align: justify; }
ul, ol { margin: 4px 0 10px 0; padding-left: 22px; }
li { margin-bottom: 4px; }
code {
  font-family: Consolas, 'Cascadia Mono', monospace;
  font-size: 8.5pt;
  background: #f1f5f9;
  padding: 1px 4px;
  border-radius: 3px;
  color: #0f172a;
}
pre {
  background: #f8fafc;
  border: 1px solid #cbd5e1;
  border-left: 3px solid #1e3a8a;
  padding: 8px 10px;
  border-radius: 4px;
  overflow-x: auto;
  page-break-inside: avoid;
}
pre code { background: none; padding: 0; font-size: 8.2pt; }
table {
  width: 100%;
  border-collapse: collapse;
  margin: 10px 0 14px 0;
  font-size: 8.3pt;
  page-break-inside: auto;
}
thead { display: table-header-group; }
tr { page-break-inside: avoid; }
th {
  background: #1e3a8a;
  color: #ffffff;
  font-weight: 600;
  padding: 5px 6px;
  border: 1px solid #1e3a8a;
}
th code {
  background: rgba(255, 255, 255, 0.16);
  color: #ffffff;
}
td {
  padding: 4.5px 6px;
  border: 1px solid #cbd5e1;
  vertical-align: top;
}
tbody tr:nth-child(even) { background: #f8fafc; }
blockquote.callout {
  background: #eff6ff;
  border-left: 4px solid #2563eb;
  margin: 10px 0;
  padding: 8px 12px;
  font-size: 9.1pt;
}
blockquote.callout-warn {
  background: #fef3c7;
  border-left: 4px solid #d97706;
  margin: 10px 0;
  padding: 8px 12px;
  font-size: 9.1pt;
}
figure {
  margin: 12px 0;
  text-align: center;
  page-break-inside: avoid;
}
figure img {
  max-width: 100%;
  height: auto;
  border: 1px solid #e2e8f0;
  border-radius: 4px;
}
figcaption {
  font-size: 8.5pt;
  color: #475569;
  margin-top: 4px;
  font-style: italic;
}
hr { border: none; border-top: 1px solid #e2e8f0; margin: 14px 0; }
"""


def main():
    with open(MD_PATH, "r", encoding="utf-8") as f:
        md = f.read()
    body = md_to_html(md)
    doc = f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8"/>
<title>Práctica 2 — Informe de Network Management (NM)</title>
<style>{CSS}</style>
</head>
<body>
{body}
</body>
</html>
"""
    with open(HTML_PATH, "w", encoding="utf-8") as f:
        f.write(doc)
    print(f"Wrote {HTML_PATH}")

    browsers = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    ]
    browser = next((b for b in browsers if os.path.exists(b)), None)
    if not browser:
        print("No Chrome/Edge found; open NM_Report_A2.html in a browser to print to PDF.")
        return
    file_url = "file:///" + HTML_PATH.replace("\\", "/")
    cmd = [
        browser,
        "--headless=new",
        "--disable-gpu",
        "--no-sandbox",
        f"--print-to-pdf={PDF_PATH}",
        "--no-pdf-header-footer",
        file_url,
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode == 0 and os.path.exists(PDF_PATH):
        print(f"Wrote {PDF_PATH} ({os.path.getsize(PDF_PATH):,} bytes)")
    else:
        print("Headless PDF failed:", res.returncode, res.stderr[:400])


if __name__ == "__main__":
    main()
