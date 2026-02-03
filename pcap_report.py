#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import datetime as dt
import html
import json
import re
import shutil
import subprocess
from collections import Counter, defaultdict
from pathlib import Path


# ===========================
# Utils
# ===========================

def which_tshark():
    return shutil.which("tshark")


def run_cmd(cmd, timeout=1800):
    p = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout
    )
    if p.returncode != 0:
        raise RuntimeError(
            "Command failed:\n{}\n\nSTDERR:\n{}".format(" ".join(cmd), p.stderr.strip())
        )
    return p.stdout


def safe_int(x, default=None):
    try:
        return int(x)
    except Exception:
        return default


def safe_float(x, default=None):
    try:
        return float(x)
    except Exception:
        return default


def human_bytes(num):
    n = float(num or 0)
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if n < 1024.0:
            return "{:.2f} {}".format(n, unit)
        n /= 1024.0
    return "{:.2f} PB".format(n)


def normalize_domain(d):
    if not d:
        return None
    d = d.strip().strip(".").lower()
    return d or None


def is_ipish(s):
    if not s:
        return False
    return ("." in s) or (":" in s)


def safe_slug(s: str) -> str:
    s = (s or "").strip().lower()
    s = re.sub(r"[^a-z0-9\.\-\:_]+", "_", s)
    s = re.sub(r"_+", "_", s).strip("_")
    if not s:
        s = "item"
    return s[:140]


def ensure_dir(p: Path):
    p.mkdir(parents=True, exist_ok=True)


def render_template(template: str, mapping: dict) -> str:
    out = template
    for k, v in mapping.items():
        out = out.replace(k, v)
    return out


# ===========================
# tshark helpers (FAST / fixed passes)
# ===========================

def tshark_fields(pcap_path, display_filter, fields, timeout=1800, limit=None):
    cmd = ["tshark", "-n", "-r", str(pcap_path)]
    if display_filter:
        cmd += ["-Y", display_filter]
    cmd += ["-T", "fields", "-E", "separator=\t", "-E", "quote=d", "-E", "occurrence=f"]
    for f in fields:
        cmd += ["-e", f]
    if limit is not None:
        cmd += ["-c", str(limit)]
    return run_cmd(cmd, timeout=timeout)


def tshark_io_stat_interval(pcap_path, interval_sec=60):
    return run_cmd(
        ["tshark", "-n", "-r", str(pcap_path), "-q", "-z", "io,stat,{}".format(interval_sec)],
        timeout=1800
    )


def tshark_protocol_hierarchy(pcap_path):
    return run_cmd(
        ["tshark", "-n", "-r", str(pcap_path), "-q", "-z", "io,phs"],
        timeout=1800
    )


def tshark_conversations(pcap_path, conv_type="ip"):
    return run_cmd(
        ["tshark", "-n", "-r", str(pcap_path), "-q", "-z", "conv,{}".format(conv_type)],
        timeout=1800
    )


def tshark_endpoints(pcap_path, ep_type="ip"):
    return run_cmd(
        ["tshark", "-n", "-r", str(pcap_path), "-q", "-z", "endpoints,{}".format(ep_type)],
        timeout=1800
    )


# ===========================
# Parsers
# ===========================

def parse_io_stat_summary(io_text):
    total_frames = None
    total_bytes = None
    for ln in io_text.splitlines():
        if ln.strip().startswith("|") and ln.count("|") >= 4 and "Interval" not in ln and "<>" not in ln:
            parts = [p.strip() for p in ln.strip().strip("|").split("|")]
            if len(parts) >= 3:
                fr = safe_int(parts[1], None)
                by = safe_int(parts[2], None)
                if fr is not None:
                    total_frames = fr
                if by is not None:
                    total_bytes = by
    return total_frames, total_bytes


def parse_io_stat_timeline(io_text):
    labels = []
    frames = []
    bytes_ = []
    for ln in io_text.splitlines():
        if not ln.strip().startswith("|"):
            continue
        if "Interval" in ln and "Frames" in ln:
            continue
        parts = [p.strip() for p in ln.strip().strip("|").split("|")]
        if len(parts) < 3:
            continue
        interval = parts[0]
        fr = safe_int(parts[1], None)
        by = safe_int(parts[2], None)
        if fr is None or by is None:
            continue
        labels.append(interval)
        frames.append(fr)
        bytes_.append(by)
    return {"labels": labels, "pkts": frames, "bytes": bytes_}


def parse_conv_table(text):
    rows = []
    for ln in text.splitlines():
        if "<->" not in ln:
            continue
        parts = [p for p in ln.replace("\t", " ").split(" ") if p]
        try:
            ai = parts.index("<->")
        except ValueError:
            continue
        if ai < 1 or ai + 1 >= len(parts):
            continue
        a = parts[ai - 1]
        b = parts[ai + 1]
        rest = parts[ai + 2:]

        row = {"a": a, "b": b, "raw": ln, "total_frames": "", "total_bytes": ""}
        if len(rest) >= 2:
            last_ints = [x for x in rest[-6:] if x.isdigit()]
            if len(last_ints) >= 2:
                row["total_frames"] = last_ints[-2]
                row["total_bytes"] = last_ints[-1]
        rows.append(row)
    return rows


def parse_endpoints_ips(ep_raw_text, limit=2000):
    ips = []
    for ln in ep_raw_text.splitlines():
        ln = ln.strip()
        if not ln:
            continue
        tok = [t for t in ln.replace("\t", " ").split(" ") if t]
        if not tok:
            continue
        ip = tok[0]
        if is_ipish(ip):
            ips.append(ip)
        if len(ips) >= limit:
            break
    return ips


# ===========================
# Extractors (fixed passes)
# ===========================

def extract_dns_queries(pcap_path, timeout=1800):
    out = tshark_fields(
        pcap_path,
        "dns.flags.response == 0 && dns.qry.name",
        ["frame.time_epoch", "ip.src", "ip.dst", "dns.qry.name", "dns.qry.type"],
        timeout=timeout
    )
    rows = []
    for ln in out.splitlines():
        cols = [c.strip('"') for c in ln.split("\t")]
        if len(cols) < 4:
            continue
        ts = safe_float(cols[0], None)
        dom = normalize_domain(cols[3])
        if ts is None or not dom:
            continue
        rows.append((ts, cols[1], cols[2], dom))
    return rows


def extract_dns_answers(pcap_path, timeout=1800):
    out = tshark_fields(
        pcap_path,
        "dns.flags.response == 1 && dns.qry.name && (dns.a || dns.aaaa)",
        ["dns.qry.name", "dns.a", "dns.aaaa"],
        timeout=timeout
    )
    dom2ips = defaultdict(set)
    ip2doms = defaultdict(set)
    for ln in out.splitlines():
        cols = [c.strip('"') for c in ln.split("\t")]
        if not cols:
            continue
        dom = normalize_domain(cols[0]) if len(cols) > 0 else None
        if not dom:
            continue
        a = cols[1] if len(cols) > 1 else ""
        aaaa = cols[2] if len(cols) > 2 else ""
        ips = []
        if a:
            ips += [x.strip() for x in a.replace(",", " ").split() if x.strip()]
        if aaaa:
            ips += [x.strip() for x in aaaa.replace(",", " ").split() if x.strip()]

        for ip in ips:
            dom2ips[dom].add(ip)
            ip2doms[ip].add(dom)

    dom2ips = {k: sorted(v) for k, v in dom2ips.items()}
    ip2doms = {k: sorted(v) for k, v in ip2doms.items()}
    return dom2ips, ip2doms


def extract_tls_sni(pcap_path, timeout=1800):
    out = tshark_fields(
        pcap_path,
        "tls.handshake.extensions_server_name",
        ["frame.time_epoch", "ip.src", "ip.dst", "tcp.dstport", "tls.handshake.extensions_server_name"],
        timeout=timeout
    )
    rows = []
    for ln in out.splitlines():
        cols = [c.strip('"') for c in ln.split("\t")]
        if len(cols) < 5:
            continue
        ts = safe_float(cols[0], None)
        if ts is None:
            continue
        dst = cols[2]
        dom = normalize_domain(cols[4])
        if not dom or not dst:
            continue
        rows.append((ts, cols[1], dst, cols[3], dom))
    return rows


def extract_http_requests(pcap_path, max_rows=100000, timeout=1800):
    out = tshark_fields(
        pcap_path,
        "http.request.method && http.host && http.request.uri",
        ["frame.time_epoch", "frame.time", "ip.src", "ip.dst", "tcp.dstport",
         "http.request.method", "http.host", "http.request.uri", "http.user_agent"],
        timeout=timeout,
        limit=max_rows
    )
    rows = []
    for ln in out.splitlines():
        cols = [c.strip('"') for c in ln.split("\t")]
        if len(cols) < 8:
            continue
        ts = safe_float(cols[0], None)
        if ts is None:
            continue
        time_str = cols[1]
        src = cols[2]
        dst = cols[3]
        port = cols[4]
        method = cols[5]
        host = normalize_domain(cols[6])
        uri = cols[7]
        ua = cols[8] if len(cols) > 8 else ""
        if not host:
            continue
        rows.append({
            "ts": ts,
            "time": time_str,
            "src": src,
            "dst": dst,
            "port": port,
            "method": method,
            "host": host,
            "uri": uri,
            "url": "http://{}{}".format(host, uri),
            "ua": ua
        })
    return rows


# ===========================
# THEME / CSS / JS
# ===========================

def shared_css():
    # Light by default; Dark optional via [data-theme="dark"]
    return r"""
:root{
  --bg:#f7f8fb;
  --bg2:#ffffff;
  --card:#ffffff;
  --border:rgba(15,23,42,0.12);
  --text:#0f172a;
  --muted:rgba(15,23,42,0.72);
  --accent:#5b5cf6;
  --accent2:#06b6d4;
  --shadow: 0 10px 30px rgba(15,23,42,0.10);
  --link:#0ea5e9;
  --linkHover:#4f46e5;
  --tableStripe: rgba(15,23,42,0.03);
  --codeBg: rgba(15,23,42,0.04);
}

html[data-theme="dark"]{
  --bg:#0b0f19;
  --bg2:#0d1324;
  --card:rgba(255,255,255,0.06);
  --border:rgba(255,255,255,0.14);
  --text:rgba(255,255,255,0.92);
  --muted:rgba(255,255,255,0.72);
  --accent:#7c5cff;
  --accent2:#00d4ff;
  --shadow: 0 10px 30px rgba(0,0,0,0.28);
  --link: rgba(0,212,255,0.95);
  --linkHover: rgba(124,92,255,1);
  --tableStripe: rgba(255,255,255,0.04);
  --codeBg: rgba(255,255,255,0.06);
}

body{
  background:
    radial-gradient(1200px 700px at 20% 10%, color-mix(in srgb, var(--accent) 22%, transparent), transparent 55%),
    radial-gradient(1000px 600px at 80% 10%, color-mix(in srgb, var(--accent2) 16%, transparent), transparent 55%),
    var(--bg);
  color: var(--text);
  font-family: system-ui, -apple-system, Segoe UI, Roboto, Arial;
}

.sidebar{
  position:sticky; top:0; height:100vh;
  border-right:1px solid var(--border);
  background: color-mix(in srgb, var(--bg2) 76%, transparent);
  backdrop-filter: blur(10px);
}

.nav-link{
  color: var(--muted);
  border-radius: 12px;
  border: 1px solid transparent;
}
.nav-link:hover,.nav-link.active{
  color: var(--text);
  background: linear-gradient(90deg, color-mix(in srgb, var(--accent) 18%, transparent), color-mix(in srgb, var(--accent2) 10%, transparent));
  border: 1px solid var(--border);
}

.card{
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 18px;
  box-shadow: var(--shadow);
}

.badge-accent{
  background: linear-gradient(90deg, var(--accent), var(--accent2));
  color: #ffffff;
  font-weight: 800;
}

.small-muted{ color: var(--muted); }

.mono{
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace;
}

pre, code{
  color: var(--text) !important;
  background: var(--codeBg) !important;
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 12px;
  white-space: pre-wrap;
}

a{ color: var(--link); text-decoration:none; }
a:hover{ color: var(--linkHover); text-decoration:underline; }

.hr-soft{ border-color: var(--border); opacity:1; }

/* Tables: force contrast */
.table{
  color: var(--text) !important;
}
.table thead th{
  color: var(--text) !important;
  opacity: 0.92;
}
.table tbody tr:nth-child(even){
  background: var(--tableStripe);
}
.table-hover tbody tr:hover{
  background: color-mix(in srgb, var(--accent2) 10%, transparent) !important;
}

/* DataTables inputs */
.dataTables_wrapper .dataTables_filter input,
.dataTables_wrapper .dataTables_length select{
  background: color-mix(in srgb, var(--bg2) 85%, transparent);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 6px 10px;
}
.dataTables_wrapper .dataTables_info,
.dataTables_wrapper .dataTables_paginate .paginate_button{
  color: var(--muted) !important;
}
.dataTables_wrapper .dataTables_paginate .paginate_button.current{
  color: var(--text) !important;
  border: 1px solid var(--border) !important;
  background: color-mix(in srgb, var(--accent) 14%, transparent) !important;
}

/* Tooltip readability */
.tooltip-inner{
  background: color-mix(in srgb, #000 84%, transparent);
  color:#fff;
  border-radius: 10px;
  padding: 10px 12px;
  max-width: 420px;
  text-align:left;
}
"""


def shared_js_common():
    # theme toggle included
    return r"""
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/jquery@3.7.1/dist/jquery.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/datatables.net@1.13.8/js/jquery.dataTables.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/datatables.net-bs5@1.13.8/js/dataTables.bootstrap5.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>

<script>
(function(){
  // Theme init (default = light)
  function setTheme(t){
    document.documentElement.setAttribute('data-theme', t);
    try{ localStorage.setItem('pcapTheme', t); }catch(e){}
    var label = document.getElementById('themeLabel');
    if(label) label.textContent = (t === 'dark') ? 'Dark' : 'Light';
    var btn = document.getElementById('btnTheme');
    if(btn) btn.setAttribute('aria-pressed', t === 'dark' ? 'true' : 'false');
  }
  var stored = null;
  try{ stored = localStorage.getItem('pcapTheme'); }catch(e){}
  setTheme(stored === 'dark' ? 'dark' : 'light');

  window.__toggleTheme = function(){
    var cur = document.documentElement.getAttribute('data-theme') || 'light';
    setTheme(cur === 'dark' ? 'light' : 'dark');
  };

  // Tooltips
  var tt = document.querySelectorAll('[data-bs-toggle="tooltip"]');
  for (var i=0;i<tt.length;i++){
    new bootstrap.Tooltip(tt[i], {container:'body', trigger:'hover focus'});
  }
})();

function dtInit(sel){
  var el = $(sel);
  if(!el.length) return;
  el.DataTable({
    pageLength:25,
    lengthMenu:[[10,25,50,100],[10,25,50,100]],
    order:[]
  });
}
</script>
"""


# ===========================
# HTML rows builders
# ===========================

def html_rows_domains(domains_total, src_dns, src_sni, src_http, dom2ips, domain_pages_map, limit=2000):
    rows = []
    for d, cnt in domains_total.most_common(limit):
        ips = dom2ips.get(d, [])
        tip = "IP не найден в DNS ответах" if not ips else ("IPs: " + ", ".join(ips[:12]) + (" …" if len(ips) > 12 else ""))
        href = domain_pages_map.get(d, "#")
        rows.append(
            "<tr>"
            "<td class='mono'><a href='{href}' data-bs-toggle='tooltip' title='{tip}'>{d}</a></td>"
            "<td>{cnt}</td>"
            "<td>{dns}</td>"
            "<td>{sni}</td>"
            "<td>{http}</td>"
            "</tr>".format(
                href=html.escape(href),
                tip=html.escape(tip),
                d=html.escape(d),
                cnt=cnt,
                dns=src_dns.get(d, 0),
                sni=src_sni.get(d, 0),
                http=src_http.get(d, 0),
            )
        )
    return "\n".join(rows)


def html_rows_kv(counter, limit=50):
    rows = []
    for k, v in counter.most_common(limit):
        rows.append("<tr><td class='mono'>{}</td><td>{}</td></tr>".format(html.escape(str(k)), v))
    return "\n".join(rows)


def html_rows_http(http_rows, domain_pages_map, ip_pages_map, limit=5000):
    rows = []
    for r in http_rows[:limit]:
        host = r.get("host", "")
        dst = r.get("dst", "")
        host_href = domain_pages_map.get(host, None)
        dst_href = ip_pages_map.get(dst, None)

        host_html = html.escape(host)
        if host_href:
            host_html = "<a href='{}'>{}</a>".format(html.escape(host_href), html.escape(host))

        dst_html = html.escape(dst)
        if dst_href:
            dst_html = "<a href='{}'>{}</a>".format(html.escape(dst_href), html.escape(dst))

        rows.append(
            "<tr>"
            "<td class='mono'>{time}</td>"
            "<td class='mono'>{src}</td>"
            "<td class='mono'>{dst}</td>"
            "<td class='mono'>{port}</td>"
            "<td class='mono'>{method}</td>"
            "<td class='mono'>{host}</td>"
            "<td class='mono'>{uri}</td>"
            "<td class='mono'><a href='{url}' target='_blank' rel='noreferrer'>{url}</a></td>"
            "<td class='mono'>{ua}</td>"
            "</tr>".format(
                time=html.escape(r.get("time", "")),
                src=html.escape(r.get("src", "")),
                dst=dst_html,
                port=html.escape(r.get("port", "")),
                method=html.escape(r.get("method", "")),
                host=host_html,
                uri=html.escape(r.get("uri", "")),
                url=html.escape(r.get("url", "")),
                ua=html.escape(r.get("ua", "")),
            )
        )
    return "\n".join(rows)


def html_rows_conversations(conv_rows, ip_pages_map, limit=2000):
    rows = []
    for r in conv_rows[:limit]:
        a = r.get("a", "")
        b = r.get("b", "")
        a_html = html.escape(a)
        b_html = html.escape(b)
        if a in ip_pages_map:
            a_html = "<a href='{}'>{}</a>".format(html.escape(ip_pages_map[a]), html.escape(a))
        if b in ip_pages_map:
            b_html = "<a href='{}'>{}</a>".format(html.escape(ip_pages_map[b]), html.escape(b))

        rows.append(
            "<tr>"
            "<td class='mono'>{}</td><td class='mono'>{}</td>"
            "<td>{}</td><td>{}</td>"
            "<td class='mono'>{}</td>"
            "</tr>".format(
                a_html, b_html,
                html.escape(str(r.get("total_frames", ""))),
                html.escape(str(r.get("total_bytes", ""))),
                html.escape(r.get("raw", "")),
            )
        )
    return "\n".join(rows)


def html_rows_endpoints(ips, ip2doms, ip_pages_map, limit=2000):
    rows = []
    for ip in ips[:limit]:
        doms = ip2doms.get(ip, [])
        tip = "Домены не найдены через DNS ответы" if not doms else ("Domains: " + ", ".join(doms[:12]) + (" …" if len(doms) > 12 else ""))
        href = ip_pages_map.get(ip, None)

        if href:
            ip_html = "<a href='{}' data-bs-toggle='tooltip' title='{}' class='mono'>{}</a>".format(
                html.escape(href), html.escape(tip), html.escape(ip)
            )
        else:
            ip_html = "<span data-bs-toggle='tooltip' title='{}' class='mono'>{}</span>".format(
                html.escape(tip), html.escape(ip)
            )

        rows.append("<tr><td class='mono'>{}</td><td class='small-muted'>—</td></tr>".format(ip_html))
    return "\n".join(rows)


# ===========================
# Page templates
# ===========================

INDEX_TEMPLATE = """<!doctype html>
<html lang="ru" data-theme="light">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>PCAP Report — __FILE__</title>

  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
  <link href="https://cdn.jsdelivr.net/npm/datatables.net-bs5@1.13.8/css/dataTables.bootstrap5.min.css" rel="stylesheet">
  <style>__CSS__</style>
</head>
<body>
<div class="container-fluid">
  <div class="row">
    <aside class="col-12 col-lg-3 col-xxl-2 p-3 sidebar">
      <div class="mb-3">
        <div class="h5 mb-1">PCAP Report</div>
        <div class="small-muted mono">__FILE__</div>
        <div class="small-muted">Сгенерировано: __GEN_AT__</div>
      </div>

      <div class="d-flex align-items-center justify-content-between gap-2 mb-2">
        <div class="small-muted">Theme: <b id="themeLabel">Light</b></div>
        <button id="btnTheme" class="btn btn-sm btn-outline-secondary" onclick="__toggleTheme()" type="button">
          Toggle
        </button>
      </div>

      <hr class="hr-soft">
      <nav class="nav flex-column gap-1" id="sideNav">
        <a class="nav-link active" href="#overview">Обзор</a>
        <a class="nav-link" href="#timeline">Таймлайн</a>
        <a class="nav-link" href="#domains">Домены</a>
        <a class="nav-link" href="#http">HTTP</a>
        <a class="nav-link" href="#conversations">Conversations</a>
        <a class="nav-link" href="#endpoints">Endpoints</a>
        <a class="nav-link" href="#protocols">Протоколы</a>
      </nav>
      <div class="mt-4 small-muted">
        <div class="fw-semibold">Подсказка</div>
        <div>Клик по домену/IP открывает отдельную страницу с деталями.</div>
      </div>
    </aside>

    <main class="col-12 col-lg-9 col-xxl-10 p-4">

      <section id="overview" class="mb-4">
        <div class="d-flex align-items-center justify-content-between gap-3">
          <h2 class="h4 mb-0">
            Обзор
            <span class="ms-2 small-muted" data-bs-toggle="tooltip"
              title="Краткое резюме дампа и быстрые графики.">
              ⓘ
            </span>
          </h2>
          <span class="badge badge-accent">PCAP Analysis</span>
        </div>

        <div class="row g-3 mt-1">
          <div class="col-12 col-xl-4">
            <div class="card p-3">
              <div class="small-muted">Всего пакетов</div>
              <div class="h3 mb-0">__TOTAL_FRAMES__</div>
              <div class="small-muted mt-1">Всего данных: __TOTAL_BYTES__</div>
            </div>
          </div>

          <div class="col-12 col-xl-4">
            <div class="card p-3">
              <div class="small-muted">Уникальных доменов</div>
              <div class="h3 mb-0">__UNIQ_DOMAINS__</div>
              <div class="small-muted mt-1">Топ домен: <span class="mono">__TOP_DOMAIN__</span></div>
            </div>
          </div>

          <div class="col-12 col-xl-4">
            <div class="card p-3">
              <div class="small-muted">IP-страницы</div>
              <div class="h3 mb-0">__IP_PAGES__</div>
              <div class="small-muted mt-1">лимит: __IP_LIMIT__</div>
            </div>
          </div>
        </div>

        <div class="row g-3 mt-1">
          <div class="col-12 col-xl-6">
            <div class="card p-3">
              <div class="fw-semibold mb-2">
                Top Domains
                <span class="ms-2 small-muted" data-bs-toggle="tooltip"
                  title="Топ доменов по объединенным источникам: DNS + TLS SNI + HTTP Host.">
                  ⓘ
                </span>
              </div>
              <canvas id="chartDomains"></canvas>
            </div>
          </div>

          <div class="col-12 col-xl-6">
            <div class="card p-3">
              <div class="fw-semibold mb-2">
                Timeline (packets)
                <span class="ms-2 small-muted" data-bs-toggle="tooltip"
                  title="Таймлайн через io,stat,60 (быстро). Подсказка на точке показывает топ ресурсы (best-effort).">
                  ⓘ
                </span>
              </div>
              <canvas id="chartPkts"></canvas>
            </div>
          </div>
        </div>
      </section>

      <section id="timeline" class="mb-4">
        <h2 class="h4 mb-0">
          Таймлайн
          <span class="ms-2 small-muted" data-bs-toggle="tooltip"
            title="Packets/Bytes по интервалам из tshark io,stat. Быстро, не парсит каждый пакет.">
            ⓘ
          </span>
        </h2>
        <div class="card p-3 mt-2">
          <div class="fw-semibold mb-2">Bytes / interval</div>
          <canvas id="chartBytes"></canvas>
        </div>
      </section>

      <section id="domains" class="mb-4">
        <h2 class="h4 mb-0">
          Домены (DNS/SNI/HTTP)
          <span class="ms-2 small-muted" data-bs-toggle="tooltip"
            title="Сайты определяются по DNS запросам, TLS SNI и HTTP Host. Hover показывает IP из DNS A/AAAA. Клик ведет на страницу домена.">
            ⓘ
          </span>
        </h2>

        <div class="card p-3 mt-2">
          <div class="fw-semibold mb-2">Все домены (объединенно)</div>
          <table id="tblDomains" class="table table-sm table-hover align-middle">
            <thead>
              <tr>
                <th data-bs-toggle="tooltip" title="Домен. Hover → IP, клик → страница домена.">Domain</th>
                <th data-bs-toggle="tooltip" title="Суммарные упоминания домена (DNS+SNI+HTTP).">Всего</th>
                <th data-bs-toggle="tooltip" title="Упоминания домена в DNS запросах.">DNS</th>
                <th data-bs-toggle="tooltip" title="Упоминания домена в TLS SNI.">SNI</th>
                <th data-bs-toggle="tooltip" title="Упоминания домена в HTTP Host.">HTTP</th>
              </tr>
            </thead>
            <tbody>__DOMAINS_ROWS__</tbody>
          </table>
        </div>
      </section>

      <section id="http" class="mb-4">
        <h2 class="h4 mb-0">
          HTTP запросы (выборка)
          <span class="ms-2 small-muted" data-bs-toggle="tooltip"
            title="Только обычный HTTP. Для HTTPS URL обычно недоступны; домены видны через DNS/SNI.">
            ⓘ
          </span>
        </h2>

        <div class="card p-3 mt-2">
          <div class="fw-semibold mb-2">HTTP Requests</div>
          <table id="tblHttp" class="table table-sm table-hover align-middle">
            <thead>
              <tr>
                <th>Time</th><th>Src</th><th>Dst</th><th>Port</th><th>Method</th><th>Host</th><th>URI</th><th>URL</th><th>User-Agent</th>
              </tr>
            </thead>
            <tbody>__HTTP_ROWS__</tbody>
          </table>
        </div>

        <div class="card p-3 mt-3">
          <div class="fw-semibold mb-2">User-Agents (Top 50)</div>
          <table id="tblUA" class="table table-sm table-hover align-middle">
            <thead><tr><th>User-Agent</th><th>Count</th></tr></thead>
            <tbody>__UA_ROWS__</tbody>
          </table>
        </div>
      </section>

      <section id="conversations" class="mb-4">
        <h2 class="h4 mb-0">
          Conversations
          <span class="ms-2 small-muted" data-bs-toggle="tooltip"
            title="Агрегированные пары адресов, кто с кем общался. Клик по IP открывает страницу IP (если сгенерирована).">
            ⓘ
          </span>
        </h2>

        <div class="card p-3 mt-2">
          <div class="fw-semibold mb-2">IP Conversations (raw-parse)</div>
          <table id="tblConvIP" class="table table-sm table-hover align-middle">
            <thead><tr><th>A</th><th>B</th><th>Total Frames</th><th>Total Bytes</th><th>Raw</th></tr></thead>
            <tbody>__CONV_ROWS__</tbody>
          </table>
        </div>
      </section>

      <section id="endpoints" class="mb-4">
        <h2 class="h4 mb-0">
          Endpoints
          <span class="ms-2 small-muted" data-bs-toggle="tooltip"
            title="IP-узлы, встречавшиеся в дампе. Hover показывает домены (DNS reverse), клик ведёт на страницу IP (если сгенерирована).">
            ⓘ
          </span>
        </h2>

        <div class="card p-3 mt-2">
          <div class="fw-semibold mb-2">IP Endpoints (Top)</div>
          <table id="tblEpIP" class="table table-sm table-hover align-middle">
            <thead><tr><th>IP</th><th>Note</th></tr></thead>
            <tbody>__EP_ROWS__</tbody>
          </table>
        </div>
      </section>

      <section id="protocols" class="mb-4">
        <h2 class="h4 mb-0">
          Протоколы (raw)
          <span class="ms-2 small-muted" data-bs-toggle="tooltip"
            title="Protocol Hierarchy (как Wireshark → Statistics → Protocol Hierarchy).">
            ⓘ
          </span>
        </h2>
        <div class="card p-3 mt-2">
          <pre class="mono small">__PHS_RAW__</pre>
        </div>
      </section>

      <footer class="small-muted mt-4">
        <hr class="hr-soft">
        <div>Отчет сформирован через tshark фиксированным числом проходов (без тысячи запросов на каждый IP/домен).</div>
      </footer>

    </main>
  </div>
</div>

__JS_COMMON__

<script>
(function(){
  // Sidebar active highlight
  var navLinks = Array.prototype.slice.call(document.querySelectorAll('#sideNav .nav-link'));
  var sections = navLinks.map(function(a){ return document.querySelector(a.getAttribute('href')); }).filter(Boolean);

  function onScroll(){
    var current = sections[0];
    for (var i=0;i<sections.length;i++){
      var r = sections[i].getBoundingClientRect();
      if (r.top <= 120) current = sections[i];
    }
    navLinks.forEach(function(a){ a.classList.remove('active'); });
    var active = navLinks.find(function(a){ return a.getAttribute('href') === '#'+current.id; });
    if (active) active.classList.add('active');
  }
  document.addEventListener('scroll', onScroll, {passive:true});
  onScroll();

  // DataTables
  ['#tblDomains','#tblHttp','#tblUA','#tblConvIP','#tblEpIP'].forEach(function(sel){ dtInit(sel); });

  // Charts
  var domainsLabels = __CH_DOM_LABELS__;
  var domainsValues = __CH_DOM_VALUES__;
  var tlLabels = __TL_LABELS__;
  var tlPkts = __TL_PKTS__;
  var tlBytes = __TL_BYTES__;
  var tlResources = __TL_RESOURCES__;

  new Chart(document.getElementById('chartDomains'), {
    type: 'bar',
    data: { labels: domainsLabels, datasets: [{ label: 'Count', data: domainsValues }] },
    options: { responsive:true, plugins:{ legend:{ display:false } } }
  });

  function afterBody(items){
    var idx = items && items[0] ? items[0].dataIndex : null;
    if (idx === null || idx === undefined) return '';
    return 'Resources: ' + (tlResources[idx] || '—');
  }

  new Chart(document.getElementById('chartPkts'), {
    type: 'line',
    data: { labels: tlLabels, datasets: [{ label: 'Packets', data: tlPkts, tension:0.25, pointRadius:0 }] },
    options: { responsive:true, plugins:{ legend:{ display:false }, tooltip:{ callbacks:{ afterBody: afterBody } } } }
  });

  new Chart(document.getElementById('chartBytes'), {
    type: 'line',
    data: { labels: tlLabels, datasets: [{ label: 'Bytes', data: tlBytes, tension:0.25, pointRadius:0 }] },
    options: { responsive:true, plugins:{ legend:{ display:false }, tooltip:{ callbacks:{ afterBody: afterBody } } } }
  });
})();
</script>

</body>
</html>
"""


DOMAIN_TEMPLATE = """<!doctype html>
<html lang="ru" data-theme="light">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Domain — __DOMAIN__</title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
  <link href="https://cdn.jsdelivr.net/npm/datatables.net-bs5@1.13.8/css/dataTables.bootstrap5.min.css" rel="stylesheet">
  <style>__CSS__</style>
</head>
<body>
<div class="container-fluid">
  <div class="row">
    <aside class="col-12 col-lg-3 col-xxl-2 p-3 sidebar">
      <div class="mb-3">
        <div class="h5 mb-1">Domain</div>
        <div class="mono">__DOMAIN__</div>
        <div class="small-muted mt-2"><a href="__BACK__">← Назад к отчёту</a></div>
      </div>

      <div class="d-flex align-items-center justify-content-between gap-2 mb-2">
        <div class="small-muted">Theme: <b id="themeLabel">Light</b></div>
        <button id="btnTheme" class="btn btn-sm btn-outline-secondary" onclick="__toggleTheme()" type="button">
          Toggle
        </button>
      </div>

      <hr class="hr-soft">
      <div class="small-muted">Сводка по домену: источники (DNS/SNI/HTTP), IP из DNS и IP фактических соединений (SNI/HTTP).</div>
    </aside>

    <main class="col-12 col-lg-9 col-xxl-10 p-4">
      <div class="d-flex align-items-center justify-content-between gap-3">
        <h2 class="h4 mb-0">Домен: <span class="mono">__DOMAIN__</span></h2>
        <span class="badge badge-accent">Details</span>
      </div>

      <div class="row g-3 mt-2">
        <div class="col-12 col-xl-4">
          <div class="card p-3">
            <div class="small-muted">Упоминаний</div>
            <div class="h3 mb-0">__TOTAL__</div>
            <div class="small-muted mt-1">DNS: __DNS__ · SNI: __SNI__ · HTTP: __HTTP__</div>
          </div>
        </div>
        <div class="col-12 col-xl-8">
          <div class="card p-3">
            <div class="fw-semibold mb-2">Связанные IP</div>
            <div class="small-muted">DNS A/AAAA:</div>
            <div>__DNS_IPS__</div>
            <div class="small-muted mt-2">IP в SNI/HTTP событиях:</div>
            <div>__CONTACT_IPS__</div>
          </div>
        </div>
      </div>

      <div class="card p-3 mt-3">
        <div class="fw-semibold mb-2">HTTP Requests по домену (если есть)</div>
        <table id="tblDomHttp" class="table table-sm table-hover align-middle">
          <thead>
            <tr><th>Time</th><th>Src</th><th>Dst</th><th>Port</th><th>Method</th><th>Host</th><th>URI</th><th>URL</th><th>User-Agent</th></tr>
          </thead>
          <tbody>__HTTP_ROWS__</tbody>
        </table>
      </div>

      <footer class="small-muted mt-4">
        <hr class="hr-soft">
        <div><a href="__BACK__">← Назад к отчёту</a></div>
      </footer>
    </main>
  </div>
</div>

__JS_COMMON__
<script>dtInit('#tblDomHttp');</script>
</body>
</html>
"""


IP_TEMPLATE = """<!doctype html>
<html lang="ru" data-theme="light">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>IP — __IP__</title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
  <link href="https://cdn.jsdelivr.net/npm/datatables.net-bs5@1.13.8/css/dataTables.bootstrap5.min.css" rel="stylesheet">
  <style>__CSS__</style>
</head>
<body>
<div class="container-fluid">
  <div class="row">
    <aside class="col-12 col-lg-3 col-xxl-2 p-3 sidebar">
      <div class="mb-3">
        <div class="h5 mb-1">IP</div>
        <div class="mono">__IP__</div>
        <div class="small-muted mt-2"><a href="__BACK__">← Назад к отчёту</a></div>
      </div>

      <div class="d-flex align-items-center justify-content-between gap-2 mb-2">
        <div class="small-muted">Theme: <b id="themeLabel">Light</b></div>
        <button id="btnTheme" class="btn btn-sm btn-outline-secondary" onclick="__toggleTheme()" type="button">
          Toggle
        </button>
      </div>

      <hr class="hr-soft">
      <div class="small-muted">DNS reverse (домены, резолвившиеся в этот IP) + домены из SNI/HTTP событий + HTTP (если есть).</div>
    </aside>

    <main class="col-12 col-lg-9 col-xxl-10 p-4">
      <div class="d-flex align-items-center justify-content-between gap-3">
        <h2 class="h4 mb-0">IP: <span class="mono">__IP__</span></h2>
        <span class="badge badge-accent">Details</span>
      </div>

      <div class="row g-3 mt-2">
        <div class="col-12 col-xl-4">
          <div class="card p-3">
            <div class="small-muted">Событий (SNI/HTTP)</div>
            <div class="h3 mb-0">__EVENTS__</div>
            <div class="small-muted mt-1">Contact domains: __CONTACT_COUNT__</div>
          </div>
        </div>
        <div class="col-12 col-xl-8">
          <div class="card p-3">
            <div class="fw-semibold mb-2">Домены, связанные с IP</div>
            <div class="small-muted">DNS reverse:</div>
            <div>__DNS_DOMS__</div>
            <div class="small-muted mt-2">Contact domains (SNI/HTTP):</div>
            <div>__CONTACT_DOMS__</div>
          </div>
        </div>
      </div>

      <div class="card p-3 mt-3">
        <div class="fw-semibold mb-2">HTTP Requests to this IP (если есть)</div>
        <table id="tblIpHttp" class="table table-sm table-hover align-middle">
          <thead>
            <tr><th>Time</th><th>Src</th><th>Dst</th><th>Port</th><th>Method</th><th>Host</th><th>URI</th><th>URL</th><th>User-Agent</th></tr>
          </thead>
          <tbody>__HTTP_ROWS__</tbody>
        </table>
      </div>

      <footer class="small-muted mt-4">
        <hr class="hr-soft">
        <div><a href="__BACK__">← Назад к отчёту</a></div>
      </footer>
    </main>
  </div>
</div>

__JS_COMMON__
<script>dtInit('#tblIpHttp');</script>
</body>
</html>
"""


# ===========================
# Main
# ===========================

def main():
    ap = argparse.ArgumentParser(description="FAST multi-page HTML report for PCAP/PCAPNG (theme toggle, high contrast).")
    ap.add_argument("pcap", help="Path to .pcap or .pcapng")
    ap.add_argument("-o", "--out", default="report.html", help="Output file name for index HTML (default: report.html)")
    ap.add_argument("--http-max", type=int, default=5000, help="Max HTTP rows in index (default: 5000)")
    ap.add_argument("--domain-http-max", type=int, default=800, help="Max HTTP rows per domain page (default: 800)")
    ap.add_argument("--ip-http-max", type=int, default=500, help="Max HTTP rows per IP page (default: 500)")
    ap.add_argument("--top", type=int, default=15, help="Top N for charts (default: 15)")
    ap.add_argument("--ip-pages-limit", type=int, default=80, help="Max IP pages to generate (default: 80)")
    ap.add_argument("--domain-pages-limit", type=int, default=5000, help="Max domain pages to generate (default: 5000)")
    args = ap.parse_args()

    pcap_path = Path(args.pcap)
    if not pcap_path.exists():
        raise SystemExit("PCAP not found: {}".format(pcap_path))
    if not which_tshark():
        raise SystemExit("tshark not found. Install Wireshark/tshark and ensure it is in PATH.")

    out_path = Path(args.out)
    report_dir = out_path.parent / (out_path.stem + "_report")
    index_html = report_dir / out_path.name
    domains_dir = report_dir / "domains"
    ips_dir = report_dir / "ips"
    ensure_dir(report_dir)
    ensure_dir(domains_dir)
    ensure_dir(ips_dir)

    io_stat = tshark_io_stat_interval(pcap_path, interval_sec=60)
    total_frames, total_bytes = parse_io_stat_summary(io_stat)
    timeline = parse_io_stat_timeline(io_stat)

    if total_frames is None:
        total_frames = "—"
    if total_bytes is None:
        total_bytes = 0

    io_phs = tshark_protocol_hierarchy(pcap_path)
    conv_ip = parse_conv_table(tshark_conversations(pcap_path, "ip"))
    ep_ips = parse_endpoints_ips(tshark_endpoints(pcap_path, "ip"), limit=2000)

    dns_q = extract_dns_queries(pcap_path)
    dom2ips, ip2doms = extract_dns_answers(pcap_path)
    sni_rows = extract_tls_sni(pcap_path)
    http_rows = extract_http_requests(pcap_path, max_rows=max(args.http_max, 20000))

    domains_total = Counter()
    src_dns = Counter()
    src_sni = Counter()
    src_http = Counter()

    dom2dstip = defaultdict(Counter)
    ip2dom_contact = defaultdict(Counter)
    ip_event_counter = Counter()

    uas = Counter()
    domain_http_samples = defaultdict(list)
    ip_http_samples = defaultdict(list)

    for ts, src, dst, dom in dns_q:
        domains_total[dom] += 1
        src_dns[dom] += 1

    for ts, src, dst, port, dom in sni_rows:
        domains_total[dom] += 1
        src_sni[dom] += 1
        dom2dstip[dom][dst] += 1
        ip2dom_contact[dst][dom] += 1
        ip_event_counter[dst] += 1

    for r in http_rows:
        dom = r["host"]
        dst = r["dst"]
        domains_total[dom] += 1
        src_http[dom] += 1
        dom2dstip[dom][dst] += 1
        ip2dom_contact[dst][dom] += 1
        ip_event_counter[dst] += 1

        if r.get("ua"):
            uas[r["ua"]] += 1
        if len(domain_http_samples[dom]) < args.domain_http_max:
            domain_http_samples[dom].append(r)
        if len(ip_http_samples[dst]) < args.ip_http_max:
            ip_http_samples[dst].append(r)

    top_domain = domains_total.most_common(1)[0][0] if domains_total else "—"

    domain_pages_map = {}
    for d, _ in domains_total.most_common(args.domain_pages_limit):
        domain_pages_map[d] = "domains/{}.html".format(safe_slug(d))

    ranked_ips = [ip for ip, _ in ip_event_counter.most_common(args.ip_pages_limit)]
    ip_pages_map = {ip: "ips/{}.html".format(safe_slug(ip)) for ip in ranked_ips}

    domains_rows_html = html_rows_domains(domains_total, src_dns, src_sni, src_http, dom2ips, domain_pages_map)
    http_rows_html_index = html_rows_http(http_rows, domain_pages_map, ip_pages_map, limit=args.http_max)
    ua_rows_html = html_rows_kv(uas, limit=50)
    conv_rows_html = html_rows_conversations(conv_ip, ip_pages_map)
    ep_rows_html = html_rows_endpoints(ep_ips, ip2doms, ip_pages_map)

    topN = args.top
    dom_labels = [d for d, _ in domains_total.most_common(topN)]
    dom_values = [c for _, c in domains_total.most_common(topN)]

    top_for_tip = domains_total.most_common(6)
    tip_str = "—" if not top_for_tip else ", ".join(["{} ({})".format(d, c) for d, c in top_for_tip])
    tl_resources = [tip_str for _ in timeline["labels"]]

    mapping = {
        "__CSS__": shared_css(),
        "__JS_COMMON__": shared_js_common(),
        "__FILE__": html.escape(pcap_path.name),
        "__GEN_AT__": html.escape(dt.datetime.now().isoformat(sep=" ", timespec="seconds")),
        "__TOTAL_FRAMES__": html.escape(str(total_frames)),
        "__TOTAL_BYTES__": html.escape(human_bytes(total_bytes)),
        "__UNIQ_DOMAINS__": html.escape(str(len(domains_total))),
        "__TOP_DOMAIN__": html.escape(str(top_domain)),
        "__IP_PAGES__": html.escape(str(len(ip_pages_map))),
        "__IP_LIMIT__": html.escape(str(args.ip_pages_limit)),
        "__DOMAINS_ROWS__": domains_rows_html,
        "__HTTP_ROWS__": http_rows_html_index,
        "__UA_ROWS__": ua_rows_html,
        "__CONV_ROWS__": conv_rows_html,
        "__EP_ROWS__": ep_rows_html,
        "__PHS_RAW__": html.escape(io_phs[:250000]),
        "__CH_DOM_LABELS__": json.dumps(dom_labels, ensure_ascii=False),
        "__CH_DOM_VALUES__": json.dumps(dom_values, ensure_ascii=False),
        "__TL_LABELS__": json.dumps(timeline["labels"], ensure_ascii=False),
        "__TL_PKTS__": json.dumps(timeline["pkts"], ensure_ascii=False),
        "__TL_BYTES__": json.dumps(timeline["bytes"], ensure_ascii=False),
        "__TL_RESOURCES__": json.dumps(tl_resources, ensure_ascii=False),
    }

    index_content = render_template(INDEX_TEMPLATE, mapping)
    index_html.write_text(index_content, encoding="utf-8")

    # Domain pages
    for dom, cnt in domains_total.most_common(args.domain_pages_limit):
        rel = domain_pages_map.get(dom)
        if not rel:
            continue
        page_path = report_dir / rel
        ensure_dir(page_path.parent)

        ips_dns = dom2ips.get(dom, [])
        if ips_dns:
            dns_ips_html = ", ".join(["<span class='mono'>{}</span>".format(html.escape(ip)) for ip in ips_dns[:60]])
        else:
            dns_ips_html = "—"

        contact_ips = [ip for ip, _ in dom2dstip.get(dom, Counter()).most_common(60)]
        contact_ips_html_list = []
        for ip in contact_ips:
            href = ip_pages_map.get(ip)
            if href:
                contact_ips_html_list.append("<a class='mono' href='../{}'>{}</a>".format(html.escape(href), html.escape(ip)))
            else:
                contact_ips_html_list.append("<span class='mono'>{}</span>".format(html.escape(ip)))
        contact_ips_html = ", ".join(contact_ips_html_list) if contact_ips_html_list else "—"

        dom_http = domain_http_samples.get(dom, [])
        dom_http_html = html_rows_http(dom_http, domain_pages_map, ip_pages_map, limit=args.domain_http_max)
        dom_http_html = dom_http_html.replace("href='domains/", "href='../domains/").replace("href='ips/", "href='../ips/")

        dmap = {
            "__CSS__": shared_css(),
            "__JS_COMMON__": shared_js_common(),
            "__DOMAIN__": html.escape(dom),
            "__BACK__": "../{}".format(html.escape(index_html.name)),
            "__TOTAL__": html.escape(str(cnt)),
            "__DNS__": html.escape(str(src_dns.get(dom, 0))),
            "__SNI__": html.escape(str(src_sni.get(dom, 0))),
            "__HTTP__": html.escape(str(src_http.get(dom, 0))),
            "__DNS_IPS__": dns_ips_html,
            "__CONTACT_IPS__": contact_ips_html,
            "__HTTP_ROWS__": dom_http_html,
        }
        page_path.write_text(render_template(DOMAIN_TEMPLATE, dmap), encoding="utf-8")

    # IP pages
    for ip in ranked_ips:
        rel = ip_pages_map.get(ip)
        if not rel:
            continue
        page_path = report_dir / rel
        ensure_dir(page_path.parent)

        dns_doms = ip2doms.get(ip, [])
        dns_dom_html_list = []
        for d in dns_doms[:80]:
            href = domain_pages_map.get(d)
            if href:
                dns_dom_html_list.append("<a class='mono' href='../{}'>{}</a>".format(html.escape(href), html.escape(d)))
            else:
                dns_dom_html_list.append("<span class='mono'>{}</span>".format(html.escape(d)))
        dns_dom_html = ", ".join(dns_dom_html_list) if dns_dom_html_list else "—"

        contact_doms = [d for d, _ in ip2dom_contact.get(ip, Counter()).most_common(80)]
        contact_dom_html_list = []
        for d in contact_doms:
            href = domain_pages_map.get(d)
            if href:
                contact_dom_html_list.append("<a class='mono' href='../{}'>{}</a>".format(html.escape(href), html.escape(d)))
            else:
                contact_dom_html_list.append("<span class='mono'>{}</span>".format(html.escape(d)))
        contact_dom_html = ", ".join(contact_dom_html_list) if contact_dom_html_list else "—"

        ip_http = ip_http_samples.get(ip, [])
        ip_http_html = html_rows_http(ip_http, domain_pages_map, ip_pages_map, limit=args.ip_http_max)
        ip_http_html = ip_http_html.replace("href='domains/", "href='../domains/").replace("href='ips/", "href='../ips/")

        imap = {
            "__CSS__": shared_css(),
            "__JS_COMMON__": shared_js_common(),
            "__IP__": html.escape(ip),
            "__BACK__": "../{}".format(html.escape(index_html.name)),
            "__EVENTS__": html.escape(str(ip_event_counter.get(ip, 0))),
            "__CONTACT_COUNT__": html.escape(str(len(ip2dom_contact.get(ip, {})))),
            "__DNS_DOMS__": dns_dom_html,
            "__CONTACT_DOMS__": contact_dom_html,
            "__HTTP_ROWS__": ip_http_html,
        }
        page_path.write_text(render_template(IP_TEMPLATE, imap), encoding="utf-8")

    print("[+] Report generated:")
    print("    {}".format(index_html))
    print("[+] Domain pages: {}".format(len(domain_pages_map)))
    print("[+] IP pages: {} (limit={})".format(len(ip_pages_map), args.ip_pages_limit))


if __name__ == "__main__":
    main()
