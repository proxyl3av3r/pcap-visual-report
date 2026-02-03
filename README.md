# 🔎 PCAP Visual Report Generator

> ⚡ Fast, modern, forensic-friendly HTML reports from `.pcap / .pcapng`  
> Built for analysts who **don’t want to dig inside Wireshark manually**

<p align="center">
  <img src="docs/assets/overview.png" alt="Report overview screenshot" width="900">
</p>

<p align="center">
  <img src="docs/assets/demo.gif" alt="Demo GIF" width="900">
</p>

---

## ✨ What is this?

**PCAP Visual Report Generator** converts raw network captures into a **beautiful interactive website**.

Instead of:
- opening Wireshark
- applying dozens of filters
- manually extracting DNS/SNI/HTTP

You get:

👉 **ready-to-share HTML report with navigation, charts, domain/IP drill-down pages**

---

## 🚀 Features

### Core
- ✅ DNS queries parsing
- ✅ TLS SNI extraction (HTTPS domains)
- ✅ HTTP requests extraction
- ✅ Domain ↔ IP correlation
- ✅ Conversations & endpoints
- ✅ Protocol hierarchy
- ✅ Timeline charts (packets / bytes)

### UI
- ✅ Modern responsive design
- ✅ Light / Dark theme switch
- ✅ Tooltips with explanations
- ✅ DataTables (search, filter, sort)
- ✅ Click domain → open domain page
- ✅ Click IP → open IP page
- ✅ Hover domain → show IPs
- ✅ Hover IP → show domains

### Performance
- ✅ Uses **fixed tshark passes only**
- ❌ NO per-IP/per-domain scans
- ⚡ Works fast even on large captures (GB+)

---

## 📸 Screenshots

<p align="center">
  <img src="docs/assets/domain_page.png" alt="Domain page screenshot" width="900">
</p>

---

## 🛠 Requirements

### Mandatory
- Python 3.9+
- tshark (Wireshark CLI)

Install tshark:

**macOS**
```bash
brew install wireshark
```

**Ubuntu/Debian**
```bash
sudo apt install tshark
```

**Windows**
Install Wireshark → enable `tshark` in PATH.

---

## ▶ Usage

Basic:

```bash
python3 pcap_report.py capture.pcap -o report.html
```

Output:

```
report_report/
 ├─ report.html
 ├─ domains/
 │   ├─ google.com.html
 │   ├─ telegram.org.html
 │   └─ ...
 └─ ips/
     ├─ 142.250.74.14.html
     └─ ...
```

Open:

```
report_report/report.html
```

---

## 🔐 Security note

This tool:
- does NOT modify PCAP
- does NOT upload anything
- runs locally only
- generates static files only

---

# 🇺🇦 Українська версія

## 🔎 Генератор HTML-звітів з PCAP

Інструмент перетворює `.pcap / .pcapng` у **зручний веб-звіт**.

<p align="center">
  <img src="docs/assets/overview.png" alt="Скріншот головної сторінки" width="900">
</p>

---

## ✨ Можливості

- DNS запити
- TLS SNI (HTTPS домени)
- HTTP трафік
- відповідність домен ↔ IP
- Conversations / Endpoints
- Таймлайн трафіку
- Ієрархія протоколів
- Світла/темна тема + перемикач
- Інтерактивні таблиці (пошук/сортування)
- Перехід на сторінки доменів та IP

---

## ▶ Використання

```bash
python3 pcap_report.py capture.pcap -o report.html
```

Відкрити:

```
report_report/report.html
```

---

## ⭐ Підтримка

Якщо проект корисний — поставте ⭐ та відкривайте PR.
