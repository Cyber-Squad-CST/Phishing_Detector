#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import sys
import json
import re
import socket
import ssl
import time
import csv
import shutil
import subprocess
from datetime import datetime
from urllib.parse import urlparse

# ==================== Auto Install ====================
def install_requirements():
    required = ["requests", "dnspython", "rich"]
    for package in required:
        try:
            if package == "dnspython":
                __import__("dns")
            else:
                __import__(package)
        except ImportError:
            print(f"[!] Installing {package}...")
            subprocess.check_call([sys.executable, "-m", "pip", "install", package, "-q"])
            print(f"[+] {package} installed!")

install_requirements()

import requests
import dns.resolver
from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.prompt import Prompt, Confirm
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn, TimeElapsedColumn
from rich import box
from rich.align import Align
from rich.theme import Theme
from rich.syntax import Syntax
from rich.columns import Columns

# ==================== Themes ====================
THEMES = {
    "1": {"name": "Classic", "theme": Theme({"info": "cyan", "warning": "yellow", "danger": "bold red", "success": "bold green", "title": "bold magenta", "highlight": "bold bright_cyan"})},
    "2": {"name": "Matrix", "theme": Theme({"info": "bright_green", "warning": "green", "danger": "bold bright_red", "success": "bold bright_green", "title": "bold bright_green", "highlight": "bold green"})},
    "3": {"name": "Cyberpunk", "theme": Theme({"info": "bright_magenta", "warning": "bright_yellow", "danger": "bold bright_red", "success": "bold bright_cyan", "title": "bold bright_magenta", "highlight": "bold bright_cyan"})},
    "4": {"name": "Ocean", "theme": Theme({"info": "bright_blue", "warning": "cyan", "danger": "bold red", "success": "bold bright_blue", "title": "bold bright_blue", "highlight": "bold cyan"})},
    "5": {"name": "Fire", "theme": Theme({"info": "bright_yellow", "warning": "yellow", "danger": "bold bright_red", "success": "bold yellow", "title": "bold bright_red", "highlight": "bold bright_yellow"})},
    "6": {"name": "Purple Haze", "theme": Theme({"info": "bright_magenta", "warning": "magenta", "danger": "bold red", "success": "bold bright_magenta", "title": "bold bright_magenta", "highlight": "bold magenta"})},
}

HISTORY_FILE = "scan_history.json"
CONFIG_FILE = "config.json"
REPORTS_DIR = "reports"
BACKUP_DIR = "backups"
LOG_FILE = "session_log.txt"

os.makedirs(REPORTS_DIR, exist_ok=True)
os.makedirs(BACKUP_DIR, exist_ok=True)

def force_clear():
    os.system('cls' if os.name == 'nt' else 'clear')

def load_config():
    default = {"virustotal_api_key": "", "theme": "1"}
    if os.path.exists(CONFIG_FILE):
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            default.update(data)
    return default

def save_config(config):
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(config, f, indent=4)

def load_history():
    if os.path.exists(HISTORY_FILE):
        with open(HISTORY_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return []

def save_history(entry):
    history = load_history()
    history.insert(0, entry)
    history = history[:500]
    with open(HISTORY_FILE, "w", encoding="utf-8") as f:
        json.dump(history, f, indent=4, ensure_ascii=False)

def log_session(message):
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {message}\n")

def save_individual_report(entry):
    filename = f"{REPORTS_DIR}/report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(entry, f, indent=4, ensure_ascii=False)
    return filename

def get_console(config):
    theme_id = config.get("theme", "1")
    theme = THEMES.get(theme_id, THEMES["1"])["theme"]
    return Console(theme=theme)

# ==================== Banner ====================
def show_banner(console, config):
    force_clear()
    console.clear()
    theme_name = THEMES.get(config.get("theme", "1"), THEMES["1"])["name"]

    banner = f"""
[bold bright_cyan]
    ██████╗ ██╗  ██╗██╗███████╗██╗  ██╗██╗███╗   ██╗ ██████╗ 
    ██╔══██╗██║  ██║██║██╔════╝██║  ██║██║████╗  ██║██╔════╝ 
    ██████╔╝███████║██║███████╗███████║██║██╔██╗ ██║██║  ███╗
    ██╔═══╝ ██╔══██║██║╚════██║██╔══██║██║██║╚██╗██║██║   ██║
    ██║     ██║  ██║██║███████║██║  ██║██║██║ ╚████║╚██████╔╝
    ╚═╝     ╚═╝  ╚═╝╚═╝╚══════╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝ ╚═════╝ 
[/bold bright_cyan]
[bold bright_magenta]          ⚡ ADVANCED PHISHING DETECTOR  v11.0 ⚡[/bold bright_magenta]
[bold green]     Dual Menu • Progress % • Geolocation • Backup • Themes[/bold green]
[dim]Theme: {theme_name}  •  {datetime.now().strftime('%d %b %Y  %H:%M:%S')}[/dim]
"""
    console.print(Align.center(banner))
    console.print()

# ==================== Analysis Engine ====================
def is_ip(host):
    try:
        socket.inet_aton(host)
        return True
    except:
        return False

def get_keywords(url):
    keys = ["login", "signin", "verify", "account", "update", "secure", "banking", "paypal",
            "appleid", "microsoft", "google", "facebook", "instagram", "confirm", "suspended",
            "limited", "urgent", "password", "credential", "wallet", "crypto", "metamask",
            "support", "security", "alert", "invoice", "recovery", "unlock", "document"]
    return [k for k in keys if k in url.lower()]

def analyze_heuristics(url):
    score = 0
    reasons = []
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    parsed = urlparse(url)
    domain = parsed.hostname or ""

    if is_ip(domain):
        score += 45
        reasons.append("IP address used instead of domain")
    found = get_keywords(url)
    if found:
        score += 12 * min(len(found), 5)
        reasons.append(f"Suspicious keywords: {', '.join(found[:5])}")
    if len(url) > 85:
        score += 15
        reasons.append("URL is very long")
    if domain.count(".") >= 4:
        score += 20
        reasons.append("Too many subdomains")
    bad_tlds = [".xyz", ".top", ".club", ".info", ".tk", ".ml", ".ga", ".cf", ".gq", ".icu", ".buzz", ".work", ".click"]
    for tld in bad_tlds:
        if domain.endswith(tld):
            score += 25
            reasons.append(f"Suspicious TLD: {tld}")
            break
    if "@" in url:
        score += 50
        reasons.append("Contains '@' symbol")
    if domain.count("-") >= 2:
        score += 12
        reasons.append("Multiple hyphens in domain")
    if url.startswith("http://"):
        score += 10
        reasons.append("Insecure HTTP")
    return min(score, 100), reasons, domain, url

def resolve_domain(domain):
    try:
        return True, socket.gethostbyname(domain)
    except:
        return False, None

def get_full_dns(domain):
    records = {"A": [], "MX": [], "NS": [], "TXT": []}
    try:
        for rtype in records.keys():
            try:
                answers = dns.resolver.resolve(domain, rtype)
                records[rtype] = [str(r).rstrip(".") for r in answers]
            except:
                pass
    except:
        pass
    return records

def get_geolocation(ip):
    if not ip:
        return None
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,org", timeout=6)
        if r.status_code == 200 and r.json().get("status") == "success":
            return r.json()
    except:
        pass
    return None

def get_redirects_and_headers(url):
    try:
        resp = requests.get(url, timeout=10, allow_redirects=True, headers={"User-Agent": "Mozilla/5.0"})
        chain = [r.url for r in resp.history] + [resp.url]
        return chain, resp.status_code, dict(resp.headers)
    except:
        return [], None, {}

def get_ssl_info(domain):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                issuer = dict(x[0] for x in cert.get("issuer", []))
                subject = dict(x[0] for x in cert.get("subject", []))
                return {
                    "issuer": issuer.get("organizationName", "Unknown"),
                    "subject": subject.get("commonName", domain),
                    "expires": cert.get("notAfter", "Unknown")
                }
    except:
        return None

def analyze_email(email):
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    if not re.match(pattern, email):
        return 80, ["Invalid email format"], False
    domain = email.split("@")[1]
    score = 0
    reasons = []
    disposable = ["tempmail.com", "guerrillamail.com", "10minutemail.com", "mailinator.com",
                  "yopmail.com", "throwawaymail.com", "temp-mail.org", "fakeinbox.com"]
    if domain.lower() in disposable:
        score += 65
        reasons.append("Disposable email domain")
    resolved, _ = resolve_domain(domain)
    if not resolved:
        score += 35
        reasons.append("Domain does not resolve")
    else:
        reasons.append("Domain resolves")
    try:
        answers = dns.resolver.resolve(domain, "MX")
        reasons.append(f"MX records found ({len(answers)})")
    except:
        score += 30
        reasons.append("No MX records")
    return min(score, 100), reasons, score < 45

def virustotal_check(url, api_key):
    if not api_key:
        return None
    try:
        headers = {"x-apikey": api_key}
        r = requests.post("https://www.virustotal.com/api/v3/urls", headers=headers, data={"url": url}, timeout=15)
        if r.status_code != 200:
            return None
        analysis_id = r.json()["data"]["id"]
        time.sleep(3)
        report = requests.get(f"https://www.virustotal.com/api/v3/analyses/{analysis_id}", headers=headers, timeout=15)
        if report.status_code == 200:
            return report.json()["data"]["attributes"]["stats"]
    except:
        pass
    return None

# ==================== Display Reports ====================
def show_url_report(console, data):
    score = data["score"]
    if score >= 65:
        risk_text = Text(" HIGH RISK ", style="bold white on red")
    elif score >= 35:
        risk_text = Text(" MEDIUM RISK ", style="bold black on yellow")
    else:
        risk_text = Text(" LOW RISK ", style="bold white on green")

    table = Table(title="URL Analysis Report", box=box.DOUBLE_EDGE, header_style="title", show_lines=True)
    table.add_column("Field", style="warning", width=20)
    table.add_column("Value")
    table.add_row("URL", data["target"])
    table.add_row("Domain", data.get("domain", "N/A"))
    table.add_row("IP Address", data.get("ip") or "Not resolved")
    table.add_row("Risk Score", f"{score}/100")
    table.add_row("Risk Level", risk_text)
    console.print(table)

    if data.get("geo"):
        geo = data["geo"]
        geo_table = Table(title="IP Geolocation", box=box.SIMPLE)
        geo_table.add_column("Field", style="info")
        geo_table.add_column("Value")
        geo_table.add_row("Country", geo.get("country", "N/A"))
        geo_table.add_row("City", geo.get("city", "N/A"))
        geo_table.add_row("ISP", geo.get("isp", "N/A"))
        console.print(geo_table)

    if data.get("reasons"):
        rtable = Table(title="Detection Reasons", box=box.ROUNDED, show_header=False)
        rtable.add_column(style="danger")
        for r in data["reasons"]:
            rtable.add_row(f"• {r}")
        console.print(rtable)

    if data.get("redirects"):
        redir = Table(title="Redirect Chain", box=box.SIMPLE)
        redir.add_column("#", style="dim", width=4)
        redir.add_column("URL")
        for i, u in enumerate(data["redirects"], 1):
            redir.add_row(str(i), u)
        console.print(redir)

    if data.get("ssl"):
        ssl_table = Table(title="SSL Certificate", box=box.SIMPLE)
        ssl_table.add_column("Field", style="info")
        ssl_table.add_column("Value")
        ssl_table.add_row("Issuer", data["ssl"].get("issuer", "N/A"))
        ssl_table.add_row("Expires", data["ssl"].get("expires", "N/A"))
        console.print(ssl_table)

    if data.get("vt"):
        vt = Table(title="VirusTotal", box=box.SIMPLE)
        vt.add_column("Category", style="info")
        vt.add_column("Count", style="bold")
        vt.add_row("Malicious", str(data["vt"].get("malicious", 0)))
        vt.add_row("Suspicious", str(data["vt"].get("suspicious", 0)))
        vt.add_row("Harmless", str(data["vt"].get("harmless", 0)))
        console.print(vt)

def show_email_report(console, data):
    score = data["score"]
    risk_text = Text(" HIGH RISK ", style="bold white on red") if score >= 50 else \
                Text(" MEDIUM RISK ", style="bold black on yellow") if score >= 25 else \
                Text(" LOW RISK ", style="bold white on green")

    table = Table(title="Email Analysis Report", box=box.DOUBLE_EDGE, header_style="title")
    table.add_column("Field", style="warning", width=18)
    table.add_column("Value")
    table.add_row("Email", data["target"])
    table.add_row("Risk Score", f"{score}/100")
    table.add_row("Risk Level", risk_text)
    console.print(table)

    if data.get("reasons"):
        rtable = Table(title="Details", box=box.ROUNDED, show_header=False)
        rtable.add_column()
        for r in data["reasons"]:
            rtable.add_row(f"• {r}")
        console.print(rtable)

# ==================== View Files ====================
def view_history_json(console):
    if not os.path.exists(HISTORY_FILE):
        console.print("[warning]No history file found.[/warning]")
        return
    with open(HISTORY_FILE, "r", encoding="utf-8") as f:
        content = f.read()
    console.print(Panel(Syntax(content, "json", theme="monokai", line_numbers=True, word_wrap=True),
                        title="scan_history.json", border_style="info"))

def view_config_json(console):
    if not os.path.exists(CONFIG_FILE):
        console.print("[warning]No config file found.[/warning]")
        return
    with open(CONFIG_FILE, "r", encoding="utf-8") as f:
        content = f.read()
    console.print(Panel(Syntax(content, "json", theme="monokai", line_numbers=True),
                        title="config.json", border_style="info"))

def view_session_log(console):
    if not os.path.exists(LOG_FILE):
        console.print("[warning]No log file found.[/warning]")
        return
    with open(LOG_FILE, "r", encoding="utf-8") as f:
        lines = f.readlines()[-60:]
    console.print(Panel("".join(lines) or "Empty log", title="session_log.txt (Last 60 lines)", border_style="info"))

def view_reports(console):
    files = sorted([f for f in os.listdir(REPORTS_DIR) if f.endswith(".json")], reverse=True)
    if not files:
        console.print("[warning]No reports found.[/warning]")
        return
    console.print("\n[bold]Reports:[/bold]")
    for i, f in enumerate(files[:10], 1):
        console.print(f"  [{i}] {f}")
    choice = Prompt.ask("Select (Enter to cancel)", default="").strip()
    if choice.isdigit() and 1 <= int(choice) <= len(files[:10]):
        with open(os.path.join(REPORTS_DIR, files[int(choice)-1]), "r", encoding="utf-8") as f:
            content = f.read()
        console.print(Panel(Syntax(content, "json", theme="monokai", line_numbers=True, word_wrap=True),
                            title=files[int(choice)-1], border_style="cyan"))

# ==================== Core Actions with Better Progress ====================
def scan_url(console, config):
    url = Prompt.ask("\n[bold yellow]Enter URL[/bold yellow]").strip()
    if not url:
        return

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(bar_width=40),
        TaskProgressColumn(),
        TimeElapsedColumn(),
        console=console
    ) as progress:
        task = progress.add_task("Starting analysis...", total=100)

        progress.update(task, description="Heuristic analysis...", completed=15)
        score, reasons, domain, clean_url = analyze_heuristics(url)
        time.sleep(0.3)

        progress.update(task, description="Resolving domain...", completed=30)
        resolved, ip = resolve_domain(domain)
        time.sleep(0.2)

        progress.update(task, description="Fetching DNS records...", completed=45)
        dns_records = get_full_dns(domain) if domain else {}
        time.sleep(0.3)

        progress.update(task, description="Checking redirects & headers...", completed=60)
        redirects, status, headers = get_redirects_and_headers(clean_url)
        time.sleep(0.4)

        progress.update(task, description="Checking SSL certificate...", completed=75)
        ssl_info = get_ssl_info(domain) if domain else None
        time.sleep(0.3)

        progress.update(task, description="Getting geolocation...", completed=88)
        geo = get_geolocation(ip)
        time.sleep(0.3)

        vt = None
        if config.get("virustotal_api_key"):
            progress.update(task, description="VirusTotal scanning...", completed=95)
            vt = virustotal_check(clean_url, config["virustotal_api_key"])

        progress.update(task, description="Completed!", completed=100)
        time.sleep(0.4)

    data = {
        "type": "url", "target": clean_url, "domain": domain, "ip": ip,
        "score": score, "risk": "HIGH" if score >= 65 else "MEDIUM" if score >= 35 else "LOW",
        "reasons": reasons, "redirects": redirects, "ssl": ssl_info,
        "dns": dns_records, "geo": geo, "headers": headers, "vt": vt,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }

    console.print()
    show_url_report(console, data)
    save_history(data)
    log_session(f"URL scanned: {clean_url} | Score: {score}")

    if Confirm.ask("\n[cyan]Save detailed report?[/cyan]", default=False):
        path = save_individual_report(data)
        console.print(f"[success]Saved → {path}[/success]")
    console.print("\n[success]✓ Scan completed[/success]")

def scan_email(console):
    email = Prompt.ask("\n[bold yellow]Enter Email[/bold yellow]").strip()
    if not email:
        return

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(bar_width=40),
        TaskProgressColumn(),
        console=console
    ) as progress:
        task = progress.add_task("Analyzing email...", total=100)
        progress.update(task, completed=30)
        score, reasons, is_safe = analyze_email(email)
        progress.update(task, completed=100, description="Done!")
        time.sleep(0.4)

    data = {
        "type": "email", "target": email, "score": score,
        "risk": "HIGH" if score >= 50 else "MEDIUM" if score >= 25 else "LOW",
        "reasons": reasons, "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
    console.print()
    show_email_report(console, data)
    save_history(data)
    log_session(f"Email scanned: {email}")
    console.print("\n[success]✓ Scan completed[/success]")

def process_batch(console, config, urls):
    results = []
    total = len(urls)
    console.print(f"\n[info]Scanning {total} URLs...[/info]\n")

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(bar_width=40),
        TaskProgressColumn(),
        TimeElapsedColumn(),
        console=console
    ) as progress:
        task = progress.add_task("Batch scanning...", total=total)

        for i, url in enumerate(urls, 1):
            progress.update(task, description=f"Scanning ({i}/{total}): {url[:40]}...")
            score, reasons, domain, clean_url = analyze_heuristics(url)
            resolved, ip = resolve_domain(domain)
            data = {
                "type": "url", "target": clean_url, "domain": domain, "ip": ip,
                "score": score, "risk": "HIGH" if score >= 65 else "MEDIUM" if score >= 35 else "LOW",
                "reasons": reasons, "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            }
            save_history(data)
            results.append(data)
            progress.advance(task)
            time.sleep(0.15)

    # Show summary only (to keep clean)
    high = sum(1 for r in results if r["risk"] == "HIGH")
    medium = sum(1 for r in results if r["risk"] == "MEDIUM")
    low = sum(1 for r in results if r["risk"] == "LOW")

    summary = Table(title="Batch Summary", box=box.DOUBLE_EDGE)
    summary.add_column("Risk", style="warning")
    summary.add_column("Count", style="bold")
    summary.add_row("HIGH", str(high))
    summary.add_row("MEDIUM", str(medium))
    summary.add_row("LOW", str(low))
    summary.add_row("Total", str(total))
    console.print(summary)
    console.print("[success]✓ Batch completed[/success]")

def batch_scan_manual(console, config):
    console.print("\n[info]Enter URLs (one per line). Type 'done' to finish:[/info]")
    urls = []
    while True:
        line = Prompt.ask("", default="").strip()
        if line.lower() == "done":
            break
        if line:
            urls.append(line)
    if urls:
        process_batch(console, config, urls)

def batch_scan_file(console, config):
    filepath = Prompt.ask("\n[yellow]Enter .txt file path[/yellow]").strip()
    if not os.path.exists(filepath):
        console.print("[danger]File not found![/danger]")
        return
    with open(filepath, "r", encoding="utf-8") as f:
        urls = [line.strip() for line in f if line.strip()]
    if urls:
        process_batch(console, config, urls)

def view_history(console, risk_filter=None):
    history = load_history()
    if risk_filter:
        history = [h for h in history if h["risk"] == risk_filter]
    if not history:
        console.print("[warning]No history found.[/warning]")
        return
    table = Table(title="Scan History", box=box.DOUBLE_EDGE, header_style="title")
    table.add_column("#", width=4)
    table.add_column("Time", width=16)
    table.add_column("Type", width=7)
    table.add_column("Target")
    table.add_column("Score", width=7)
    table.add_column("Risk", width=9)
    for i, item in enumerate(history[:30], 1):
        risk_style = "danger" if item["risk"] == "HIGH" else "warning" if item["risk"] == "MEDIUM" else "success"
        table.add_row(str(i), item["timestamp"], item["type"].upper(),
                      item["target"][:42] + ("..." if len(item["target"]) > 42 else ""),
                      str(item["score"]), Text(item["risk"], style=risk_style))
    console.print(table)

def filter_history(console):
    console.print("\n[1] HIGH  [2] MEDIUM  [3] LOW  [4] All")
    choice = Prompt.ask("Select", choices=["1","2","3","4"], default="4")
    mapping = {"1": "HIGH", "2": "MEDIUM", "3": "LOW", "4": None}
    view_history(console, mapping[choice])

def search_history(console):
    query = Prompt.ask("\n[yellow]Keyword[/yellow]").strip().lower()
    if not query:
        return
    results = [h for h in load_history() if query in h["target"].lower()]
    if not results:
        console.print("[warning]No results.[/warning]")
        return
    table = Table(title=f"Search: {query}", box=box.SIMPLE)
    table.add_column("Time")
    table.add_column("Target")
    table.add_column("Risk")
    for item in results[:15]:
        table.add_row(item["timestamp"], item["target"][:50], item["risk"])
    console.print(table)

def show_stats(console):
    history = load_history()
    table = Table(title="Statistics", box=box.DOUBLE_EDGE, header_style="title")
    table.add_column("Metric", style="warning")
    table.add_column("Count", style="bold")
    table.add_row("Total Scans", str(len(history)))
    table.add_row("URL Scans", str(sum(1 for h in history if h["type"] == "url")))
    table.add_row("Email Scans", str(sum(1 for h in history if h["type"] == "email")))
    table.add_row("High Risk", str(sum(1 for h in history if h["risk"] == "HIGH")))
    table.add_row("Medium Risk", str(sum(1 for h in history if h["risk"] == "MEDIUM")))
    table.add_row("Low Risk", str(sum(1 for h in history if h["risk"] == "LOW")))
    console.print(table)

def export_csv(console):
    history = load_history()
    if not history:
        console.print("[warning]No data.[/warning]")
        return
    filename = f"history_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    with open(filename, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["timestamp", "type", "target", "score", "risk"])
        writer.writeheader()
        for item in history:
            writer.writerow({k: item.get(k) for k in writer.fieldnames})
    console.print(f"[success]Exported → {filename}[/success]")

def backup_data(console):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(BACKUP_DIR, f"backup_{timestamp}")
    os.makedirs(path, exist_ok=True)
    for f in [HISTORY_FILE, CONFIG_FILE, LOG_FILE]:
        if os.path.exists(f):
            shutil.copy2(f, path)
    console.print(f"[success]Backup → {path}[/success]")

def restore_data(console):
    backups = sorted([d for d in os.listdir(BACKUP_DIR) if d.startswith("backup_")], reverse=True)
    if not backups:
        console.print("[warning]No backups.[/warning]")
        return
    for i, b in enumerate(backups[:6], 1):
        console.print(f"  [{i}] {b}")
    choice = Prompt.ask("Select", default="").strip()
    if choice.isdigit() and 1 <= int(choice) <= len(backups[:6]):
        if Confirm.ask("Restore?"):
            for f in [HISTORY_FILE, CONFIG_FILE, LOG_FILE]:
                src = os.path.join(BACKUP_DIR, backups[int(choice)-1], f)
                if os.path.exists(src):
                    shutil.copy2(src, f)
            console.print("[success]Restored![/success]")

def change_theme(console, config):
    for k, v in THEMES.items():
        mark = " ←" if config.get("theme") == k else ""
        console.print(f"  [{k}] {v['name']}{mark}")
    choice = Prompt.ask("Select", choices=list(THEMES.keys()))
    config["theme"] = choice
    save_config(config)
    return get_console(config)

def clear_history(console):
    if Confirm.ask("[danger]Clear history?[/danger]"):
        if os.path.exists(HISTORY_FILE):
            os.remove(HISTORY_FILE)
        console.print("[success]Cleared![/success]")

def set_api(console, config):
    key = Prompt.ask("VirusTotal API Key (empty to remove)", default="").strip()
    config["virustotal_api_key"] = key
    save_config(config)
    console.print("[success]Saved![/success]" if key else "[warning]Removed![/warning]")

def show_about(console):
    console.print(Panel(
        "[bold]Advanced Phishing Detector v11.0[/bold]\n\n"
        "• Dual column menu\n"
        "• Real progress bar with %\n"
        "• Geolocation + DNS + SSL\n"
        "• Backup / Restore / Themes",
        title="About", border_style="info"
    ))

# ==================== Main ====================
def main():
    config = load_config()
    console = get_console(config)
    log_session("Tool started")
    force_clear()

    while True:
        try:
            show_banner(console, config)

            # ========== Dual Column Menu ==========
            left_menu = Table(box=box.ROUNDED, show_header=False, padding=(0, 1), expand=True)
            left_menu.add_column(width=5, style="highlight")
            left_menu.add_column()
            left_menu.add_row("[1]", "Scan URL")
            left_menu.add_row("[2]", "Scan Email")
            left_menu.add_row("[3]", "Batch (Manual)")
            left_menu.add_row("[4]", "Batch (File)")
            left_menu.add_row("[5]", "View History")
            left_menu.add_row("[6]", "Filter by Risk")
            left_menu.add_row("[7]", "Search History")
            left_menu.add_row("[8]", "Statistics")
            left_menu.add_row("[9]", "Export CSV")
            left_menu.add_row("[0]", "Exit")

            right_menu = Table(box=box.ROUNDED, show_header=False, padding=(0, 1), expand=True)
            right_menu.add_column(width=5, style="highlight")
            right_menu.add_column()
            right_menu.add_row("[10]", "Backup Data")
            right_menu.add_row("[11]", "Restore Data")
            right_menu.add_row("[12]", "Change Theme")
            right_menu.add_row("[13]", "Set VT API Key")
            right_menu.add_row("[14]", "Clear History")
            right_menu.add_row("[15]", "View History JSON")
            right_menu.add_row("[16]", "View Config JSON")
            right_menu.add_row("[17]", "View Session Log")
            right_menu.add_row("[18]", "View Reports")
            right_menu.add_row("[19]", "About")

            console.print(Columns([left_menu, right_menu], equal=True, expand=True))

            choice = Prompt.ask("\n[bold green]Select option[/bold green]", default="").strip()

            if not choice:
                continue

            actions = {
                "1": lambda: scan_url(console, config),
                "2": lambda: scan_email(console),
                "3": lambda: batch_scan_manual(console, config),
                "4": lambda: batch_scan_file(console, config),
                "5": lambda: view_history(console),
                "6": lambda: filter_history(console),
                "7": lambda: search_history(console),
                "8": lambda: show_stats(console),
                "9": lambda: export_csv(console),
                "10": lambda: backup_data(console),
                "11": lambda: restore_data(console),
                "12": lambda: change_theme(console, config),
                "13": lambda: set_api(console, config),
                "14": lambda: clear_history(console),
                "15": lambda: view_history_json(console),
                "16": lambda: view_config_json(console),
                "17": lambda: view_session_log(console),
                "18": lambda: view_reports(console),
                "19": lambda: show_about(console),
            }

            if choice == "0":
                force_clear()
                console.print("\n[success]Thanks for using the tool. Stay safe![/success]\n")
                break
            elif choice in actions:
                if choice == "12":
                    console = actions[choice]()
                else:
                    actions[choice]()
            else:
                console.print("[danger]Invalid option![/danger]")
                time.sleep(0.7)
                continue

            Prompt.ask("\n[dim]Press Enter to return to menu[/dim]", default="")

        except KeyboardInterrupt:
            force_clear()
            console.print("\n[danger]Exited by user.[/danger]\n")
            break
        except Exception as e:
            console.print(f"\n[danger]Error: {e}[/danger]")
            Prompt.ask("[dim]Press Enter[/dim]", default="")

if __name__ == "__main__":
    main()
