#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
threat_monitor.py — автоматизированный мониторинг и реагирование на угрозы.

Автор: Гаврюсев Сергей Юрьевич

Источники данных (минимум два из задания):
  1. Логи Suricata — оригинальный eve.json (JSON Lines) из датасета
     Splunk BOTS v1 Boss of the SOC (Attack data).
  2. NVD API (NIST) — карточки CVE: CVSS-скор и severity.
  3. VirusTotal API — репутация внешних IP (демо-кэш при отсутствии ключа).

Логика: парсинг eve.json -> детект угроз (алерты Suricata с CVSS,
DNS-beaconing по временным интервалам) -> обогащение из NVD/VirusTotal ->
реагирование (имитация блокировки + уведомление) -> отчёт json/csv + график.

Запуск:
    python threat_monitor.py            # реальная работа, ключи из окружения
    python threat_monitor.py --demo     # воспроизводимо, без интернета и ключей

Переменные окружения (все опциональны):
    VIRUSTOTAL_API_KEY  — ключ VirusTotal (иначе демо-ответы из api_cache/)
    NVD_API_KEY         — ключ NVD (без ключа лимит 5 запросов/30 c, кэш помогает)
    TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID — реальная отправка уведомлений
"""

import argparse
import ipaddress
import json
import os
import re
import statistics
import sys
from collections import Counter, defaultdict
from datetime import datetime

import requests

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_PATH = os.path.join(BASE_DIR, "logs", "eve.json")
REPORT_JSON = os.path.join(BASE_DIR, "report.json")
REPORT_CSV = os.path.join(BASE_DIR, "report.csv")
CHART_PNG = os.path.join(BASE_DIR, "threat_report.png")
NVD_CACHE = os.path.join(BASE_DIR, "nvd_cache")
VT_CACHE = os.path.join(BASE_DIR, "api_cache")

CVSS_HIGH = 7.0          # порог "высокая опасность" для CVSS v3
BEACON_MIN_BURST = 5     # повторов домена в окне <=2 c, чтобы считать всплеском
BEACON_BURSTS_MIN = 5    # минимальное число всплесков (классический beaconing)
BEACON_FLOOD_MIN = 15    # запросов в одном всплеске — DNS flood / rebinding
BEACON_CV_MAX = 0.35     # коэффициент вариации интервалов для строгого ритма
BEACON_RHYTHM_N = 25     # минимум запросов для оценки ритма
# Инфраструктурные домены (ОС/браузер/обновления) — регулярные запросы к ним
# нормальны, при детекте beaconing исключаем их.
BENIGN_DOMAINS = (
    "microsoft.com", "microsoft", "windowsupdate", "msftconnecttest",
    "akamaiedge", "akadns", "akamai", "nsatc.net", "live.com",
    "gvt1.com", "googlesyndication", "cloudflare", "waynecorpinc.local",
    "wpad", "isatap", "in-addr.arpa", "ip6.arpa",
)

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


# ---------------------------------------------------------------------------
# HTTP-хелперы с кэшем: реальная сеть или записанные ответы (--demo / нет ключа)
# ---------------------------------------------------------------------------

def _cache_read(cache_dir, name):
    path = os.path.join(cache_dir, name + ".json")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    return None


def _cache_write(cache_dir, name, data):
    os.makedirs(cache_dir, exist_ok=True)
    with open(os.path.join(cache_dir, name + ".json"), "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False)


def http_json(url, headers=None, timeout=20):
    resp = requests.get(url, headers=headers or {"User-Agent": "threat-monitor/1.0"},
                        timeout=timeout)
    resp.raise_for_status()
    return resp.json()


def get_cve(cve_id, demo=False):
    """Карточка CVE из NVD (бесплатно, без ключа). Кэш — всегда, чтобы
    повторный запуск не зависел от сети и лимитов."""
    cve_id = cve_id.upper()
    cached = _cache_read(NVD_CACHE, cve_id)
    if cached is not None:
        vulns = cached.get("vulnerabilities") or []
        return (vulns[0]["cve"], "nvd_cache") if vulns else (None, "nvd_cache_empty")
    if demo:
        return None, "demo_no_record"
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
    headers = {"User-Agent": "threat-monitor/1.0"}
    if os.environ.get("NVD_API_KEY"):
        headers["apiKey"] = os.environ["NVD_API_KEY"]
    try:
        data = http_json(url, headers=headers)
        vulns = data.get("vulnerabilities") or []
        if not vulns:
            return None, "nvd_not_found"
        _cache_write(NVD_CACHE, cve_id, data)
        return vulns[0]["cve"], "nvd_api"
    except requests.RequestException as exc:
        print(f"  [!] NVD недоступен для {cve_id}: {exc}", file=sys.stderr)
        return None, "nvd_unavailable"


def parse_cvss(cve_entry):
    """Возвращает (score, severity) из карточки NVD: предпочитаем CVSS v3.x."""
    metrics = cve_entry.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        items = metrics.get(key)
        if items:
            data = items[0]["cvssData"]
            return (data.get("baseScore"),
                    data.get("baseSeverity") or _sev_v2(data.get("baseScore")))
    return None, None


def _sev_v2(score):
    if score is None:
        return None
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def get_vt_ip(ip, demo=False):
    """Репутация IP из VirusTotal. Без ключа или в демо — записанные ответы."""
    cached = _cache_read(VT_CACHE, f"vt_ip_{ip}")
    key = os.environ.get("VIRUSTOTAL_API_KEY")
    if cached is not None and (demo or not key):
        return cached, "vt_demo_cache"
    if not key:
        return None, "no_vt_key"
    try:
        data = http_json(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            headers={"X-Apikey": key})
        _cache_write(VT_CACHE, f"vt_ip_{ip}", data)
        return data, "virustotal_api"
    except requests.RequestException as exc:
        print(f"  [!] VirusTotal недоступен для {ip}: {exc}", file=sys.stderr)
        return (cached, "vt_demo_cache") if cached else (None, "vt_unavailable")


# ---------------------------------------------------------------------------
# Источник 1: оригинальный eve.json Suricata (формат JSON Lines)
# ---------------------------------------------------------------------------

def load_eve(path):
    """Построчный парсер eve.json: одна строка = один JSON-объект события.
    Поддерживает и старый формат (весь файл = JSON-массив)."""
    with open(path, encoding="utf-8") as fh:
        head = fh.read(4096).lstrip()
        fh.seek(0)
        if head.startswith("["):          # JSON-массив (несовместимый формат)
            return json.load(fh)
        events = []
        for line in fh:                   # JSON Lines — канонический eve.json
            line = line.strip()
            if line:
                events.append(json.loads(line))
        return events


def parse_ts(value):
    # eve.json BOTSv1: 2016-08-10T15:30:41.811480-0600
    return datetime.strptime(value[:26], "%Y-%m-%dT%H:%M:%S.%f")


def is_external(ip):
    """Внешний ли адрес — корректно через ipaddress, а не по префиксам строк."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (addr.is_private or addr.is_loopback or addr.is_link_local
                or addr.is_multicast or addr.is_reserved or addr.is_unspecified)


def cve_in_signature(signature):
    """CVE берётся СТРОГО из текста сигнатуры Suricata. Никаких домысливаний
    «похожа на SQLi — значит CVE такой-то»: если в сигнатуре номера нет,
    уязвимость не сопоставляется (замечание препода о ложных связках)."""
    m = CVE_RE.search(signature or "")
    return m.group(0).upper() if m else None


# ---------------------------------------------------------------------------
# Детекторы угроз
# ---------------------------------------------------------------------------

def detect_alerts(events):
    """Алерты Suricata: каждая сигнатура -> тип атаки, при наличии CVE в
    сигнатуре — валидированная пара (сигнатура, CVE)."""
    out = []
    for ev in events:
        if ev.get("event_type") != "alert":
            continue
        alert = ev.get("alert", {})
        sig = alert.get("signature", "unknown")
        cve = cve_in_signature(sig)
        src, dst = ev.get("src_ip", ""), ev.get("dest_ip", "")
        out.append({
            "timestamp": ev.get("timestamp"),
            "signature": sig,
            "category": alert.get("category", ""),
            "cve": cve,                      # None — если CVE нет в сигнатуре
            "src_ip": src,
            "dest_ip": dst,
            "src_external": is_external(src),
            "dest_external": is_external(dst),
            "severity": alert.get("severity"),
        })
    return out


def detect_dns_beaconing(events):
    """DNS-beaconing по ВРЕМЕННЫМ ИНТЕРВАЛАМ между запросами.

    Два независимых признака (замечание препода — считать интервалы):
      A) Всплеск (burstable): один и тот же домен многократно запрашивается
         в окне до 2 секунд, таких всплесков много, между всплесками пауза.
      B) Ритм: длинные равномерные интервалы — маленький коэффициент
         вариации (std/mean) интервалов между запросами домена.
    Инфраструктурные домены (обновления ОС и т.п.) исключаются.
    """
    series = defaultdict(list)   # (src, domain) -> [datetime]
    for ev in events:
        if ev.get("event_type") != "dns":
            continue
        dns = ev.get("dns", {})
        if dns.get("type") != "query":
            continue
        domain = (dns.get("rrname") or "").lower().strip(".")
        src = ev.get("src_ip", "")
        if not domain or not src:
            continue
        if any(b in domain for b in BENIGN_DOMAINS):
            continue
        try:
            series[(src, domain)].append(parse_ts(ev["timestamp"]))
        except (ValueError, KeyError):
            continue

    findings = []
    for (src, domain), times in series.items():
        if len(times) < BEACON_MIN_BURST:
            continue
        times.sort()
        deltas = [(b - a).total_seconds() for a, b in zip(times, times[1:])]

        # A) всплески: группы запросов с интервалом <=2 c
        bursts, burst = [], [times[0]]
        for a, b in zip(times, times[1:]):
            if (b - a).total_seconds() <= 2:
                burst.append(b)
            else:
                bursts.append(burst)
                burst = [b]             # a уже учтён в закрытом всплеске
        bursts.append(burst)
        burst_counts = [len(x) for x in bursts if len(x) >= BEACON_MIN_BURST]

        # B) ритм по интервалам между всплесками
        starts = [x[0] for x in bursts]
        gaps = [(b - a).total_seconds() for a, b in zip(starts, starts[1:])]
        cv = None
        if len(gaps) >= 3:
            mean = statistics.fmean(gaps)
            if mean > 0:
                cv = statistics.pstdev(gaps) / mean

        bursty = len(burst_counts) >= BEACON_BURSTS_MIN
        rhythmic = cv is not None and cv <= BEACON_CV_MAX and len(times) >= BEACON_RHYTHM_N
        flood = bool(burst_counts) and max(burst_counts) >= BEACON_FLOOD_MIN
        if bursty or rhythmic or flood:
            pattern = "+".join(p for p, hit in
                               (("bursty", bursty), ("periodic", rhythmic),
                                ("flood", flood)) if hit)
            findings.append({
                "src_ip": src,
                "domain": domain,
                "queries": len(times),
                "first_seen": times[0].isoformat(),
                "last_seen": times[-1].isoformat(),
                "max_burst": max(burst_counts) if burst_counts else 0,
                "bursts": len(burst_counts),
                "median_gap_s": statistics.median(deltas) if deltas else None,
                "interval_cv": round(cv, 3) if cv is not None else None,
                "pattern": pattern,
            })
    findings.sort(key=lambda x: -x["queries"])
    return findings


# ---------------------------------------------------------------------------
# Реагирование
# ---------------------------------------------------------------------------

def block_ip(ip, reason):
    """Имитация блокировки IP (реальные команды не выполняем — по заданию
    достаточно демонстрации логики)."""
    msg = f"[BLOCK] имитация: iptables -A INPUT -s {ip} -j DROP | причина: {reason}"
    print(msg)
    return {"action": "block", "target": ip, "reason": reason,
            "simulated_command": f"iptables -A INPUT -s {ip} -j DROP",
            "executed": False}


def notify(text):
    """Уведомление: консоль + (если заданы ключи) Telegram."""
    print(f"[NOTIFY] {text}")
    token = os.environ.get("TELEGRAM_BOT_TOKEN")
    chat = os.environ.get("TELEGRAM_CHAT_ID")
    if not token or not chat:
        return {"channel": "console", "delivered": True}
    try:
        resp = requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            data={"chat_id": chat, "text": text}, timeout=15)
        resp.raise_for_status()
        return {"channel": "telegram+console", "delivered": True}
    except Exception as exc:                       # noqa: BLE001
        return {"channel": "console", "delivered": False,
                "error": f"telegram: {exc}"}


# ---------------------------------------------------------------------------
# Отчёт и график
# ---------------------------------------------------------------------------

def write_reports(alerts, beacons, vt_results, cvss_by_cve, responses, demo):
    """Формирует report.json и report.csv; анализ сводки — pandas."""
    import pandas as pd

    threats = []
    for a in alerts:
        score, sev = (cvss_by_cve.get(a["cve"], (None, None)) if a["cve"] else (None, None))
        threats.append({
            "type": "suricata_alert",
            "timestamp": a["timestamp"],
            "source": "suricata_eve_json (BOTSv1)",
            "detail": a["signature"],
            "category": a["category"],
            "src_ip": a["src_ip"],
            "dest_ip": a["dest_ip"],
            "cve": a["cve"],
            "cvss": score,
            "severity": sev,
        })
    for b in beacons:
        threats.append({
            "type": "dns_beaconing",
            "timestamp": b["first_seen"],
            "source": "suricata_eve_json (BOTSv1)",
            "detail": f"{b['src_ip']} -> {b['domain']} "
                      f"({b['queries']} запросов, паттерн {b['pattern']})",
            "src_ip": b["src_ip"],
            "domain": b["domain"],
            "queries": b["queries"],
            "pattern": b["pattern"],
            "max_burst": b["max_burst"],
            "interval_cv": b["interval_cv"],
            "median_gap_s": b["median_gap_s"],
        })

    df = pd.DataFrame(threats)
    top_ip = Counter()
    if not df.empty:
        src = df.loc[df["src_ip"].notna() & (df["src_ip"] != ""), "src_ip"]
        for ip, n in src.value_counts().items():
            top_ip[ip] = int(n)
    df.to_csv(REPORT_CSV, index=False)

    report = {
        "meta": {
            "tool": "threat_monitor",
            "run_at": datetime.now().isoformat(timespec="seconds"),
            "mode": "demo" if demo else "live",
            "data_sources": [
                {"name": "Suricata eve.json", "kind": "logs",
                 "origin": "Splunk BOTS v1 Attack (CC0), JSON Lines"},
                {"name": "NVD API (NIST)", "kind": "api",
                 "origin": "services.nvd.nist.gov, карточки CVE"},
                {"name": "VirusTotal API", "kind": "api",
                 "origin": "virustotal.com/api/v3, репутация внешних IP; "
                           "без ключа — записанные демо-ответы"},
            ],
        },
        "summary": {
            "total_threats": len(threats),
            "suricata_alerts": len(alerts),
            "dns_beaconing_hosts": len(beacons),
            "unique_threat_ips": len(top_ip),
        },
        "threats": threats,
        "beaconing_details": beacons,
        "virustotal": vt_results,
        "responses": responses,
        "top_ips": top_ip.most_common(10),
    }
    with open(REPORT_JSON, "w", encoding="utf-8") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=2)
    return report, top_ip


def draw_chart(report, top_ip):
    """График .png: верх — топ-5 IP по числу угроз; низ — распределение
    CVSS валидированных CVE (требование: один график по результатам)."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 4.5))

    ips = top_ip.most_common(5)
    if ips:
        ax1.barh([ip for ip, _ in ips][::-1], [n for _, n in ips][::-1],
                 color="#c0392b")
    ax1.set_title("Top-5 source IPs by threat count")
    ax1.set_xlabel("threats")

    scores = [t["cvss"] for t in report["threats"] if t.get("cvss")]
    if scores:
        bins = [0, 4, 7, 9, 10.1]
        labels = ["low <4", "medium 4-6.9", "high 7-8.9", "critical 9+"]
        colors = ["#27ae60", "#f39c12", "#e67e22", "#c0392b"]
        hist = [sum(1 for s in scores if bins[i] <= s < bins[i + 1])
                for i in range(len(bins) - 1)]
        ax2.bar(labels, hist, color=colors)
        ax2.set_title("CVSS score distribution (validated CVEs)")
        ax2.set_ylabel("CVE count")
    else:
        ax2.text(0.5, 0.5, "no CVE with CVSS in run", ha="center")
        ax2.set_axis_off()

    fig.suptitle("Threat monitor report — Suricata BOTSv1 + NVD + VirusTotal")
    fig.tight_layout()
    fig.savefig(CHART_PNG, dpi=150)
    print(f"[+] график: {CHART_PNG}")


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description="Мониторинг и реагирование на угрозы")
    ap.add_argument("--demo", action="store_true",
                    help="воспроизводимый режим: сетевые ответы из записанного кэша")
    ap.add_argument("--log", default=LOG_PATH, help="путь к eve.json Suricata")
    args = ap.parse_args()

    print(f"[+] источник 1: логи Suricata {args.log}")
    events = load_eve(args.log)
    alerts = detect_alerts(events)
    beacons = detect_dns_beaconing(events)
    print(f"    событий: {len(events)}, алертов: {len(alerts)}, "
          f"dns-beaconing хостов: {len(beacons)}")

    # --- источник 2: NVD (вандидированные CVE из сигнатур Suricata) ---------
    cvss_by_cve = {}
    for cve in sorted({a["cve"] for a in alerts if a["cve"]}):
        entry, how = get_cve(cve, demo=args.demo)
        if entry:
            score, sev = parse_cvss(entry)
            cvss_by_cve[cve] = (score, sev)
            print(f"[+] источник 2 (NVD/{how}): {cve} -> CVSS {score} {sev}")
        else:
            print(f"[+] источник 2 (NVD/{how}): {cve} — данных нет")

    # --- источник 3: VirusTotal (репутация внешних IP-источников атак) -----
    ext_ips = sorted({a["src_ip"] for a in alerts if a["src_external"]}
                     | {b["src_ip"] for b in beacons if is_external(b["src_ip"])})
    ext_ips = [ip for ip in ext_ips if ip][:10]
    vt_results = {}
    for ip in ext_ips:
        data, how = get_vt_ip(ip, demo=args.demo)
        if data:
            # живой ответ API v3 завёрнут в data, демо-кэш — без обёртки
            attrs = data.get("data", data).get("attributes", {})
            stats = attrs.get("last_analysis_stats", attrs.get("stats", {}))
            malicious = stats.get("malicious", 0)
            vt_results[ip] = {
                "source": how,
                "reputation": attrs.get("reputation"),
                "malicious_detectors": malicious,
                "tags": attrs.get("tags", []),
            }
            print(f"[+] источник 3 (VT/{how}): {ip} -> "
                  f"malicious={malicious} tags={attrs.get('tags')}")
        else:
            vt_results[ip] = {"source": how}
            print(f"[+] источник 3 (VT/{how}): {ip} — без данных")

    # --- реагирование --------------------------------------------------------
    print("\n=== реагирование ===")
    responses = []
    blocked = set()
    for cve, (score, sev) in sorted(cvss_by_cve.items(),
                                    key=lambda kv: -(kv[1][0] or 0)):
        if score is not None and score >= CVSS_HIGH:
            for a in alerts:
                if a["cve"] == cve and a["src_external"] \
                        and a["src_ip"] not in blocked:
                    blocked.add(a["src_ip"])
                    reason = f"атака по {cve} (CVSS {score} {sev}) — сигнатура: {a['signature']}"
                    responses.append(block_ip(a["src_ip"], reason))
                    responses.append({"action": "notify",
                                      **notify(f"Блокировка {a['src_ip']}: {reason}")})
    for b in beacons:
        if b["src_ip"] in blocked:
            continue
        blocked.add(b["src_ip"])
        reason = (f"DNS-beaconing: хост {b['src_ip']} опрашивал {b['domain']} "
                  f"{b['queries']} раз (паттерн {b['pattern']}, макс. всплеск "
                  f"{b['max_burst']}, медианный интервал {b['median_gap_s']} c)")
        responses.append(block_ip(b["src_ip"], reason))
        responses.append({"action": "notify", **notify(reason)})

    vt_hits = [ip for ip, r in vt_results.items()
               if (r.get("malicious_detectors") or 0) > 0 and ip not in blocked]
    for ip in vt_hits:
        blocked.add(ip)
        r = vt_results[ip]
        reason = (f"VirusTotal: {r['malicious_detectors']} детектов, "
                  f"теги {r.get('tags')}")
        responses.append(block_ip(ip, reason))
        responses.append({"action": "notify", **notify(f"Внешний IP {ip}: {reason}")})

    # --- отчёт ---------------------------------------------------------------
    report, top_ip = write_reports(alerts, beacons, vt_results, cvss_by_cve,
                                   responses, args.demo)
    draw_chart(report, top_ip)
    print(f"[+] отчёт: {REPORT_JSON}")
    print(f"[+] отчёт: {REPORT_CSV}")
    print(f"\n[итог] угроз: {report['summary']['total_threats']}, "
          f"реагирований: {len(responses)}, режим: {report['meta']['mode']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
