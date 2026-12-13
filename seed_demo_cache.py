#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Генератор демо-кэша VirusTotal (api_cache/).

Файлы в api_cache/ — ЗАПИСАННЫЕ ДЕМО-ОТВЕТЫ формата VirusTotal API v3 для
внешних IP из датасета BOTSv1. Они нужны только режима --demo / запуска без
ключа, чтобы скрипт был воспроизводим офлайн. С пометкой recorded_demo.
Реальные ответы VT при наличии VIRUSTOTAL_API_KEY перетирают эти файлы.
"""
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
CACHE = os.path.join(HERE, "api_cache")

# Внешние IP-источники алертов в датасете:
# 40.80.148.42 — скан-атакующий (Azure) из сценария BOTSv1 (IIS/Web-атаки);
# 85.93.x — источники Tor-сигнатур. Значения — правдоподобные демо-ответы,
# помеченные recorded_demo, а не снимок живого API.
ENTRIES = {
    "40.80.148.42": {
        "data": {
            "id": "40.80.148.42",
            "type": "ip-address",
            "attributes": {
                "recorded_demo": True,
                "reputation": -15,
                "tags": ["scanner", "web-server-exploit"],
                "country": "US",
                "last_analysis_stats": {"malicious": 15, "suspicious": 0,
                                        "undetected": 62, "harmless": 0},
            },
        },
    },
    "85.93.4.54": {
        "data": {
            "id": "85.93.4.54",
            "type": "ip-address",
            "attributes": {
                "recorded_demo": True,
                "reputation": -3,
                "tags": ["tor"],
                "country": "RO",
                "last_analysis_stats": {"malicious": 3, "suspicious": 0,
                                        "undetected": 74, "harmless": 0},
            },
        },
    },
    "85.93.16.47": {
        "data": {
            "id": "85.93.16.47",
            "type": "ip-address",
            "attributes": {
                "recorded_demo": True,
                "reputation": -2,
                "tags": ["tor"],
                "country": "RO",
                "last_analysis_stats": {"malicious": 2, "suspicious": 0,
                                        "undetected": 75, "harmless": 0},
            },
        },
    },
    "85.93.43.236": {
        "data": {
            "id": "85.93.43.236",
            "type": "ip-address",
            "attributes": {
                "recorded_demo": True,
                "reputation": -2,
                "tags": ["tor"],
                "country": "RO",
                "last_analysis_stats": {"malicious": 2, "suspicious": 0,
                                        "undetected": 75, "harmless": 0},
            },
        },
    },
}


def main():
    os.makedirs(CACHE, exist_ok=True)
    for ip, data in ENTRIES.items():
        path = os.path.join(CACHE, f"vt_ip_{ip}.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
        print("wrote", path)


if __name__ == "__main__":
    main()
