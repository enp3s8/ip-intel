#!/usr/bin/env python3
"""
IP Intelligence Lookup Tool
Собирает информацию об IP-адресе (или домене) сразу из 5 источников:
  1. Shodan (API с ключом или бесплатный InternetDB без ключа)
  2. ipinfo.io (с токеном или без)
  3. 2ip (api.2ip.io + RIPE-провайдер с api.2ip.me)
  4. MaxMind (GeoLite2/GeoIP2 Web API и/или локальные .mmdb базы без внешних зависимостей)
  5. Scamalytics (API с ключом или бесплатная веб-проверка scamalytics.com/ip/<ip>)
"""

from __future__ import annotations

import argparse
import concurrent.futures
from html.parser import HTMLParser
import ipaddress
import json
import os
import re
import socket
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import requests

try:
    from rich import box
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text

    HAS_RICH = True
except ImportError:
    HAS_RICH = False


USER_AGENT = "ip-intel-cli/1.0"
DEFAULT_TIMEOUT = 10


# ---------------------------------------------------------------------------
# Загрузка .env (без сторонних библиотек)
# ---------------------------------------------------------------------------

def load_dotenv(env_path: Path) -> None:
    if not env_path.is_file():
        return
    try:
        for raw_line in env_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.partition("=")
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = val
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Встроенный pure-Python читатель баз MaxMind DB (.mmdb, формат v2.0)
# ---------------------------------------------------------------------------

class MMDBReader:
    """Минималистичный pure-Python парсер формата MaxMind DB v2 (.mmdb)."""

    METADATA_MARKER = b"\xab\xcd\xefMaxMind.com"

    def __init__(self, path: Path) -> None:
        self.path = path
        self._buf = path.read_bytes()
        marker_idx = self._buf.rfind(self.METADATA_MARKER)
        if marker_idx == -1:
            raise ValueError(f"Файл {path} не является валидной базой MaxMind DB")

        meta_start = marker_idx + len(self.METADATA_MARKER)
        self.metadata, _ = self._decode(meta_start, 0)
        if not isinstance(self.metadata, dict):
            raise ValueError(f"Повреждённые метаданные в {path}")

        self.node_count: int = int(self.metadata["node_count"])
        self.record_size: int = int(self.metadata["record_size"])
        self.ip_version: int = int(self.metadata["ip_version"])
        self.node_byte_size: int = (self.record_size * 2) // 8
        self.search_tree_size: int = self.node_count * self.node_byte_size
        self.data_section_start: int = self.search_tree_size + 16
        self._ipv4_start_node: int | None = None

    @property
    def database_type(self) -> str:
        return str(self.metadata.get("database_type", "Unknown"))

    @property
    def build_date(self) -> str:
        epoch = self.metadata.get("build_epoch")
        if isinstance(epoch, int):
            return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%d")
        return "unknown"

    def _read_node(self, node_num: int, bit: int) -> int:
        offset = node_num * self.node_byte_size
        buf = self._buf
        if self.record_size == 24:
            o = offset + (3 if bit else 0)
            return (buf[o] << 16) | (buf[o + 1] << 8) | buf[o + 2]
        if self.record_size == 28:
            middle = buf[offset + 3]
            if bit == 0:
                return ((middle & 0xF0) << 20) | (buf[offset] << 16) | (buf[offset + 1] << 8) | buf[offset + 2]
            return ((middle & 0x0F) << 24) | (buf[offset + 4] << 16) | (buf[offset + 5] << 8) | buf[offset + 6]
        if self.record_size == 32:
            o = offset + (4 if bit else 0)
            return int.from_bytes(buf[o : o + 4], "big")
        raise ValueError(f"Неподдерживаемый record_size: {self.record_size}")

    def _get_ipv4_start_node(self) -> int:
        if self._ipv4_start_node is not None:
            return self._ipv4_start_node
        node = 0
        if self.ip_version == 6:
            for _ in range(96):
                if node >= self.node_count:
                    break
                node = self._read_node(node, 0)
        self._ipv4_start_node = node
        return node

    def lookup(self, ip_str: str) -> Any:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.version == 6 and self.ip_version == 4:
            return None

        packed = ip_obj.packed
        node = self._get_ipv4_start_node() if ip_obj.version == 4 else 0
        bit_count = len(packed) * 8

        for i in range(bit_count):
            if node >= self.node_count:
                break
            byte = packed[i >> 3]
            bit = (byte >> (7 - (i & 7))) & 1
            node = self._read_node(node, bit)

        if node == self.node_count:
            return None
        if node > self.node_count:
            data_offset = (node - self.node_count) - 16
            val, _ = self._decode(self.data_section_start, data_offset)
            return val
        return None

    def _decode(self, base: int, offset: int) -> tuple[Any, int]:
        buf = self._buf
        ctrl = buf[base + offset]
        offset += 1
        dtype = ctrl >> 5

        if dtype == 1:  # pointer
            psize = (ctrl >> 3) & 0x03
            v = ctrl & 0x07
            if psize == 0:
                ptr = (v << 8) | buf[base + offset]
                offset += 1
            elif psize == 1:
                ptr = ((v << 16) | int.from_bytes(buf[base + offset : base + offset + 2], "big")) + 2048
                offset += 2
            elif psize == 2:
                ptr = ((v << 24) | int.from_bytes(buf[base + offset : base + offset + 3], "big")) + 526336
                offset += 3
            else:
                ptr = int.from_bytes(buf[base + offset : base + offset + 4], "big")
                offset += 4
            val, _ = self._decode(base, ptr)
            return val, offset

        if dtype == 0:  # extended type
            dtype = buf[base + offset] + 7
            offset += 1

        size = ctrl & 0x1F
        if size == 29:
            size = 29 + buf[base + offset]
            offset += 1
        elif size == 30:
            size = 285 + int.from_bytes(buf[base + offset : base + offset + 2], "big")
            offset += 2
        elif size == 31:
            size = 65821 + int.from_bytes(buf[base + offset : base + offset + 3], "big")
            offset += 3

        pos = base + offset
        if dtype == 2:  # utf8_string
            return buf[pos : pos + size].decode("utf-8", errors="replace"), offset + size
        if dtype == 3:  # double
            return struct.unpack(">d", buf[pos : pos + 8])[0], offset + 8
        if dtype == 4:  # bytes
            return buf[pos : pos + size].hex(), offset + size
        if dtype in (5, 6, 9, 10):  # uint16, uint32, uint64, uint128
            return int.from_bytes(buf[pos : pos + size], "big", signed=False), offset + size
        if dtype == 8:  # int32
            raw = buf[pos : pos + size]
            return int.from_bytes(raw, "big", signed=(len(raw) == 4)), offset + size
        if dtype == 7:  # map
            result: dict[str, Any] = {}
            for _ in range(size):
                k, offset = self._decode(base, offset)
                v, offset = self._decode(base, offset)
                result[str(k)] = v
            return result, offset
        if dtype == 11:  # array
            items: list[Any] = []
            for _ in range(size):
                v, offset = self._decode(base, offset)
                items.append(v)
            return items, offset
        if dtype == 14:  # boolean
            return bool(size), offset
        if dtype == 15:  # float
            return struct.unpack(">f", buf[pos : pos + 4])[0], offset + 4
        if dtype in (12, 13):  # cache container / end marker
            return None, offset
        raise ValueError(f"Неизвестный тип данных MMDB: {dtype}")


# ---------------------------------------------------------------------------
# Клиенты к 5 источникам
# ---------------------------------------------------------------------------

def _http_get_json(
    url: str,
    *,
    timeout: int,
    headers: dict[str, str] | None = None,
    params: dict[str, str] | None = None,
    auth: tuple[str, str] | None = None,
) -> tuple[int, dict[str, Any] | None, str | None]:
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    try:
        resp = requests.get(url, headers=hdrs, params=params, auth=auth, timeout=timeout)
        try:
            data = resp.json()
        except ValueError:
            data = None
        if resp.status_code == 200 and isinstance(data, dict):
            return resp.status_code, data, None
        err_msg = None
        if isinstance(data, dict):
            err_msg = data.get("error") or data.get("message") or data.get("detail")
            if isinstance(err_msg, dict):
                err_msg = err_msg.get("message") or str(err_msg)
        return resp.status_code, data, str(err_msg or f"HTTP {resp.status_code}")
    except requests.RequestException as exc:
        return 0, None, str(exc)


def fetch_shodan(ip: str, timeout: int) -> dict[str, Any]:
    api_key = os.environ.get("SHODAN_API_KEY", "").strip()
    result: dict[str, Any] = {"source": "Shodan", "ok": False}

    if api_key:
        status, data, err = _http_get_json(
            f"https://api.shodan.io/shodan/host/{ip}",
            params={"key": api_key},
            timeout=timeout,
        )
        if status == 200 and data:
            services = []
            for svc in data.get("data", [])[:15]:
                services.append(
                    {
                        "port": svc.get("port"),
                        "transport": svc.get("transport"),
                        "product": svc.get("product"),
                        "version": svc.get("version"),
                        "module": (svc.get("_shodan") or {}).get("module"),
                    }
                )
            result.update(
                {
                    "ok": True,
                    "mode": "Shodan Host API",
                    "ip": data.get("ip_str", ip),
                    "org": data.get("org"),
                    "isp": data.get("isp"),
                    "asn": data.get("asn"),
                    "os": data.get("os"),
                    "country": data.get("country_name"),
                    "country_code": data.get("country_code"),
                    "city": data.get("city"),
                    "hostnames": data.get("hostnames") or [],
                    "domains": data.get("domains") or [],
                    "ports": sorted(data.get("ports") or []),
                    "vulns": sorted(data.get("vulns") or []),
                    "tags": data.get("tags") or [],
                    "last_update": data.get("last_update"),
                    "services": services,
                }
            )
            return result
        if status == 404:
            result["note"] = "Хост не найден в Shodan API, проверяю InternetDB..."
        else:
            result["note"] = f"Shodan Host API недоступен ({err}), переключено на InternetDB"

    # Бесплатный Shodan InternetDB (без ключа)
    status, data, err = _http_get_json(f"https://internetdb.shodan.io/{ip}", timeout=timeout)
    if status == 200 and data:
        result.update(
            {
                "ok": True,
                "mode": "Shodan InternetDB (free)",
                "ip": data.get("ip", ip),
                "ports": sorted(data.get("ports") or []),
                "hostnames": data.get("hostnames") or [],
                "cpes": data.get("cpes") or [],
                "tags": data.get("tags") or [],
                "vulns": sorted(data.get("vulns") or []),
            }
        )
    elif status == 404:
        result.update(
            {
                "ok": True,
                "mode": "Shodan InternetDB (free)",
                "ip": ip,
                "ports": [],
                "hostnames": [],
                "cpes": [],
                "tags": [],
                "vulns": [],
                "info": "Нет открытых портов / записей в Shodan InternetDB",
            }
        )
    else:
        result["error"] = err or f"HTTP {status}"
    return result


def fetch_ipinfo(ip: str, timeout: int) -> dict[str, Any]:
    token = os.environ.get("IPINFO_TOKEN", "").strip()
    headers = {"Authorization": f"Bearer {token}"} if token else None
    result: dict[str, Any] = {
        "source": "ipinfo.io",
        "mode": "API (with token)" if token else "Free API",
        "ok": False,
    }

    status, data, err = _http_get_json(
        f"https://ipinfo.io/{ip}/json",
        headers=headers,
        timeout=timeout,
    )
    if status == 200 and data:
        cleaned = {k: v for k, v in data.items() if k != "readme"}
        result["ok"] = True
        result.update(cleaned)
    else:
        result["error"] = err or f"HTTP {status}"
    return result


def fetch_2ip(ip: str, timeout: int) -> dict[str, Any]:
    token = os.environ.get("TWOIP_TOKEN", "").strip()
    result: dict[str, Any] = {
        "source": "2ip",
        "mode": "api.2ip.io (token)" if token else "api.2ip.io + api.2ip.me",
        "ok": False,
    }

    params = {"token": token} if token else None
    status, data, err = _http_get_json(f"https://api.2ip.io/{ip}", params=params, timeout=timeout)
    if status == 200 and data:
        asn_info = data.get("asn") if isinstance(data.get("asn"), dict) else {}
        result.update(
            {
                "ok": True,
                "ip": data.get("ip", ip),
                "country": data.get("country"),
                "country_code": data.get("code"),
                "emoji": data.get("emoji"),
                "region": data.get("region"),
                "city": data.get("city"),
                "lat": data.get("lat"),
                "lon": data.get("lon"),
                "timezone": data.get("timezone"),
                "asn_id": asn_info.get("id"),
                "asn_name": asn_info.get("name"),
                "hosting": asn_info.get("hosting"),
            }
        )
    else:
        # Fallback на api.2ip.me/geo.json
        st2, geo2, err2 = _http_get_json(
            "https://api.2ip.me/geo.json",
            params={"ip": ip},
            timeout=timeout,
        )
        if st2 == 200 and geo2:
            result.update(
                {
                    "ok": True,
                    "mode": "api.2ip.me (fallback)",
                    "ip": geo2.get("ip", ip),
                    "country": geo2.get("country"),
                    "country_rus": geo2.get("country_rus"),
                    "country_code": geo2.get("country_code"),
                    "region": geo2.get("region"),
                    "region_rus": geo2.get("region_rus"),
                    "city": geo2.get("city"),
                    "city_rus": geo2.get("city_rus"),
                    "lat": geo2.get("latitude"),
                    "lon": geo2.get("longitude"),
                    "timezone": geo2.get("time_zone"),
                }
            )
        else:
            result["error"] = f"2ip.io: {err}; 2ip.me: {err2}"

    # Дополнительно подтягиваем RIPE-провайдера и подсеть с api.2ip.me/provider.json
    st_p, prov, _ = _http_get_json(
        "https://api.2ip.me/provider.json",
        params={"ip": ip},
        timeout=timeout,
    )
    if st_p == 200 and prov:
        result["ok"] = True
        provider_name = prov.get("name_ripe") or prov.get("name_rus") or prov.get("name_ua")
        if provider_name:
            result["provider"] = provider_name
        if prov.get("site"):
            result["provider_site"] = prov.get("site")
        if prov.get("as") and not result.get("asn_id"):
            result["asn_id"] = prov.get("as")
        if prov.get("mask"):
            result["prefix_mask"] = f"/{prov.get('mask')}"
        if prov.get("ip_range_start") and prov.get("ip_range_end"):
            try:
                start_ip = str(ipaddress.IPv4Address(int(prov["ip_range_start"])))
                end_ip = str(ipaddress.IPv4Address(int(prov["ip_range_end"])))
                result["ip_range"] = f"{start_ip} - {end_ip}"
            except (ValueError, TypeError):
                pass

    return result


def discover_mmdb_files(extra_paths: list[str] | None = None) -> list[Path]:
    candidates: list[Path] = []
    if extra_paths:
        for p in extra_paths:
            path = Path(p).expanduser()
            if path.is_file():
                candidates.append(path)
            elif path.is_dir():
                candidates.extend(sorted(path.glob("*.mmdb")))

    env_paths = os.environ.get("MAXMIND_MMDB_PATHS", "").strip()
    if env_paths:
        for raw in env_paths.split(":"):
            p = Path(raw.strip()).expanduser()
            if p.is_file():
                candidates.append(p)
            elif p.is_dir():
                candidates.extend(sorted(p.glob("*.mmdb")))

    script_dir = Path(__file__).resolve().parent
    search_dirs = [
        script_dir,
        script_dir / "mmdb",
        Path.home() / ".local/share/GeoIP",
        Path("/usr/share/GeoIP"),
        Path("/var/lib/GeoIP"),
        Path.home() / ".local/share/io.github.clash-verge-rev.clash-verge-rev",
        Path("/usr/lib/Clash Verge/resources"),
    ]
    for d in search_dirs:
        if d.is_dir():
            candidates.extend(sorted(d.glob("*.mmdb")))

    seen_resolved: set[Path] = set()
    unique: list[Path] = []
    for c in candidates:
        try:
            r = c.resolve()
        except OSError:
            continue
        if r not in seen_resolved and r.is_file():
            seen_resolved.add(r)
            unique.append(r)
    return unique


def _pick_name(obj: Any) -> str | None:
    if not isinstance(obj, dict):
        return None
    names = obj.get("names")
    if isinstance(names, dict):
        ru = names.get("ru")
        en = names.get("en")
        if ru and en and ru != en:
            return f"{en} ({ru})"
        return ru or en
    return None


def fetch_maxmind(ip: str, timeout: int, extra_mmdb: list[str] | None = None) -> dict[str, Any]:
    result: dict[str, Any] = {"source": "MaxMind", "ok": False}

    account_id = os.environ.get("MAXMIND_ACCOUNT_ID", "").strip()
    license_key = os.environ.get("MAXMIND_LICENSE_KEY", "").strip()
    endpoint = os.environ.get("MAXMIND_ENDPOINT", "geolite").strip().lower()

    # 1) Web Services API (если указаны креды)
    if account_id and license_key:
        if endpoint == "paid":
            base_url = "https://geoip.maxmind.com/geoip/v2.1/city"
            mode_label = "GeoIP2 Web API"
        elif endpoint.startswith("http://") or endpoint.startswith("https://"):
            base_url = endpoint.rstrip("/")
            mode_label = "Custom MaxMind API"
        else:
            base_url = "https://geolite.info/geoip/v2.1/city"
            mode_label = "GeoLite2 Web API"

        status, data, err = _http_get_json(
            f"{base_url}/{ip}",
            auth=(account_id, license_key),
            timeout=timeout,
        )
        if status == 200 and data:
            loc = data.get("location") or {}
            traits = data.get("traits") or {}
            subdivs = data.get("subdivisions") or []
            result.update(
                {
                    "ok": True,
                    "mode": mode_label,
                    "country": _pick_name(data.get("country")),
                    "country_code": (data.get("country") or {}).get("iso_code"),
                    "continent": _pick_name(data.get("continent")),
                    "region": _pick_name(subdivs[0]) if subdivs else None,
                    "city": _pick_name(data.get("city")),
                    "postal": (data.get("postal") or {}).get("code"),
                    "lat": loc.get("latitude"),
                    "lon": loc.get("longitude"),
                    "accuracy_radius_km": loc.get("accuracy_radius"),
                    "timezone": loc.get("time_zone"),
                    "asn": traits.get("autonomous_system_number"),
                    "asn_org": traits.get("autonomous_system_organization"),
                    "isp": traits.get("isp"),
                    "org": traits.get("organization"),
                    "network": traits.get("network"),
                }
            )
            return result
        result["api_error"] = err or f"HTTP {status}"

    # 2) Локальные .mmdb файлы (GeoLite2-City / Country / ASN)
    mmdb_files = discover_mmdb_files(extra_mmdb)
    if not mmdb_files:
        if "api_error" in result:
            result["error"] = f"Web API: {result['api_error']}; локальные .mmdb не найдены"
        else:
            result["error"] = (
                "Не настроено: укажите MAXMIND_ACCOUNT_ID + MAXMIND_LICENSE_KEY в .env "
                "или положите GeoLite2-City.mmdb / GeoLite2-ASN.mmdb рядом со скриптом"
            )
        return result

    used_dbs: list[str] = []
    seen_types: set[str] = set()
    # Сначала читаем City, потом Country, потом ASN, чтобы City имел приоритет
    readers: list[MMDBReader] = []
    for path in mmdb_files:
        try:
            readers.append(MMDBReader(path))
        except Exception:
            continue

    def _priority(r: MMDBReader) -> int:
        t = r.database_type.lower()
        if "city" in t:
            return 0
        if "country" in t:
            return 1
        if "asn" in t:
            return 2
        return 3

    readers.sort(key=_priority)

    for reader in readers:
        db_type = reader.database_type
        if db_type in seen_types:
            continue
        # Если уже нашли City, Country не перезаписываем
        if "country" in db_type.lower() and any("city" in t.lower() for t in seen_types):
            continue

        try:
            rec = reader.lookup(ip)
        except Exception:
            continue

        seen_types.add(db_type)
        used_dbs.append(f"{reader.path.name} ({db_type}, {reader.build_date})")

        if not isinstance(rec, dict):
            continue

        result["ok"] = True

        # Поля ASN базы
        if "autonomous_system_number" in rec:
            result["asn"] = rec.get("autonomous_system_number")
        if "autonomous_system_organization" in rec:
            result["asn_org"] = rec.get("autonomous_system_organization")

        # Поля Country / City базы
        country_obj = rec.get("country") or rec.get("registered_country")
        if country_obj and not result.get("country"):
            result["country"] = _pick_name(country_obj)
            result["country_code"] = country_obj.get("iso_code")
        if rec.get("continent") and not result.get("continent"):
            result["continent"] = _pick_name(rec.get("continent"))
        subdivs = rec.get("subdivisions")
        if isinstance(subdivs, list) and subdivs and not result.get("region"):
            result["region"] = _pick_name(subdivs[0])
        if rec.get("city") and not result.get("city"):
            result["city"] = _pick_name(rec.get("city"))
        if isinstance(rec.get("postal"), dict) and not result.get("postal"):
            result["postal"] = rec["postal"].get("code")
        if isinstance(rec.get("location"), dict):
            loc = rec["location"]
            if loc.get("latitude") is not None and result.get("lat") is None:
                result["lat"] = loc.get("latitude")
                result["lon"] = loc.get("longitude")
            if loc.get("time_zone") and not result.get("timezone"):
                result["timezone"] = loc.get("time_zone")
            if loc.get("accuracy_radius") and not result.get("accuracy_radius_km"):
                result["accuracy_radius_km"] = loc.get("accuracy_radius")

    if used_dbs:
        result["mode"] = "Local MMDB"
        result["databases"] = used_dbs
        if not result["ok"]:
            result["ok"] = True
            result["info"] = "Запись для данного IP не найдена в локальных MMDB"
    else:
        result["error"] = "Не удалось прочитать найденные .mmdb файлы"

    return result


class _ScamalyticsHTMLParser(HTMLParser):
    """Парсер страницы отчёта https://scamalytics.com/ip/<ip> (без сторонних зависимостей)."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._in_div_stack: list[str] = []
        self._in_pre = False
        self._in_p = False
        self._in_h1 = False
        self._seen_h1 = False
        self._in_table = 0
        self._in_tr = False
        self._cell_tag: str | None = None
        self._cell_classes: set[str] = set()
        self._cell_buf: list[str] = []
        self._row_cells: list[tuple[str, set[str], str]] = []
        self._current_section = ""

        self._score_buf: list[str] = []
        self._risk_buf: list[str] = []
        self._pre_buf: list[str] = []
        self._p_buf: list[str] = []

        self.score_text: str | None = None
        self.risk_text: str | None = None
        self.pre_blocks: list[str] = []
        self.intro_paragraphs: list[str] = []
        self.table_rows: list[tuple[str, str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        if tag in ("script", "style"):
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return

        attr_map = {k.lower(): (v or "") for k, v in attrs}
        classes = set(attr_map.get("class", "").split())

        if tag == "h1":
            self._in_h1 = True
        elif tag == "div":
            if "score" in classes and self.score_text is None:
                self._in_div_stack.append("score")
                self._score_buf = []
            elif "panel_title" in classes and self.risk_text is None:
                self._in_div_stack.append("risk")
                self._risk_buf = []
            else:
                self._in_div_stack.append("")
        elif tag == "pre":
            self._in_pre = True
            self._pre_buf = []
        elif tag == "p" and self._seen_h1 and self._in_table == 0:
            self._in_p = True
            self._p_buf = []
        elif tag == "table":
            self._in_table += 1
        elif tag == "tr" and self._in_table > 0:
            self._in_tr = True
            self._row_cells = []
        elif tag in ("th", "td") and self._in_tr:
            self._cell_tag = tag
            self._cell_classes = classes
            self._cell_buf = []

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in ("script", "style"):
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if self._skip_depth > 0:
            return

        if tag == "h1":
            self._in_h1 = False
            self._seen_h1 = True
        elif tag == "div" and self._in_div_stack:
            kind = self._in_div_stack.pop()
            if kind == "score":
                txt = " ".join("".join(self._score_buf).split())
                if txt:
                    self.score_text = txt
            elif kind == "risk":
                txt = " ".join("".join(self._risk_buf).split())
                if txt:
                    self.risk_text = txt
        elif tag == "pre" and self._in_pre:
            self._in_pre = False
            txt = "".join(self._pre_buf).strip()
            if txt:
                self.pre_blocks.append(txt)
        elif tag == "p" and self._in_p:
            self._in_p = False
            txt = " ".join("".join(self._p_buf).split())
            if txt:
                self.intro_paragraphs.append(txt)
        elif tag in ("th", "td") and self._cell_tag == tag:
            txt = " ".join("".join(self._cell_buf).split())
            self._row_cells.append((tag, self._cell_classes, txt))
            self._cell_tag = None
            self._cell_classes = set()
            self._cell_buf = []
        elif tag == "tr" and self._in_tr:
            self._in_tr = False
            if len(self._row_cells) == 1:
                c_tag, c_cls, c_txt = self._row_cells[0]
                if c_tag == "th" and "title" in c_cls and c_txt:
                    self._current_section = c_txt
            elif len(self._row_cells) >= 2:
                k_tag, _, k_txt = self._row_cells[0]
                v_tag, _, v_txt = self._row_cells[1]
                if k_tag == "th" and v_tag == "td" and k_txt:
                    self.table_rows.append((self._current_section, k_txt, v_txt))
        elif tag == "table" and self._in_table > 0:
            self._in_table -= 1

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        if self._in_div_stack:
            top = self._in_div_stack[-1]
            if top == "score":
                self._score_buf.append(data)
            elif top == "risk":
                self._risk_buf.append(data)
        if self._in_pre:
            self._pre_buf.append(data)
        if self._in_p:
            self._p_buf.append(data)
        if self._cell_tag is not None:
            self._cell_buf.append(data)


def _scam_clean_str(val: Any) -> str | None:
    if val is None:
        return None
    text = str(val).strip()
    if not text or text.lower() in ("n/a", "none", "-", "unknown"):
        return None
    return text


def _scam_parse_bool(val: Any) -> bool | None:
    if isinstance(val, bool):
        return val
    if val is None:
        return None
    low = str(val).strip().lower()
    if low in ("yes", "true", "1"):
        return True
    if low in ("no", "false", "0"):
        return False
    return None


def _scam_parse_int(val: Any) -> int | None:
    if isinstance(val, bool) or val is None:
        return None
    try:
        return int(str(val).strip())
    except (ValueError, TypeError):
        return None


def _scam_parse_float(val: Any) -> float | None:
    if isinstance(val, bool) or val is None:
        return None
    try:
        return float(str(val).strip())
    except (ValueError, TypeError):
        return None


def _scam_normalize_risk(val: Any) -> str | None:
    text = _scam_clean_str(val)
    if not text:
        return None
    low = text.lower()
    if low.endswith(" risk"):
        low = low[:-5].strip()
    return low or None


def _parse_scamalytics_api_response(ip: str, data: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    # Формат API v3: {"scamalytics": {...}, "external_datasources": {...}}
    if isinstance(data.get("scamalytics"), dict):
        sc = data["scamalytics"]
        status_str = str(sc.get("status", "")).lower()
        if status_str and status_str != "ok":
            return None, str(sc.get("error") or status_str)

        parsed: dict[str, Any] = {
            "ok": True,
            "mode": "Scamalytics API v3",
            "ip": sc.get("ip", ip),
            "url": sc.get("scamalytics_url") or f"https://scamalytics.com/ip/{ip}",
        }
        score = _scam_parse_int(sc.get("scamalytics_score"))
        if score is not None:
            parsed["score"] = score
        risk = _scam_normalize_risk(sc.get("scamalytics_risk"))
        if risk:
            parsed["risk"] = risk
        if isinstance(sc.get("is_blacklisted_external"), bool):
            parsed["is_blacklisted_external"] = sc["is_blacklisted_external"]

        isp_score = _scam_parse_int(sc.get("scamalytics_isp_score"))
        if isp_score is not None:
            parsed["isp_score"] = isp_score
        isp_risk = _scam_normalize_risk(sc.get("scamalytics_isp_risk"))
        if isp_risk:
            parsed["isp_risk"] = isp_risk

        isp_val = sc.get("scamalytics_isp")
        if isinstance(isp_val, str) and _scam_clean_str(isp_val):
            parsed["isp"] = _scam_clean_str(isp_val)
        elif isinstance(sc.get("isp"), dict):
            if _scam_clean_str(sc["isp"].get("name")):
                parsed["isp"] = _scam_clean_str(sc["isp"].get("name"))
            if _scam_parse_int(sc["isp"].get("asn")) is not None:
                parsed["asn"] = _scam_parse_int(sc["isp"].get("asn"))

        org_val = _scam_clean_str(sc.get("scamalytics_org"))
        if org_val:
            parsed["org"] = org_val

        proxy_obj = sc.get("scamalytics_proxy") or sc.get("proxy")
        proxies: dict[str, bool] = {}
        if isinstance(proxy_obj, dict):
            if "is_datacenter" in proxy_obj:
                parsed["datacenter"] = _scam_parse_bool(proxy_obj.get("is_datacenter"))
            proxy_labels = {
                "is_vpn": "VPN",
                "is_tor": "Tor Exit Node",
                "is_proxy": "Proxy",
                "is_apple_icloud_private_relay": "Apple iCloud Private Relay",
                "is_amazon_aws": "Amazon AWS",
                "is_google": "Google",
            }
            for k, v in proxy_obj.items():
                if k == "is_datacenter":
                    continue
                b = _scam_parse_bool(v)
                if b is not None:
                    label = proxy_labels.get(k, k.removeprefix("is_").replace("_", " ").title())
                    proxies[label] = b

        credits_obj = sc.get("credits")
        if isinstance(credits_obj, dict) and _scam_parse_int(credits_obj.get("remaining")) is not None:
            parsed["credits_remaining"] = _scam_parse_int(credits_obj.get("remaining"))

        geo_fallback = sc.get("geolocation") if isinstance(sc.get("geolocation"), dict) else {}
        ext = data.get("external_datasources") if isinstance(data.get("external_datasources"), dict) else {}

        # Гео / оператор из external_datasources (dbip / maxmind_geolite2)
        for geo_key in ("dbip", "maxmind_geolite2"):
            g = ext.get(geo_key)
            if not isinstance(g, dict):
                continue
            if not parsed.get("country") and _scam_clean_str(g.get("ip_country_name")):
                parsed["country"] = _scam_clean_str(g.get("ip_country_name"))
            if not parsed.get("country_code") and _scam_clean_str(g.get("ip_country_code")):
                parsed["country_code"] = _scam_clean_str(g.get("ip_country_code"))
            if not parsed.get("region") and _scam_clean_str(g.get("ip_state_name")):
                parsed["region"] = _scam_clean_str(g.get("ip_state_name"))
            if not parsed.get("district") and _scam_clean_str(g.get("ip_district_name")):
                parsed["district"] = _scam_clean_str(g.get("ip_district_name"))
            if not parsed.get("city") and _scam_clean_str(g.get("ip_city")):
                parsed["city"] = _scam_clean_str(g.get("ip_city"))
            if not parsed.get("postal") and _scam_clean_str(g.get("ip_postcode")):
                parsed["postal"] = _scam_clean_str(g.get("ip_postcode"))
            if parsed.get("lat") is None and isinstance(g.get("ip_geolocation"), str) and "," in g["ip_geolocation"]:
                lat_s, _, lon_s = g["ip_geolocation"].partition(",")
                lat_v, lon_v = _scam_parse_float(lat_s), _scam_parse_float(lon_s)
                if lat_v is not None and lon_v is not None:
                    parsed["lat"] = lat_v
                    parsed["lon"] = lon_v
            if not parsed.get("isp") and _scam_clean_str(g.get("isp_name")):
                parsed["isp"] = _scam_clean_str(g.get("isp_name"))
            if not parsed.get("org") and _scam_clean_str(g.get("org_name")):
                parsed["org"] = _scam_clean_str(g.get("org_name"))
            if not parsed.get("connection_type") and _scam_clean_str(g.get("connection_type")):
                parsed["connection_type"] = _scam_clean_str(g.get("connection_type"))

        if geo_fallback:
            parsed.setdefault("country", _scam_clean_str(geo_fallback.get("country_name")))
            parsed.setdefault("country_code", _scam_clean_str(geo_fallback.get("country_code")))
            parsed.setdefault("region", _scam_clean_str(geo_fallback.get("region")))
            parsed.setdefault("city", _scam_clean_str(geo_fallback.get("city")))
            parsed = {k: v for k, v in parsed.items() if v is not None or k == "datacenter"}

        # Блоклисты из external_datasources
        blacklists: dict[str, bool] = {}
        if isinstance(ext.get("firehol"), dict):
            fh = ext["firehol"]
            b30 = _scam_parse_bool(fh.get("ip_blacklisted_30"))
            b1 = _scam_parse_bool(fh.get("ip_blacklisted_1day"))
            if b30 is not None or b1 is not None:
                blacklists["Firehol"] = bool(b30 or b1)
        if isinstance(ext.get("ip2proxy_lite"), dict):
            ip2 = ext["ip2proxy_lite"]
            b = _scam_parse_bool(ip2.get("ip_blacklisted"))
            if b is not None:
                blacklists["IP2ProxyLite"] = b
            if not parsed.get("asn") and _scam_parse_int(ip2.get("asn")) is not None:
                parsed["asn"] = _scam_parse_int(ip2.get("asn"))
        if isinstance(ext.get("ipsum"), dict):
            b = _scam_parse_bool(ext["ipsum"].get("ip_blacklisted"))
            if b is not None:
                blacklists["IPsum"] = b
        for sh_key in ("spamhaus", "spamhaus_drop"):
            if isinstance(ext.get(sh_key), dict):
                sp = ext[sh_key]
                b = _scam_parse_bool(sp.get("ip_blacklisted"))
                if b is None:
                    b = _scam_parse_bool(sp.get("ip_blacklisted_drop"))
                if b is not None:
                    blacklists["Spamhaus"] = b
        if isinstance(ext.get("x4bnet"), dict):
            x4 = ext["x4bnet"]
            b = _scam_parse_bool(x4.get("is_blacklisted_spambot"))
            if b is None:
                b = _scam_parse_bool(x4.get("ip_blacklisted"))
            if b is not None:
                blacklists["X4Bnet Spambot"] = b

        if blacklists:
            parsed["blacklists"] = blacklists
            if "is_blacklisted_external" not in parsed:
                parsed["is_blacklisted_external"] = any(blacklists.values())
        if proxies:
            parsed["proxies"] = proxies

        return parsed, None

    # Формат legacy API (плоский JSON: {"status": "ok", "score": "0", "risk": "low", ...})
    status_str = str(data.get("status", "")).lower()
    if status_str and status_str != "ok":
        return None, str(data.get("error") or status_str)

    score = _scam_parse_int(data.get("score") if "score" in data else data.get("scamalytics_score"))
    risk = _scam_normalize_risk(data.get("risk") or data.get("scamalytics_risk"))
    if score is None and not risk:
        return None, str(data.get("error") or "Неожиданный формат ответа API")

    parsed = {
        "ok": True,
        "mode": "Scamalytics API",
        "ip": data.get("ip", ip),
        "url": data.get("url") or f"https://scamalytics.com/ip/{ip}",
    }
    if score is not None:
        parsed["score"] = score
    if risk:
        parsed["risk"] = risk
    if isinstance(data.get("is_blacklisted_external"), bool):
        parsed["is_blacklisted_external"] = data["is_blacklisted_external"]
    return parsed, None


def _parse_scamalytics_html(ip: str, html: str, url: str) -> dict[str, Any]:
    parser = _ScamalyticsHTMLParser()
    parser.feed(html)
    parser.close()

    result: dict[str, Any] = {
        "source": "Scamalytics",
        "mode": "Web (free)",
        "ok": False,
        "ip": ip,
        "url": url,
    }

    score: int | None = None
    if parser.score_text:
        m = re.search(r"(\d+)", parser.score_text)
        if m:
            score = int(m.group(1))

    risk = _scam_normalize_risk(parser.risk_text)
    is_blacklisted_external: bool | None = None

    # Фолбэк/подтверждение из встроенного превью JSON (<pre>)
    for pre in parser.pre_blocks:
        if score is None:
            ms = re.search(r'"score"\s*:\s*"?(\d+)"?', pre)
            if ms:
                score = int(ms.group(1))
        if not risk:
            mr = re.search(r'"risk"\s*:\s*"([^"]+)"', pre)
            if mr:
                risk = _scam_normalize_risk(mr.group(1))
        if is_blacklisted_external is None:
            mb = re.search(r'"is_blacklisted_external"\s*:\s*(true|false)', pre, re.IGNORECASE)
            if mb:
                is_blacklisted_external = mb.group(1).lower() == "true"

    if score is None and not parser.table_rows:
        # Например, приватный IP (192.168.1.1): Scamalytics возвращает поясняющий абзац без score
        notice = None
        for p in parser.intro_paragraphs:
            low = p.lower()
            if low.startswith("important:") or low in ("{", "}"):
                continue
            if "private" in low or "reserved" in low or "do not attach a risk score" in low:
                notice = p
                break
        if notice:
            result["ok"] = True
            result["info"] = notice
            return result
        result["error"] = "Не удалось извлечь Fraud Score со страницы Scamalytics"
        return result

    result["ok"] = True
    if score is not None:
        result["score"] = score
    if risk:
        result["risk"] = risk

    blacklists: dict[str, bool] = {}
    proxies: dict[str, bool] = {}
    res_proxy_info: dict[str, Any] = {}

    for section, key, raw_val in parser.table_rows:
        sec = section.lower()
        k_low = key.lower()

        if sec == "operator":
            val = _scam_clean_str(raw_val)
            if not val:
                continue
            if k_low == "hostname":
                result["hostname"] = val
            elif k_low == "asn":
                asn_int = _scam_parse_int(val.upper().removeprefix("AS"))
                result["asn"] = asn_int if asn_int is not None else val
            elif k_low == "isp name":
                result["isp"] = val
            elif k_low == "organization name":
                result["org"] = val
            elif k_low == "connection type":
                result["connection_type"] = val
        elif sec == "location":
            val = _scam_clean_str(raw_val)
            if not val:
                continue
            if k_low == "country name":
                result["country"] = val
            elif k_low == "country code":
                result["country_code"] = val
            elif k_low == "state / province":
                result["region"] = val
            elif k_low == "district / county":
                result["district"] = val
            elif k_low == "city":
                result["city"] = val
            elif k_low == "postal code":
                result["postal"] = val
            elif k_low == "latitude":
                f = _scam_parse_float(val)
                if f is not None:
                    result["lat"] = f
            elif k_low == "longitude":
                f = _scam_parse_float(val)
                if f is not None:
                    result["lon"] = f
        elif sec == "datacenter":
            if k_low == "datacenter":
                result["datacenter"] = _scam_parse_bool(raw_val)
        elif sec == "external blacklists":
            b = _scam_parse_bool(raw_val)
            if b is not None:
                blacklists[key] = b
        elif sec == "proxies":
            b = _scam_parse_bool(raw_val)
            if b is not None:
                proxies[key] = b
        elif sec == "residential proxy":
            if k_low == "residential proxy":
                b = _scam_parse_bool(raw_val)
                if b is not None:
                    result["residential_proxy"] = b
            elif k_low == "last proxy provider":
                val = _scam_clean_str(raw_val)
                if val:
                    res_proxy_info["provider"] = val
            elif k_low == "first seen":
                val = _scam_clean_str(raw_val)
                if val:
                    res_proxy_info["first_seen"] = val
            elif k_low == "last seen":
                val = _scam_clean_str(raw_val)
                if val:
                    res_proxy_info["last_seen"] = val
            elif k_low == "days seen":
                n = _scam_parse_int(raw_val)
                if n is not None:
                    res_proxy_info["days_seen"] = n
            elif k_low == "score":
                n = _scam_parse_int(raw_val)
                if n is not None:
                    res_proxy_info["score"] = n
            elif k_low == "datacenter" and result.get("datacenter") is None:
                b = _scam_parse_bool(raw_val)
                if b is not None:
                    result["datacenter"] = b

    if blacklists:
        result["blacklists"] = blacklists
        if is_blacklisted_external is None:
            is_blacklisted_external = any(blacklists.values())
    if is_blacklisted_external is not None:
        result["is_blacklisted_external"] = is_blacklisted_external
    if proxies:
        result["proxies"] = proxies
    if res_proxy_info:
        result["residential_proxy_info"] = res_proxy_info

    return result


def fetch_scamalytics(ip: str, timeout: int) -> dict[str, Any]:
    api_key = os.environ.get("SCAMALYTICS_API_KEY", "").strip()
    username = os.environ.get("SCAMALYTICS_USERNAME", "").strip()
    api_url = os.environ.get("SCAMALYTICS_API_URL", "").strip()

    result: dict[str, Any] = {"source": "Scamalytics", "ok": False}
    fallback_note: str | None = None

    # 1) Официальный Scamalytics API (если настроены креды)
    if api_url or (api_key and username):
        endpoint = api_url or f"https://api11.scamalytics.com/v3/{username}/"
        existing_qs = parse_qs(urlsplit(endpoint).query)
        params: dict[str, str] = {"ip": ip}
        if api_key and "key" not in existing_qs:
            params["key"] = api_key
        status, data, err = _http_get_json(endpoint, params=params, timeout=timeout)
        if status == 200 and data:
            parsed, parse_err = _parse_scamalytics_api_response(ip, data)
            if parsed:
                result.update(parsed)
                return result
            fallback_note = f"Scamalytics API недоступен ({parse_err}), переключено на веб-страницу"
        else:
            fallback_note = f"Scamalytics API недоступен ({err}), переключено на веб-страницу"
    elif api_key and not username:
        fallback_note = "Для Scamalytics API укажите SCAMALYTICS_USERNAME или SCAMALYTICS_API_URL; использована веб-страница"

    # 2) Бесплатная проверка через публичную страницу scamalytics.com/ip/<ip>
    page_url = f"https://scamalytics.com/ip/{ip}"
    try:
        resp = requests.get(
            page_url,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "text/html,application/xhtml+xml",
            },
            timeout=timeout,
        )
    except requests.RequestException as exc:
        if fallback_note:
            result["note"] = fallback_note
        result["error"] = str(exc)
        return result

    if resp.status_code != 200:
        if fallback_note:
            result["note"] = fallback_note
        result["error"] = f"HTTP {resp.status_code}"
        return result

    parsed_html = _parse_scamalytics_html(ip, resp.text, page_url)
    if fallback_note:
        parsed_html["note"] = fallback_note
    return parsed_html


# ---------------------------------------------------------------------------
# Оркестратор и резолв входа
# ---------------------------------------------------------------------------

def resolve_target(target: str) -> tuple[str, str | None]:
    target = target.strip()
    try:
        ip_obj = ipaddress.ip_address(target)
        return str(ip_obj), None
    except ValueError:
        pass

    # Возможно, введён домен или URL
    host = target
    if "://" in host:
        host = host.split("://", 1)[1]
    host = host.split("/", 1)[0].split(":", 1)[0]

    infos = socket.getaddrinfo(host, None)
    # Предпочитаем IPv4, если есть
    ipv4 = [i[4][0] for i in infos if i[0] == socket.AF_INET]
    if ipv4:
        return ipv4[0], host
    return infos[0][4][0], host


def lookup_ip(ip: str, timeout: int, extra_mmdb: list[str] | None = None) -> dict[str, Any]:
    ip_obj = ipaddress.ip_address(ip)
    meta = {
        "ip": ip,
        "version": f"IPv{ip_obj.version}",
        "is_private": ip_obj.is_private,
        "is_global": ip_obj.is_global,
        "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    }

    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        fut_shodan = pool.submit(fetch_shodan, ip, timeout)
        fut_ipinfo = pool.submit(fetch_ipinfo, ip, timeout)
        fut_2ip = pool.submit(fetch_2ip, ip, timeout)
        fut_maxmind = pool.submit(fetch_maxmind, ip, timeout, extra_mmdb)
        fut_scamalytics = pool.submit(fetch_scamalytics, ip, timeout)

        results = {
            "shodan": fut_shodan.result(),
            "ipinfo": fut_ipinfo.result(),
            "2ip": fut_2ip.result(),
            "maxmind": fut_maxmind.result(),
            "scamalytics": fut_scamalytics.result(),
        }

    return {"target": meta, "sources": results}


# ---------------------------------------------------------------------------
# Вывод результатов (Rich или обычный текст)
# ---------------------------------------------------------------------------

def _fmt_list(items: list[Any], limit: int = 20) -> str:
    if not items:
        return "—"
    shown = [str(x) for x in items[:limit]]
    tail = f" (+{len(items) - limit})" if len(items) > limit else ""
    return ", ".join(shown) + tail


def _fmt_coords(lat: Any, lon: Any) -> str | None:
    if lat is not None and lon is not None:
        return f"{lat}, {lon}"
    return None


def _build_rows_shodan(d: dict[str, Any]) -> list[tuple[str, str]]:
    if not d.get("ok"):
        return [("Ошибка", str(d.get("error", "неизвестно")))]
    rows: list[tuple[str, str]] = [("Режим", str(d.get("mode", "Shodan")))]
    if d.get("note"):
        rows.append(("Примечание", str(d["note"])))
    if d.get("info"):
        rows.append(("Статус", str(d["info"])))
    for label, key in [
        ("Организация", "org"),
        ("Провайдер (ISP)", "isp"),
        ("ASN", "asn"),
        ("ОС", "os"),
        ("Страна", "country"),
        ("Город", "city"),
        ("Обновлено", "last_update"),
    ]:
        if d.get(key):
            rows.append((label, str(d[key])))
    rows.append(("Открытые порты", _fmt_list(d.get("ports") or [], 30)))
    if d.get("hostnames"):
        rows.append(("Hostnames", _fmt_list(d["hostnames"], 10)))
    if d.get("domains"):
        rows.append(("Домены", _fmt_list(d["domains"], 10)))
    if d.get("cpes"):
        rows.append(("CPE", _fmt_list(d["cpes"], 10)))
    if d.get("tags"):
        rows.append(("Теги", _fmt_list(d["tags"], 15)))
    vulns = d.get("vulns") or []
    rows.append(("Уязвимости (CVE)", _fmt_list(vulns, 15) if vulns else "Не обнаружены"))
    if d.get("services"):
        svc_lines = []
        for s in d["services"][:10]:
            parts = [f"{s.get('port')}/{s.get('transport') or 'tcp'}"]
            prod = " ".join(x for x in [s.get("product"), s.get("version")] if x)
            if prod:
                parts.append(prod)
            elif s.get("module"):
                parts.append(str(s["module"]))
            svc_lines.append(" — ".join(parts))
        rows.append(("Сервисы", "\n".join(svc_lines)))
    return rows


def _build_rows_ipinfo(d: dict[str, Any]) -> list[tuple[str, str]]:
    if not d.get("ok"):
        return [("Ошибка", str(d.get("error", "неизвестно")))]
    rows: list[tuple[str, str]] = [("Режим", str(d.get("mode", "ipinfo.io")))]
    for label, key in [
        ("Hostname (PTR)", "hostname"),
        ("Страна", "country"),
        ("Регион", "region"),
        ("Город", "city"),
        ("Индекс", "postal"),
        ("Координаты", "loc"),
        ("Часовой пояс", "timezone"),
        ("Организация / ASN", "org"),
    ]:
        if d.get(key):
            rows.append((label, str(d[key])))
    if d.get("anycast"):
        rows.append(("Anycast", "Да"))
    if isinstance(d.get("privacy"), dict):
        flags = [k.upper() for k, v in d["privacy"].items() if v is True]
        rows.append(("Privacy / VPN", ", ".join(flags) if flags else "Нет флагов"))
    if isinstance(d.get("company"), dict):
        comp = d["company"]
        rows.append(("Компания", f"{comp.get('name', '')} ({comp.get('type', '')})".strip()))
    if isinstance(d.get("abuse"), dict) and d["abuse"].get("email"):
        rows.append(("Abuse Email", str(d["abuse"]["email"])))
    return rows


def _build_rows_2ip(d: dict[str, Any]) -> list[tuple[str, str]]:
    if not d.get("ok"):
        return [("Ошибка", str(d.get("error", "неизвестно")))]
    rows: list[tuple[str, str]] = [("Режим", str(d.get("mode", "2ip")))]
    country = d.get("country")
    if country and d.get("country_code"):
        country = f"{country} ({d['country_code']})"
    if d.get("emoji") and country:
        country = f"{d['emoji']} {country}"
    if country:
        rows.append(("Страна", country))
    for label, key in [
        ("Регион", "region"),
        ("Город", "city"),
        ("Часовой пояс", "timezone"),
    ]:
        if d.get(key):
            rows.append((label, str(d[key])))
    coords = _fmt_coords(d.get("lat"), d.get("lon"))
    if coords:
        rows.append(("Координаты", coords))
    if d.get("asn_id"):
        asn_str = f"AS{d['asn_id']}"
        if d.get("asn_name"):
            asn_str += f" ({d['asn_name']})"
        rows.append(("ASN", asn_str))
    if d.get("hosting") is not None:
        rows.append(("Хостинг / ЦОД", "Да" if d["hosting"] else "Нет"))
    if d.get("provider"):
        rows.append(("Провайдер (RIPE)", str(d["provider"])))
    if d.get("provider_site"):
        rows.append(("Сайт провайдера", str(d["provider_site"])))
    if d.get("ip_range"):
        rng = str(d["ip_range"])
        if d.get("prefix_mask"):
            rng += f" ({d['prefix_mask']})"
        rows.append(("Подсеть / Диапазон", rng))
    return rows


def _build_rows_maxmind(d: dict[str, Any]) -> list[tuple[str, str]]:
    if not d.get("ok"):
        return [("Ошибка", str(d.get("error", "неизвестно")))]
    rows: list[tuple[str, str]] = [("Режим", str(d.get("mode", "MaxMind")))]
    if d.get("databases"):
        rows.append(("Базы MMDB", "\n".join(d["databases"])))
    if d.get("info"):
        rows.append(("Статус", str(d["info"])))
    country = d.get("country")
    cc = d.get("country_code")
    if country and cc:
        country = f"{country} [{cc}]"
    elif cc:
        country = str(cc)
    if country:
        rows.append(("Страна / Тег", country))
    for label, key in [
        ("Континент", "continent"),
        ("Регион", "region"),
        ("Город", "city"),
        ("Индекс", "postal"),
        ("Часовой пояс", "timezone"),
    ]:
        if d.get(key):
            rows.append((label, str(d[key])))
    coords = _fmt_coords(d.get("lat"), d.get("lon"))
    if coords:
        if d.get("accuracy_radius_km"):
            coords += f" (±{d['accuracy_radius_km']} км)"
        rows.append(("Координаты", coords))
    if d.get("asn"):
        asn_str = f"AS{d['asn']}"
        if d.get("asn_org"):
            asn_str += f" — {d['asn_org']}"
        rows.append(("ASN", asn_str))
    elif d.get("asn_org"):
        rows.append(("ASN Орг.", str(d["asn_org"])))
    for label, key in [("ISP", "isp"), ("Организация", "org"), ("Сеть", "network")]:
        if d.get(key):
            rows.append((label, str(d[key])))
    return rows


_SCAM_RISK_RU = {
    "low": "Низкий (low)",
    "medium": "Средний (medium)",
    "high": "Высокий (high)",
    "very high": "Очень высокий (very high)",
}


def _fmt_scam_risk(risk: str | None) -> str | None:
    if not risk:
        return None
    return _SCAM_RISK_RU.get(risk.lower(), risk)


def _scam_risk_style(score: int | None, risk: str | None) -> str:
    r = (risk or "").lower()
    if r in ("very high", "high") or (score is not None and score >= 75):
        return "bold red"
    if r == "medium" or (score is not None and score >= 25):
        return "yellow"
    if r == "low" or score is not None:
        return "green"
    return "dim"


def _build_rows_scamalytics(d: dict[str, Any]) -> list[tuple[str, str]]:
    if not d.get("ok"):
        return [("Ошибка", str(d.get("error", "неизвестно")))]
    rows: list[tuple[str, str]] = [("Режим", str(d.get("mode", "Scamalytics")))]
    if d.get("note"):
        rows.append(("Примечание", str(d["note"])))
    if d.get("info"):
        rows.append(("Статус", str(d["info"])))
    if d.get("score") is not None:
        rows.append(("Fraud Score", f"{d['score']} / 100"))
    risk_lbl = _fmt_scam_risk(d.get("risk"))
    if risk_lbl:
        rows.append(("Уровень риска", risk_lbl))
    if d.get("isp_score") is not None:
        isp_sc = f"{d['isp_score']} / 100"
        if d.get("isp_risk"):
            isp_sc += f" ({_fmt_scam_risk(d['isp_risk'])})"
        rows.append(("ISP Fraud Score", isp_sc))

    if "datacenter" in d:
        dc = d["datacenter"]
        dc_str = "Да" if dc is True else ("Нет" if dc is False else "Неизвестно")
        rows.append(("Дата-центр", dc_str))

    blacklists = d.get("blacklists")
    if isinstance(blacklists, dict) and blacklists:
        hits = [k for k, v in blacklists.items() if v is True]
        rows.append(("Внешние блоклисты", ", ".join(hits) if hits else "Не обнаружен"))
    elif d.get("is_blacklisted_external") is not None:
        rows.append(("Внешние блоклисты", "Да" if d["is_blacklisted_external"] else "Не обнаружен"))

    proxies = d.get("proxies")
    proxy_flags: list[str] = []
    if isinstance(proxies, dict):
        proxy_flags.extend(k for k, v in proxies.items() if v is True)
    if d.get("residential_proxy") is True and "Residential Proxy" not in proxy_flags:
        proxy_flags.append("Residential Proxy")
    if proxy_flags:
        rows.append(("Прокси / VPN / Tor", ", ".join(proxy_flags)))
    elif isinstance(proxies, dict) or d.get("residential_proxy") is False:
        rows.append(("Прокси / VPN / Tor", "Нет флагов"))

    res_info = d.get("residential_proxy_info")
    if isinstance(res_info, dict) and res_info:
        parts: list[str] = []
        if res_info.get("provider"):
            parts.append(str(res_info["provider"]))
        meta_parts: list[str] = []
        if res_info.get("days_seen") is not None:
            meta_parts.append(f"виден {res_info['days_seen']} дн.")
        if res_info.get("score") is not None:
            meta_parts.append(f"score {res_info['score']}")
        if res_info.get("first_seen") and res_info.get("last_seen"):
            fs = str(res_info["first_seen"])[:10]
            ls = str(res_info["last_seen"])[:10]
            meta_parts.append(f"{fs} — {ls}")
        if meta_parts:
            parts.append(f"({', '.join(meta_parts)})")
        if parts:
            rows.append(("Residential Proxy", " ".join(parts)))

    if d.get("hostname"):
        rows.append(("Hostname (PTR)", str(d["hostname"])))
    if d.get("asn") is not None:
        asn_val = str(d["asn"])
        rows.append(("ASN", asn_val if asn_val.upper().startswith("AS") else f"AS{asn_val}"))
    for label, key in [
        ("ISP", "isp"),
        ("Организация", "org"),
        ("Тип подключения", "connection_type"),
    ]:
        if d.get(key):
            rows.append((label, str(d[key])))

    country = d.get("country")
    if country and d.get("country_code"):
        country = f"{country} ({d['country_code']})"
    elif d.get("country_code"):
        country = str(d["country_code"])
    if country:
        rows.append(("Страна", country))
    for label, key in [
        ("Регион", "region"),
        ("Город", "city"),
        ("Индекс", "postal"),
    ]:
        if d.get(key):
            rows.append((label, str(d[key])))
    coords = _fmt_coords(d.get("lat"), d.get("lon"))
    if coords:
        rows.append(("Координаты", coords))
    if d.get("credits_remaining") is not None:
        rows.append(("Остаток квоты API", str(d["credits_remaining"])))
    if d.get("url"):
        rows.append(("Страница отчёта", str(d["url"])))
    return rows


def render_report(report: dict[str, Any], domain: str | None = None) -> None:
    meta = report["target"]
    src = report["sources"]
    ip = meta["ip"]

    # Сводка по 5 источникам
    sh = src["shodan"]
    ii = src["ipinfo"]
    t2 = src["2ip"]
    mm = src["maxmind"]
    sc = src["scamalytics"]

    geo_parts = [
        ii.get("country") or t2.get("country_code") or mm.get("country_code") or sc.get("country_code"),
        ii.get("city") or t2.get("city") or mm.get("city") or sc.get("city"),
    ]
    geo_summary = ", ".join(p for p in geo_parts if p) or "—"
    org_summary = (
        ii.get("org")
        or sh.get("org")
        or (f"AS{mm['asn']} {mm.get('asn_org', '')}".strip() if mm.get("asn") else None)
        or t2.get("provider")
        or sc.get("isp")
        or "—"
    )
    ports_cnt = len(sh.get("ports") or []) if sh.get("ok") else "?"
    vulns_cnt = len(sh.get("vulns") or []) if sh.get("ok") else "?"
    if sc.get("ok") and sc.get("score") is not None:
        sc_risk = sc.get("risk")
        fraud_summary = f"{sc['score']}/100" + (f" ({sc_risk})" if sc_risk else "")
        fraud_style = _scam_risk_style(sc["score"], sc_risk)
    elif sc.get("ok") and sc.get("info"):
        fraud_summary = "n/a"
        fraud_style = "dim"
    else:
        fraud_summary = "?"
        fraud_style = "red"

    header_title = f"IP: {ip}" + (f" (домен: {domain})" if domain else "")

    sections = [
        ("Shodan", "cyan", _build_rows_shodan(sh), sh.get("ok")),
        ("ipinfo.io", "green", _build_rows_ipinfo(ii), ii.get("ok")),
        ("2ip", "yellow", _build_rows_2ip(t2), t2.get("ok")),
        ("MaxMind", "magenta", _build_rows_maxmind(mm), mm.get("ok")),
        ("Scamalytics", "blue", _build_rows_scamalytics(sc), sc.get("ok")),
    ]

    if HAS_RICH:
        console = Console()
        summary_text = Text()
        summary_text.append(f"{header_title}  ", style="bold white")
        summary_text.append(f"[{meta['version']}]", style="dim")
        if meta["is_private"]:
            summary_text.append("  [PRIVATE/RESERVED IP]", style="bold red")
        summary_text.append(f"\nГеолокация: ", style="bold")
        summary_text.append(f"{geo_summary}   ")
        summary_text.append("ASN / Орг: ", style="bold")
        summary_text.append(f"{org_summary}\n")
        summary_text.append("Порты (Shodan): ", style="bold")
        summary_text.append(f"{ports_cnt}   ", style="cyan")
        summary_text.append("CVE (Shodan): ", style="bold")
        summary_text.append(f"{vulns_cnt}   ", style="red" if isinstance(vulns_cnt, int) and vulns_cnt > 0 else "green")
        summary_text.append("Fraud (Scamalytics): ", style="bold")
        summary_text.append(f"{fraud_summary}", style=fraud_style)
        summary_text.append(f"   Проверено: {meta['checked_at']}", style="dim")

        console.print()
        console.print(Panel(summary_text, title="Сводка IP Intelligence", border_style="bright_blue", box=box.ROUNDED))

        for title, color, rows, ok in sections:
            tbl = Table(
                title=f"{'✔' if ok else '✖'} {title}",
                title_style=f"bold {color if ok else 'red'}",
                box=box.ROUNDED,
                show_header=False,
                expand=True,
                border_style=color if ok else "red",
            )
            tbl.add_column("Поле", style="bold", width=22, no_wrap=True)
            tbl.add_column("Значение", overflow="fold")
            for k, v in rows:
                tbl.add_row(k, v)
            console.print(tbl)
    else:
        print(
            f"\n{'=' * 70}\n{header_title} [{meta['version']}]\n"
            f"Гео: {geo_summary} | Орг: {org_summary} | Порты: {ports_cnt} | CVE: {vulns_cnt} | Fraud: {fraud_summary}\n"
            f"{'=' * 70}"
        )
        for title, _, rows, ok in sections:
            print(f"\n--- [{'OK' if ok else 'ERR'}] {title} ---")
            for k, v in rows:
                print(f"  {k:20}: {v}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Проверка IP-адреса через Shodan + ipinfo.io + 2ip + MaxMind + Scamalytics",
    )
    parser.add_argument(
        "targets",
        nargs="*",
        help="IP-адрес(а) или домен(ы). Если не указано — запросит интерактивно.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Вывести результат в формате JSON",
    )
    parser.add_argument(
        "--save",
        metavar="FILE",
        help="Сохранить полный JSON-отчёт в файл",
    )
    parser.add_argument(
        "--mmdb",
        action="append",
        default=[],
        help="Путь к локальному файлу/папке .mmdb для MaxMind (можно указать несколько раз)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        help=f"Таймаут HTTP-запросов в секундах (по умолчанию {DEFAULT_TIMEOUT})",
    )
    return parser.parse_args()


def main() -> int:
    load_dotenv(Path(__file__).resolve().parent / ".env")
    args = parse_args()

    targets = list(args.targets)
    if not targets:
        try:
            if sys.stdin.isatty():
                sys.stderr.write("Введите IP-адрес (или домен): ")
                sys.stderr.flush()
            raw = sys.stdin.readline().strip()
        except (EOFError, KeyboardInterrupt):
            print(file=sys.stderr)
            return 130
        if not raw:
            print("IP-адрес не указан.", file=sys.stderr)
            return 1
        targets = raw.split()

    all_reports: list[dict[str, Any]] = []

    for raw_target in targets:
        try:
            ip, domain = resolve_target(raw_target)
        except Exception as exc:
            print(f"[Ошибка] Не удалось распознать '{raw_target}': {exc}", file=sys.stderr)
            continue

        report = lookup_ip(ip, timeout=args.timeout, extra_mmdb=args.mmdb)
        if domain:
            report["target"]["domain"] = domain
        all_reports.append(report)

        if not args.json:
            render_report(report, domain=domain)

    if args.json:
        output = all_reports[0] if len(all_reports) == 1 else all_reports
        print(json.dumps(output, ensure_ascii=False, indent=2))

    if args.save:
        save_path = Path(args.save).expanduser()
        output = all_reports[0] if len(all_reports) == 1 else all_reports
        save_path.write_text(json.dumps(output, ensure_ascii=False, indent=2), encoding="utf-8")
        if not args.json:
            print(f"\nОтчёт сохранён в: {save_path}")

    return 0 if all_reports else 1


if __name__ == "__main__":
    raise SystemExit(main())
