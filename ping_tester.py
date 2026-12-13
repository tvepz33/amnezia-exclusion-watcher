"""Модуль измерения задержки (ICMP/TCP пинг), разбора .conf и проверки текущего VPN."""

from __future__ import annotations

import ctypes
import json
import re
import socket
import struct
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from ctypes import wintypes
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote, urlparse

from security_hardening import load_system_dll
from update_security import open_trusted_https

MAX_CONF_FILE_SIZE = 512 * 1024  # 512 КБ
MAX_GEO_RESPONSE_SIZE = 64 * 1024  # 64 КБ
GEO_IP_ALLOWED_HOSTS: frozenset[str] = frozenset({"ipwho.is", "ipapi.co"})

TCP_FIRST_PORTS = {80, 443, 8080, 8443, 2053, 2083, 2087, 2096}
CURRENT_VPN_TARGETS: list[tuple[str, str, int]] = [
    ("Cloudflare", "1.1.1.1", 443),
    ("Google", "8.8.8.8", 443),
    ("Discord", "discord.com", 443),
    ("Telegram", "149.154.167.50", 443),
]


class _IP_OPTION_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("Ttl", ctypes.c_ubyte),
        ("Tos", ctypes.c_ubyte),
        ("Flags", ctypes.c_ubyte),
        ("OptionsSize", ctypes.c_ubyte),
        ("OptionsData", ctypes.c_void_p),
    ]


class _ICMP_ECHO_REPLY(ctypes.Structure):
    _fields_ = [
        ("Address", wintypes.ULONG),
        ("Status", wintypes.ULONG),
        ("RoundTripTime", wintypes.ULONG),
        ("DataSize", wintypes.USHORT),
        ("Reserved", wintypes.USHORT),
        ("Data", ctypes.c_void_p),
        ("Options", _IP_OPTION_INFORMATION),
    ]


_iphlpapi = load_system_dll("iphlpapi.dll")
_iphlpapi.IcmpCreateFile.restype = wintypes.HANDLE
_iphlpapi.IcmpCloseHandle.argtypes = [wintypes.HANDLE]
_iphlpapi.IcmpSendEcho.argtypes = [
    wintypes.HANDLE,
    wintypes.ULONG,
    ctypes.c_void_p,
    wintypes.WORD,
    ctypes.c_void_p,
    ctypes.c_void_p,
    wintypes.DWORD,
    wintypes.DWORD,
]
_iphlpapi.IcmpSendEcho.restype = wintypes.DWORD


@dataclass(frozen=True)
class PingServer:
    """Описание сервера для тестирования пинга."""

    name: str
    host: str
    port: int | None = None

    def address_label(self) -> str:
        return f"{self.host}:{self.port}" if self.port is not None else self.host

    def to_dict(self) -> dict[str, object]:
        data: dict[str, object] = {"name": self.name, "host": self.host}
        if self.port is not None:
            data["port"] = self.port
        return data

    @classmethod
    def from_dict(cls, data: dict) -> PingServer | None:
        host = str(data.get("host", "")).strip()
        if not host:
            return None
        name = str(data.get("name", "")).strip() or host
        raw_port = data.get("port")
        port: int | None = None
        if raw_port is not None and str(raw_port).strip() != "":
            try:
                p = int(raw_port)
                if 1 <= p <= 65535:
                    port = p
            except (TypeError, ValueError):
                port = None
        return cls(name=name, host=host, port=port)


@dataclass(frozen=True)
class PingResult:
    """Результат замера пинга до сервера."""

    server: PingServer
    avg_ms: float | None
    min_ms: float | None
    loss_pct: int
    method: str
    error: str = ""
    jitter_ms: float | None = None


@dataclass(frozen=True)
class CurrentVpnProbe:
    """Результат проверки текущего подключённого VPN."""

    timestamp: str
    location: str
    ip: str
    avg_ms: float | None
    targets: dict[str, float | None]
    jitter_ms: float | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "timestamp": self.timestamp,
            "location": self.location,
            "ip": self.ip,
            "avg_ms": self.avg_ms,
            "jitter_ms": self.jitter_ms,
            "targets": dict(self.targets),
        }

    @classmethod
    def from_dict(cls, data: dict) -> CurrentVpnProbe | None:
        if not isinstance(data, dict):
            return None
        ts = str(data.get("timestamp", "")).strip()
        if not ts:
            return None
        loc = str(data.get("location", "—")).strip() or "—"
        ip = str(data.get("ip", "—")).strip() or "—"

        def _opt_float(val: object) -> float | None:
            if val is None:
                return None
            try:
                return float(val)  # type: ignore[arg-type]
            except (TypeError, ValueError):
                return None

        raw_targets = data.get("targets", {})
        targets: dict[str, float | None] = {}
        if isinstance(raw_targets, dict):
            for k, v in raw_targets.items():
                targets[str(k)] = _opt_float(v)

        return cls(
            timestamp=ts,
            location=loc,
            ip=ip,
            avg_ms=_opt_float(data.get("avg_ms")),
            targets=targets,
            jitter_ms=_opt_float(data.get("jitter_ms")),
        )


GAMING_PRESET_SERVERS: list[PingServer] = [
    PingServer("Frankfurt (DE)", "ec2.eu-central-1.amazonaws.com", 443),
    PingServer("Stockholm (SE)", "ec2.eu-north-1.amazonaws.com", 443),
    PingServer("Helsinki (FI)", "hel1-speed.hetzner.com", 443),
    PingServer("London (UK)", "ec2.eu-west-2.amazonaws.com", 443),
    PingServer("Paris (FR)", "ec2.eu-west-3.amazonaws.com", 443),
    PingServer("US East (VA)", "ec2.us-east-1.amazonaws.com", 443),
]


def calc_jitter(rtts: list[float]) -> float | None:
    """Вычислить средний jitter (среднюю разницу соседних задержек RTT в мс)."""
    if not rtts:
        return None
    if len(rtts) == 1:
        return 0.0
    diffs = [abs(b - a) for a, b in zip(rtts, rtts[1:])]
    return round(sum(diffs) / len(diffs), 1)


def parse_server_input(name: str, address: str) -> PingServer | None:
    """Разобрать IP, IP:port, домен или vless:// ссылку в PingServer."""
    raw_addr = address.strip().strip('"').strip("'").strip()
    if not raw_addr:
        return None

    clean_name = name.strip()
    host = ""
    port: int | None = None

    if "://" in raw_addr:
        try:
            parsed = urlparse(raw_addr)
        except ValueError:
            return None
        host = (parsed.hostname or "").strip()
        try:
            port = parsed.port
        except ValueError:
            return None
        if not clean_name and parsed.fragment:
            clean_name = unquote(parsed.fragment).strip()
    elif raw_addr.startswith("["):
        match = re.match(r"^\[([^\]]+)\](?::(\d+))?$", raw_addr)
        if not match:
            return None
        host = match.group(1).strip()
        if match.group(2):
            port = int(match.group(2))
    elif raw_addr.count(":") == 1:
        host_part, port_part = raw_addr.rsplit(":", 1)
        host = host_part.strip()
        if not port_part.isdigit():
            return None
        port = int(port_part)
    else:
        host = raw_addr

    if not host or len(host) > 253 or any(ch.isspace() or ord(ch) < 32 for ch in host):
        return None
    if any(ord(ch) < 32 for ch in clean_name):
        return None
    if port is not None and not (1 <= port <= 65535):
        return None

    return PingServer(name=(clean_name or host)[:100], host=host, port=port)


def parse_conf_file(path: str | Path) -> PingServer | None:
    """Извлечь Endpoint и имя сервера из файла конфигурации WireGuard / AmneziaWG (.conf)."""
    file_path = Path(path)
    if not file_path.is_file():
        return None
    try:
        if file_path.stat().st_size > MAX_CONF_FILE_SIZE:
            return None
    except OSError:
        return None
    text = file_path.read_text(encoding="utf-8", errors="ignore")
    match = re.search(r"(?im)^\s*Endpoint\s*=\s*([^\r\n#;]+)", text)
    if not match:
        return None
    endpoint = match.group(1).strip()
    return parse_server_input(file_path.stem, endpoint)


def parse_conf_files_in_dir(directory: str | Path) -> list[PingServer]:
    """Найти все .conf файлы в папке (и на 1 уровень глубже) и вернуть уникальный список серверов."""
    root = Path(directory)
    if not root.is_dir():
        return []

    conf_paths: list[Path] = sorted(root.glob("*.conf"))
    for child in sorted(root.iterdir()):
        if child.is_dir():
            conf_paths.extend(sorted(child.glob("*.conf")))

    servers: list[PingServer] = []
    seen: set[tuple[str, int | None]] = set()
    for conf_path in conf_paths:
        srv = parse_conf_file(conf_path)
        if srv is None:
            continue
        key = (srv.host.lower(), srv.port)
        if key not in seen:
            seen.add(key)
            servers.append(srv)
    return servers


def icmp_ping_detailed(
    host: str,
    count: int = 4,
    timeout_ms: int = 2000,
) -> tuple[float | None, float | None, float | None, int, str]:
    """Нативный Windows ICMP ping с расчётом avg, min, jitter и loss%."""
    try:
        ip = socket.gethostbyname(host)
        addr_int = struct.unpack("<I", socket.inet_aton(ip))[0]
    except OSError as exc:
        return None, None, None, 100, str(exc)

    handle = _iphlpapi.IcmpCreateFile()
    if not handle or handle == wintypes.HANDLE(-1).value:
        return None, None, None, 100, "IcmpCreateFile failed"

    payload = b"amnezia-ping-test"
    buf_size = ctypes.sizeof(_ICMP_ECHO_REPLY) + len(payload) + 32
    rtts: list[float] = []
    last_status = 0

    try:
        for _ in range(max(1, count)):
            buf = ctypes.create_string_buffer(buf_size)
            t0 = time.perf_counter()
            cnt = _iphlpapi.IcmpSendEcho(
                handle,
                addr_int,
                payload,
                len(payload),
                None,
                buf,
                buf_size,
                timeout_ms,
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if cnt > 0:
                reply = _ICMP_ECHO_REPLY.from_buffer(buf)
                if reply.Status == 0:
                    rtt = float(reply.RoundTripTime)
                    if rtt == 0.0 and elapsed_ms > 0.0:
                        rtt = min(elapsed_ms, 0.9)
                    rtts.append(rtt)
                else:
                    last_status = int(reply.Status)
    finally:
        _iphlpapi.IcmpCloseHandle(handle)

    total = max(1, count)
    loss_pct = round((total - len(rtts)) * 100 / total)
    if not rtts:
        err = f"ICMP status {last_status}" if last_status else "timeout"
        return None, None, None, 100, err
    return round(sum(rtts) / len(rtts), 1), round(min(rtts), 1), calc_jitter(rtts), loss_pct, ""


def icmp_ping(
    host: str,
    count: int = 3,
    timeout_ms: int = 2000,
) -> tuple[float | None, float | None, int, str]:
    """Выполнить нативный Windows ICMP ping без запуска консольных процессов."""
    avg_ms, min_ms, _, loss_pct, err = icmp_ping_detailed(host, count=count, timeout_ms=timeout_ms)
    return avg_ms, min_ms, loss_pct, err


def tcp_ping_detailed(
    host: str,
    port: int,
    count: int = 4,
    timeout_s: float = 2.0,
) -> tuple[float | None, float | None, float | None, int, str]:
    """Измерить задержку TCP handshake до host:port с расчётом jitter."""
    rtts: list[float] = []
    last_err = ""
    total = max(1, count)

    for _ in range(total):
        t0 = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=timeout_s):
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                rtts.append(elapsed_ms)
        except OSError as exc:
            last_err = str(exc)

    loss_pct = round((total - len(rtts)) * 100 / total)
    if not rtts:
        return None, None, None, 100, last_err or "timeout"
    return round(sum(rtts) / len(rtts), 1), round(min(rtts), 1), calc_jitter(rtts), loss_pct, ""


def tcp_ping(
    host: str,
    port: int,
    count: int = 3,
    timeout_s: float = 2.0,
) -> tuple[float | None, float | None, int, str]:
    """Измерить задержку TCP handshake до host:port."""
    avg_ms, min_ms, _, loss_pct, err = tcp_ping_detailed(host, port, count=count, timeout_s=timeout_s)
    return avg_ms, min_ms, loss_pct, err


def measure_server(server: PingServer, count: int = 4) -> PingResult:
    """Измерить задержку и jitter до сервера, автоматически выбирая лучший метод (ICMP / TCP)."""
    if server.port in TCP_FIRST_PORTS:
        avg_ms, min_ms, jitter_ms, loss_pct, err = tcp_ping_detailed(server.host, server.port, count=count)
        if avg_ms is not None:
            return PingResult(server, avg_ms, min_ms, loss_pct, "TCP", jitter_ms=jitter_ms)
        icmp_avg, icmp_min, icmp_jit, icmp_loss, icmp_err = icmp_ping_detailed(server.host, count=count)
        if icmp_avg is not None:
            return PingResult(server, icmp_avg, icmp_min, icmp_loss, "ICMP", jitter_ms=icmp_jit)
        return PingResult(server, None, None, 100, "TCP", err or icmp_err)

    avg_ms, min_ms, jitter_ms, loss_pct, err = icmp_ping_detailed(server.host, count=count)
    if avg_ms is not None:
        return PingResult(server, avg_ms, min_ms, loss_pct, "ICMP", jitter_ms=jitter_ms)

    if server.port is not None:
        tcp_avg, tcp_min, tcp_jit, tcp_loss, tcp_err = tcp_ping_detailed(server.host, server.port, count=count)
        if tcp_avg is not None:
            return PingResult(server, tcp_avg, tcp_min, tcp_loss, "TCP", jitter_ms=tcp_jit)
        return PingResult(server, None, None, 100, "ICMP/TCP", tcp_err or err)

    return PingResult(server, None, None, 100, "ICMP", err)


def measure_servers_parallel(
    servers: list[PingServer],
    count: int = 4,
    max_workers: int = 10,
) -> list[PingResult]:
    """Параллельно проверить список серверов и отсортировать от самого быстрого."""
    if not servers:
        return []

    results: list[PingResult] = []
    workers = min(max_workers, max(1, len(servers)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(measure_server, srv, count): srv for srv in servers}
        for fut in as_completed(futures):
            try:
                results.append(fut.result())
            except Exception as exc:
                srv = futures[fut]
                results.append(PingResult(srv, None, None, 100, "ERR", str(exc)))

    results.sort(
        key=lambda r: (
            1 if r.avg_ms is None else 0,
            r.avg_ms if r.avg_ms is not None else float("inf"),
            r.server.name.lower(),
        )
    )
    return results


def fetch_current_ip_info(
    timeout_s: float = 4.0,
    allow_geo_lookup: bool = True,
) -> tuple[str, str]:
    """Определить текущую страну/город и внешний IP через публичный HTTPS JSON API.

    При allow_geo_lookup=False внешние запросы к ipwho.is / ipapi.co не выполняются.
    """
    if not allow_geo_lookup:
        return "—", "—"

    endpoints = (
        ("https://ipwho.is/", "country", "city", "ip"),
        ("https://ipapi.co/json/", "country_name", "city", "ip"),
    )
    for url, country_key, city_key, ip_key in endpoints:
        try:
            with open_trusted_https(
                url,
                headers={"User-Agent": "AmneziaExclusionWatcher/1.7"},
                timeout_s=timeout_s,
                allowed_hosts=GEO_IP_ALLOWED_HOSTS,
            ) as resp:
                raw = resp.read(MAX_GEO_RESPONSE_SIZE + 1)
            if len(raw) > MAX_GEO_RESPONSE_SIZE:
                continue
            data = json.loads(raw.decode("utf-8", errors="ignore"))
            if not isinstance(data, dict):
                continue
            ip = str(data.get(ip_key, "")).strip()
            country = str(data.get(country_key, "")).strip()
            city = str(data.get(city_key, "")).strip()
            if country and city and city.lower() != country.lower():
                location = f"{country}, {city}"
            else:
                location = country or city or "—"
            if ip:
                return location, ip
        except Exception:
            continue
    return "—", "—"


def probe_current_vpn(
    count: int = 4,
    allow_geo_lookup: bool = True,
) -> CurrentVpnProbe:
    """Проверить текущую локацию/IP (если разрешено), задержку и jitter до ключевых сервисов."""
    targets_result: dict[str, float | None] = {}
    target_jitters: list[float] = []
    with ThreadPoolExecutor(max_workers=len(CURRENT_VPN_TARGETS) + 1) as pool:
        ip_future = pool.submit(fetch_current_ip_info, 4.0, allow_geo_lookup) if allow_geo_lookup else None
        ping_futures = {
            pool.submit(tcp_ping_detailed, host, port, count): label
            for label, host, port in CURRENT_VPN_TARGETS
        }
        location, ip = ip_future.result() if ip_future is not None else ("—", "—")
        for fut in as_completed(ping_futures):
            label = ping_futures[fut]
            try:
                avg_ms, _, jitter_ms, _, _ = fut.result()
                targets_result[label] = avg_ms
                if jitter_ms is not None:
                    target_jitters.append(jitter_ms)
            except Exception:
                targets_result[label] = None

    ordered_targets = {
        label: targets_result.get(label)
        for label, _, _ in CURRENT_VPN_TARGETS
    }
    valid_vals = [v for v in ordered_targets.values() if v is not None]
    overall_avg = round(sum(valid_vals) / len(valid_vals), 1) if valid_vals else None
    overall_jitter = (
        round(sum(target_jitters) / len(target_jitters), 1) if target_jitters else None
    )

    return CurrentVpnProbe(
        timestamp=datetime.now().strftime("%H:%M:%S"),
        location=location,
        ip=ip,
        avg_ms=overall_avg,
        targets=ordered_targets,
        jitter_ms=overall_jitter,
    )


def single_ping_probe(
    host: str,
    port: int | None = None,
    timeout_s: float = 1.5,
) -> tuple[float | None, str]:
    """Выполнить одиночный быстрый замер пинга (для живого графика в реальном времени)."""
    timeout_ms = max(200, int(timeout_s * 1000))
    if port is not None and port in TCP_FIRST_PORTS:
        avg_ms, _, _, _, _ = tcp_ping_detailed(host, port, count=1, timeout_s=timeout_s)
        if avg_ms is not None:
            return avg_ms, "TCP"
        icmp_avg, _, _, _, _ = icmp_ping_detailed(host, count=1, timeout_ms=timeout_ms)
        if icmp_avg is not None:
            return icmp_avg, "ICMP"
        return None, "TCP"

    icmp_avg, _, _, _, _ = icmp_ping_detailed(host, count=1, timeout_ms=timeout_ms)
    if icmp_avg is not None:
        return icmp_avg, "ICMP"
    if port is not None:
        tcp_avg, _, _, _, _ = tcp_ping_detailed(host, port, count=1, timeout_s=timeout_s)
        if tcp_avg is not None:
            return tcp_avg, "TCP"
    return None, "ICMP"


def format_ping_report(
    mode: str,
    *,
    history: list[CurrentVpnProbe],
    servers: list[PingServer],
    results: dict[tuple[str, int | None], PingResult],
    live_target: str,
    live_samples: list[float | None],
    lang: str = "ru",
) -> str:
    """Сформировать текстовый отчёт замеров пинга для буфера обмена."""
    is_ru = str(lang).lower().startswith("ru")
    lines: list[str] = [
        f"AmneziaVPN Exclusion Watcher — Ping Report ({datetime.now().strftime('%Y-%m-%d %H:%M:%S')})"
    ]

    if mode == "cur":
        lines.append("Mode: Current VPN" if not is_ru else "Режим: Текущий VPN")
        if not history:
            lines.append("No probe history yet." if not is_ru else "История проверок пуста.")
            return "\n".join(lines)
        for p in history[:15]:
            avg_s = f"{p.avg_ms:.1f} ms" if p.avg_ms is not None else "—"
            jit_s = f"{p.jitter_ms:.1f} ms" if p.jitter_ms is not None else "—"
            lines.append(f"[{p.timestamp}] {p.location} ({p.ip}) | avg={avg_s} | jitter={jit_s}")
        return "\n".join(lines)

    if mode == "srv":
        lines.append("Mode: Servers / .conf" if not is_ru else "Режим: Серверы / .conf")
        if not servers:
            lines.append("Server list is empty." if not is_ru else "Список серверов пуст.")
            return "\n".join(lines)
        for srv in servers:
            res = results.get((srv.host, srv.port))
            if res is None:
                lines.append(f"{srv.name} ({srv.address_label()}): not measured")
                continue
            avg_s = f"{res.avg_ms:.1f} ms" if res.avg_ms is not None else "timeout"
            min_s = f"{res.min_ms:.1f} ms" if res.min_ms is not None else "—"
            jit_s = f"{res.jitter_ms:.1f} ms" if res.jitter_ms is not None else "—"
            lines.append(
                f"{srv.name} ({srv.address_label()}): avg={avg_s} | min={min_s} | jitter={jit_s} | loss={res.loss_pct}% ({res.method})"
            )
        return "\n".join(lines)

    lines.append("Mode: Live Monitor" if not is_ru else "Режим: Живой монитор")
    lines.append(f"Target: {live_target}" if not is_ru else f"Цель: {live_target}")
    total = len(live_samples)
    if total == 0:
        lines.append("No samples recorded." if not is_ru else "Нет собранных проб.")
        return "\n".join(lines)
    valid = [v for v in live_samples if v is not None]
    loss_pct = round((total - len(valid)) * 100 / total)
    last_v = live_samples[-1]
    last_s = f"{last_v:.1f} ms" if last_v is not None else "timeout"
    if valid:
        mn_s = f"{min(valid):.1f} ms"
        av_s = f"{sum(valid) / len(valid):.1f} ms"
        mx_s = f"{max(valid):.1f} ms"
        jt = calc_jitter(valid)
        jt_s = f"{jt:.1f} ms" if jt is not None else "—"
    else:
        mn_s = av_s = mx_s = jt_s = "—"
    lines.append(
        f"Samples={total} | last={last_s} | min={mn_s} | avg={av_s} | max={mx_s} | jitter={jt_s} | loss={loss_pct}%"
    )
    return "\n".join(lines)
