#!/usr/bin/env python3

from __future__ import annotations

import argparse
import fcntl
import json
import logging
import math
import os
import statistics
import random
import signal
import socket
import sqlite3
import struct
import sys
import threading
import time
import urllib.parse
from collections import deque
from dataclasses import asdict, dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Deque, Dict, Iterable, List, Optional, Tuple, Union


APP_NAME = "zprom"
APP_VERSION = "1.0.0"

RATE_METRICS = (
    "rx_bps",
    "tx_bps",
    "rx_pps",
    "tx_pps",
    "rx_errs_ps",
    "tx_errs_ps",
    "rx_drop_ps",
    "tx_drop_ps",
)

SEVERITY_SCORES = {
    "healthy": 0,
    "warning": 1,
    "critical": 2,
    "unknown": -1,
}

SIOCGIFADDR = 0x8915
MAX_EVENTS_LIMIT = 5000
DEFAULT_EVENTS_LIMIT = 100
CONSOLE_REFRESH_INTERVAL = 5.0


@dataclass(slots=True)
class InterfaceCounters:
    rx_bytes: int = 0
    tx_bytes: int = 0
    rx_packets: int = 0
    tx_packets: int = 0
    rx_errs: int = 0
    tx_errs: int = 0
    rx_drop: int = 0
    tx_drop: int = 0


@dataclass(slots=True)
class InterfaceIdentity:
    name: str
    ifindex: Optional[int] = None
    iflink: Optional[int] = None
    operstate: str = "unknown"
    carrier: Optional[int] = None
    mtu: Optional[int] = None
    speed: Optional[int] = None
    duplex: Optional[str] = None
    mac: Optional[str] = None
    ipv4: Optional[str] = None
    ipv6: List[str] = field(default_factory=list)


@dataclass(slots=True)
class InterfaceSample:
    timestamp_wall: float
    timestamp_mono: float
    identity: InterfaceIdentity
    counters: InterfaceCounters


@dataclass(slots=True)
class InterfaceRates:
    rx_bps: float = 0.0
    tx_bps: float = 0.0
    rx_pps: float = 0.0
    tx_pps: float = 0.0
    rx_errs_ps: float = 0.0
    tx_errs_ps: float = 0.0
    rx_drop_ps: float = 0.0
    tx_drop_ps: float = 0.0
    elapsed: float = 0.0


@dataclass(slots=True)
class RollingStats:
    window: Deque[float] = field(default_factory=lambda: deque(maxlen=256))
    count: int = 0
    mean: float = 0.0
    m2: float = 0.0
    minimum: float = 0.0
    maximum: float = 0.0

    def push(self, value: float) -> None:
        self.window.append(value)
        self.count = len(self.window)
        self.mean = statistics.fmean(self.window)
        self.m2 = sum((x - self.mean) ** 2 for x in self.window)
        self.minimum = min(self.window)
        self.maximum = max(self.window)

    @property
    def variance(self) -> float:
        if self.count < 2:
            return 0.0
        return self.m2 / (self.count - 1)

    @property
    def stdev(self) -> float:
        return math.sqrt(self.variance)


@dataclass(slots=True)
class BaselineSnapshot:
    samples: int
    mean: float
    stdev: float
    minimum: float
    maximum: float


@dataclass(slots=True)
class InterfaceBaseline:
    rx_bps: RollingStats = field(default_factory=RollingStats)
    tx_bps: RollingStats = field(default_factory=RollingStats)
    rx_pps: RollingStats = field(default_factory=RollingStats)
    tx_pps: RollingStats = field(default_factory=RollingStats)
    rx_errs_ps: RollingStats = field(default_factory=RollingStats)
    tx_errs_ps: RollingStats = field(default_factory=RollingStats)
    rx_drop_ps: RollingStats = field(default_factory=RollingStats)
    tx_drop_ps: RollingStats = field(default_factory=RollingStats)

    def push(self, rates: InterfaceRates) -> None:
        self.rx_bps.push(rates.rx_bps)
        self.tx_bps.push(rates.tx_bps)
        self.rx_pps.push(rates.rx_pps)
        self.tx_pps.push(rates.tx_pps)
        self.rx_errs_ps.push(rates.rx_errs_ps)
        self.tx_errs_ps.push(rates.tx_errs_ps)
        self.rx_drop_ps.push(rates.rx_drop_ps)
        self.tx_drop_ps.push(rates.tx_drop_ps)

    def snapshot(self, metric: str) -> BaselineSnapshot:
        stats = getattr(self, metric)
        return BaselineSnapshot(
            samples=stats.count,
            mean=stats.mean,
            stdev=stats.stdev,
            minimum=stats.minimum,
            maximum=stats.maximum,
        )

    def as_dict(self) -> Dict[str, BaselineSnapshot]:
        return {metric: self.snapshot(metric) for metric in RATE_METRICS}


@dataclass(slots=True)
class MetricStatus:
    value: float = 0.0
    baseline_mean: float = 0.0
    baseline_stdev: float = 0.0
    zscore: float = 0.0
    ratio: Optional[float] = 1.0
    severity: str = "healthy"
    category: str = "normal"


@dataclass(slots=True)
class AnomalyEvent:
    event_id: int
    ts_wall: float
    ts_mono: float
    iface: str
    severity: str
    category: str
    metric: str
    message: str
    value: float
    baseline_mean: float
    baseline_stdev: float
    zscore: float
    ratio: Optional[float]
    tags: List[str] = field(default_factory=list)


@dataclass(slots=True)
class InterfaceHealth:
    status: str = "unknown"
    score: int = 0
    reasons: List[str] = field(default_factory=list)
    last_evaluated_wall: float = 0.0


@dataclass(slots=True)
class InterfaceState:
    latest: Optional[InterfaceSample] = None
    previous: Optional[InterfaceSample] = None
    latest_rates: Optional[InterfaceRates] = None
    baseline: InterfaceBaseline = field(default_factory=InterfaceBaseline)
    metric_status: Dict[str, MetricStatus] = field(default_factory=dict)
    events: Deque[AnomalyEvent] = field(default_factory=lambda: deque(maxlen=256))
    recent_rates: Deque[Dict[str, float]] = field(default_factory=lambda: deque(maxlen=256))
    last_state_change: Optional[float] = None
    flap_count: int = 0
    health: InterfaceHealth = field(default_factory=InterfaceHealth)
    anomaly_events_total: Dict[Tuple[str, str], int] = field(default_factory=dict)
    flap_times: Deque[float] = field(default_factory=deque)
    frozen_samples: int = 0
    counter_resets: int = 0


@dataclass(slots=True)
class ThresholdPolicy:
    min_baseline_samples: int = 6
    spike_ratio_warn: float = 2.5
    spike_ratio_crit: float = 5.0
    drop_ratio_warn: float = 0.20
    drop_ratio_crit: float = 0.05
    zscore_warn: float = 2.5
    zscore_crit: float = 4.0
    error_rate_warn: float = 0.10
    error_rate_crit: float = 1.00
    drop_rate_warn: float = 0.10
    drop_rate_crit: float = 1.00
    flap_window_seconds: float = 30.0
    flap_warn_count: int = 2
    flap_crit_count: int = 4
    cooldown_seconds: float = 10.0
    anomaly_freeze_baseline: bool = True
    baseline_recovery_samples: int = 12
    baseline_min_traffic_bps: float = 1024.0
    health_event_max_age_seconds: float = 120.0


@dataclass(slots=True)
class MonitorConfig:
    interval: float = 2.0
    include: List[str] = field(default_factory=list)
    exclude_loopback: bool = False
    global_event_history: int = 2048
    interface_event_history: int = 256
    rate_history: int = 256
    bind_host: str = "127.0.0.1"
    bind_port: int = 9108
    event_log_path: Optional[str] = None
    sqlite_path: Optional[str] = None
    replay_path: Optional[str] = None
    replay_speed: float = 1.0
    selftest_mode: bool = False
    selftest_interfaces: int = 3
    selftest_seed: int = 1337
    debug_console: bool = False
    debug_api: bool = False
    policy: ThresholdPolicy = field(default_factory=ThresholdPolicy)


class TextReader:

    @staticmethod
    def read_text(path: Union[str, Path]) -> Optional[str]:
        try:
            return Path(path).read_text(encoding="utf-8").strip()
        except (FileNotFoundError, PermissionError, OSError, UnicodeDecodeError):
            return None

    @staticmethod
    def read_int(path: Union[str, Path]) -> Optional[int]:
        value = TextReader.read_text(path)
        if value is None:
            return None
        try:
            return int(value)
        except ValueError:
            return None


class SampleProvider:

    def collect(self, selected: Optional[Iterable[str]] = None) -> Dict[str, InterfaceSample]:
        raise NotImplementedError


class LinuxNetReader(SampleProvider):

    def __init__(self) -> None:
        self.sys_net = Path("/sys/class/net")
        self.proc_net_dev = Path("/proc/net/dev")
        self.proc_if_inet6 = Path("/proc/net/if_inet6")
        self._cached_interfaces: Optional[List[str]] = None
        self._cache_time: Optional[float] = None
        self._cache_ttl: float = 5.0
        self._ipv4_socket: Optional[socket.socket] = None

    def list_interfaces(self, force_refresh: bool = False) -> List[str]:
        now = time.monotonic()
        if not force_refresh and self._cached_interfaces is not None and self._cache_time is not None:
            if (now - self._cache_time) < self._cache_ttl:
                return self._cached_interfaces
        try:
            self._cached_interfaces = sorted(p.name for p in self.sys_net.iterdir() if p.exists())
            self._cache_time = now
        except OSError:
            self._cached_interfaces = []
        return self._cached_interfaces

    def parse_proc_net_dev(self) -> Dict[str, InterfaceCounters]:
        result: Dict[str, InterfaceCounters] = {}
        text = TextReader.read_text(self.proc_net_dev)
        if not text:
            raise OSError("network counters unavailable")
        for line in text.splitlines()[2:]:
            if ":" not in line:
                continue
            left, right = line.split(":", 1)
            iface = left.strip()
            parts = right.split()
            if len(parts) < 16:
                continue
            try:
                result[iface] = InterfaceCounters(
                    rx_bytes=int(parts[0]),
                    rx_packets=int(parts[1]),
                    rx_errs=int(parts[2]),
                    rx_drop=int(parts[3]),
                    tx_bytes=int(parts[8]),
                    tx_packets=int(parts[9]),
                    tx_errs=int(parts[10]),
                    tx_drop=int(parts[11]),
                )
            except ValueError:
                continue
        return result

    def get_ipv6_map(self) -> Dict[str, List[str]]:
        mapping: Dict[str, List[str]] = {}
        try:
            with self.proc_if_inet6.open("r", encoding="utf-8") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) != 6:
                        continue
                    hex_addr = parts[0]
                    iface = parts[5]
                    try:
                        raw = bytes.fromhex(hex_addr)
                        addr = socket.inet_ntop(socket.AF_INET6, raw)
                    except (ValueError, OSError):
                        continue
                    mapping.setdefault(iface, []).append(addr)
        except OSError:
            return mapping
        return mapping

    def get_ipv4(self, iface: str) -> Optional[str]:
        try:
            if self._ipv4_socket is None:
                self._ipv4_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            encoded = iface.encode("utf-8")
            if len(encoded) > 15:
                return None
            request = struct.pack("256s", encoded)
            response = fcntl.ioctl(self._ipv4_socket.fileno(), SIOCGIFADDR, request)
            return socket.inet_ntoa(response[20:24])
        except OSError:
            return None

    def get_identity(self, iface: str, ipv6_map: Dict[str, List[str]]) -> InterfaceIdentity:
        base = self.sys_net / iface
        return InterfaceIdentity(
            name=iface,
            ifindex=TextReader.read_int(base / "ifindex"),
            iflink=TextReader.read_int(base / "iflink"),
            operstate=TextReader.read_text(base / "operstate") or "unknown",
            carrier=TextReader.read_int(base / "carrier"),
            mtu=TextReader.read_int(base / "mtu"),
            speed=TextReader.read_int(base / "speed"),
            duplex=TextReader.read_text(base / "duplex"),
            mac=TextReader.read_text(base / "address"),
            ipv4=self.get_ipv4(iface),
            ipv6=ipv6_map.get(iface, []),
        )

    def collect(self, selected: Optional[Iterable[str]] = None) -> Dict[str, InterfaceSample]:
        now_wall = time.time()
        now_mono = time.monotonic()
        counters = self.parse_proc_net_dev()
        ipv6_map = self.get_ipv6_map()
        names = list(selected) if selected is not None else self.list_interfaces()
        result: Dict[str, InterfaceSample] = {}
        for iface in names:
            identity = self.get_identity(iface, ipv6_map)
            if iface not in counters:
                continue
            result[iface] = InterfaceSample(
                timestamp_wall=now_wall,
                timestamp_mono=now_mono,
                identity=identity,
                counters=counters[iface],
            )
        return result


class ReplayReader(SampleProvider):

    def __init__(self, path: str) -> None:
        self.path = Path(path)
        self.frames = self._load_frames()
        self.index = 0
        self.frame_interval = 2.0
        self.clock_origin = time.monotonic()

    def _load_frames(self) -> List[Dict[str, Any]]:
        if not self.path.exists():
            raise FileNotFoundError(f"replay file not found: {self.path}")
        try:
            text = self.path.read_text(encoding="utf-8")
            data = json.loads(text)
        except json.JSONDecodeError as e:
            raise ValueError(f"invalid JSON in replay file: {e}")
        if not isinstance(data, list):
            raise ValueError("replay file must contain a JSON array")
        return data

    def collect(self, selected: Optional[Iterable[str]] = None) -> Dict[str, InterfaceSample]:
        if not self.frames:
            return {}
        frame = self.frames[self.index % len(self.frames)]
        self.index += 1
        now_wall = time.time()
        now_mono = self.clock_origin + self.index * self.frame_interval
        result: Dict[str, InterfaceSample] = {}
        selected_set = set(selected) if selected is not None else None
        interfaces = frame.get("interfaces", {})
        if not isinstance(interfaces, dict):
            return result
        for iface, payload in interfaces.items():
            if selected_set is not None and iface not in selected_set:
                continue
            identity_data = payload.get("identity", {}) if isinstance(payload, dict) else {}
            counters_data = payload.get("counters", {}) if isinstance(payload, dict) else {}
            identity = InterfaceIdentity(
                name=iface,
                operstate=str(identity_data.get("operstate", "up")),
                carrier=coerce_int(identity_data.get("carrier")),
                mtu=coerce_int(identity_data.get("mtu")),
                speed=coerce_int(identity_data.get("speed")),
                duplex=coerce_str(identity_data.get("duplex")),
                mac=coerce_str(identity_data.get("mac")),
                ipv4=coerce_str(identity_data.get("ipv4")),
                ipv6=[str(x) for x in identity_data.get("ipv6", [])] if isinstance(identity_data.get("ipv6", []), list) else [],
            )
            counters = InterfaceCounters(
                rx_bytes=coerce_int(counters_data.get("rx_bytes")) or 0,
                tx_bytes=coerce_int(counters_data.get("tx_bytes")) or 0,
                rx_packets=coerce_int(counters_data.get("rx_packets")) or 0,
                tx_packets=coerce_int(counters_data.get("tx_packets")) or 0,
                rx_errs=coerce_int(counters_data.get("rx_errs")) or 0,
                tx_errs=coerce_int(counters_data.get("tx_errs")) or 0,
                rx_drop=coerce_int(counters_data.get("rx_drop")) or 0,
                tx_drop=coerce_int(counters_data.get("tx_drop")) or 0,
            )
            result[iface] = InterfaceSample(
                timestamp_wall=now_wall,
                timestamp_mono=now_mono,
                identity=identity,
                counters=counters,
            )
        return result


class SelfTestReader(SampleProvider):

    def __init__(self, count: int, seed: int) -> None:
        self.rng = random.Random(seed)
        self.names = [f"sim{i}" for i in range(1, max(1, count) + 1)]
        self.counters: Dict[str, InterfaceCounters] = {name: InterfaceCounters() for name in self.names}
        self.states: Dict[str, str] = {name: "up" for name in self.names}

    def collect(self, selected: Optional[Iterable[str]] = None) -> Dict[str, InterfaceSample]:
        now_wall = time.time()
        now_mono = time.monotonic()
        names = list(selected) if selected is not None else list(self.names)
        result: Dict[str, InterfaceSample] = {}
        for iface in names:
            if iface not in self.counters:
                continue
            c = self.counters[iface]
            burst = self.rng.random()
            rx_step = self.rng.randint(20000, 200000)
            tx_step = self.rng.randint(10000, 140000)
            if burst > 0.96:
                rx_step *= self.rng.randint(10, 60)
                tx_step *= self.rng.randint(10, 50)
            rx_packets = max(1, rx_step // self.rng.randint(500, 1500))
            tx_packets = max(1, tx_step // self.rng.randint(500, 1500))
            c.rx_bytes += rx_step
            c.tx_bytes += tx_step
            c.rx_packets += rx_packets
            c.tx_packets += tx_packets
            if self.rng.random() > 0.985:
                c.rx_errs += self.rng.randint(1, 3)
            if self.rng.random() > 0.987:
                c.tx_errs += self.rng.randint(1, 3)
            if self.rng.random() > 0.988:
                c.rx_drop += self.rng.randint(1, 4)
            if self.rng.random() > 0.989:
                c.tx_drop += self.rng.randint(1, 4)
            if self.rng.random() > 0.994:
                self.states[iface] = "down" if self.states[iface] == "up" else "up"
            identity = InterfaceIdentity(
                name=iface,
                operstate=self.states[iface],
                carrier=1 if self.states[iface] == "up" else 0,
                mtu=1500,
                speed=1000,
                duplex="full",
                mac=f"02:00:00:00:00:{self.names.index(iface)+1:02x}",
                ipv4=f"10.0.0.{self.names.index(iface)+2}",
                ipv6=[],
            )
            result[iface] = InterfaceSample(
                timestamp_wall=now_wall,
                timestamp_mono=now_mono,
                identity=identity,
                counters=InterfaceCounters(
                    rx_bytes=c.rx_bytes,
                    tx_bytes=c.tx_bytes,
                    rx_packets=c.rx_packets,
                    tx_packets=c.tx_packets,
                    rx_errs=c.rx_errs,
                    tx_errs=c.tx_errs,
                    rx_drop=c.rx_drop,
                    tx_drop=c.tx_drop,
                ),
            )
        return result


class RateCalculator:

    @staticmethod
    def has_counter_reset(previous: Optional[InterfaceSample], current: InterfaceSample) -> bool:
        if previous is None:
            return False
        if (previous.identity.ifindex, previous.identity.iflink, previous.identity.mac) != (current.identity.ifindex, current.identity.iflink, current.identity.mac):
            return True
        fields = ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "rx_errs", "tx_errs", "rx_drop", "tx_drop")
        return any(getattr(current.counters, key) < getattr(previous.counters, key) for key in fields)

    @staticmethod
    def calculate(previous: Optional[InterfaceSample], current: InterfaceSample) -> InterfaceRates:
        if previous is None or RateCalculator.has_counter_reset(previous, current):
            return InterfaceRates(elapsed=0.0)
        elapsed = current.timestamp_mono - previous.timestamp_mono
        if elapsed <= 0:
            return InterfaceRates(elapsed=0.0)

        def delta(a: int, b: int) -> int:
            if b >= a:
                return b - a
            return 0

        prev = previous.counters
        curr = current.counters

        return InterfaceRates(
            rx_bps=delta(prev.rx_bytes, curr.rx_bytes) / elapsed,
            tx_bps=delta(prev.tx_bytes, curr.tx_bytes) / elapsed,
            rx_pps=delta(prev.rx_packets, curr.rx_packets) / elapsed,
            tx_pps=delta(prev.tx_packets, curr.tx_packets) / elapsed,
            rx_errs_ps=delta(prev.rx_errs, curr.rx_errs) / elapsed,
            tx_errs_ps=delta(prev.tx_errs, curr.tx_errs) / elapsed,
            rx_drop_ps=delta(prev.rx_drop, curr.rx_drop) / elapsed,
            tx_drop_ps=delta(prev.tx_drop, curr.tx_drop) / elapsed,
            elapsed=elapsed,
        )


class EventStore:

    def __init__(self, jsonl_path: Optional[str], sqlite_path: Optional[str]) -> None:
        self.jsonl_path = jsonl_path
        self.sqlite_path = sqlite_path
        self._lock = threading.RLock()
        if self.sqlite_path:
            self._init_sqlite()

    def _init_sqlite(self) -> None:
        try:
            parent = Path(self.sqlite_path).expanduser().resolve().parent
            parent.mkdir(parents=True, exist_ok=True)
            with sqlite3.connect(self.sqlite_path) as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS events_v2 (
                        record_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        event_id INTEGER NOT NULL,
                        ts_wall REAL NOT NULL,
                        ts_mono REAL NOT NULL,
                        iface TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        category TEXT NOT NULL,
                        metric TEXT NOT NULL,
                        message TEXT NOT NULL,
                        value REAL NOT NULL,
                        baseline_mean REAL NOT NULL,
                        baseline_stdev REAL NOT NULL,
                        zscore REAL NOT NULL,
                        ratio REAL,
                        tags_json TEXT NOT NULL
                    )
                    """
                )
                conn.execute("CREATE INDEX IF NOT EXISTS idx_events_v2_ts_wall ON events_v2(ts_wall)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_events_v2_iface ON events_v2(iface)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_events_v2_severity ON events_v2(severity)")
                conn.commit()
        except sqlite3.Error:
            logging.exception("failed to initialize sqlite store")

    def append(self, event: AnomalyEvent) -> None:
        with self._lock:
            self._append_jsonl(event)
            self._append_sqlite(event)

    def _append_jsonl(self, event: AnomalyEvent) -> None:
        if not self.jsonl_path:
            return
        record = asdict(event)
        line = json.dumps(record, ensure_ascii=False, allow_nan=False) + "\n"
        try:
            parent = Path(self.jsonl_path).expanduser().resolve().parent
            parent.mkdir(parents=True, exist_ok=True)
            with open(self.jsonl_path, "a", encoding="utf-8") as f:
                f.write(line)
        except OSError:
            logging.exception("failed to append jsonl event log")

    def _append_sqlite(self, event: AnomalyEvent) -> None:
        if not self.sqlite_path:
            return
        try:
            with sqlite3.connect(self.sqlite_path) as conn:
                conn.execute(
                    """
                    INSERT INTO events_v2 (
                        event_id, ts_wall, ts_mono, iface, severity, category, metric,
                        message, value, baseline_mean, baseline_stdev, zscore, ratio, tags_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event.event_id,
                        event.ts_wall,
                        event.ts_mono,
                        event.iface,
                        event.severity,
                        event.category,
                        event.metric,
                        event.message,
                        event.value,
                        event.baseline_mean,
                        event.baseline_stdev,
                        event.zscore,
                        event.ratio,
                        json.dumps(event.tags, ensure_ascii=False),
                    ),
                )
                conn.commit()
        except sqlite3.Error:
            logging.exception("failed to append sqlite event log")


class AnomalyEngine:

    def __init__(self, policy: ThresholdPolicy) -> None:
        self.policy = policy
        self._event_id = 0
        self._last_event_times: Dict[Tuple[str, str, str], float] = {}
        self._lock = threading.RLock()

    def next_event_id(self) -> int:
        with self._lock:
            self._event_id += 1
            return self._event_id

    def baseline_snapshot(self, baseline: InterfaceBaseline, metric: str) -> BaselineSnapshot:
        return baseline.snapshot(metric)

    def analyze_metric(
        self,
        iface: str,
        ts_wall: float,
        ts_mono: float,
        metric: str,
        value: float,
        baseline: BaselineSnapshot,
    ) -> Tuple[MetricStatus, Optional[AnomalyEvent]]:
        if baseline.samples < self.policy.min_baseline_samples:
            return MetricStatus(
                value=value,
                baseline_mean=baseline.mean,
                baseline_stdev=baseline.stdev,
                zscore=0.0,
                ratio=1.0,
                severity="unknown",
                category="warming",
            ), None

        mean = baseline.mean
        stdev = baseline.stdev
        if mean > 0:
            ratio = value / mean
        elif value > 0:
            ratio = None
        else:
            ratio = 1.0
        zscore = ((value - mean) / stdev) if stdev > 0 else 0.0

        severity = "healthy"
        category = "normal"
        message = ""

        significant = value >= self.policy.baseline_min_traffic_bps if metric.endswith("bps") else value >= 1.0
        spike_crit = significant and (zscore >= self.policy.zscore_crit or (ratio is None or ratio >= self.policy.spike_ratio_crit))
        spike_warn = significant and (zscore >= self.policy.zscore_warn or (ratio is None or ratio >= self.policy.spike_ratio_warn))
        if spike_crit:
            severity = "critical"
            category = "spike"
            message = f"{metric} spike detected on {iface}"
        elif spike_warn:
            severity = "warning"
            category = "spike"
            message = f"{metric} elevated above baseline on {iface}"
        elif mean >= (self.policy.baseline_min_traffic_bps if metric.endswith("bps") else 1.0) and ratio is not None and ratio <= self.policy.drop_ratio_crit:
            severity = "critical"
            category = "drop"
            message = f"{metric} dropped sharply on {iface}"
        elif mean >= (self.policy.baseline_min_traffic_bps if metric.endswith("bps") else 1.0) and ratio is not None and ratio <= self.policy.drop_ratio_warn:
            severity = "warning"
            category = "drop"
            message = f"{metric} below baseline on {iface}"

        status = MetricStatus(
            value=value,
            baseline_mean=mean,
            baseline_stdev=stdev,
            zscore=zscore,
            ratio=ratio,
            severity=severity,
            category=category,
        )

        if severity == "healthy":
            return status, None

        event = self.maybe_emit(
            iface=iface,
            ts_wall=ts_wall,
            ts_mono=ts_mono,
            category=category,
            metric=metric,
            severity=severity,
            message=message,
            value=value,
            baseline_mean=mean,
            baseline_stdev=stdev,
            zscore=zscore,
            ratio=ratio,
            tags=[category],
        )
        return status, event

    def classify_rate_guard(
        self,
        iface: str,
        ts_wall: float,
        ts_mono: float,
        metric: str,
        value: float,
        warn: float,
        crit: float,
        category: str,
    ) -> Tuple[MetricStatus, Optional[AnomalyEvent]]:
        severity = "healthy"
        if value >= crit:
            severity = "critical"
        elif value >= warn:
            severity = "warning"
        status = MetricStatus(
            value=value,
            baseline_mean=0.0,
            baseline_stdev=0.0,
            zscore=0.0,
            ratio=0.0,
            severity=severity,
            category=category if severity != "healthy" else "normal",
        )
        if severity == "healthy":
            return status, None
        event = self.maybe_emit(
            iface=iface,
            ts_wall=ts_wall,
            ts_mono=ts_mono,
            category=category,
            metric=metric,
            severity=severity,
            message=f"{metric} high on {iface}" if severity == "critical" else f"{metric} increased on {iface}",
            value=value,
            baseline_mean=0.0,
            baseline_stdev=0.0,
            zscore=0.0,
            ratio=0.0,
            tags=[category],
        )
        return status, event

    def classify_flap(
        self,
        iface: str,
        ts_wall: float,
        ts_mono: float,
        flap_count: int,
    ) -> Optional[AnomalyEvent]:
        if flap_count >= self.policy.flap_crit_count:
            return self.maybe_emit(
                iface=iface,
                ts_wall=ts_wall,
                ts_mono=ts_mono,
                category="flap",
                metric="operstate",
                severity="critical",
                message=f"interface state flapping on {iface}",
                value=float(flap_count),
                baseline_mean=0.0,
                baseline_stdev=0.0,
                zscore=0.0,
                ratio=0.0,
                tags=["flap"],
            )
        if flap_count >= self.policy.flap_warn_count:
            return self.maybe_emit(
                iface=iface,
                ts_wall=ts_wall,
                ts_mono=ts_mono,
                category="flap",
                metric="operstate",
                severity="warning",
                message=f"interface state instability on {iface}",
                value=float(flap_count),
                baseline_mean=0.0,
                baseline_stdev=0.0,
                zscore=0.0,
                ratio=0.0,
                tags=["flap"],
            )
        return None

    def maybe_emit(
        self,
        iface: str,
        ts_wall: float,
        ts_mono: float,
        category: str,
        metric: str,
        severity: str,
        message: str,
        value: float,
        baseline_mean: float,
        baseline_stdev: float,
        zscore: float,
        ratio: Optional[float],
        tags: Optional[List[str]] = None,
    ) -> Optional[AnomalyEvent]:
        key = (iface, category, metric)
        with self._lock:
            last_ts = self._last_event_times.get(key)
            if last_ts is not None and (ts_mono - last_ts) < self.policy.cooldown_seconds:
                return None
            self._last_event_times[key] = ts_mono
            self._event_id += 1
            event_id = self._event_id
        return AnomalyEvent(
            event_id=event_id,
            ts_wall=ts_wall,
            ts_mono=ts_mono,
            iface=iface,
            severity=severity,
            category=category,
            metric=metric,
            message=message,
            value=value,
            baseline_mean=baseline_mean,
            baseline_stdev=baseline_stdev,
            zscore=zscore,
            ratio=ratio,
            tags=list(tags or []),
        )


class HealthEvaluator:

    @staticmethod
    def from_state(state: InterfaceState, now_wall: float, event_max_age: float = 120.0) -> InterfaceHealth:
        score = 0
        reasons: List[str] = []

        latest = state.latest
        rates = state.latest_rates

        if latest is None or rates is None or rates.elapsed <= 0:
            return InterfaceHealth(status="unknown", score=0, reasons=["no sample"], last_evaluated_wall=now_wall)

        if latest.identity.operstate not in {"up", "unknown"}:
            score += 50
            reasons.append(f"operstate={latest.identity.operstate}")

        if rates.rx_errs_ps > 0 or rates.tx_errs_ps > 0:
            score += 25
            reasons.append("errors")

        if rates.rx_drop_ps > 0 or rates.tx_drop_ps > 0:
            score += 25
            reasons.append("drops")

        for metric, status in state.metric_status.items():
            if status.severity == "critical":
                score += 40
                reasons.append(metric)
            elif status.severity == "warning":
                score += 15
                reasons.append(metric)

        if state.flap_count >= 4:
            score += 40
            reasons.append("flapping")
        elif state.flap_count >= 2:
            score += 20
            reasons.append("instability")

        if score >= 80:
            status = "critical"
        elif score >= 30:
            status = "warning"
        else:
            status = "healthy"

        return InterfaceHealth(status=status, score=min(score, 100), reasons=sorted(set(reasons)), last_evaluated_wall=now_wall)


class PrometheusRenderer:

    @staticmethod
    def escape_label_value(value: Any) -> str:
        return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')

    @staticmethod
    def format_labels(labels: Dict[str, Any]) -> str:
        if not labels:
            return ""
        parts = [f'{key}="{PrometheusRenderer.escape_label_value(value)}"' for key, value in sorted(labels.items())]
        return "{" + ",".join(parts) + "}"

    @staticmethod
    def add_metric(lines: List[str], name: str, value: float, labels: Optional[Dict[str, Any]] = None) -> None:
        if value is None or not math.isfinite(value):
            return
        label_part = PrometheusRenderer.format_labels(labels or {})
        lines.append(f"{name}{label_part} {value}")

    @staticmethod
    def render(state: MonitorState) -> str:
        with state.lock:
            lines: List[str] = []
            lines.append("# HELP zprom_up Exporter health state")
            lines.append("# TYPE zprom_up gauge")
            lines.append(f"zprom_up {int(state.ready())}")
            lines.append(f"zprom_collection_errors_total {state.collection_errors}")
            lines.append(f"zprom_collection_duration_seconds {state.collection_duration}")
            lines.append(f"zprom_events_total {state.events_total}")
            lines.append("# HELP zprom_scrape_generation_timestamp_seconds Export generation timestamp")
            lines.append("# TYPE zprom_scrape_generation_timestamp_seconds gauge")
            lines.append(f"zprom_scrape_generation_timestamp_seconds {time.time()}")
            lines.append("# HELP zprom_uptime_seconds Exporter uptime")
            lines.append("# TYPE zprom_uptime_seconds gauge")
            lines.append(f"zprom_uptime_seconds {time.monotonic() - state.started_mono}")
            lines.append("# HELP zprom_cycles_total Monitor update cycles")
            lines.append("# TYPE zprom_cycles_total counter")
            lines.append(f"zprom_cycles_total {state.cycles}")
            lines.append("# HELP zprom_interfaces_total Number of tracked interfaces")
            lines.append("# TYPE zprom_interfaces_total gauge")
            lines.append(f"zprom_interfaces_total {len(state.interfaces)}")

            for iface, item in sorted(state.interfaces.items()):
                base_labels = {"iface": iface}
                latest = item.latest
                rates = item.latest_rates or InterfaceRates()

                PrometheusRenderer.add_metric(lines, "zprom_interface_up", 1.0 if latest and latest.identity.operstate == "up" else 0.0, base_labels)
                PrometheusRenderer.add_metric(lines, "zprom_interface_carrier", latest.identity.carrier if latest else None, base_labels)
                PrometheusRenderer.add_metric(lines, "zprom_interface_mtu", latest.identity.mtu if latest else None, base_labels)
                PrometheusRenderer.add_metric(lines, "zprom_interface_speed_mbps", latest.identity.speed if latest and latest.identity.speed and latest.identity.speed > 0 else None, base_labels)
                PrometheusRenderer.add_metric(lines, "zprom_interface_flap_count", float(item.flap_count), base_labels)
                PrometheusRenderer.add_metric(lines, "zprom_interface_counter_resets_total", float(item.counter_resets), base_labels)
                PrometheusRenderer.add_metric(lines, "zprom_interface_baseline_frozen_samples", float(item.frozen_samples), base_labels)
                PrometheusRenderer.add_metric(lines, "zprom_interface_health_score", float(item.health.score), base_labels)
                PrometheusRenderer.add_metric(lines, "zprom_interface_health_status", float(SEVERITY_SCORES.get(item.health.status, -1)), base_labels)

                if latest:
                    for counter, value in asdict(latest.counters).items():
                        PrometheusRenderer.add_metric(lines, f"zprom_interface_{counter}_total", value, base_labels)
                PrometheusRenderer.add_metric(lines, "zprom_interface_sample_valid", int(rates.elapsed > 0), base_labels)
                for metric in RATE_METRICS:
                    if metric not in item.metric_status:
                        continue
                    status = item.metric_status[metric]
                    labels = {"iface": iface, "metric": metric}
                    PrometheusRenderer.add_metric(lines, "zprom_observed_value", status.value, labels)
                    PrometheusRenderer.add_metric(lines, "zprom_baseline_mean", status.baseline_mean, labels)
                    PrometheusRenderer.add_metric(lines, "zprom_baseline_stdev", status.baseline_stdev, labels)
                    PrometheusRenderer.add_metric(lines, "zprom_zscore", status.zscore, labels)
                    PrometheusRenderer.add_metric(lines, "zprom_ratio", status.ratio, labels)
                    PrometheusRenderer.add_metric(lines, "zprom_anomaly_flag", 1.0 if status.severity in {"warning", "critical"} else 0.0, labels)
                    PrometheusRenderer.add_metric(lines, "zprom_anomaly_severity", float(SEVERITY_SCORES.get(status.severity, -1)), labels)

                for (metric, severity), count in sorted(item.anomaly_events_total.items()):
                    labels = {"iface": iface, "metric": metric, "severity": severity}
                    PrometheusRenderer.add_metric(lines, "zprom_anomaly_events_total", float(count), labels)

                if rates.elapsed <= 0:
                    continue
                PrometheusRenderer.add_metric(lines, "zprom_rx_bytes_per_second", rates.rx_bps, base_labels)
                PrometheusRenderer.add_metric(lines, "zprom_tx_bytes_per_second", rates.tx_bps, base_labels)
                PrometheusRenderer.add_metric(lines, "zprom_rx_packets_per_second", rates.rx_pps, base_labels)
                PrometheusRenderer.add_metric(lines, "zprom_tx_packets_per_second", rates.tx_pps, base_labels)
                PrometheusRenderer.add_metric(lines, "zprom_rx_errors_per_second", rates.rx_errs_ps, base_labels)
                PrometheusRenderer.add_metric(lines, "zprom_tx_errors_per_second", rates.tx_errs_ps, base_labels)
                PrometheusRenderer.add_metric(lines, "zprom_rx_drops_per_second", rates.rx_drop_ps, base_labels)
                PrometheusRenderer.add_metric(lines, "zprom_tx_drops_per_second", rates.tx_drop_ps, base_labels)

            return MetricCatalog.annotate("\n".join(lines) + "\n")


class MonitorState:

    def __init__(self, config: MonitorConfig, reader: SampleProvider) -> None:
        self.config = config
        self.started_wall = time.time()
        self.started_mono = time.monotonic()
        self.reader = reader
        self.engine = AnomalyEngine(config.policy)
        self.store = EventStore(config.event_log_path, config.sqlite_path)
        self.interfaces: Dict[str, InterfaceState] = {}
        self.global_events: Deque[AnomalyEvent] = deque(maxlen=config.global_event_history)
        self.lock = threading.RLock()
        self.cycles = 0
        self.events_total = 0
        self.collection_errors = 0
        self.collection_duration = 0.0
        self.last_tick_wall: Optional[float] = None
        self.last_tick_mono: Optional[float] = None
        self.mode = self.mode_name()
        self._removal_pending: List[str] = []
        self.last_error: Optional[str] = None
        self.last_success_wall: Optional[float] = None

    def ready(self) -> bool:
        with self.lock:
            return (self.last_error is None and self.last_tick_mono is not None
                    and time.monotonic() - self.last_tick_mono <= max(10, self.config.interval * 3))

    def mode_name(self) -> str:
        if self.config.selftest_mode:
            return "selftest"
        if self.config.replay_path:
            return "replay"
        return "live"

    def selected_interfaces(self) -> List[str]:
        if self.config.selftest_mode:
            names = list(getattr(self.reader, "names", []))
        elif self.config.replay_path:
            names = []
            frames = getattr(self.reader, "frames", None)
            if frames and isinstance(frames, list):
                frame = frames[self.reader.index % len(frames)]
                interfaces = frame.get("interfaces", {}) if isinstance(frame, dict) else {}
                if isinstance(interfaces, dict):
                    names = sorted(interfaces.keys())
        elif isinstance(self.reader, LinuxNetReader):
            names = self.reader.list_interfaces()
        else:
            names = []

        if self.config.include:
            allowed = set(self.config.include)
            names = [name for name in names if name in allowed]
        if self.config.exclude_loopback:
            names = [name for name in names if name != "lo"]
        return names

    def summary(self) -> Dict[str, Any]:
        with self.lock:
            status_counts = {"healthy": 0, "warning": 0, "critical": 0, "unknown": 0}
            for item in self.interfaces.values():
                status_counts[item.health.status] = status_counts.get(item.health.status, 0) + 1
            return {
                "app": APP_NAME,
                "version": APP_VERSION,
                "mode": self.mode,
                "uptime": time.monotonic() - self.started_mono,
                "cycles": self.cycles,
                "interfaces": len(self.interfaces),
                "events_total": self.events_total,
                "last_success_wall": self.last_success_wall,
                "last_error": self.last_error,
                "health": status_counts,
                "last_tick_wall": self.last_tick_wall,
            }

    def interface_snapshot(self, iface: str, item: InterfaceState) -> Dict[str, Any]:
        return {
            "iface": iface,
            "latest": asdict(item.latest) if item.latest else None,
            "previous": asdict(item.previous) if item.previous else None,
            "rates": asdict(item.latest_rates) if item.latest_rates else None,
            "baseline": {k: asdict(v) for k, v in item.baseline.as_dict().items()},
            "metric_status": {k: asdict(v) for k, v in item.metric_status.items()},
            "events": [asdict(e) for e in list(item.events)],
            "recent_rates": list(item.recent_rates),
            "last_state_change": item.last_state_change,
            "flap_count": item.flap_count,
            "counter_resets": item.counter_resets,
            "frozen_samples": item.frozen_samples,
            "health": asdict(item.health),
            "anomaly_events_total": {
                f"{metric}:{severity}": count
                for (metric, severity), count in item.anomaly_events_total.items()
            },
        }

    def snapshot(self) -> Dict[str, Any]:
        with self.lock:
            return {
                "app": APP_NAME,
                "version": APP_VERSION,
                "mode": self.mode,
                "started_wall": self.started_wall,
                "uptime": time.monotonic() - self.started_mono,
                "cycles": self.cycles,
                "interfaces": {
                    iface: self.interface_snapshot(iface, item)
                    for iface, item in self.interfaces.items()
                },
                "events_total": self.events_total,
                "last_success_wall": self.last_success_wall,
                "last_error": self.last_error,
                "last_tick_wall": self.last_tick_wall,
            }

    def list_interface_names(self) -> List[str]:
        with self.lock:
            return sorted(self.interfaces.keys())

    def get_interface(self, iface: str) -> Optional[Dict[str, Any]]:
        with self.lock:
            item = self.interfaces.get(iface)
            if item is None:
                return None
            return self.interface_snapshot(iface, item)

    def list_events(self, iface: Optional[str] = None, severity: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        with self.lock:
            items = list(self.global_events)
        if iface is not None:
            items = [item for item in items if item.iface == iface]
        if severity is not None:
            items = [item for item in items if item.severity == severity]
        items = items[-limit:]
        return [asdict(item) for item in items]

    def update_metric_status_for_rates(
        self,
        iface: str,
        item: InterfaceState,
        sample: InterfaceSample,
        rates: InterfaceRates,
    ) -> List[AnomalyEvent]:
        events: List[AnomalyEvent] = []
        for metric in ("rx_bps", "tx_bps", "rx_pps", "tx_pps"):
            baseline = item.baseline.snapshot(metric)
            value = getattr(rates, metric)
            status, event = self.engine.analyze_metric(
                iface=iface,
                ts_wall=sample.timestamp_wall,
                ts_mono=sample.timestamp_mono,
                metric=metric,
                value=value,
                baseline=baseline,
            )
            item.metric_status[metric] = status
            if event is not None:
                events.append(event)

        for metric, warn, crit, category in (
            ("rx_errs_ps", self.config.policy.error_rate_warn, self.config.policy.error_rate_crit, "errors"),
            ("tx_errs_ps", self.config.policy.error_rate_warn, self.config.policy.error_rate_crit, "errors"),
            ("rx_drop_ps", self.config.policy.drop_rate_warn, self.config.policy.drop_rate_crit, "drops"),
            ("tx_drop_ps", self.config.policy.drop_rate_warn, self.config.policy.drop_rate_crit, "drops"),
        ):
            value = getattr(rates, metric)
            status, event = self.engine.classify_rate_guard(
                iface=iface,
                ts_wall=sample.timestamp_wall,
                ts_mono=sample.timestamp_mono,
                metric=metric,
                value=value,
                warn=warn,
                crit=crit,
                category=category,
            )
            item.metric_status[metric] = status
            if event is not None:
                events.append(event)

        flap_event = self.engine.classify_flap(
            iface=iface,
            ts_wall=sample.timestamp_wall,
            ts_mono=sample.timestamp_mono,
            flap_count=item.flap_count,
        )
        if flap_event is not None:
            events.append(flap_event)

        return events

    def apply_events(self, item: InterfaceState, events: List[AnomalyEvent]) -> None:
        for event in events:
            item.events.append(event)
            self.global_events.append(event)
            self.events_total += 1
            key = (event.metric, event.severity)
            item.anomaly_events_total[key] = item.anomaly_events_total.get(key, 0) + 1
            self.store.append(event)

    def maybe_update_baseline(self, item: InterfaceState, rates: InterfaceRates, events: List[AnomalyEvent]) -> None:
        if rates.elapsed <= 0:
            return
        if self.config.policy.anomaly_freeze_baseline and any(
            status.severity in {"warning", "critical"}
            for status in item.metric_status.values()
        ):
            item.frozen_samples += 1
            if item.frozen_samples < self.config.policy.baseline_recovery_samples:
                return
        else:
            item.frozen_samples = 0
        item.baseline.push(rates)

    def update_flap_history(self, item: InterfaceState, sample: InterfaceSample, previous: Optional[InterfaceSample]) -> None:
        now = sample.timestamp_mono
        window = self.config.policy.flap_window_seconds
        while item.flap_times and now - item.flap_times[0] > window:
            item.flap_times.popleft()
        if previous is not None and previous.identity.operstate != sample.identity.operstate:
            item.flap_times.append(now)
            item.last_state_change = now
        item.flap_count = len(item.flap_times)

    def update(self) -> None:
        selected = self.selected_interfaces()
        samples = self.reader.collect(selected)
        for sample in samples.values():
            if SampleValidation.check_sample(sample):
                raise ValueError("invalid network sample")
        with self.lock:
            for iface, sample in samples.items():
                item = self.interfaces.setdefault(
                    iface,
                    InterfaceState(
                        events=deque(maxlen=self.config.interface_event_history),
                        recent_rates=deque(maxlen=self.config.rate_history),
                    ),
                )
                prev = item.latest
                item.previous = prev
                item.latest = sample
                rates = RateCalculator.calculate(prev, sample)
                item.latest_rates = rates

                self.update_flap_history(item, sample, prev)
                if RateCalculator.has_counter_reset(prev, sample):
                    item.counter_resets += 1
                    item.baseline = InterfaceBaseline()
                    item.metric_status.clear()
                    item.frozen_samples = 0

                if rates.elapsed > 0:
                    item.recent_rates.append({
                        "ts_wall": sample.timestamp_wall,
                        "rx_bps": rates.rx_bps,
                        "tx_bps": rates.tx_bps,
                        "rx_pps": rates.rx_pps,
                        "tx_pps": rates.tx_pps,
                        "rx_errs_ps": rates.rx_errs_ps,
                        "tx_errs_ps": rates.tx_errs_ps,
                        "rx_drop_ps": rates.rx_drop_ps,
                        "tx_drop_ps": rates.tx_drop_ps,
                    })

                    events = self.update_metric_status_for_rates(iface, item, sample, rates)
                    self.apply_events(item, events)
                    self.maybe_update_baseline(item, rates, events)

                item.health = HealthEvaluator.from_state(item, sample.timestamp_wall, self.config.policy.health_event_max_age_seconds)

            current_interfaces = set(samples.keys())
            to_remove = [iface for iface in list(self.interfaces.keys()) if iface not in current_interfaces]
            for iface in to_remove:
                del self.interfaces[iface]

            self.cycles += 1
            self.last_tick_wall = time.time()
            self.last_tick_mono = time.monotonic()
            self.last_success_wall = self.last_tick_wall
            self.last_error = None


class MonitorWorker:

    def __init__(self, state: MonitorState) -> None:
        self.state = state
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self.run, name="monitor-worker", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5.0)

    def run(self) -> None:
        interval = self.state.config.interval
        while not self._stop.is_set():
            started = time.monotonic()
            try:
                self.state.update()
            except Exception:
                logging.exception("monitor update failed")
                with self.state.lock:
                    self.state.last_error = "monitor update failed"
                    self.state.collection_errors += 1
                self._stop.wait(min(1.0, interval))
            elapsed = time.monotonic() - started
            with self.state.lock:
                self.state.collection_duration = elapsed
            remaining = interval - elapsed
            if remaining > 0:
                self._stop.wait(remaining)


class JsonResponse:

    @staticmethod
    def send(handler: BaseHTTPRequestHandler, code: int, payload: Any) -> None:
        try:
            body = json.dumps(payload, ensure_ascii=False, indent=2, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError, OverflowError) as e:
            error_body = json.dumps({"error": "serialization failed", "detail": str(e)}).encode("utf-8")
            handler.send_response(HTTPStatus.INTERNAL_SERVER_ERROR)
            handler.send_header("Content-Type", "application/json; charset=utf-8")
            handler.send_header("Content-Length", str(len(error_body)))
            handler.end_headers()
            handler.wfile.write(error_body)
            return

        handler.send_response(code)
        handler.send_header("Content-Type", "application/json; charset=utf-8")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)


class TextResponse:

    @staticmethod
    def send(handler: BaseHTTPRequestHandler, code: int, body: str, content_type: str) -> None:
        payload = body.encode("utf-8")
        handler.send_response(code)
        handler.send_header("Content-Type", content_type)
        handler.send_header("Content-Length", str(len(payload)))
        handler.end_headers()
        handler.wfile.write(payload)


class ApiHandler(BaseHTTPRequestHandler):

    state_ref: Optional[MonitorState] = None

    def setup(self) -> None:
        self.request.settimeout(5.0)
        super().setup()

    def log_message(self, format: str, *args: Any) -> None:
        logging.info("%s - %s", self.address_string(), format % args)

    def do_GET(self) -> None:
        state = self.state_ref
        if state is None:
            JsonResponse.send(self, HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "state unavailable"})
            return

        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        try:
            query = urllib.parse.parse_qs(parsed.query, max_num_fields=64)
        except ValueError:
            JsonResponse.send(self, HTTPStatus.BAD_REQUEST, {"error": "too many query fields"})
            return
        segments = [segment for segment in path.split("/") if segment]

        if path == "/":
            JsonResponse.send(
                self,
                HTTPStatus.OK,
                {
                    "app": APP_NAME,
                    "version": APP_VERSION,
                    "mode": state.mode,
                    "endpoints": [
                        "/metrics",
                        "/healthz",
                        "/readyz",
                        "/debug/status",
                        "/debug/summary",
                        "/debug/interfaces",
                        "/debug/interfaces/{iface}",
                        "/debug/events",
                        "/debug/config",
                    ],
                },
            )
            return

        if path == "/metrics":
            TextResponse.send(
                self,
                HTTPStatus.OK,
                PrometheusRenderer.render(state),
                "text/plain; version=0.0.4; charset=utf-8",
            )
            return

        if path == "/healthz":
            JsonResponse.send(self, HTTPStatus.OK, {"status": "ok", "time": time.time()})
            return

        if path == "/readyz":
            ready = state.cycles > 0 and state.last_error is None and state.last_tick_mono is not None and (time.monotonic() - state.last_tick_mono) <= max(10.0, state.config.interval * 3)
            code = HTTPStatus.OK if ready else HTTPStatus.SERVICE_UNAVAILABLE
            JsonResponse.send(self, code, {"ready": ready, "cycles": state.cycles})
            return

        if path.startswith("/debug/") and not state.config.debug_api:
            JsonResponse.send(self, HTTPStatus.NOT_FOUND, {"error": "debug API disabled"})
            return

        if path == "/debug/status":
            JsonResponse.send(self, HTTPStatus.OK, state.snapshot())
            return

        if path == "/debug/summary":
            JsonResponse.send(self, HTTPStatus.OK, state.summary())
            return

        if path == "/debug/interfaces":
            names = state.list_interface_names()
            JsonResponse.send(self, HTTPStatus.OK, {"interfaces": names, "count": len(names)})
            return

        if len(segments) == 3 and segments[0] == "debug" and segments[1] == "interfaces":
            iface = urllib.parse.unquote(segments[2])
            if ".." in iface or "/" in iface:
                JsonResponse.send(self, HTTPStatus.BAD_REQUEST, {"error": "invalid interface name"})
                return
            data = state.get_interface(iface)
            if data is None:
                JsonResponse.send(self, HTTPStatus.NOT_FOUND, {"error": "interface not found", "iface": iface})
                return
            JsonResponse.send(self, HTTPStatus.OK, data)
            return

        if path == "/debug/events":
            iface = first(query.get("iface"))
            severity = first(query.get("severity"))
            limit_raw = first(query.get("limit")) or str(DEFAULT_EVENTS_LIMIT)
            try:
                limit_val = int(limit_raw)
                if limit_val <= 0:
                    limit_val = DEFAULT_EVENTS_LIMIT
                limit = max(1, min(limit_val, MAX_EVENTS_LIMIT))
            except ValueError:
                JsonResponse.send(self, HTTPStatus.BAD_REQUEST, {"error": "invalid limit"})
                return
            JsonResponse.send(self, HTTPStatus.OK, {"events": state.list_events(iface=iface, severity=severity, limit=limit)})
            return

        if path == "/debug/diagnostics":
            JsonResponse.send(self, HTTPStatus.OK, RuntimeDiagnostics.summarize(state))
            return

        if path == "/debug/metrics-catalog":
            JsonResponse.send(self, HTTPStatus.OK, {"metrics": MetricCatalog.describe()})
            return

        if path == "/debug/config":
            JsonResponse.send(self, HTTPStatus.OK, asdict(state.config))
            return

        JsonResponse.send(self, HTTPStatus.NOT_FOUND, {"error": "not found", "path": path})


class ConsoleRenderer:

    @staticmethod
    def human_bytes_per_second(value: float) -> str:
        units = ["B/s", "KiB/s", "MiB/s", "GiB/s", "TiB/s"]
        idx = 0
        val = value
        while val >= 1024 and idx < len(units) - 1:
            val /= 1024.0
            idx += 1
        return f"{val:.2f} {units[idx]}"

    @staticmethod
    def human_pps(value: float) -> str:
        if value >= 1000000:
            return f"{value / 1000000:.2f} Mpps"
        if value >= 1000:
            return f"{value / 1000:.2f} Kpps"
        return f"{value:.2f} pps"

    @staticmethod
    def render(state: MonitorState) -> str:
        with state.lock:
            lines: List[str] = []
            ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
            heading = f"ZPROM / NETWORK OBSERVATORY  {APP_VERSION}  |  {ts}  |  {state.mode}  |  cycles={state.cycles}"
            if sys.stdout.isatty() and not os.getenv("NO_COLOR"):
                heading = "\033[38;5;110m" + heading + "\033[0m"
            lines.append(heading)
            lines.append(
                f"{'IFACE':<12} {'STATE':<12} {'HEALTH':<10} {'SCORE':>6} {'RX':>14} {'TX':>14} {'RX_Z':>8} {'TX_Z':>8} {'EVENTS':>8}"
            )
            lines.append("-" * 102)
            for iface, item in sorted(state.interfaces.items()):
                latest = item.latest
                rates = item.latest_rates or InterfaceRates()
                rx_z = item.metric_status.get("rx_bps", MetricStatus()).zscore
                tx_z = item.metric_status.get("tx_bps", MetricStatus()).zscore
                if latest is None:
                    continue
                lines.append(
                    f"{iface:<12} "
                    f"{latest.identity.operstate:<12} "
                    f"{item.health.status:<10} "
                    f"{item.health.score:>6} "
                    f"{ConsoleRenderer.human_bytes_per_second(rates.rx_bps):>14} "
                    f"{ConsoleRenderer.human_bytes_per_second(rates.tx_bps):>14} "
                    f"{rx_z:>8.2f} "
                    f"{tx_z:>8.2f} "
                    f"{len(item.events):>8}"
                )
            return "\n".join(lines)



class ConfigurationAudit:

    @staticmethod
    def validate_policy(policy: ThresholdPolicy) -> List[str]:
        errors: List[str] = []
        if policy.min_baseline_samples < 2:
            errors.append("min_baseline_samples must be at least 2")
        if policy.spike_ratio_warn <= 1:
            errors.append("spike_ratio_warn must exceed 1")
        if policy.spike_ratio_crit <= policy.spike_ratio_warn:
            errors.append("spike_ratio_crit must exceed spike_ratio_warn")
        if not (0 < policy.drop_ratio_crit < policy.drop_ratio_warn < 1):
            errors.append("drop ratios must satisfy 0 < critical < warning < 1")
        if policy.zscore_crit <= policy.zscore_warn or policy.zscore_warn <= 0:
            errors.append("z-score thresholds must be positive and increasing")
        if policy.flap_crit_count <= policy.flap_warn_count:
            errors.append("flap critical count must exceed warning count")
        if policy.flap_window_seconds <= 0:
            errors.append("flap window must be positive")
        if policy.cooldown_seconds < 0:
            errors.append("cooldown must not be negative")
        if policy.error_rate_warn < 0 or policy.error_rate_crit < policy.error_rate_warn:
            errors.append("error rate thresholds must be nonnegative and increasing")
        if policy.drop_rate_warn < 0 or policy.drop_rate_crit < policy.drop_rate_warn:
            errors.append("drop rate thresholds must be nonnegative and increasing")
        for key, value in asdict(policy).items():
            if isinstance(value, float) and not math.isfinite(value):
                errors.append(f"{key} must be finite")
        return errors

    @staticmethod
    def validate_config(config: MonitorConfig) -> List[str]:
        errors = ConfigurationAudit.validate_policy(config.policy)
        if config.interval <= 0 or not math.isfinite(config.interval):
            errors.append("interval must be finite and positive")
        if not (1 <= config.bind_port <= 65535):
            errors.append("bind_port must be between 1 and 65535")
        if config.replay_path and config.selftest_mode:
            errors.append("replay and selftest modes cannot be enabled together")
        if config.replay_speed <= 0 or not math.isfinite(config.replay_speed):
            errors.append("replay_speed must be finite and positive")
        if config.policy.baseline_recovery_samples < 1:
            errors.append("baseline_recovery_samples must be positive")
        if not math.isfinite(config.policy.baseline_min_traffic_bps):
            errors.append("baseline_min_traffic_bps must be finite")
        if not math.isfinite(config.policy.health_event_max_age_seconds):
            errors.append("health_event_max_age_seconds must be finite")
        return errors


class RuntimeDiagnostics:

    @staticmethod
    def summarize(state: MonitorState) -> Dict[str, Any]:
        with state.lock:
            active = 0
            resets = 0
            frozen = 0
            for item in state.interfaces.values():
                if item.latest and item.latest.identity.operstate == "up":
                    active += 1
                resets += item.counter_resets
                frozen += item.frozen_samples
            return {
                "version": APP_VERSION,
                "mode": state.mode,
                "interfaces_tracked": len(state.interfaces),
                "interfaces_up": active,
                "counter_resets": resets,
                "frozen_baseline_samples": frozen,
                "last_error": state.last_error,
                "last_success_wall": state.last_success_wall,
                "sampling_interval_seconds": state.config.interval,
                "cycles": state.cycles,
            }

    @staticmethod
    def check_host() -> Dict[str, Any]:
        proc = Path("/proc/net/dev")
        sysnet = Path("/sys/class/net")
        return {
            "proc_net_dev_exists": proc.is_file(),
            "proc_net_dev_readable": TextReader.read_text(proc) is not None,
            "sys_class_net_exists": sysnet.is_dir(),
            "python_version": sys.version.split()[0],
            "platform": sys.platform,
            "monotonic_clock": time.monotonic(),
        }


class SampleValidation:

    @staticmethod
    def check_counters(counters: InterfaceCounters) -> List[str]:
        problems: List[str] = []
        for name in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "rx_errs", "tx_errs", "rx_drop", "tx_drop"):
            if getattr(counters, name) < 0:
                problems.append(f"negative counter: {name}")
        return problems

    @staticmethod
    def check_sample(sample: InterfaceSample) -> List[str]:
        problems = SampleValidation.check_counters(sample.counters)
        if not sample.identity.name:
            problems.append("empty interface name")
        if sample.timestamp_mono < 0:
            problems.append("invalid monotonic timestamp")
        if sample.identity.mtu is not None and sample.identity.mtu <= 0:
            problems.append("invalid mtu")
        return problems


class MetricCatalog:

    METRIC_TYPES = {
        "zprom_up": "gauge",
        "zprom_scrape_generation_timestamp_seconds": "gauge",
        "zprom_uptime_seconds": "gauge",
        "zprom_cycles_total": "counter",
        "zprom_interfaces_total": "gauge",
        "zprom_interface_up": "gauge",
        "zprom_interface_carrier": "gauge",
        "zprom_interface_mtu": "gauge",
        "zprom_interface_speed_mbps": "gauge",
        "zprom_interface_flap_count": "gauge",
        "zprom_interface_counter_resets_total": "counter",
        "zprom_interface_baseline_frozen_samples": "gauge",
        "zprom_interface_health_score": "gauge",
        "zprom_interface_health_status": "gauge",
        "zprom_observed_value": "gauge",
        "zprom_baseline_mean": "gauge",
        "zprom_baseline_stdev": "gauge",
        "zprom_zscore": "gauge",
        "zprom_ratio": "gauge",
        "zprom_anomaly_flag": "gauge",
        "zprom_anomaly_severity": "gauge",
        "zprom_anomaly_events_total": "counter",
        "zprom_rx_bytes_per_second": "gauge",
        "zprom_tx_bytes_per_second": "gauge",
        "zprom_rx_packets_per_second": "gauge",
        "zprom_tx_packets_per_second": "gauge",
        "zprom_rx_errors_per_second": "gauge",
        "zprom_tx_errors_per_second": "gauge",
        "zprom_rx_drops_per_second": "gauge",
        "zprom_tx_drops_per_second": "gauge",
    }

    @classmethod
    def describe(cls) -> List[Dict[str, str]]:
        return [{"name": name, "type": kind} for name, kind in sorted(cls.METRIC_TYPES.items())]

    @classmethod
    def annotate(cls, exposition: str) -> str:
        families: Dict[str, List[str]] = {}
        for line in exposition.splitlines():
            if not line:
                continue
            if line.startswith("# HELP ") or line.startswith("# TYPE "):
                name = line.split()[2]
            else:
                name = line.split("{", 1)[0].split(" ", 1)[0]
            families.setdefault(name, []).append(line)
        lines = []
        for name, entries in families.items():
            if not any(line.startswith("# TYPE ") for line in entries):
                kind = cls.METRIC_TYPES.get(name, "counter" if name.endswith("_total") else "gauge")
                lines.extend([f"# HELP {name} zprom {name}", f"# TYPE {name} {kind}"])
            lines.extend(entries)
        return "\n".join(lines) + "\n"



def first(values: Optional[List[str]]) -> Optional[str]:
    if not values:
        return None
    return values[0]


def parse_list(value: Optional[str]) -> List[str]:
    if not value:
        return []
    return [item.strip() for item in value.split(",") if item.strip()]


def load_config_from_file(path: Optional[str]) -> Dict[str, Any]:
    if not path:
        return {}
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"config not found: {path}")
    try:
        text = p.read_text(encoding="utf-8")
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise ValueError(f"invalid JSON in config file: {e}")
    if not isinstance(data, dict):
        raise ValueError("config must be a JSON object")
    return data


def clear_screen() -> None:
    if sys.stdout.isatty():
        sys.stdout.write("\033[2J\033[H")
        sys.stdout.flush()


def run_console_loop(state: MonitorState, stop: threading.Event, interval: float) -> None:
    while not stop.is_set():
        clear_screen()
        print(ConsoleRenderer.render(state))
        stop.wait(interval)


def install_signal_handlers(stop: threading.Event) -> None:
    def handler(_sig: int, _frame: Any) -> None:
        stop.set()

    signal.signal(signal.SIGINT, handler)
    signal.signal(signal.SIGTERM, handler)


def coerce_int(value: Any) -> Optional[int]:
    try:
        if value is None:
            return None
        return int(value)
    except (TypeError, ValueError):
        return None


def coerce_str(value: Any) -> Optional[str]:
    if value is None:
        return None
    return str(value)


def validate_host(value: str) -> str:
    if not value:
        raise ValueError("host must not be empty")
    return value


def validate_port(value: int) -> int:
    if not (1 <= value <= 65535):
        raise ValueError("port must be between 1 and 65535")
    return value


def validate_positive_float(value: float, name: str) -> float:
    if value <= 0:
        raise ValueError(f"{name} must be greater than 0")
    return value


def validate_positive_int(value: int, name: str) -> int:
    if value <= 0:
        raise ValueError(f"{name} must be greater than 0")
    return value


def validate_interface_name(name: str) -> bool:
    if not name:
        return False
    if ".." in name or "/" in name or "\\" in name:
        return False
    return all(c.isalnum() or c in "-._" for c in name)


def merge_config(args: argparse.Namespace, data: Dict[str, Any]) -> MonitorConfig:
    policy_data = data.get("policy", {}) if isinstance(data.get("policy"), dict) else {}
    policy = ThresholdPolicy(
        min_baseline_samples=int(policy_data.get("min_baseline_samples", args.min_baseline_samples)),
        spike_ratio_warn=float(policy_data.get("spike_ratio_warn", args.spike_ratio_warn)),
        spike_ratio_crit=float(policy_data.get("spike_ratio_crit", args.spike_ratio_crit)),
        drop_ratio_warn=float(policy_data.get("drop_ratio_warn", args.drop_ratio_warn)),
        drop_ratio_crit=float(policy_data.get("drop_ratio_crit", args.drop_ratio_crit)),
        zscore_warn=float(policy_data.get("zscore_warn", args.zscore_warn)),
        zscore_crit=float(policy_data.get("zscore_crit", args.zscore_crit)),
        error_rate_warn=float(policy_data.get("error_rate_warn", args.error_rate_warn)),
        error_rate_crit=float(policy_data.get("error_rate_crit", args.error_rate_crit)),
        drop_rate_warn=float(policy_data.get("drop_rate_warn", args.drop_rate_warn)),
        drop_rate_crit=float(policy_data.get("drop_rate_crit", args.drop_rate_crit)),
        flap_window_seconds=float(policy_data.get("flap_window_seconds", args.flap_window_seconds)),
        flap_warn_count=int(policy_data.get("flap_warn_count", args.flap_warn_count)),
        flap_crit_count=int(policy_data.get("flap_crit_count", args.flap_crit_count)),
        cooldown_seconds=float(policy_data.get("cooldown_seconds", args.cooldown_seconds)),
        anomaly_freeze_baseline=bool(policy_data.get("anomaly_freeze_baseline", args.anomaly_freeze_baseline)),
        baseline_recovery_samples=validate_positive_int(int(policy_data.get("baseline_recovery_samples", args.baseline_recovery_samples)), "baseline_recovery_samples"),
        baseline_min_traffic_bps=validate_positive_float(float(policy_data.get("baseline_min_traffic_bps", args.baseline_min_traffic_bps)), "baseline_min_traffic_bps"),
        health_event_max_age_seconds=validate_positive_float(float(policy_data.get("health_event_max_age_seconds", args.health_event_max_age_seconds)), "health_event_max_age_seconds"),
    )

    include = data.get("include")
    if include is None:
        include = parse_list(args.include)
    elif not isinstance(include, list):
        raise ValueError("include must be a list")
    include = [str(item) for item in include]
    for name in include:
        if not validate_interface_name(name):
            raise ValueError(f"invalid interface name: {name}")

    return MonitorConfig(
        interval=validate_positive_float(float(data.get("interval", args.interval)), "interval"),
        include=include,
        exclude_loopback=bool(data.get("exclude_loopback", args.exclude_loopback)),
        global_event_history=validate_positive_int(int(data.get("global_event_history", args.global_event_history)), "global_event_history"),
        interface_event_history=validate_positive_int(int(data.get("interface_event_history", args.interface_event_history)), "interface_event_history"),
        rate_history=validate_positive_int(int(data.get("rate_history", args.rate_history)), "rate_history"),
        bind_host=validate_host(str(data.get("bind_host", args.host))),
        bind_port=validate_port(int(data.get("bind_port", args.port))),
        event_log_path=data.get("event_log_path", args.event_log_path),
        sqlite_path=data.get("sqlite_path", args.sqlite_path),
        replay_path=data.get("replay_path", args.replay_path),
        replay_speed=validate_positive_float(float(data.get("replay_speed", args.replay_speed)), "replay_speed"),
        selftest_mode=bool(data.get("selftest_mode", args.selftest_mode)),
        selftest_interfaces=validate_positive_int(int(data.get("selftest_interfaces", args.selftest_interfaces)), "selftest_interfaces"),
        selftest_seed=int(data.get("selftest_seed", args.selftest_seed)),
        debug_console=bool(data.get("debug_console", args.debug_console)),
        debug_api=bool(data.get("debug_api", args.debug_api)),
        policy=policy,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=APP_NAME, description="Prometheus-compatible Z-score anomaly exporter")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9108)
    parser.add_argument("--interval", type=float, default=2.0)
    parser.add_argument("--include", default="")
    parser.add_argument("--exclude-loopback", action="store_true")
    parser.add_argument("--global-event-history", type=int, default=2048)
    parser.add_argument("--interface-event-history", type=int, default=256)
    parser.add_argument("--rate-history", type=int, default=256)
    parser.add_argument("--event-log-path")
    parser.add_argument("--sqlite-path")
    parser.add_argument("--replay-path")
    parser.add_argument("--replay-speed", type=float, default=1.0)
    parser.add_argument("--selftest-mode", action="store_true")
    parser.add_argument("--selftest-interfaces", type=int, default=3)
    parser.add_argument("--selftest-seed", type=int, default=1337)
    parser.add_argument("--debug-console", action="store_true")
    parser.add_argument("--debug-api", action="store_true")
    parser.add_argument("--config")
    parser.add_argument("--min-baseline-samples", type=int, default=6)
    parser.add_argument("--spike-ratio-warn", type=float, default=2.5)
    parser.add_argument("--spike-ratio-crit", type=float, default=5.0)
    parser.add_argument("--drop-ratio-warn", type=float, default=0.20)
    parser.add_argument("--drop-ratio-crit", type=float, default=0.05)
    parser.add_argument("--zscore-warn", type=float, default=2.5)
    parser.add_argument("--zscore-crit", type=float, default=4.0)
    parser.add_argument("--error-rate-warn", type=float, default=0.10)
    parser.add_argument("--error-rate-crit", type=float, default=1.00)
    parser.add_argument("--drop-rate-warn", type=float, default=0.10)
    parser.add_argument("--drop-rate-crit", type=float, default=1.00)
    parser.add_argument("--flap-window-seconds", type=float, default=30.0)
    parser.add_argument("--flap-warn-count", type=int, default=2)
    parser.add_argument("--flap-crit-count", type=int, default=4)
    parser.add_argument("--cooldown-seconds", type=float, default=10.0)
    parser.add_argument("--anomaly-freeze-baseline", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--baseline-recovery-samples", type=int, default=12)
    parser.add_argument("--baseline-min-traffic-bps", type=float, default=1024.0)
    parser.add_argument("--health-event-max-age-seconds", type=float, default=120.0)
    parser.add_argument("--debug", action="store_true")
    return parser


def create_reader(config: MonitorConfig) -> SampleProvider:
    if config.selftest_mode:
        return SelfTestReader(config.selftest_interfaces, config.selftest_seed)
    if config.replay_path:
        return ReplayReader(config.replay_path)
    return LinuxNetReader()


def adjust_runtime_interval(config: MonitorConfig) -> float:
    if config.replay_path:
        return config.interval / config.replay_speed
    return config.interval


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    os.umask(0o077)
    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )

    try:
        config_data = load_config_from_file(args.config)
        config = merge_config(args, config_data)
        errors = ConfigurationAudit.validate_config(config)
        if errors:
            raise ValueError("; ".join(errors))
        reader = create_reader(config)
        if isinstance(reader, ReplayReader):
            reader.frame_interval = config.interval
        config.interval = adjust_runtime_interval(config)
    except Exception as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 1

    state = MonitorState(config, reader)
    worker = MonitorWorker(state)
    stop = threading.Event()
    install_signal_handlers(stop)

    ApiHandler.state_ref = state
    try:
        server = ThreadingHTTPServer((config.bind_host, config.bind_port), ApiHandler)
    except OSError as exc:
        logging.error("cannot bind exporter: %s", exc)
        return 1
    server.daemon_threads = True
    server_thread = threading.Thread(target=server.serve_forever, name="api-server", daemon=True)

    worker.start()
    server_thread.start()

    console_thread: Optional[threading.Thread] = None
    if config.debug_console:
        console_thread = threading.Thread(
            target=run_console_loop,
            args=(state, stop, max(1.0, min(config.interval, CONSOLE_REFRESH_INTERVAL))),
            name="console-renderer",
            daemon=True,
        )
        console_thread.start()

    logging.info("exporter listening on http://%s:%d", config.bind_host, config.bind_port)

    try:
        while not stop.is_set():
            stop.wait(1.0)
    finally:
        stop.set()
        server.shutdown()
        server.server_close()
        worker.stop()
        server_thread.join(timeout=2.0)
        if console_thread is not None:
            console_thread.join(timeout=2.0)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
