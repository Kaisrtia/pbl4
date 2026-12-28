"""NUD-Aware Adaptive ARP Defense Engine (V1, V2, V3) with Continuous-Time EWMA, FSM & Lease Store.

Pure-Python defense core designed for Server-centric L1 ARP protection on Machine 1 (Linux):
- V1: Static ARP Binding baseline (hardcoded monitor MAC mismatch -> alert/manual pin).
- V2: NUD-Aware 6-state FSM + Verified Binding + Lease management & crash recovery.
- V3: V2 + Normalized Continuous-Time EWMA (alpha(dt) = 1 - exp(-dt / tau)) for anomaly trend scoring.

Design invariants:
- Strictly separates Authenticity (--monitor-mac / mac_verified), Reachability (Linux NUD state),
  and Anomaly Level (Continuous-Time EWMA E_k in [0, 1]).
- Never uses EWMA score to verify or adopt a new MAC address.
- Direct conflicts against verified_mac immediately follow the hard safety policy into CONFLICT.
- Never consumes Attacker Controller state as detection input.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import re
import tempfile
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple


MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")

FSM_STATES = (
    "UNKNOWN",
    "VERIFIED",
    "SUSPICIOUS",
    "CONFLICT",
    "PROTECTED",
    "RECOVERY",
)

OWNERSHIP_MODES = (
    "DYNAMIC",
    "ADMIN_STATIC",
    "AGENT_MANUAL",
    "AGENT_LEASE",
)

CLIENT_RISK_LEVELS = (
    "NONE",
    "ELEVATED",
    "POSSIBLE_MITM",
)

VALID_DYNAMIC_NUD_STATES = frozenset({"REACHABLE", "STALE", "DELAY", "PROBE"})
ALL_NUD_STATES = frozenset({"REACHABLE", "STALE", "DELAY", "PROBE", "FAILED", "PERMANENT", "INCOMPLETE", "NONE"})

# Event severity weights x(e) in [0, 1]
WEIGHT_NORMAL = 0.0
WEIGHT_UNSOLICITED_SAME_MAC = 0.15
WEIGHT_HDR_MISMATCH = 0.70
WEIGHT_MAC_CONFLICT_NEW = 0.85
WEIGHT_MAC_CONFLICT_REACHABLE = 1.00
WEIGHT_DUAL_REPLY_RACE = 1.00
WEIGHT_KERNEL_CACHE_POISONED = 1.00


def normalize_mac(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    cleaned = str(value).strip().lower()
    if not MAC_RE.fullmatch(cleaned):
        return None
    return cleaned


def read_boot_id(path: Path = Path("/proc/sys/kernel/random/boot_id")) -> str:
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return "unknown-boot"


@dataclass(frozen=True)
class EwmaConfig:
    tau_sec: float = 6.0
    theta_clear: float = 0.10
    theta_warn: float = 0.25
    theta_high: float = 0.50
    burst_gamma: float = 0.15
    tick_interval_sec: float = 1.0

    def validate(self) -> None:
        if self.tau_sec <= 0:
            raise ValueError("tau_sec must be > 0")
        if not (0.0 <= self.theta_clear < self.theta_warn < self.theta_high <= 1.0):
            raise ValueError("Require 0 <= theta_clear < theta_warn < theta_high <= 1")
        if self.burst_gamma < 0:
            raise ValueError("burst_gamma must be >= 0")


@dataclass(frozen=True)
class DefensePolicy:
    auto_protect: bool = True
    lease_ttl_sec: float = 60.0
    calm_window_sec: float = 10.0
    recovery_window_sec: float = 10.0
    request_ttl_sec: float = 2.0
    unsolicited_burst_threshold: int = 3
    unsolicited_burst_window_sec: float = 6.0


@dataclass(frozen=True)
class ArpPacketObservation:
    timestamp: float  # monotonic seconds
    opcode: str  # "REQUEST" | "REPLY"
    sender_ip: str
    sender_mac: str  # arp_hwsrc
    target_ip: str
    eth_src: Optional[str] = None
    eth_dst: Optional[str] = None
    from_local_server: bool = False


@dataclass(frozen=True)
class NudSnapshot:
    timestamp: float  # monotonic seconds
    ip: str
    iface: str
    lladdr: Optional[str]
    states: Tuple[str, ...]
    confirmed_sec: Optional[float] = None
    used_sec: Optional[float] = None

    @property
    def primary_state(self) -> str:
        for priority in ("PERMANENT", "REACHABLE", "PROBE", "DELAY", "STALE", "FAILED", "INCOMPLETE"):
            if priority in self.states:
                return priority
        return self.states[0] if self.states else "NONE"


@dataclass
class DefenseAction:
    kind: str  # "NONE" | "PIN_PERMANENT" | "ROLLBACK_STALE" | "ALERT_ONLY"
    ip: str
    mac: Optional[str] = None
    ownership: Optional[str] = None
    reason: str = ""
    is_alert: bool = False
    is_conflict: bool = False


@dataclass
class LeaseRecord:
    boot_id: str
    pid: int
    iface: str
    ip: str
    mac: str
    ownership: str  # "AGENT_LEASE" | "AGENT_MANUAL"
    mac_verified: bool
    created_at_wall: float
    expires_at_wall: Optional[float]  # None for AGENT_MANUAL

    def to_dict(self) -> Dict[str, Any]:
        return {
            "boot_id": self.boot_id,
            "pid": self.pid,
            "iface": self.iface,
            "ip": self.ip,
            "mac": self.mac,
            "ownership": self.ownership,
            "mac_verified": self.mac_verified,
            "created_at_wall": self.created_at_wall,
            "expires_at_wall": self.expires_at_wall,
        }

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> Optional["LeaseRecord"]:
        try:
            mac = normalize_mac(raw.get("mac"))
            ownership = str(raw.get("ownership", ""))
            if not mac or ownership not in ("AGENT_LEASE", "AGENT_MANUAL"):
                return None
            expires_raw = raw.get("expires_at_wall")
            return cls(
                boot_id=str(raw["boot_id"]),
                pid=int(raw.get("pid", 0)),
                iface=str(raw["iface"]),
                ip=str(raw["ip"]),
                mac=mac,
                ownership=ownership,
                mac_verified=bool(raw.get("mac_verified", False)),
                created_at_wall=float(raw.get("created_at_wall", 0.0)),
                expires_at_wall=None if expires_raw is None else float(expires_raw),
            )
        except (KeyError, TypeError, ValueError):
            return None


class LeaseStore:
    """Atomic persistent lease store for crash recovery and ownership reconciliation."""

    def __init__(
        self,
        path: Optional[Path] = None,
        boot_id_provider: Callable[[], str] = read_boot_id,
    ) -> None:
        self.path = path or self._default_path()
        self._boot_id_provider = boot_id_provider

    @staticmethod
    def _default_path() -> Path:
        preferred = Path("/run/pbl4-lan-defense/leases.json")
        try:
            preferred.parent.mkdir(parents=True, exist_ok=True)
            if os.access(preferred.parent, os.W_OK):
                return preferred
        except OSError:
            pass
        fallback = Path(tempfile.gettempdir()) / f"pbl4-lan-defense-{os.getuid()}" / "leases.json"
        fallback.parent.mkdir(parents=True, exist_ok=True)
        return fallback

    def current_boot_id(self) -> str:
        return self._boot_id_provider()

    def load(self) -> Dict[str, LeaseRecord]:
        if not self.path.exists():
            return {}
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        if not isinstance(raw, dict):
            return {}
        records: Dict[str, LeaseRecord] = {}
        entries = raw.get("leases", {})
        if not isinstance(entries, dict):
            return {}
        for ip, item in entries.items():
            if isinstance(item, dict):
                rec = LeaseRecord.from_dict(item)
                if rec is not None:
                    records[str(ip)] = rec
        return records

    def save(self, records: Dict[str, LeaseRecord]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema_version": "1.0",
            "boot_id": self.current_boot_id(),
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "leases": {ip: rec.to_dict() for ip, rec in records.items()},
        }
        tmp_path = self.path.with_suffix(".json.tmp")
        data = json.dumps(payload, indent=2)
        with tmp_path.open("w", encoding="utf-8") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, self.path)

    def clear(self) -> None:
        try:
            self.path.unlink(missing_ok=True)
        except OSError:
            pass

    def reconcile_on_startup(
        self,
        ip: str,
        iface: str,
        nud: Optional[NudSnapshot],
        now_wall: Optional[float] = None,
    ) -> Tuple[str, Optional[LeaseRecord]]:
        """Inspect persisted lease vs current kernel NUD after restart/crash.

        Returns one of:
        - ("NONE", None): no matching persisted lease for this ip/iface/boot.
        - ("STALE_REBOOT", None): persisted lease belonged to a previous boot (cleared).
        - ("EXPIRED_ROLLBACK", record): same boot, kernel still PERMANENT, lease expired -> rollback to STALE.
        - ("RESUME_ACTIVE", record): same boot, kernel still PERMANENT, lease still valid -> resume ownership.
        - ("KERNEL_CLEARED", record): same boot, kernel already non-PERMANENT -> clean lease record.
        """
        wall = time.time() if now_wall is None else now_wall
        records = self.load()
        rec = records.get(ip)
        if rec is None:
            return "NONE", None
        current_boot = self.current_boot_id()
        if rec.boot_id != current_boot:
            records.pop(ip, None)
            self.save(records)
            return "STALE_REBOOT", None
        if rec.iface != iface:
            return "NONE", None
        kernel_permanent = bool(
            nud and nud.lladdr == rec.mac and "PERMANENT" in nud.states
        )
        if not kernel_permanent:
            records.pop(ip, None)
            self.save(records)
            return "KERNEL_CLEARED", rec
        if rec.ownership == "AGENT_LEASE" and rec.expires_at_wall is not None and wall >= rec.expires_at_wall:
            return "EXPIRED_ROLLBACK", rec
        return "RESUME_ACTIVE", rec


class ContinuousTimeEwma:
    """Normalized Continuous-Time EWMA: alpha(dt) = 1 - exp(-dt / tau), E_k in [0, 1].

    Evaluated over observation windows (t_{k-1}, t_k] driven by periodic ticks so that:
    - Weights always sum to 1 (no double decay; converges accurately to constant input X).
    - Sampling jitter is handled naturally via exact monotonic dt.
    - Idle windows (X_k = 0) smoothly decay E_k toward 0 when an attack stops.
    - A single isolated noisy packet after long silence cannot spike E_k to X_k.
    """

    def __init__(self, config: Optional[EwmaConfig] = None) -> None:
        self.config = config or EwmaConfig()
        self.config.validate()
        self.score: float = 0.0
        self.last_x: float = 0.0
        self.last_alpha: float = 0.0
        self.last_update_ts: Optional[float] = None
        self._window_weights: List[float] = []

    def reset(self, now: Optional[float] = None) -> None:
        self.score = 0.0
        self.last_x = 0.0
        self.last_alpha = 0.0
        self.last_update_ts = now
        self._window_weights.clear()

    def record_event_weight(self, weight: float) -> None:
        clipped = max(0.0, min(1.0, float(weight)))
        if clipped > 0.0:
            self._window_weights.append(clipped)

    def aggregate_window(self) -> float:
        if not self._window_weights:
            return 0.0
        peak = max(self._window_weights)
        count = len(self._window_weights)
        bonus = self.config.burst_gamma * math.log(1.0 + max(0, count - 1))
        return min(1.0, peak + bonus)

    def step(self, now: float, explicit_x: Optional[float] = None) -> float:
        x_k = self.aggregate_window() if explicit_x is None else max(0.0, min(1.0, float(explicit_x)))
        self._window_weights.clear()
        if self.last_update_ts is None:
            dt = self.config.tick_interval_sec
        else:
            dt = max(0.0, now - self.last_update_ts)
        # Bound dt per step so an unexpectedly stalled tick does not treat a single packet as full step.
        effective_dt = min(dt, max(self.config.tick_interval_sec * 2.0, 2.0)) if x_k > 0.0 else dt
        alpha = 1.0 - math.exp(-effective_dt / self.config.tau_sec) if effective_dt > 0.0 else 0.0
        self.score = alpha * x_k + (1.0 - alpha) * self.score
        self.score = max(0.0, min(1.0, self.score))
        self.last_x = x_k
        self.last_alpha = alpha
        self.last_update_ts = now
        return self.score

    def band(self) -> str:
        if self.score >= self.config.theta_high:
            return "HIGH"
        if self.score >= self.config.theta_warn:
            return "ELEVATED"
        return "NORMAL"


class BaseArpDefenseEngine:
    """Common interface shared by V1, V2, and V3 engines for live use and offline benchmarking."""

    version: str = "v1"

    def __init__(
        self,
        monitored_ip: str,
        iface: str,
        monitor_mac: Optional[str] = None,
        policy: Optional[DefensePolicy] = None,
        ewma_config: Optional[EwmaConfig] = None,
        lease_store: Optional[LeaseStore] = None,
    ) -> None:
        self.monitored_ip = monitored_ip
        self.iface = iface
        self.monitor_mac = normalize_mac(monitor_mac)
        if monitor_mac and not self.monitor_mac:
            raise ValueError(f"Invalid monitor MAC: {monitor_mac}")
        self.policy = policy or DefensePolicy()
        self.ewma_config = ewma_config or EwmaConfig()
        self.lease_store = lease_store

        # Core state (preserving lan_defense.py safety invariants)
        self.fsm_state: str = "UNKNOWN"
        self.verified_mac: Optional[str] = None
        self.mac_verified: bool = False
        self.ownership: str = "DYNAMIC"
        self.pinned: bool = False
        self.nud_state: str = "NONE"
        self.nud_lladdr: Optional[str] = None
        self.nud_confirmed_sec: Optional[float] = None
        self.client_risk: str = "NONE"
        self.last_conflict_mac: Optional[str] = None
        self.last_conflict_reason: str = ""
        self.last_conflict_ts: Optional[float] = None
        self.suspicious_since: Optional[float] = None
        self.recovery_since: Optional[float] = None
        self.lease_expires_mono: Optional[float] = None
        self.lease_expires_wall: Optional[float] = None
        self.manual_shield_enabled: bool = False
        self.admin_static_conflict: bool = False

        # Request-reply tracker (per monitored_ip, purely from M1 NIC observations)
        self._pending_requests: deque[Tuple[float, set[str]]] = deque()
        self._unsolicited_timestamps: deque[float] = deque()
        self.updated_at: str = datetime.now(timezone.utc).isoformat()

    def _prune_trackers(self, now: float) -> None:
        req_cutoff = now - self.policy.request_ttl_sec
        while self._pending_requests and self._pending_requests[0][0] < req_cutoff:
            self._pending_requests.popleft()
        unsol_cutoff = now - self.policy.unsolicited_burst_window_sec
        while self._unsolicited_timestamps and self._unsolicited_timestamps[0] < unsol_cutoff:
            self._unsolicited_timestamps.popleft()

    def _classify_arp_packet(self, obs: ArpPacketObservation) -> Tuple[str, float, bool]:
        """Classify an ARP packet into (signal_name, severity_weight, is_hard_conflict)."""
        now = obs.timestamp
        self._prune_trackers(now)
        opcode = obs.opcode.upper()
        sender_mac = normalize_mac(obs.sender_mac)
        eth_src = normalize_mac(obs.eth_src)

        # Outgoing ARP Request from M1 targeting monitored_ip: record pending request for matching
        if opcode == "REQUEST" and obs.from_local_server and obs.target_ip == self.monitored_ip:
            self._pending_requests.append((now, set()))
            return "NORMAL", WEIGHT_NORMAL, False

        # Only evaluate ARP packets claiming sender_ip == monitored_ip
        if obs.sender_ip != self.monitored_ip or not sender_mac:
            return "NORMAL", WEIGHT_NORMAL, False

        # Check Ethernet vs ARP sender MAC consistency
        hdr_mismatch = bool(eth_src and eth_src != sender_mac)

        # Check solicited vs unsolicited + dual-reply race condition on REPLY
        is_solicited = False
        dual_reply_race = False
        if opcode == "REPLY":
            if self._pending_requests:
                is_solicited = True
                _, seen_macs = self._pending_requests[-1]
                seen_macs.add(sender_mac)
                if len(seen_macs) >= 2:
                    dual_reply_race = True
            else:
                self._unsolicited_timestamps.append(now)

        anchor_mac = self.verified_mac or self.monitor_mac

        if dual_reply_race:
            return "DUAL_REPLY_RACE", WEIGHT_DUAL_REPLY_RACE, True

        if anchor_mac and sender_mac != anchor_mac:
            if self.nud_state in ("REACHABLE", "PERMANENT"):
                return "MAC_CONFLICT_REACHABLE", WEIGHT_MAC_CONFLICT_REACHABLE, True
            return "MAC_CONFLICT_NEW", WEIGHT_MAC_CONFLICT_NEW, True

        if hdr_mismatch:
            return "HDR_MISMATCH", WEIGHT_HDR_MISMATCH, False

        if opcode == "REPLY" and not is_solicited:
            return "UNSOLICITED_SAME_MAC", WEIGHT_UNSOLICITED_SAME_MAC, False

        return "NORMAL", WEIGHT_NORMAL, False

    def _persist_lease(self, now_wall: float) -> None:
        if self.lease_store is None:
            return
        records = self.lease_store.load()
        if self.pinned and self.verified_mac and self.ownership in ("AGENT_LEASE", "AGENT_MANUAL"):
            records[self.monitored_ip] = LeaseRecord(
                boot_id=self.lease_store.current_boot_id(),
                pid=os.getpid(),
                iface=self.iface,
                ip=self.monitored_ip,
                mac=self.verified_mac,
                ownership=self.ownership,
                mac_verified=self.mac_verified,
                created_at_wall=now_wall,
                expires_at_wall=self.lease_expires_wall if self.ownership == "AGENT_LEASE" else None,
            )
        else:
            records.pop(self.monitored_ip, None)
        self.lease_store.save(records)

    def _lease_remaining_sec(self, now: float) -> Optional[float]:
        if self.ownership != "AGENT_LEASE" or self.lease_expires_mono is None:
            return None
        return round(max(0.0, self.lease_expires_mono - now), 2)

    def _update_timestamp(self) -> None:
        self.updated_at = datetime.now(timezone.utc).isoformat()

    def reconcile_startup(
        self,
        nud: Optional[NudSnapshot],
        now_mono: Optional[float] = None,
        now_wall: Optional[float] = None,
    ) -> DefenseAction:
        mono = time.monotonic() if now_mono is None else now_mono
        wall = time.time() if now_wall is None else now_wall
        if nud is not None:
            self.nud_state = nud.primary_state
            self.nud_lladdr = normalize_mac(nud.lladdr)
            self.nud_confirmed_sec = nud.confirmed_sec
        if self.lease_store is None:
            return DefenseAction("NONE", self.monitored_ip)
        status, rec = self.lease_store.reconcile_on_startup(self.monitored_ip, self.iface, nud, now_wall=wall)
        if status == "EXPIRED_ROLLBACK" and rec is not None:
            self.verified_mac = rec.mac
            self.mac_verified = rec.mac_verified
            self.ownership = "DYNAMIC"
            self.pinned = False
            self.fsm_state = "RECOVERY"
            self.recovery_since = mono
            self.lease_expires_mono = None
            self.lease_expires_wall = None
            self._persist_lease(wall)
            self._update_timestamp()
            return DefenseAction(
                kind="ROLLBACK_STALE",
                ip=self.monitored_ip,
                mac=rec.mac,
                ownership="DYNAMIC",
                reason="crash_recovery_expired_lease",
            )
        if status == "RESUME_ACTIVE" and rec is not None:
            self.verified_mac = rec.mac
            self.mac_verified = rec.mac_verified
            self.ownership = rec.ownership
            self.pinned = True
            self.fsm_state = "PROTECTED"
            if rec.ownership == "AGENT_LEASE" and rec.expires_at_wall is not None:
                rem = max(0.0, rec.expires_at_wall - wall)
                self.lease_expires_mono = mono + rem
                self.lease_expires_wall = rec.expires_at_wall
            else:
                self.manual_shield_enabled = True
            self._update_timestamp()
        return DefenseAction("NONE", self.monitored_ip)

    def on_manual_shield(self, enabled: bool, now: float, now_wall: Optional[float] = None) -> DefenseAction:
        raise NotImplementedError

    def on_nud_snapshot(self, nud: NudSnapshot, now_wall: Optional[float] = None) -> DefenseAction:
        raise NotImplementedError

    def on_arp_event(self, obs: ArpPacketObservation, now_wall: Optional[float] = None) -> DefenseAction:
        raise NotImplementedError

    def on_tick(self, now: float, now_wall: Optional[float] = None) -> DefenseAction:
        raise NotImplementedError

    def snapshot(self, now: Optional[float] = None) -> Dict[str, Any]:
        mono = time.monotonic() if now is None else now
        return {
            "version": self.version,
            "monitored_ip": self.monitored_ip,
            "iface": self.iface,
            "fsm_state": self.fsm_state,
            "nud_state": self.nud_state,
            "nud_lladdr": self.nud_lladdr,
            "verified_mac": self.verified_mac,
            "monitor_mac": self.monitor_mac,
            "mac_verified": self.mac_verified,
            "ownership": self.ownership,
            "pinned": self.pinned,
            "lease_remaining_sec": self._lease_remaining_sec(mono),
            "anomaly_score": None,
            "anomaly_band": None,
            "last_x_t": None,
            "ewma_params": None,
            "client_risk": self.client_risk,
            "last_conflict_mac": self.last_conflict_mac,
            "last_conflict_reason": self.last_conflict_reason,
            "updated_at": self.updated_at,
        }


class V1StaticEngine(BaseArpDefenseEngine):
    """V1 Baseline: Static ARP Binding & simple MAC != monitor_mac mismatch check."""

    version = "v1"

    def on_manual_shield(self, enabled: bool, now: float, now_wall: Optional[float] = None) -> DefenseAction:
        self.manual_shield_enabled = enabled
        self._update_timestamp()
        if enabled:
            if not self.monitor_mac:
                return DefenseAction("ALERT_ONLY", self.monitored_ip, reason="missing_monitor_mac", is_alert=True)
            if not self.mac_verified:
                if self.nud_lladdr == self.monitor_mac and self.nud_state in (VALID_DYNAMIC_NUD_STATES | {"PERMANENT"}):
                    self.verified_mac = self.monitor_mac
                    self.mac_verified = True
                else:
                    return DefenseAction("ALERT_ONLY", self.monitored_ip, reason="unverified_mac", is_alert=True)
            if self.ownership == "ADMIN_STATIC":
                self.fsm_state = "PROTECTED"
                return DefenseAction("NONE", self.monitored_ip, mac=self.verified_mac, ownership="ADMIN_STATIC")
            self.ownership = "AGENT_MANUAL"
            self.pinned = True
            self.fsm_state = "PROTECTED"
            return DefenseAction(
                "PIN_PERMANENT",
                self.monitored_ip,
                mac=self.verified_mac,
                ownership="AGENT_MANUAL",
                reason="manual_l1_enable",
            )
        if self.pinned:
            self.pinned = False
            self.ownership = "DYNAMIC"
            self.fsm_state = "VERIFIED" if self.mac_verified else "UNKNOWN"
            return DefenseAction(
                "ROLLBACK_STALE",
                self.monitored_ip,
                mac=self.verified_mac,
                ownership="DYNAMIC",
                reason="manual_l1_disable",
            )
        self.fsm_state = "VERIFIED" if self.mac_verified else "UNKNOWN"
        return DefenseAction("NONE", self.monitored_ip)

    def on_nud_snapshot(self, nud: NudSnapshot, now_wall: Optional[float] = None) -> DefenseAction:
        if nud.ip != self.monitored_ip:
            return DefenseAction("NONE", nud.ip)
        self.nud_state = nud.primary_state
        self.nud_lladdr = normalize_mac(nud.lladdr)
        self.nud_confirmed_sec = nud.confirmed_sec
        self._update_timestamp()
        if not self.monitor_mac:
            return DefenseAction("NONE", self.monitored_ip)
        if self.nud_lladdr == self.monitor_mac:
            if "PERMANENT" in nud.states and not self.pinned:
                self.ownership = "ADMIN_STATIC"
                self.verified_mac = self.monitor_mac
                self.mac_verified = True
                self.fsm_state = "PROTECTED"
                self.client_risk = "NONE"
            elif self.nud_state in VALID_DYNAMIC_NUD_STATES:
                self.verified_mac = self.monitor_mac
                self.mac_verified = True
                if not self.pinned:
                    self.fsm_state = "VERIFIED"
                    self.client_risk = "NONE"
            return DefenseAction("NONE", self.monitored_ip)
        if self.nud_lladdr and self.nud_lladdr != self.monitor_mac:
            self.last_conflict_mac = self.nud_lladdr
            self.last_conflict_reason = "nud_mac_mismatch"
            self.fsm_state = "CONFLICT"
            self.client_risk = "POSSIBLE_MITM"
            return DefenseAction(
                "ALERT_ONLY",
                self.monitored_ip,
                mac=self.nud_lladdr,
                reason="nud_mac_mismatch",
                is_alert=True,
                is_conflict=True,
            )
        return DefenseAction("NONE", self.monitored_ip)

    def on_arp_event(self, obs: ArpPacketObservation, now_wall: Optional[float] = None) -> DefenseAction:
        self._update_timestamp()
        if obs.opcode.upper() != "REPLY" or obs.sender_ip != self.monitored_ip:
            return DefenseAction("NONE", self.monitored_ip)
        sender_mac = normalize_mac(obs.sender_mac)
        if self.monitor_mac and sender_mac and sender_mac != self.monitor_mac:
            self.last_conflict_mac = sender_mac
            self.last_conflict_reason = "static_mac_mismatch"
            self.last_conflict_ts = obs.timestamp
            self.client_risk = "POSSIBLE_MITM"
            if not self.pinned and self.ownership != "ADMIN_STATIC":
                self.fsm_state = "CONFLICT"
            return DefenseAction(
                "ALERT_ONLY",
                self.monitored_ip,
                mac=sender_mac,
                reason="static_mac_mismatch",
                is_alert=True,
                is_conflict=True,
            )
        return DefenseAction("NONE", self.monitored_ip)

    def on_tick(self, now: float, now_wall: Optional[float] = None) -> DefenseAction:
        return DefenseAction("NONE", self.monitored_ip)


class V2NudFsmEngine(BaseArpDefenseEngine):
    """V2: NUD-Aware 6-state FSM + Verified Binding + Lease management & crash recovery."""

    version = "v2"

    def _enter_protected(
        self,
        now: float,
        now_wall: float,
        ownership: str,
        reason: str,
        is_conflict: bool = False,
    ) -> DefenseAction:
        if not self.mac_verified or not self.verified_mac or self.admin_static_conflict:
            self.fsm_state = "CONFLICT"
            return DefenseAction(
                "ALERT_ONLY",
                self.monitored_ip,
                mac=self.last_conflict_mac,
                reason="cannot_auto_pin_unverified_or_admin_conflict",
                is_alert=True,
                is_conflict=True,
            )
        if self.ownership == "ADMIN_STATIC":
            self.fsm_state = "PROTECTED"
            self._update_timestamp()
            return DefenseAction(
                "NONE",
                self.monitored_ip,
                mac=self.verified_mac,
                ownership="ADMIN_STATIC",
                reason=reason,
                is_alert=is_conflict,
                is_conflict=is_conflict,
            )
        # Preserve AGENT_MANUAL precedence over AGENT_LEASE
        if self.ownership == "AGENT_MANUAL" and ownership == "AGENT_LEASE":
            self.fsm_state = "PROTECTED"
            self._update_timestamp()
            return DefenseAction(
                "NONE",
                self.monitored_ip,
                mac=self.verified_mac,
                ownership="AGENT_MANUAL",
                reason=reason,
                is_alert=is_conflict,
                is_conflict=is_conflict,
            )
        already_pinned = self.pinned and self.ownership == ownership
        self.ownership = ownership
        self.pinned = True
        self.fsm_state = "PROTECTED"
        self.recovery_since = None
        self.suspicious_since = None
        if ownership == "AGENT_LEASE":
            self.lease_expires_mono = now + self.policy.lease_ttl_sec
            self.lease_expires_wall = now_wall + self.policy.lease_ttl_sec
        else:
            self.lease_expires_mono = None
            self.lease_expires_wall = None
        self._persist_lease(now_wall)
        self._update_timestamp()
        if already_pinned:
            return DefenseAction(
                "NONE",
                self.monitored_ip,
                mac=self.verified_mac,
                ownership=ownership,
                reason=f"{reason}_lease_renewed",
                is_alert=is_conflict,
                is_conflict=is_conflict,
            )
        return DefenseAction(
            "PIN_PERMANENT",
            self.monitored_ip,
            mac=self.verified_mac,
            ownership=ownership,
            reason=reason,
            is_alert=is_conflict,
            is_conflict=is_conflict,
        )

    def _enter_recovery(self, now: float, now_wall: float, reason: str) -> DefenseAction:
        self.fsm_state = "RECOVERY"
        self.recovery_since = now
        self.lease_expires_mono = None
        self.lease_expires_wall = None
        if self.pinned and self.ownership in ("AGENT_LEASE", "AGENT_MANUAL"):
            self.pinned = False
            self.ownership = "DYNAMIC"
            self._persist_lease(now_wall)
            self._update_timestamp()
            return DefenseAction(
                "ROLLBACK_STALE",
                self.monitored_ip,
                mac=self.verified_mac,
                ownership="DYNAMIC",
                reason=reason,
            )
        self._update_timestamp()
        return DefenseAction("NONE", self.monitored_ip, reason=reason)

    def _handle_conflict(
        self,
        now: float,
        now_wall: float,
        conflict_mac: Optional[str],
        reason: str,
    ) -> DefenseAction:
        self.last_conflict_mac = conflict_mac
        self.last_conflict_reason = reason
        self.last_conflict_ts = now
        self.client_risk = "POSSIBLE_MITM"
        if self.fsm_state == "PROTECTED":
            if self.ownership == "AGENT_LEASE":
                self.lease_expires_mono = now + self.policy.lease_ttl_sec
                self.lease_expires_wall = now_wall + self.policy.lease_ttl_sec
                self._persist_lease(now_wall)
            self._update_timestamp()
            return DefenseAction(
                "ALERT_ONLY",
                self.monitored_ip,
                mac=conflict_mac,
                ownership=self.ownership,
                reason=reason,
                is_alert=True,
                is_conflict=True,
            )
        self.fsm_state = "CONFLICT"
        self._update_timestamp()
        if self.mac_verified and not self.admin_static_conflict and (self.policy.auto_protect or self.manual_shield_enabled):
            ownership = "AGENT_MANUAL" if self.manual_shield_enabled else "AGENT_LEASE"
            return self._enter_protected(now, now_wall, ownership, reason, is_conflict=True)
        return DefenseAction(
            "ALERT_ONLY",
            self.monitored_ip,
            mac=conflict_mac,
            reason=reason,
            is_alert=True,
            is_conflict=True,
        )

    def on_manual_shield(self, enabled: bool, now: float, now_wall: Optional[float] = None) -> DefenseAction:
        wall = time.time() if now_wall is None else now_wall
        self.manual_shield_enabled = enabled
        if enabled:
            if not self.mac_verified:
                if self.monitor_mac and self.nud_lladdr == self.monitor_mac and self.nud_state in (VALID_DYNAMIC_NUD_STATES | {"PERMANENT"}):
                    self.verified_mac = self.monitor_mac
                    self.mac_verified = True
                    if self.nud_state == "PERMANENT" and not self.pinned:
                        self.ownership = "ADMIN_STATIC"
                else:
                    return DefenseAction("ALERT_ONLY", self.monitored_ip, reason="unverified_mac", is_alert=True)
            return self._enter_protected(now, wall, "AGENT_MANUAL", "manual_l1_enable")
        if self.fsm_state == "PROTECTED" and self.ownership != "ADMIN_STATIC":
            return self._enter_recovery(now, wall, "manual_l1_disable")
        if self.ownership == "ADMIN_STATIC":
            self.fsm_state = "VERIFIED"
            self._update_timestamp()
        return DefenseAction("NONE", self.monitored_ip)

    def on_nud_snapshot(self, nud: NudSnapshot, now_wall: Optional[float] = None) -> DefenseAction:
        if nud.ip != self.monitored_ip:
            return DefenseAction("NONE", nud.ip)
        wall = time.time() if now_wall is None else now_wall
        self.nud_state = nud.primary_state
        self.nud_lladdr = normalize_mac(nud.lladdr)
        self.nud_confirmed_sec = nud.confirmed_sec
        self.admin_static_conflict = False

        # Never treat FAILED as proof device is offline or wipe verified_mac
        if self.nud_state == "FAILED" or not self.nud_lladdr:
            self._update_timestamp()
            return DefenseAction("NONE", self.monitored_ip)

        anchor_mac = self.verified_mac or self.monitor_mac
        if not anchor_mac:
            self._update_timestamp()
            return DefenseAction("NONE", self.monitored_ip)

        if self.nud_lladdr == anchor_mac:
            if "PERMANENT" in nud.states and not self.pinned:
                self.ownership = "ADMIN_STATIC"
                self.verified_mac = anchor_mac
                self.mac_verified = True
                if self.fsm_state in ("UNKNOWN", "CONFLICT"):
                    self.fsm_state = "VERIFIED"
            elif self.nud_state in VALID_DYNAMIC_NUD_STATES:
                self.verified_mac = anchor_mac
                self.mac_verified = True
                if self.fsm_state == "UNKNOWN":
                    self.fsm_state = "VERIFIED"
                    self.client_risk = "NONE"
            self._update_timestamp()
            return DefenseAction("NONE", self.monitored_ip)

        # Kernel neighbor lladdr differs from trusted anchor
        if "PERMANENT" in nud.states and not self.pinned:
            self.admin_static_conflict = True
        return self._handle_conflict(nud.timestamp, wall, self.nud_lladdr, "kernel_cache_poisoned")

    def on_arp_event(self, obs: ArpPacketObservation, now_wall: Optional[float] = None) -> DefenseAction:
        wall = time.time() if now_wall is None else now_wall
        signal, _weight, is_hard_conflict = self._classify_arp_packet(obs)
        if signal == "NORMAL":
            return DefenseAction("NONE", self.monitored_ip)

        if is_hard_conflict:
            return self._handle_conflict(obs.timestamp, wall, normalize_mac(obs.sender_mac), signal.lower())

        # Non-conflict anomaly (HDR_MISMATCH or unsolicited same-MAC burst)
        is_burst = (
            signal == "UNSOLICITED_SAME_MAC"
            and len(self._unsolicited_timestamps) >= self.policy.unsolicited_burst_threshold
        )
        if signal == "HDR_MISMATCH" or is_burst:
            if self.fsm_state in ("UNKNOWN", "VERIFIED", "RECOVERY"):
                self.fsm_state = "SUSPICIOUS"
                self.suspicious_since = obs.timestamp
                self.client_risk = "ELEVATED"
            elif self.fsm_state == "SUSPICIOUS":
                self.suspicious_since = obs.timestamp
            elif self.fsm_state == "PROTECTED" and self.ownership == "AGENT_LEASE":
                self.lease_expires_mono = obs.timestamp + self.policy.lease_ttl_sec
                self.lease_expires_wall = wall + self.policy.lease_ttl_sec
                self._persist_lease(wall)
            self._update_timestamp()
            return DefenseAction(
                "ALERT_ONLY",
                self.monitored_ip,
                mac=normalize_mac(obs.sender_mac),
                reason=signal.lower(),
                is_alert=(signal == "HDR_MISMATCH" or is_burst),
            )
        return DefenseAction("NONE", self.monitored_ip)

    def _can_exit_protected_or_suspicious(self) -> bool:
        return True

    def on_tick(self, now: float, now_wall: Optional[float] = None) -> DefenseAction:
        wall = time.time() if now_wall is None else now_wall
        self._prune_trackers(now)

        if self.fsm_state == "PROTECTED":
            if (
                self.ownership == "AGENT_LEASE"
                and self.lease_expires_mono is not None
                and now >= self.lease_expires_mono
                and self._can_exit_protected_or_suspicious()
            ):
                return self._enter_recovery(now, wall, "lease_expired")
            return DefenseAction("NONE", self.monitored_ip)

        if self.fsm_state == "RECOVERY":
            if (
                self.recovery_since is not None
                and (now - self.recovery_since) >= self.policy.recovery_window_sec
                and self._can_exit_protected_or_suspicious()
            ):
                if self.mac_verified and (not self.nud_lladdr or self.nud_lladdr == self.verified_mac):
                    self.fsm_state = "VERIFIED"
                    self.recovery_since = None
                    self.client_risk = "NONE"
                    self._update_timestamp()
            return DefenseAction("NONE", self.monitored_ip)

        if self.fsm_state == "SUSPICIOUS":
            if (
                self.suspicious_since is not None
                and (now - self.suspicious_since) >= self.policy.calm_window_sec
                and self._can_exit_protected_or_suspicious()
            ):
                self.fsm_state = "VERIFIED" if self.mac_verified else "UNKNOWN"
                self.suspicious_since = None
                self.client_risk = "NONE"
                self._update_timestamp()
            return DefenseAction("NONE", self.monitored_ip)

        return DefenseAction("NONE", self.monitored_ip)


class V3AdaptiveEwmaEngine(V2NudFsmEngine):
    """V3 (Proposed): NUD-Aware FSM + Verified Binding + Lease + Normalized Continuous-Time EWMA."""

    version = "v3"

    def __init__(
        self,
        monitored_ip: str,
        iface: str,
        monitor_mac: Optional[str] = None,
        policy: Optional[DefensePolicy] = None,
        ewma_config: Optional[EwmaConfig] = None,
        lease_store: Optional[LeaseStore] = None,
    ) -> None:
        super().__init__(
            monitored_ip=monitored_ip,
            iface=iface,
            monitor_mac=monitor_mac,
            policy=policy,
            ewma_config=ewma_config,
            lease_store=lease_store,
        )
        self.ewma = ContinuousTimeEwma(self.ewma_config)

    def _can_exit_protected_or_suspicious(self) -> bool:
        return self.ewma.score < self.ewma_config.theta_clear

    def on_nud_snapshot(self, nud: NudSnapshot, now_wall: Optional[float] = None) -> DefenseAction:
        action = super().on_nud_snapshot(nud, now_wall=now_wall)
        if action.is_conflict:
            self.ewma.record_event_weight(WEIGHT_KERNEL_CACHE_POISONED)
        return action

    def on_arp_event(self, obs: ArpPacketObservation, now_wall: Optional[float] = None) -> DefenseAction:
        wall = time.time() if now_wall is None else now_wall
        signal, weight, is_hard_conflict = self._classify_arp_packet(obs)
        if weight > 0.0:
            self.ewma.record_event_weight(weight)

        # Req 5: Direct conflict against verified_mac bypasses EWMA delay immediately via hard policy
        if is_hard_conflict:
            return self._handle_conflict(obs.timestamp, wall, normalize_mac(obs.sender_mac), signal.lower())

        # Non-conflict packets (e.g. single unsolicited GARP or header mismatch) are smoothed by CT-EWMA on tick
        # rather than firing prematurely on an isolated packet (reduces FPR vs V2).
        if signal == "HDR_MISMATCH":
            if self.fsm_state in ("UNKNOWN", "VERIFIED", "RECOVERY"):
                self.fsm_state = "SUSPICIOUS"
                self.suspicious_since = obs.timestamp
                self.client_risk = "ELEVATED"
                self._update_timestamp()
                return DefenseAction(
                    "ALERT_ONLY",
                    self.monitored_ip,
                    mac=normalize_mac(obs.sender_mac),
                    reason="hdr_mismatch",
                    is_alert=True,
                )
        return DefenseAction("NONE", self.monitored_ip)

    def on_tick(self, now: float, now_wall: Optional[float] = None) -> DefenseAction:
        wall = time.time() if now_wall is None else now_wall
        score = self.ewma.step(now)

        # Evaluate EWMA trend thresholds (never verifies a new MAC!)
        if score >= self.ewma_config.theta_high:
            self.client_risk = "POSSIBLE_MITM"
            if self.fsm_state == "PROTECTED" and self.ownership == "AGENT_LEASE":
                self.lease_expires_mono = now + self.policy.lease_ttl_sec
                self.lease_expires_wall = wall + self.policy.lease_ttl_sec
                self._persist_lease(wall)
            elif self.fsm_state in ("UNKNOWN", "VERIFIED", "SUSPICIOUS", "RECOVERY"):
                self.fsm_state = "SUSPICIOUS"
                self.suspicious_since = now
                self._update_timestamp()
                return DefenseAction(
                    "ALERT_ONLY",
                    self.monitored_ip,
                    reason="ewma_high_anomaly",
                    is_alert=True,
                )
        elif score >= self.ewma_config.theta_warn:
            if self.client_risk == "NONE":
                self.client_risk = "ELEVATED"
            if self.fsm_state in ("UNKNOWN", "VERIFIED", "RECOVERY"):
                self.fsm_state = "SUSPICIOUS"
                self.suspicious_since = now
                self._update_timestamp()
                return DefenseAction(
                    "ALERT_ONLY",
                    self.monitored_ip,
                    reason="ewma_elevated_anomaly",
                    is_alert=True,
                )
            if self.fsm_state == "SUSPICIOUS":
                self.suspicious_since = now
            elif self.fsm_state == "PROTECTED" and self.ownership == "AGENT_LEASE":
                self.lease_expires_mono = now + self.policy.lease_ttl_sec
                self.lease_expires_wall = wall + self.policy.lease_ttl_sec
                self._persist_lease(wall)

        return super().on_tick(now, now_wall=wall)

    def snapshot(self, now: Optional[float] = None) -> Dict[str, Any]:
        data = super().snapshot(now=now)
        data.update(
            {
                "anomaly_score": round(self.ewma.score, 4),
                "anomaly_band": self.ewma.band(),
                "last_x_t": round(self.ewma.last_x, 4),
                "ewma_params": {
                    "tau_sec": self.ewma_config.tau_sec,
                    "theta_clear": self.ewma_config.theta_clear,
                    "theta_warn": self.ewma_config.theta_warn,
                    "theta_high": self.ewma_config.theta_high,
                },
            }
        )
        return data


def create_engine(
    mode: str,
    monitored_ip: str,
    iface: str,
    monitor_mac: Optional[str] = None,
    policy: Optional[DefensePolicy] = None,
    ewma_config: Optional[EwmaConfig] = None,
    lease_store: Optional[LeaseStore] = None,
) -> BaseArpDefenseEngine:
    key = mode.strip().lower()
    if key == "v1":
        return V1StaticEngine(monitored_ip, iface, monitor_mac, policy, ewma_config, lease_store)
    if key == "v2":
        return V2NudFsmEngine(monitored_ip, iface, monitor_mac, policy, ewma_config, lease_store)
    if key == "v3":
        return V3AdaptiveEwmaEngine(monitored_ip, iface, monitor_mac, policy, ewma_config, lease_store)
    raise ValueError(f"Unsupported ARP defense mode: {mode}")
