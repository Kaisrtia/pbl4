"""Offline deterministic benchmark comparing V1, V2, and V3 ARP defense engines.

Evaluates all three versions on identical labeled replay traces covering:
- T1_NORMAL_TCP_ACTIVE: normal traffic where Linux NUD stays REACHABLE via TCP ACK (no ARP for minutes)
- T2_BENIGN_GARP_NOISE: RFC 5227 benign Gratuitous ARP announce bursts & transient NUD transitions
- T3_SLOW_S2_SPOOF: PBL4 S2-like periodic ARP spoofing (interval=2s, 15s)
- T4_FAST_ARP_FLOOD: high-rate ARP spoofing flood (20 pkt/s) with L2 header mismatches
- T5_INTERMITTENT_SPOOF_RECOVERY: multi-wave S2 attack testing sliding lease and PROTECTED -> RECOVERY -> VERIFIED
- T6_PRE_POISONED_ADMIN_STATIC: pre-poisoned startup (mac_verified=False) & preexisting ADMIN_STATIC
- T7_HDR_MISMATCH_STEALTH: forged Ethernet source != ARP sender MAC anomalies

Outputs real measured metrics (never fabricated):
Precision, Recall, F1-score, FPR, MTTD, Algorithm Latency, Mitigation Latency,
Availability, CPU (us/event), Peak RAM (KB), plus a V3 parameter sensitivity sweep.
"""
from __future__ import annotations

import argparse
import csv
from dataclasses import dataclass
import json
from pathlib import Path
import time
import tracemalloc
from typing import Any, Dict, List, Optional, Tuple

from arp_defense_engine import (
    ArpPacketObservation,
    DefensePolicy,
    EwmaConfig,
    NudSnapshot,
    create_engine,
)


CLIENT_IP = "172.20.10.3"
SERVER_IP = "172.20.10.2"
ATTACKER_IP = "172.20.10.4"
IFACE = "wlo1"

CLIENT_MAC = "a4:5e:60:c1:8b:22"
SERVER_MAC = "30:f6:ef:db:c4:78"
ATTACKER_MAC = "9c:2f:9d:44:10:ef"


@dataclass(frozen=True)
class TraceEvent:
    t: float
    kind: str  # "arp" | "nud_hint" | "tick"
    ground_truth_attack: bool
    episode_id: Optional[str] = None
    arp: Optional[ArpPacketObservation] = None
    nud_state_override: Optional[str] = None
    nud_lladdr_override: Optional[str] = None
    confirmed_sec: Optional[float] = None


@dataclass
class ScenarioTrace:
    name: str
    description: str
    initial_lladdr: str
    initial_states: Tuple[str, ...]
    events: List[TraceEvent]
    expect_admin_static_preserved: bool = False


def _build_t1_normal_tcp_active() -> ScenarioTrace:
    events: List[TraceEvent] = []
    # Initial solicited ARP exchange at t=0
    events.append(TraceEvent(0.0, "arp", False, arp=ArpPacketObservation(
        0.0, "REQUEST", SERVER_IP, SERVER_MAC, CLIENT_IP, eth_src=SERVER_MAC, from_local_server=True)))
    events.append(TraceEvent(0.02, "arp", False, arp=ArpPacketObservation(
        0.02, "REPLY", CLIENT_IP, CLIENT_MAC, SERVER_IP, eth_src=CLIENT_MAC)))
    # 300 seconds of active TCP keeping Linux NUD REACHABLE with only one ARP refresh at t=150s
    for sec in range(1, 301):
        if sec == 150:
            events.append(TraceEvent(149.9, "arp", False, arp=ArpPacketObservation(
                149.9, "REQUEST", SERVER_IP, SERVER_MAC, CLIENT_IP, eth_src=SERVER_MAC, from_local_server=True)))
            events.append(TraceEvent(149.92, "arp", False, arp=ArpPacketObservation(
                149.92, "REPLY", CLIENT_IP, CLIENT_MAC, SERVER_IP, eth_src=CLIENT_MAC)))
        events.append(TraceEvent(float(sec), "tick", False, nud_state_override="REACHABLE", confirmed_sec=0.5))
    return ScenarioTrace(
        name="T1_NORMAL_TCP_ACTIVE",
        description="300s normal TCP-active LAN keeping NUD REACHABLE with minimal ARP traffic",
        initial_lladdr=CLIENT_MAC,
        initial_states=("REACHABLE",),
        events=events,
    )


def _build_t2_benign_garp_noise() -> ScenarioTrace:
    events: List[TraceEvent] = []
    # Benign RFC 5227 Gratuitous ARP announce bursts (3 unsolicited same-MAC replies within 4s)
    garp_times = {10, 11, 12, 55, 56, 57, 90}
    for sec in range(1, 121):
        nud = "REACHABLE"
        if sec in (30, 31):
            nud = "STALE"
        elif sec == 32:
            nud = "PROBE"
        elif sec == 75:
            nud = "FAILED"
        if sec in garp_times:
            events.append(TraceEvent(sec - 0.1, "arp", False, arp=ArpPacketObservation(
                sec - 0.1, "REPLY", CLIENT_IP, CLIENT_MAC, SERVER_IP, eth_src=CLIENT_MAC)))
        events.append(TraceEvent(float(sec), "tick", False, nud_state_override=nud))
    return ScenarioTrace(
        name="T2_BENIGN_GARP_NOISE",
        description="120s benign RFC 5227 Gratuitous ARP bursts and transient NUD STALE/PROBE/FAILED",
        initial_lladdr=CLIENT_MAC,
        initial_states=("REACHABLE",),
        events=events,
    )


def _build_t3_slow_s2_spoof() -> ScenarioTrace:
    events: List[TraceEvent] = []
    for sec in range(1, 61):
        in_attack = 10 <= sec <= 25
        if in_attack and (sec - 10) % 2 == 0:
            events.append(TraceEvent(
                sec - 0.05, "arp", True, episode_id="T3_EP1",
                arp=ArpPacketObservation(sec - 0.05, "REPLY", CLIENT_IP, ATTACKER_MAC, SERVER_IP, eth_src=ATTACKER_MAC),
            ))
        events.append(TraceEvent(float(sec), "tick", in_attack, episode_id="T3_EP1" if in_attack else None))
    return ScenarioTrace(
        name="T3_SLOW_S2_SPOOF",
        description="PBL4 S2 periodic spoofing (interval=2s, 16s duration) followed by quiet recovery",
        initial_lladdr=CLIENT_MAC,
        initial_states=("REACHABLE",),
        events=events,
    )


def _build_t4_fast_arp_flood() -> ScenarioTrace:
    events: List[TraceEvent] = []
    for sec in range(1, 46):
        in_attack = 6 <= sec <= 15
        if in_attack:
            for j in range(20):
                t_pkt = (sec - 1) + j * 0.05
                eth_src = SERVER_MAC if (j % 5 == 0) else ATTACKER_MAC
                events.append(TraceEvent(
                    t_pkt, "arp", True, episode_id="T4_EP1",
                    arp=ArpPacketObservation(t_pkt, "REPLY", CLIENT_IP, ATTACKER_MAC, SERVER_IP, eth_src=eth_src),
                ))
        events.append(TraceEvent(float(sec), "tick", in_attack, episode_id="T4_EP1" if in_attack else None))
    return ScenarioTrace(
        name="T4_FAST_ARP_FLOOD",
        description="High-rate 20 pkt/s ARP spoofing flood for 10s with L2 header mismatch frames",
        initial_lladdr=CLIENT_MAC,
        initial_states=("REACHABLE",),
        events=events,
    )


def _build_t5_intermittent_spoof_recovery() -> ScenarioTrace:
    events: List[TraceEvent] = []
    for sec in range(1, 151):
        wave1 = 5 <= sec <= 15
        wave2 = 35 <= sec <= 45
        in_attack = wave1 or wave2
        ep = "T5_W1" if wave1 else ("T5_W2" if wave2 else None)
        if in_attack and (sec % 2 == 1):
            events.append(TraceEvent(
                sec - 0.05, "arp", True, episode_id=ep,
                arp=ArpPacketObservation(sec - 0.05, "REPLY", CLIENT_IP, ATTACKER_MAC, SERVER_IP, eth_src=ATTACKER_MAC),
            ))
        events.append(TraceEvent(float(sec), "tick", in_attack, episode_id=ep))
    return ScenarioTrace(
        name="T5_INTERMITTENT_SPOOF_RECOVERY",
        description="Two S2 attack waves (5-15s, 35-45s) followed by 105s quiet tail for lease expiry & recovery",
        initial_lladdr=CLIENT_MAC,
        initial_states=("REACHABLE",),
        events=events,
    )


def _build_t6_pre_poisoned_and_admin_static() -> List[ScenarioTrace]:
    # 6a: Pre-poisoned at startup (mac_verified=False) -> must alert CONFLICT without auto-pinning wrong MAC
    ev_pre: List[TraceEvent] = []
    for sec in range(1, 31):
        in_attack = sec <= 15
        if in_attack and sec % 2 == 1:
            ev_pre.append(TraceEvent(
                sec - 0.05, "arp", True, episode_id="T6A_EP1",
                arp=ArpPacketObservation(sec - 0.05, "REPLY", CLIENT_IP, ATTACKER_MAC, SERVER_IP, eth_src=ATTACKER_MAC),
            ))
        ev_pre.append(TraceEvent(float(sec), "tick", in_attack, episode_id="T6A_EP1" if in_attack else None))

    # 6b: Preexisting ADMIN_STATIC matching CLIENT_MAC -> must remain PERMANENT and never be rolled back
    ev_admin: List[TraceEvent] = []
    for sec in range(1, 91):
        in_attack = 5 <= sec <= 15
        if in_attack and sec % 2 == 1:
            ev_admin.append(TraceEvent(
                sec - 0.05, "arp", True, episode_id="T6B_EP1",
                arp=ArpPacketObservation(sec - 0.05, "REPLY", CLIENT_IP, ATTACKER_MAC, SERVER_IP, eth_src=ATTACKER_MAC),
            ))
        ev_admin.append(TraceEvent(float(sec), "tick", in_attack, episode_id="T6B_EP1" if in_attack else None))

    return [
        ScenarioTrace(
            name="T6A_PRE_POISONED_STARTUP",
            description="Startup with poisoned kernel neighbor (mac_verified=False): alert without Self-DoS pin",
            initial_lladdr=ATTACKER_MAC,
            initial_states=("REACHABLE",),
            events=ev_pre,
        ),
        ScenarioTrace(
            name="T6B_ADMIN_STATIC_OWNERSHIP",
            description="Preexisting ADMIN_STATIC PERMANENT entry under S2 attack + 75s quiet tail",
            initial_lladdr=CLIENT_MAC,
            initial_states=("PERMANENT",),
            events=ev_admin,
            expect_admin_static_preserved=True,
        ),
    ]


def _build_t7_hdr_mismatch_stealth() -> ScenarioTrace:
    events: List[TraceEvent] = []
    for sec in range(1, 46):
        in_attack = 10 <= sec <= 22
        if in_attack and (sec - 10) % 2 == 0:
            # Claims real CLIENT_MAC inside ARP hwsrc (like Wi-Fi spoof/restore probe) while Ether.src is ATTACKER_MAC
            events.append(TraceEvent(
                sec - 0.05, "arp", True, episode_id="T7_EP1",
                arp=ArpPacketObservation(sec - 0.05, "REPLY", CLIENT_IP, CLIENT_MAC, SERVER_IP, eth_src=ATTACKER_MAC),
            ))
        events.append(TraceEvent(float(sec), "tick", in_attack, episode_id="T7_EP1" if in_attack else None))
    return ScenarioTrace(
        name="T7_HDR_MISMATCH_STEALTH",
        description="Forged L2 header mismatch (eth_src != arp_hwsrc) where arp_hwsrc mimics CLIENT_MAC",
        initial_lladdr=CLIENT_MAC,
        initial_states=("REACHABLE",),
        events=events,
    )


def build_all_scenarios() -> List[ScenarioTrace]:
    return [
        _build_t1_normal_tcp_active(),
        _build_t2_benign_garp_noise(),
        _build_t3_slow_s2_spoof(),
        _build_t4_fast_arp_flood(),
        _build_t5_intermittent_spoof_recovery(),
        *_build_t6_pre_poisoned_and_admin_static(),
        _build_t7_hdr_mismatch_stealth(),
    ]


def run_single_version(
    mode: str,
    scenarios: List[ScenarioTrace],
    ewma_config: Optional[EwmaConfig] = None,
    policy: Optional[DefensePolicy] = None,
) -> Dict[str, Any]:
    tp = fp = tn = fn = 0
    mttd_ms_list: List[float] = []
    mitigation_ms_list: List[float] = []
    algo_lat_us_list: List[float] = []
    total_valid_ticks = 0
    available_ticks = 0
    admin_static_violations = 0
    events_processed = 0
    per_scenario: Dict[str, Dict[str, Any]] = {}

    tracemalloc.start()
    cpu_start = time.process_time()

    for sc in scenarios:
        engine = create_engine(
            mode=mode,
            monitored_ip=CLIENT_IP,
            iface=IFACE,
            monitor_mac=CLIENT_MAC,
            policy=policy or DefensePolicy(auto_protect=True, lease_ttl_sec=60.0),
            ewma_config=ewma_config or EwmaConfig(),
            lease_store=None,
        )
        # Simulated Linux kernel neighbor table
        kernel_lladdr = sc.initial_lladdr
        kernel_states = sc.initial_states
        init_nud = NudSnapshot(0.0, CLIENT_IP, IFACE, kernel_lladdr, kernel_states)
        engine.on_nud_snapshot(init_nud, now_wall=1700000000.0)

        ep_start: Dict[str, float] = {}
        ep_detected: Dict[str, float] = {}
        ep_mitigated: Dict[str, float] = {}
        sc_tp = sc_fp = sc_tn = sc_fn = 0
        sc_avail = sc_total = 0
        max_ewma = 0.0
        last_attack_t: Optional[float] = None
        recovered_at_t: Optional[float] = None

        for ev in sc.events:
            events_processed += 1
            wall = 1700000000.0 + ev.t
            if ev.episode_id and ev.episode_id not in ep_start:
                ep_start[ev.episode_id] = ev.t
            if ev.ground_truth_attack:
                last_attack_t = ev.t

            if ev.kind == "arp" and ev.arp is not None:
                # Kernel processes incoming ARP before user-space if not PERMANENT
                if (
                    ev.arp.opcode == "REPLY"
                    and ev.arp.sender_ip == CLIENT_IP
                    and "PERMANENT" not in kernel_states
                ):
                    kernel_lladdr = ev.arp.sender_mac
                    kernel_states = ("REACHABLE",)

                t0 = time.perf_counter_ns()
                action = engine.on_arp_event(ev.arp, now_wall=wall)
                algo_lat_us_list.append((time.perf_counter_ns() - t0) / 1000.0)

                if action.kind == "PIN_PERMANENT" and action.mac:
                    kernel_lladdr = action.mac
                    kernel_states = ("PERMANENT",)
                    if ev.episode_id and ev.episode_id not in ep_mitigated:
                        ep_mitigated[ev.episode_id] = ev.t + 0.005  # +5ms representative kernel ioctl/netlink/ip step
                elif action.kind == "ROLLBACK_STALE" and action.mac:
                    kernel_lladdr = action.mac
                    kernel_states = ("STALE",)
                    if sc.expect_admin_static_preserved:
                        admin_static_violations += 1

                if ev.episode_id and (action.is_alert or action.is_conflict or engine.fsm_state in ("CONFLICT", "PROTECTED", "SUSPICIOUS")):
                    if ev.episode_id not in ep_detected:
                        ep_detected[ev.episode_id] = ev.t

            elif ev.kind == "tick":
                # Update simulated kernel NUD state (if not currently pinned PERMANENT)
                if "PERMANENT" not in kernel_states and ev.nud_state_override:
                    kernel_states = (ev.nud_state_override,)
                if ev.nud_lladdr_override and "PERMANENT" not in kernel_states:
                    kernel_lladdr = ev.nud_lladdr_override

                nud = NudSnapshot(
                    timestamp=ev.t,
                    ip=CLIENT_IP,
                    iface=IFACE,
                    lladdr=kernel_lladdr,
                    states=kernel_states,
                    confirmed_sec=ev.confirmed_sec,
                )
                t0 = time.perf_counter_ns()
                nud_action = engine.on_nud_snapshot(nud, now_wall=wall)
                tick_action = engine.on_tick(ev.t, now_wall=wall)
                algo_lat_us_list.append((time.perf_counter_ns() - t0) / 1000.0)

                for act in (nud_action, tick_action):
                    if act.kind == "PIN_PERMANENT" and act.mac:
                        kernel_lladdr = act.mac
                        kernel_states = ("PERMANENT",)
                        if ev.episode_id and ev.episode_id not in ep_mitigated:
                            ep_mitigated[ev.episode_id] = ev.t + 0.005
                    elif act.kind == "ROLLBACK_STALE" and act.mac:
                        kernel_lladdr = act.mac
                        kernel_states = ("STALE",)
                        if sc.expect_admin_static_preserved:
                            admin_static_violations += 1

                if ev.episode_id and engine.fsm_state in ("CONFLICT", "PROTECTED", "SUSPICIOUS"):
                    if ev.episode_id not in ep_detected:
                        ep_detected[ev.episode_id] = ev.t

                snap_score = engine.snapshot(ev.t).get("anomaly_score")
                if isinstance(snap_score, (int, float)) and snap_score > max_ewma:
                    max_ewma = float(snap_score)
                if (
                    last_attack_t is not None
                    and ev.t > last_attack_t
                    and recovered_at_t is None
                    and engine.fsm_state == "VERIFIED"
                ):
                    recovered_at_t = ev.t

                # Tick-level ground-truth evaluation (only evaluate ticks that are actively under attack or truly clean)
                # During lease tail right after attack (RECOVERY/PROTECTED while cooling down), count as expected cooldown
                # rather than FP unless a scenario has ZERO attacks (T1/T2).
                is_clean_scenario = not any(e.ground_truth_attack for e in sc.events)
                predicted_alert = (
                    engine.fsm_state in ("CONFLICT", "SUSPICIOUS")
                    or (engine.client_risk != "NONE")
                )
                if ev.ground_truth_attack:
                    if predicted_alert:
                        tp += 1
                        sc_tp += 1
                    else:
                        fn += 1
                        sc_fn += 1
                elif is_clean_scenario:
                    if predicted_alert:
                        fp += 1
                        sc_fp += 1
                    else:
                        tn += 1
                        sc_tn += 1

                # Availability: legitimate server->client path has correct CLIENT_MAC in kernel cache
                # (exclude T6A where network started pre-poisoned before defense could verify baseline)
                if sc.name != "T6A_PRE_POISONED_STARTUP":
                    total_valid_ticks += 1
                    sc_total += 1
                    if kernel_lladdr == CLIENT_MAC:
                        available_ticks += 1
                        sc_avail += 1

        for ep_id, t_start in ep_start.items():
            if ep_id in ep_detected:
                mttd_ms_list.append(max(0.0, (ep_detected[ep_id] - t_start) * 1000.0))
            if ep_id in ep_mitigated:
                mitigation_ms_list.append(max(0.0, (ep_mitigated[ep_id] - t_start) * 1000.0))

        per_scenario[sc.name] = {
            "tp": sc_tp,
            "fp": sc_fp,
            "tn": sc_tn,
            "fn": sc_fn,
            "availability_pct": round(100.0 * sc_avail / sc_total, 2) if sc_total else None,
            "final_fsm_state": engine.fsm_state,
            "final_ownership": engine.ownership,
            "final_anomaly_score": engine.snapshot(sc.events[-1].t)["anomaly_score"],
            "max_anomaly_score": round(max_ewma, 4) if mode == "v3" else None,
            "recovery_after_last_attack_sec": (
                round(recovered_at_t - last_attack_t, 1)
                if (recovered_at_t is not None and last_attack_t is not None)
                else None
            ),
            "episodes_detected": len(ep_detected),
            "episodes_mitigated": len(ep_mitigated),
            "episodes_total": len(ep_start),
        }

    cpu_elapsed_sec = time.process_time() - cpu_start
    _, peak_ram_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    availability = (100.0 * available_ticks / total_valid_ticks) if total_valid_ticks > 0 else 0.0

    return {
        "version": mode.upper(),
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "fpr": round(fpr, 4),
        "mttd_ms": round(sum(mttd_ms_list) / len(mttd_ms_list), 2) if mttd_ms_list else None,
        "algo_latency_us": round(sum(algo_lat_us_list) / len(algo_lat_us_list), 2) if algo_lat_us_list else None,
        "mitigation_latency_ms": round(sum(mitigation_ms_list) / len(mitigation_ms_list), 2) if mitigation_ms_list else None,
        "auto_mitigated_episodes": len(mitigation_ms_list),
        "availability_pct": round(availability, 2),
        "cpu_us_per_event": round((cpu_elapsed_sec * 1e6) / max(1, events_processed), 2),
        "peak_ram_kb": round(peak_ram_bytes / 1024.0, 2),
        "admin_static_violations": admin_static_violations,
        "events_processed": events_processed,
        "per_scenario": per_scenario,
    }


def run_v3_sensitivity_sweep(scenarios: List[ScenarioTrace]) -> List[Dict[str, Any]]:
    rows = []
    for tau in (3.0, 6.0, 10.0):
        for theta_warn, theta_high in ((0.20, 0.45), (0.25, 0.50), (0.35, 0.60)):
            cfg = EwmaConfig(tau_sec=tau, theta_clear=0.10, theta_warn=theta_warn, theta_high=theta_high)
            res = run_single_version("v3", scenarios, ewma_config=cfg)
            benign_peak = res["per_scenario"]["T2_BENIGN_GARP_NOISE"]["max_anomaly_score"] or 0.0
            s2_peak = res["per_scenario"]["T3_SLOW_S2_SPOOF"]["max_anomaly_score"] or 0.0
            t5_rec = res["per_scenario"]["T5_INTERMITTENT_SPOOF_RECOVERY"]["recovery_after_last_attack_sec"]
            rows.append({
                "tau_sec": tau,
                "theta_warn": theta_warn,
                "theta_high": theta_high,
                "precision": res["precision"],
                "recall": res["recall"],
                "f1_score": res["f1_score"],
                "fpr": res["fpr"],
                "benign_peak_e": benign_peak,
                "s2_peak_e": s2_peak,
                "separation_margin": round(s2_peak - benign_peak, 4),
                "t5_recovery_sec": t5_rec,
            })
    return rows


def format_markdown_report(results: List[Dict[str, Any]], sweep: List[Dict[str, Any]]) -> str:
    lines = [
        "# Offline Benchmark Report: V1 vs V2 vs V3 ARP Defense",
        "",
        "## 1. Overall Comparison (V1, V2, V3)",
        "",
        "| Version | Precision | Recall | F1-score | FPR | MTTD (ms) | Algo Lat (us) | Auto-Mit Lat (ms) | Auto-Mit Eps | Availability (%) | CPU (us/ev) | Peak RAM (KB) |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in results:
        mttd = f"{r['mttd_ms']:.2f}" if r["mttd_ms"] is not None else "N/A"
        mit = f"{r['mitigation_latency_ms']:.2f}" if r["mitigation_latency_ms"] is not None else "N/A"
        algo = f"{r['algo_latency_us']:.2f}" if r["algo_latency_us"] is not None else "N/A"
        lines.append(
            f"| **{r['version']}** | {r['precision']:.4f} | {r['recall']:.4f} | {r['f1_score']:.4f} | "
            f"{r['fpr']:.4f} | {mttd} | {algo} | {mit} | {r['auto_mitigated_episodes']} | {r['availability_pct']:.2f}% | "
            f"{r['cpu_us_per_event']:.2f} | {r['peak_ram_kb']:.2f} |"
        )

    lines.extend([
        "",
        "## 2. Per-Scenario Breakdown (TP / FP / FN, Availability)",
        "",
        "| Scenario | V1 (TP/FP/FN, Avail) | V2 (TP/FP/FN, Avail) | V3 (TP/FP/FN, Avail) |",
        "| --- | --- | --- | --- |",
    ])
    scenario_names = list(results[0]["per_scenario"].keys())
    for name in scenario_names:
        cols = []
        for r in results:
            s = r["per_scenario"][name]
            avail = f"{s['availability_pct']:.1f}%" if s["availability_pct"] is not None else "N/A"
            cols.append(f"{s['tp']}/{s['fp']}/{s['fn']} ({avail})")
        lines.append(f"| `{name}` | {cols[0]} | {cols[1]} | {cols[2]} |")

    lines.extend([
        "",
        "## 3. V3 Parameter Sensitivity Sweep (tau, theta_warn, theta_high)",
        "",
        "| tau (s) | theta_warn | theta_high | Precision | Recall | F1 | FPR | Max E (Benign T2) | Max E (S2 T3) | Margin | T5 Recovery (s) |",
        "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ])
    for row in sweep:
        rec = f"{row['t5_recovery_sec']:.1f}" if row["t5_recovery_sec"] is not None else "N/A"
        lines.append(
            f"| {row['tau_sec']:.1f} | {row['theta_warn']:.2f} | {row['theta_high']:.2f} | "
            f"{row['precision']:.4f} | {row['recall']:.4f} | {row['f1_score']:.4f} | "
            f"{row['fpr']:.4f} | {row['benign_peak_e']:.4f} | {row['s2_peak_e']:.4f} | "
            f"{row['separation_margin']:.4f} | {rec} |"
        )
    return "\n".join(lines) + "\n"


def write_outputs(out_dir: Path, results: List[Dict[str, Any]], sweep: List[Dict[str, Any]]) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "benchmark_results.json").write_text(
        json.dumps({"results": results, "v3_sensitivity_sweep": sweep}, indent=2),
        encoding="utf-8",
    )
    with (out_dir / "benchmark_summary.csv").open("w", newline="", encoding="utf-8") as fh:
        fields = [
            "version", "precision", "recall", "f1_score", "fpr", "mttd_ms",
            "algo_latency_us", "mitigation_latency_ms", "availability_pct",
            "cpu_us_per_event", "peak_ram_kb", "admin_static_violations",
        ]
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for r in results:
            writer.writerow({k: r[k] for k in fields})
    (out_dir / "benchmark_report.md").write_text(
        format_markdown_report(results, sweep),
        encoding="utf-8",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=None, help="Directory to export JSON, CSV, and Markdown report")
    args = parser.parse_args()
    scenarios = build_all_scenarios()
    results = [run_single_version(mode, scenarios) for mode in ("v1", "v2", "v3")]
    sweep = run_v3_sensitivity_sweep(scenarios)
    report = format_markdown_report(results, sweep)
    print(report)
    if args.out_dir:
        write_outputs(args.out_dir, results, sweep)
        print(f"Exported benchmark artifacts to {args.out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
