"""Unit tests for NUD-Aware Adaptive ARP Defense Engine (V1, V2, V3), CT-EWMA, FSM, and LeaseStore."""
from pathlib import Path
import math
import tempfile
import unittest

from arp_defense_engine import (
    ArpPacketObservation,
    ContinuousTimeEwma,
    DefensePolicy,
    EwmaConfig,
    LeaseRecord,
    LeaseStore,
    NudSnapshot,
    create_engine,
)

CLIENT_IP = "172.20.10.3"
SERVER_IP = "172.20.10.2"
CLIENT_MAC = "a4:5e:60:c1:8b:22"
SERVER_MAC = "30:f6:ef:db:c4:78"
ATTACKER_MAC = "9c:2f:9d:44:10:ef"


class ContinuousTimeEwmaTests(unittest.TestCase):
    def test_weights_normalized_and_converges_to_constant_input(self):
        ewma = ContinuousTimeEwma(EwmaConfig(tau_sec=6.0))
        for sec in range(1, 120):
            ewma.step(float(sec), explicit_x=0.8)
        self.assertAlmostEqual(ewma.score, 0.8, places=3)

    def test_single_transient_packet_after_silence_does_not_spike_to_threshold(self):
        cfg = EwmaConfig(tau_sec=6.0, theta_warn=0.25)
        ewma = ContinuousTimeEwma(cfg)
        ewma.step(0.0, explicit_x=0.0)
        # Long silence (300s) then one benign GARP weight=0.15
        ewma.record_event_weight(0.15)
        score = ewma.step(300.0)
        self.assertLess(score, cfg.theta_warn)

    def test_idle_ticks_decay_exponentially_after_attack_stops(self):
        ewma = ContinuousTimeEwma(EwmaConfig(tau_sec=6.0))
        ewma.score = 0.8
        ewma.last_update_ts = 0.0
        after_2tau = ewma.step(12.0, explicit_x=0.0)
        self.assertAlmostEqual(after_2tau, 0.8 * math.exp(-2.0), places=4)


class FsmAndSafetyInvariantTests(unittest.TestCase):
    def test_full_six_state_lifecycle_v3(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = LeaseStore(Path(tmp) / "leases.json", boot_id_provider=lambda: "boot-1")
            engine = create_engine(
                "v3",
                CLIENT_IP,
                "wlo1",
                CLIENT_MAC,
                policy=DefensePolicy(auto_protect=True, lease_ttl_sec=10.0, calm_window_sec=5.0, recovery_window_sec=5.0),
                ewma_config=EwmaConfig(tau_sec=4.0, theta_clear=0.10, theta_warn=0.25, theta_high=0.50),
                lease_store=store,
            )
            self.assertEqual(engine.fsm_state, "UNKNOWN")

            # UNKNOWN -> VERIFIED on valid dynamic NUD matching monitor_mac
            engine.on_nud_snapshot(NudSnapshot(1.0, CLIENT_IP, "wlo1", CLIENT_MAC, ("REACHABLE",)), now_wall=1001.0)
            self.assertEqual(engine.fsm_state, "VERIFIED")
            self.assertTrue(engine.mac_verified)

            # VERIFIED -> SUSPICIOUS on header mismatch (non-MAC-change anomaly)
            engine.on_arp_event(
                ArpPacketObservation(2.0, "REPLY", CLIENT_IP, CLIENT_MAC, SERVER_IP, eth_src=ATTACKER_MAC),
                now_wall=1002.0,
            )
            self.assertEqual(engine.fsm_state, "SUSPICIOUS")
            self.assertEqual(engine.client_risk, "ELEVATED")

            # Direct hard conflict immediately triggers CONFLICT -> PROTECTED (Req 5)
            action = engine.on_arp_event(
                ArpPacketObservation(3.0, "REPLY", CLIENT_IP, ATTACKER_MAC, SERVER_IP, eth_src=ATTACKER_MAC),
                now_wall=1003.0,
            )
            self.assertEqual(action.kind, "PIN_PERMANENT")
            self.assertEqual(action.mac, CLIENT_MAC)
            self.assertEqual(engine.fsm_state, "PROTECTED")
            self.assertEqual(engine.ownership, "AGENT_LEASE")
            self.assertEqual(engine.client_risk, "POSSIBLE_MITM")
            self.assertTrue((Path(tmp) / "leases.json").exists())

            # Step EWMA during attack, then let attack stop and lease expire -> RECOVERY -> VERIFIED
            engine.on_tick(4.0, now_wall=1004.0)
            self.assertGreater(engine.ewma.score, 0.0)

            rollback_seen = False
            for sec in range(5, 45):
                engine.on_nud_snapshot(
                    NudSnapshot(float(sec), CLIENT_IP, "wlo1", CLIENT_MAC, ("PERMANENT",) if engine.pinned else ("STALE",)),
                    now_wall=1000.0 + sec,
                )
                act = engine.on_tick(float(sec), now_wall=1000.0 + sec)
                if act.kind == "ROLLBACK_STALE":
                    rollback_seen = True
                    self.assertEqual(engine.fsm_state, "RECOVERY")
            self.assertTrue(rollback_seen)
            self.assertEqual(engine.fsm_state, "VERIFIED")
            self.assertEqual(engine.client_risk, "NONE")
            self.assertFalse(engine.pinned)

    def test_ewma_never_verifies_new_mac_and_failed_nud_does_not_wipe_verified(self):
        engine = create_engine("v3", CLIENT_IP, "wlo1", CLIENT_MAC)
        engine.on_nud_snapshot(NudSnapshot(1.0, CLIENT_IP, "wlo1", CLIENT_MAC, ("REACHABLE",)), now_wall=1001.0)
        self.assertTrue(engine.mac_verified)

        # Transient FAILED NUD must NOT clear verified_mac (Req 2)
        engine.on_nud_snapshot(NudSnapshot(10.0, CLIENT_IP, "wlo1", None, ("FAILED",)), now_wall=1010.0)
        self.assertEqual(engine.verified_mac, CLIENT_MAC)
        self.assertTrue(engine.mac_verified)

        # Even if attacker spams ARP, verified_mac never changes to ATTACKER_MAC (Req 5)
        for sec in range(11, 25):
            engine.on_arp_event(
                ArpPacketObservation(float(sec), "REPLY", CLIENT_IP, ATTACKER_MAC, SERVER_IP, eth_src=ATTACKER_MAC),
                now_wall=1000.0 + sec,
            )
            engine.on_tick(float(sec), now_wall=1000.0 + sec)
        self.assertEqual(engine.verified_mac, CLIENT_MAC)

    def test_pre_poisoned_startup_stays_conflict_without_auto_pin(self):
        engine = create_engine("v3", CLIENT_IP, "wlo1", CLIENT_MAC)
        action = engine.on_nud_snapshot(
            NudSnapshot(1.0, CLIENT_IP, "wlo1", ATTACKER_MAC, ("REACHABLE",)),
            now_wall=1001.0,
        )
        self.assertEqual(engine.fsm_state, "CONFLICT")
        self.assertFalse(engine.mac_verified)
        self.assertFalse(engine.pinned)
        self.assertEqual(action.kind, "ALERT_ONLY")

    def test_crash_recovery_reconciles_expired_and_active_leases(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = LeaseStore(Path(tmp) / "leases.json", boot_id_provider=lambda: "boot-42")
            store.save({
                CLIENT_IP: LeaseRecord(
                    boot_id="boot-42",
                    pid=9999,
                    iface="wlo1",
                    ip=CLIENT_IP,
                    mac=CLIENT_MAC,
                    ownership="AGENT_LEASE",
                    mac_verified=True,
                    created_at_wall=1000.0,
                    expires_at_wall=1060.0,
                )
            })
            # Case 1: Restart AFTER lease expired while kernel still has PERMANENT -> EXPIRED_ROLLBACK
            engine1 = create_engine("v3", CLIENT_IP, "wlo1", CLIENT_MAC, lease_store=store)
            act1 = engine1.reconcile_startup(
                NudSnapshot(10.0, CLIENT_IP, "wlo1", CLIENT_MAC, ("PERMANENT",)),
                now_mono=10.0,
                now_wall=1200.0,
            )
            self.assertEqual(act1.kind, "ROLLBACK_STALE")
            self.assertEqual(engine1.fsm_state, "RECOVERY")
            self.assertFalse(engine1.pinned)

            # Case 2: Restart BEFORE lease expires -> RESUME_ACTIVE
            store.save({
                CLIENT_IP: LeaseRecord(
                    boot_id="boot-42",
                    pid=9999,
                    iface="wlo1",
                    ip=CLIENT_IP,
                    mac=CLIENT_MAC,
                    ownership="AGENT_LEASE",
                    mac_verified=True,
                    created_at_wall=1000.0,
                    expires_at_wall=1060.0,
                )
            })
            engine2 = create_engine("v3", CLIENT_IP, "wlo1", CLIENT_MAC, lease_store=store)
            act2 = engine2.reconcile_startup(
                NudSnapshot(10.0, CLIENT_IP, "wlo1", CLIENT_MAC, ("PERMANENT",)),
                now_mono=10.0,
                now_wall=1030.0,
            )
            self.assertEqual(act2.kind, "NONE")
            self.assertEqual(engine2.fsm_state, "PROTECTED")
            self.assertTrue(engine2.pinned)
            self.assertEqual(engine2.ownership, "AGENT_LEASE")


if __name__ == "__main__":
    unittest.main()
