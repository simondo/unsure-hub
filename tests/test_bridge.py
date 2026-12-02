import collections
import http.client
import json
import os
import socket
import sys
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "bridge"))
import sureflap_bridge as sb  # noqa: E402


# Deterministic 27-byte session keystream for unit tests
TEST_KEY = {i: (0x37 + i * 13) & 0xFF for i in range(4, 27)}
TEST_HDR = "a1b2"


def encrypt_frame(hdr_hex: str, plain: bytes, key: dict) -> bytes:
    """Build a raw encrypted SureFlap frame from plaintext bytes[4:]."""
    assert len(plain) >= 12 and plain[0] == 0x01
    out = bytearray(plain)
    out[2:4] = bytes.fromhex(hdr_hex)
    for i in range(4, len(plain)):
        out[i] = plain[i] ^ key[i]
    return bytes(out)


def stat_line(raw: bytes) -> str:
    return f"HUB rssi=-65 len={len(raw)} data {raw.hex()}"


def make_12b_reg36(mode_code: int) -> bytes:
    """Build a plaintext 12B reg 36 (lock mode) frame satisfying XOR(plain[4..11]) == 0x2c."""
    # bytes: 0..3 header, 4=len-2(10), 5=0x84, 6..7=reg(36), 8=0x00, 9=rlen(1), 10=val, 11=checksum
    b = bytearray([0x01, 0x00, 0x00, 0x00, 10, 0x84, 0x00, 36, 0x00, 1, mode_code, 0x00])
    xr = 0
    for v in b[4:11]:
        xr ^= v
    b[11] = xr ^ 0x2C
    return bytes(b)


def make_24b_movement(hour: int, minute: int, dir_byte: int) -> bytes:
    """Build a plaintext 24B movement trigger frame (reg 1024, rlen 13)."""
    b = bytearray(24)
    b[0] = 0x01
    b[4] = 22
    b[5] = 0x84
    b[6], b[7] = 0x04, 0x00  # reg 1024
    b[8] = 0x00
    b[9] = 13
    b[11] = hour
    b[12] = minute
    b[13] = dir_byte
    return bytes(b)


def make_14b_pet(slot: int, dir_byte: int = 0x61) -> bytes:
    """Build a plaintext 14B named pet follow-up frame (reg 528 + 3*(slot-1), rlen 3)."""
    reg = 528 + 3 * (slot - 1)
    b = bytearray(14)
    b[0] = 0x01
    b[4] = 12
    b[5] = 0x84
    b[6], b[7] = (reg >> 8) & 0xFF, reg & 0xFF
    b[9] = 3
    b[12] = dir_byte
    return bytes(b)


def make_14b_battery(adc: int, hr: int, mn_raw: int) -> bytes:
    """Build a plaintext 14B reg 33 battery + clock frame (rlen 3)."""
    b = bytearray(14)
    b[0] = 0x01
    b[4] = 12
    b[5] = 0x84
    b[6], b[7] = 0x00, 33
    b[9] = 3
    b[10] = adc
    b[11] = hr
    b[12] = mn_raw
    return bytes(b)


def make_16b_battery_with_lock(adc: int, hr: int, mn_raw: int, lock_code: int) -> bytes:
    """Build a plaintext 16B reg 33 battery + clock + lock frame (rlen 5)."""
    b = bytearray(16)
    b[0] = 0x01
    b[4] = 14
    b[5] = 0x84
    b[6], b[7] = 0x00, 33
    b[9] = 5
    b[10] = adc
    b[11] = hr
    b[12] = mn_raw
    b[13] = lock_code
    return bytes(b)


def make_17b_curfew(state_code: int, fh: int, fm: int, th: int, tm: int) -> bytes:
    """Build a plaintext 17B reg 519 curfew schedule frame (rlen 6)."""
    b = bytearray(17)
    b[0] = 0x01
    b[4] = 15
    b[5] = 0x84
    b[6], b[7] = (519 >> 8) & 0xFF, 519 & 0xFF
    b[9] = 6
    b[10] = state_code
    b[11], b[12], b[13], b[14] = fh, fm, th, tm
    return bytes(b)


def make_27b_curfew_telemetry(val: int) -> bytes:
    """Build a plaintext 27B reg 634 hourly curfew telemetry frame (rlen 16)."""
    b = bytearray(27)
    b[0] = 0x01
    b[4] = 25
    b[5] = 0x84
    b[6], b[7] = (634 >> 8) & 0xFF, 634 & 0xFF
    b[9] = 16
    b[10] = val
    return bytes(b)


def make_20b_unknown_exit(hr: int, mn: int) -> bytes:
    """Build a plaintext 20B reg 621 unknown pet exit frame (rlen 9)."""
    b = bytearray(20)
    b[0] = 0x01
    b[4] = 18
    b[5] = 0x84
    b[6], b[7] = (621 >> 8) & 0xFF, 621 & 0xFF
    b[9] = 9
    b[10], b[11] = hr, mn
    return bytes(b)


class BridgeTestBase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.state_file = os.path.join(self.tmpdir.name, "state.json")

    def tearDown(self):
        self.tmpdir.cleanup()

    def make_bridge(self, *, preload_key=True, toggle_on_in=False, pets=None, extra_cfg=None):
        cfg = {
            "esp32_ip": "192.0.2.10",
            "esp32_ctrl_port": 17755,
            "state_file": self.state_file,
            "pets": pets if pets is not None else {"1": "Luna", "2": "Milo"},
            "toggle_on_in": toggle_on_in,
            "curfew_fallback": {"lock_time": "18:30", "unlock_time": "06:00"},
        }
        if extra_cfg:
            cfg.update(extra_cfg)
        bridge = sb.SureFlapBridge(cfg)
        self.addCleanup(bridge.udp_tx.close)
        bridge.sent_udp = []
        bridge.send_esp = lambda cmd: bridge.sent_udp.append(cmd)
        bridge.ha_post = MagicMock(return_value=b"{}")
        bridge.ha_get = MagicMock(return_value=None)
        if preload_key:
            bridge.sessions[TEST_HDR] = dict(TEST_KEY)
            bridge.key_verified[TEST_HDR] = True
            bridge.active_hdr = TEST_HDR
        return bridge


def decode_txraw(bridge, cmd: str):
    """Decrypt a `txraw <hex> 3` register write back to (reg, val, op) and check its checksum."""
    assert cmd.startswith("txraw "), cmd
    raw = bytes.fromhex(cmd.split()[1])
    k = bridge.sessions[bridge.active_hdr]
    assert len(raw) == 12 and raw[0] == 0x01 and raw[1] == 0x00
    assert raw[2:4].hex() == bridge.active_hdr
    x = 0
    for v in raw[4:12]:
        x ^= v
    assert x == bridge.chk12[bridge.active_hdr], "frame checksum must match the session chk12"
    plain = {i: raw[i] ^ k[i] for i in range(4, 11)}
    assert plain[4] == 10 and plain[9] == 1
    return (plain[6] << 8) | plain[7], plain[10], plain[5]


class TestSettingsWatchdog(BridgeTestBase):
    """Battery changes reset the flap's clock and curfew; the bridge must notice and put them back."""

    ACK = "HUB rssi=-65 txcmd-ack 02360c00"

    def make(self, **cfg):
        extra = {"enforce_curfew": True}
        extra.update(cfg)
        bridge = self.make_bridge(extra_cfg=extra)
        # chk12 consistent with TEST_KEY: XOR(plain[4..11]) == 0x2c for the flap's 12-byte frames
        c = 0x2C
        for i in (4, 5, 6, 7, 8, 9, 10, 11):
            c ^= TEST_KEY[i]
        bridge.chk12[TEST_HDR] = c
        return bridge

    def drain(self, bridge, t0=1_000_000.0):
        """Run the write pump, acking each write as the flap would. Returns [(reg, val)]."""
        writes, t = [], t0
        for _ in range(40):
            before = len(bridge.sent_udp)
            bridge.pump_writes(t)
            if len(bridge.sent_udp) > before:
                reg, val, op = decode_txraw(bridge, bridge.sent_udp[-1])
                self.assertEqual(op, 0x02)
                writes.append((reg, val))
                bridge.handle_stat_line(self.ACK)
            t += 2.0
            if not bridge.write_queue and not bridge.write_in_flight:
                break
        return writes

    def battery(self, bridge, adc, hr, mn):
        raw = encrypt_frame(TEST_HDR, make_14b_battery(adc, hr, mn), TEST_KEY)
        bridge.handle_stat_line(stat_line(raw))

    def curfew(self, bridge, st, fh, fm, th, tm):
        raw = encrypt_frame(TEST_HDR, make_17b_curfew(st, fh, fm, th, tm), TEST_KEY)
        bridge.handle_stat_line(stat_line(raw))

    def test_offset_wraps_midnight(self):
        self.assertEqual(sb.SureFlapBridge._offset_min("23:00", "20:08"), 172)
        self.assertEqual(sb.SureFlapBridge._offset_min("00:02", "23:58"), 4)
        self.assertEqual(sb.SureFlapBridge._offset_min("23:58", "00:02"), -4)

    def test_battery_change_resyncs_clock_and_curfew(self):
        bridge = self.make()
        with patch("time.strftime", return_value="08:30:00"):
            self.battery(bridge, 110, 8, 30)     # old batteries, clock right
            self.assertEqual(bridge.write_queue, collections.deque())
            self.battery(bridge, 174, 12, 1)     # new batteries: +64 adc, clock reset to 12:01
        with patch("time.localtime", return_value=time.struct_time((2026, 11, 30, 8, 31, 0, 0, 334, 0))):
            writes = self.drain(bridge)
        self.assertEqual(writes, [(34, 8), (35, 31), (520, 18), (521, 30), (522, 6), (523, 0), (519, 2)])

    def test_drifted_clock_is_fixed_and_confirmed(self):
        bridge = self.make(enforce_curfew=False)
        with patch("time.strftime", return_value="20:08:29"):
            self.battery(bridge, 174, 23, 0)     # flap 3 h fast
        self.assertEqual(bridge.state["clock_offset_min"], 172)
        with patch("time.localtime", return_value=time.struct_time((2026, 12, 2, 20, 9, 0, 2, 336, 0))):
            self.assertEqual(self.drain(bridge), [(34, 20), (35, 9)])
        self.assertEqual(bridge.repair["clock"]["attempts"], 1)
        with patch("time.strftime", return_value="21:00:10"):
            self.battery(bridge, 174, 21, 0)     # next hourly report agrees
        self.assertEqual(bridge.repair["clock"]["attempts"], 0)
        with patch("time.strftime", return_value="22:03:00"):
            self.battery(bridge, 174, 22, 0)     # 3 min out: within tolerance, nothing sent
        self.assertFalse(bridge.write_queue)

    def test_wrong_curfew_is_reprogrammed_only_when_enforced(self):
        bridge = self.make(enforce_curfew=False)
        self.curfew(bridge, 2, 12, 1, 12, 0)
        self.assertFalse(bridge.write_queue)

        bridge = self.make()
        self.curfew(bridge, 2, 12, 1, 12, 0)
        self.assertEqual(self.drain(bridge), [(520, 18), (521, 30), (522, 6), (523, 0), (519, 2)])
        self.curfew(bridge, 2, 18, 30, 6, 0)     # flap reports the schedule back
        self.assertEqual(bridge.repair["curfew"]["attempts"], 0)
        self.assertEqual(bridge.settings_problems, {})

    def test_gives_up_after_max_attempts_and_alerts_once(self):
        bridge = self.make(repair_retry_sec=0)
        for i in range(3):
            self.curfew(bridge, 2, 12, 1 + i, 12, 0)  # distinct frames (identical ones are deduped for 5 s)
            self.drain(bridge)
        self.assertEqual(bridge.repair["curfew"]["attempts"], 3)
        bridge.sent_udp.clear()
        bridge.ha_post.reset_mock()
        self.curfew(bridge, 2, 12, 9, 12, 0)
        self.curfew(bridge, 2, 12, 8, 12, 0)
        self.assertFalse(bridge.write_queue)
        self.assertIn("curfew", bridge.settings_problems)
        notes = [c for c in bridge.ha_post.call_args_list if c.args[0].endswith("persistent_notification/create")]
        self.assertEqual(len(notes), 1)
        # Manual resync button clears the limit; a good report dismisses the alert
        bridge.resync_settings("button", force=True)
        self.assertTrue(bridge.write_queue)
        self.drain(bridge)
        self.curfew(bridge, 2, 18, 30, 6, 0)
        self.assertEqual(bridge.settings_problems, {})
        self.assertTrue(any(c.args[0].endswith("persistent_notification/dismiss") for c in bridge.ha_post.call_args_list))

    def test_retry_spacing(self):
        bridge = self.make()
        self.curfew(bridge, 2, 12, 1, 12, 0)
        self.drain(bridge)
        self.curfew(bridge, 2, 12, 2, 12, 0)     # still wrong, but within the retry window
        self.assertFalse(bridge.write_queue)
        self.assertEqual(bridge.repair["curfew"]["attempts"], 1)

    def test_unacked_write_is_resent_then_dropped(self):
        bridge = self.make()
        bridge._queue_curfew_program()
        bridge.pump_writes(0.0)
        bridge.pump_writes(10.0)                 # still waiting
        self.assertEqual(len(bridge.sent_udp), 1)
        bridge.pump_writes(31.0)
        bridge.pump_writes(62.0)
        self.assertEqual(len(bridge.sent_udp), 3)
        self.assertEqual(len(set(bridge.sent_udp)), 1)
        bridge.pump_writes(93.0)                 # 3 tries: dropped, next write goes out
        bridge.pump_writes(94.0)
        self.assertEqual(decode_txraw(bridge, bridge.sent_udp[-1])[:2], (521, 30))

    def test_no_writes_until_key_verified(self):
        bridge = self.make()
        bridge.key_verified[TEST_HDR] = False
        self.curfew(bridge, 2, 12, 1, 12, 0)
        self.assertFalse(bridge.write_queue)
        self.assertEqual(bridge.repair["curfew"]["attempts"], 0)

    def test_writes_wait_for_pending_lock_command(self):
        bridge = self.make()
        bridge._set_lock_from_ha("Curfew")
        bridge._queue_curfew_program()
        bridge.pump_writes(0.0)
        self.assertEqual(bridge.sent_udp, ["setlock 4"])

    def test_daily_clock_sync_once_per_day(self):
        bridge = self.make()
        day1_early = time.mktime((2026, 12, 3, 3, 0, 0, 0, 0, -1))
        day1_late = time.mktime((2026, 12, 3, 3, 35, 0, 0, 0, -1))
        bridge.check_daily_clock_sync(day1_early)
        self.assertFalse(bridge.write_queue)
        bridge.check_daily_clock_sync(day1_late)
        bridge.check_daily_clock_sync(day1_late + 600)
        self.assertEqual([c for c, _ in bridge.write_queue], ["@clock_hour", "@clock_min"])

    def test_clock_write_avoids_hour_rollover(self):
        bridge = self.make()
        bridge._queue_clock_sync()
        with patch("time.localtime", return_value=time.struct_time((2026, 12, 2, 20, 59, 30, 2, 336, 0))):
            bridge.pump_writes(0.0)
        self.assertEqual(bridge.sent_udp, [])

    def test_discovery_adds_settings_entities_and_resync_button(self):
        bridge = self.make()
        published = []
        bridge.mqtt_client = MagicMock()
        bridge.mqtt_client.publish.side_effect = lambda topic, data, qos=1, retain=True: published.append(topic)
        bridge._publish_mqtt_discovery()
        for t in ("homeassistant/binary_sensor/sureflap_settings_problem/config",
                  "homeassistant/sensor/sureflap_clock_offset/config",
                  "homeassistant/button/sureflap_resync/config"):
            self.assertIn(t, published)


class TestKeystreamAutoLearning(BridgeTestBase):
    def test_learns_full_keystream_and_pushes_setkey_after_parity_verification(self):
        bridge = self.make_bridge(preload_key=False)

        # 1) 24B movement trigger at 14:25 (even hour) teaches k[4..9], k[11], k[12]
        raw24 = encrypt_frame(TEST_HDR, make_24b_movement(14, 25, 0x61), TEST_KEY)
        with patch("sureflap_bridge.time.strftime", return_value="14:25:00"):
            bridge.handle_stat_line(stat_line(raw24))

        learned = bridge.sessions[TEST_HDR]
        for idx in (4, 5, 6, 7, 8, 9, 11, 12):
            self.assertEqual(learned[idx], TEST_KEY[idx], f"mismatch at k[{idx}]")
        self.assertNotIn(10, learned)
        self.assertEqual(bridge.sent_udp, [])

        # 2) 12B reg 36 frame teaches chk12 and solves k[10], but setkey is HELD until
        #    k[11] is verified across both an even and an odd hour.
        raw12 = encrypt_frame(TEST_HDR, make_12b_reg36(1), TEST_KEY)
        with patch("sureflap_bridge.time.strftime", return_value="14:25:10"):
            bridge.handle_stat_line(stat_line(raw12))

        self.assertEqual(bridge.sessions[TEST_HDR][10], TEST_KEY[10])
        self.assertEqual(bridge.state["lock_mode"], "Keep In")
        self.assertFalse(bridge.key_verified.get(TEST_HDR))
        self.assertEqual(bridge.sent_udp, [])

        # 3) Hourly reg 33 battery+clock frame in an odd hour (15:10) verifies k[11] -> pushes setkey
        raw33 = encrypt_frame(TEST_HDR, make_14b_battery(160, 15, 10), TEST_KEY)
        with patch("sureflap_bridge.time.strftime", return_value="15:10:00"):
            bridge.handle_stat_line(stat_line(raw33))

        self.assertTrue(bridge.key_verified.get(TEST_HDR))
        expected_khex = bytes(TEST_KEY[i] for i in range(4, 12)).hex()
        expected_chk12 = 0
        for v in raw12[4:]:
            expected_chk12 ^= v
        self.assertEqual(bridge.sent_udp, [f"setkey {TEST_HDR} {expected_khex} {expected_chk12:02x}"])

        # Verify state persisted to disk
        with open(self.state_file) as f:
            saved = json.load(f)
        self.assertEqual(saved["active_hdr"], TEST_HDR)
        self.assertEqual(saved["sessions"][TEST_HDR]["10"], TEST_KEY[10])
        self.assertTrue(saved["key_verified"][TEST_HDR])

    def test_skips_clock_learning_near_top_of_hour(self):
        bridge = self.make_bridge(preload_key=False)
        for t_str, hr, mn in (("14:01:00", 14, 1), ("14:58:30", 14, 58)):
            raw24 = encrypt_frame(TEST_HDR, make_24b_movement(hr, mn, 0x61), TEST_KEY)
            with patch("sureflap_bridge.time.strftime", return_value=t_str):
                bridge.handle_stat_line(stat_line(raw24))
        self.assertNotIn(11, bridge.sessions[TEST_HDR])
        self.assertNotIn(12, bridge.sessions[TEST_HDR])

    def test_one_hour_timezone_mismatch_is_caught_and_refuses_setkey(self):
        bridge = self.make_bridge(preload_key=False)
        # Flap clock is 14:25 while host (wrong TZ) thinks it is 15:25
        raw24_a = encrypt_frame(TEST_HDR, make_24b_movement(14, 25, 0x61), TEST_KEY)
        with patch("sureflap_bridge.time.strftime", return_value="15:25:00"):
            bridge.handle_stat_line(stat_line(raw24_a))
        raw12 = encrypt_frame(TEST_HDR, make_12b_reg36(1), TEST_KEY)
        with patch("sureflap_bridge.time.strftime", return_value="15:25:10"):
            bridge.handle_stat_line(stat_line(raw12))

        # One hour later: flap is 15:10, host is 16:10 -> XOR diff changes (1 vs 31),
        # so mismatch is detected and setkey is NEVER sent.
        raw33_b = encrypt_frame(TEST_HDR, make_14b_battery(160, 15, 10), TEST_KEY)
        with patch("sureflap_bridge.time.strftime", return_value="16:10:00"):
            bridge.handle_stat_line(stat_line(raw33_b))

        self.assertFalse(bridge.key_verified.get(TEST_HDR))
        self.assertEqual(bridge.sent_udp, [])

    def test_relearns_clock_key_bytes_when_previously_corrupt(self):
        bridge = self.make_bridge(preload_key=True)
        bridge.key_verified[TEST_HDR] = False
        raw12 = encrypt_frame(TEST_HDR, make_12b_reg36(0), TEST_KEY)
        chk12 = 0
        for v in raw12[4:]:
            chk12 ^= v
        bridge.chk12[TEST_HDR] = chk12
        # Corrupt k[11] and k[12] so 14:25 decodes wrong
        bridge.sessions[TEST_HDR][11] = TEST_KEY[11] ^ 0x40
        bridge.sessions[TEST_HDR][12] = TEST_KEY[12] ^ 0x40
        bridge.sessions[TEST_HDR][10] = 0x00

        raw24 = encrypt_frame(TEST_HDR, make_24b_movement(14, 25, 0x61), TEST_KEY)
        with patch("sureflap_bridge.time.strftime", return_value="14:25:00"):
            bridge.handle_stat_line(stat_line(raw24))

        self.assertEqual(bridge.sessions[TEST_HDR][11], TEST_KEY[11])
        self.assertEqual(bridge.sessions[TEST_HDR][12], TEST_KEY[12])
        self.assertEqual(bridge.sessions[TEST_HDR][10], TEST_KEY[10])
        self.assertFalse(bridge.key_verified.get(TEST_HDR))

    def test_resyncs_verified_key_after_esp_reboot_and_blocks_unverified_writes(self):
        bridge = self.make_bridge(preload_key=False)
        # Unverified / no session: lock command must be refused without sending UDP
        bridge._set_lock_from_ha("Keep In")
        self.assertIn("waiting for key verification", bridge.cmd_status)
        self.assertEqual(bridge.sent_udp, [])

        # Once verified, ESP32 reboot ("boot-reset-reason" or "key ... valid=0") re-pushes setkey
        bridge.sessions[TEST_HDR] = dict(TEST_KEY)
        bridge.chk12[TEST_HDR] = 0x64
        bridge.key_verified[TEST_HDR] = True
        bridge.active_hdr = TEST_HDR

        bridge.handle_stat_line("HUB boot-reset-reason 03")
        bridge.handle_stat_line("HUB key hdr=a1b2 k4..11=0000000000000000 chk12=00 valid=0 pend=0")
        expected_khex = bytes(TEST_KEY[i] for i in range(4, 12)).hex()
        self.assertEqual(
            bridge.sent_udp,
            [
                f"setkey {TEST_HDR} {expected_khex} 64",
                f"setkey {TEST_HDR} {expected_khex} 64",
            ],
        )


class TestProtocolDecoding(BridgeTestBase):
    def test_reg36_lock_mode_and_5s_dedup(self):
        bridge = self.make_bridge()
        raw = encrypt_frame(TEST_HDR, make_12b_reg36(0), TEST_KEY)

        with patch("sureflap_bridge.time.time", return_value=1000.0):
            bridge.handle_stat_line(stat_line(raw))
        self.assertEqual(bridge.state["lock_mode"], "Unlocked")
        first_calls = bridge.ha_post.call_count

        # Duplicate within 5s must be ignored
        with patch("sureflap_bridge.time.time", return_value=1003.0):
            bridge.handle_stat_line(stat_line(raw))
        self.assertEqual(bridge.ha_post.call_count, first_calls)

        # Same body after >5s is accepted again
        with patch("sureflap_bridge.time.time", return_value=1006.0):
            bridge.handle_stat_line(stat_line(raw))
        self.assertGreater(bridge.ha_post.call_count, first_calls)

    def test_seen_dedup_prunes_stale_entries(self):
        bridge = self.make_bridge()
        # Seed 70 stale entries at t=0
        for i in range(70):
            bridge.seen_dedup[bytes([i])] = 0.0
        raw = encrypt_frame(TEST_HDR, make_12b_reg36(0), TEST_KEY)
        with patch("sureflap_bridge.time.time", return_value=200.0):
            bridge.handle_stat_line(stat_line(raw))
        self.assertEqual(len(bridge.seen_dedup), 1)

    def test_reg33_battery_and_clock_high_bit_masking(self):
        bridge = self.make_bridge()
        # adc=160 -> 2.1075 + 160*0.0225 = 5.71V, pct = round((5.71-4.4)/1.6*100) = 82%
        # minute byte has high bit set (0x80 | 45 = 0xAD) -> must mask to 45
        raw = encrypt_frame(TEST_HDR, make_14b_battery(160, 19, 0x80 | 45), TEST_KEY)
        bridge.handle_stat_line(stat_line(raw))

        batt = bridge.state["battery"]
        self.assertEqual(batt["volts"], 5.71)
        self.assertEqual(batt["pct"], 82)
        self.assertEqual(batt["adc"], 160)
        self.assertEqual(batt["clock"], "19:45")

    def test_reg33_16b_updates_lock_mode_too(self):
        bridge = self.make_bridge()
        raw = encrypt_frame(TEST_HDR, make_16b_battery_with_lock(140, 8, 5, 3), TEST_KEY)
        bridge.handle_stat_line(stat_line(raw))

        self.assertEqual(bridge.state["lock_mode"], "Locked")
        self.assertEqual(bridge.state["battery"]["clock"], "08:05")

    def test_reg519_curfew_schedule_and_reg634_telemetry(self):
        bridge = self.make_bridge()
        raw519 = encrypt_frame(TEST_HDR, make_17b_curfew(2, 19, 0, 6, 30), TEST_KEY)
        bridge.handle_stat_line(stat_line(raw519))

        self.assertEqual(bridge.state["curfew"], {
            "state_code": 2,
            "state": "on",
            "lock_time": "19:00",
            "unlock_time": "06:30",
        })

        # reg 634: 0x02 => open, anything else => locked
        raw634_open = encrypt_frame(TEST_HDR, make_27b_curfew_telemetry(0x02), TEST_KEY)
        bridge.handle_stat_line(stat_line(raw634_open))
        self.assertEqual(bridge.state["flap_curfew"], "open")
        self.assertFalse(bridge._in_curfew_now("22:00"))

        raw634_locked = encrypt_frame(TEST_HDR, make_27b_curfew_telemetry(0x01), TEST_KEY)
        bridge.handle_stat_line(stat_line(raw634_locked))
        self.assertEqual(bridge.state["flap_curfew"], "locked")
        self.assertTrue(bridge._in_curfew_now("12:00"))

    def test_txcmd_status_lines(self):
        bridge = self.make_bridge()
        bridge.handle_stat_line("txcmd setlock 1")
        self.assertEqual(bridge.cmd_status, "transmitted")
        bridge.handle_stat_line("txcmd-ack ok")
        self.assertEqual(bridge.cmd_status, "acked")

    def test_failed_lock_command_on_esp_error_and_timeout(self):
        bridge = self.make_bridge(extra_cfg={"cmd_timeout_sec": 10.0})
        bridge.state["lock_mode"] = "Curfew"
        published = []
        mock_mqtt = MagicMock()
        mock_mqtt.publish.side_effect = lambda topic, data, qos=1, retain=True: published.append((topic, data, retain))
        bridge.mqtt_client = mock_mqtt

        # 1) ESP32 reports cmd-err -> marks failed, emits command_failed event, snaps lock_mode back to Curfew
        bridge._set_lock_from_ha("Keep In")
        self.assertEqual(bridge.cmd_status, "sending Keep In")
        bridge.handle_stat_line("HUB cmd-err session key not set yet")
        self.assertTrue(bridge.cmd_status.startswith("failed:"))
        self.assertIsNone(bridge.pending_cmd_target)
        fail_topics = [t for t, _, _ in published if t.endswith("/command_failed")]
        self.assertEqual(len(fail_topics), 1)
        # Re-published confirmed lock state ("Curfew") so HA select snaps back
        self.assertIn(("sureflap/lock_mode/state", "Curfew", True), published)

        # 2) No confirmation within cmd_timeout_sec -> check_cmd_timeout() reports failure
        published.clear()
        with patch("sureflap_bridge.time.time", return_value=1000.0):
            bridge._set_lock_from_ha("Unlocked")
        with patch("sureflap_bridge.time.time", return_value=1005.0):
            bridge.check_cmd_timeout()
        self.assertEqual(bridge.cmd_status, "sending Unlocked")
        with patch("sureflap_bridge.time.time", return_value=1011.0):
            bridge.check_cmd_timeout()
        self.assertIn("failed: timeout", bridge.cmd_status)
        self.assertIsNone(bridge.pending_cmd_target)
        self.assertTrue(any(t.endswith("/command_failed") for t, _, _ in published))
        self.assertIn(("sureflap/lock_mode/state", "Curfew", True), published)

        # 3) Flap reports a DIFFERENT mode than requested -> fails with mismatch instead of "confirmed"
        published.clear()
        with patch("sureflap_bridge.time.time", return_value=2000.0):
            bridge._set_lock_from_ha("Keep In")
            raw_unlocked = encrypt_frame(TEST_HDR, make_12b_reg36(0), TEST_KEY)
            bridge.handle_stat_line(stat_line(raw_unlocked))
        self.assertEqual(bridge.state["lock_mode"], "Unlocked")
        self.assertEqual(bridge.cmd_status, "failed: flap reported Unlocked instead of Keep In")
        self.assertIsNone(bridge.pending_cmd_target)
        self.assertTrue(any(t.endswith("/command_failed") for t, _, _ in published))
        self.assertIn(("sureflap/lock_mode/state", "Unlocked", True), published)


class TestPetStateMachine(BridgeTestBase):
    def _send_pet_event(self, bridge, t_str, slot, dir_byte, now_ts):
        raw24 = encrypt_frame(TEST_HDR, make_24b_movement(int(t_str[:2]), int(t_str[3:5]), dir_byte), TEST_KEY)
        raw14 = encrypt_frame(TEST_HDR, make_14b_pet(slot, dir_byte), TEST_KEY)
        with patch("sureflap_bridge.time.strftime", return_value=t_str), \
             patch("sureflap_bridge.time.time", return_value=now_ts):
            bridge.handle_stat_line(stat_line(raw24))
            bridge.handle_stat_line(stat_line(raw14))

    def test_standard_in_out_and_looked_in(self):
        bridge = self.make_bridge(toggle_on_in=False)
        bridge.state["lock_mode"] = "Unlocked"

        self._send_pet_event(bridge, "10:00:00", 1, 0x61, 100.0)
        self.assertEqual(bridge.state["location"]["Luna"], "inside")
        self.assertEqual(bridge.state["last_event"]["direction"], "in")

        # 0x40 = looked in; must NOT change location
        self._send_pet_event(bridge, "10:01:00", 1, 0x40, 200.0)
        self.assertEqual(bridge.state["location"]["Luna"], "inside")
        self.assertEqual(bridge.state["last_event"]["direction"], "looked in")

        # 0x62 = explicit named exit
        self._send_pet_event(bridge, "10:02:00", 1, 0x62, 300.0)
        self.assertEqual(bridge.state["location"]["Luna"], "outside")
        self.assertEqual(bridge.state["last_event"]["direction"], "out")

        # Two consecutive identical "in" events at different times produce distinct last_event states
        # so Home Assistant's Logbook records both (e.g. pet let out back door then returns via flap).
        published = []
        mock_mqtt = MagicMock()
        mock_mqtt.publish.side_effect = lambda topic, data, qos=1, retain=True: published.append((topic, data))
        bridge.mqtt_client = mock_mqtt
        self._send_pet_event(bridge, "18:55:00", 1, 0x61, 400.0)
        self._send_pet_event(bridge, "21:14:00", 1, 0x61, 500.0)
        last_ev_states = [d for t, d in published if t == "sureflap/last_event/state"]
        self.assertEqual(last_ev_states, ["Luna in · 18:55", "Luna in · 21:14"])

    def test_toggle_on_in_unlocked_vs_curfew_locked(self):
        bridge = self.make_bridge(toggle_on_in=True)
        bridge.state["lock_mode"] = "Unlocked"
        bridge.state["location"] = {"Luna": "inside", "Milo": "inside"}

        # Unlocked: 0x61 flips inside -> outside -> inside
        self._send_pet_event(bridge, "12:00:00", 1, 0x61, 100.0)
        self.assertEqual(bridge.state["location"]["Luna"], "outside")
        self.assertEqual(bridge.state["last_event"]["direction"], "out")

        self._send_pet_event(bridge, "12:10:00", 1, 0x61, 200.0)
        self.assertEqual(bridge.state["location"]["Luna"], "inside")
        self.assertEqual(bridge.state["last_event"]["direction"], "in")

        # During Curfew (20:00 is within 18:30 -> 06:00): 0x61 must stay "in", never flip to "outside"
        bridge.state["lock_mode"] = "Curfew"
        self._send_pet_event(bridge, "20:00:00", 1, 0x61, 300.0)
        self.assertEqual(bridge.state["location"]["Luna"], "inside")
        self.assertEqual(bridge.state["last_event"]["direction"], "in")

        # Keep In mode at midday: 0x61 must also force "in"
        bridge.state["lock_mode"] = "Keep In"
        self._send_pet_event(bridge, "12:30:00", 1, 0x61, 400.0)
        self.assertEqual(bridge.state["location"]["Luna"], "inside")
        self.assertEqual(bridge.state["last_event"]["direction"], "in")

    def test_unknown_exit_inference_and_pending_unknown_exits(self):
        bridge = self.make_bridge(toggle_on_in=True)
        bridge.state["lock_mode"] = "Unlocked"

        # Case 1: Only 1 pet inside -> reg 621 infers that pet went outside
        bridge.state["location"] = {"Luna": "inside", "Milo": "outside"}
        raw621 = encrypt_frame(TEST_HDR, make_20b_unknown_exit(11, 15), TEST_KEY)
        with patch("sureflap_bridge.time.strftime", return_value="11:15:00"), \
             patch("sureflap_bridge.time.time", return_value=100.0):
            bridge.handle_stat_line(stat_line(raw621))

        self.assertEqual(bridge.state["location"]["Luna"], "outside")
        self.assertEqual(bridge.state["last_event"]["pet"], "Luna")
        self.assertTrue(bridge.state["last_event"]["inferred"])
        self.assertEqual(bridge.pending_unknown_exits, 0)

        # Case 2: Both pets inside -> ambiguous unknown exit increments pending_unknown_exits;
        # next 0x61 consumes it as "in" instead of flipping an inside pet to "outside".
        bridge.state["location"] = {"Luna": "inside", "Milo": "inside"}
        with patch("sureflap_bridge.time.strftime", return_value="11:20:00"), \
             patch("sureflap_bridge.time.time", return_value=200.0):
            bridge.handle_stat_line(stat_line(raw621))
        self.assertEqual(bridge.state["last_event"]["pet"], "unknown")
        self.assertEqual(bridge.pending_unknown_exits, 1)

        self._send_pet_event(bridge, "11:25:00", 1, 0x61, 300.0)
        self.assertEqual(bridge.state["location"]["Luna"], "inside")
        self.assertEqual(bridge.state["last_event"]["direction"], "in")
        self.assertEqual(bridge.pending_unknown_exits, 0)

    def test_curfew_midnight_wrap_and_tried_to_go_out(self):
        bridge = self.make_bridge()
        # Overnight window 18:30 -> 06:00
        self.assertTrue(bridge._in_curfew_now("18:30"))
        self.assertTrue(bridge._in_curfew_now("23:59"))
        self.assertTrue(bridge._in_curfew_now("00:00"))
        self.assertTrue(bridge._in_curfew_now("05:59"))
        self.assertFalse(bridge._in_curfew_now("06:00"))
        self.assertFalse(bridge._in_curfew_now("12:00"))

        # Daytime window 09:00 -> 17:00
        bridge.state["curfew"] = {"lock_time": "09:00", "unlock_time": "17:00"}
        self.assertTrue(bridge._in_curfew_now("09:00"))
        self.assertTrue(bridge._in_curfew_now("16:59"))
        self.assertFalse(bridge._in_curfew_now("17:00"))

        # Explicit exit during curfew becomes "tried to go out" and does not mark outside
        bridge.state["lock_mode"] = "Curfew"
        bridge.state["location"] = {"Luna": "inside"}
        self._send_pet_event(bridge, "10:00:00", 1, 0x62, 100.0)
        self.assertEqual(bridge.state["last_event"]["direction"], "tried to go out")
        self.assertEqual(bridge.state["location"]["Luna"], "inside")

    def test_manual_flip_toggles_location(self):
        bridge = self.make_bridge()
        bridge.state["location"] = {"Luna": "inside"}
        bridge._flip_pet("Luna")
        self.assertEqual(bridge.state["location"]["Luna"], "outside")
        bridge._flip_pet("Luna")
        self.assertEqual(bridge.state["location"]["Luna"], "inside")


class TestMqttAndConfig(BridgeTestBase):
    def test_initial_lock_mode_is_unknown_and_pet_slugs_are_sanitized(self):
        bridge = self.make_bridge(pets={"1": "Mr Tibbs", "2": "Chloé"})
        self.assertEqual(bridge.state["lock_mode"], "Unknown")
        self.assertEqual(sb._slug("Mr Tibbs"), "mr_tibbs")
        self.assertEqual(sb._slug("Chloé"), "chloe")

        published = []
        mock_mqtt = MagicMock()
        mock_mqtt.publish.side_effect = lambda topic, data, qos=1, retain=True: published.append((topic, data, retain))
        bridge.mqtt_client = mock_mqtt
        bridge._publish_mqtt_discovery()
        topics = {t for t, _, _ in published}
        self.assertIn("homeassistant/sensor/sureflap_pet_mr_tibbs/config", topics)
        self.assertIn("homeassistant/button/sureflap_flip_chloe/config", topics)

    def test_save_state_is_thread_safe(self):
        import threading
        bridge = self.make_bridge()
        errors = []

        def worker():
            try:
                for _ in range(25):
                    bridge._save_state()
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])

    def test_mqtt_discovery_and_lock_command(self):
        bridge = self.make_bridge()
        published = []
        mock_mqtt = MagicMock()
        mock_mqtt.publish.side_effect = lambda topic, data, qos=1, retain=True: published.append((topic, data, retain))
        bridge.mqtt_client = mock_mqtt

        bridge._publish_mqtt_discovery()
        topics = {t for t, _, _ in published}
        # 5 core entities + 3 settings entities + 2 per pet (sensor + flip button) = 12 total
        self.assertEqual(len(published), 12)
        self.assertIn("homeassistant/select/sureflap_lock_mode/config", topics)
        self.assertIn("homeassistant/sensor/sureflap_pet_luna/config", topics)
        self.assertIn("homeassistant/button/sureflap_flip_milo/config", topics)

        # Verify discovery JSON structure
        select_payload = json.loads(next(d for t, d, _ in published if t.endswith("select/sureflap_lock_mode/config")))
        self.assertEqual(select_payload["command_topic"], "sureflap/lock_mode/set")
        self.assertEqual(select_payload["options"], list(sb.LOCK_MODES.values()))

        # Inbound HA lock select -> UDP setlock
        bridge._set_lock_from_ha("Keep In")
        self.assertEqual(bridge.sent_udp, ["setlock 1"])
        bridge._set_lock_from_ha("NotAMode")
        self.assertEqual(bridge.sent_udp, ["setlock 1"])

    def test_load_config_pure_env_vars(self):
        env = {
            "ESP32_IP": "192.0.2.55",
            "PETS": "1:Luna, 2:Milo",
            "MQTT_HOST": "127.0.0.1",
            "MQTT_PORT": "1884",
            "TOGGLE_ON_IN": "true",
            "OTA_ENABLED": "1",
            "CURFEW_LOCK": "19:00",
            "CURFEW_UNLOCK": "07:00",
        }
        with patch.dict(os.environ, env, clear=True):
            cfg = sb._load_config("/nonexistent/config.json")
        self.assertEqual(cfg["esp32_ip"], "192.0.2.55")
        self.assertEqual(cfg["pets"], {"1": "Luna", "2": "Milo"})
        self.assertTrue(cfg["mqtt"]["enabled"])
        self.assertEqual(cfg["mqtt"]["host"], "127.0.0.1")
        self.assertEqual(cfg["mqtt"]["port"], 1884)
        self.assertTrue(cfg["toggle_on_in"])
        self.assertTrue(cfg["ota_enabled"])
        self.assertEqual(cfg["curfew_fallback"], {"lock_time": "19:00", "unlock_time": "07:00"})

    def test_load_config_starts_without_esp32_ip_and_auto_discovers(self):
        with patch.dict(os.environ, {"OTA_ENABLED": "true", "STATE_FILE": self.state_file}, clear=True):
            cfg = sb._load_config("/nonexistent/config.json")
        self.assertNotIn("esp32_ip", cfg)
        bridge = sb.SureFlapBridge(cfg)
        self.addCleanup(bridge.udp_tx.close)
        self.assertEqual(bridge.esp_ip, "")
        # Calling send_esp before discovery must not raise
        bridge.send_esp("getkey")

        # Auto-discovery from incoming UDP source IP persists to state.json
        bridge.note_esp_ip("192.0.2.77")
        self.assertEqual(bridge.esp_ip, "192.0.2.77")
        with open(self.state_file) as f:
            self.assertEqual(json.load(f)["esp32_ip"], "192.0.2.77")


class TestWebFlasherAndOtaServer(BridgeTestBase):
    def test_web_flasher_endpoints_and_ota_post(self):
        fw_dir = os.path.join(self.tmpdir.name, "fw")
        ota_dir = os.path.join(self.tmpdir.name, "ota")
        os.makedirs(fw_dir)
        with open(os.path.join(fw_dir, "ver.txt"), "w") as f:
            f.write("1.2.3-test\n")
        with open(os.path.join(fw_dir, "sureflap_hub_merged.bin"), "wb") as f:
            f.write(b"MERGED_FW_BYTES")
        with open(os.path.join(fw_dir, "sureflap_hub.bin"), "wb") as f:
            f.write(b"APP_OTA_BYTES")

        # Reserve an ephemeral localhost port
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]

        bridge = self.make_bridge(extra_cfg={
            "ota_dir": ota_dir,
            "firmware_dir": fw_dir,
            "ota_port": port,
        })
        bridge.handle_stat_line("HUB ver 1.0.0-running")
        self.assertEqual(bridge.state["esp_fw_ver"], "1.0.0-running")
        bridge._start_ota_server()
        self.addCleanup(bridge.ota_server.server_close)
        self.addCleanup(bridge.ota_server.shutdown)
        time.sleep(0.05)

        def req(method: str, path: str, headers=None):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                c.request(method, path, headers=headers or {})
                r = c.getresponse()
                return r.status, dict(r.getheaders()), r.read()
            finally:
                c.close()

        # GET / returns Web Flasher UI with available version AND running ESP32 version
        status, _, raw_body = req("GET", "/")
        body = raw_body.decode()
        self.assertEqual(status, 200)
        self.assertIn("esp-web-install-button", body)
        self.assertIn("1.2.3-test", body)
        self.assertIn("1.0.0-running", body)

        # GET /manifest.json returns valid ESP Web Tools manifest for ESP32-C5
        status, _, raw_body = req("GET", "/manifest.json")
        manifest = json.loads(raw_body.decode())
        self.assertEqual(status, 200)
        self.assertEqual(manifest["version"], "1.2.3-test")
        self.assertEqual(manifest["builds"][0]["chipFamily"], "ESP32-C5")
        self.assertEqual(manifest["builds"][0]["parts"][0]["offset"], 0)

        # GET /firmware/sureflap_hub_merged.bin serves the baked binary
        status, _, raw_body = req("GET", "/firmware/sureflap_hub_merged.bin")
        self.assertEqual(status, 200)
        self.assertEqual(raw_body, b"MERGED_FW_BYTES")

        # GET missing file -> 404
        status, _, _ = req("GET", "/does_not_exist.bin")
        self.assertEqual(status, 404)

        # POST /api/ota with hostname Host header (e.g. nas.lan or localhost) must still use
        # the bridge's LAN IPv4 address (not the browser Host header) so the ESP32 accepts it.
        bridge._local_ip_for_esp = lambda: "192.0.2.50"
        status, hdrs, _ = req("POST", "/api/ota", headers={"Host": f"nas.lan:{port}"})
        self.assertEqual(status, 303)
        self.assertEqual(hdrs.get("Location"), "/")
        self.assertEqual(bridge.sent_udp, [f"ota http://192.0.2.50:{port}/sureflap_hub.bin"])

        # POST /api/ota with localhost and unresolvable local IP returns 503 instead of sending broken localhost URL
        bridge._local_ip_for_esp = lambda: None
        status, _, _ = req("POST", "/api/ota", headers={"Host": f"localhost:{port}"})
        self.assertEqual(status, 503)
        self.assertEqual(len(bridge.sent_udp), 1)


if __name__ == "__main__":
    unittest.main()
