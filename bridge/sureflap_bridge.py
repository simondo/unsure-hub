#!/usr/bin/env python3
"""All-in-one local bridge for the SureFlap ESP32-C5 Hub.

Responsibilities:
  1. Listens on UDP 17754 (ZEP v2) for optional PCAP capture and UDP 17756 for hub logs.
  2. Auto-learns the per-session XOR keystream whenever the flap pairs/re-pairs, and
     automatically syncs the solved keystream back to the ESP32 via UDP `setkey`.
  3. Decodes SureFlap Pet Door Connect register frames:
       - reg 33  : Battery voltage & flap internal clock (hourly)
       - reg 36  : Lock mode (0=Unlocked, 1=Keep In, 2=Keep Out, 3=Locked, 4=Curfew)
       - reg 40  : Physical lock-out / pin status
       - reg 519 : Onboard curfew state & schedule (HH:MM - HH:MM)
       - reg 528+: Named pet entry/exit by chip slot (528 + 3*(slot-1))
       - reg 621 : Unknown pet exit
       - reg 634 : Hourly curfew telemetry
       - reg 1024: Movement trigger (direction + flap timestamp)
  4. Publishes sensors/events to Home Assistant and watches `input_select.catflap_lock_mode`
     to forward two-way lock changes to the ESP32 over UDP.
  5. Optional built-in HTTP OTA server (disabled by default; enable in config.json).
  6. Settings watchdog: keeps the flap's clock in sync (daily, and whenever it drifts) and,
     with `enforce_curfew`, re-programs the onboard curfew whenever the flap reports a
     different schedule, e.g. after a battery change resets it to 12:01 -> 12:00.

Python 3.9+ stdlib only (optional `paho-mqtt` for MQTT Auto-Discovery).
"""

import argparse
import collections
import html
import http.server
import json
import os
import re
import select
import socket
import struct
import threading
import time
import unicodedata
import urllib.request
from typing import Dict, Optional

try:
    import paho.mqtt.client as mqtt
except ImportError:
    mqtt = None

LOCK_MODES = {0: "Unlocked", 1: "Keep In", 2: "Keep Out", 3: "Locked", 4: "Curfew"}
LOCK_BY_NAME = {v.lower(): k for k, v in LOCK_MODES.items()}
CURFEW_STATES = {1: "off", 2: "on", 3: "paused"}


def _slug(name: str) -> str:
    """Convert a pet display name (e.g. 'Mr Tibbs', 'Chloé') into a valid HA/MQTT slug."""
    ascii_name = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode("ascii")
    slug = re.sub(r"[^a-z0-9]+", "_", ascii_name.lower()).strip("_")
    return slug or "pet"


class SureFlapBridge:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.esp_ip = cfg.get("esp32_ip", "")
        self.esp_port = int(cfg.get("esp32_ctrl_port", 17755))
        self.zep_port = int(cfg.get("zep_listen_port", 17754))
        self.stat_port = int(cfg.get("stat_listen_port", 17756))
        self.state_path = cfg.get("state_file", "./state.json")
        self.log_path = cfg.get("log_file", "")
        self.pcap_path = cfg.get("pcap_file", "")

        ha = cfg.get("home_assistant", {})
        self.ha_url = ha.get("url", "").rstrip("/")
        self.ha_token = os.environ.get("HASS_TOKEN") or ha.get("token", "")
        self.ha_select = ha.get("lock_input_select", "input_select.catflap_lock_mode")
        self.ha_poll_sec = float(ha.get("poll_interval_sec", 2.0))

        mq = cfg.get("mqtt", {})
        self.mqtt_enabled = bool(mq.get("enabled", False))
        self.mqtt_host = mq.get("host", "127.0.0.1")
        self.mqtt_port = int(mq.get("port", 1883))
        self.mqtt_user = mq.get("username", "")
        self.mqtt_pass = os.environ.get("MQTT_PASSWORD") or mq.get("password", "")
        self.mqtt_prefix = mq.get("topic_prefix", "sureflap").strip("/")
        self.mqtt_discovery_prefix = mq.get("discovery_prefix", "homeassistant").strip("/")
        self.mqtt_client = None

        self.pets: Dict[int, str] = {int(k): v for k, v in cfg.get("pets", {}).items()}
        self.toggle_on_in: bool = bool(cfg.get("toggle_on_in", False))
        cf = cfg.get("curfew_fallback", {})
        self.fallback_lock = cf.get("lock_time", "18:30")
        self.fallback_unlock = cf.get("unlock_time", "06:00")

        # Settings watchdog (clock + onboard curfew). The bridge is the source of truth: the
        # flap forgets both when its batteries come out, and nothing else puts them back.
        self.keep_clock_synced: bool = bool(cfg.get("keep_clock_synced", True))
        self.enforce_curfew: bool = bool(cfg.get("enforce_curfew", False))
        self.clock_tolerance_min: int = int(cfg.get("clock_tolerance_min", 5))
        self.daily_clock_sync: str = str(cfg.get("daily_clock_sync", "03:30"))
        self.repair_retry_sec: float = float(cfg.get("repair_retry_sec", 20 * 60))
        self.repair_max_attempts: int = int(cfg.get("repair_max_attempts", 3))
        self.write_queue: "collections.deque" = collections.deque()
        self.next_write_at: float = 0.0
        self.write_in_flight: Optional[dict] = None  # {"cmd", "label", "deadline", "tries"}
        self.write_ack_timeout_sec: float = float(cfg.get("write_ack_timeout_sec", 30.0))
        self.repair: Dict[str, dict] = {k: {"attempts": 0, "last": 0.0, "reason": None} for k in ("clock", "curfew")}
        self.settings_problems: Dict[str, str] = {}

        self._state_lock = threading.RLock()
        self.state = self._load_state()
        if not self.esp_ip and self.state.get("esp32_ip"):
            self.esp_ip = self.state["esp32_ip"]
        self.sessions: Dict[str, Dict[int, int]] = {
            h: {int(i): v for i, v in kd.items()}
            for h, kd in self.state.get("sessions", {}).items()
        }
        self.chk12: Dict[str, int] = {
            h: int(v) for h, v in self.state.get("chk12", {}).items()
        }
        self.key_hours: Dict[str, list] = {
            h: [int(x) for x in hrs] for h, hrs in self.state.get("key_hours", {}).items()
        }
        self.key_verified: Dict[str, bool] = {
            h: bool(v) for h, v in self.state.get("key_verified", {}).items()
        }
        self.allow_unverified_key: bool = bool(cfg.get("allow_unverified_key", False))
        self.active_hdr: Optional[str] = self.state.get("active_hdr")
        self.seen_dedup: Dict[bytes, float] = {}
        self.last24_time: Optional[str] = None
        self.last24_dir: Optional[int] = None
        self.last_ha_lock: Optional[str] = None
        self.last_flip_ts: Dict[str, str] = {}
        self.pending_unknown_exits: int = 0
        self.cmd_status = "idle"
        self.pending_cmd_target: Optional[str] = None
        self.pending_cmd_deadline: float = 0.0
        self.cmd_timeout_sec: float = float(cfg.get("cmd_timeout_sec", 30.0))

        self.udp_tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.log_fp = open(self.log_path, "a", buffering=1) if self.log_path else None
        self.pcap_fp = None
        if self.pcap_path:
            self.pcap_fp = open(self.pcap_path, "wb")
            # DLT 195 = IEEE 802.15.4 with FCS
            self.pcap_fp.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 195))
            self.pcap_fp.flush()

    def _load_state(self) -> dict:
        if os.path.isfile(self.state_path):
            try:
                with open(self.state_path) as f:
                    return json.load(f)
            except Exception as e:
                print(f"[warn] could not load {self.state_path}: {e}", flush=True)
        return {
            "location": {},
            "since": {},
            "last_event": None,
            "lock_mode": "Unknown",
            "battery": None,
            "curfew": None,
            "flap_curfew": None,
            "sessions": {},
            "chk12": {},
            "key_hours": {},
            "key_verified": {},
            "active_hdr": None,
        }

    def _save_state(self) -> None:
        with self._state_lock:
            self.state["sessions"] = {
                h: {str(i): v for i, v in sorted(kd.items())}
                for h, kd in self.sessions.items()
            }
            self.state["chk12"] = self.chk12
            self.state["key_hours"] = self.key_hours
            self.state["key_verified"] = self.key_verified
            self.state["active_hdr"] = self.active_hdr
            tmp = self.state_path + ".tmp"
            with open(tmp, "w") as f:
                json.dump(self.state, f, indent=2)
            os.replace(tmp, self.state_path)

    def log(self, msg: str) -> None:
        line = f"{time.strftime('%H:%M:%S')} {msg}"
        print(line, flush=True)
        if self.log_fp:
            self.log_fp.write(line + "\n")

    def _local_ip_for_esp(self) -> Optional[str]:
        """Return this host's LAN IPv4 address on the route to the ESP32-C5."""
        explicit = self.cfg.get("bridge_ip", "").strip()
        if explicit:
            return explicit
        if not self.esp_ip:
            return None
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect((self.esp_ip, self.esp_port))
                ip = s.getsockname()[0]
                if ip and not ip.startswith("127."):
                    return ip
        except OSError:
            pass
        return None

    def send_esp(self, cmd: str) -> None:
        if not self.esp_ip:
            self.log(f"UDP skipped (ESP32 IP not configured/discovered yet): {cmd}")
            return
        self.udp_tx.sendto(cmd.encode(), (self.esp_ip, self.esp_port))
        self.log(f"UDP -> {cmd}")

    def note_esp_ip(self, src_ip: str) -> None:
        if not src_ip or self.esp_ip:
            return
        self.esp_ip = src_ip
        self.state["esp32_ip"] = src_ip
        self._save_state()
        self.log(f"Auto-discovered ESP32-C5 IP: {src_ip}")
        if self.active_hdr:
            self.push_key_to_esp(self.active_hdr)

    def push_key_to_esp(self, hdr: str) -> None:
        k = self.sessions.get(hdr, {})
        c12 = self.chk12.get(hdr)
        if c12 is None or not all(i in k for i in range(4, 12)):
            return
        if not self.key_verified.get(hdr) and not self.allow_unverified_key:
            self.log(
                f"Holding setkey for session {hdr} until clock key k[11] is verified across "
                f"an even and odd hour (observed hours={self.key_hours.get(hdr, [])})"
            )
            return
        khex = bytes(k[i] for i in range(4, 12)).hex()
        self.send_esp(f"setkey {hdr} {khex} {c12:02x}")

    # ---- MQTT + Home Assistant Discovery helpers ----

    def _mqtt_pub(self, subtopic: str, payload, retain: bool = True) -> None:
        if not self.mqtt_client:
            return
        topic = subtopic if "/" in subtopic and subtopic.startswith(self.mqtt_discovery_prefix + "/") else f"{self.mqtt_prefix}/{subtopic}"
        data = json.dumps(payload) if isinstance(payload, (dict, list)) else str(payload)
        self.mqtt_client.publish(topic, data, qos=1, retain=retain)

    def _publish_mqtt_discovery(self) -> None:
        if not self.mqtt_client:
            return
        dev = {
            "identifiers": ["sureflap_esp32_hub"],
            "name": "SureFlap Cat Flap",
            "manufacturer": "SureFlap (ESP32-C5 Local Hub)",
            "model": "Pet Door Connect",
        }
        avail = {
            "availability_topic": f"{self.mqtt_prefix}/status",
            "payload_available": "online",
            "payload_not_available": "offline",
        }
        dp = self.mqtt_discovery_prefix
        p = self.mqtt_prefix

        configs = [
            (f"{dp}/sensor/sureflap_curfew/config", {
                "name": "Curfew",
                "unique_id": "sureflap_catflap_curfew",
                "default_entity_id": "sensor.catflap_curfew",
                "state_topic": f"{p}/curfew/state",
                "json_attributes_topic": f"{p}/curfew/attrs",
                "icon": "mdi:lock-clock",
                "device": dev, **avail,
            }),
            (f"{dp}/sensor/sureflap_last_event/config", {
                "name": "Last event",
                "unique_id": "sureflap_catflap_last_event",
                "default_entity_id": "sensor.catflap_last_event",
                "state_topic": f"{p}/last_event/state",
                "json_attributes_topic": f"{p}/last_event/attrs",
                "icon": "mdi:door",
                "device": dev, **avail,
            }),
            (f"{dp}/sensor/sureflap_lock_mode/config", {
                "name": "Lock state",
                "unique_id": "sureflap_catflap_lock_mode",
                "default_entity_id": "sensor.catflap_lock_mode",
                "state_topic": f"{p}/lock_mode/state",
                "json_attributes_topic": f"{p}/lock_mode/attrs",
                "icon": "mdi:lock-check",
                "device": dev, **avail,
            }),
            (f"{dp}/sensor/sureflap_battery/config", {
                "name": "Battery",
                "unique_id": "sureflap_catflap_battery",
                "default_entity_id": "sensor.catflap_battery",
                "state_topic": f"{p}/battery/state",
                "json_attributes_topic": f"{p}/battery/attrs",
                "device_class": "voltage",
                "state_class": "measurement",
                "unit_of_measurement": "V",
                "icon": "mdi:battery",
                "device": dev, **avail,
            }),
            (f"{dp}/select/sureflap_lock_mode/config", {
                "name": "Lock mode",
                "unique_id": "sureflap_catflap_lock_select",
                "default_entity_id": "select.catflap_lock_mode",
                "state_topic": f"{p}/lock_mode/state",
                "command_topic": f"{p}/lock_mode/set",
                "options": list(LOCK_MODES.values()),
                "icon": "mdi:door-closed-lock",
                "device": dev, **avail,
            }),
            (f"{dp}/binary_sensor/sureflap_settings_problem/config", {
                "name": "Settings problem",
                "unique_id": "sureflap_catflap_settings_problem",
                "default_entity_id": "binary_sensor.catflap_settings_problem",
                "state_topic": f"{p}/settings/state",
                "json_attributes_topic": f"{p}/settings/attrs",
                "device_class": "problem",
                "entity_category": "diagnostic",
                "device": dev, **avail,
            }),
            (f"{dp}/sensor/sureflap_clock_offset/config", {
                "name": "Clock offset",
                "unique_id": "sureflap_catflap_clock_offset",
                "default_entity_id": "sensor.catflap_clock_offset",
                "state_topic": f"{p}/clock_offset/state",
                "unit_of_measurement": "min",
                "icon": "mdi:clock-alert-outline",
                "entity_category": "diagnostic",
                "device": dev, **avail,
            }),
            (f"{dp}/button/sureflap_resync/config", {
                "name": "Resync clock & curfew",
                "unique_id": "sureflap_catflap_resync",
                "default_entity_id": "button.catflap_resync",
                "command_topic": f"{p}/resync",
                "icon": "mdi:clock-check-outline",
                "entity_category": "config",
                "device": dev, **avail,
            }),
        ]
        for pet in self.pets.values():
            pl = _slug(pet)
            configs.append((f"{dp}/sensor/sureflap_pet_{pl}/config", {
                "name": pet,
                "unique_id": f"sureflap_catflap_{pl}",
                "default_entity_id": f"sensor.catflap_{pl}",
                "state_topic": f"{p}/pet/{pl}/state",
                "json_attributes_topic": f"{p}/pet/{pl}/attrs",
                "icon": "mdi:cat",
                "device": dev, **avail,
            }))
            configs.append((f"{dp}/button/sureflap_flip_{pl}/config", {
                "name": f"Flip {pet}",
                "unique_id": f"sureflap_catflap_flip_{pl}",
                "default_entity_id": f"button.catflap_flip_{pl}",
                "command_topic": f"{p}/pet/{pl}/flip",
                "icon": "mdi:swap-horizontal",
                "device": dev, **avail,
            }))

        for topic, cfg in configs:
            self._mqtt_pub(topic, cfg, retain=True)
        self.log(f"Published {len(configs)} HA MQTT Discovery configs")

    def _flip_pet(self, pet: str) -> None:
        loc = self.state.setdefault("location", {})
        since = self.state.setdefault("since", {})
        new_loc = "outside" if loc.get(pet) == "inside" else "inside"
        t = time.strftime("%H:%M:%S")
        loc[pet] = new_loc
        since[pet] = t
        self._save_state()
        self.log(f"MANUAL FLIP: {pet} -> {new_loc}")
        self._push_pet(pet, new_loc, t, inferred=False)

    def _fail_lock_cmd(self, reason: str, target: Optional[str] = None) -> None:
        tgt = target or self.pending_cmd_target or "unknown"
        self.pending_cmd_target = None
        self.pending_cmd_deadline = 0.0
        self.cmd_status = f"failed: {reason}"
        actual = self.state.get("lock_mode", "Unknown")
        self.log(f"LOCK COMMAND FAILED ({tgt}): {reason} — flap remains {actual}")
        ev = {
            "target": tgt,
            "reason": reason,
            "actual_lock_mode": actual,
            "time": time.strftime("%H:%M:%S"),
        }
        self._mqtt_pub("command_failed", ev, retain=False)
        self.ha_post("/api/events/catflap_command_failed", ev)
        self.push_lock_sensor()
        if actual in LOCK_MODES.values():
            self.sync_ha_select(actual)

    def check_cmd_timeout(self) -> None:
        if self.pending_cmd_target and time.time() >= self.pending_cmd_deadline:
            self._fail_lock_cmd(f"timeout waiting for flap ({self.pending_cmd_target})")

    def _set_lock_from_ha(self, val: str) -> None:
        code = LOCK_BY_NAME.get(val.strip().lower())
        if code is None:
            return
        target = LOCK_MODES[code]
        if not self.esp_ip:
            self._fail_lock_cmd("ESP32 not connected", target=target)
            return
        if not self.allow_unverified_key and (not self.active_hdr or not self.key_verified.get(self.active_hdr)):
            self._fail_lock_cmd("waiting for key verification", target=target)
            return
        self.pending_cmd_target = target
        self.pending_cmd_deadline = time.time() + self.cmd_timeout_sec
        self.cmd_status = f"sending {target}"
        self.send_esp(f"setlock {code}")
        self.push_lock_sensor()

    def _start_mqtt(self) -> None:
        if mqtt is None:
            raise RuntimeError("paho-mqtt is required when mqtt.enabled is true")
        client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="sureflap-esp32-bridge")
        if self.mqtt_user:
            client.username_pw_set(self.mqtt_user, self.mqtt_pass)
        client.will_set(f"{self.mqtt_prefix}/status", "offline", qos=1, retain=True)

        def on_connect(c, userdata, flags, reason_code, properties=None):
            self.log(f"MQTT connected to {self.mqtt_host}:{self.mqtt_port} ({reason_code})")
            c.publish(f"{self.mqtt_prefix}/status", "online", qos=1, retain=True)
            c.subscribe(f"{self.mqtt_prefix}/lock_mode/set", qos=1)
            c.subscribe(f"{self.mqtt_prefix}/pet/+/flip", qos=1)
            c.subscribe(f"{self.mqtt_prefix}/resync", qos=1)
            c.subscribe(f"{self.mqtt_discovery_prefix}/status", qos=1)
            self._publish_mqtt_discovery()
            self.push_all_ha()

        def on_message(c, userdata, msg):
            topic = msg.topic
            payload = msg.payload.decode("utf-8", errors="replace").strip()
            if topic == f"{self.mqtt_prefix}/lock_mode/set":
                self.log(f"MQTT lock_mode/set -> {payload}")
                self._set_lock_from_ha(payload)
            elif topic == f"{self.mqtt_prefix}/resync":
                self.log("MQTT resync requested")
                self.resync_settings("requested from Home Assistant", force=True)
            elif topic.startswith(f"{self.mqtt_prefix}/pet/") and topic.endswith("/flip"):
                pl = topic.split("/")[-2].lower()
                for pet in self.pets.values():
                    if _slug(pet) == pl:
                        self._flip_pet(pet)
                        break
            elif topic == f"{self.mqtt_discovery_prefix}/status" and payload == "online":
                self._publish_mqtt_discovery()
                self.push_all_ha()

        client.on_connect = on_connect
        client.on_message = on_message
        client.reconnect_delay_set(min_delay=1, max_delay=30)
        client.connect(self.mqtt_host, self.mqtt_port, keepalive=60)
        client.loop_start()
        self.mqtt_client = client

    def _push_pet(self, pet: str, loc: str, since_t: Optional[str], inferred: bool = False) -> None:
        pl = _slug(pet)
        attrs = {
            "since": since_t,
            "friendly_name": pet,
            "inferred": inferred,
            "icon": "mdi:cat" if loc == "inside" else "mdi:tree",
        }
        self._mqtt_pub(f"pet/{pl}/state", loc, retain=True)
        self._mqtt_pub(f"pet/{pl}/attrs", attrs, retain=True)
        self.ha_post(f"/api/states/sensor.catflap_{pl}", {"state": loc, "attributes": attrs})

    # ---- Home Assistant REST helpers ----

    def ha_post(self, path: str, body: dict) -> Optional[bytes]:
        if not self.ha_url or not self.ha_token or "REPLACE_WITH" in self.ha_token:
            return None
        req = urllib.request.Request(
            self.ha_url + path,
            json.dumps(body).encode(),
            {"Authorization": "Bearer " + self.ha_token, "Content-Type": "application/json"},
        )
        try:
            return urllib.request.urlopen(req, timeout=5).read()
        except Exception as e:
            self.log(f"HA POST {path} failed: {e}")
            return None

    def ha_get(self, path: str) -> Optional[dict]:
        if not self.ha_url or not self.ha_token or "REPLACE_WITH" in self.ha_token:
            return None
        req = urllib.request.Request(
            self.ha_url + path,
            headers={"Authorization": "Bearer " + self.ha_token},
        )
        try:
            return json.loads(urllib.request.urlopen(req, timeout=5).read())
        except Exception:
            return None

    def _curfew_window(self):
        c = self.state.get("curfew")
        if c and c.get("lock_time") and c.get("unlock_time"):
            return c["lock_time"], c["unlock_time"]
        return self.fallback_lock, self.fallback_unlock

    def _in_curfew_now(self, hhmm: str) -> bool:
        fc = self.state.get("flap_curfew")
        if fc in ("locked", "open"):
            return fc == "locked"
        lo, hi = self._curfew_window()
        return (hhmm >= lo or hhmm < hi) if lo > hi else (lo <= hhmm < hi)

    def push_all_ha(self) -> None:
        hhmm = time.strftime("%H:%M")
        lo, hi = self._curfew_window()
        locked = self._in_curfew_now(hhmm)
        c_info = self.state.get("curfew") or {}
        curfew_state = "locked" if locked else "open"
        curfew_attrs = {
            "friendly_name": "Cat flap curfew",
            "icon": "mdi:lock-clock" if locked else "mdi:lock-open-variant",
            "lock_time": lo,
            "unlock_time": hi,
            "until": hi if locked else None,
            "locks_at": lo if not locked else None,
            "flap_curfew_state": c_info.get("state", "unknown"),
            "detail": "Keep in: pets can re-enter but not exit" if locked else "Pets can come and go",
        }
        self._mqtt_pub("curfew/state", curfew_state, retain=True)
        self._mqtt_pub("curfew/attrs", {k: v for k, v in curfew_attrs.items() if v is not None}, retain=True)
        self.ha_post("/api/states/sensor.catflap_curfew", {"state": curfew_state, "attributes": curfew_attrs})
        self.push_lock_sensor()
        self.push_battery_sensor()
        self.push_settings_sensor()
        ev = self.state.get("last_event")
        if ev:
            ev_str = self._fmt_event(ev["pet"], ev["direction"], ev.get("time"))
            ev_attrs = {**ev, "friendly_name": "Cat flap last event", "icon": "mdi:door"}
            self._mqtt_pub("last_event/state", ev_str, retain=True)
            self._mqtt_pub("last_event/attrs", ev_attrs, retain=True)
            self.ha_post("/api/states/sensor.catflap_last_event", {"state": ev_str, "attributes": ev_attrs})
        for pet, loc in self.state.get("location", {}).items():
            self._push_pet(pet, loc, self.state.get("since", {}).get(pet))

    def push_lock_sensor(self) -> None:
        mode = self.state.get("lock_mode", "Unknown")
        attrs = {
            "friendly_name": "Cat flap lock mode",
            "icon": "mdi:door-closed-lock",
            "command_status": self.cmd_status,
            "curfew_schedule": self.state.get("curfew"),
        }
        self._mqtt_pub("lock_mode/state", mode, retain=True)
        self._mqtt_pub("lock_mode/attrs", attrs, retain=True)
        self.ha_post("/api/states/sensor.catflap_lock_mode", {"state": mode, "attributes": attrs})

    def push_battery_sensor(self) -> None:
        batt = self.state.get("battery")
        if not batt:
            return
        attrs = {
            "friendly_name": "Cat flap battery",
            "unit_of_measurement": "V",
            "device_class": "voltage",
            "state_class": "measurement",
            "icon": "mdi:battery" if batt["pct"] > 25 else "mdi:battery-alert",
            "battery_pct": batt["pct"],
            "adc": batt["adc"],
            "flap_clock": batt.get("clock"),
            "updated": batt.get("time"),
        }
        self._mqtt_pub("battery/state", batt["volts"], retain=True)
        self._mqtt_pub("battery/attrs", attrs, retain=True)
        self.ha_post("/api/states/sensor.catflap_battery", {"state": batt["volts"], "attributes": attrs})

    def sync_ha_select(self, mode_name: str) -> None:
        self.last_ha_lock = mode_name
        self.ha_post("/api/services/input_select/select_option", {
            "entity_id": self.ha_select,
            "option": mode_name,
        })

    def poll_ha_lock(self) -> None:
        st = self.ha_get(f"/api/states/{self.ha_select}")
        if st and "state" in st:
            val = st["state"]
            if self.last_ha_lock is None:
                self.last_ha_lock = val
            elif val != self.last_ha_lock:
                self.last_ha_lock = val
                self._set_lock_from_ha(val)

        # Optional 1-tap manual flip buttons (input_button.catflap_flip_<pet>)
        for pet in self.pets.values():
            pl = _slug(pet)
            eid = f"input_button.catflap_flip_{pl}"
            bst = self.ha_get(f"/api/states/{eid}")
            if not bst or "state" not in bst:
                continue
            ts = bst["state"]
            if eid not in self.last_flip_ts:
                self.last_flip_ts[eid] = ts
            elif ts != self.last_flip_ts[eid] and ts not in ("unknown", "unavailable"):
                self.last_flip_ts[eid] = ts
                self._flip_pet(pet)

    # ---- Settings watchdog: flap clock + onboard curfew ----

    @staticmethod
    def _offset_min(flap_hhmm: str, host_hhmm: str) -> int:
        """Signed flap-minus-host difference in minutes, wrapped into [-720, 720)."""
        fh, fm = int(flap_hhmm[:2]), int(flap_hhmm[3:5])
        hh, hm = int(host_hhmm[:2]), int(host_hhmm[3:5])
        d = (fh * 60 + fm) - (hh * 60 + hm)
        return (d + 720) % 1440 - 720

    def _can_write(self) -> bool:
        if not self.esp_ip:
            return False
        if self.allow_unverified_key:
            return True
        return bool(self.active_hdr and self.key_verified.get(self.active_hdr))

    def _queue_clock_sync(self) -> None:
        if not any(c in ("@clock_hour", "@clock_min") for c, _ in self.write_queue):
            self.write_queue.append(("@clock_hour", "clock hour"))
            self.write_queue.append(("@clock_min", "clock minute"))

    def _queue_curfew_program(self) -> None:
        lh, lm = (int(x) for x in self.fallback_lock.split(":"))
        uh, um = (int(x) for x in self.fallback_unlock.split(":"))
        for cmd, label in ((f"writereg 520 {lh}", "curfew lock hour"), (f"writereg 521 {lm}", "curfew lock minute"),
                           (f"writereg 522 {uh}", "curfew unlock hour"), (f"writereg 523 {um}", "curfew unlock minute"),
                           ("writereg 519 2", "curfew on")):
            if (cmd, label) not in self.write_queue:
                self.write_queue.append((cmd, label))

    def encode_writereg(self, reg: int, val: int, op: int = 0x02) -> Optional[str]:
        """Build the encrypted 12-byte Write Register frame (same layout as a lock command).

        Sent with the ESP32's generic `txraw`, so it works on firmware without a `writereg`
        command. Byte 1 (sequence) is left 0x00 for the ESP32 to stamp at transmit time.
        """
        hdr = self.active_hdr
        k = self.sessions.get(hdr or "", {})
        c12 = self.chk12.get(hdr or "")
        if c12 is None or not all(i in k for i in range(4, 11)):
            return None
        p = bytearray(12)
        p[0] = 0x01
        p[2:4] = bytes.fromhex(hdr)
        for i, v in {4: 10, 5: op, 6: reg >> 8, 7: reg & 0xFF, 8: 0x00, 9: 1, 10: val & 0xFF}.items():
            p[i] = v ^ k[i]
        x = c12
        for i in range(4, 11):
            x ^= p[i]
        p[11] = x  # keeps XOR(p[4..11]) == chk12, which the flap checks
        return p.hex()

    def pump_writes(self, now: Optional[float] = None) -> None:
        """Send queued register writes one at a time; the next goes only after the flap acks.

        The ESP32 has a single command slot, so firing writes on a timer lets a later one
        overwrite an earlier one that hasn't been delivered yet.
        """
        now = time.time() if now is None else now
        self._last_pump = now
        w = self.write_in_flight
        if w:
            if now < w["deadline"]:
                return
            if w["tries"] >= 3:
                self.log(f"SETTINGS: no ack for {w['label']} after 3 tries; giving up on it")
                self.write_in_flight = None
            else:
                w["tries"] += 1
                w["deadline"] = now + self.write_ack_timeout_sec
                self.log(f"SETTINGS: no ack for {w['label']}, resending")
                self.send_esp(w["cmd"])
                return
        if not self.write_queue or now < self.next_write_at or self.pending_cmd_target:
            return
        reg_val, label = self.write_queue[0]
        if reg_val.startswith("@clock"):
            lt = time.localtime(now)
            if reg_val == "@clock_hour" and lt.tm_min >= 59:
                return  # hour would roll over between the hour and minute writes; wait a minute
            reg, val = (34, lt.tm_hour) if reg_val == "@clock_hour" else (35, lt.tm_min)
        else:
            reg, val = (int(x) for x in reg_val.split()[1:3])
        frame = self.encode_writereg(reg, val)
        if frame is None:
            return
        self.write_queue.popleft()
        cmd = f"txraw {frame} 3"
        self.write_in_flight = {"cmd": cmd, "label": f"{label} (reg {reg} = {val})",
                                "deadline": now + self.write_ack_timeout_sec, "tries": 1}
        self.send_esp(cmd)

    def _write_acked(self) -> bool:
        if not self.write_in_flight:
            return False
        self.log(f"SETTINGS: flap acked {self.write_in_flight['label']}")
        self.write_in_flight = None
        self.next_write_at = getattr(self, "_last_pump", time.time()) + 1.0
        return True

    def _repair(self, kind: str, reason: str, force: bool = False) -> None:
        """Queue a fix for `kind` ('clock' or 'curfew'), with retry spacing and a give-up alert."""
        r = self.repair[kind]
        now = time.time()
        if not force and now - r["last"] < self.repair_retry_sec:
            return
        if not self._can_write():
            self.log(f"SETTINGS: {kind} needs fixing ({reason}) but writes are not possible yet")
            return
        if not force and r["attempts"] >= self.repair_max_attempts:
            if kind not in self.settings_problems:
                self.settings_problems[kind] = reason
                msg = (f"The cat flap's {kind} is still wrong after {r['attempts']} automatic fixes ({reason}). "
                       f"Check the flap is in range of the hub, then press 'Resync clock & curfew'.")
                self.log(f"SETTINGS PROBLEM: {msg}")
                self._mqtt_pub("settings_failed", {"kind": kind, "reason": reason}, retain=False)
                self.ha_post("/api/events/catflap_settings_failed", {"kind": kind, "reason": reason})
                self.ha_post("/api/services/persistent_notification/create", {
                    "title": "Cat flap settings didn't stick", "message": msg,
                    "notification_id": f"catflap_settings_{kind}"})
                self.push_settings_sensor()
            return
        r["attempts"] = 0 if force else r["attempts"] + 1
        r["last"] = now
        r["reason"] = reason
        self.log(f"SETTINGS: fixing {kind} ({reason})")
        if kind == "clock":
            self._queue_clock_sync()
        else:
            self._queue_curfew_program()
        self.push_settings_sensor()

    def _settings_ok(self, kind: str) -> None:
        r = self.repair[kind]
        was_problem = self.settings_problems.pop(kind, None)
        if r["attempts"] or was_problem:
            self.log(f"SETTINGS: {kind} confirmed correct")
            if was_problem:
                self.ha_post("/api/services/persistent_notification/dismiss",
                             {"notification_id": f"catflap_settings_{kind}"})
        r["attempts"] = 0
        r["reason"] = None
        self.push_settings_sensor()

    def resync_settings(self, reason: str, force: bool = False) -> None:
        if self.keep_clock_synced:
            self._repair("clock", reason, force=force)
        if self.enforce_curfew:
            self._repair("curfew", reason, force=force)

    def check_curfew_schedule(self) -> None:
        """Compare the schedule the flap last reported with the one we want."""
        c = self.state.get("curfew")
        if not self.enforce_curfew or not c:
            return
        want = (self.fallback_lock, self.fallback_unlock)
        have = (c.get("lock_time"), c.get("unlock_time"))
        if have != want:
            self._repair("curfew", f"flap has {have[0]} -> {have[1]}, want {want[0]} -> {want[1]}")
        elif self.state.get("lock_mode") == "Curfew" and c.get("state_code") != 2:
            self._repair("curfew", f"flap curfew is {c.get('state')} while lock mode is Curfew")
        else:
            self._settings_ok("curfew")

    def check_flap_clock(self, flap_hhmm: Optional[str], host_hhmm: str, tolerance: Optional[int] = None) -> None:
        if not flap_hhmm or "?" in flap_hhmm:
            return
        off = self._offset_min(flap_hhmm, host_hhmm)
        self.state["clock_offset_min"] = off
        if not self.keep_clock_synced:
            return
        if abs(off) > (self.clock_tolerance_min if tolerance is None else tolerance):
            self._repair("clock", f"flap clock {flap_hhmm} vs real {host_hhmm} ({off:+d} min)")
        else:
            self._settings_ok("clock")

    def check_daily_clock_sync(self, now: Optional[float] = None) -> None:
        if not self.keep_clock_synced or not self.daily_clock_sync:
            return
        lt = time.localtime(time.time() if now is None else now)
        today = time.strftime("%Y-%m-%d", lt)
        if time.strftime("%H:%M", lt) >= self.daily_clock_sync and self.state.get("last_daily_clock_sync") != today:
            if not self._can_write():
                return
            self.state["last_daily_clock_sync"] = today
            self._save_state()
            self.log("SETTINGS: daily clock sync")
            self._queue_clock_sync()

    def push_settings_sensor(self) -> None:
        problem = bool(self.settings_problems)
        attrs = {
            "problems": dict(self.settings_problems),
            "clock_offset_min": self.state.get("clock_offset_min"),
            "wanted_curfew": f"{self.fallback_lock} -> {self.fallback_unlock}" if self.enforce_curfew else None,
            "flap_curfew": (lambda c: f"{c['lock_time']} -> {c['unlock_time']} ({c.get('state')})" if c else None)(self.state.get("curfew")),
            "fixing": [k for k, r in self.repair.items() if r["attempts"]],
            "queued_writes": len(self.write_queue) + (1 if self.write_in_flight else 0),
        }
        self._mqtt_pub("settings/state", "ON" if problem else "OFF", retain=True)
        self._mqtt_pub("settings/attrs", attrs, retain=True)
        if self.state.get("clock_offset_min") is not None:
            self._mqtt_pub("clock_offset/state", self.state["clock_offset_min"], retain=True)

    # ---- Protocol decoding & keystream auto-learning ----

    def _fmt_event(self, pet: str, direction: str, t: Optional[str] = None) -> str:
        if pet == "unknown":
            base = {"out": "A pet went out", "in": "A pet came in",
                    "tried to go out": "A pet tried to go out",
                    "looked in": "A pet looked in"}.get(direction, f"A pet {direction}")
        else:
            base = f"{pet} {direction}"
        return f"{base} · {t[:5]}" if t else base

    def _emit_pet(self, t: str, direction: str, slot: Optional[int], flap_time: str) -> None:
        pet = self.pets.get(slot, f"slot_{slot}" if slot is not None else "unknown")
        inferred = False
        if direction == "out" and self._in_curfew_now(t[:5]) and self.state.get("lock_mode") in ("Curfew", "Keep In", "Locked"):
            direction = "tried to go out"
        loc = self.state.setdefault("location", {})
        since = self.state.setdefault("since", {})
        if slot is None:
            want = "outside" if direction == "in" else "inside"
            cands = [p for p, where in loc.items() if where == want]
            if len(cands) == 1:
                pet, inferred = cands[0], True
            elif direction == "out":
                self.pending_unknown_exits = min(self.pending_unknown_exits + 1, max(1, len(self.pets)))
        if pet != "unknown" and direction in ("in", "out"):
            loc[pet] = "outside" if direction == "out" else "inside"
            since[pet] = t
        ev = {"pet": pet, "direction": direction, "flap_time": flap_time, "inferred": inferred, "time": t}
        self.state["last_event"] = ev
        self._save_state()
        ev_str = self._fmt_event(pet, direction, t)
        self.log(f"EVENT: {ev_str} (flap {flap_time}{', inferred' if inferred else ''})")
        ev_attrs = {**ev, "friendly_name": "Cat flap last event", "icon": "mdi:door"}
        self._mqtt_pub("event", ev, retain=False)
        self._mqtt_pub("last_event/state", ev_str, retain=True)
        self._mqtt_pub("last_event/attrs", ev_attrs, retain=True)
        self.ha_post("/api/events/catflap_event", ev)
        self.ha_post("/api/states/sensor.catflap_last_event", {"state": ev_str, "attributes": ev_attrs})
        if pet != "unknown" and direction in ("in", "out"):
            self._push_pet(pet, loc.get(pet, "unknown"), t, inferred=inferred)

    def _observe_clock_key(self, hdr: str, k: Dict[int, int], b: bytes, t: str) -> bool:
        """Learn or cross-check k[11]/k[12] from a frame whose bytes 11..12 are HH:MM.

        Skips frames within 2 minutes of the top of the hour to avoid clock-drift mismatches.
        Marks the session key verified only after k[11] agrees across both an even and an odd
        host hour, which mathematically detects any ±1 hour timezone/DST/drift offset.
        """
        hr, mn = int(t[:2]), int(t[3:5])
        if mn < 2 or mn >= 58:
            return False
        if self.key_verified.get(hdr) and 11 in k and 12 in k:
            return False
        cand_k11 = b[11] ^ hr
        cand_k12 = b[12] ^ mn
        if 11 not in k:
            k[11] = cand_k11
            k[12] = cand_k12
            self.key_hours[hdr] = [hr]
            self.key_verified[hdr] = False
            return True
        if k[11] == cand_k11:
            hrs = self.key_hours.setdefault(hdr, [])
            changed = False
            if hr not in hrs:
                hrs.append(hr)
                changed = True
            if not self.key_verified.get(hdr) and len({h % 2 for h in hrs}) >= 2:
                self.key_verified[hdr] = True
                self.log(f"Verified session {hdr} clock key across hours {hrs}")
                changed = True
            return changed
        # Mismatch: previous k[11] does not agree with this hour (wrong TZ or drifted clock)
        self.log(
            f"WARNING: Session {hdr} clock key mismatch at {t[:5]} — "
            f"refusing writes until verified (check TZ and run flapctl.py synctime)"
        )
        k[11] = cand_k11
        k[12] = cand_k12
        self.key_hours[hdr] = [hr]
        self.key_verified[hdr] = False
        if hdr in self.chk12 and all(i in k for i in (4, 5, 6, 7, 8, 9, 11)):
            kx = self.chk12[hdr] ^ 0x2C
            for i in (4, 5, 6, 7, 8, 9, 11):
                kx ^= k[i]
            k[10] = kx
        return True

    def _learn_key(self, hdr: str, b: bytes, t: str) -> Optional[Dict[int, int]]:
        k = self.sessions.setdefault(hdr, {})
        changed = False
        if 4 not in k:
            k[4] = b[4] ^ (len(b) - 2)
            k[5] = b[5] ^ 0x84
            k[8] = b[8]
            changed = True
        if len(b) == 24:
            # 24B movement trigger is always reg 1024 (0x0400), rlen = 13, byte 11=HH, byte 12=MM.
            for idx, plain in ((6, 0x04), (7, 0x00), (9, 13)):
                if idx not in k:
                    k[idx] = b[idx] ^ plain
                    changed = True
            if self._observe_clock_key(hdr, k, b, t):
                changed = True
        if len(b) == 12:
            xr = 0
            for v in b[4:]:
                xr ^= v
            if self.chk12.get(hdr) != xr:
                self.chk12[hdr] = xr
                changed = True
        # Cross-check k[11] against reg 33 (hourly battery + clock) once reg/rlen keys are known
        if len(b) in (14, 16) and all(i in k for i in (6, 7, 9)):
            reg = ((b[6] ^ k[6]) << 8) | (b[7] ^ k[7])
            rlen = b[9] ^ k[9]
            if reg == 33 and rlen in (3, 5):
                # Mask off high bit on minute byte before clock observation
                b_clock = bytearray(b)
                b_clock[12] = ((b[12] ^ k[12]) & 0x7F) ^ k[12] if 12 in k else b[12]
                if self._observe_clock_key(hdr, k, bytes(b_clock), t):
                    changed = True
        # Solve k[10] from XOR(plain[4..11]) == 0x2c whenever chk12 and k[4..9, 11] are known
        if hdr in self.chk12 and all(i in k for i in (4, 5, 6, 7, 8, 9, 11)):
            kx = self.chk12[hdr] ^ 0x2C
            for i in (4, 5, 6, 7, 8, 9, 11):
                kx ^= k[i]
            if k.get(10) != kx:
                k[10] = kx
                changed = True
        if changed:
            self.active_hdr = hdr
            self._save_state()
            self.log(
                f"Learned session {hdr}: keys={sorted(k.keys())} "
                f"chk12={self.chk12.get(hdr)} verified={self.key_verified.get(hdr, False)}"
            )
            self.push_key_to_esp(hdr)
        return k if all(i in k for i in (4, 5, 6, 7, 8, 9)) else None

    def handle_stat_line(self, line: str) -> None:
        self.log(line)
        if "cmd-err " in line:
            err = line.split("cmd-err ", 1)[1].strip() or "esp32 error"
            self._fail_lock_cmd(err)
            return
        m_ver = re.search(r"\bHUB (?:ver|ota-current|ota-newer|ota-nocontact) (\S+)", line)
        if m_ver:
            ver = m_ver.group(1)
            if self.state.get("esp_fw_ver") != ver:
                self.state["esp_fw_ver"] = ver
                self._save_state()
            return
        if "HUB boot-reset-reason " in line or ("HUB key " in line and "valid=0" in line):
            if self.active_hdr:
                self.push_key_to_esp(self.active_hdr)
            return
        if "txcmd-ack" in line:
            if self._write_acked():
                return
            self.cmd_status = "acked"
            self.push_lock_sensor()
            return
        if "txcmd " in line:
            self.cmd_status = "transmitted"
            self.push_lock_sensor()
            return

        m = re.search(r"HUB .* data ([0-9a-f]+)$", line)
        if not m:
            return
        b = bytes.fromhex(m.group(1))
        if len(b) < 12 or b[0] != 0x01:
            return
        t = time.strftime("%H:%M:%S")
        hdr = b[2:4].hex()
        k = self._learn_key(hdr, b, t)
        if not k or b[4] != ((len(b) - 2) ^ k[4]):
            return

        reg = ((b[6] ^ k[6]) << 8) | (b[7] ^ k[7])
        rlen = b[9] ^ k[9]

        # 24B movement trigger (reg 1024, rlen 13)
        if len(b) == 24 and reg == 1024 and rlen == 13:
            hr = (b[11] ^ k[11]) if 11 in k else 99
            mn = (b[12] ^ k[12]) if 12 in k else 99
            self.last24_time = f"{hr:02d}:{mn:02d}" if hr < 24 and mn < 60 else "??:??"
            self.last24_dir = (b[13] ^ k[13]) if 13 in k else None
            if self.key_verified.get(hdr):
                self.check_flap_clock(self.last24_time, t[:5], tolerance=max(15, self.clock_tolerance_min))
            return

        # 5s dedup per body (prune stale entries to bound memory)
        now = time.time()
        if len(self.seen_dedup) > 64:
            self.seen_dedup = {body: ts for body, ts in self.seen_dedup.items() if (now - ts) < 60.0}
        if (now - self.seen_dedup.get(b[4:], -999)) < 5.0:
            return
        self.seen_dedup[b[4:]] = now

        # 12B Lock Mode (reg 36)
        if len(b) == 12 and reg == 36 and rlen == 1 and 10 in k:
            code = b[10] ^ k[10]
            if code in LOCK_MODES:
                mode = LOCK_MODES[code]
                self.state["lock_mode"] = mode
                self._save_state()
                self.log(f"LOCK MODE -> {mode} (code {code})")
                if self.pending_cmd_target and mode != self.pending_cmd_target:
                    self._fail_lock_cmd(f"flap reported {mode} instead of {self.pending_cmd_target}")
                    return
                self.pending_cmd_target = None
                self.pending_cmd_deadline = 0.0
                self.cmd_status = "confirmed"
                self.push_lock_sensor()
                self.sync_ha_select(mode)
            return

        # 14B/16B Battery + Clock (reg 33)
        if reg == 33 and rlen in (3, 5) and 10 in k and 11 in k:
            adc = b[10] ^ k[10]
            hr = b[11] ^ k[11]
            mn = ((b[12] ^ k[12]) & 0x7F) if 12 in k else 0
            volts = round(2.1075 + adc * 0.0225, 2)
            pct = max(0, min(100, round((volts - 4.4) / 1.6 * 100)))
            clock = f"{hr:02d}:{mn:02d}" if hr < 24 and mn < 60 else None
            prev_adc = (self.state.get("battery") or {}).get("adc")
            self.state["battery"] = {"volts": volts, "pct": pct, "adc": adc, "clock": clock, "time": t}
            self.log(f"BATTERY {volts:.2f}V ({pct}%, adc={adc}) clock={clock}")
            if prev_adc is not None and adc - prev_adc >= 20:
                # ~0.45 V jump: new batteries. The flap has just forgotten its clock and curfew.
                self.log(f"SETTINGS: battery change detected (adc {prev_adc} -> {adc})")
                self.resync_settings("battery change", force=True)
            else:
                self.check_flap_clock(clock, t[:5])
            if rlen == 5 and len(b) >= 16 and 13 in k:
                code = b[13] ^ k[13]
                if code in LOCK_MODES:
                    self.state["lock_mode"] = LOCK_MODES[code]
                    self.push_lock_sensor()
            self._save_state()
            self.push_battery_sensor()
            return

        # 17B Curfew Schedule (reg 519, rlen 6)
        if len(b) == 17 and reg == 519 and rlen == 6 and all(i in k for i in (10, 11, 12, 13)):
            st_code = b[10] ^ k[10]
            fh, fm, th = b[11] ^ k[11], b[12] ^ k[12], b[13] ^ k[13]
            tm = (b[14] ^ k[14]) if 14 in k else 0
            if fh < 24 and fm < 60 and th < 24 and tm < 60:
                self.state["curfew"] = {
                    "state_code": st_code,
                    "state": CURFEW_STATES.get(st_code, str(st_code)),
                    "lock_time": f"{fh:02d}:{fm:02d}",
                    "unlock_time": f"{th:02d}:{tm:02d}",
                }
                self._save_state()
                self.log(f"CURFEW -> {self.state['curfew']['state']} ({fh:02d}:{fm:02d} -> {th:02d}:{tm:02d})")
                self.check_curfew_schedule()
                self.push_all_ha()
            return

        # 27B Hourly Curfew Telemetry (reg 634)
        if len(b) == 27 and reg == 634 and rlen == 16 and 10 in k:
            val = b[10] ^ k[10]
            self.state["flap_curfew"] = "open" if val == 0x02 else "locked"
            self._save_state()
            self.push_all_ha()
            return

        # 14B Named pet follow-up (reg 528 + 3*(slot-1))
        if len(b) == 14 and reg >= 528 and (reg - 528) % 3 == 0 and rlen == 3:
            slot = ((reg - 528) // 3) + 1
            pet = self.pets.get(slot, f"slot_{slot}")
            dir_byte = self.last24_dir if self.last24_dir is not None else ((b[12] ^ k[12]) if 12 in k else 0x61)
            low = dir_byte & 0x0F
            if low in (0, 5):
                direction = "looked in"
            elif low == 2:
                direction = "out"
            elif self.toggle_on_in:
                blocked = self.state.get("lock_mode") in ("Keep In", "Locked") or (
                    self.state.get("lock_mode") == "Curfew" and self._in_curfew_now(t[:5])
                )
                if blocked:
                    direction = "in"
                    self.pending_unknown_exits = 0
                elif self.state.get("location", {}).get(pet) == "inside":
                    if self.pending_unknown_exits > 0:
                        self.pending_unknown_exits -= 1
                        direction = "in"
                    else:
                        direction = "out"
                else:
                    direction = "in"
            else:
                direction = "in"
            self._emit_pet(t, direction, slot, self.last24_time or "??:??")
            return

        # 20B Unknown pet exit (reg 621)
        if len(b) == 20 and reg == 621 and rlen == 9 and 10 in k and 11 in k:
            hr, mn = b[10] ^ k[10], b[11] ^ k[11]
            if hr < 24:
                self._emit_pet(t, "out", None, f"{hr:02d}:{mn:02d}" if mn < 60 else f"{hr:02d}:??")

    def _start_ota_server(self) -> None:
        ota_dir = self.cfg.get("ota_dir", "./ota")
        baked_fw_dir = self.cfg.get("firmware_dir", "/app/firmware")
        ota_port = int(self.cfg.get("ota_port", 8000))
        os.makedirs(ota_dir, exist_ok=True)
        bridge = self

        def find_fw(name: str) -> Optional[str]:
            base = os.path.basename(name)
            for d in (ota_dir, baked_fw_dir):
                p = os.path.join(d, base)
                if os.path.isfile(p):
                    return p
            return None

        def fw_version() -> str:
            vp = find_fw("ver.txt")
            if vp:
                try:
                    with open(vp) as f:
                        return f.read().strip()
                except Exception:
                    pass
            return "1.0.0"

        class OtaHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def _send_bytes(self, code: int, ctype: str, body: bytes, delay: float = 0.0):
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                self.wfile.flush()
                if delay > 0:
                    time.sleep(delay)
                self.wfile.write(body)

            def do_GET(self):
                path = self.path.split("?")[0]
                if path in ("/", "/index.html"):
                    ver = html.escape(fw_version())
                    has_merged = find_fw("sureflap_hub_merged.bin") is not None
                    has_ota = find_fw("sureflap_hub.bin") is not None
                    pets_html = "".join(
                        f"<li><b>{html.escape(p)}</b>: {html.escape(str(bridge.state.get('location', {}).get(p, 'unknown')))}</li>"
                        for p in bridge.pets.values()
                    ) or "<li>None configured</li>"
                    batt = bridge.state.get("battery") or {}
                    batt_str = f"{batt.get('volts', '?')} V ({batt.get('pct', '?')}%)" if batt else "waiting..."
                    esp_ip_esc = html.escape(bridge.esp_ip or "waiting for ESP32...")
                    esp_ver_esc = html.escape(str(bridge.state.get("esp_fw_ver") or "unknown"))
                    hdr_esc = html.escape(bridge.active_hdr or "learning...")
                    lock_esc = html.escape(str(bridge.state.get("lock_mode", "Unknown")))
                    curf_esc = html.escape(str(bridge.state.get("flap_curfew", "unknown")))
                    flash_block = (
                        "<p>Plug an <b>ESP32-C5</b> into this computer via USB and click install (Chrome/Edge over localhost or HTTPS):</p>"
                        "<esp-web-install-button manifest='/manifest.json'>"
                        "<button slot='activate' class='btn green'>Install SureFlap Hub (" + ver + ")</button>"
                        "</esp-web-install-button>"
                        "<p class='muted'>On plain HTTP LAN (where browsers block Web Serial), flash via Docker:<br>"
                        "<code>docker exec -it sureflap-bridge esptool.py --chip esp32c5 write_flash 0x0 /app/firmware/sureflap_hub_merged.bin</code></p>"
                        if has_merged
                        else "<p class='muted'>No pre-built merged binary found in <code>/app/firmware</code> or <code>/data/ota</code> yet. Build via <code>docker compose --profile build run --rm firmware-builder</code>.</p>"
                    )
                    ota_btn = (
                        "<form method='POST' action='/api/ota'><button class='btn'>Trigger Wireless OTA on ESP32 (" + esp_ip_esc + ")</button></form>"
                        if (has_ota and bridge.esp_ip)
                        else "<p class='muted'>" + ("Waiting for ESP32-C5 to connect before OTA can be triggered." if has_ota else "No OTA binary available.") + "</p>"
                    )
                    page_html = f"""<!doctype html><html><head><meta charset='utf-8'>
<meta name='viewport' content='width=device-width,initial-scale=1'>
<title>SureFlap ESP32-C5 Local Hub</title>
<script type='module' src='https://unpkg.com/esp-web-tools@10.1.1/dist/web/install-button.js?module'></script>
<style>
body{{font-family:system-ui,sans-serif;background:#0d1117;color:#e6edf3;max-width:720px;margin:28px auto;padding:0 16px;line-height:1.5}}
.card{{background:#161b22;border:1px solid #30363d;border-radius:12px;padding:18px;margin-bottom:16px}}
h1,h2{{margin-top:0}} .muted{{color:#9198a1;font-size:13px}}
code{{background:#0d1117;padding:2px 6px;border-radius:6px;font-size:12px;word-break:break-all}}
.btn{{background:#1f6feb;color:#fff;border:none;border-radius:8px;padding:10px 16px;font-size:15px;font-weight:600;cursor:pointer}}
.btn.green{{background:#238636}} ul{{padding-left:20px}}
</style></head><body>
<h1>SureFlap ESP32-C5 Local Hub</h1>
<div class='card'><h2>Live Status</h2><ul>
<li><b>ESP32-C5 IP:</b> <code>{esp_ip_esc}</code> · <b>Running FW:</b> <code>{esp_ver_esc}</code> · <b>Session:</b> <code>{hdr_esc}</code></li>
<li><b>Lock mode:</b> {lock_esc} · <b>Curfew:</b> {curf_esc}</li>
<li><b>Battery:</b> {batt_str}</li>
{pets_html}
</ul></div>
<div class='card'><h2>1-Click USB Flasher (ESP32-C5)</h2>{flash_block}
<p class='muted'>After flashing, connect to Wi-Fi AP <b>SureFlap-Hub-Setup</b> and open <code>http://192.168.4.1</code> to enter your Wi-Fi and this server's IP.</p></div>
<div class='card'><h2>Wireless OTA (version <code>{ver}</code>)</h2>{ota_btn}</div>
</body></html>"""
                    self._send_bytes(200, "text/html; charset=utf-8", page_html.encode())
                    return

                if path == "/manifest.json":
                    manifest = {
                        "name": "SureFlap ESP32-C5 Local Hub",
                        "version": fw_version(),
                        "new_install_prompt_erase": True,
                        "builds": [{
                            "chipFamily": "ESP32-C5",
                            "parts": [{"path": "/firmware/sureflap_hub_merged.bin", "offset": 0}],
                        }],
                    }
                    self._send_bytes(200, "application/json", json.dumps(manifest, indent=2).encode())
                    return

                fpath = find_fw(path)
                if not fpath:
                    self.send_response(404)
                    self.end_headers()
                    return
                with open(fpath, "rb") as f:
                    data = f.read()
                ctype = "text/plain" if fpath.endswith(".txt") else "application/octet-stream"
                self._send_bytes(200, ctype, data, delay=0.2 if fpath.endswith(".bin") else 0.0)

            def do_POST(self):
                if self.path.split("?")[0] == "/api/ota":
                    host = bridge._local_ip_for_esp()
                    if not host:
                        hdr_host = self.headers.get("Host", "").split(":")[0].strip()
                        try:
                            socket.inet_aton(hdr_host)
                            if not hdr_host.startswith("127."):
                                host = hdr_host
                        except OSError:
                            pass
                    if not host:
                        self._send_bytes(
                            503,
                            "text/plain; charset=utf-8",
                            b"Cannot determine bridge LAN IPv4 for OTA; set bridge_ip or BRIDGE_IP.\n",
                        )
                        return
                    fname = "sureflap_hub.bin"
                    bridge.send_esp(f"ota http://{host}:{ota_port}/{fname}")
                    self.send_response(303)
                    self.send_header("Location", "/")
                    self.end_headers()
                    return
                self.send_response(404)
                self.end_headers()

            def log_message(self, fmt, *args):
                bridge.log("OTA " + (fmt % args))

        class FastThreadingHTTPServer(http.server.ThreadingHTTPServer):
            def server_bind(self):
                http.server.socketserver.TCPServer.server_bind(self)
                host, port = self.server_address[:2]
                self.server_name = host
                self.server_port = port

        srv = FastThreadingHTTPServer(("0.0.0.0", ota_port), OtaHandler)
        self.ota_server = srv
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.log(f"Web flasher & OTA HTTP server listening on :{ota_port} (ota={ota_dir}, baked={baked_fw_dir})")

    def run(self) -> None:
        if self.cfg.get("ota_enabled"):
            self._start_ota_server()
        if self.mqtt_enabled:
            self._start_mqtt()

        z_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        z_sock.bind(("0.0.0.0", self.zep_port))
        s_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s_sock.bind(("0.0.0.0", self.stat_port))

        self.log(
            f"Bridge listening on UDP {self.zep_port} (ZEP) and {self.stat_port} (status) -> ESP32 "
            f"{self.esp_ip or '(auto-discover)'}:{self.esp_port}"
        )
        if self.active_hdr and self.esp_ip:
            self.push_key_to_esp(self.active_hdr)

        last_poll = 0.0
        last_push = 0.0
        self.check_curfew_schedule()  # e.g. restarted after the flap had already lost its curfew
        while True:
            rlist, _, _ = select.select([z_sock, s_sock], [], [], 0.5)
            for sock in rlist:
                data, addr = sock.recvfrom(4096)
                if sock is s_sock:
                    self.note_esp_ip(addr[0])
                    self.handle_stat_line(data.decode("utf-8", errors="replace").strip())
                elif self.pcap_fp and len(data) > 32 and data[:2] == b"EX":
                    frame = data[32 : 32 + data[31]]
                    ts = time.time()
                    sec, usec = int(ts), int((ts % 1) * 1_000_000)
                    self.pcap_fp.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame)
                    self.pcap_fp.flush()

            now = time.time()
            self.pump_writes(now)
            if now - last_poll >= self.ha_poll_sec:
                last_poll = now
                self.check_cmd_timeout()
                self.poll_ha_lock()
            if now - last_push >= 300.0:
                last_push = now
                self.check_daily_clock_sync(now)
                self.push_all_ha()


def _load_config(path: str) -> dict:
    if path and os.path.isfile(path):
        with open(path) as f:
            cfg = json.load(f)
    else:
        cfg = {}

    # Allow pure environment-variable configuration for zero-file Docker deployments
    if os.environ.get("ESP32_IP"):
        cfg["esp32_ip"] = os.environ["ESP32_IP"]
    if os.environ.get("BRIDGE_IP"):
        cfg["bridge_ip"] = os.environ["BRIDGE_IP"]
    if os.environ.get("STATE_FILE"):
        cfg["state_file"] = os.environ["STATE_FILE"]
    if os.environ.get("LOG_FILE"):
        cfg["log_file"] = os.environ["LOG_FILE"]
    if os.environ.get("TOGGLE_ON_IN"):
        cfg["toggle_on_in"] = os.environ["TOGGLE_ON_IN"].lower() in ("1", "true", "yes")
    if os.environ.get("PETS"):
        pets = {}
        for pair in os.environ["PETS"].split(","):
            if ":" in pair:
                k, v = pair.split(":", 1)
                pets[k.strip()] = v.strip()
        if pets:
            cfg["pets"] = pets
    if os.environ.get("CURFEW_LOCK") or os.environ.get("CURFEW_UNLOCK"):
        cf = cfg.setdefault("curfew_fallback", {})
        if os.environ.get("CURFEW_LOCK"):
            cf["lock_time"] = os.environ["CURFEW_LOCK"]
        if os.environ.get("CURFEW_UNLOCK"):
            cf["unlock_time"] = os.environ["CURFEW_UNLOCK"]
    if os.environ.get("ENFORCE_CURFEW"):
        cfg["enforce_curfew"] = os.environ["ENFORCE_CURFEW"].lower() in ("1", "true", "yes")
    if os.environ.get("KEEP_CLOCK_SYNCED"):
        cfg["keep_clock_synced"] = os.environ["KEEP_CLOCK_SYNCED"].lower() in ("1", "true", "yes")
    if os.environ.get("MQTT_HOST"):
        mq = cfg.setdefault("mqtt", {})
        mq["enabled"] = True
        mq["host"] = os.environ["MQTT_HOST"]
        if os.environ.get("MQTT_PORT"):
            mq["port"] = int(os.environ["MQTT_PORT"])
        if os.environ.get("MQTT_USER"):
            mq["username"] = os.environ["MQTT_USER"]
    if os.environ.get("OTA_ENABLED"):
        cfg["ota_enabled"] = os.environ["OTA_ENABLED"].lower() in ("1", "true", "yes")
    if os.environ.get("OTA_DIR"):
        cfg["ota_dir"] = os.environ["OTA_DIR"]
    return cfg


def main():
    ap = argparse.ArgumentParser(description="SureFlap ESP32-C5 Local Bridge")
    ap.add_argument("-c", "--config", default=os.environ.get("SUREFLAP_CONFIG", "config.json"))
    args = ap.parse_args()
    cfg = _load_config(args.config)
    SureFlapBridge(cfg).run()


if __name__ == "__main__":
    main()
