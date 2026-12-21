"""Single-thread stdlib MQTT runtime bridge for Home Assistant Auto-Discovery & Mesh commands."""
from __future__ import annotations

import collections
import contextlib
import itertools
import json
import logging
import math
import os
import re
import selectors
import socket
import ssl
import struct
import threading
import time
from collections.abc import Callable, Mapping
from typing import Any

from .._native_loader import load_native
from ..mesh_crypto import MeshDevice, is_group_address
from ..miot_spec import infer_brand_manufacturer
from .discovery import (
    _BASE_BLE_BUTTON_EVENTS,
    _MIBEACON_DYNAMIC_SPECS,
    _NUMBER_DEVICE_CLASSES,
    _UNITLESS_SENSOR_CLASSES,
    base_discovery_doc,
    ble_action_trigger_meta,
    climate_specs_for_dev,
    curtain_specs_for_dev,
    default_curtain_spec,
    encode_discovery_doc,
    event_group_device_class,
    light_specs_for_dev,
    lookup_label_for_val,
    lookup_val_for_label,
    mesh_device_obj,
    prop_binary_device_class,
    prop_entity_category,
    prop_number_mode,
    prop_state_class,
    rescale_mqtt_brightness,
)
from .wire import (
    KEEPALIVE_S,
    PING_INTERVAL_S,
    RECONNECT_S,
    MqttConfig,
    build_mqtt_connect,
    build_mqtt_publish,
    build_mqtt_subscribe,
    node_id_for_did,
    parse_mqtt_packets,
)

_LOGGER = logging.getLogger(__name__)
_ST_U16_BE = struct.Struct(">H")
_NATIVE_TELEMETRY_GATE = getattr(load_native(), "TelemetryGate", None)
_DEFAULT_TELEMETRY_KEYS = frozenset(
    {
        "temperature",
        "humidity",
        "illuminance",
        "battery",
        "pressure",
        "power",
        "voltage",
        "current",
        "co2",
        "pm25",
        "pm10",
        "voc",
        "tvoc",
        "distance",
        "occupancy_distance_m",
        "soil_moisture",
        "moisture",
        "conductivity",
    }
)


class HaMqttBridge:
    """Single-thread stdlib MQTT client publishing HA Auto-Discovery & receiving Mesh commands."""

    def __init__(
        self,
        config: Mapping[str, Any] | MqttConfig,
        *,
        on_mesh_command: Callable[[str, int, int, object], None] | None = None,
        on_connect: Callable[[], None] | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._cfg: dict[str, Any] = MqttConfig.from_mapping(config).to_dict() if isinstance(config, MqttConfig) else dict(config)
        self._on_mesh_command = on_mesh_command
        self._on_connect = on_connect
        self._queue: collections.deque[tuple[str, bytes, bool]] = collections.deque(maxlen=512)
        # Dedicated discovery stores immune to state queue maxlen eviction:
        #   _discovered: (node, ent_key) -> cfg_topic
        #   _discovery_docs: cfg_topic -> payload_bytes
        #   _pending_discovery: cfg_topic -> payload_bytes (empty bytes clears retained config in HA)
        self._discovered: dict[tuple[str, str], str] = {}
        self._discovery_docs: dict[str, bytes] = {}
        self._pending_discovery: collections.OrderedDict[str, bytes] = collections.OrderedDict()
        self._last_retained_state: collections.OrderedDict[str, bytes] = collections.OrderedDict()
        self._ble_nodes_lru: collections.OrderedDict[str, None] = collections.OrderedDict()
        self._node_to_did: dict[str, str] = {}
        self._node_spec_props: dict[tuple[str, int, int], object] = {}
        self._node_curtain_specs: dict[str, list[dict[str, Any]]] = {}
        self._node_light_specs: dict[str, list[dict[str, Any]]] = {}
        self._node_climate_specs: dict[str, list[dict[str, Any]]] = {}
        self._node_climate_on: dict[tuple[str, int], bool] = {}
        self._node_ble_event_types: dict[str, list[str]] = {}
        self._node_ble_room: dict[str, str] = {}
        self._node_disc_sig: dict[str, tuple] = {}
        self._telemetry_gate = _NATIVE_TELEMETRY_GATE(1024, 60.0) if _NATIVE_TELEMETRY_GATE is not None else None
        self._stop = threading.Event()
        self._wake_w: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self.connected: bool = False
        self.published: int = 0
        self.commands_rx: int = 0
        self.last_error: str = ""

    def update_config(self, config: Mapping[str, Any] | MqttConfig) -> None:
        """Apply new MQTT configuration, reset discovery/state caches, and restart if enabled."""
        with self._lock:
            self._cfg = MqttConfig.from_mapping(config).to_dict() if isinstance(config, MqttConfig) else dict(config)
            self._discovered.clear()
            self._discovery_docs.clear()
            self._pending_discovery.clear()
            self._last_retained_state.clear()
            self._ble_nodes_lru.clear()
            self._node_to_did.clear()
            self._node_spec_props.clear()
            self._queue.clear()
            self._node_curtain_specs.clear()
            self._node_light_specs.clear()
            self._node_climate_specs.clear()
            self._node_climate_on.clear()
            self._node_ble_event_types.clear()
            self._node_ble_room.clear()
            self._node_disc_sig.clear()
            if self._telemetry_gate is not None:
                self._telemetry_gate.clear()
            enabled = bool(self._cfg.get("enabled") and self._cfg.get("host"))
        self.stop()
        if enabled:
            self.start()

    def start(self) -> None:
        """Start the background MQTT worker thread when enabled and configured."""
        with self._lock:
            if not self._cfg.get("enabled") or not self._cfg.get("host"):
                return
            if self._thread is not None and self._thread.is_alive():
                return
            stop_evt = threading.Event()
            self._stop = stop_evt
            self._thread = threading.Thread(target=self._run_loop, args=(stop_evt,), name="ha-mqtt", daemon=True)
            self._thread.start()

    def _wake_loop(self) -> None:
        w = self._wake_w
        if w is not None:
            with contextlib.suppress(OSError, BlockingIOError):
                w.send(b"\x00")

    def stop(self) -> None:
        """Signal the MQTT worker thread to stop and wait briefly for exit."""
        self._stop.set()
        self._wake_loop()
        t = self._thread
        if t is not None and t.is_alive():
            t.join(timeout=2.0)
        self._thread = None
        self.connected = False

    def _topic_prefixes_locked(self) -> tuple[str, str, str]:
        disc_prefix = str(self._cfg.get("discovery_prefix") or "homeassistant")
        topic_prefix = str(self._cfg.get("topic_prefix") or "esphome_xiaomi_mesh")
        return disc_prefix, topic_prefix, f"{topic_prefix}/bridge/status"

    def _enqueue_state_locked(self, topic: str, payload: bytes, *, retain: bool) -> bool:
        if retain:
            if self._last_retained_state.get(topic) == payload:
                self._last_retained_state.move_to_end(topic)
                return False
            self._last_retained_state[topic] = payload
            self._last_retained_state.move_to_end(topic)
            while len(self._last_retained_state) > 2048:
                self._last_retained_state.popitem(last=False)
        self._queue.append((topic, payload, retain))
        return True

    def _queue_discovery_locked(self, disc_key: tuple[str, str], cfg_topic: str, doc: dict[str, object]) -> None:
        raw_doc = encode_discovery_doc(doc)
        self._discovered[disc_key] = cfg_topic
        self._discovery_docs[cfg_topic] = raw_doc
        self._pending_discovery[cfg_topic] = raw_doc
        self._pending_discovery.move_to_end(cfg_topic)
        while len(self._pending_discovery) > 1024:
            self._pending_discovery.popitem(last=False)
        self._wake_loop()

    def _unregister_node_locked(self, node: str, *, clear_mapping: bool) -> None:
        self._node_disc_sig.pop(node, None)
        self._ble_nodes_lru.pop(node, None)
        self._node_ble_event_types.pop(node, None)
        self._node_ble_room.pop(node, None)
        if clear_mapping:
            self._node_to_did.pop(node, None)
            self._node_curtain_specs.pop(node, None)
            self._node_light_specs.pop(node, None)
            self._node_climate_specs.pop(node, None)
            for k in [key for key in self._node_climate_on if key[0] == node]:
                self._node_climate_on.pop(k, None)
            for k in [key for key in self._node_spec_props if key[0] == node]:
                self._node_spec_props.pop(k, None)
        node_marker = f"/{node}/"
        for st_topic in [t for t in self._last_retained_state if node_marker in t]:
            self._last_retained_state.pop(st_topic, None)
        removed_any = False
        for key in [k for k in self._discovered if k[0] == node]:
            cfg_topic = self._discovered.pop(key)
            self._discovery_docs.pop(cfg_topic, None)
            self._pending_discovery[cfg_topic] = b""
            self._pending_discovery.move_to_end(cfg_topic)
            removed_any = True
        while len(self._pending_discovery) > 1024:
            self._pending_discovery.popitem(last=False)
        if removed_any:
            self._wake_loop()

    def _requeue_all_discovery(self) -> None:
        with self._lock:
            self._last_retained_state.clear()
            if self._telemetry_gate is not None:
                self._telemetry_gate.clear()
            for topic, raw in self._discovery_docs.items():
                self._pending_discovery[topic] = raw
            if self._discovery_docs:
                self._wake_loop()

    def publish_mibeacon_reading(
        self,
        did: str,
        name: str,
        key: str,
        value: object,
        component: str,
        meta: Mapping[str, object],
        *,
        model: str = "Xiaomi MiBeacon",
        room: str = "",
    ) -> None:
        """Publish HA Auto-Discovery (updated on schema/room change) and state for a passive BLE device."""
        with self._lock:
            if not self._cfg.get("enabled"):
                return
            dyn = _MIBEACON_DYNAMIC_SPECS.get(key)
            eff_key = dyn[0] if dyn is not None else key
            eff_comp = dyn[1] if dyn is not None else component
            eff_val: object = value
            if eff_comp == "binary_sensor" and isinstance(eff_val, bool):
                eff_val = "ON" if eff_val else "OFF"

            node = node_id_for_did(did)
            self._ble_nodes_lru[node] = None
            self._ble_nodes_lru.move_to_end(node)
            while len(self._ble_nodes_lru) > 512:
                ev_node, _ = self._ble_nodes_lru.popitem(last=False)
                if ev_node != node:
                    self._unregister_node_locked(ev_node, clear_mapping=False)
            disc_prefix, topic_prefix, avail_topic = self._topic_prefixes_locked()
            state_topic = f"{topic_prefix}/ble/{node}/{eff_key}"
            is_event = eff_key == "action"
            disc_key = (node, f"ble_{eff_key}")
            clean_room = str(room or "").strip()
            prev_room = self._node_ble_room.get(node, "")
            if clean_room != prev_room:
                self._node_ble_room[node] = clean_room
                for dkey, dtopic in self._discovered.items():
                    if dkey[0] != node:
                        continue
                    raw_old = self._discovery_docs.get(dtopic)
                    if not raw_old:
                        continue
                    with contextlib.suppress(ValueError, TypeError):
                        parsed = json.loads(raw_old.decode("utf-8"))
                        if isinstance(parsed, dict) and isinstance(parsed.get("device"), dict):
                            if clean_room:
                                parsed["device"]["suggested_area"] = clean_room
                            else:
                                parsed["device"].pop("suggested_area", None)
                            raw_new = encode_discovery_doc(parsed)
                            self._discovery_docs[dtopic] = raw_new
                            self._pending_discovery[dtopic] = raw_new
            device_obj: dict[str, object] | None = None

            def _get_device_obj() -> dict[str, object]:
                nonlocal device_obj
                if device_obj is None:
                    device_obj = {
                        "identifiers": [node],
                        "name": name,
                        "manufacturer": infer_brand_manufacturer(model, protocol="mibeacon"),
                        "model": model or "BLE Passive Sensor",
                    }
                    if clean_room:
                        device_obj["suggested_area"] = clean_room
                return device_obj

            if disc_key not in self._discovered:
                if dyn is not None and meta:
                    eff_meta: dict[str, object] = {**dyn[2], **meta}
                elif dyn is not None:
                    eff_meta = dict(dyn[2])
                else:
                    eff_meta = dict(meta or {})
                cfg_topic = f"{disc_prefix}/{eff_comp}/{node}/{eff_key}/config"
                doc = base_discovery_doc(
                    name=f"{name} {eff_key}",
                    unique_id=f"{node}_{eff_key}",
                    state_topic=state_topic,
                    avail_topic=avail_topic,
                    device_obj=_get_device_obj(),
                    **({"force_update": True} if is_event else {}),
                    **eff_meta,
                )
                self._queue_discovery_locked(disc_key, cfg_topic, doc)

            if (
                not is_event
                and eff_comp == "sensor"
                and self._telemetry_gate is not None
                and isinstance(eff_val, (int, float))
                and not isinstance(eff_val, bool)
                and math.isfinite(float(eff_val))
            ):
                dc_str = str(
                    (dyn[2].get("device_class") if dyn is not None else None)
                    or (meta.get("device_class") if meta else None)
                    or ("distance" if eff_key == "occupancy_distance_m" else (eff_key if eff_key in _DEFAULT_TELEMETRY_KEYS else ""))
                ).strip().lower()
                if dc_str and not self._telemetry_gate.should_emit(
                    state_topic, dc_str, float(eff_val), time.monotonic()
                ):
                    if self._pending_discovery:
                        self._wake_loop()
                    return

            enqueued = self._enqueue_state_locked(state_topic, str(eff_val).encode("utf-8"), retain=not is_event)
            if is_event:
                act_str = str(eff_val).strip() or "single"
                ev_types = self._node_ble_event_types.setdefault(node, list(_BASE_BLE_BUTTON_EVENTS))
                ev_disc_key = (node, "ble_button_event")
                ev_cfg_topic = f"{disc_prefix}/event/{node}/button/config"
                ev_state_topic = f"{topic_prefix}/ble/{node}/button_event"
                types_changed = False
                if act_str not in ev_types and len(ev_types) < 32:
                    ev_types.append(act_str)
                    types_changed = True
                if ev_disc_key not in self._discovered or types_changed:
                    ev_doc = base_discovery_doc(
                        name=f"{name} button",
                        unique_id=f"{node}_button_event",
                        state_topic=ev_state_topic,
                        avail_topic=avail_topic,
                        device_obj=_get_device_obj(),
                        device_class="button",
                        event_types=list(ev_types),
                    )
                    self._queue_discovery_locked(ev_disc_key, ev_cfg_topic, ev_doc)
                self._enqueue_state_locked(
                    ev_state_topic,
                    json.dumps({"event_type": act_str}, separators=(",", ":")).encode("utf-8"),
                    retain=False,
                )
                enqueued = True
                safe_act = re.sub(r"[^a-zA-Z0-9_]", "_", act_str).strip("_") or "act"
                trig_key = (node, f"ble_trig_{safe_act}")
                if trig_key not in self._discovered and act_str in ev_types:
                    trig_type, trig_subtype = ble_action_trigger_meta(act_str)
                    trig_topic = f"{disc_prefix}/device_automation/{node}/action_{safe_act}/config"
                    trig_doc: dict[str, object] = {
                        "automation_type": "trigger",
                        "type": trig_type,
                        "subtype": trig_subtype,
                        "topic": state_topic,
                        "payload": act_str,
                        "device": _get_device_obj(),
                    }
                    self._queue_discovery_locked(trig_key, trig_topic, trig_doc)
            if enqueued or self._pending_discovery:
                self._wake_loop()

    def _register_mesh_device_locked(self, dev: MeshDevice, *, force: bool = False) -> None:
        if not self._cfg.get("enabled") or not dev.saved or dev.pri_address <= 0:
            return
        node = node_id_for_did(dev.did)
        disc_prefix, topic_prefix, avail_topic = self._topic_prefixes_locked()
        is_grp = bool(dev.is_group or is_group_address(dev.pri_address))
        sig = (
            dev.did,
            dev.name,
            dev.model,
            dev.category,
            dev.pri_address,
            dev.ele_num,
            id(dev.spec),
            is_grp,
            dev.proto,
            dev.learned_proto,
            dev.room,
            disc_prefix,
            topic_prefix,
        )
        if not force and self._node_disc_sig.get(node) == sig and self._node_to_did.get(node) == dev.did:
            return
        self._node_to_did[node] = dev.did
        if force:
            self._node_curtain_specs.pop(node, None)
            self._node_light_specs.pop(node, None)
            self._node_climate_specs.pop(node, None)
            self._node_ble_event_types.pop(node, None)
            self._node_ble_room.pop(node, None)
            for k in [key for key in self._node_climate_on if key[0] == node]:
                self._node_climate_on.pop(k, None)
            for k in [key for key in self._node_spec_props if key[0] == node]:
                self._node_spec_props.pop(k, None)
        device_obj = mesh_device_obj(node, dev)
        dev_label = dev.name or dev.did

        desired: dict[tuple[str, str], tuple[str, bytes]] = {}
        if dev.category in ("light", "dimmer", "cct_light", "rgb_light"):
            lspecs = light_specs_for_dev(dev)
            self._node_light_specs[node] = lspecs
            for idx, ls in enumerate(lspecs):
                ls_siid = int(ls["siid"])
                ent_key = "mesh_light" if idx == 0 else f"mesh_light_s{ls_siid}"
                disc_sub = "light" if idx == 0 else ent_key
                uid = f"{node}_light" if idx == 0 else f"{node}_{ent_key}"
                base_topic = f"{topic_prefix}/mesh/{node}" if idx == 0 else f"{topic_prefix}/mesh/{node}/light_s{ls_siid}"
                _bri_lo, bri_hi = ls["brightness_range"]
                ct_lo, ct_hi = ls["color_temp_range"]
                color_modes: list[str] = []
                if ls["color_temp_piid"] is not None:
                    color_modes.append("color_temp")
                if ls["color_piid"] is not None:
                    color_modes.append("rgb")
                if not color_modes:
                    color_modes.append("brightness" if ls["brightness_piid"] is not None else "onoff")
                light_extra: dict[str, object] = {
                    "schema": "json",
                    "command_topic": f"{base_topic}/set",
                    "supported_color_modes": color_modes,
                }
                if ls["brightness_piid"] is not None:
                    light_extra["brightness"] = True
                    light_extra["brightness_scale"] = bri_hi
                else:
                    light_extra["brightness"] = False
                if "color_temp" in color_modes:
                    light_extra["color_temp_kelvin"] = True
                    light_extra["min_kelvin"] = ct_lo
                    light_extra["max_kelvin"] = ct_hi
                if ls["effects"] and ls["mode_piid"] is not None:
                    light_extra["effect"] = True
                    light_extra["effect_list"] = [lbl for _v, lbl in ls["effects"]]
                if is_grp:
                    light_extra["optimistic"] = True
                ent_name = dev_label if len(lspecs) == 1 else f"{dev_label} Light {idx + 1}"
                doc = base_discovery_doc(
                    name=ent_name,
                    unique_id=uid,
                    state_topic=f"{base_topic}/state",
                    avail_topic=avail_topic,
                    device_obj=device_obj,
                    **light_extra,
                )
                desired[(node, ent_key)] = (
                    f"{disc_prefix}/light/{node}/{disc_sub}/config",
                    encode_discovery_doc(doc),
                )
        elif dev.category == "curtain":
            cspecs = curtain_specs_for_dev(dev)
            self._node_curtain_specs[node] = cspecs
            for idx, cspec in enumerate(cspecs):
                c_siid = int(cspec["siid"])
                ent_key = "mesh_cover" if idx == 0 else f"mesh_cover_s{c_siid}"
                uid = f"{node}_cover" if idx == 0 else f"{node}_cover_s{c_siid}"
                cmd_sub = "cover" if idx == 0 else f"cover_s{c_siid}"
                pos_sub = "cover_pos" if idx == 0 else f"cover_pos_s{c_siid}"
                ent_name = dev_label if len(cspecs) == 1 else f"{dev_label} Ch{idx + 1}"
                cover_doc: dict[str, object] = {
                    "name": ent_name,
                    "unique_id": uid,
                    "availability_topic": avail_topic,
                    "device": device_obj,
                    "device_class": "window" if cspec["device_class"] == "window" else "curtain",
                    "command_topic": f"{topic_prefix}/mesh/{node}/{cmd_sub}/set",
                    "payload_open": "OPEN",
                    "payload_close": "CLOSE",
                    "payload_stop": "STOP",
                }
                if cspec["current_position_piid"] is not None or cspec["target_position_piid"] is not None:
                    cover_doc["position_topic"] = f"{topic_prefix}/mesh/{node}/{cmd_sub}/position"
                    cover_doc["position_open"] = 100
                    cover_doc["position_closed"] = 0
                if cspec["target_position_piid"] is not None:
                    cover_doc["set_position_topic"] = f"{topic_prefix}/mesh/{node}/{pos_sub}/set"
                if cspec["status_piid"] is not None:
                    cover_doc["state_topic"] = f"{topic_prefix}/mesh/{node}/{cmd_sub}/state"
                    cover_doc["state_open"] = "open"
                    cover_doc["state_closed"] = "closed"
                    cover_doc["state_opening"] = "opening"
                    cover_doc["state_closing"] = "closing"
                    cover_doc["state_stopped"] = "stopped"
                if is_grp:
                    cover_doc["optimistic"] = True
                desired[(node, ent_key)] = (
                    f"{disc_prefix}/cover/{node}/{ent_key}/config",
                    encode_discovery_doc(cover_doc),
                )
        elif dev.category == "climate":
            clspecs = climate_specs_for_dev(dev)
            self._node_climate_specs[node] = clspecs
            for idx, cl in enumerate(clspecs):
                cl_siid = int(cl["siid"])
                ent_key = "mesh_climate" if idx == 0 else f"mesh_climate_s{cl_siid}"
                uid = f"{node}_climate" if idx == 0 else f"{node}_climate_s{cl_siid}"
                sfx = "" if idx == 0 else f"_s{cl_siid}"
                ent_name = dev_label if len(clspecs) == 1 else f"{dev_label} Ch{idx + 1}"
                t_min, t_max, t_step = cl["temp_range"]
                cl_doc: dict[str, object] = {
                    "name": ent_name,
                    "unique_id": uid,
                    "availability_topic": avail_topic,
                    "device": device_obj,
                    "temperature_unit": "C",
                    "min_temp": t_min,
                    "max_temp": t_max,
                    "temp_step": t_step,
                }
                mode_labels = [lbl for _v, lbl in cl["hvac_modes"]]
                if cl["on_piid"] is not None and "off" not in mode_labels:
                    mode_labels = ["off", *mode_labels]
                if not mode_labels and cl["on_piid"] is not None:
                    mode_labels = ["off", "heat"]
                if cl["mode_piid"] is not None or cl["on_piid"] is not None:
                    cl_doc["modes"] = mode_labels
                    cl_doc["mode_command_topic"] = f"{topic_prefix}/mesh/{node}/climate_mode{sfx}/set"
                    cl_doc["mode_state_topic"] = f"{topic_prefix}/mesh/{node}/climate_mode{sfx}/state"
                if cl["target_temp_piid"] is not None:
                    cl_doc["temperature_command_topic"] = f"{topic_prefix}/mesh/{node}/climate_temp{sfx}/set"
                    cl_doc["temperature_state_topic"] = f"{topic_prefix}/mesh/{node}/climate_temp{sfx}/state"
                if cl["current_temp_piid"] is not None:
                    cl_doc["current_temperature_topic"] = f"{topic_prefix}/mesh/{node}/climate_cur_temp{sfx}/state"
                if cl["fan_piid"] is not None and cl["fan_modes"]:
                    cl_doc["fan_modes"] = [lbl for _v, lbl in cl["fan_modes"]]
                    cl_doc["fan_mode_command_topic"] = f"{topic_prefix}/mesh/{node}/climate_fan{sfx}/set"
                    cl_doc["fan_mode_state_topic"] = f"{topic_prefix}/mesh/{node}/climate_fan{sfx}/state"
                if is_grp:
                    cl_doc["optimistic"] = True
                desired[(node, ent_key)] = (
                    f"{disc_prefix}/climate/{node}/{ent_key}/config",
                    encode_discovery_doc(cl_doc),
                )
        elif dev.category == "sensor":
            doc = base_discovery_doc(
                name=f"{dev_label} Occupancy",
                unique_id=f"{node}_occupancy",
                state_topic=f"{topic_prefix}/mesh/{node}/occupancy",
                avail_topic=avail_topic,
                device_obj=device_obj,
                device_class="occupancy",
                payload_on="ON",
                payload_off="OFF",
            )
            desired[(node, "mesh_occupancy")] = (
                f"{disc_prefix}/binary_sensor/{node}/occupancy/config",
                encode_discovery_doc(doc),
            )
        else:
            channels = dev.switch_siids()
            is_outlet = bool(
                (dev.spec is not None and getattr(dev.spec, "is_outlet", False))
                or dev.category in ("plug", "outlet")
                or any(
                    tok in (dev.model or "").lower()
                    for tok in (".plug.", ".outlet.", "powerstrip", "power-strip", "power_strip", "powerbar", "socket")
                )
            )
            for idx, siid in enumerate(channels):
                ent_key = f"switch_{siid}"
                suffix = f" Ch{idx + 1}" if len(channels) > 1 else ""
                sw_extra: dict[str, object] = {
                    "command_topic": f"{topic_prefix}/mesh/{node}/ch{siid}/set",
                    "payload_on": "ON",
                    "payload_off": "OFF",
                }
                if is_outlet:
                    sw_extra["device_class"] = "outlet"
                if is_grp:
                    sw_extra["optimistic"] = True
                doc = base_discovery_doc(
                    name=f"{dev_label}{suffix}",
                    unique_id=f"{node}_{ent_key}",
                    state_topic=f"{topic_prefix}/mesh/{node}/ch{siid}/state",
                    avail_topic=avail_topic,
                    device_obj=device_obj,
                    **sw_extra,
                )
                desired[(node, ent_key)] = (
                    f"{disc_prefix}/switch/{node}/{ent_key}/config",
                    encode_discovery_doc(doc),
                )

        if dev.spec is not None:
            for prop in dev.spec.extended_properties:
                kind = prop.entity_kind
                if kind not in ("switch", "select", "number", "sensor", "binary_sensor"):
                    continue
                self._node_spec_props[(node, prop.siid, prop.piid)] = prop
                ent_key = f"spec_{kind}_{prop.siid}_{prop.piid}"
                base_topic = f"{topic_prefix}/mesh/{node}/p_{prop.siid}_{prop.piid}"
                pdoc = base_discovery_doc(
                    name=f"{dev_label} {prop.name}",
                    unique_id=f"{node}_{ent_key}",
                    state_topic=f"{base_topic}/state",
                    avail_topic=avail_topic,
                    device_obj=device_obj,
                )
                ent_cat = prop_entity_category(prop, kind)
                if ent_cat:
                    pdoc["entity_category"] = ent_cat
                icon = str(getattr(prop, "icon", "") or "")
                if icon:
                    pdoc["icon"] = icon
                if kind == "switch":
                    pdoc["command_topic"] = f"{base_topic}/set"
                    pdoc["payload_on"] = "ON"
                    pdoc["payload_off"] = "OFF"
                    if is_grp:
                        pdoc["optimistic"] = True
                elif kind == "select":
                    pdoc["command_topic"] = f"{base_topic}/set"
                    pdoc["options"] = prop.option_labels()
                    if is_grp:
                        pdoc["optimistic"] = True
                elif kind == "number":
                    pdoc["command_topic"] = f"{base_topic}/set"
                    if is_grp:
                        pdoc["optimistic"] = True
                    dvr = prop.display_value_range()
                    if dvr is not None:
                        pdoc["min"] = dvr[0]
                        pdoc["max"] = dvr[1]
                        pdoc["step"] = dvr[2]
                    if prop.unit:
                        pdoc["unit_of_measurement"] = prop.unit
                    if prop.device_class and prop.device_class in _NUMBER_DEVICE_CLASSES and prop.unit:
                        pdoc["device_class"] = prop.device_class
                    num_mode = prop_number_mode(prop)
                    if num_mode:
                        pdoc["mode"] = num_mode
                elif kind == "binary_sensor":
                    pdoc["payload_on"] = "ON"
                    pdoc["payload_off"] = "OFF"
                    bdc = prop_binary_device_class(prop)
                    if bdc:
                        pdoc["device_class"] = bdc
                elif kind == "sensor":
                    if prop.value_list:
                        pdoc["device_class"] = "enum"
                        pdoc["options"] = prop.option_labels()
                    else:
                        if prop.unit:
                            pdoc["unit_of_measurement"] = prop.unit
                        if prop.device_class and (prop.unit or prop.device_class in _UNITLESS_SENSOR_CLASSES):
                            pdoc["device_class"] = prop.device_class
                        sc = prop_state_class(prop)
                        if sc:
                            pdoc["state_class"] = sc
                        prec = getattr(prop, "suggested_display_precision", None)
                        if isinstance(prec, int) and not isinstance(prec, bool) and prec >= 0:
                            pdoc["suggested_display_precision"] = prec
                desired[(node, ent_key)] = (
                    f"{disc_prefix}/{kind}/{node}/{ent_key}/config",
                    encode_discovery_doc(pdoc),
                )
            if dev.spec.event_groups:
                ev_doc = base_discovery_doc(
                    name=f"{dev_label} Event",
                    unique_id=f"{node}_event",
                    state_topic=f"{topic_prefix}/mesh/{node}/event",
                    avail_topic=avail_topic,
                    device_obj=device_obj,
                    icon="mdi:gesture-tap-button",
                    force_update=True,
                )
                desired[(node, "mesh_event")] = (
                    f"{disc_prefix}/sensor/{node}/event/config",
                    encode_discovery_doc(ev_doc),
                )
                for grp in dev.spec.event_groups:
                    grp_key = f"ev_{grp.siid}"
                    grp_doc = base_discovery_doc(
                        name=f"{dev_label} {grp.name}",
                        unique_id=f"{node}_{grp_key}",
                        state_topic=f"{topic_prefix}/mesh/{node}/{grp_key}",
                        avail_topic=avail_topic,
                        device_obj=device_obj,
                        event_types=list(grp.event_types),
                    )
                    ev_dc = event_group_device_class(grp)
                    if ev_dc:
                        grp_doc["device_class"] = ev_dc
                    desired[(node, grp_key)] = (
                        f"{disc_prefix}/event/{node}/{grp_key}/config",
                        encode_discovery_doc(grp_doc),
                    )

        purged_any = False
        if force:
            # Clear stale primary/spec/fallback entities when category, channels, or spec changes
            for old_key in list(self._discovered.keys()):
                if old_key[0] != node:
                    continue
                if (
                    old_key[1].startswith(
                        (
                            "mesh_light",
                            "mesh_cover",
                            "mesh_climate",
                            "mesh_occupancy",
                            "mesh_event",
                            "switch_",
                            "spec_",
                            "ev_",
                            "prop_",
                        )
                    )
                    and old_key not in desired
                ):
                    old_topic = self._discovered.pop(old_key)
                    self._discovery_docs.pop(old_topic, None)
                    self._pending_discovery[old_topic] = b""
                    purged_any = True

        queued_any = False
        for dkey, (cfg_topic, raw_doc) in desired.items():
            if dkey not in self._discovered or self._discovery_docs.get(cfg_topic) != raw_doc:
                self._discovered[dkey] = cfg_topic
                self._discovery_docs[cfg_topic] = raw_doc
                self._pending_discovery[cfg_topic] = raw_doc
                queued_any = True
        self._node_disc_sig[node] = sig
        if queued_any or purged_any:
            self._wake_loop()

    def register_mesh_device(self, dev: MeshDevice, *, force: bool = False) -> None:
        """Publish HA Auto-Discovery entity config for a Xiaomi BLE Mesh device."""
        with self._lock:
            self._register_mesh_device_locked(dev, force=force)

    def unregister_mesh_device(self, did: str) -> None:
        """Remove all Home Assistant MQTT discovery configs for a deleted Mesh device."""
        with self._lock:
            self._unregister_node_locked(node_id_for_did(did), clear_mapping=True)

    def unregister_mibeacon_device(self, did: str) -> None:
        """Remove all Home Assistant MQTT discovery configs for a deleted MiBeacon device."""
        with self._lock:
            self._unregister_node_locked(node_id_for_did(did), clear_mapping=False)

    def publish_mesh_state(self, dev: MeshDevice, siid: int, piid: int, value: object) -> None:
        """Publish an updated Mesh property state to MQTT (deduplicating identical retained payloads)."""
        with self._lock:
            self._publish_mesh_state_locked(dev, siid, piid, value)
            if self._queue or self._pending_discovery:
                self._wake_loop()

    def _publish_mesh_state_locked(self, dev: MeshDevice, siid: int, piid: int, value: object) -> None:
        if not self._cfg.get("enabled") or not dev.saved or dev.pri_address <= 0:
            return
        self._register_mesh_device_locked(dev, force=False)
        node = node_id_for_did(dev.did)
        disc_prefix, topic_prefix, avail_topic = self._topic_prefixes_locked()

        if dev.category == "climate":
            clspecs = self._node_climate_specs.get(node) or climate_specs_for_dev(dev)
            for idx, cl in enumerate(clspecs):
                sfx = "" if idx == 0 else f"_s{cl['siid']}"
                if (
                    cl["current_temp_piid"] is not None
                    and siid == (cl["current_temp_siid"] or cl["siid"])
                    and piid == cl["current_temp_piid"]
                ):
                    self._enqueue_state_locked(
                        f"{topic_prefix}/mesh/{node}/climate_cur_temp{sfx}/state",
                        str(value).encode("utf-8"),
                        retain=True,
                    )
                if (
                    cl["fan_piid"] is not None
                    and siid == (cl.get("fan_siid") or cl["siid"])
                    and piid == cl["fan_piid"]
                ):
                    f_lbl = lookup_label_for_val(cl["fan_modes"], value)
                    if f_lbl is not None:
                        self._enqueue_state_locked(
                            f"{topic_prefix}/mesh/{node}/climate_fan{sfx}/state",
                            f_lbl.encode("utf-8"),
                            retain=True,
                        )

        if dev.spec is not None:
            sprop = dev.spec.get_property(siid, piid)
            if sprop is not None and sprop.entity_kind and sprop.entity_kind != "primary":
                st_topic = f"{topic_prefix}/mesh/{node}/p_{siid}_{piid}/state"
                if sprop.entity_kind in ("switch", "binary_sensor"):
                    raw_val = b"ON" if bool(value) else b"OFF"
                elif sprop.value_list:
                    lbl = sprop.label_for_value(value)
                    if lbl is None:
                        return
                    raw_val = lbl.encode("utf-8")
                else:
                    scaled_val = sprop.apply_scale(value)
                    if (
                        sprop.entity_kind == "sensor"
                        and self._telemetry_gate is not None
                        and sprop.device_class
                        and isinstance(scaled_val, (int, float))
                        and not isinstance(scaled_val, bool)
                        and math.isfinite(float(scaled_val))
                        and not self._telemetry_gate.should_emit(
                            st_topic, str(sprop.device_class).lower(), float(scaled_val), time.monotonic()
                        )
                    ):
                        return
                    raw_val = str(scaled_val).encode("utf-8")
                self._enqueue_state_locked(st_topic, raw_val, retain=True)
                return

        if dev.category in ("light", "dimmer", "cct_light", "rgb_light"):
            lspecs = self._node_light_specs.get(node) or light_specs_for_dev(dev)
            matched = [(idx, ls) for idx, ls in enumerate(lspecs) if ls["siid"] == siid]
            if not matched and siid == 2 and lspecs:
                matched = [(0, lspecs[0])]
            for idx, ls in matched:
                ls_siid = int(ls["siid"])
                _bri_lo, bri_hi = ls["brightness_range"]
                ct_lo, ct_hi = ls["color_temp_range"]
                on_piid = ls["on_piid"] if ls["on_piid"] is not None else 1
                bri_piid = ls["brightness_piid"]
                ct_piid = ls["color_temp_piid"]
                col_piid = ls["color_piid"]
                mode_piid = ls["mode_piid"]

                c_mode = "brightness"
                if ct_piid is not None and (
                    (ls_siid, ct_piid) in dev.last_values or dev.category == "cct_light" or col_piid is None
                ):
                    c_mode = "color_temp"
                elif col_piid is not None:
                    c_mode = "rgb"
                if col_piid is not None and (piid == col_piid or dev.category == "rgb_light"):
                    c_mode = "rgb"
                elif ct_piid is not None and piid == ct_piid:
                    c_mode = "color_temp"

                state_doc: dict[str, object] = {
                    "state": "ON" if bool(dev.last_values.get((ls_siid, on_piid), True)) else "OFF",
                    "color_mode": c_mode,
                }
                if bri_piid is not None and (ls_siid, bri_piid) in dev.last_values:
                    with contextlib.suppress(ValueError, TypeError):
                        mqtt_bri_range = tuple(ls.get("brightness_range") or (1, bri_hi))
                        eff_bri_range = tuple(ls.get("effective_brightness_range") or mqtt_bri_range)
                        state_doc["brightness"] = rescale_mqtt_brightness(
                            float(dev.last_values[(ls_siid, bri_piid)]),  # type: ignore[arg-type]
                            eff_bri_range,  # type: ignore[arg-type]
                            mqtt_bri_range,  # type: ignore[arg-type]
                        )
                if ct_piid is not None and (ls_siid, ct_piid) in dev.last_values:
                    with contextlib.suppress(ValueError, TypeError):
                        state_doc["color_temp"] = max(
                            ct_lo,
                            min(ct_hi, round(float(dev.last_values[(ls_siid, ct_piid)]))),  # type: ignore[arg-type]
                        )
                if col_piid is not None and (ls_siid, col_piid) in dev.last_values:
                    with contextlib.suppress(ValueError, TypeError):
                        u32 = int(dev.last_values[(ls_siid, col_piid)]) & 0xFFFFFF  # type: ignore[arg-type]
                        state_doc["color"] = {
                            "r": (u32 >> 16) & 0xFF,
                            "g": (u32 >> 8) & 0xFF,
                            "b": u32 & 0xFF,
                        }
                if mode_piid is not None and ls["effects"] and (ls_siid, mode_piid) in dev.last_values:
                    eff_lbl = lookup_label_for_val(ls["effects"], dev.last_values[(ls_siid, mode_piid)])
                    if eff_lbl is not None:
                        state_doc["effect"] = eff_lbl
                st_sub = "state" if idx == 0 else f"light_s{ls_siid}/state"
                self._enqueue_state_locked(
                    f"{topic_prefix}/mesh/{node}/{st_sub}",
                    json.dumps(state_doc, separators=(",", ":")).encode("utf-8"),
                    retain=True,
                )
            return

        if dev.category == "curtain":
            cspecs = self._node_curtain_specs.get(node) or curtain_specs_for_dev(dev)
            for idx, cspec in enumerate(cspecs):
                if siid != int(cspec["siid"]):
                    continue
                cmd_sub = "cover" if idx == 0 else f"cover_s{cspec['siid']}"
                cur_piid = cspec["current_position_piid"]
                tgt_piid = cspec["target_position_piid"]
                st_piid = cspec["status_piid"]
                if piid is not None and piid in (cur_piid, tgt_piid):
                    with contextlib.suppress(ValueError, TypeError):
                        pos = max(0, min(100, round(float(value))))  # type: ignore[arg-type]
                        self._enqueue_state_locked(
                            f"{topic_prefix}/mesh/{node}/{cmd_sub}/position",
                            str(pos).encode("utf-8"),
                            retain=True,
                        )
                elif st_piid is not None and piid == st_piid:
                    with contextlib.suppress(ValueError, TypeError):
                        st_val = int(value)  # type: ignore[arg-type]
                        if st_val == cspec["opening_val"]:
                            self._enqueue_state_locked(
                                f"{topic_prefix}/mesh/{node}/{cmd_sub}/state", b"opening", retain=True
                            )
                        elif st_val == cspec["closing_val"]:
                            self._enqueue_state_locked(
                                f"{topic_prefix}/mesh/{node}/{cmd_sub}/state", b"closing", retain=True
                            )
                        elif st_val == cspec["stopped_val"]:
                            self._enqueue_state_locked(
                                f"{topic_prefix}/mesh/{node}/{cmd_sub}/state", b"stopped", retain=True
                            )
            return

        if dev.category == "climate":
            clspecs = self._node_climate_specs.get(node) or climate_specs_for_dev(dev)
            for idx, cl in enumerate(clspecs):
                cl_siid = int(cl["siid"])
                if siid != cl_siid:
                    continue
                sfx = "" if idx == 0 else f"_s{cl_siid}"
                on_piid = cl["on_piid"]
                mode_piid = cl["mode_piid"]
                if on_piid is not None and piid == on_piid:
                    is_on = bool(value)
                    self._node_climate_on[(node, cl_siid)] = is_on
                    if not is_on:
                        self._enqueue_state_locked(
                            f"{topic_prefix}/mesh/{node}/climate_mode{sfx}/state", b"off", retain=True
                        )
                    elif mode_piid is not None and (cl_siid, mode_piid) in dev.last_values:
                        m_lbl = lookup_label_for_val(cl["hvac_modes"], dev.last_values[(cl_siid, mode_piid)])
                        if m_lbl is not None:
                            self._enqueue_state_locked(
                                f"{topic_prefix}/mesh/{node}/climate_mode{sfx}/state",
                                m_lbl.encode("utf-8"),
                                retain=True,
                            )
                elif mode_piid is not None and piid == mode_piid and self._node_climate_on.get((node, cl_siid)) is not False:
                    m_lbl = lookup_label_for_val(cl["hvac_modes"], value)
                    if m_lbl is not None:
                        self._enqueue_state_locked(
                            f"{topic_prefix}/mesh/{node}/climate_mode{sfx}/state",
                            m_lbl.encode("utf-8"),
                            retain=True,
                        )
                elif cl["target_temp_piid"] is not None and piid == cl["target_temp_piid"]:
                    self._enqueue_state_locked(
                        f"{topic_prefix}/mesh/{node}/climate_temp{sfx}/state",
                        str(value).encode("utf-8"),
                        retain=True,
                    )
            return

        if dev.category == "sensor":
            if siid == 2 and piid == 1:
                payload = b"ON" if bool(value) else b"OFF"
                self._enqueue_state_locked(f"{topic_prefix}/mesh/{node}/occupancy", payload, retain=True)
                return
            ent_key = f"prop_{siid}_{piid}"
            state_topic = f"{topic_prefix}/mesh/{node}/{ent_key}"
            if (node, ent_key) not in self._discovered:
                cfg_topic = f"{disc_prefix}/sensor/{node}/{ent_key}/config"
                meta: dict[str, object] = {}
                label = f"Prop {siid}:{piid}"
                if siid == 3 and piid == 1 and isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 100:
                    label = "Battery"
                    meta = {"device_class": "battery", "unit_of_measurement": "%", "state_class": "measurement"}
                elif isinstance(value, (int, float)) and not isinstance(value, bool):
                    meta = {"state_class": "measurement"}
                doc = base_discovery_doc(
                    name=f"{dev.name or dev.did} {label}",
                    unique_id=f"{node}_{ent_key}",
                    state_topic=state_topic,
                    avail_topic=avail_topic,
                    device_obj=mesh_device_obj(node, dev),
                    **meta,
                )
                self._queue_discovery_locked((node, ent_key), cfg_topic, doc)
            self._enqueue_state_locked(state_topic, str(value).encode("utf-8"), retain=True)
            return

        if piid == 1 and siid in dev.switch_siids():
            payload = b"ON" if bool(value) else b"OFF"
            self._enqueue_state_locked(f"{topic_prefix}/mesh/{node}/ch{siid}/state", payload, retain=True)

    def publish_mesh_event(
        self,
        dev: MeshDevice,
        siid: int,
        eiid: int,
        data_hex: str = "",
        *,
        label: str = "",
        event_slug: str = "",
    ) -> None:
        """Publish a Mesh MIoT event (`0xC8`/`0xCB`, e.g. presence approach/away or wireless switch click)."""
        with self._lock:
            if not self._cfg.get("enabled") or not dev.saved or dev.pri_address <= 0:
                return
            self._register_mesh_device_locked(dev, force=False)
            node = node_id_for_did(dev.did)
            disc_prefix, topic_prefix, avail_topic = self._topic_prefixes_locked()
            state_topic = f"{topic_prefix}/mesh/{node}/event"
            if (node, "mesh_event") not in self._discovered:
                cfg_topic = f"{disc_prefix}/sensor/{node}/event/config"
                doc = base_discovery_doc(
                    name=f"{dev.name or dev.did} Event",
                    unique_id=f"{node}_event",
                    state_topic=state_topic,
                    avail_topic=avail_topic,
                    device_obj=mesh_device_obj(node, dev),
                    icon="mdi:gesture-tap-button",
                    force_update=True,
                )
                self._queue_discovery_locked((node, "mesh_event"), cfg_topic, doc)
            if label:
                val = f"{label} ({data_hex})" if data_hex else label
            else:
                val = f"{siid}:{eiid}:{data_hex}" if data_hex else f"{siid}:{eiid}"
            self._enqueue_state_locked(state_topic, val.encode("utf-8"), retain=False)
            if event_slug and (node, f"ev_{siid}") in self._discovered:
                ev_payload = json.dumps(
                    {
                        "event_type": event_slug,
                        "siid": siid,
                        "eiid": eiid,
                        "data_hex": data_hex,
                    },
                    separators=(",", ":"),
                ).encode("utf-8")
                self._enqueue_state_locked(f"{topic_prefix}/mesh/{node}/ev_{siid}", ev_payload, retain=False)
            self._wake_loop()

    @staticmethod
    def _resolve_channel_spec(
        specs: list[dict[str, Any]],
        sub: str,
        base_prefix: str,
    ) -> dict[str, Any] | None:
        if sub == base_prefix:
            return specs[0] if specs else None
        pfx = f"{base_prefix}_s"
        if sub.startswith(pfx):
            try:
                target_siid = int(sub[len(pfx) :])
            except ValueError:
                return None
            return next((s for s in specs if int(s["siid"]) == target_siid), None)
        return None

    @staticmethod
    def _resolve_light_spec(specs: list[dict[str, Any]], siid_hint: int | None = None) -> dict[str, Any]:
        if siid_hint is not None:
            for ls in specs:
                if int(ls["siid"]) == siid_hint:
                    return ls
        if specs:
            return specs[0]
        return {
            "siid": 2,
            "on_piid": 1,
            "brightness_piid": 2,
            "color_temp_piid": 3,
            "color_piid": None,
            "mode_piid": None,
            "brightness_range": (1, 100),
            "raw_brightness_range": (1, 100),
            "effective_brightness_range": (1, 100),
            "effects": [],
        }

    def _handle_incoming_publish(self, topic: str, payload: bytes) -> None:
        with self._lock:
            disc_prefix, topic_prefix, _ = self._topic_prefixes_locked()

        # Home Assistant birth message -> re-announce discovery docs (and trigger on_connect state republish)
        if topic == f"{disc_prefix}/status":
            if payload.decode("utf-8", errors="replace").strip().lower() == "online":
                self._requeue_all_discovery()
                if self._on_connect is not None:
                    with contextlib.suppress(Exception):
                        self._on_connect()
            return

        if self._on_mesh_command is None:
            return
        prefix = f"{topic_prefix}/mesh/"
        if not topic.startswith(prefix) or not topic.endswith("/set"):
            return
        rest = topic[len(prefix) : -len("/set")].split("/")
        node = rest[0]
        with self._lock:
            did = self._node_to_did.get(node)
            if not did:
                return
            curtain_specs = list(self._node_curtain_specs.get(node, ()))
            light_specs = list(self._node_light_specs.get(node, ()))
            climate_specs = list(self._node_climate_specs.get(node, ()))
            climate_on_map = (
                {k: v for k, v in self._node_climate_on.items() if k[0] == node}
                if climate_specs
                else {}
            )
            spec_prop = None
            if len(rest) == 2 and rest[1].startswith("p_"):
                p_parts = rest[1].split("_")
                if len(p_parts) == 3 and p_parts[1].isdigit() and p_parts[2].isdigit():
                    spec_prop = self._node_spec_props.get((node, int(p_parts[1]), int(p_parts[2])))
        text = payload.decode("utf-8", errors="replace").strip()
        self.commands_rx += 1

        # Cover command topic: .../mesh/<node>/cover[_s<siid>]/set (OPEN / CLOSE / STOP)
        if len(rest) == 2 and (rest[1] == "cover" or rest[1].startswith("cover_s")):
            cspec = self._resolve_channel_spec(
                curtain_specs or [default_curtain_spec()],
                rest[1],
                "cover",
            )
            if cspec is None:
                return
            cmd = text.upper()
            mc_piid = cspec.get("motor_control_piid")
            tgt_piid = cspec.get("target_position_piid")
            c_siid = int(cspec.get("siid", 2))
            if cmd == "OPEN":
                if mc_piid is not None:
                    self._on_mesh_command(did, c_siid, int(mc_piid), int(cspec.get("open_val", 1)))
                elif tgt_piid is not None:
                    self._on_mesh_command(did, c_siid, int(tgt_piid), 100)
            elif cmd == "CLOSE":
                if mc_piid is not None:
                    self._on_mesh_command(did, c_siid, int(mc_piid), int(cspec.get("close_val", 2)))
                elif tgt_piid is not None:
                    self._on_mesh_command(did, c_siid, int(tgt_piid), 0)
            elif cmd == "STOP" and mc_piid is not None:
                self._on_mesh_command(did, c_siid, int(mc_piid), int(cspec.get("stop_val", 0)))
            return

        # Cover target position topic: .../mesh/<node>/cover_pos[_s<siid>]/set (0..100)
        if len(rest) == 2 and (rest[1] == "cover_pos" or rest[1].startswith("cover_pos_s")):
            cspec = self._resolve_channel_spec(
                curtain_specs or [default_curtain_spec()],
                rest[1],
                "cover_pos",
            )
            if cspec is None:
                return
            tgt_piid = cspec.get("target_position_piid")
            if tgt_piid is None:
                return
            try:
                pos = max(0, min(100, round(float(text))))
            except ValueError:
                return
            self._on_mesh_command(did, int(cspec.get("siid", 2)), int(tgt_piid), pos)
            return

        # Climate mode command topic: .../mesh/<node>/climate_mode[_s<siid>]/set
        if len(rest) == 2 and (rest[1] == "climate_mode" or rest[1].startswith("climate_mode_s")):
            cl = self._resolve_channel_spec(climate_specs, rest[1], "climate_mode")
            if cl is None:
                return
            cl_siid = int(cl["siid"])
            on_piid = cl.get("on_piid")
            mode_piid = cl.get("mode_piid")
            mode_low = text.strip().lower()
            if mode_low == "off":
                if on_piid is not None:
                    self._on_mesh_command(did, cl_siid, int(on_piid), False)
                elif mode_piid is not None:
                    m_val = lookup_val_for_label(cl["hvac_modes"], "off")
                    if m_val is not None:
                        self._on_mesh_command(did, cl_siid, int(mode_piid), m_val)
                return
            if on_piid is not None and climate_on_map.get((node, cl_siid)) is not True:
                self._on_mesh_command(did, cl_siid, int(on_piid), True)
            if mode_piid is not None:
                m_val = lookup_val_for_label(cl["hvac_modes"], text)
                if m_val is not None:
                    self._on_mesh_command(did, cl_siid, int(mode_piid), m_val)
            return

        # Climate target temperature command topic: .../mesh/<node>/climate_temp[_s<siid>]/set
        if len(rest) == 2 and (rest[1] == "climate_temp" or rest[1].startswith("climate_temp_s")):
            cl = self._resolve_channel_spec(climate_specs, rest[1], "climate_temp")
            if cl is None or cl.get("target_temp_piid") is None:
                return
            try:
                t_val = float(text)
            except ValueError:
                return
            t_min, t_max, t_step = cl["temp_range"]
            t_val = max(float(t_min), min(float(t_max), t_val))
            if t_step >= 1.0 and abs(t_val - round(t_val)) < 1e-6:
                cmd_t: int | float = round(t_val)
            else:
                cmd_t = round(t_val, 1)
            self._on_mesh_command(did, int(cl["siid"]), int(cl["target_temp_piid"]), cmd_t)
            return

        # Climate fan mode command topic: .../mesh/<node>/climate_fan[_s<siid>]/set
        if len(rest) == 2 and (rest[1] == "climate_fan" or rest[1].startswith("climate_fan_s")):
            cl = self._resolve_channel_spec(climate_specs, rest[1], "climate_fan")
            if cl is None or cl.get("fan_piid") is None:
                return
            f_val = lookup_val_for_label(cl["fan_modes"], text)
            if f_val is not None:
                self._on_mesh_command(did, int(cl.get("fan_siid") or cl["siid"]), int(cl["fan_piid"]), f_val)
            return

        # Switch channel topic: .../mesh/<node>/ch<siid>/set
        if len(rest) == 2 and rest[1].startswith("ch"):
            try:
                siid = int(rest[1][2:])
            except ValueError:
                return
            val = text.upper() in ("ON", "1", "TRUE")
            self._on_mesh_command(did, siid, 1, val)
            return

        # MIoT-Spec extended property topic: .../mesh/<node>/p_<siid>_<piid>/set
        if len(rest) == 2 and rest[1].startswith("p_"):
            parts = rest[1].split("_")
            if len(parts) == 3:
                try:
                    siid = int(parts[1])
                    piid = int(parts[2])
                except ValueError:
                    return
                sprop = spec_prop
                cmd_val: object = text
                if sprop is not None:
                    kind = getattr(sprop, "entity_kind", "")
                    if kind == "switch":
                        cmd_val = text.upper() in ("ON", "1", "TRUE")
                    elif kind == "select":
                        mapped = sprop.value_for_label(text)  # type: ignore[attr-defined]
                        if mapped is None:
                            return
                        cmd_val = mapped
                    elif kind == "number":
                        try:
                            num_val = float(text)
                        except ValueError:
                            return
                        to_wire_fn = getattr(sprop, "to_wire_value", None)
                        if callable(to_wire_fn):
                            try:
                                cmd_val = to_wire_fn(num_val)
                            except (ValueError, TypeError):
                                return
                        else:
                            cmd_val = num_val if getattr(sprop, "fmt", "") == "float" else round(num_val)
                            clamp_fn = getattr(sprop, "clamp_value", None)
                            if callable(clamp_fn):
                                cmd_val = clamp_fn(cmd_val)
                self._on_mesh_command(did, siid, piid, cmd_val)
            return

        # JSON Light topic: .../mesh/<node>/set or .../mesh/<node>/light_s<siid>/set
        siid_hint = None
        if len(rest) == 2 and rest[1].startswith("light_s") and rest[1][7:].isdigit():
            siid_hint = int(rest[1][7:])
        ls = self._resolve_light_spec(light_specs, siid_hint)
        ls_siid = int(ls["siid"])
        on_piid = int(ls["on_piid"]) if ls.get("on_piid") is not None else 1
        bri_piid = ls.get("brightness_piid")
        ct_piid = ls.get("color_temp_piid")
        col_piid = ls.get("color_piid")
        mode_piid = ls.get("mode_piid")

        if text.startswith("{"):
            try:
                obj = json.loads(text)
            except json.JSONDecodeError:
                return
            if not isinstance(obj, dict):
                return
            if "state" in obj:
                self._on_mesh_command(did, ls_siid, on_piid, str(obj["state"]).upper() == "ON")
            if "brightness" in obj and bri_piid is not None:
                with contextlib.suppress(ValueError, TypeError):
                    mqtt_bri_range = tuple(ls.get("brightness_range") or (1, 100))
                    eff_bri_range = tuple(ls.get("effective_brightness_range") or mqtt_bri_range)
                    bri_cmd = rescale_mqtt_brightness(
                        float(obj["brightness"]),
                        mqtt_bri_range,  # type: ignore[arg-type]
                        eff_bri_range,  # type: ignore[arg-type]
                    )
                    self._on_mesh_command(did, ls_siid, int(bri_piid), bri_cmd)
            ct_val = obj.get("color_temp_kelvin")
            if ct_val is None:
                ct_val = obj.get("color_temp")
            if ct_val is not None and ct_piid is not None:
                with contextlib.suppress(ValueError, TypeError):
                    self._on_mesh_command(did, ls_siid, int(ct_piid), round(float(ct_val)))
            if isinstance(obj.get("color"), dict) and col_piid is not None:
                cobj = obj["color"]
                if all(k in cobj for k in ("r", "g", "b")):
                    with contextlib.suppress(ValueError, TypeError):
                        r_c = max(0, min(255, round(float(cobj["r"]))))
                        g_c = max(0, min(255, round(float(cobj["g"]))))
                        b_c = max(0, min(255, round(float(cobj["b"]))))
                        rgb_u32 = ((r_c & 0xFF) << 16) | ((g_c & 0xFF) << 8) | (b_c & 0xFF)
                        self._on_mesh_command(did, ls_siid, int(col_piid), rgb_u32)
            if "effect" in obj and mode_piid is not None and ls.get("effects"):
                eff_val = lookup_val_for_label(ls["effects"], str(obj["effect"]))
                if eff_val is not None:
                    self._on_mesh_command(did, ls_siid, int(mode_piid), eff_val)
        else:
            self._on_mesh_command(did, ls_siid, on_piid, text.upper() in ("ON", "1", "TRUE"))

    @staticmethod
    def _recv_nonblocking(sock: socket.socket) -> bytes | None:
        """Read available bytes from non-blocking TCP/TLS socket (`None` = EAGAIN/WantRead, `b''` = EOF)."""
        try:
            return sock.recv(4096)
        except (BlockingIOError, ssl.SSLWantReadError, ssl.SSLWantWriteError):
            return None

    def _run_loop(self, stop_evt: threading.Event | None = None) -> None:
        stop = stop_evt if stop_evt is not None else self._stop
        while not stop.is_set():
            with self._lock:
                cfg = dict(self._cfg)
            host = str(cfg.get("host") or "").strip()
            port = int(cfg.get("port") or 1883)
            if not cfg.get("enabled") or not host:
                return
            sock: socket.socket | None = None
            sel = selectors.DefaultSelector()
            wake_r: socket.socket | None = None
            wake_w: socket.socket | None = None
            try:
                wake_r, wake_w = socket.socketpair()
                wake_r.setblocking(False)
                wake_w.setblocking(False)
                sel.register(wake_r, selectors.EVENT_READ, data="wake")
                with self._lock:
                    self._wake_w = wake_w

                raw_sock = socket.create_connection((host, port), timeout=8.0)
                with contextlib.suppress(OSError):
                    raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                if cfg.get("tls"):
                    ctx = ssl.create_default_context()
                    sock = ctx.wrap_socket(raw_sock, server_hostname=host)
                else:
                    sock = raw_sock
                sock.setblocking(False)
                disc_prefix = str(cfg.get("discovery_prefix") or "homeassistant")
                topic_prefix = str(cfg.get("topic_prefix") or "esphome_xiaomi_mesh")
                avail_topic = f"{topic_prefix}/bridge/status"
                client_id = f"exm_{os.getpid()}_{id(self) & 0xFFFF:04x}"
                conn_pkt = build_mqtt_connect(
                    client_id,
                    username=str(cfg.get("username") or ""),
                    password=str(cfg.get("password") or ""),
                    will_topic=avail_topic,
                    will_payload=b"offline",
                )
                self._send_all_blocking(sock, conn_pkt)
                sel.register(sock, selectors.EVENT_READ, data="sock")

                rx_buf = bytearray()
                connack_ok = False
                deadline = time.monotonic() + 5.0
                while not connack_ok and not stop.is_set():
                    rem_conn = deadline - time.monotonic()
                    if rem_conn <= 0:
                        break
                    has_pending = isinstance(sock, ssl.SSLSocket) and sock.pending() > 0
                    if not has_pending:
                        events = sel.select(timeout=min(0.5, rem_conn))
                        sock_ready = False
                        for key, _mask in events:
                            if key.data == "wake":
                                with contextlib.suppress(OSError, BlockingIOError):
                                    while wake_r.recv(1024):
                                        pass
                            elif key.data == "sock":
                                sock_ready = True
                        if not sock_ready:
                            continue
                    chunk = self._recv_nonblocking(sock)
                    if chunk is None:
                        continue
                    if not chunk:
                        raise ConnectionError("broker closed before CONNACK")
                    rx_buf.extend(chunk)
                    for ptype, _fl, body in parse_mqtt_packets(rx_buf):
                        if ptype == 2 and len(body) >= 2:
                            if body[1] != 0:
                                raise ConnectionError(f"MQTT CONNACK rejected (rc={body[1]})")
                            connack_ok = True
                if not connack_ok:
                    raise TimeoutError("MQTT CONNACK timeout")

                self.connected = True
                self.last_error = ""
                self._send_all_blocking(sock, build_mqtt_publish(avail_topic, b"online", retain=True))
                self._send_all_blocking(sock, build_mqtt_subscribe(1, f"{topic_prefix}/mesh/+/set"))
                self._send_all_blocking(sock, build_mqtt_subscribe(2, f"{topic_prefix}/mesh/+/+/set"))
                self._send_all_blocking(sock, build_mqtt_subscribe(3, f"{disc_prefix}/status"))
                self._requeue_all_discovery()
                if self._on_connect is not None:
                    with contextlib.suppress(Exception):
                        self._on_connect()

                now = time.monotonic()
                last_ping = now
                last_rx = now
                while not stop.is_set():
                    # 1. Flush retained discovery configs in batches
                    flushed_disc = 0
                    while True:
                        with self._lock:
                            if not self._pending_discovery:
                                break
                            disc_batch = list(itertools.islice(self._pending_discovery.items(), 16))
                        wire_disc = b"".join(build_mqtt_publish(t, p, retain=True) for t, p in disc_batch)
                        self._send_all_blocking(sock, wire_disc)
                        with self._lock:
                            for d_topic, d_payload in disc_batch:
                                if self._pending_discovery.get(d_topic) == d_payload:
                                    self._pending_discovery.pop(d_topic, None)
                        self.published += len(disc_batch)
                        flushed_disc += len(disc_batch)

                    # Let HA subscribe after newly emitted discovery before firing non-retained events
                    if flushed_disc > 0:
                        with self._lock:
                            has_non_retained = any(not item[2] for item in self._queue)
                        if has_non_retained:
                            stop.wait(0.12)

                    # 2. Flush state/event queue in batches (pop atomically under _lock)
                    while True:
                        with self._lock:
                            if not self._queue:
                                break
                            state_batch = [self._queue.popleft() for _ in range(min(32, len(self._queue)))]
                        wire_state = b"".join(build_mqtt_publish(t, p, retain=r) for t, p, r in state_batch)
                        self._send_all_blocking(sock, wire_state)
                        self.published += len(state_batch)

                    now = time.monotonic()
                    if now - last_rx > KEEPALIVE_S * 1.5:
                        raise TimeoutError("MQTT keepalive timeout (no PINGRESP)")
                    if now - last_ping >= PING_INTERVAL_S:
                        self._send_all_blocking(sock, b"\xc0\x00")  # PINGREQ
                        last_ping = now

                    with self._lock:
                        has_work = bool(self._pending_discovery or self._queue)
                    has_pending = isinstance(sock, ssl.SSLSocket) and sock.pending() > 0
                    if has_work and not has_pending:
                        continue
                    if has_pending:
                        sock_ready = True
                    else:
                        next_deadline = min(last_ping + PING_INTERVAL_S, last_rx + KEEPALIVE_S * 1.5)
                        wait_s = max(0.05, next_deadline - now)
                        events = sel.select(timeout=wait_s)
                        sock_ready = False
                        for key, _mask in events:
                            if key.data == "wake":
                                with contextlib.suppress(OSError, BlockingIOError):
                                    while wake_r.recv(1024):
                                        pass
                            elif key.data == "sock":
                                sock_ready = True
                    if sock_ready:
                        while True:
                            chunk = self._recv_nonblocking(sock)
                            if chunk is None:
                                break
                            if not chunk:
                                raise ConnectionError("broker closed connection")
                            last_rx = time.monotonic()
                            rx_buf.extend(chunk)
                            for ptype, flags, body in parse_mqtt_packets(rx_buf):
                                if ptype == 3 and len(body) >= 2:  # PUBLISH
                                    tlen = _ST_U16_BE.unpack_from(body, 0)[0]
                                    if 2 + tlen <= len(body):
                                        topic_s = body[2 : 2 + tlen].decode("utf-8", errors="replace")
                                        qos = (flags >> 1) & 0x03
                                        p_start = 2 + tlen + (2 if qos > 0 else 0)
                                        self._handle_incoming_publish(topic_s, body[p_start:])
                            if not (isinstance(sock, ssl.SSLSocket) and sock.pending() > 0):
                                break
            except Exception as exc:
                self.connected = False
                self.last_error = str(exc)
                _LOGGER.debug("HA MQTT disconnected: %s", exc)
            finally:
                with self._lock:
                    if self._wake_w is wake_w:
                        self._wake_w = None
                    self._last_retained_state.clear()
                    if self._telemetry_gate is not None:
                        self._telemetry_gate.clear()
                sel.close()
                for s_close in (wake_r, wake_w, sock):
                    if s_close is not None:
                        with contextlib.suppress(OSError):
                            s_close.close()
                self.connected = False
            stop.wait(RECONNECT_S)

    @staticmethod
    def _send_all_blocking(sock: socket.socket, data: bytes) -> None:
        sock.settimeout(5.0)
        try:
            sock.sendall(data)
        finally:
            sock.setblocking(False)
