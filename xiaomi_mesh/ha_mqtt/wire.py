"""MQTT v3.1.1 wire packet encoder/decoder and runtime configuration dataclass."""
from __future__ import annotations

import functools
import hashlib
import struct
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

MAX_PACKET_BYTES = 64 * 1024
KEEPALIVE_S = 30
PING_INTERVAL_S = 20.0
RECONNECT_S = 4.0
_ST_U16_BE = struct.Struct(">H")


@dataclass(frozen=True, slots=True)
class MqttConfig:
    """Typed configuration for the Home Assistant MQTT bridge."""

    enabled: bool = False
    host: str = ""
    port: int = 1883
    tls: bool = False
    username: str = ""
    password: str = ""
    discovery_prefix: str = "homeassistant"
    topic_prefix: str = "esphome_xiaomi_mesh"

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any] | MqttConfig) -> MqttConfig:
        """Normalize a config dict or `MqttConfig` instance into an immutable `MqttConfig`."""
        if isinstance(raw, cls):
            return raw
        raw_port = raw.get("port", 1883)
        try:
            port = int(raw_port) if raw_port is not None else 1883
        except (ValueError, TypeError):
            port = 1883
        if not (1 <= port <= 65535):
            port = 1883
        return cls(
            enabled=bool(raw.get("enabled", False)),
            host=str(raw.get("host") or "").strip(),
            port=port,
            tls=bool(raw.get("tls", False)),
            username=str(raw.get("username") or ""),
            password=str(raw.get("password") or ""),
            discovery_prefix=str(raw.get("discovery_prefix") or "homeassistant").strip() or "homeassistant",
            topic_prefix=str(raw.get("topic_prefix") or "esphome_xiaomi_mesh").strip() or "esphome_xiaomi_mesh",
        )

    def to_dict(self) -> dict[str, Any]:
        """Return a plain dict copy suitable for config storage."""
        return {
            "enabled": self.enabled,
            "host": self.host,
            "port": self.port,
            "tls": self.tls,
            "username": self.username,
            "password": self.password,
            "discovery_prefix": self.discovery_prefix,
            "topic_prefix": self.topic_prefix,
        }


@functools.lru_cache(maxsize=512)
def node_id_for_did(did: str) -> str:
    """Return deterministic Home Assistant MQTT node identifier for a device ID."""
    digest = hashlib.sha1(did.strip().encode("utf-8")).hexdigest()[:10]
    return f"exm_{digest}"


def _enc_varlen(length: int) -> bytes:
    if length < 0x80:
        return bytes((length,))
    out = bytearray()
    while True:
        b = length & 0x7F
        length >>= 7
        if length > 0:
            b |= 0x80
        out.append(b)
        if length == 0:
            break
    return bytes(out)


def _enc_utf8(text: str) -> bytes:
    raw = text.encode("utf-8")
    return _ST_U16_BE.pack(len(raw)) + raw


def build_mqtt_connect(
    client_id: str,
    *,
    username: str = "",
    password: str = "",
    will_topic: str = "",
    will_payload: bytes = b"offline",
    keepalive: int = KEEPALIVE_S,
) -> bytes:
    """Build an MQTT v3.1.1 CONNECT packet with CleanSession and optional LWT."""
    flags = 0x02  # CleanSession
    payload = bytearray(_enc_utf8(client_id))
    if will_topic:
        flags |= 0x04 | 0x20  # Will Flag + Will Retain
        payload.extend(_enc_utf8(will_topic))
        payload.extend(_ST_U16_BE.pack(len(will_payload)) + will_payload)
    if username:
        flags |= 0x80
        payload.extend(_enc_utf8(username))
        if password:
            flags |= 0x40
            pw = password.encode("utf-8")
            payload.extend(_ST_U16_BE.pack(len(pw)) + pw)
    var_hdr = b"\x00\x04MQTT\x04" + bytes([flags]) + _ST_U16_BE.pack(keepalive)
    body = var_hdr + bytes(payload)
    return b"\x10" + _enc_varlen(len(body)) + body


def build_mqtt_publish(topic: str, payload: bytes, *, retain: bool = False) -> bytes:
    """Build a QoS 0 MQTT PUBLISH packet."""
    hdr_byte = 0x31 if retain else 0x30
    body = _enc_utf8(topic) + payload
    return bytes([hdr_byte]) + _enc_varlen(len(body)) + body


def build_mqtt_subscribe(packet_id: int, topic_filter: str) -> bytes:
    """Build an MQTT SUBSCRIBE packet (QoS 1 header, QoS 0 topic filter)."""
    body = _ST_U16_BE.pack(packet_id & 0xFFFF) + _enc_utf8(topic_filter) + b"\x00"
    return b"\x82" + _enc_varlen(len(body)) + body


def parse_mqtt_packets(buf: bytearray) -> list[tuple[int, int, bytes]]:
    """Parse complete MQTT frames from `buf`, consuming parsed bytes in place."""
    frames: list[tuple[int, int, bytes]] = []
    offset = 0
    buf_len = len(buf)
    while buf_len - offset >= 2:
        first = buf[offset]
        mult = 1
        rem_len = 0
        idx = offset + 1
        complete = True
        while True:
            if idx >= buf_len:
                complete = False
                break
            encoded = buf[idx]
            rem_len += (encoded & 0x7F) * mult
            idx += 1
            if (encoded & 0x80) == 0:
                break
            mult *= 128
            if mult > 128 * 128 * 128:
                buf.clear()
                raise ValueError("malformed MQTT remaining length")
        if not complete:
            break
        if rem_len > MAX_PACKET_BYTES:
            buf.clear()
            raise ValueError(f"MQTT packet too large: {rem_len}")
        total = idx + rem_len
        if buf_len < total:
            break
        body = bytes(buf[idx:total])
        offset = total
        frames.append(((first >> 4) & 0x0F, first & 0x0F, body))
    if offset:
        del buf[:offset]
    if not buf and sys.getsizeof(buf) > 65536:
        buf.clear()
    return frames
