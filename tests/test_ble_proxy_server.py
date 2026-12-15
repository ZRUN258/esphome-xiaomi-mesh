"""Unit and loopback tests for ESPHome Native API (:6053) BLE Proxy server mode."""
from __future__ import annotations

import asyncio
import base64
import os
import struct
import unittest
from types import SimpleNamespace

from xiaomi_mesh.__main__ import parse_args
from xiaomi_mesh.ble_proxy_server import (
    SEND_MESH_PDU_SERVICE_KEY,
    BleProxyError,
    EspHomeProxyServer,
    LinuxRawHciMeshTransport,
    ProxyGattCharacteristic,
    ProxyGattDescriptor,
    ProxyGattService,
    build_hci_le_adv_commands,
    build_raw_ad_from_bleak,
    encode_esphome_uuid_fields,
    encode_gatt_properties,
    parse_hci_le_adv_event,
    raw_ad_has_mesh_ad,
)
from xiaomi_mesh.esphome_api import (
    MSG_EXECUTE_SERVICE_REQ,
    EspHomeApiError,
    EspHomeProxyClient,
    pb_decode_varint,
    pb_field_bytes,
    pb_field_fixed32,
    pb_field_sint32,
    pb_field_str,
    pb_field_varint,
)
from xiaomi_mesh.esphome_pool import EspHomeProxyPool, ProxyConfig
from xiaomi_mesh.mesh_crypto import (
    GATT_PROXY_DATA_IN_UUID,
    GATT_PROXY_DATA_OUT_UUID,
    GATT_PROXY_SERVICE_UUID,
    OP_GEN_ONOFF_STATUS,
    PROXY_MSG_NETWORK,
    MeshEngine,
    sar_encode,
)
from xiaomi_mesh.mibeacon import mac_str_to_int, parse_raw_ble_adv


class _FakeBleBackend:
    """In-memory deterministic BLE backend for testing `EspHomeProxyServer`."""

    def __init__(self, *, supports_adv_tx: bool = True, max_connections: int = 3) -> None:
        self._adapter_mac = "02:AA:BB:CC:DD:EE"
        self._limit = max_connections
        self._supports_adv_tx = supports_adv_tx
        self._connected: set[int] = set()
        self.disconnects: list[int] = []
        self.written_gatt: list[tuple[int, int, bytes, bool]] = []
        self.written_desc: list[tuple[int, int, bytes]] = []
        self.notifies: list[tuple[int, int, bool]] = []
        self.sent_mesh_pdus: list[bytes] = []
        self.cleared_caches: list[int] = []
        self.on_raw_adv = None
        self.on_gatt_notify = None
        self.on_peripheral_disconnect = None

    @property
    def adapter_mac(self) -> str:
        return self._adapter_mac

    @property
    def connections_limit(self) -> int:
        return self._limit

    @property
    def allocated_addresses(self) -> list[int]:
        return sorted(self._connected)

    @property
    def supports_adv_tx(self) -> bool:
        return self._supports_adv_tx

    async def start(self, *, on_raw_adv, on_gatt_notify, on_peripheral_disconnect) -> None:
        self.on_raw_adv = on_raw_adv
        self.on_gatt_notify = on_gatt_notify
        self.on_peripheral_disconnect = on_peripheral_disconnect

    async def stop(self) -> None:
        self._connected.clear()

    async def set_scanner_mode(self, _mode: int) -> None:
        return None

    async def connect(self, address: int, *, address_type: int = 0, use_cache: bool = False) -> int:
        del address_type, use_cache
        if len(self._connected) >= self._limit and address not in self._connected:
            raise BleProxyError("No slots", error_code=13)
        self._connected.add(address)
        return 69

    async def disconnect(self, address: int) -> None:
        if address in self._connected:
            self._connected.discard(address)
            self.disconnects.append(address)

    async def clear_cache(self, address: int) -> bool:
        self.cleared_caches.append(address)
        return True

    async def get_services(self, _address: int) -> list[ProxyGattService]:
        return [
            ProxyGattService(
                uuid=GATT_PROXY_SERVICE_UUID,
                handle=10,
                characteristics=[
                    ProxyGattCharacteristic(
                        uuid=GATT_PROXY_DATA_IN_UUID,
                        handle=11,
                        properties=encode_gatt_properties(["write-without-response"]),
                    ),
                    ProxyGattCharacteristic(
                        uuid=GATT_PROXY_DATA_OUT_UUID,
                        handle=14,
                        properties=encode_gatt_properties(["notify"]),
                        descriptors=[ProxyGattDescriptor(uuid="00002902-0000-1000-8000-00805f9b34fb", handle=15)],
                    ),
                ],
            )
        ]

    async def read_gatt(self, _address: int, _handle: int) -> bytes:
        return b"\xde\xad"

    async def write_gatt(self, address: int, handle: int, data: bytes, *, response: bool = False) -> None:
        self.written_gatt.append((address, handle, bytes(data), response))

    async def read_descriptor(self, _address: int, _handle: int) -> bytes:
        return b"\x01\x00"

    async def write_descriptor(self, address: int, handle: int, data: bytes) -> None:
        self.written_desc.append((address, handle, bytes(data)))

    async def set_notify(self, address: int, handle: int, *, enable: bool = True) -> None:
        self.notifies.append((address, handle, enable))

    async def send_mesh_pdu(self, net_pdu: bytes) -> bool:
        self.sent_mesh_pdus.append(bytes(net_pdu))
        return True


class TestBleProxyServer(unittest.IsolatedAsyncioTestCase):
    def test_wire_helpers_hci_and_cli_args(self) -> None:
        # 1. Reconstruct Core Spec AD bytes from Bleak AdvertisementData
        adv = SimpleNamespace(
            service_data={
                "0000fe95-0000-1000-8000-00805f9b34fb": b"\x50\x58\x5b\x05\x01",
                "00001828-0000-1000-8000-00805f9b34fb": b"\x00\x01\x02\x03\x04\x05\x06\x07\x08",
            },
            service_uuids=["00001828-0000-1000-8000-00805f9b34fb"],
            manufacturer_data={0x038F: b"\x01\x02"},
            local_name="N1ProxyTest",
        )
        raw_ad = build_raw_ad_from_bleak(adv)
        self.assertLessEqual(len(raw_ad), 62)
        parsed = parse_raw_ble_adv("11:22:33:44:55:66", -54, raw_ad)
        self.assertEqual(parsed.mibeacon_raw, b"\x50\x58\x5b\x05\x01")
        self.assertEqual(parsed.mesh_proxy_data, b"\x00\x01\x02\x03\x04\x05\x06\x07\x08")
        self.assertEqual(parsed.local_name, "N1ProxyTest")

        # 2. UUID wire encoding for short 16-bit & full 128-bit UUIDs
        short_enc = encode_esphome_uuid_fields("00001828-0000-1000-8000-00805f9b34fb", full_field=1, short_field=4)
        tag, pos = pb_decode_varint(short_enc, 0)
        val, _ = pb_decode_varint(short_enc, pos)
        self.assertEqual(tag >> 3, 4)
        self.assertEqual(val, 0x1828)

        full_enc = encode_esphome_uuid_fields("12345678-9abc-def0-1234-56789abcdef0", full_field=1, short_field=4)
        t1, p1 = pb_decode_varint(full_enc, 0)
        v1, p1 = pb_decode_varint(full_enc, p1)
        t2, p2 = pb_decode_varint(full_enc, p1)
        v2, _ = pb_decode_varint(full_enc, p2)
        self.assertEqual((t1 >> 3, t2 >> 3), (1, 1))
        self.assertEqual((v1, v2), (0x123456789ABCDEF0, 0x123456789ABCDEF0))

        # 3. Parse Linux HCI LE Advertising Report (0x02) & Extended Advertising Report (0x0D) carrying 0x2A
        mesh_pdu = bytes(range(14, 32))
        ad_mesh = bytes((1 + len(mesh_pdu), 0x2A)) + mesh_pdu
        self.assertTrue(raw_ad_has_mesh_ad(ad_mesh))
        self.assertFalse(raw_ad_has_mesh_ad(raw_ad))

        mac_le = bytes.fromhex("AABBCCDDEEFF")[::-1]
        legacy_body = (
            bytes((0x02, 1, 0x03, 0x00))
            + mac_le
            + bytes((len(ad_mesh),))
            + ad_mesh
            + struct.pack("<b", -61)
        )
        legacy_pkt = bytes((0x04, 0x3E, len(legacy_body))) + legacy_body
        self.assertEqual(
            parse_hci_le_adv_event(legacy_pkt),
            [("AA:BB:CC:DD:EE:FF", 0, -61, ad_mesh)],
        )

        ext_body = (
            bytes((0x0D, 1))
            + struct.pack("<HB6sBBbbbHB6sB", 0, 1, mac_le, 1, 0, 0, 0, -58, 0, 0, b"\x00" * 6, len(ad_mesh))
            + ad_mesh
        )
        ext_pkt = bytes((0x04, 0x3E, len(ext_body))) + ext_body
        self.assertEqual(
            parse_hci_le_adv_event(ext_pkt),
            [("AA:BB:CC:DD:EE:FF", 1, -58, ad_mesh)],
        )

        # 4. Build HCI LE TX commands
        cmds = build_hci_le_adv_commands(mesh_pdu)
        self.assertEqual(len(cmds), 4)
        self.assertEqual(cmds[0][:3], b"\x01\x06\x20")  # LE Set Adv Params
        self.assertEqual(cmds[1][:5], struct.pack("<BHBB", 0x01, 0x2008, 32, len(ad_mesh)))
        self.assertEqual(cmds[2], b"\x01\x0a\x20\x01\x01")
        self.assertEqual(cmds[3], b"\x01\x0a\x20\x01\x00")
        with self.assertRaises(ValueError):
            build_hci_le_adv_commands(b"\x00" * 13)

        # 5. CLI proxy args
        args = parse_args(["--proxy-only", "--proxy-port", "6055", "--proxy-name", "n1-box", "--proxy-raw-hci", "false", "--no-mdns"])
        self.assertTrue(args.proxy_only)
        self.assertEqual(args.proxy_port, 6055)
        self.assertEqual(args.proxy_name, "n1-box")
        self.assertEqual(args.proxy_raw_hci, "false")
        self.assertTrue(args.no_mdns)

    async def _run_loopback(self, *, encrypted: bool) -> None:
        psk_raw = os.urandom(32) if encrypted else None
        psk_b64 = base64.b64encode(psk_raw).decode("ascii") if psk_raw else ""
        backend = _FakeBleBackend(supports_adv_tx=True)
        srv = EspHomeProxyServer(
            backend,
            host="127.0.0.1",
            port=0,
            name="n1-ble-proxy",
            noise_psk=psk_b64,
            advertise_mdns=False,
        )
        port = await srv.start()
        advs = []
        notifies = []
        client = EspHomeProxyClient(
            "127.0.0.1",
            port,
            noise_psk=psk_b64,
            on_raw_adv=lambda _n, adv: advs.append(adv),
            on_gatt_notify=lambda _n, addr, h, data: notifies.append((addr, h, data)),
        )
        try:
            info = await client.connect(timeout=5.0)
            self.assertEqual(info.name, "n1-ble-proxy")
            self.assertEqual(info.mac_address, "02:AA:BB:CC:DD:EE")
            self.assertTrue(client.supports_active_ble)
            self.assertTrue(client.supports_remote_caching)
            self.assertTrue(client.supports_scanner_state)
            self.assertTrue(client.supports_adv_tx)

            await client.subscribe_bluetooth()
            await asyncio.sleep(0.05)
            self.assertTrue(client.subscription_confirmed)
            self.assertEqual(client.connections_free, 3)
            self.assertEqual(client.connections_limit, 3)

            # Stream raw MiBeacon + 0x2A Mesh ADV packets
            ble_mac = "AA:BB:CC:11:22:33"
            addr_int = mac_str_to_int(ble_mac)
            raw_mb = bytes([4, 0x16]) + struct.pack("<H", 0xFE95) + b"\x50"
            assert backend.on_raw_adv is not None
            backend.on_raw_adv(addr_int, 0, -52, raw_mb)
            await asyncio.sleep(0.09)
            self.assertEqual(len(advs), 1)
            self.assertEqual(advs[0].mac, ble_mac)
            self.assertEqual(advs[0].rssi, -52)
            self.assertEqual(advs[0].mibeacon_raw, b"\x50")

            # Connect, discover GATT services, enable notify, write descriptor + char, receive notify
            mtu = await client.ble_connect(addr_int)
            self.assertEqual(mtu, 69)
            svcs = await client.ble_get_services(addr_int)
            self.assertEqual(len(svcs), 1)
            self.assertEqual(svcs[0].characteristics[1].cccd_handle, 15)

            await client.ble_start_notify(addr_int, 14)
            await client.ble_write_descriptor(addr_int, 15, b"\x01\x00")
            await client.ble_write_gatt(addr_int, 11, b"\x01\x02", response=True)
            assert backend.on_gatt_notify is not None
            backend.on_gatt_notify(addr_int, 14, b"\xaa\xbb")
            await asyncio.sleep(0.05)

            self.assertEqual(backend.notifies, [(addr_int, 14, True)])
            self.assertEqual(backend.written_desc, [(addr_int, 15, b"\x01\x00")])
            self.assertEqual(backend.written_gatt, [(addr_int, 11, b"\x01\x02", True)])
            self.assertEqual(notifies, [(addr_int, 14, b"\xaa\xbb")])

            # send_mesh_pdu TX service
            sample_pdu = bytes.fromhex("00112233445566778899aabbccddeeff")
            self.assertTrue(await client.send_adv_mesh_pdu(sample_pdu))
            await asyncio.sleep(0.05)
            self.assertEqual(backend.sent_mesh_pdus, [sample_pdu])

            # Disconnect cleans up owned BLE handle
            await client.ble_disconnect(addr_int)
            for _ in range(20):
                if addr_int in backend.disconnects:
                    break
                await asyncio.sleep(0.02)
            self.assertIn(addr_int, backend.disconnects)
        finally:
            await client.close()
            await srv.stop()

    async def test_plaintext_and_noise_loopback(self) -> None:
        await self._run_loopback(encrypted=False)
        await self._run_loopback(encrypted=True)

        # Wrong Noise PSK rejected
        right_psk = base64.b64encode(os.urandom(32)).decode("ascii")
        wrong_psk = base64.b64encode(os.urandom(32)).decode("ascii")
        backend = _FakeBleBackend(supports_adv_tx=False)
        srv = EspHomeProxyServer(backend, host="127.0.0.1", port=0, noise_psk=right_psk, advertise_mdns=False)
        port = await srv.start()
        bad_client = EspHomeProxyClient("127.0.0.1", port, noise_psk=wrong_psk)
        try:
            with self.assertRaises(EspHomeApiError):
                await bad_client.connect(timeout=3.0)
        finally:
            await bad_client.close()
            await srv.stop()

    async def test_pool_with_linux_proxy_server_and_disconnect_cleanup(self) -> None:
        # Verify EspHomeProxyPool seamlessly pairs with EspHomeProxyServer for 0x1828 + 0x2A + send_mesh_pdu
        net_key = "00112233445566778899aabbccddeeff"
        app_key = "ffeeddccbbaa99887766554433221100"
        eng = MeshEngine()
        eng.configure(net_key_hex=net_key, app_key_hex=app_key, iv_index=0, unicast_address=0x7E88, seq=1)

        node_eng = MeshEngine()
        node_eng.configure(net_key_hex=net_key, app_key_hex=app_key, iv_index=0, unicast_address=0x0010, seq=1)
        node_eng.register_device(
            SimpleNamespace(did="sw1", name="Switch 1", mac="", pri_address=0x0010, ele_num=1, category="switch", proto="sig", saved=True, pdid=0, model="", urn="", mesh_type=0, dev_key="")
        )

        backend = _FakeBleBackend(supports_adv_tx=True)
        srv = EspHomeProxyServer(backend, host="127.0.0.1", port=0, name="n1-pool-proxy", advertise_mdns=False)
        port = await srv.start()

        mesh_events = []
        pool = EspHomeProxyPool(eng, on_mesh_event=mesh_events.append)
        pool.set_proxies([ProxyConfig(host="127.0.0.1", port=port, name="n1-pool-proxy")])
        await pool.start()
        try:
            # Wait for client connection
            for _ in range(30):
                if pool.connected_proxy_keys:
                    break
                await asyncio.sleep(0.05)
            self.assertEqual(len(pool.connected_proxy_keys), 1)

            # Push a 0x1828 proxy advertisement + 0x2A status broadcast from node_eng
            ble_mac = "AA:BB:CC:00:00:10"
            proxy_svc = b"\x00" + eng.network_id
            raw_proxy_ad = bytes([1 + 2 + len(proxy_svc), 0x16]) + struct.pack("<H", 0x1828) + proxy_svc
            pdu = node_eng.build_network_pdus_for_access(0xFFFF, OP_GEN_ONOFF_STATUS + b"\x01")[0]
            raw_mesh_ad = bytes([1 + len(pdu), 0x2A]) + pdu
            assert backend.on_raw_adv is not None
            backend.on_raw_adv(mac_str_to_int(ble_mac), 0, -50, raw_proxy_ad)
            backend.on_raw_adv(mac_str_to_int(ble_mac), 0, -50, raw_mesh_ad)

            for _ in range(40):
                if mesh_events and pool.has_active_gatt:
                    break
                await asyncio.sleep(0.05)

            self.assertTrue(any(e.get("kind") == "gen_onoff_status" for e in mesh_events))
            self.assertTrue(pool.has_active_gatt)

            # Verify sar_encode / write path reached backend
            tx_pdus = eng.build_network_pdus_for_access(0x0010, b"\x82\x02\x01\x01")
            ok_gatt = await pool.send_mesh_pdus(tx_pdus)
            self.assertTrue(ok_gatt)
            self.assertTrue(any(h == 11 for _, h, _, _ in backend.written_gatt))
            self.assertEqual(sar_encode(PROXY_MSG_NETWORK, tx_pdus[0], mtu=69)[0][0] & 0x3F, PROXY_MSG_NETWORK)

            # Simulate GATT drop with no replacement 0x1828 candidate -> falls back to send_mesh_pdu 0x2A ADV TX
            pool._candidates.clear()
            assert backend.on_peripheral_disconnect is not None
            await backend.disconnect(mac_str_to_int(ble_mac))
            backend.on_peripheral_disconnect(mac_str_to_int(ble_mac), 0)
            for _ in range(20):
                if not pool.has_active_gatt:
                    break
                await asyncio.sleep(0.05)
            self.assertFalse(pool.has_active_gatt)
            ok_adv, bearer, _detail = await pool.send_mesh_pdus_detailed(tx_pdus, prefer_adv_fallback=True)
            self.assertTrue(ok_adv)
            self.assertEqual(bearer, "adv_0x2a")
            for _ in range(20):
                if len(backend.sent_mesh_pdus) == len(tx_pdus):
                    break
                await asyncio.sleep(0.02)
            self.assertEqual(backend.sent_mesh_pdus, tx_pdus)
        finally:
            await pool.stop()
            await asyncio.sleep(0.05)
            self.assertEqual(backend.allocated_addresses, [])
            await srv.stop()

    async def test_non_subscribing_client_disconnect_closes_socket_cleanly(self) -> None:
        backend = _FakeBleBackend(supports_adv_tx=False)
        srv = EspHomeProxyServer(backend, host="127.0.0.1", port=0, name="n1-clean-close", advertise_mdns=False)
        port = await srv.start()
        client = EspHomeProxyClient("127.0.0.1", port)
        try:
            await client.connect(timeout=3.0)
            await asyncio.sleep(0.03)
            self.assertEqual(len(srv._sessions), 1)
            sess = next(iter(srv._sessions))
            self.assertFalse(sess.sub_adv)
            self.assertFalse(sess._closed)

            await client.close()
            for _ in range(30):
                if sess._closed and not srv._sessions:
                    break
                await asyncio.sleep(0.02)
            self.assertTrue(sess._closed)
            self.assertTrue(sess.writer.is_closing())
            self.assertEqual(len(srv._sessions), 0)
        finally:
            await client.close()
            await srv.stop()

    async def test_linux_raw_hci_disables_adv_when_send_cancelled_mid_tx(self) -> None:
        loop = asyncio.get_running_loop()
        sent_cmds: list[bytes] = []
        adv_enabled_ev = asyncio.Event()

        class _FakeHciSocket:
            def send(self, data: bytes) -> int:
                sent_cmds.append(bytes(data))
                return len(data)

            def close(self) -> None:
                return None

            def fileno(self) -> int:
                return -1

        class _FakeLoopProxy:
            async def sock_sendall(self, _sock, data: bytes) -> None:
                sent_cmds.append(bytes(data))
                if data == b"\x01\x0a\x20\x01\x01":
                    adv_enabled_ev.set()

            def remove_reader(self, _fd: int) -> None:
                return None

        tr = LinuxRawHciMeshTransport(adapter="hci0", tx_duration_ms=250)
        tr._sock = _FakeHciSocket()  # type: ignore[assignment]
        tr._loop = _FakeLoopProxy()  # type: ignore[assignment]
        tr.available = True

        pdu = bytes(range(14, 32))
        task = loop.create_task(tr.send_mesh_pdu(pdu, duration_ms=250, repeats=1))
        await asyncio.wait_for(adv_enabled_ev.wait(), timeout=1.0)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task

        self.assertIn(b"\x01\x0a\x20\x01\x01", sent_cmds)
        self.assertEqual(sent_cmds[-1], b"\x01\x0a\x20\x01\x00")
        tr.stop()

    async def test_multi_arg_send_mesh_pdu_batch_parsing(self) -> None:
        calls: list[tuple[bytes, int | None, int]] = []

        class _MultiArgBackend(_FakeBleBackend):
            async def send_mesh_pdu(  # type: ignore[override]
                self,
                net_pdu: bytes,
                *,
                duration_ms: int | None = None,
                repeats: int = 1,
            ) -> bool:
                calls.append((bytes(net_pdu), duration_ms, repeats))
                return True

        backend = _MultiArgBackend(supports_adv_tx=True)
        srv = EspHomeProxyServer(backend, host="127.0.0.1", port=0, name="n1-batch-tx", advertise_mdns=False)
        port = await srv.start()
        client = EspHomeProxyClient("127.0.0.1", port)
        try:
            await client.connect(timeout=3.0)
            pdu1 = bytes(range(14, 32))
            pdu2 = bytes(range(30, 48))
            batch_hex = f"{pdu1.hex()}, not_hex; {pdu2.hex()} dead"
            req_pb = (
                pb_field_fixed32(1, SEND_MESH_PDU_SERVICE_KEY, force=True)
                + pb_field_bytes(2, pb_field_str(4, batch_hex, force=True))
                + pb_field_bytes(2, pb_field_varint(2, 160, force=True) + pb_field_sint32(5, 160, force=True))
                + pb_field_bytes(2, pb_field_varint(2, 3, force=True) + pb_field_sint32(5, 3, force=True))
            )
            await client._write_and_drain([(MSG_EXECUTE_SERVICE_REQ, req_pb)], timeout=3.0)
            for _ in range(30):
                if len(calls) >= 2:
                    break
                await asyncio.sleep(0.02)
            self.assertEqual(calls, [(pdu1, 160, 3), (pdu2, 160, 3)])
        finally:
            await client.close()
            await srv.stop()

    async def test_server_stop_with_active_connected_client_does_not_hang(self) -> None:
        backend = _FakeBleBackend(supports_adv_tx=False)
        srv = EspHomeProxyServer(backend, host="127.0.0.1", port=0, name="n1-stop-active", advertise_mdns=False)
        port = await srv.start()
        client = EspHomeProxyClient("127.0.0.1", port)
        try:
            await client.connect(timeout=3.0)
            await asyncio.sleep(0.03)
            self.assertEqual(len(srv._sessions), 1)
            await asyncio.wait_for(srv.stop(), timeout=2.0)
            self.assertIsNone(srv._server)
            self.assertEqual(srv._sessions, set())
        finally:
            await client.close()


if __name__ == "__main__":
    unittest.main()
