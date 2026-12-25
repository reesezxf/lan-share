import http.client
import io
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lan_share import Handler, MAX_ITEMS, MIB, Store


class LanHostTests(unittest.TestCase):
    @staticmethod
    def request_status(host):
        server = SimpleNamespace(
            allowed_hosts={"localhost", "127.0.0.1"},
            server_port=8765,
            https=False,
            csp="default-src 'none'",
            page=b"LanShare",
        )
        connection = Mock()
        connection.getsockname.return_value = ("192.168.1.20", 8765)
        connection.makefile.return_value = io.BytesIO(
            f"GET / HTTP/1.1\r\nHost: {host}\r\n\r\n".encode("ascii")
        )
        output = io.BytesIO()
        connection.sendall.side_effect = output.write
        Handler(connection, ("192.168.1.21", 50000), server)

        output.seek(0)
        with http.client.HTTPResponse(SimpleNamespace(makefile=lambda _: output)) as response:
            response.begin()
            return response.status

    def test_accepts_connection_address_missing_from_discovery(self):
        self.assertEqual(self.request_status("192.168.1.20:8765"), 200)

    def test_rejects_unrecognized_host(self):
        self.assertEqual(self.request_status("192.168.1.30:8765"), 403)

    def test_rejects_wrong_port(self):
        self.assertEqual(self.request_status("192.168.1.20:8766"), 403)


class RetentionTests(unittest.TestCase):
    def test_permanent_history_keeps_older_text_and_files_across_restarts(self):
        session = {"name": "测试设备", "device_id": "test-device"}
        payload = b"old file"
        with TemporaryDirectory() as directory:
            with patch("lan_share.time.time", return_value=1):
                store = Store(directory, MIB, MIB, retention=24 * 3600)
                text_id = store.add_text("旧文字", session)
                file_id = store.save_file(io.BytesIO(payload), len(payload), "old.txt", session)

            store = Store(directory, MIB, MIB, retention=0)
            for number in range(MAX_ITEMS):
                store.add_text(f"新记录 {number}", session)
            store.prune()

            restarted = Store(directory, MIB, MIB, retention=0)
            history = {item["id"]: item for item in restarted.snapshot("")["items"]}
            self.assertEqual(len(history), MAX_ITEMS + 2)
            self.assertEqual(history[text_id]["text"], "旧文字")
            self.assertIn(file_id, history)
            _, handle = restarted.open_file(file_id)
            with handle:
                self.assertEqual(handle.read(), payload)
