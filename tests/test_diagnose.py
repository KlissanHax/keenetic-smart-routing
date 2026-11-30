import socket
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import diagnose
from core.testers import probe as core_probe


class DiagnoseTests(unittest.TestCase):
    @patch("diagnose.time.sleep")
    @patch("diagnose.resolve", return_value={"addresses": ["1.1.1.1"], "error": None})
    @patch("diagnose.probe_domain")
    def test_bad_certificate_does_not_assert_interception(self, probe, _resolve, _sleep):
        probe.return_value = SimpleNamespace(code="tls_mitm", detail="Unknown CA (possible MITM)", connected_ip="1.1.1.1", ok=False)
        result = diagnose.diagnose("example.com")
        self.assertEqual(result["attempts"][0]["code"], "tls_certificate_error")
        self.assertNotIn("MITM", result["attempts"][0]["detail"])

    @patch("core.testers.probe.probe_mark.create_connection")
    @patch("core.testers.probe._resolve", return_value=["192.168.1.1"])
    def test_private_destination_is_not_probed(self, _resolve, connect):
        result = core_probe.probe_domain("router.example")
        self.assertEqual(result.code, "non_public_destination")
        connect.assert_not_called()

    @patch("diagnose.resolve", return_value={"addresses": ["192.168.1.1"], "error": None})
    @patch("diagnose.socket.create_connection")
    def test_redirect_probe_rejects_private_addresses(self, connect, _resolve):
        result = diagnose.fetch_redirects("example.com")
        self.assertEqual(result[0]["error"], "non_public_or_unresolved")
        connect.assert_not_called()

    @patch("diagnose.time.sleep")
    @patch("diagnose.resolve", return_value={"addresses": [], "error": {"code": socket.EAI_NONAME}})
    @patch("diagnose.probe_domain")
    def test_nonexistent_name_is_not_called_a_block(self, probe, _resolve, _sleep):
        probe.return_value = SimpleNamespace(code="dns_block", detail="not found", connected_ip="", ok=False)
        result = diagnose.diagnose("missing.example")
        self.assertEqual([x["code"] for x in result["attempts"]], ["dns_name_unresolved"] * 2)

    @patch("diagnose.fetch_redirects", return_value=[{"host": "example.com", "status": 403}])
    @patch("diagnose.time.sleep")
    @patch("diagnose.resolve", return_value={"addresses": ["1.1.1.1"], "error": None})
    @patch("diagnose.probe_domain")
    def test_http_403_is_recorded_and_retried(self, probe, _resolve, _sleep, redirects):
        probe.return_value = SimpleNamespace(code="ok", detail="TLSv1.3, HTTP/1.1 403 Forbidden", connected_ip="1.1.1.1", ok=True)
        result = diagnose.diagnose("example.com")
        self.assertEqual(len(result["attempts"]), 2)
        self.assertEqual(result["attempts"][0]["http_status"], 403)
        self.assertEqual(result["http"][0]["status"], 403)
        redirects.assert_called_once()


if __name__ == "__main__":
    unittest.main()
