import struct
import subprocess
import sys
import unittest

from observer import name_from_query


def packet(domain="example.com"):
    labels = b"".join(bytes([len(part)]) + part.encode("ascii") for part in domain.split("."))
    dns = b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + labels + b"\x00\x00\x01\x00\x01"
    udp = struct.pack("!HHHH", 40000, 53, 8 + len(dns), 0) + dns
    ip = bytearray(20)
    ip[0] = 0x45
    ip[9] = 17
    ip[2:4] = struct.pack("!H", len(ip) + len(udp))
    return b"\x00" * 12 + b"\x08\x00" + bytes(ip) + udp


class ObserverTests(unittest.TestCase):
    def test_probe_dependencies_are_loaded_before_privilege_drop(self):
        code = ("import observer,sys; "
                "assert 'core.testers.isp_detector' in sys.modules; "
                "assert 'core.testers.tls_tester' in sys.modules")
        subprocess.run([sys.executable, "-c", code], check=True, capture_output=True)

    def test_regular_query(self):
        self.assertEqual(name_from_query(packet()), "example.com")

    def test_internal_name_skipped(self):
        self.assertIsNone(name_from_query(packet("router.local")))

    def test_truncated_or_invalid_packet_skipped(self):
        self.assertIsNone(name_from_query(packet()[:-2]))
        bad = bytearray(packet())
        bad[14] = 0x40
        self.assertIsNone(name_from_query(bad))

    def test_fragment_skipped(self):
        bad = bytearray(packet())
        bad[20] = 0x20
        self.assertIsNone(name_from_query(bad))

    def test_udp_data_beyond_ip_datagram_skipped(self):
        bad = bytearray(packet())
        bad[16:18] = struct.pack("!H", 40)
        self.assertIsNone(name_from_query(bad))


if __name__ == "__main__":
    unittest.main()
