import unittest
from unittest.mock import patch, MagicMock
import socket
import ipaddress
from linuxredline.core.network import (
    connection_from_psutil,
    collect_connections,
    collect_connections_privileged,
    external_connections,
    listening_connections,
    local_ips,
    format_bytes,
    is_private_or_local
)

class TestNetworkExtended(unittest.TestCase):

    def test_connection_from_psutil_edge_cases(self):
        # Test with no remote address
        mock_conn = MagicMock()
        mock_conn.pid = 1234
        mock_conn.family = socket.AF_INET
        mock_conn.type = socket.SOCK_STREAM
        mock_conn.laddr = ("192.168.1.1", 80)
        mock_conn.raddr = None
        mock_conn.status = "LISTEN"
        mock_conn.uid = 1000

        result = connection_from_psutil(mock_conn, {1234: "test_process"})
        self.assertEqual(result.remote_address, ":0")

    @patch('psutil.net_connections')
    @patch('linuxredline.core.network._process_names')
    def test_collect_connections_empty(self, mock_names, mock_net_conns):
        mock_names.return_value = {}
        mock_net_conns.return_value = []
        results = collect_connections()
        self.assertEqual(len(results), 0)

    @patch('psutil.net_connections')
    def test_collect_connections_permission_denied(self, mock_net_conns):
        import psutil
        mock_net_conns.side_effect = psutil.AccessDenied(1)
        with self.assertRaises(RuntimeError) as cm:
            collect_connections()
        self.assertIn("Could not read network connections", str(cm.exception))

    def test_format_bytes_large(self):
        # 1024^3 = 1073741824
        self.assertEqual(format_bytes(1024**3), "1.0 GB")
        # Just slightly less than 1024^3
        self.assertEqual(format_bytes(1024**3 - 1), "1024.0 MB")

    def test_is_private_or_local_ipv6(self):
        self.assertTrue(is_private_or_local("::1"))
        self.assertTrue(is_private_or_local("fc00::1"))
        self.assertTrue(is_private_or_local("2001:db8::"))
        self.assertFalse(is_private_or_local("2001:4860:4860::8888"))

    @patch('linuxredline.core.env.PrivilegeManager.run_privileged')
    def test_collect_connections_privileged_parses_ss(self, mock_run):
        mock_run.return_value = MagicMock(stdout=(
            "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
            "udp UNCONN 0 0 0.0.0.0:68 0.0.0.0:* *\n"
            "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1234,fd=3))\n"
            "tcp ESTAB 0 0 10.0.0.5:443 93.184.216.34:443 users:((\"curl\",pid=999,fd=5))\n"
        ))
        connections = collect_connections_privileged()
        self.assertEqual(len(connections), 3)
        self.assertEqual({c.protocol for c in connections}, {"UDP", "TCP"})
        listening = next(c for c in connections if c.status == "LISTEN")
        self.assertEqual(listening.pid, 1234)
        self.assertEqual(listening.local_address, "0.0.0.0:22")
        established = next(c for c in connections if c.status == "ESTAB")
        self.assertEqual(established.pid, 999)
        self.assertEqual(established.remote_address, "93.184.216.34:443")

    @patch('linuxredline.core.env.PrivilegeManager.run_privileged')
    def test_collect_connections_privileged_empty_output(self, mock_run):
        mock_run.return_value = MagicMock(stdout="")
        self.assertEqual(collect_connections_privileged(), [])

if __name__ == "__main__":
    unittest.main()
