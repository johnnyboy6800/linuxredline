import unittest
from unittest.mock import patch, MagicMock
import socket
import ipaddress
from linuxredline.core.network import (
    connection_from_psutil,
    collect_connections,
    external_connections,
    listening_connections,
    local_ips,
    format_bytes,
    is_private_or_local
)

class TestNetwork(unittest.TestCase):

    def test_connection_from_psutil(self):
        mock_conn = MagicMock()
        mock_conn.pid = 1234
        mock_conn.family = socket.AF_INET
        mock_conn.type = socket.SOCK_STREAM
        mock_conn.laddr = ("192.168.1.1", 80)
        mock_conn.raddr = ("1.1.1.1", 443)
        mock_conn.status = "ESTABLISHED"
        mock_conn.uid = 1000

        result = connection_from_psutil(mock_conn, {1234: "test_process"})
        self.assertEqual(result.family, "IPv4")
        self.assertEqual(result.protocol, "TCP")
        self.assertEqual(result.local_address, "192.168.1.1:80")
        self.assertEqual(result.remote_address, "1.1.1.1:443")
        self.assertEqual(result.status, "ESTABLISHED")
        self.assertEqual(result.pid, 1234)
        self.assertEqual(result.process_name, "test_process")
        self.assertEqual(result.uid, 1000)

    @patch('psutil.net_connections')
    @patch('linuxredline.core.network._process_names')
    def test_collect_connections(self, mock_names, mock_net_conns):
        mock_names.return_value = {1234: "test_process"}
        
        mock_conn = MagicMock()
        mock_conn.pid = 1234
        mock_conn.family = socket.AF_INET
        mock_conn.type = socket.SOCK_STREAM
        mock_conn.laddr = ("192.168.1.1", 80)
        mock_conn.raddr = ("1.1.1.1", 443)
        mock_conn.status = "ESTABLISHED"
        
        mock_net_conns.return_value = [mock_conn]

        results = collect_connections()
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].pid, 1234)

    def test_external_connections(self):
        mock_conn1 = MagicMock(is_external=True)
        mock_conn2 = MagicMock(is_external=False)
        connections = [mock_conn1, mock_conn2]
        
        results = external_connections(connections)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0], mock_conn1)

    def test_listening_connections(self):
        mock_conn1 = MagicMock(status="LISTEN")
        mock_conn2 = MagicMock(status="ESTABLISHED")
        connections = [mock_conn1, mock_conn2]
        
        results = listening_connections(connections)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0], mock_conn1)

    @patch('psutil.net_if_addrs')
    def test_local_ips(self, mock_if_addrs):
        mock_addr = MagicMock()
        mock_addr.address = "192.168.1.1"
        mock_addr.family = socket.AF_INET
        
        mock_if_addrs.return_value = {
            "eth0": [mock_addr],
            "lo": [MagicMock(address="127.0.0.1", family=socket.AF_INET6)]
        }
        
        results = local_ips()
        # eth0 should be in
        # lo should be in (loopback is true)
        # we expect 2 entries
        self.assertEqual(len(results), 2)
        
        # Find eth0
        eth0 = next(r for r in results if r["interface"] == "eth0")
        self.assertEqual(eth0["address"], "192.168.1.1")
        self.assertEqual(eth0["family"], "IPv4")
        self.assertFalse(eth0["loopback"])

    def test_format_bytes(self):
        self.assertEqual(format_bytes(1024), "1.0 KB")
        self.assertEqual(format_bytes(1048576), "1.0 MB")
        self.assertEqual(format_bytes(100), "100 B")
        self.assertEqual(format_bytes(1024**4), "1.0 TB")

    def test_is_private_or_local(self):
        self.assertTrue(is_private_or_local("192.168.1.1"))
        self.assertTrue(is_private_or_local("10.0.0.1"))
        self.assertTrue(is_private_or_local("127.0.0.1"))
        self.assertFalse(is_private_or_local("8.8.8.8"))

if __name__ == "__main__":
    unittest.main()
