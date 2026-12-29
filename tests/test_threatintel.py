import unittest
from unittest.mock import patch, MagicMock
import urllib.request
import json
from linuxredline.core.threatintel import virustotal_ip, abuseipdb_ip, lookup_ip, IntelError

class TestThreatIntel(unittest.TestCase):

    @patch('urllib.request.urlopen')
    def test_virustotal_ip_success(self, mock_urlopen):
        # Mock the response for VirusTotal
        mock_response = MagicMock()
        mock_response.read.return_value = json.dumps({
            "data": {
                "attributes": {
                    "country": "BR",
                    "asn": "123",
                    "owner": "Provider",
                    "tags": [],
                    "last_analysis_stats": {
                        "malicious": 5,
                        "suspicious": 2,
                        "harmless": 10,
                        "undetected": 20
                    }
                }
            }
        }).encode('utf-8')
        mock_response.__enter__.return_value = mock_response
        mock_urlopen.return_value = mock_response

        result = virustotal_ip("1.1.1.1", "fake_vt_key")
        
        self.assertEqual(result["source"], "VirusTotal")
        self.assertEqual(result["malicious"], 5)
        self.assertEqual(result["country"], "BR")

    @patch('urllib.request.urlopen')
    def test_abuseipdb_ip_success(self, mock_urlopen):
        # Mock the response for AbuseIPDB
        mock_response = MagicMock()
        mock_response.read.return_value = json.dumps({
            "data": {
                "abuseConfidenceScore": 85,
                "countryCode": "BR",
                "isp": "ISP Name",
                "domain": "example.com",
                "totalReports": 100,
                "isWhitelisted": False
            }
        }).encode('utf-8')
        mock_response.__enter__.return_value = mock_response
        mock_urlopen.return_value = mock_response

        result = abuseipdb_ip("1.1.1.1", "fake_abuse_key")
        
        self.assertEqual(result["source"], "AbuseIPDB")
        self.assertEqual(result["score"], 85)
        self.assertEqual(result["country"], "BR")

    def test_lookup_ip_virustotal(self):
        # Testing the router function
        with patch('linuxredline.core.threatintel.virustotal_ip') as mock_vt:
            mock_vt.return_value = {"source": "VirusTotal", "ip": "1.1.1.1"}
            result = lookup_ip("1.1.1.1", "virustotal", "key1", "key2")
            self.assertEqual(result["source"], "VirusTotal")
            mock_vt.assert_called_once_with("1.1.1.1", "key1")

    def test_lookup_ip_abuseipdb(self):
        # Testing the router function
        with patch('linuxredline.core.threatintel.abuseipdb_ip') as mock_abuse:
            mock_abuse.return_value = {"source": "AbuseIPDB", "ip": "1.1.1.1"}
            result = lookup_ip("1.1.1.1", "abuseipdb", "key1", "key2")
            self.assertEqual(result["source"], "AbuseIPDB")
            mock_abuse.assert_called_once_with("1.1.1.1", "key2")

    def test_lookup_ip_invalid_service(self):
        with self.assertRaises(IntelError) as cm:
            lookup_ip("1.1.1.1", "invalid", "key1", "key2")
        self.assertIn("Unknown intelligence service", str(cm.exception))

    @patch('urllib.request.urlopen')
    def test_intel_error_handling(self, mock_urlopen):
        # Simulate a 404 error
        mock_response = MagicMock()
        mock_response.read.return_value = b"Not Found"
        mock_response.code = 404
        mock_response.__enter__.return_value = mock_response
        mock_urlopen.return_value = mock_response

        with self.assertRaises(IntelError) as cm:
            virustotal_ip("1.1.1.1", "key")
        self.assertIn("Invalid response", str(cm.exception))

if __name__ == "__main__":
    unittest.main()
