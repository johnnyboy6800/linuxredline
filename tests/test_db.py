import unittest
import os
import sqlite3
from linuxredline.core.db import Database

class TestDatabase(unittest.TestCase):
    def setUp(self):
        # Use a temporary database for testing
        self.db_path = "test_db.sqlite"
        self.db = Database(self.db_path)

    def tearDown(self):
        # Close and remove the test database
        self.db.close()
        if os.path.exists(self.db_path):
            os.remove(self.db_path)

    def test_connection(self):
        # Verify if connection is established
        self.assertIsNotNone(self.db._conn)
        # Check if it's a sqlite3 connection
        self.assertIsInstance(self.db._conn, sqlite3.Connection)

    def test_create_investigation(self):
        # Test creating an investigation
        investigation_id = self.db.create_investigation(
            name="Test Investigation",
            description="Testing the DB module."
        )
        self.assertIsInstance(investigation_id, int)
        
        # Verify it exists
        investigation = self.db.get_investigation(investigation_id)
        self.assertIsNotNone(investigation)
        self.assertEqual(investigation["name"], "Test Investigation")

    def test_add_note(self):
        # Test adding a note to an investigation
        inv_id = self.db.create_investigation("Note Test")
        note_id = self.db.add_note(inv_id, "This is a test note.")
        self.assertIsInstance(note_id, int)
        
        # Verify note exists
        notes = self.db.list_notes(inv_id)
        self.assertTrue(any(n["body"] == "This is a test note." for n in notes))

    def test_record_alert(self):
        # Test recording an alert
        inv_id = self.db.create_investigation("Alert Test")
        alert_id = self.db.record_alert(
            category="malware",
            severity="high",
            title="Test Alert",
            description="Test alert description",
            source="system_monitor",
            location="/tmp",
            process_pid=1234,
            investigation_id=inv_id,
            data={"extra_info": "test"}
        )
        self.assertIsInstance(alert_id, int)
        
        # Verify alert exists
        alert = self.db.get_alert(alert_id)
        self.assertIsNotNone(alert)
        self.assertEqual(alert["title"], "Test Alert")

if __name__ == "__main__":
    unittest.main()
