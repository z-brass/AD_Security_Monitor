from detection.successful_logon import detect_successful_logon
import unittest


class TestSuccessfulLogon(unittest.TestCase):
    def test_privileged_remote_logon(self):
        events = [
            {
                "event_id": 4624,
                "username": "Administrator",
            "logon_type": "10",
            "source_ip": "192.168.100.20",
            "workstation": "CLIENT01"
        }
    ]

        alerts = detect_successful_logon(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule"], "AUTH-005")
        self.assertEqual(alerts[0]["severity"], "High")


    def test_non_privileged_remote_logon(self):
        events = [
            {
                "event_id": 4624,
                "username": "jsmith",
                "logon_type": "10",
                "source_ip": "192.168.100.20",
                "workstation": "CLIENT01"
            }
        ]

        alerts = detect_successful_logon(events)

        self.assertEqual(len(alerts), 0)


    def test_privileged_local_logon(self):
        events = [
            {
                "event_id": 4624,
                "username": "Administrator",
                "logon_type": "2",
                "source_ip": None,
                "workstation": "DC01"
            }
        ]

        alerts = detect_successful_logon(events)

        self.assertEqual(len(alerts), 0)


    def test_missing_username(self):
        events = [
            {
                "event_id": 4624,
                "username": None,
                "logon_type": "10"
            }
        ]

        alerts = detect_successful_logon(events)

        self.assertEqual(len(alerts), 0)


    def test_missing_logon_type(self):
        events = [
            {
                "event_id": 4624,
                "username": "Administrator",
                "logon_type": None
            }
        ]

        alerts = detect_successful_logon(events)

        self.assertEqual(len(alerts), 0)

if __name__ == "__main__":
    unittest.main()


# python -m unittest tests/test_successful_logon.py -v