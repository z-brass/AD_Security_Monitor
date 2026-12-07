def detect_account_lockout(events):
    alerts = []

    for event in events:
        if event.get("event_id") == 4740:
            username = event.get("username")
            actor = event.get("actor")
            timestamp = event.get("timestamp")

            alert = {
                "rule": "AUTH-003",
                "severity": "Medium",
                "targeted_user": username,
                "actor": actor,
                "caller_computer": event.get("caller_computer"),
                "timestamp": timestamp,
                "description": f"Active Directory user account lockout detected."
            }

            alerts.append(alert)

    return alerts

