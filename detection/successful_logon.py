# What we are parsing in auth-005
## event_id, username, source_ip, logon_type, workstation

PRIVILEGED_ACCOUNTS = [
    "administrator",
    "admin",
    "backup_admin"
]

def detect_successful_logon(events):
    alerts = []

    for event in events:
        if event.get("event_id") != 4624:
            continue

        username = event.get("username")
        logon_type = event.get("logon_type")

        if not username or not logon_type:
            continue
        if username.lower() not in PRIVILEGED_ACCOUNTS:
            continue
        if logon_type != "10": ## Remote Interactive (RDP)
            continue

        alert = {
            "rule": "AUTH-005",
            "severity": "High",
            "username": username,
            "source_ip": event.get("source_ip"),
            "logon_type": logon_type,
            "workstation": event.get("workstation"),
            "description": (
                "Successful remote logon detected for a privileged account. "
                "Further investigation is recommended to ensure the security of the system."
            )
        }
        alerts.append(alert)

    return alerts