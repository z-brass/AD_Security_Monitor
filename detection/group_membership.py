### Detection goal ###
## detect when a user/computer account is added to a privileged AD group
## Event IDs: 4728, 4732, 4756 (Global, local, universal group changes)
## We do not want an alert EVERY TIME a user is added to any group
## Strictly privileged groups like admins & account operators

PRIVILEGED_GROUPS = [
    "Domain Admins",
    "Enterprise Admins",
    "Schema Admins",
    "Administrators",
    "Account Operators",
    "Backup Operators",
    "Server Operators",
    "DnsAdmins"
]

def detect_group_membership(events):
    alerts = []

    monitored_event_ids = [4728, 4732, 4756]

    for event in events:
        if event.get("event_id") not in monitored_event_ids:
            continue

        group_name = event.get("group_name")
        member_name = event.get("member_name")
        actor = event.get("actor")
        timestamp = event.get("timestamp")

        if group_name in PRIVILEGED_GROUPS:
            alert = {
                "rule": "AUTH-004",
                "severity": "High",
                "targeted_user": member_name,
                "targeted_group": group_name,
                "actor": actor,
                "event_id": event.get("event_id"),
                "timestamp": timestamp,
                "description": (
                    "Account added to privileged Active Directory group. "
                    "Potential security risk or unauthorized access attempt."
                )
            }
            alerts.append(alert)

    return alerts