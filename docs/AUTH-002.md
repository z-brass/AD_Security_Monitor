# AUTH-002: Account Creation Detection

## Overview
Detects the creation of new user accounts within an Active Directory environment by monitoring Windows Security Event ID 4720.

## Detection Logic
- **Event ID:** 4720 — A user account was created.
- **Detection Method:** Identifies Windows Security events with Event ID 4720.
- **Severity:** Medium.
- **Alert Trigger:** An alert is generated whenever a matching account creation event is detected.

## Extracted Information
The detection extracts the following information from the Windows event:
- **Targeted User:** The newly created account.
- **Actor:** The account responsible for creating the new user.
- **Timestamp:** The time the account was created.

## Security Relevance
Unauthorized account creation can indicate persistence, privilege escalation preparation, or unauthorized access within an Active Directory environment.

Attackers may create additional accounts to maintain access to compromised systems, particularly when operating with administrative privileges.

## Testing and Validation
The detection was validated using controlled Windows event samples and automated unit tests.

Test scenarios included:
1. A valid Event ID 4720 generates an alert.
2. An unrelated event does not generate an alert.
3. Missing or unexpected event information is handled appropriately (if covered by the implemented tests).

## Limitations
- The detection identifies account creation but does not independently determine whether the action was authorized.
- Additional investigation is required to establish whether the actor had a legitimate business reason for creating the account.
- Account privileges, group memberships, and subsequent activity should be reviewed during investigation.