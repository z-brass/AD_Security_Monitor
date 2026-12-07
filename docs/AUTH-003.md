# AUTH-003: Account Lockout Detection

## Overview
Detects account lockout events within an Active Directory environment by monitoring Windows Security Event ID 4740.

## Detection Logic
- **Event ID:** 4740 — A user account was locked out.
- **Detection Method:** Identifies Windows Security events with Event ID 4740.
- **Severity:** Medium.
- **Alert Trigger:** An alert is generated whenever a matching account lockout event is detected.

## Extracted Information
The detection extracts the following information from the Windows event:
- **Targeted User:** The account that was locked out.
- **Actor:** The associated caller/computer information recorded in the event.
- **Timestamp:** The time the account was locked out.

## Security Relevance
Account lockouts can indicate repeated failed authentication attempts, potentially associated with brute-force attacks, password spraying, or compromised credentials.

However, legitimate activity can also cause account lockouts, such as users repeatedly entering incorrect passwords or services attempting authentication with outdated credentials.

## Testing and Validation
The detection was validated using controlled Windows event samples and automated unit tests.

Test scenarios included:
1. A valid Event ID 4740 generates an alert.
2. An unrelated event does not generate an alert.
3. Multiple account lockout events are handled correctly.

## Limitations
- A lockout event alone does not establish malicious activity.
- The detection does not independently identify the original source of failed authentication attempts.
- Additional investigation should examine related authentication failures, source systems, affected accounts, and the timing of lockout events.

## Recommended Investigation
1. Identify the affected account.
2. Review Event ID 4625 (failed logon attempts) for related activity.
3. Examine Event ID 4771 for Kerberos pre-authentication failures.
4. Identify the source computer associated with the lockout.
5. Determine whether the activity is consistent with normal user behavior or a potential authentication attack.