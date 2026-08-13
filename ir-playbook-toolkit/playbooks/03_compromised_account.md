# Playbook 03 — Compromised User Account

**Severity tier:** High (escalates to Critical if the account has administrative privileges)

## 1. Preparation (before this happens)
- Ensure MFA is enforced on all accounts, especially privileged and remote-access ones
- Maintain session/token revocation capability across all connected apps (SSO logout-everywhere)
- Know your identity provider's audit log retention and query capability in advance

## 2. Detection & Analysis
- [ ] Confirm the compromise indicator: impossible travel alert? Password spray target? User self-reported (clicked phishing link, entered credentials)?
- [ ] Review the account's recent sign-in history for anomalies — unfamiliar IPs, devices, locations, times
- [ ] Check what the account **did** after the suspected compromise time: emails sent/rules created (attacker mailbox rules are common — check for auto-forwarding rules), files accessed, group memberships changed
- [ ] Determine account privilege level — standard user vs admin vs service account changes the response speed and scope significantly

## 3. Containment
- [ ] **Force password reset immediately**
- [ ] **Revoke all active sessions and tokens** (critical — password reset alone does not invalidate existing sessions/API tokens in most platforms)
- [ ] Disable the account temporarily if activity is still ongoing/unclear
- [ ] Check and remove any mailbox forwarding rules or delegate access the attacker may have added
- [ ] If the account has admin rights: review and reverse any privilege/group membership changes made during the compromise window (cross-reference `splunk-detection-rules/03_new_admin_account.md`)

## 4. Eradication & Recovery
- [ ] Re-enable MFA (or enroll it fresh if the attacker may have added their own MFA device — check for newly registered MFA methods, a common persistence technique)
- [ ] Review and revoke any OAuth app permissions granted to third-party apps during the compromise window
- [ ] Confirm no persistence was established elsewhere using the compromised account's access (check for new scheduled tasks, new admin accounts, new inbox rules)

## 5. Post-Incident Activity
- [ ] Determine root cause: phishing? Credential reuse from a breached third-party site? Password spray?
- [ ] If root cause was credential reuse, recommend/enforce a password manager and check for the same password reused on other accounts
- [ ] Update detection tuning if this compromise bypassed existing alerts (e.g. impossible-travel threshold was too loose)

## Key indicators to search for in Splunk
```spl
index=azuread sourcetype="azuread:signin" UserPrincipalName="<affected_user>"
| table _time, IPAddress, Location, DeviceDetail, Status
| sort - _time
```
```spl
index=o365 sourcetype="o365:management:activity" Operation="New-InboxRule" OR Operation="Set-Mailbox"
UserId="<affected_user>"
```
