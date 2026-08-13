# Playbook 01 — Phishing Email Reported/Detected

**Severity tier:** Medium–High (escalates to Critical if credentials were entered or a malicious attachment was executed)

## 1. Preparation (before this happens)
- Ensure a "Report Phishing" button/mailbox exists and is monitored
- Maintain an allowlist of known-safe sender domains and a blocklist process for confirmed-malicious ones
- Confirm email gateway/EDR logging is active and searchable in Splunk

## 2. Detection & Analysis
- [ ] Pull the full email headers (From, Reply-To, Return-Path, originating IP) — mismatches between display name and actual sending domain are the first red flag
- [ ] Check sender domain age and reputation (WHOIS, VirusTotal, urlscan.io)
- [ ] Extract and detonate any URLs/attachments in a sandbox — never open directly on a production endpoint
- [ ] Search Splunk/email gateway logs for **how many other users received the same email** (`index=email sourcetype=... subject="<exact subject>"` or sender-based search)
- [ ] Check if any recipient **clicked the link or opened the attachment** (proxy logs for the URL, EDR logs for attachment execution)

## 3. Containment
- [ ] Block the sending domain/IP at the email gateway
- [ ] Purge the email from all mailboxes it was delivered to (most email platforms support this centrally)
- [ ] If a link was clicked: force-reset the affected user's password and revoke active sessions/tokens
- [ ] If an attachment was executed: isolate the affected endpoint from the network immediately (EDR network isolation or VLAN quarantine)

## 4. Eradication & Recovery
- [ ] If credentials were entered on a fake login page: reset password, revoke all sessions, re-enable/verify MFA
- [ ] If malware was executed: follow Playbook 04 (Malware Infection) for the endpoint
- [ ] Confirm the endpoint/account shows no further suspicious activity for at least 24–48 hours before closing

## 5. Post-Incident Activity
- [ ] Add IOCs (sender domain, URLs, file hashes) to the blocklist/threat intel feed
- [ ] Notify affected users and provide phishing awareness reminder
- [ ] Document in the incident report template — was this part of a targeted campaign (check for similar emails to other users/departments)?
- [ ] If click-through rate was high, flag for a security awareness training follow-up

## Key indicators to search for in Splunk
```spl
index=email sourcetype="email_gateway" sender_domain="<suspicious_domain>"
| stats count values(recipient) as recipients by subject, sender_domain
```
```spl
index=proxy_logs url="<malicious_url_from_email>"
| stats count by src_ip, user
```
