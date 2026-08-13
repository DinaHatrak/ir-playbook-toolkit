# Playbook 05 — Data Exfiltration / Insider Threat

**Severity tier:** High–Critical (depends on data sensitivity and confirmed volume)

## 1. Preparation (before this happens)
- Classify data sensitivity in advance so "what was taken" can be answered quickly during an incident
- Maintain DLP tooling and proxy logging with enough retention to investigate after the fact
- Establish a process that involves HR/Legal early for insider cases — this is not a purely technical incident

## 2. Detection & Analysis
- [ ] Confirm the signal source: mass download alert (`splunk-detection-rules/04_mass_data_download.md`), DNS tunneling (`05_dns_tunneling.md`), USB device correlation (`07_usb_device_usage.md`), or external report
- [ ] Determine what data was accessed/transferred — file names, classification level, volume
- [ ] Determine the actor: external attacker using compromised credentials, or an internal user acting alone?
- [ ] If external: follow Playbook 03 (Compromised Account) in parallel
- [ ] If internal/insider: **do not tip off the individual** — coordinate with HR/Legal before any account action that the person would notice

## 3. Containment
- [ ] External actor: revoke sessions, reset credentials, block C2/exfil destination (see Playbook 03)
- [ ] Insider case: work with HR/Legal on timing — options range from immediate access revocation to monitored continuation pending investigation, and that decision is not the analyst's to make alone
- [ ] Block the specific exfiltration channel identified (upload site domain, USB policy enforcement, email attachment size limits) at the technical control level

## 4. Eradication & Recovery
- [ ] Confirm no ongoing access remains through secondary channels (personal email forwarding, other cloud storage accounts, additional USB devices)
- [ ] If external attacker: verify no persistence remains (cross-reference malware/compromised-account playbooks)
- [ ] Coordinate with Legal on any required breach notification if the data included regulated categories (PII, financial, health)

## 5. Post-Incident Activity
- [ ] Document exact volume and classification of data confirmed exfiltrated — this drives legal/regulatory obligations
- [ ] Review whether DLP/detection thresholds missed this until it was too late, and tune accordingly
- [ ] For insider cases: this concludes with HR/Legal, not purely a security team close-out

## Key indicators to search for in Splunk
```spl
index=proxy_logs dest_host="*drive.google.com*" OR dest_host="*dropbox.com*" OR dest_host="*wetransfer.com*"
| stats sum(bytes_out) as total_out by user, dest_host
| where total_out > 100000000
```
```spl
index=win_logs EventCode=6416
| join Computer [search index=win_logs EventCode=4663 Object_Type="File"]
| stats count as files_touched by Computer, User
```

## Note on insider cases specifically
Technical containment is only half the response — the coordination with HR and Legal, and the care taken not to alert a suspected insider prematurely (which can lead to evidence destruction or a legal/liability problem if handled wrong), is exactly why insider-threat response differs from external-attacker response even though the technical indicators can look similar.
