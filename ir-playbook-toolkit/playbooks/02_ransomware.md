# Playbook 02 — Ransomware / Mass Encryption

**Severity tier:** Critical — invoke full incident response team immediately, do not wait for confirmation before beginning containment

## 1. Preparation (before this happens)
- Maintain offline/immutable backups tested for restore, not just backup completion
- Maintain an up-to-date network diagram to identify segmentation boundaries for fast isolation
- Pre-define who has authority to disconnect production systems (this decision cannot wait for a meeting during an active incident)

## 2. Detection & Analysis
- [ ] Confirm scope: which hosts, which shares, how fast is it spreading (check the ransomware detection search from `splunk-detection-rules/detections/` for file-touch velocity)
- [ ] Identify the ransomware family if possible (ransom note text, file extension, known IOC matching) — informs whether decryption tools exist
- [ ] Check for shadow-copy/backup deletion commands (`vssadmin delete shadows`, `wmic shadowcopy delete`) to confirm attacker intent to block recovery
- [ ] Determine initial access vector if visible (phishing? RDP brute force? Are there brute-force alerts from `splunk-detection-rules` around the same timeframe?)

## 3. Containment
- [ ] **Isolate affected hosts from the network immediately** — pull network cable / disable switch port / EDR network isolation, do NOT power off (preserves memory for forensics)
- [ ] Disable affected user accounts and any accounts used for lateral movement
- [ ] Block identified C2 domains/IPs at the firewall
- [ ] Segment/isolate backup infrastructure if not already isolated — ransomware operators actively target backups first

## 4. Eradication & Recovery
- [ ] Do NOT restore from backup until the initial access vector is closed and the environment is confirmed clean — restoring into a still-compromised environment gets re-encrypted
- [ ] Rebuild affected hosts from known-good images where possible rather than attempting to "clean" an infected host
- [ ] Rotate all credentials that were active on affected systems (not just obviously-compromised accounts)
- [ ] Restore data from the most recent clean backup, validate integrity before returning to production

## 5. Post-Incident Activity
- [ ] Full timeline reconstruction: initial access → dwell time → encryption trigger
- [ ] Determine whether data was exfiltrated before encryption (check `splunk-detection-rules/04_mass_data_download.md` search against the pre-encryption window — most modern ransomware exfiltrates first)
- [ ] Legal/regulatory notification requirements review (breach notification laws vary by jurisdiction and data type involved)
- [ ] Update backup and segmentation strategy based on how the attacker moved

## Key indicators to search for in Splunk
```spl
index=win_logs EventID=1 (Image="*vssadmin.exe" OR Image="*wmic.exe") CommandLine="*shadow*delete*"
```
```spl
index=win_logs EventID=11
| regex TargetFilename="(?i)\.(encrypted|locked|crypt)$"
| stats dc(TargetFilename) as files by Computer
| where files > 20
```

## Decision point: to pay or not to pay
Not a technical decision — this is a business/legal decision involving leadership, legal counsel, and often law enforcement (e.g. FBI/local CERT). The IR analyst's job is to provide accurate scope and impact data to inform that decision, not to make it.
