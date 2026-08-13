# Incident Response Playbook Toolkit

A set of incident response playbooks (runbooks) for common incident types, structured around the NIST SP 800-61 lifecycle: **Preparation → Detection & Analysis → Containment → Eradication & Recovery → Post-Incident Activity**. Built as a companion to [`splunk-detection-rules`](../splunk-detection-rules) and [`attck-splunk-mapping`](../attck-splunk-mapping) — those repos cover *detecting* an incident; this one covers *what to do once you've detected it*.

## Why this project

Detection queries alone don't demonstrate SOC-analyst readiness — knowing the actual response procedure, containment decisions, and escalation path is what separates "can write a Splunk search" from "can work a real incident." Each playbook here is written as an analyst would actually use it during an incident: a checklist, not an essay.

## Playbooks

| # | Incident Type | Severity Tier | File |
|---|---|---|---|
| 1 | Phishing Email Reported/Detected | Medium–High | `playbooks/01_phishing_email.md` |
| 2 | Ransomware / Mass Encryption | Critical | `playbooks/02_ransomware.md` |
| 3 | Compromised User Account | High | `playbooks/03_compromised_account.md` |
| 4 | Malware Infection (Endpoint) | High | `playbooks/04_malware_infection.md` |
| 5 | Data Exfiltration / Insider Threat | High–Critical | `playbooks/05_data_exfiltration_insider.md` |

## Templates

- `templates/incident_report_template.md` — post-incident report structure (timeline, root cause, impact, lessons learned)
- `templates/communication_escalation_matrix.md` — who to notify, when, and how, by severity tier

## How to use

Each playbook follows the same 5-phase structure so an analyst can move through it under pressure without re-learning the format each time. Severity tiers determine escalation speed — see the escalation matrix template.

## Repo structure

```
ir-playbook-toolkit/
├── README.md
├── playbooks/
│   ├── 01_phishing_email.md
│   ├── 02_ransomware.md
│   ├── 03_compromised_account.md
│   ├── 04_malware_infection.md
│   └── 05_data_exfiltration_insider.md
└── templates/
    ├── incident_report_template.md
    └── communication_escalation_matrix.md
```

## Roadmap

- [ ] Add a DDoS response playbook
- [ ] Add a third-party/vendor breach notification playbook
- [ ] Cross-link each playbook to the matching detection in `splunk-detection-rules` / `attck-splunk-mapping`

## Disclaimer

Generic response procedures for learning and portfolio purposes — adapt timelines, tooling, and escalation contacts to any real organization's environment before use.
