# EdBytes Cyber Security Internship

Completed deliverables for the **EdBytes Cyber Security Internship** (Remote, Project-Based Learning Program) by **Jeeviraj V**.

All practice exercises use strictly synthetic starter fixtures and dummy values (`_starter_packs/` keeps untouched copies of the original archives).

## Milestones

| Milestone | Deliverable | Folder |
|---|---|---|
| **Milestone 1** | Public LinkedIn Announcement Draft & Privacy Guide | [Milestone_1_LinkedIn_Announcement/](Milestone_1_LinkedIn_Announcement/README.md) |
| **Milestone 2** | Phishing Triage & 5-Point Personal Security Checklist | [Milestone_2_Phishing_Checklist/](Milestone_2_Phishing_Checklist/report.md) |
| **Milestone 3** | Guided Salted PBKDF2 Password-Hashing Experiment | [Milestone_3_Password_Hashing/](Milestone_3_Password_Hashing/report.md) |
| **Milestone 4** | Synthetic HTTP & DNS Packet Capture Analysis (with Annotated Screenshots) | [Milestone_4_Packet_Capture/](Milestone_4_Packet_Capture/report.md) |
| **Milestone 5** | Bounded Loopback Port Scan Interpretation | [Milestone_5_Lab_Scan/](Milestone_5_Lab_Scan/report.md) |

## Automated Tests

Run the unit test suites across Milestones 2–5:

```bash
python -m unittest discover -s Milestone_2_Phishing_Checklist -p "test_*.py" -v
python -m unittest discover -s Milestone_3_Password_Hashing -p "test_*.py" -v
python -m unittest discover -s Milestone_4_Packet_Capture -p "test_*.py" -v
python -m unittest discover -s Milestone_5_Lab_Scan -p "test_*.py" -v
```
