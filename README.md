# ☁️ Cloud Threat Detection & Incident Response System

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=for-the-badge&logo=docker&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)
![CI](https://github.com/Br3d777/cloud-threat-detection/actions/workflows/tests.yml/badge.svg)

A containerised, open-source testbed that simulates AWS CloudTrail-style events, detects four attack patterns with rule-based logic, scores their severity and runs incident-response playbooks. Everything runs locally with Docker Compose and LocalStack, so no cloud account is needed.

> **Scope:** all events are simulated, detection is rule-based with fixed thresholds, and responses run against LocalStack only. This is a learning and research testbed, not a production security product.

## 📸 Dashboard

![Dashboard](docs/screenshots/dashboard.png)

## 🔍 What this does

The system generates simulated cloud events, applies rule-based detection to classify threats, scores their severity and triggers response playbooks, all with one command.

## ⚔️ Attack scenarios detected

| Scenario | Trigger | Severity | MITRE technique |
|---|---|---|---|
| 🔐 Brute force | 5+ failed logins from the same IP in 60 s | CRITICAL | T1110 |
| 👑 Privilege escalation | Non-admin attaches AdministratorAccess | CRITICAL | T1098 |
| 📦 Data exfiltration | 50+ S3 downloads in 120 s | CRITICAL (external IP) / HIGH (internal IP) | T1530 |
| ⛏️ Crypto mining | GPU instance launch or Lambda invocation spike | HIGH | T1496 |

## 🏗️ Architecture

```
Log Generator → Detection Engine → Incident Responder → Dashboard
 (simulated      (IAM, S3 and        (isolate user,       (live UI
  events)         network rules)      notify team)         on :8080)
```

## 🚀 Quick start

**Requirements:** Docker Desktop. Python 3.11+ is only needed to run the tests.

```bash
# 1. Clone the repo
git clone https://github.com/Br3d777/cloud-threat-detection.git
cd cloud-threat-detection

# 2. Copy the config
cp .env.example .env

# 3. Start everything
docker compose up --build

# 4. Open the dashboard
# http://localhost:8080
```

## 📁 Project structure

```
cloud-threat-detection/
├── log-generator/
│   ├── generator.py               # Simulates cloud events
│   └── attack_scenarios/
│       ├── brute_force.py
│       ├── privilege_escalation.py
│       ├── data_exfiltration.py
│       └── crypto_mining.py
├── detection-engine/
│   ├── detector.py                # Core detection loop
│   └── rules/
│       ├── iam_rules.py           # Brute force + privilege escalation
│       ├── s3_rules.py            # Data exfiltration
│       └── network_rules.py       # Crypto mining
├── incident-response/
│   ├── responder.py               # Alert router
│   └── playbooks/
│       ├── isolate_resource.py    # Locks out a compromised user
│       └── notify_team.py         # Console, Slack and SNS alerts
├── dashboard/
│   ├── index.html                 # Live threat dashboard
│   └── api_server.py              # FastAPI backend
├── localstack/init-aws.sh         # Creates the fake AWS resources
├── tests/test_rules.py            # Unit tests
└── docker-compose.yml             # One command to run everything
```

## 🧪 Running tests

```bash
pip install -r requirements.txt
pytest tests/ -v
```

Tests run on every push through GitHub Actions.

## 📊 Severity scoring

| Score | Level | Response |
|---|---|---|
| 8–10 | 🔴 CRITICAL | Isolate user and notify team |
| 5–7 | 🟠 HIGH | Notify team |
| 3–4 | 🟡 MEDIUM | Log and monitor |
| 1–2 | 🔵 LOW | Log only |

## ⚠️ Limitations

- All events come from the project's own generator, so detection results show that the rules behave as written, not how they would perform on real CloudTrail data.
- Fixed thresholds can be evaded, for example by staying just below five failed logins per minute.
- The isolation playbook applies a deny-all policy without human approval, which would lock out a legitimate user after a false positive.
- Everything has been run against LocalStack only.

## 📚 References

- [MITRE ATT&CK Cloud Matrix](https://attack.mitre.org/matrices/enterprise/cloud/)
- [AWS CloudTrail Event Reference](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference.html)
- [LocalStack Documentation](https://docs.localstack.cloud/)

## 📄 License

MIT

