# AccessShield Command Center

Advanced access-control log analytics platform built with Streamlit and pandas, focused on **behavioral threat detection**, **deception-based defense**, **progressive enforcement**, and **tamper-evident reporting**.

This project analyzes CSV access logs and produces:
- Risk-scored security alerts
- Auto-block and escalation actions
- Adaptive challenge/biometric decisions
- Insider and collusion detections
- Signed forensic and policy change artifacts
- Optional outbound webhook notifications for critical events

---

## Table of Contents

- [Project Highlights](#project-highlights)
- [Feature Deep Dive](#feature-deep-dive)
  - [Detection Engine](#detection-engine)
  - [Enforcement Engine](#enforcement-engine)
  - [Deception & Exclusive Security Features](#deception--exclusive-security-features)
  - [Biometric Security Features](#biometric-security-features)
  - [Policy Simulation Features](#policy-simulation-features)
  - [Forensics, Integrity, and Exports](#forensics-integrity-and-exports)
  - [Webhook Alerting](#webhook-alerting)
- [UI Overview](#ui-overview)
- [Architecture](#architecture)
- [Project Structure](#project-structure)
- [Input Log Schema](#input-log-schema)
- [Output Alert Schema](#output-alert-schema)
- [Environment Variables](#environment-variables)
- [Installation](#installation)
- [Run Locally](#run-locally)
- [How to Use](#how-to-use)
- [Threat Model Notes](#threat-model-notes)
- [Performance Notes](#performance-notes)
- [Known Limitations](#known-limitations)
- [Roadmap Ideas](#roadmap-ideas)
- [License](#license)

---

## Project Highlights

- Multi-rule threat scoring + anomaly detection (`IsolationForest`)
- Progressive response actions (`log_only` → `watchlist_and_alert` → `step_up_challenge` → `temporary_block` → `immediate_block_and_escalate`)
- Auto-block on repeated denied attempts
- Adaptive challenge (step-up auth) and challenge-failure lockout
- Biometric step-up + biometric failure burst lockout + low-confidence detection
- Threat lottery traps (daily rotating active decoy rooms)
- Honey token / canary credential detection
- Insider collusion heuristics
- Sensitive-zone & two-person-rule-bypass risk detection
- Signed hash-chain forensic report export
- Signed policy what-if change request exports (pretty + compact/API)
- Optional critical webhook delivery with session-level dedupe

---

## Feature Deep Dive

## Detection Engine

### 1) Abnormal Hour Access
- Detects accesses between `00:00` and `05:59`.
- Adds risk for unusual temporal behavior.

### 2) Repeated Denied Attempts (Brute-Force Pattern)
- Rolling window per `card_id`.
- If denies exceed threshold in configured minutes, raises risk and can auto-block.

### 3) Rapid Multi-Room Usage
- Same card seen in multiple rooms within a short interval.
- Indicates credential relay, card cloning, or impossible movement.

### 4) Master Key Usage Signal
- Adds risk whenever `user_type == master`.
- Useful for elevated-privilege behavior auditing.

### 5) Impossible Movement Path
- Card appears across 3+ distinct rooms inside a short window.
- Indicates infeasible physical movement / relay behavior.

### 6) Route Fingerprint Drift
- Learns common room-to-room transitions per user type.
- Flags rare transitions executed quickly (pattern drift).

### 7) Coordinated Room-Swarm Detection
- Multiple unique cards target same room in a very short window.
- If at least one denied exists, flags as coordinated probing/swarm behavior.

### 8) IsolationForest Anomaly Detection
- ML-based timing outlier detection on access hour.
- Adds anomaly alerts independently from rule-based detections.

---

## Enforcement Engine

### Progressive Response Mapping
Generated per event via `response_action`:
- `log_only`
- `watchlist_and_alert`
- `step_up_challenge`
- `temporary_block`
- `immediate_block_and_escalate`

### Auto-Block Engine
- Maintains per-card block windows (`block_until`).
- Triggers on repeated denies and other high-risk conditions.
- Flags “access attempt while card is temporarily blocked”.

---

## Deception & Exclusive Security Features

### 1) Honey Tokens / Canary Credentials
- Configure fake card IDs through env var.
- Any usage is treated as high-confidence compromise signal.

### 2) Threat Lottery Traps (Decoy Room Rotation)
- Define candidate decoy rooms.
- Per day, system deterministically rotates active trap subset.
- Access to active trap room triggers severe escalation and lockout.

### 3) Sensitive-Zone First-Touch
- First time a card touches a sensitive room adds high risk.

### 4) Two-Person Rule Bypass Risk
- If master enters sensitive room without nearby staff grant correlation, raises risk.

### 5) Insider Collusion Detector
Two heuristics:
- Repeated leader→follower sequence into same sensitive room
- Denied card followed by different granted card in same room shortly after (piggyback pattern)

---

## Biometric Security Features

Biometric columns are optional in input logs.

### 1) Risk-Adaptive Biometric Step-Up
- Biometric required when risk/sensitivity/challenge context indicates.
- If required but not passed, risk increases.

### 2) Biometric Failure Burst Lockout
- Tracks biometric failures per card in a rolling window.
- Exceed threshold → temporary lockout.

### 3) Low Biometric Confidence Signal
- If biometric passed but confidence is low during step-up, adds risk.

Output fields:
- `biometric_required`
- `biometric_status`
- `biometric_confidence`

---

## Policy Simulation Features

### Policy Baseline Builder
- Learns allowed room map by user type from historical granted events.
- Tracks observed cards and denied counts per user/room.

### What-If Simulator
Supports `grant` / `revoke` simulations:
- Cards in scope
- Exposure delta
- Blocked delta
- Denied pressure to target room
- Risk delta
- Post-policy room set

### Recommendation Tiering
- `reject_or_require_strict_approval`
- `manual_review_required`
- `safe_to_proceed_with_standard_approval`

---

## Forensics, Integrity, and Exports

### Tamper-Evident Signed Security Report
- Hash-chain built event-by-event.
- Final report signed with `HMAC-SHA256`.
- Includes all core and advanced fields.

### Signed Policy Change Request Export
- Pretty JSON for human review
- Compact deterministic JSON for API submission

### Why this matters
- Any tampering with event order/content breaks chain/hash signature validation.
- Supports audit/compliance and post-incident forensics.

---

## Webhook Alerting

### Critical Alert Delivery
- Optional outbound POST to comma-separated endpoints.
- Sends `immediate_block_and_escalate` events.
- Includes digest and event payload.

### Reliability Features
- Manual trigger button
- Optional auto-send on first new critical digest per session
- Partial success/failure visibility

---

## UI Overview

### Tabs
- **Overview**: KPI cards, risk distribution, response distribution, live alert feed
- **Threat Intel**: exclusive detections, challenge events, lottery hits, auto-blocks, signed report, webhook delivery
- **Policy Lab**: what-if simulator + signed export artifacts

### Visual Design
- Website-style hero header
- Styled section cards
- gradient/radial background
- dashboard-like metrics and action panels

---

## Architecture

1. User uploads CSV in Streamlit UI (`dashboard.py`)
2. `analyze_logs()` runs rule engine + anomaly detection
3. Alert DataFrame returned with risk, reasons, response action, trust, and advanced flags
4. UI renders analytics + filtered threat views
5. Optional exports/webhooks generated from analyzed event stream

---

## Project Structure

```text
acess_analyzer/
  analyzer.py          # Detection + enforcement + simulation logic
  dashboard.py         # Streamlit UI and exports/webhooks
  logs.csv             # Sample input logs
  requirements.txt     # Python dependencies
```

---

## Input Log Schema

### Required columns
- `timestamp` (datetime-compatible string)
- `card_id`
- `access_status` (`granted` / `denied`)
- `room_number`
- `user_type` (e.g., `guest`, `staff`, `master`)

### Optional biometric columns
- `biometric_status` (`passed`, `failed`, `not_used`)
- `biometric_confidence` (float, commonly `0.0` to `1.0`)

---

## Output Alert Schema

Each alert row includes:
- `timestamp`
- `room`
- `card`
- `user_type`
- `access_status`
- `risk_score`
- `severity`
- `response_action`
- `block_until`
- `trust_score`
- `challenge_required`
- `challenge_status`
- `lottery_trap_triggered`
- `biometric_required`
- `biometric_status`
- `biometric_confidence`
- `reasons`
- `source` (`rules` or `isolation_forest`)

---

## Environment Variables

### Core / Existing
- `HONEYTOKENS`  
  Example: `c9999,admin-decoy`
- `SENSITIVE_ROOMS`  
  Example: `999,303`
- `REPORT_SIGNING_KEY`  
  Secret key for HMAC report signing

### Auto-block tuning
- `AUTO_BLOCK_DENIES` (default: `5`)
- `AUTO_BLOCK_WINDOW_MIN` (default: `5`)
- `AUTO_BLOCK_DURATION_MIN` (default: `30`)

### Adaptive challenge tuning
- `ADAPTIVE_CHALLENGE_THRESHOLD` (default: `10`)
- `CHALLENGE_FAIL_THRESHOLD` (default: `2`)
- `CHALLENGE_FAIL_WINDOW_MIN` (default: `20`)
- `CHALLENGE_FAIL_BLOCK_MIN` (default: `45`)

### Threat lottery traps
- `LOTTERY_TRAP_ROOMS`  
  Example: `777,778,909,999`
- `LOTTERY_ACTIVE_TRAPS_COUNT` (default: `2`)

### Biometric controls
- `BIOMETRIC_STEPUP_THRESHOLD` (default: `9`)
- `BIOMETRIC_FAIL_THRESHOLD` (default: `3`)
- `BIOMETRIC_FAIL_WINDOW_MIN` (default: `30`)
- `BIOMETRIC_FAIL_BLOCK_MIN` (default: `60`)
- `BIOMETRIC_LOW_CONF_THRESHOLD` (default: `0.65`)

### Webhooks
- `ALERT_WEBHOOK_URLS`  
  Comma-separated endpoints

---

## Installation

```bash
pip install -r requirements.txt
```

If using virtualenv (recommended), activate it before install.

---

## Run Locally

```bash
python -m streamlit run dashboard.py
```

If `streamlit` command is already available:

```bash
streamlit run dashboard.py
```

---

## How to Use

1. Start app.
2. Upload CSV logs.
3. Review:
   - Overview risk trends
   - Threat Intel exclusive detections
   - Auto-block/challenge/biometric/trap events
4. Download:
   - Signed security report
   - Signed policy change artifacts
5. Optionally deliver critical alerts to webhooks.

---

## Threat Model Notes

This project is designed for detecting:
- Credential theft / relay patterns
- Card cloning behavior
- Coordinated probing and swarms
- Insider collusion paths
- Abuse of elevated access
- Deception-trap interaction (high confidence malicious signal)

It combines deterministic rules + lightweight anomaly detection to balance explainability and adaptive detection.

---

## Performance Notes

- Current implementation uses in-memory pandas operations.
- Suitable for small/medium CSV batches and interactive analysis.
- For larger scale:
  - convert repeated window filters to indexed rolling operations
  - persist state in datastore
  - stream events instead of file-batch analysis

---

## Known Limitations

- No real-time stream ingestion yet (batch CSV upload currently).
- No external identity provider integration yet.
- Biometric data is log-driven (simulated integration through CSV fields).
- IsolationForest currently uses hour-based feature only.

---

## Roadmap Ideas

- Real-time Kafka/RabbitMQ ingest mode
- Graph-based privilege escalation path discovery
- Geospatial impossible-travel modeling
- Device integrity attestation for readers/cameras
- Analyst feedback loop for risk-weight tuning
- Multi-site federated anomaly correlation

---

## License

Add your preferred license (`MIT`, `Apache-2.0`, etc.) before publishing.

