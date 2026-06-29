# API Security Gateway Demo

Real-time API abuse detection and mitigation gateway built with FastAPI, a protected Flask demo API, and a live monitoring dashboard.

This project demonstrates how an API gateway can detect suspicious behavior progressively, issue honeytokens to high-risk clients, throttle or block malicious traffic, and still keep legitimate users active.

## What It Does

- Detects 7 API attack patterns:
  - Enumeration
  - Credential stuffing
  - Web scraping
  - Flooding / DDoS
  - Automation / bot behavior
  - Real token reuse
  - Session reuse anomaly
- Uses progressive scoring instead of instant blocking
- Applies time-based throttle and block windows
- Tracks linked identities across:
  - IP
  - account / username
  - session ID
  - token
  - device fingerprint
  - client ID
- Issues realistic honeytokens to high-risk clients
- Captures attacker telemetry when honeytokens are reused
- Generates incident cases, related entities, timelines, and recommended actions
- Exposes a live dashboard with attack simulation and real-time gateway telemetry

## Architecture

The repository contains three main parts:

- `gateway/`
  FastAPI-based API security gateway with rule-based detection, AI anomaly scoring, identity correlation, and honeytoken logic.

- `demo-api/`
  Flask API that acts as the protected backend service.

- `demo_website/`
  Browser dashboard used to simulate attacks and visualize detection, throttling, blocking, incidents, and attacker captures.

## Key Features

### Progressive Scoring

Suspicious clients are not instantly blocked. Abuse scores rise gradually and move through response bands:

- `0-24`: allow
- `25-49`: watch
- `50-74`: throttle
- `75+`: block

### Identity Correlation

The gateway does not rely only on a single client identifier. It correlates behavior across multiple identity dimensions so attacks can still be tracked when one identifier changes.

### Honeytokens

When a client becomes high-risk, the gateway can issue fake but believable credentials. If those are later reused, the attacker is captured and logged with contextual telemetry.

### Incident Cases

The gateway creates investigation cases containing:

- severity
- timeline
- related entities
- recommended action
- exportable incident data

## Tech Stack

- FastAPI
- Flask
- JavaScript / HTML dashboard
- scikit-learn Isolation Forest
- Docker / Docker Compose

## Run Locally

### 1. Start with Docker Compose

```bash
docker compose up --build
```

### 2. Open the services

- Dashboard: `http://localhost:8081`
- Gateway: `http://localhost:8001`
- Demo API direct access: `http://localhost:5001`

## Important Notes

- The GeoLite database file is not included in this portfolio package.
  The system still runs without it, but geolocation enrichment will be limited.

- Trained model artifacts are not included here.
  The gateway can still start and fall back safely if a trained model is unavailable.

- This project is a security demo / research prototype and is not intended to be deployed as-is in production.

## Suggested Demo Flow

1. Start the dashboard
2. Launch `Normal User`
3. Launch one simulated attack
4. Watch the abuse score rise gradually
5. Observe throttling, blocking, honeytoken triggers, and incident creation

## Portfolio Summary

This project showcases:

- backend security engineering
- behavior-based detection logic
- applied anomaly detection
- deception technology with honeytokens
- incident visualization and live telemetry
- full-stack integration across API, gateway, and dashboard
