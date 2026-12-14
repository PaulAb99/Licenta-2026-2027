# Project Description

**Thesis Title:** Scalable Cyber-Physical IoT Security System with Dynamic Edge-to-Cloud Detection Policy Orchestration

*(See [implementation-plan.md](implementation-plan.md) for current progress and remaining work, and [evaluation.md](evaluation.md) for planned experiments.)*

---

## Why This Project Exists

Most small security camera setups force an awkward trade-off:
* **Fixed local cameras** only look for pixel motion or static object rules. Because they have no physical context and cannot adapt when routines change, shadows, pets, or someone moving equipment through a door set off constant false alarms.
* **Always-on cloud cameras** stream full video nonstop to remote servers, burning upload bandwidth, adding cloud costs, and raising privacy concerns.

Modern language and vision models can understand temporary instructions in plain English and inspect tricky visual details, but they are far too heavy and slow to run on live video feeds. On top of that, typical smart cameras rarely protect themselves against **physical tampering**—covering the lens, knocking the camera aside, or cutting a sensor wire.

**The Idea:**  
Build a local-first security system for labs, small warehouses, or homes where access rules change during the day. An authorized user sends a plain-English message on Telegram—for example: *"I'll be carrying boxes through the left door for a few minutes, only alert me if someone walks in empty-handed."* Everyday detection stays fast and local on a Raspberry Pi paired with physical doorway and tamper sensors, while the cloud vision model is only asked to check a small cropped photo when a rule genuinely needs it.

---

## System Overview

The system is split into four layers:

1. **Cameras & Sensor Nodes (ESP32):** Cameras watch monitored areas while ESP32 boards read doorway sensors (such as a laser tripwire) to confirm physical entry, alongside motion and light sensors that catch bumps or covered lenses.
2. **Edge Gateway (Raspberry Pi in Rust):** Runs local YOLO object detection, checks if people step inside drawn polygon zones, pairs detections with sensor messages over local MQTT, enforces active rules in memory, and keeps a short rolling buffer of recent video frames.
3. **Private Network & Signed Messages:** Sensor nodes use mutual TLS on the local broker, and the Pi connects out to the cloud over a WireGuard tunnel with no open inbound ports. Both rules from the cloud and alerts from the Pi carry digital signatures and sequence numbers so forged or replayed messages are rejected.
4. **Cloud Control Plane & Interfaces (Go, Web UI & Telegram):** A Go backend compiles chat prompts into checked and signed rules via a cloud LLM, runs on-demand cropped-image checks with a VLM, stores logs and media, and powers both a simple browser zone editor and the Telegram bot.

```mermaid
flowchart LR
    CAM["Cameras"] --> EDGE["Edge Gateway (Raspberry Pi - Rust)<br/>YOLO + Zones + Rolling Video Buffer"]
    ESP["ESP32 Sensors<br/>Doorway + Bump & Light Tamper"] -->|"Local MQTT (mTLS)"| EDGE
    EDGE <-->|"WireGuard + Signed Messages"| CLOUD["Cloud Server (Go)<br/>Rule Guardrails + LLM / VLM"]
    EDGE -.->|"Frame Offload Under Load"| WORKER["Spillover Worker (Rust)"]
    CLOUD --> DB[("Database + Media Storage")]
    TG["Telegram Bot"] <--> CLOUD
    WEB["Web UI (Zone Drawer)"] <--> CLOUD
```

---

## How It Works in Practice

### 1. Three-Step Rule Flow
* **Compile (Cloud):** When a user texts a rule on Telegram, Go pairs the prompt with the list of real cameras, drawn zones, and sensors, asks the LLM for a structured JSON rule, checks it against safety limits, and signs it.
* **Enforce (Edge):** On every processed frame, the Rust gateway checks object boxes against polygon zones, recent doorway sensor triggers, and active rules directly in memory. Simple spatial or timed rules stay completely local.
* **Verify on Demand (Cloud VLM):** Only when someone triggers a watched zone *and* the active rule includes a visual question (such as *"Is the person carrying a box?"*), the Pi crops a small snapshot around that person and asks the cloud VLM before deciding whether to alert.

### 2. Alert Levels & Rolling Pre-Event Video
* **Quiet / Allowed:** Routine movement outside watched zones—or activity permitted by an active user rule—stays on the Pi with nothing uploaded.
* **Warning:** Unconfirmed activity in a watched zone sends only a small cropped snapshot.
* **Confirmed Breach:** Camera detection paired with a physical doorway trigger (or a failed VLM check) stitches the buffered frames from right before the trigger together with the following moments into a short video clip.
* **Physical Tamper:** Bumping the housing, covering or blinding the lens, or losing a sensor node's heartbeat triggers an immediate tamper alarm that overrides any active mute rule.

### 3. Handling Heavy Camera Load
* **Cloud Spillover:** When multiple streams push the Raspberry Pi near capacity and the tunnel connection is healthy, extra frames are offloaded to a cloud worker running the exact same Rust vision code.
* **Sensor-Prioritized Throttling:** If the Pi is overloaded *and* the network link is slow or down, quiet cameras drop to a lower frame rate so cameras with active doorway sensors keep priority.

---

## Hardware & Software Stack

* **Hardware:** Raspberry Pi 5 (with active cooling), USB or RTSP cameras, and ESP32 boards wired to a laser distance sensor (doorway tripwire), IMU accelerometer/gyro (impact detection), and ambient light sensor (cover/blinding detection).
* **Edge & Vision:** Rust, ONNX Runtime with YOLOv8n, and Mosquitto MQTT.
* **Cloud & Storage:** Go backend, Gemini Flash (with local Ollama fallback), PostgreSQL/TimescaleDB for event history, and MinIO for snapshots and clips.
* **Security & Networking:** WireGuard tunnel, mutual-TLS local MQTT, and Ed25519 signatures with replay protection.
* **Interfaces:** Lightweight HTML5 Canvas web page for drawing polygon zones and a Telegram bot for plain-English rules and mobile alerts.

---

## Scope & Built-In Safeguards

**Kept out of scope:**
* Facial recognition or tracking people's identities across cameras (excluded for privacy).
* Training custom language or vision models from scratch.
* Battery sleep modes, Kubernetes autoscaling, or WebAssembly plugin filters.

**Safety fallbacks:**
* **Strict rule guardrails:** Before signing any AI-generated rule, Go verifies that referenced cameras, zones, and sensors actually exist, caps how long temporary rules can last, and blocks any rule that tries to mute tamper protection.
* **Safe offline / timeout behavior:** Local zone, sensor, and tamper checks keep working even if the internet drops; if a cloud VLM check times out, the system fails safe by raising an alert rather than silently ignoring the event.
