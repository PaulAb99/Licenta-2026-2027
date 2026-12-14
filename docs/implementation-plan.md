# Implementation Plan

A practical overview of where the project stands, what is already working, and how the remaining work is split up.

*(For low-level schemas, hardware notes, and detailed module checklists, see [implementation-guide-v2.md](implementation-guide-v2.md), [project-implementation-v3.md](project-implementation-v3.md), and [implementation-guide-v4.md](implementation-guide-v4.md).)*

---

## Big Picture

We are building a local-first smart camera and sensor security system:
* **At the edge (Raspberry Pi + ESP32):** Cameras watch drawn zones while physical sensors check doorway crossings and detect tampering (bumps, covered lenses, or cut wires). Routine detection runs locally in Rust, keeping a short rolling buffer of recent frames in memory.
* **In the cloud (Go + AI):** Users send temporary rules in plain English on Telegram (for example, allowing people carrying boxes through a door for a few minutes). A cloud language model turns that message into a structured rule, Go checks and signs it, and the Pi enforces it locally—only sending a small cropped photo to a cloud vision model when a rule needs a closer look.
* **Under heavy load:** If multiple streams overload the Pi, extra frames spill over to a cloud worker running the exact same Rust vision code, or idle cameras slow down so sensor-triggered cameras keep priority.

---

## What Is Done

### 1. Shared Rules, Data Formats & Security (`schemas/`, `crates/core-types/`, `cloud/internal/`)
* Shared data schemas and test fixtures for rules, alerts, camera zones, and sensor messages across Rust and Go.
* Digital signatures and sequence checks in both directions so forged, expired, or replayed rules and alerts are rejected.
* Local rule engine supporting drawn polygon zones, doorway sensor matching, alert cooldowns, and strict priority (physical tamper alerts always win).
* Pre-signing safety checks in Go that block unknown cameras/zones, overly long rule timers, and any attempt to disable tamper alarms.

### 2. Computer Vision & Visual Tamper Check (`crates/vision/`)
* Shared YOLO object detection pipeline (image resizing, model execution, box filtering, and person cropping) reused by both the edge gateway and cloud worker.
* Visual lens-tamper check that spots covered or blinded cameras without false-alarming on dim rooms.

### 3. Edge Gateway & Cloud Spillover Worker (`bins/edge-gateway/`, `bins/spillover-worker/`)
* Webcam and static-image capture feeding a rolling pre-event frame buffer in RAM.
* Local browser sandbox with a live annotated video stream, interactive zone drawing, and buttons to test temporary rules or sensor triggers.
* Load controller that switches cleanly between local detection, HTTP frame offloading to the spillover worker, and idle-camera throttling, plus HTTP sync with the Go server.
* Sensor-trace replay mode and a working PC speed benchmark.

### 4. Cloud Server, Web Dashboard & Load Simulator (`cloud/`, `web/`)
* Go control plane that verifies incoming signed alerts, manages zones and signed rules in memory, and serves the web UI.
* Simple browser UI to load a camera snapshot, draw and save polygon zones, and view or revoke active rules.
* Telegram user allowlist and rule-summary formatter, plus a multi-node load simulator for stress-testing the Go server.

### 5. Local Infrastructure, Sensor Tooling & CI (`deploy/`, `firmware/`, `tools/`, `.github/`)
* Docker Compose setup for the database, object storage, and local MQTT broker (including certificate generation and per-device topic permissions).
* Python ESP32 simulator for testing without hardware, ESP32 firmware loop with light-tamper logic and watchdog (ready for physical sensor wiring), starter prompt-safety test cases, and GitHub Actions CI.

---

## What Will Be Built (Logically Split Work)

### Phase 1 — Hardware & AI Speed Check
*Goal: Measure real speeds on the Raspberry Pi and Cloud AI before locking final settings.*
* Export lighter/quantized YOLO models and run the benchmark directly on the Raspberry Pi with active cooling.
* Time a batch of real cloud AI calls for rule compilation and cropped-image verification.
* Install Go on the dev machine to run the cloud test suite locally alongside CI.

### Phase 2 — Cloud AI, Persistent Storage & Telegram Bot
*Goal: Turn Telegram chat prompts into stored, signed rules and send mobile alerts.*
* Connect the prompt-to-rule compiler and cropped-image checker in Go (Gemini primary, local Ollama fallback).
* Add database and object-storage backends behind the existing storage interface for rules, events, photos, and video clips.
* Finish the live Telegram bot: handle plain-English prompts from allowed users, reply with a clear summary and cancel button, and push alerts with quick-action buttons.

### Phase 3 — Physical ESP32 Sensors & Local MQTT
*Goal: Replace simulated triggers with real doorway and anti-tamper hardware.*
* Wire the laser distance, motion/bump, and ambient light sensors to the ESP32 and publish over secure local MQTT.
* Add the MQTT subscriber and missed-heartbeat detector to the Rust edge gateway so doorway entries and bumped or unplugged sensors trigger live alerts.

### Phase 4 — WireGuard Tunnel, Alert Video Clips & Recording
*Goal: Connect the full edge-to-cloud loop and support repeatable recordings.*
* Link the Raspberry Pi and cloud server over WireGuard with saved signing keys.
* Have the edge gateway call the cloud vision check when a matched rule asks for visual verification.
* Assemble before-and-after buffered frames into an MP4 clip via `ffmpeg` on critical or tamper alerts and upload it to storage and Telegram.
* Add synchronized video + sensor recording and file replay so test scenarios can be re-run identically.

### Phase 5 — Multi-Camera Load & Cloud Stress Testing
*Goal: Prove the system holds up when both the Pi and the cloud server are pushed.*
* Read Raspberry Pi temperature, throttling, and power draw inside the edge gateway.
* Run multiple camera feeds at once (live webcam plus replayed videos) to test automatic cloud spillover and sensor-prioritized throttling on real hardware.
* Stress-test the Go server and database with the virtual node simulator to find its real capacity limit.

### Phase 6 — Final Experiments & Thesis Writing
*Goal: Gather evaluation results, generate figures, and finish the thesis and demo.*
* Run the thesis experiments: upload bandwidth savings and poor-network behavior, step-by-step response times, multi-camera offloading, false-alarm reduction across recorded scenarios, prompt-compiler safety, and hardware/cloud scaling.
* Fill in the literature review, write the thesis chapters, and rehearse the live demo with an offline replay backup.

---

## Kept Out of Scope

* Facial recognition or tracking people across cameras (skipped for privacy).
* Training custom language or vision models from scratch.
* Kubernetes autoscaling, WebAssembly filter plugins, and dedicated hardware security chips (left as future work).
