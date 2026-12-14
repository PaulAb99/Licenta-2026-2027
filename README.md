# **Licenta-2026-2027**
## **Scalable Cyber-Physical IoT Security System with Dynamic Edge-to-Cloud Detection Policy Orchestration**

## Main Concept

  This project aims to modernise the conventional IoT monitoring system with a context-aware, dynamic, and resource-efficient approach. It consists of a scalable and distributed edge-to-cloud camera system with intent-based dynamic filtering and threat detection enabled by a dual AI architecture.
    
  The system provides an automated way of securing a variably restricted area through natural language prompts from an authorised user in real time. Through a chat interface, different rules can be enforced based on an observed person's actions, correlated with adjacent physical sensors, or location in the frame of an individual visual node. A monitored action can be considered an authorised behaviour or may trigger one of the levels of alert. A cloud-based LLM processes the prompt and generates the corresponding ruleset for the local visual model, while a Vision-Language Model (VLM) assists on-demand when fine-grained visual verification is required.        
  
  Configuration is meant to be dynamic, elastic, but secure. Additional Rpi 5 local control nodes or MCU/IP-Cam camera nodes can be set up, but they follow a secure zero-trust network architecture through secure tunnels and encryption, ensuring that only the intended information is exchanged reliably with the cloud component. Furthermore, if an edge node becomes overwhelmed by multiple concurrent streams, a cloud spillover mechanism dynamically offloads excess frame processing to the cloud. Deployed nodes will have a tamper protection mechanism through sensors and emergency short-term memory storage. 
  
  There will also be analytic reports and options to record more or less video data, based on the different alert levels, on a set time or overwrite basis. 


## System Architecture
  
  **Capture Nodes** - 1/2 Cameras paired with MCUs and sensors (e.g., laser/distance for zone correlation, accelerometer/light sensors for physical tamper detection) communicating via MQTT-TLS. 
    
  **Edge Gateway** - Raspberry Pi 5 (implemented in Rust) running a local YOLOv8n with dynamic policy enforcement and short-term memory storage, and dynamic cloud spillover under high CPU load.
        
  **Zero-Trust Network** - Secure tunnel (WireGuard) between edge and cloud with event-driven bandwidth usage and Ed25519 `SignedEnvelope` provenance (`seq` + timestamp anti-replay)

  **Cloud Control** - Backend (implemented in Go) that manages configurations, validates/signs Stage 1 policies, ingests signed alerts, emulates virtual nodes for scalability testing (`loadsim`), and integrates the Cloud LLM/VLM for prompt enforcement (`spillover-worker` handles compute offload over HTTP).

  **Interfaces** - Lightweight embedded Web SPA (`web/`) for system control and Telegram bot for mobile natural-language commands and instant alerts.


## Metrics to be evaluated

  **Networking** - Bandwidth savings in streaming vs event driven modes with simulated network degradation; 
  
  **Dual AI & Spillover Latency** - Comparing local execution of policy evaluation against on demand cloud VLM verification, as well as latency stability during edge-to-cloud compute spillover.
  
  **Precision** - Reduction in false positives with sensor fusion and dynamic prompt filtering.
  
  **Resource Footprint and Cloud Scalability** - RPi 5 resources, alongside Cloud backend throughput under simulated multi-node load.


## Repository Layout & Quickstart

See [docs/implementation-guide-v2.md](docs/implementation-guide-v2.md) for the hardware-grounded architecture, canonical schemas, and phased roadmap.

```text
Licenta-2026-2027/
├── crates/                 # Shared Rust workspace libraries
│   ├── core-types/         # Canonical Policy/Event/Sensor structs, geometry, Ed25519, PolicyEngine
│   └── vision/             # Shared YOLOv8n detector trait, NMS, ROI crop, visual occlusion check
├── bins/                   # Rust executables
│   ├── edge-gateway/       # RPi 5 runtime (FrameSource/SensorSource, ring buffer, spillover controller)
│   └── spillover-worker/   # Cloud inference worker reusing crates/vision over gRPC
├── cloud/                  # Go Cloud Control Plane (policy guardrails, LLM/VLM, Telegram, load simulator)
├── web/                    # Lightweight SPA (polygon zone editor & live telemetry, embedded by Go)
├── firmware/esp32-node/    # ESP32 sensor & anti-tamper firmware (VL53L1X, MPU6050, BH1750, MQTT-mTLS)
├── schemas/                # Canonical JSON Schemas (Policy, Event, Sensor) & spillover.proto
├── deploy/                 # Docker Compose (TimescaleDB, MinIO, Mosquitto) & mTLS cert scripts
├── tools/                  # Virtual ESP32 simulator, M0/LLM benchmarks, and thesis evaluation scripts
├── tests/fixtures/         # Cross-language JSON & replay fixtures
├── results/                # Benchmark outputs organized by thesis evaluation section
└── docs/                   # Project specification, v2 implementation guide, evaluation, and literature
```

### Quick Commands

* **Download & SHA-256 verify Ultralytics `yolov8n.onnx`:**
  ```powershell
  powershell -ExecutionPolicy Bypass -File tools/fetch_model.ps1
  # On Linux / Raspberry Pi 5: bash tools/fetch_model.sh
  ```
* **Run the live annotated webcam + cyber-physical sandbox (`http://127.0.0.1:8090`):**
  ```powershell
  cargo run --release -p edge-gateway -- serve --source webcam
  # Or using the deterministic reference image:
  cargo run --release -p edge-gateway -- serve --source image:tests/assets/bus.jpg
  ```
* **Run the Milestone 0 ONNX latency benchmark (`results/02_latency/`):**
  ```powershell
  cargo run --release -p edge-gateway -- bench --frames 200 --warmup 20
  ```
* **Run deterministic sensor-trace replay:**
  ```powershell
  cargo run -p edge-gateway -- replay
  ```
* **Check & test the Rust workspace (Edge + Shared Vision + Spillover Worker):**
  ```powershell
  cargo test --workspace
  ```
* **Start local infrastructure (TimescaleDB, MinIO, Mosquitto):**
  ```powershell
  docker compose -f deploy/docker-compose.yml up -d
  ```
* **Run the Rust spillover inference worker:**
  ```powershell
  cargo run --release -p spillover-worker -- --listen 127.0.0.1:50051
  ```
* **Run the virtual ESP32 sensor stream (for development without physical MCU wiring):**
  ```powershell
  python tools/sim-esp32/sim_esp32.py --count 5
  ```





