# Evaluation Plan & Metrics

This document describes the benchmarks and experiments planned for the thesis evaluation chapter. See [implementation-guide-v2.md](implementation-guide-v2.md) for updated Raspberry Pi 5 targets (10–15 FPS CPU detection, 500 ms heartbeat / 1.5 s timeout, `<2 s` async LLM, `<1.5 s` VLM timeout) and the 30-prompt LLM safety test.

---

## 1. Overview of What We Measure

| Area | Metrics | Baseline Compared Against | Expected Result |
| :--- | :--- | :--- | :--- |
| **1. Bandwidth & Network Issues** | Upload data (`MB/hour`, `Mbps`), alert delivery time (`ms`) under packet loss/jitter | 24/7 1080p streaming & naive motion clips | **>85–90% less upload data**; reliable alert delivery under `tc netem` loss/jitter |
| **2. Pipeline Latency** | `mean`, `p50`, `p95`, `p99` (`ms`) for sensors, local loop, LLM, and VLM | Sending every frame to a Cloud VLM | Fast local Stage 2 loop; ~1–2 s async LLM/VLM calls only when needed |
| **3. Spillover Under Load** | Processed `FPS`, queue wait (`ms`), dropped frames (`%`) across 1–4 streams | Edge-only mode with no offloading | Sensor-triggered streams keep steady FPS when Pi CPU passes 85% |
| **4. False Positives & Tamper** | False Positive Rate (`FPR %`), True Positive Rate (`TPR %`), tamper reaction time (`ms`) | Pixel motion detection & YOLO-only | Fewer false alarms during allowed routines; **<1.5 s** Level 3 tamper alert |
| **5. Resource Use & Cloud Scale** | RPi 5 CPU (`%`), RAM (`MB`), Temp (`°C`), Power (`W`); Cloud `events/sec` | Idle vs. 1–4 streams on Pi; 1 to 1000+ virtual nodes on Cloud | Steady RAM use in Rust; clear throughput and `p99` curve on the Go server |


---

## 2. Experiment Setups

### 2.1 Bandwidth Savings & Bad Network Conditions
**Goal:** Measure how much upload traffic we save by filtering locally and only uploading small crops or short clips on real alerts, and check how alerts hold up on a degraded connection.

* **Bandwidth comparison (60-minute scenario with routine entries, pass-bys, and an intrusion):**
  1. *Continuous stream:* Full 1080p @ 30 FPS H.264 sent non-stop.
  2. *Motion clips:* Full video clip uploaded every time pixels change.
  3. *Our system:* Level 0 stays local (0 KB), Level 1 sends a ~25 KB ROI crop, Level 2/3 sends a 15 s clip ($T-5\text{s}$ to $T+10\text{s}$).
* **Network degradation (`tc netem` on the Pi tunnel interface):**
  * Packet loss: `0%`, `1%`, `5%`, `10%`
  * Delay / jitter: `20 ms ± 5 ms`, `100 ms ± 30 ms`, `250 ms ± 50 ms`
  * Record how long signed alerts and clips take to arrive.

### 2.2 Step-by-Step Latency
**Goal:** Time each part of the pipeline separately over at least $N = 100$ runs (`mean`, `p50`, `p95`, `p99`):

1. **ESP32 sensor to Edge ($\Delta t_{\text{sensor}}$):** From blocking the ToF laser on the ESP32 to receiving the MQTT-mTLS packet in Rust.
2. **Local Edge frame loop ($\Delta t_{\text{edge}}$):** Decode frame, run YOLOv8n (`ort`), check polygon zones, and run `PolicyEngine` in RAM (`<0.2 ms` for the rule check itself).
3. **Stage 1 policy compilation ($\Delta t_{\text{llm}}$):** From sending a prompt to having a verified, signed JSON policy active on the Pi.
4. **Stage 3 VLM check ($\Delta t_{\text{vlm}}$):** From cropping a ~25 KB ROI on the Pi to getting the yes/no answer back from the VLM.

### 2.3 Cloud Spillover & Shedding (1 to 4 Camera Streams)
**Goal:** See what happens when the Raspberry Pi 5 is pushed past what its CPU can handle alone.

* Run **1 to 4 concurrent video streams** on the Pi and compare three modes:
  1. **Edge-Only:** Process everything on the Pi CPU.
  2. **Cloud Spillover:** Offload extra JPEG frames to `spillover-worker` once CPU > 85% or queue delay > 50 ms.
  3. **Sensor-Prioritized Shedding:** Simulate a slow/offline WAN link so the Pi drops idle cameras to low FPS while keeping full detection rate on cameras with active ESP32 triggers.
* **Record:** Effective FPS per camera, frame turnaround time (`ms`), and dropped frame rate (`%`).

### 2.4 False Alarm Reduction (Replay Ablation)
**Goal:** Show how each layer cuts down false alarms without missing real intrusions or sabotage.

* Record **40–50 short real-world clips + sensor logs** once, then replay the exact same recordings through four setups:
  * **A — Pixel Motion:** Simple frame-difference trigger.
  * **B — Vision Only:** YOLOv8n `person` inside the polygon zone.
  * **C — Vision + Sensor Fusion:** `person` in zone *plus* ESP32 doorway sensor trigger within the time window.
  * **D — Full System:** Adds temporary plain-English leases (e.g., carrying boxes) and VLM checks.
* **Scenarios to record:** Walking past the door without entering, shadows/light shifts, carrying boxes during an active lease, walking in empty-handed during that same lease, bumping the camera (MPU6050), covering or shining a light into the lens (BH1750 + frame check), and unplugging the ESP32 (heartbeat timeout).

### 2.5 Pi Hardware Footprint & Cloud Load Test
**Goal:** Measure how light the Rust binary runs on the Pi 5 and how many nodes the Go server can handle at once.

* **Raspberry Pi 5 telemetry (idle, 1 stream, 4 streams):**
  * Process CPU `%` and RAM `MB` (including the 5 s frame buffer).
  * SoC temperature (`°C`) and throttle flags (`vcgencmd get_throttled`).
  * Board power in Watts (`vcgencmd pmic_read_adc`).
* **Go Cloud load simulator (`cloud/cmd/loadsim`):**
  * Spin up increasing numbers of virtual edge nodes (`50`, `100`, `250`, `500`, `1000+`) sending Ed25519-signed events concurrently.
  * Measure accepted `events/sec` and HTTP `p50` / `p95` / `p99` latency until the server hits a bottleneck.
