# Literature Notes

Working reading list for the thesis *Related Work* chapter, grouped by topic.

---

## 1. Summary Table

| # | Paper / System | Authors & Year | Venue | Topic | Main Takeaway |
| :- | :--- | :--- | :--- | :--- | :--- |
| 1 | *[Title]* | *[Authors, Year]* | *[IEEE / ACM / arXiv]* | *Edge-Cloud Video* | *[1-line note]* |
| 2 | *[Title]* | *[Authors, Year]* | *[Venue]* | *LLM/VLM Rules* | *[1-line note]* |
| 3 | *[Title]* | *[Authors, Year]* | *[Venue]* | *Sensor Fusion / Tamper* | *[1-line note]* |

---

## 2. Notes by Topic

### Note Template
```markdown
#### [Paper Title] (Authors, Year)
* **Link / DOI:** 
* **Problem:** What are they trying to solve?
* **Approach:** Models, hardware, and protocols used.
* **Key Numbers:** Latency, FPS, bandwidth saved, or accuracy.
* **Gaps:** What is missing or impractical for us?
* **Link to Our Project:** What we borrow or do differently.
```

---

### A. Edge Computer Vision & Cloud Offloading
*Lightweight detectors (YOLO/ONNX) on small boards like Raspberry Pi, event-driven video filtering, and offloading under load.*

#### [Paper 1] (Authors, Year)
* **Link / DOI:** 
* **Problem:** 
* **Approach:** 
* **Key Numbers:** 
* **Gaps:** 
* **Link to Our Project:** 

---

### B. LLMs & VLMs in Video Monitoring
*Turning natural-language instructions into structured rules, and calling VLMs on demand instead of on every video frame.*

#### [Paper 1] (Authors, Year)
* **Link / DOI:** 
* **Problem:** 
* **Approach:** 
* **Key Numbers:** 
* **Gaps:** 
* **Link to Our Project:** 

---

### C. IoT Sensor Fusion & Physical Tamper Detection
*Pairing cameras with cheap physical sensors (ToF distance, PIR, IMU, ambient light) to cut false alarms and catch sabotage.*

#### [Paper 1] (Authors, Year)
* **Link / DOI:** 
* **Problem:** 
* **Approach:** 
* **Key Numbers:** 
* **Gaps:** 
* **Link to Our Project:** 

---

### D. Zero-Trust IoT Networking & Signed Telemetry
*Securing edge-to-cloud links (WireGuard, MQTT over mTLS) and signing edge events (Ed25519) with replay protection.*

#### [Paper 1] (Authors, Year)
* **Link / DOI:** 
* **Problem:** 
* **Approach:** 
* **Key Numbers:** 
* **Gaps:** 
* **Link to Our Project:** 

---

## 3. Where Our Project Fits (Draft Summary)

* **Cloud-only / VLM-heavy setups:** Good at understanding complex scenes, but too slow, costly, and bandwidth-heavy to run nonstop on live feeds.
* **Edge-only YOLO setups:** Fast and private, but static—they can't take temporary plain-English exceptions and are easy to fool with visual false alarms or physical tampering.
* **Our approach:** Combine both using a **3-stage loop**—compile prompts asynchronously with an LLM, enforce fast spatial + ESP32 sensor rules locally in Rust, and only send small cropped images to a VLM when a rule actually needs it, all signed end-to-end.
