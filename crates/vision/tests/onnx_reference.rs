//! End-to-end check of the real YOLOv8n ONNX pipeline against the canonical Ultralytics
//! `bus.jpg` reference image (4 people + 1 bus). Skipped when the model has not been fetched.

#![cfg(feature = "onnx")]

use std::path::PathBuf;

use licenta_vision::render::decode_image;
use licenta_vision::{DecodeParams, Detector, FrameView, OnnxOptions, OnnxYoloDetector};

fn repo_path(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..").join(rel)
}

#[test]
fn detects_people_and_bus_in_reference_image() {
    let model = repo_path("models/yolov8n.onnx");
    if !model.is_file() {
        eprintln!("SKIPPED: {} missing (run tools/fetch_model.ps1)", model.display());
        return;
    }

    let bytes = std::fs::read(repo_path("tests/assets/bus.jpg")).expect("tests/assets/bus.jpg");
    let (w, h, rgb) = decode_image(&bytes).unwrap();
    let frame = FrameView::new(w, h, &rgb).unwrap();

    let detector = OnnxYoloDetector::open(
        &model,
        &OnnxOptions {
            decode: DecodeParams {
                confidence_threshold: 0.4,
                ..Default::default()
            },
            ..OnnxOptions::default()
        },
    )
    .expect("open detector");
    assert_eq!(detector.input_size(), (640, 640));

    let (dets, timings) = detector.detect_timed(&frame).unwrap();
    let count = |name: &str| dets.iter().filter(|d| d.class == name).count();
    eprintln!(
        "detections: {:?}; stages pre={:?} inf={:?} post={:?}",
        dets.iter().map(|d| (&d.class[..], d.confidence)).collect::<Vec<_>>(),
        timings.preprocess,
        timings.inference,
        timings.postprocess
    );

    assert!(count("person") >= 3, "expected >=3 people, got {}", count("person"));
    assert!(count("bus") >= 1, "expected a bus");
    for d in &dets {
        let [x0, y0, x1, y1] = d.bbox_norm;
        assert!(0.0 <= x0 && x0 < x1 && x1 <= 1.0 && 0.0 <= y0 && y0 < y1 && y1 <= 1.0, "{d:?}");
    }

    // The bus occupies most of the frame and the people stand in front of it: geometry sanity.
    let bus = dets.iter().find(|d| d.class == "bus").unwrap();
    assert!(bus.bbox_norm[2] - bus.bbox_norm[0] > 0.6, "bus should span most of the width");

    // Determinism: same input, same output.
    let again = detector.detect(&frame).unwrap();
    assert_eq!(again.len(), dets.len());
}
