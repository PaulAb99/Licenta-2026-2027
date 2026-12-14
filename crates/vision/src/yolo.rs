//! YOLOv8 detection-head decoding, COCO-80 labels, and class-aware NMS
//! (pure Rust, no ONNX Runtime dependency).
//!
//! Ultralytics YOLOv8 exports one output tensor `[1, 4 + num_classes, num_anchors]` in
//! row-major order: rows `0..4` hold `cx, cy, w, h` in model-input pixels, rows `4..` hold the
//! per-class scores (already sigmoided, no separate objectness). Element `(row, anchor)` lives
//! at `data[row * num_anchors + anchor]`.

use std::borrow::Cow;

use anyhow::{ensure, Result};
use licenta_core_types::Detection;
use serde::{Deserialize, Serialize};

use crate::preprocess::Letterbox;

/// Upper bound on candidates entering NMS (keeps worst-case NMS cost bounded at `O(K²)`).
const MAX_PRE_NMS_CANDIDATES: usize = 300;

/// COCO-80 class labels in canonical lowercase form (matches Ultralytics YOLOv8 output order).
pub const COCO_CLASSES: [&str; 80] = [
    "person", "bicycle", "car", "motorcycle", "airplane", "bus", "train", "truck", "boat",
    "traffic light", "fire hydrant", "stop sign", "parking meter", "bench", "bird", "cat", "dog",
    "horse", "sheep", "cow", "elephant", "bear", "zebra", "giraffe", "backpack", "umbrella",
    "handbag", "tie", "suitcase", "frisbee", "skis", "snowboard", "sports ball", "kite",
    "baseball bat", "baseball glove", "skateboard", "surfboard", "tennis racket", "bottle",
    "wine glass", "cup", "fork", "knife", "spoon", "bowl", "banana", "apple", "sandwich", "orange",
    "broccoli", "carrot", "hot dog", "pizza", "donut", "cake", "chair", "couch", "potted plant",
    "bed", "dining table", "toilet", "tv", "laptop", "mouse", "remote", "keyboard", "cell phone",
    "microwave", "oven", "toaster", "sink", "refrigerator", "book", "clock", "vase", "scissors",
    "teddy bear", "hair drier", "toothbrush",
];

pub fn class_name(index: usize) -> Option<&'static str> {
    COCO_CLASSES.get(index).copied()
}

/// Decoding thresholds.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct DecodeParams {
    pub confidence_threshold: f32,
    pub iou_threshold: f32,
    pub max_detections: usize,
}

impl Default for DecodeParams {
    fn default() -> Self {
        Self {
            confidence_threshold: 0.45,
            iou_threshold: 0.45,
            max_detections: 100,
        }
    }
}

/// Intersection-over-Union (IoU) for normalized `[x_min, y_min, x_max, y_max]` boxes.
/// Returns `0.0` if any coordinate is non-finite.
pub fn iou(a: [f32; 4], b: [f32; 4]) -> f32 {
    if !a.iter().chain(b.iter()).all(|v| v.is_finite()) {
        return 0.0;
    }

    let x_left = a[0].max(b[0]);
    let y_top = a[1].max(b[1]);
    let x_right = a[2].min(b[2]);
    let y_bottom = a[3].min(b[3]);

    if x_right <= x_left || y_bottom <= y_top {
        return 0.0;
    }

    let inter = (x_right - x_left) * (y_bottom - y_top);
    let area_a = (a[2] - a[0]).max(0.0) * (a[3] - a[1]).max(0.0);
    let area_b = (b[2] - b[0]).max(0.0) * (b[3] - b[1]).max(0.0);
    let union = area_a + area_b - inter;
    if union <= f32::EPSILON {
        0.0
    } else {
        inter / union
    }
}

/// Class-aware Non-Max Suppression applied identically on Edge and Cloud spillover workers.
pub fn non_max_suppression(
    mut candidates: Vec<Detection>,
    conf_threshold: f32,
    iou_threshold: f32,
) -> Vec<Detection> {
    candidates.retain(|d| d.confidence.is_finite() && d.confidence >= conf_threshold);
    candidates.sort_by(|a, b| {
        b.confidence
            .partial_cmp(&a.confidence)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    let mut kept: Vec<Detection> = Vec::with_capacity(candidates.len());
    for cand in candidates {
        let suppressed = kept.iter().any(|k| {
            k.class == cand.class && iou(k.bbox_norm, cand.bbox_norm) > iou_threshold
        });
        if !suppressed {
            kept.push(cand);
        }
    }
    kept
}

/// Decodes a raw YOLOv8 `[1, 84, num_anchors]` tensor into normalized, NMS-filtered detections.
///
/// `data.len()` must equal `(4 + 80) * num_anchors`. Boxes are mapped back through the inverse
/// letterbox transform and clamped to the source frame, so `bbox_norm` is always within `[0, 1]`
/// with `x_min < x_max` and `y_min < y_max`.
pub fn decode_yolov8(
    data: &[f32],
    num_anchors: usize,
    lb: &Letterbox,
    params: DecodeParams,
) -> Result<Vec<Detection>> {
    let num_classes = COCO_CLASSES.len();
    let channels = 4 + num_classes;
    ensure!(num_anchors > 0, "model produced zero anchors");
    ensure!(
        data.len() == channels * num_anchors,
        "unexpected output size {} (expected {} = {} channels x {} anchors)",
        data.len(),
        channels * num_anchors,
        channels,
        num_anchors
    );
    if params.max_detections == 0 {
        return Ok(Vec::new());
    }

    // Scan class rows sequentially so each inner loop streams contiguous L1 cache lines.
    let mut best_scores = vec![f32::NEG_INFINITY; num_anchors];
    let mut best_classes = vec![0u8; num_anchors];
    for c in 0..num_classes {
        let class_row = &data[(4 + c) * num_anchors..(5 + c) * num_anchors];
        for (a, &s) in class_row.iter().enumerate() {
            if s > best_scores[a] {
                best_scores[a] = s;
                best_classes[a] = c as u8;
            }
        }
    }

    let mut candidates: Vec<(f32, u8, usize)> = best_scores
        .iter()
        .enumerate()
        .filter_map(|(a, &score)| {
            (score.is_finite() && score >= params.confidence_threshold)
                .then_some((score, best_classes[a], a))
        })
        .collect();

    candidates.sort_by(|x, y| y.0.partial_cmp(&x.0).unwrap_or(std::cmp::Ordering::Equal));
    candidates.truncate(MAX_PRE_NMS_CANDIDATES);

    let row = |r: usize| &data[r * num_anchors..(r + 1) * num_anchors];
    let (cx_row, cy_row, w_row, h_row) = (row(0), row(1), row(2), row(3));

    // Run class-ID NMS before allocating Detection structs.
    let mut kept_raw: Vec<(f32, u8, [f32; 4])> =
        Vec::with_capacity(candidates.len().min(params.max_detections));
    for (score, class_id, a) in candidates {
        let (cx, cy, w, h) = (cx_row[a], cy_row[a], w_row[a], h_row[a]);
        if !(cx.is_finite() && cy.is_finite() && w.is_finite() && h.is_finite())
            || w <= 0.0
            || h <= 0.0
        {
            continue;
        }
        let (x0, y0) = lb.to_normalized(cx - w / 2.0, cy - h / 2.0);
        let (x1, y1) = lb.to_normalized(cx + w / 2.0, cy + h / 2.0);
        if x1 <= x0 || y1 <= y0 {
            continue; // fully inside the letterbox padding or collapsed by clamping
        }
        let bbox = [x0, y0, x1, y1];
        let suppressed = kept_raw
            .iter()
            .any(|&(_, k_cls, k_box)| k_cls == class_id && iou(k_box, bbox) > params.iou_threshold);
        if !suppressed {
            kept_raw.push((score, class_id, bbox));
            if kept_raw.len() >= params.max_detections {
                break;
            }
        }
    }

    Ok(kept_raw
        .into_iter()
        .filter_map(|(score, class_id, bbox)| {
            class_name(class_id as usize)
                .map(|label| Detection::new(Cow::Borrowed(label), score, bbox))
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const N: usize = 6;

    /// Builds a `[84, N]` tensor with all scores zero.
    fn empty_tensor() -> Vec<f32> {
        vec![0.0; 84 * N]
    }

    fn set(
        t: &mut [f32],
        anchor: usize,
        box_xywh: [f32; 4],
        class: usize,
        score: f32,
    ) {
        t[anchor] = box_xywh[0];
        t[N + anchor] = box_xywh[1];
        t[2 * N + anchor] = box_xywh[2];
        t[3 * N + anchor] = box_xywh[3];
        t[(4 + class) * N + anchor] = score;
    }

    fn params() -> DecodeParams {
        DecodeParams {
            confidence_threshold: 0.25,
            iou_threshold: 0.45,
            max_detections: 100,
        }
    }

    #[test]
    fn coco_table_has_80_unique_lowercase_labels() {
        assert_eq!(COCO_CLASSES.len(), 80);
        let mut seen = std::collections::HashSet::new();
        for c in COCO_CLASSES {
            assert_eq!(c, c.to_ascii_lowercase());
            assert!(seen.insert(c), "duplicate label {c}");
        }
        assert_eq!(class_name(0), Some("person"));
        assert_eq!(class_name(79), Some("toothbrush"));
        assert_eq!(class_name(80), None);
    }

    #[test]
    fn iou_returns_zero_on_non_finite_coords() {
        assert_eq!(iou([f32::NAN, 0.0, 1.0, 1.0], [0.0, 0.0, 1.0, 1.0]), 0.0);
        assert_eq!(
            iou([0.0, 0.0, 1.0, 1.0], [0.0, f32::INFINITY, 1.0, 1.0]),
            0.0
        );
    }

    #[test]
    fn suppresses_overlapping_same_class_boxes() {
        let boxes = vec![
            Detection::new("person", 0.90, [0.1, 0.1, 0.5, 0.9]),
            Detection::new("person", 0.75, [0.12, 0.11, 0.51, 0.89]),
            Detection::new("backpack", 0.82, [0.12, 0.11, 0.51, 0.89]),
        ];

        let out = non_max_suppression(boxes, 0.45, 0.45);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].class, "person");
        assert_eq!(out[1].class, "backpack");
    }

    #[test]
    fn decodes_and_denormalizes_through_letterbox() {
        // 640x480 source into 640x640: scale 1.0, pad_y 80.
        let lb = Letterbox::new(640, 480, 640, 640).unwrap();
        let mut t = empty_tensor();
        // Box centered in model space (320, 320), 200x400 -> source x:[220,420], y:[120,520]
        // minus pad -> y:[120,520] in model space = [40,440] in source pixels.
        set(&mut t, 0, [320.0, 320.0, 200.0, 400.0], 0, 0.9);

        let dets = decode_yolov8(&t, N, &lb, params()).unwrap();
        assert_eq!(dets.len(), 1);
        let d = &dets[0];
        assert_eq!(d.class, "person");
        assert!((d.confidence - 0.9).abs() < 1e-6);
        let [x0, y0, x1, y1] = d.bbox_norm;
        assert!((x0 - 220.0 / 640.0).abs() < 1e-4, "x0={x0}");
        assert!((x1 - 420.0 / 640.0).abs() < 1e-4, "x1={x1}");
        assert!((y0 - 40.0 / 480.0).abs() < 1e-4, "y0={y0}");
        assert!((y1 - 440.0 / 480.0).abs() < 1e-4, "y1={y1}");
    }

    #[test]
    fn picks_best_class_and_class_label() {
        let lb = Letterbox::new(640, 640, 640, 640).unwrap();
        let mut t = empty_tensor();
        set(&mut t, 2, [100.0, 100.0, 50.0, 50.0], 41, 0.8); // cup
        t[(4 + 39) * N + 2] = 0.4; // bottle, lower
        let dets = decode_yolov8(&t, N, &lb, params()).unwrap();
        assert_eq!(dets.len(), 1);
        assert_eq!(dets[0].class, "cup");
    }

    #[test]
    fn filters_low_confidence_and_nan() {
        let lb = Letterbox::new(640, 640, 640, 640).unwrap();
        let mut t = empty_tensor();
        set(&mut t, 0, [100.0, 100.0, 50.0, 50.0], 0, 0.10); // below threshold
        set(&mut t, 1, [300.0, 300.0, 50.0, 50.0], 0, f32::NAN);
        set(&mut t, 2, [400.0, 400.0, f32::NAN, 50.0], 0, 0.9); // NaN geometry
        assert!(decode_yolov8(&t, N, &lb, params()).unwrap().is_empty());
    }

    #[test]
    fn suppresses_duplicate_boxes_per_class_only() {
        let lb = Letterbox::new(640, 640, 640, 640).unwrap();
        let mut t = empty_tensor();
        set(&mut t, 0, [300.0, 300.0, 100.0, 200.0], 0, 0.90);
        set(&mut t, 1, [302.0, 301.0, 100.0, 200.0], 0, 0.80); // duplicate person
        set(&mut t, 2, [300.0, 300.0, 100.0, 200.0], 24, 0.70); // backpack, same box
        let dets = decode_yolov8(&t, N, &lb, params()).unwrap();
        let classes: Vec<_> = dets.iter().map(|d| d.class.as_ref()).collect();
        assert_eq!(classes, vec!["person", "backpack"]);
    }

    #[test]
    fn boxes_are_clamped_and_padding_only_boxes_dropped() {
        let lb = Letterbox::new(640, 480, 640, 640).unwrap();
        let mut t = empty_tensor();
        // Spills past the right edge: clamps to 1.0.
        set(&mut t, 0, [620.0, 320.0, 100.0, 100.0], 0, 0.9);
        // Entirely inside the top padding band (y < 80): collapses and is dropped.
        set(&mut t, 1, [320.0, 30.0, 100.0, 40.0], 0, 0.9);
        let dets = decode_yolov8(&t, N, &lb, params()).unwrap();
        assert_eq!(dets.len(), 1);
        assert_eq!(dets[0].bbox_norm[2], 1.0);
        for v in dets[0].bbox_norm {
            assert!((0.0..=1.0).contains(&v));
        }
    }

    #[test]
    fn caps_detection_count() {
        let lb = Letterbox::new(640, 640, 640, 640).unwrap();
        let mut t = empty_tensor();
        set(&mut t, 0, [50.0, 50.0, 40.0, 40.0], 0, 0.9);
        set(&mut t, 1, [200.0, 200.0, 40.0, 40.0], 0, 0.8);
        set(&mut t, 2, [400.0, 400.0, 40.0, 40.0], 0, 0.7);
        let p = DecodeParams {
            max_detections: 2,
            ..params()
        };
        let dets = decode_yolov8(&t, N, &lb, p).unwrap();
        assert_eq!(dets.len(), 2);
        assert!(dets[0].confidence >= dets[1].confidence);
    }

    #[test]
    fn rejects_malformed_tensor_sizes() {
        let lb = Letterbox::new(640, 640, 640, 640).unwrap();
        assert!(decode_yolov8(&[0.0; 10], N, &lb, params()).is_err());
        assert!(decode_yolov8(&[], 0, &lb, params()).is_err());
    }
}
