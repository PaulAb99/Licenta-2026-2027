//! Shared computer-vision primitives reused identically by `edge-gateway` and `spillover-worker`:
//! letterbox preprocessing, YOLOv8 decoding, NMS, ROI math, rendering, and Level 3 optical
//! occlusion checks. ONNX Runtime inference lives behind the `onnx` feature.

pub mod detector;
pub mod occlusion;
pub mod preprocess;
pub mod render;
pub mod yolo;

#[cfg(feature = "onnx")]
pub mod onnx;

pub use detector::{Detector, FrameView, StageTimings, StubDetector};
pub use occlusion::{
    analyze_frame_occlusion, analyze_luma_occlusion, luma_subsample, OcclusionConfig,
    OcclusionReport, OcclusionTracker,
};
pub use preprocess::{letterbox_rgb_to_chw, Letterbox, LetterboxScratch};
pub use render::{compute_padded_roi_px, crop_rgb, crop_roi_jpeg, PixelRect};
pub use yolo::{
    class_name, decode_yolov8, iou, non_max_suppression, DecodeParams, COCO_CLASSES,
};

#[cfg(feature = "onnx")]
pub use onnx::{OnnxOptions, OnnxYoloDetector, OnnxYoloPool};
