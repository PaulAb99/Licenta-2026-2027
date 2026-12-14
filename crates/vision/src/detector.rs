use std::time::{Duration, Instant};

use anyhow::{ensure, Context, Result};
use licenta_core_types::Detection;

/// Lightweight view over a decoded interleaved RGB24 frame buffer.
#[derive(Debug, Clone, Copy)]
pub struct FrameView<'a> {
    pub width: u32,
    pub height: u32,
    pub rgb_bytes: &'a [u8],
}

impl<'a> FrameView<'a> {
    /// Builds a view, verifying `rgb_bytes.len() == width * height * 3`.
    pub fn new(width: u32, height: u32, rgb_bytes: &'a [u8]) -> Result<Self> {
        let view = Self {
            width,
            height,
            rgb_bytes,
        };
        view.validate()?;
        Ok(view)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(self.width > 0 && self.height > 0, "frame must be non-empty");
        let expected = (self.width as usize)
            .checked_mul(self.height as usize)
            .and_then(|px| px.checked_mul(3))
            .context("frame dimensions overflow buffer size")?;
        ensure!(
            self.rgb_bytes.len() == expected,
            "RGB buffer length {} does not match {}x{}x3 = {}",
            self.rgb_bytes.len(),
            self.width,
            self.height,
            expected
        );
        Ok(())
    }
}

/// Per-stage wall-clock breakdown of one detection call.
#[derive(Debug, Clone, Copy, Default)]
pub struct StageTimings {
    /// Letterbox resize + normalization into the input tensor.
    pub preprocess: Duration,
    /// Model execution only.
    pub inference: Duration,
    /// Output decoding + NMS.
    pub postprocess: Duration,
}

impl StageTimings {
    pub fn total(&self) -> Duration {
        self.preprocess + self.inference + self.postprocess
    }
}

/// Shared inference boundary implemented by the ONNX Runtime YOLOv8n backend and by
/// `StubDetector` for deterministic pipeline tests.
pub trait Detector: Send + Sync {
    fn model_name(&self) -> &str;

    /// Model input resolution `(width, height)`.
    fn input_size(&self) -> (u32, u32);

    fn detect(&self, frame: &FrameView<'_>) -> Result<Vec<Detection>>;

    /// Like [`Detector::detect`] but also reports the stage breakdown. The default implementation
    /// only knows the total and attributes it entirely to `inference`.
    fn detect_timed(&self, frame: &FrameView<'_>) -> Result<(Vec<Detection>, StageTimings)> {
        let start = Instant::now();
        let dets = self.detect(frame)?;
        Ok((
            dets,
            StageTimings {
                inference: start.elapsed(),
                ..StageTimings::default()
            },
        ))
    }
}

/// Deterministic stub detector for unit tests, dry-runs, and CI without `.onnx` weights.
#[derive(Debug, Clone, Default)]
pub struct StubDetector {
    preset_detections: Vec<Detection>,
}

impl StubDetector {
    pub fn with_detections(detections: Vec<Detection>) -> Self {
        Self {
            preset_detections: detections,
        }
    }
}

impl Detector for StubDetector {
    fn model_name(&self) -> &str {
        "stub-yolov8n"
    }

    fn input_size(&self) -> (u32, u32) {
        (640, 640)
    }

    fn detect(&self, frame: &FrameView<'_>) -> Result<Vec<Detection>> {
        frame.validate()?;
        Ok(self.preset_detections.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_view_validates_buffer_size() {
        assert!(FrameView::new(2, 2, &[0u8; 12]).is_ok());
        assert!(FrameView::new(2, 2, &[0u8; 11]).is_err());
        assert!(FrameView::new(0, 2, &[]).is_err());
    }

    #[test]
    fn stub_detector_validates_frame() {
        let det = StubDetector::default();
        let bad = FrameView {
            width: 2,
            height: 2,
            rgb_bytes: &[0u8; 3],
        };
        assert!(det.detect(&bad).is_err());
        let ok = FrameView::new(2, 2, &[0u8; 12]).unwrap();
        assert!(det.detect(&ok).unwrap().is_empty());
    }
}
