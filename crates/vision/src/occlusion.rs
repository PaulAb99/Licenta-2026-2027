use serde::{Deserialize, Serialize};

use crate::detector::FrameView;

/// Thresholds for visual Level 3 camera-tamper checks (covering the lens, flat uniform tape/card,
/// or blinding with a flashlight/laser) without falsely alarming in dim textured night scenes.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct OcclusionConfig {
    /// Mean luminance `[0..255]` below which a featureless frame is considered blacked out.
    pub min_mean_luma: f32,
    /// Mean luminance `[0..255]` above which the sensor is considered saturated/blinded.
    pub max_mean_luma: f32,
    /// Pixel luminance variance below which a frame lacks scene texture.
    pub min_luma_variance: f32,
    /// Minimum mean spatial luma gradient (`|ΔL|` across subsampled neighbors) below which
    /// a low-variance frame is treated as a uniform cover (black cap, gray card, masking tape).
    pub min_mean_gradient: f32,
}

impl Default for OcclusionConfig {
    fn default() -> Self {
        Self {
            min_mean_luma: 14.0,
            max_mean_luma: 245.0,
            min_luma_variance: 18.0,
            min_mean_gradient: 3.0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OcclusionReport {
    pub mean_luma: f32,
    pub variance: f32,
    pub mean_gradient: f32,
    pub is_occluded_or_blinded: bool,
}

#[inline]
fn bt601_luma(rgb: &[u8], idx: usize) -> u64 {
    let (r, g, b) = (rgb[idx] as u64, rgb[idx + 1] as u64, rgb[idx + 2] as u64);
    (299 * r + 587 * g + 114 * b) / 1000
}

fn evaluate_occlusion_stats(
    mean: f32,
    variance: f32,
    mean_gradient: f32,
    cfg: &OcclusionConfig,
) -> OcclusionReport {
    let blinded = mean > cfg.max_mean_luma;
    let flat_cover =
        variance < cfg.min_luma_variance && mean_gradient < cfg.min_mean_gradient;
    let dark_blackout =
        mean < cfg.min_mean_luma && mean_gradient < cfg.min_mean_gradient * 1.5;

    OcclusionReport {
        mean_luma: mean,
        variance,
        mean_gradient,
        is_occluded_or_blinded: blinded || flat_cover || dark_blackout,
    }
}

/// Evaluates a subsampled grayscale/luminance slice (`0..=255`) in microseconds per frame.
pub fn analyze_luma_occlusion(luma_samples: &[u8], cfg: &OcclusionConfig) -> OcclusionReport {
    if luma_samples.is_empty() {
        return OcclusionReport {
            mean_luma: 0.0,
            variance: 0.0,
            mean_gradient: 0.0,
            is_occluded_or_blinded: true,
        };
    }

    let n = luma_samples.len() as f32;
    let sum: f32 = luma_samples.iter().map(|&v| v as f32).sum();
    let mean = sum / n;

    let var_sum: f32 = luma_samples
        .iter()
        .map(|&v| {
            let d = v as f32 - mean;
            d * d
        })
        .sum();
    let variance = var_sum / n;

    let grad_sum: f32 = luma_samples
        .windows(2)
        .map(|w| (w[0] as f32 - w[1] as f32).abs())
        .sum();
    let mean_gradient = if luma_samples.len() > 1 {
        grad_sum / (luma_samples.len() - 1) as f32
    } else {
        0.0
    };

    evaluate_occlusion_stats(mean, variance, mean_gradient, cfg)
}

/// Single-pass, zero-allocation BT.601 luma + finite-difference spatial gradient occlusion check
/// directly on an RGB24 frame.
pub fn analyze_frame_occlusion(
    frame: &FrameView<'_>,
    target_samples: usize,
    cfg: &OcclusionConfig,
) -> OcclusionReport {
    let (w, h) = (frame.width as usize, frame.height as usize);
    let Some(expected) = w.checked_mul(h).and_then(|px| px.checked_mul(3)) else {
        return OcclusionReport {
            mean_luma: 0.0,
            variance: 0.0,
            mean_gradient: 0.0,
            is_occluded_or_blinded: true,
        };
    };
    if w == 0 || h == 0 || frame.rgb_bytes.len() < expected {
        return OcclusionReport {
            mean_luma: 0.0,
            variance: 0.0,
            mean_gradient: 0.0,
            is_occluded_or_blinded: true,
        };
    }

    let step = (((w * h) as f32 / target_samples.max(1) as f32)
        .sqrt()
        .floor() as usize)
        .max(1);

    let mut count: u64 = 0;
    let mut sum: u64 = 0;
    let mut sum_sq: u64 = 0;
    let mut grad_sum: u64 = 0;
    let mut grad_count: u64 = 0;

    for y in (0..h).step_by(step) {
        let row_base = y * w;
        let has_next_y = y + step < h;
        let next_row_base = (y + step) * w;
        for x in (0..w).step_by(step) {
            let luma = bt601_luma(frame.rgb_bytes, (row_base + x) * 3);
            sum += luma;
            sum_sq += luma * luma;
            count += 1;

            if x + step < w {
                let rx = bt601_luma(frame.rgb_bytes, (row_base + x + step) * 3);
                grad_sum += luma.abs_diff(rx);
                grad_count += 1;
            }
            if has_next_y {
                let by = bt601_luma(frame.rgb_bytes, (next_row_base + x) * 3);
                grad_sum += luma.abs_diff(by);
                grad_count += 1;
            }
        }
    }

    if count == 0 {
        return OcclusionReport {
            mean_luma: 0.0,
            variance: 0.0,
            mean_gradient: 0.0,
            is_occluded_or_blinded: true,
        };
    }

    let n = count as f64;
    let mean = sum as f64 / n;
    let variance = ((sum_sq as f64 / n) - mean * mean).max(0.0);
    let mean_gradient = if grad_count > 0 {
        grad_sum as f64 / grad_count as f64
    } else {
        0.0
    };
    evaluate_occlusion_stats(mean as f32, variance as f32, mean_gradient as f32, cfg)
}

/// Samples roughly `target_samples` BT.601 luma values on a uniform grid across the frame.
pub fn luma_subsample(frame: &FrameView<'_>, target_samples: usize) -> Vec<u8> {
    let (w, h) = (frame.width as usize, frame.height as usize);
    let Some(expected) = w.checked_mul(h).and_then(|px| px.checked_mul(3)) else {
        return Vec::new();
    };
    if w == 0 || h == 0 || frame.rgb_bytes.len() < expected {
        return Vec::new();
    }
    let step = (((w * h) as f32 / target_samples.max(1) as f32)
        .sqrt()
        .floor() as usize)
        .max(1);

    let mut out = Vec::with_capacity((w / step + 1) * (h / step + 1));
    for y in (0..h).step_by(step) {
        for x in (0..w).step_by(step) {
            out.push(bt601_luma(frame.rgb_bytes, (y * w + x) * 3) as u8);
        }
    }
    out
}

/// Temporal debounce + slow reference-baseline tracker for per-frame occlusion verdicts.
#[derive(Debug, Clone)]
pub struct OcclusionTracker {
    trip_after: u32,
    clear_after: u32,
    bad_streak: u32,
    good_streak: u32,
    active: bool,
    baseline_luma: Option<f32>,
    baseline_gradient: Option<f32>,
}

impl OcclusionTracker {
    pub fn new(trip_after: u32, clear_after: u32) -> Self {
        Self {
            trip_after: trip_after.max(1),
            clear_after: clear_after.max(1),
            bad_streak: 0,
            good_streak: 0,
            active: false,
            baseline_luma: None,
            baseline_gradient: None,
        }
    }

    /// Feeds one frame's raw boolean verdict and returns the debounced tamper state.
    pub fn update(&mut self, frame_is_bad: bool) -> bool {
        if frame_is_bad {
            self.bad_streak = self.bad_streak.saturating_add(1);
            self.good_streak = 0;
            if self.bad_streak >= self.trip_after {
                self.active = true;
            }
        } else {
            self.good_streak = self.good_streak.saturating_add(1);
            self.bad_streak = 0;
            if self.good_streak >= self.clear_after {
                self.active = false;
            }
        }
        self.active
    }

    /// Feeds a full `OcclusionReport`, combining static checks with sudden edge-energy + luma
    /// collapse relative to the slow rolling scene baseline.
    pub fn update_report(&mut self, report: &OcclusionReport) -> bool {
        const ALPHA: f32 = 0.002;
        let sudden_collapse = match (self.baseline_luma, self.baseline_gradient) {
            (Some(base_l), Some(base_g)) if base_g >= 12.0 && base_l >= 25.0 => {
                report.mean_gradient < base_g * 0.20 && report.mean_luma < base_l * 0.35
            }
            _ => false,
        };
        let frame_is_bad = report.is_occluded_or_blinded || sudden_collapse;
        let state = self.update(frame_is_bad);
        if !self.active && !frame_is_bad {
            self.baseline_luma = Some(match self.baseline_luma {
                Some(b) => b + ALPHA * (report.mean_luma - b),
                None => report.mean_luma,
            });
            self.baseline_gradient = Some(match self.baseline_gradient {
                Some(b) => b + ALPHA * (report.mean_gradient - b),
                None => report.mean_gradient,
            });
        }
        state
    }

    pub fn is_active(&self) -> bool {
        self.active
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_blacked_out_flashlight_blinded_and_uniform_cover_frames() {
        let cfg = OcclusionConfig::default();

        let covered = vec![4u8; 256];
        assert!(analyze_luma_occlusion(&covered, &cfg).is_occluded_or_blinded);

        let blinded = vec![252u8; 256];
        assert!(analyze_luma_occlusion(&blinded, &cfg).is_occluded_or_blinded);

        // Beige/gray sticky note or tape over the lens in room light has mid luma & zero edge energy.
        let gray_card = vec![120u8; 256];
        assert!(analyze_luma_occlusion(&gray_card, &cfg).is_occluded_or_blinded);

        let normal_scene: Vec<u8> = (0..256).map(|i| ((i * 37) % 220 + 20) as u8).collect();
        assert!(!analyze_luma_occlusion(&normal_scene, &cfg).is_occluded_or_blinded);
    }

    #[test]
    fn dim_textured_night_room_is_not_flagged_as_tamper() {
        let cfg = OcclusionConfig::default();
        // Low mean luma (~11) but crisp edges (gradient >= 4.5) -> real dark room, not covered lens.
        let dim_room: Vec<u8> = (0..256).map(|i| if i % 4 == 0 { 24 } else { 7 }).collect();
        let report = analyze_luma_occlusion(&dim_room, &cfg);
        assert!(report.mean_luma < cfg.min_mean_luma);
        assert!(report.mean_gradient >= cfg.min_mean_gradient * 1.5);
        assert!(!report.is_occluded_or_blinded);
    }

    #[test]
    fn zero_alloc_frame_occlusion_detects_uniform_and_textured_scenes() {
        let cfg = OcclusionConfig::default();
        let (w, h) = (64u32, 48u32);
        let rgb: Vec<u8> = (0..(w * h))
            .flat_map(|i| {
                let v = ((i * 29) % 220 + 20) as u8;
                [v, v.wrapping_add(15), v.wrapping_sub(10)]
            })
            .collect();
        let view = FrameView::new(w, h, &rgb).unwrap();

        let sub = luma_subsample(&view, 512);
        let expected = analyze_luma_occlusion(&sub, &cfg);
        let fast = analyze_frame_occlusion(&view, 512, &cfg);

        assert_eq!(expected.is_occluded_or_blinded, fast.is_occluded_or_blinded);
        assert!((expected.mean_luma - fast.mean_luma).abs() < 1e-3);
        assert!((expected.variance - fast.variance).abs() < 1e-2);
        assert!(fast.mean_gradient > cfg.min_mean_gradient);

        let black = vec![5u8; (w * h * 3) as usize];
        assert!(analyze_frame_occlusion(&FrameView::new(w, h, &black).unwrap(), 512, &cfg)
            .is_occluded_or_blinded);

        let gray_tape = vec![145u8; (w * h * 3) as usize];
        assert!(
            analyze_frame_occlusion(&FrameView::new(w, h, &gray_tape).unwrap(), 512, &cfg)
                .is_occluded_or_blinded
        );
    }

    #[test]
    fn luma_subsample_bounds_sample_count_and_converts_correctly() {
        let (w, h) = (640u32, 480u32);
        let rgb = vec![255u8; (w * h * 3) as usize];
        let view = FrameView::new(w, h, &rgb).unwrap();
        let s = luma_subsample(&view, 1024);
        assert!(!s.is_empty() && s.len() <= 2048, "len={}", s.len());
        assert!(s.iter().all(|&v| v == 255));

        let green: Vec<u8> = (0..(4 * 4)).flat_map(|_| [0u8, 255, 0]).collect();
        let g = luma_subsample(&FrameView::new(4, 4, &green).unwrap(), 16);
        assert!(g.iter().all(|&v| v == 149));
    }

    #[test]
    fn tracker_debounces_trip_and_clear_and_detects_baseline_collapse() {
        let mut t = OcclusionTracker::new(3, 5);
        assert!(!t.update(true));
        assert!(!t.update(true));
        assert!(!t.update(false));
        assert!(!t.update(true));
        assert!(!t.update(true));
        assert!(t.update(true));
        for _ in 0..4 {
            assert!(t.update(false));
        }
        assert!(!t.update(false));
        assert!(!t.is_active());

        let mut rt = OcclusionTracker::new(2, 2);
        let good = OcclusionReport {
            mean_luma: 120.0,
            variance: 600.0,
            mean_gradient: 24.0,
            is_occluded_or_blinded: false,
        };
        assert!(!rt.update_report(&good));
        let sudden_dim_blur = OcclusionReport {
            mean_luma: 28.0,
            variance: 25.0,
            mean_gradient: 3.5,
            is_occluded_or_blinded: false,
        };
        assert!(!rt.update_report(&sudden_dim_blur));
        assert!(rt.update_report(&sudden_dim_blur));
    }
}
