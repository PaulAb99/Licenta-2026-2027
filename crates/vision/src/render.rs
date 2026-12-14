//! Minimal software rendering for the annotated live stream and ROI export:
//! rectangles, thick lines, translucent polygon fills, JPEG encoding, and RGB/ROI cropping.

use anyhow::{ensure, Context, Result};
use image::codecs::jpeg::JpegEncoder;
use image::ExtendedColorType;

use crate::detector::FrameView;

pub type Color = [u8; 3];

pub const GREEN: Color = [60, 220, 90];
pub const YELLOW: Color = [250, 205, 40];
pub const ORANGE: Color = [255, 140, 30];
pub const RED: Color = [240, 50, 50];
pub const CYAN: Color = [60, 200, 245];
pub const GRAY: Color = [150, 150, 150];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PixelRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// Expands a normalized `[x_min, y_min, x_max, y_max]` detection box by `margin_ratio` and clamps
/// to the frame, for ~25 KB Stage 3 VLM ROI JPEG cropping.
///
/// Guarantees `x + width <= frame_width`, `y + height <= frame_height`, and non-zero size whenever
/// the frame itself is non-empty (a zero-sized frame yields an all-zero rectangle).
pub fn compute_padded_roi_px(
    bbox_norm: [f32; 4],
    frame_width: u32,
    frame_height: u32,
    margin_ratio: f32,
) -> PixelRect {
    if frame_width == 0 || frame_height == 0 {
        return PixelRect {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
        };
    }

    let bw = (bbox_norm[2] - bbox_norm[0]).max(0.0);
    let bh = (bbox_norm[3] - bbox_norm[1]).max(0.0);
    let pad_x = bw * margin_ratio;
    let pad_y = bh * margin_ratio;

    const EPS: f32 = 1e-3;
    let x0 = ((bbox_norm[0] - pad_x).clamp(0.0, 1.0) * frame_width as f32 + EPS).floor() as u32;
    let y0 = ((bbox_norm[1] - pad_y).clamp(0.0, 1.0) * frame_height as f32 + EPS).floor() as u32;
    let x1 = ((bbox_norm[2] + pad_x).clamp(0.0, 1.0) * frame_width as f32 - EPS).ceil() as u32;
    let y1 = ((bbox_norm[3] + pad_y).clamp(0.0, 1.0) * frame_height as f32 - EPS).ceil() as u32;

    let x = x0.min(frame_width - 1);
    let y = y0.min(frame_height - 1);
    PixelRect {
        x,
        y,
        width: x1.saturating_sub(x).clamp(1, frame_width - x),
        height: y1.saturating_sub(y).clamp(1, frame_height - y),
    }
}

/// Mutable drawing surface over an interleaved RGB24 buffer. All draw calls clip to the surface.
pub struct Canvas<'a> {
    buf: &'a mut [u8],
    width: i32,
    height: i32,
}

impl<'a> Canvas<'a> {
    pub fn new(buf: &'a mut [u8], width: u32, height: u32) -> Result<Self> {
        let w_i32 = i32::try_from(width).context("canvas width exceeds i32::MAX")?;
        let h_i32 = i32::try_from(height).context("canvas height exceeds i32::MAX")?;
        let expected = (width as usize)
            .checked_mul(height as usize)
            .and_then(|px| px.checked_mul(3))
            .context("canvas dimensions overflow buffer size")?;
        ensure!(
            buf.len() == expected,
            "canvas buffer length {} does not match {}x{}x3",
            buf.len(),
            width,
            height
        );
        Ok(Self {
            buf,
            width: w_i32,
            height: h_i32,
        })
    }

    #[inline]
    fn put(&mut self, x: i32, y: i32, c: Color) {
        if x >= 0 && y >= 0 && x < self.width && y < self.height {
            let i = (y as usize * self.width as usize + x as usize) * 3;
            self.buf[i..i + 3].copy_from_slice(&c);
        }
    }

    #[inline]
    fn blend(&mut self, x: i32, y: i32, c: Color, alpha: f32) {
        if x >= 0 && y >= 0 && x < self.width && y < self.height {
            let i = (y as usize * self.width as usize + x as usize) * 3;
            for (dst, &src) in self.buf[i..i + 3].iter_mut().zip(&c) {
                let d = *dst as f32;
                *dst = (d + (src as f32 - d) * alpha).round() as u8;
            }
        }
    }

    /// Filled axis-aligned inclusive span `[x0..=x1] x [y0..=y1]` clipped to the canvas.
    fn fill_span_rect(&mut self, x0: i32, y0: i32, x1: i32, y1: i32, c: Color) {
        if self.width <= 0 || self.height <= 0 {
            return;
        }
        let xs = x0.max(0);
        let xe = x1.min(self.width - 1);
        let ys = y0.max(0);
        let ye = y1.min(self.height - 1);
        if xs > xe || ys > ye {
            return;
        }
        let w = self.width as usize;
        let start_col = xs as usize * 3;
        let end_col = (xe as usize + 1) * 3;
        for y in ys..=ye {
            let row_base = y as usize * w * 3;
            for px in self.buf[row_base + start_col..row_base + end_col].chunks_exact_mut(3) {
                px.copy_from_slice(&c);
            }
        }
    }

    /// Filled square brush centered on `(x, y)`; `thickness` is the full width in pixels.
    fn brush(&mut self, x: i32, y: i32, thickness: i32, c: Color) {
        let r0 = -(thickness - 1) / 2;
        let r1 = thickness / 2;
        self.fill_span_rect(
            x.saturating_add(r0),
            y.saturating_add(r0),
            x.saturating_add(r1),
            y.saturating_add(r1),
            c,
        );
    }

    /// Bresenham line clipped to the padded canvas bounds so extreme endpoints cannot overflow.
    pub fn line(&mut self, x0: i32, y0: i32, x1: i32, y1: i32, thickness: i32, c: Color) {
        if self.width <= 0 || self.height <= 0 {
            return;
        }
        let thickness = thickness.clamp(1, 256);
        let pad = thickness as f64;
        let Some((cx0, cy0, cx1, cy1)) = clip_segment(
            x0 as f64,
            y0 as f64,
            x1 as f64,
            y1 as f64,
            -pad,
            -pad,
            (self.width - 1) as f64 + pad,
            (self.height - 1) as f64 + pad,
        ) else {
            return;
        };

        let dx = (cx1 as i64 - cx0 as i64).abs();
        let dy = -(cy1 as i64 - cy0 as i64).abs();
        let (sx, sy) = (
            if cx0 < cx1 { 1 } else { -1 },
            if cy0 < cy1 { 1 } else { -1 },
        );
        let (mut x, mut y, mut err) = (cx0, cy0, dx + dy);
        loop {
            if thickness == 1 {
                self.put(x, y, c);
            } else {
                self.brush(x, y, thickness, c);
            }
            if x == cx1 && y == cy1 {
                break;
            }
            let e2 = 2 * err;
            if e2 >= dy {
                err += dy;
                x += sx;
            }
            if e2 <= dx {
                err += dx;
                y += sy;
            }
        }
    }

    pub fn rect(&mut self, x0: i32, y0: i32, x1: i32, y1: i32, thickness: i32, c: Color) {
        let thickness = thickness.clamp(1, 256);
        let (lx, rx) = (x0.min(x1), x0.max(x1));
        let (ty, by) = (y0.min(y1), y0.max(y1));
        let r0 = -(thickness - 1) / 2;
        let r1 = thickness / 2;

        self.fill_span_rect(
            lx.saturating_add(r0),
            ty.saturating_add(r0),
            rx.saturating_add(r1),
            ty.saturating_add(r1),
            c,
        );
        self.fill_span_rect(
            lx.saturating_add(r0),
            by.saturating_add(r0),
            rx.saturating_add(r1),
            by.saturating_add(r1),
            c,
        );
        let inner_top = ty.saturating_add(r1).saturating_add(1);
        let inner_bot = by.saturating_add(r0).saturating_sub(1);
        if inner_top <= inner_bot {
            self.fill_span_rect(
                lx.saturating_add(r0),
                inner_top,
                lx.saturating_add(r1),
                inner_bot,
                c,
            );
            self.fill_span_rect(
                rx.saturating_add(r0),
                inner_top,
                rx.saturating_add(r1),
                inner_bot,
                c,
            );
        }
    }

    /// Rectangle from a normalized `[x_min, y_min, x_max, y_max]` box.
    pub fn rect_norm(&mut self, bbox: [f32; 4], thickness: i32, c: Color) {
        let (w, h) = (self.width as f32, self.height as f32);
        self.rect(
            (bbox[0] * w).round() as i32,
            (bbox[1] * h).round() as i32,
            (bbox[2] * w).round() as i32,
            (bbox[3] * h).round() as i32,
            thickness,
            c,
        );
    }

    /// Closed polygon outline from normalized vertices.
    pub fn polygon_outline_norm(&mut self, vertices: &[(f32, f32)], thickness: i32, c: Color) {
        let n = vertices.len();
        if n < 2 {
            return;
        }
        let px: Vec<(i32, i32)> = vertices.iter().map(|&p| self.to_px(p)).collect();
        for i in 0..n {
            let (a, b) = (px[i], px[(i + 1) % n]);
            self.line(a.0, a.1, b.0, b.1, thickness, c);
        }
    }

    /// Translucent even-odd scanline polygon fill from normalized vertices.
    pub fn polygon_fill_norm(&mut self, vertices: &[(f32, f32)], c: Color, alpha: f32) {
        let n = vertices.len();
        if n < 3 {
            return;
        }
        let pts: Vec<(f32, f32)> = vertices
            .iter()
            .map(|&(x, y)| (x * self.width as f32, y * self.height as f32))
            .collect();
        let y_min = pts
            .iter()
            .map(|p| p.1)
            .fold(f32::MAX, f32::min)
            .floor()
            .max(0.0) as i32;
        let y_max = (pts
            .iter()
            .map(|p| p.1)
            .fold(f32::MIN, f32::max)
            .ceil() as i32)
            .min(self.height - 1);

        let mut xs: Vec<f32> = Vec::with_capacity(n);
        for y in y_min..=y_max {
            let yc = y as f32 + 0.5;
            xs.clear();
            for i in 0..n {
                let (a, b) = (pts[i], pts[(i + 1) % n]);
                if (a.1 <= yc && b.1 > yc) || (b.1 <= yc && a.1 > yc) {
                    xs.push(a.0 + (yc - a.1) * (b.0 - a.0) / (b.1 - a.1));
                }
            }
            xs.sort_by(|p, q| p.partial_cmp(q).unwrap_or(std::cmp::Ordering::Equal));
            for pair in xs.chunks_exact(2) {
                let x0 = pair[0].round().max(0.0) as i32;
                let x1 = (pair[1].round() as i32).min(self.width);
                for x in x0..x1 {
                    self.blend(x, y, c, alpha);
                }
            }
        }
    }

    /// Small filled square marker, e.g. the foot anchor of a detection.
    pub fn marker_norm(&mut self, p: (f32, f32), size: i32, c: Color) {
        let (x, y) = self.to_px(p);
        self.brush(x, y, size.clamp(1, 256), c);
    }

    fn to_px(&self, (x, y): (f32, f32)) -> (i32, i32) {
        (
            (x * self.width as f32).round() as i32,
            (y * self.height as f32).round() as i32,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn clip_segment(
    x0: f64,
    y0: f64,
    x1: f64,
    y1: f64,
    min_x: f64,
    min_y: f64,
    max_x: f64,
    max_y: f64,
) -> Option<(i32, i32, i32, i32)> {
    let dx = x1 - x0;
    let dy = y1 - y0;
    let mut t0 = 0.0_f64;
    let mut t1 = 1.0_f64;

    for (p, q) in [
        (-dx, x0 - min_x),
        (dx, max_x - x0),
        (-dy, y0 - min_y),
        (dy, max_y - y0),
    ] {
        if p == 0.0 {
            if q < 0.0 {
                return None;
            }
        } else {
            let r = q / p;
            if p < 0.0 {
                if r > t1 {
                    return None;
                }
                t0 = t0.max(r);
            } else {
                if r < t0 {
                    return None;
                }
                t1 = t1.min(r);
            }
        }
    }

    Some((
        (x0 + t0 * dx).round() as i32,
        (y0 + t0 * dy).round() as i32,
        (x0 + t1 * dx).round() as i32,
        (y0 + t1 * dy).round() as i32,
    ))
}

/// Encodes an interleaved RGB24 buffer as baseline JPEG.
pub fn encode_jpeg(rgb: &[u8], width: u32, height: u32, quality: u8) -> Result<Vec<u8>> {
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(3))
        .context("JPEG dimensions overflow buffer size")?;
    ensure!(
        rgb.len() == expected,
        "RGB buffer length {} does not match {}x{}x3",
        rgb.len(),
        width,
        height
    );
    let mut out = Vec::with_capacity(rgb.len() / 8);
    JpegEncoder::new_with_quality(&mut out, quality.clamp(1, 100))
        .encode(rgb, width, height, ExtendedColorType::Rgb8)
        .context("JPEG encoding failed")?;
    Ok(out)
}

/// Decodes a JPEG/PNG byte slice into `(width, height, rgb)`.
pub fn decode_image(bytes: &[u8]) -> Result<(u32, u32, Vec<u8>)> {
    let img = image::load_from_memory(bytes)
        .context("unsupported or corrupt image")?
        .to_rgb8();
    let (w, h) = img.dimensions();
    Ok((w, h, img.into_raw()))
}

/// Copies `rect` out of `frame` into a tightly packed RGB buffer. `rect` must lie inside the frame.
pub fn crop_rgb(frame: &FrameView<'_>, rect: PixelRect) -> Result<Vec<u8>> {
    frame.validate()?;
    let x_end = rect
        .x
        .checked_add(rect.width)
        .context("ROI x + width overflows u32")?;
    let y_end = rect
        .y
        .checked_add(rect.height)
        .context("ROI y + height overflows u32")?;
    ensure!(
        rect.width > 0 && rect.height > 0 && x_end <= frame.width && y_end <= frame.height,
        "ROI {rect:?} outside {}x{} frame",
        frame.width,
        frame.height
    );
    let (fw, rw) = (frame.width as usize, rect.width as usize);
    let mut out = Vec::with_capacity(rw * rect.height as usize * 3);
    for row in 0..rect.height as usize {
        let start = ((rect.y as usize + row) * fw + rect.x as usize) * 3;
        out.extend_from_slice(&frame.rgb_bytes[start..start + rw * 3]);
    }
    Ok(out)
}

/// Crops a padded detection ROI from `frame` and encodes it directly as JPEG.
pub fn crop_roi_jpeg(
    frame: &FrameView<'_>,
    bbox_norm: [f32; 4],
    margin_ratio: f32,
    quality: u8,
) -> Result<Vec<u8>> {
    frame.validate()?;
    let rect = compute_padded_roi_px(bbox_norm, frame.width, frame.height, margin_ratio);
    let rgb = crop_rgb(frame, rect)?;
    encode_jpeg(&rgb, rect.width, rect.height, quality)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn px(buf: &[u8], w: usize, x: usize, y: usize) -> [u8; 3] {
        let i = (y * w + x) * 3;
        [buf[i], buf[i + 1], buf[i + 2]]
    }

    #[test]
    fn roi_never_exceeds_frame_and_is_never_empty() {
        let r = compute_padded_roi_px([0.95, 0.95, 1.0, 1.0], 640, 480, 0.5);
        assert!(r.x + r.width <= 640 && r.y + r.height <= 480);
        assert!(r.width >= 1 && r.height >= 1);

        let r = compute_padded_roi_px([0.9, 0.9, 0.1, 0.1], 640, 480, 0.0);
        assert!(r.x + r.width <= 640 && r.y + r.height <= 480);
        assert!(r.width >= 1 && r.height >= 1);

        assert_eq!(
            compute_padded_roi_px([0.1, 0.1, 0.2, 0.2], 0, 0, 0.1),
            PixelRect {
                x: 0,
                y: 0,
                width: 0,
                height: 0
            }
        );
    }

    #[test]
    fn roi_applies_margin_symmetrically() {
        let r = compute_padded_roi_px([0.4, 0.4, 0.6, 0.6], 1000, 1000, 0.5);
        assert_eq!((r.x, r.y, r.width, r.height), (300, 300, 400, 400));
    }

    #[test]
    fn drawing_clips_extreme_endpoints_without_panicking() {
        let mut buf = vec![0u8; 10 * 10 * 3];
        let mut c = Canvas::new(&mut buf, 10, 10).unwrap();
        c.line(-50, -50, 80, 80, 3, RED);
        c.line(i32::MIN, 5, i32::MAX, 5, 1, CYAN);
        c.line(-500, -500, -100, -100, 1, YELLOW);
        c.rect(-5, -5, 20, 20, 2, GREEN);
        c.polygon_fill_norm(
            &[(-1.0, -1.0), (2.0, -1.0), (2.0, 2.0), (-1.0, 2.0)],
            RED,
            0.5,
        );
    }

    #[test]
    fn rect_outline_hits_corners_and_leaves_interior() {
        let mut buf = vec![0u8; 20 * 20 * 3];
        Canvas::new(&mut buf, 20, 20)
            .unwrap()
            .rect(2, 2, 10, 10, 1, GREEN);
        assert_eq!(px(&buf, 20, 2, 2), GREEN);
        assert_eq!(px(&buf, 20, 10, 10), GREEN);
        assert_eq!(px(&buf, 20, 6, 6), [0, 0, 0]);
    }

    #[test]
    fn polygon_fill_blends_inside_only() {
        let mut buf = vec![100u8; 20 * 20 * 3];
        Canvas::new(&mut buf, 20, 20).unwrap().polygon_fill_norm(
            &[(0.25, 0.25), (0.75, 0.25), (0.75, 0.75), (0.25, 0.75)],
            [200, 100, 100],
            0.5,
        );
        assert_eq!(px(&buf, 20, 10, 10), [150, 100, 100]);
        assert_eq!(px(&buf, 20, 1, 1), [100, 100, 100]);
    }

    #[test]
    fn jpeg_round_trips_dimensions_and_crop_roi_jpeg() {
        let rgb = vec![128u8; 32 * 16 * 3];
        let jpg = encode_jpeg(&rgb, 32, 16, 80).unwrap();
        assert_eq!(&jpg[..2], &[0xFF, 0xD8]);
        let (w, h, raw) = decode_image(&jpg).unwrap();
        assert_eq!((w, h, raw.len()), (32, 16, 32 * 16 * 3));
        assert!(encode_jpeg(&rgb[..10], 32, 16, 80).is_err());

        let view = FrameView::new(32, 16, &rgb).unwrap();
        let roi_jpg = crop_roi_jpeg(&view, [0.25, 0.25, 0.75, 0.75], 0.0, 80).unwrap();
        assert_eq!(&roi_jpg[..2], &[0xFF, 0xD8]);
    }

    #[test]
    fn crop_copies_exact_window_and_rejects_overflow() {
        let rgb: Vec<u8> = (0..2)
            .flat_map(|_| (0..4u8).flat_map(|x| [x, x, x]))
            .collect();
        let view = FrameView::new(4, 2, &rgb).unwrap();
        let out = crop_rgb(
            &view,
            PixelRect {
                x: 1,
                y: 0,
                width: 2,
                height: 2,
            },
        )
        .unwrap();
        assert_eq!(out, vec![1, 1, 1, 2, 2, 2, 1, 1, 1, 2, 2, 2]);
        assert!(crop_rgb(
            &view,
            PixelRect {
                x: 3,
                y: 0,
                width: 2,
                height: 1
            }
        )
        .is_err());
        assert!(crop_rgb(
            &view,
            PixelRect {
                x: u32::MAX,
                y: 0,
                width: 2,
                height: 1
            }
        )
        .is_err());
    }
}
