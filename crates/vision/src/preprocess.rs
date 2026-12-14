//! Letterbox preprocessing: aspect-preserving bilinear resize + gray padding, written directly
//! into a planar CHW `f32` tensor in `[0, 1]`. Allocation-free when the caller reuses
//! [`LetterboxScratch`].

use anyhow::{ensure, Context, Result};

/// Ultralytics letterbox padding value (114 / 255).
const PAD_VALUE: f32 = 114.0 / 255.0;

/// Geometry of a letterbox transform, used to map model-space boxes back to the source frame.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Letterbox {
    pub src_width: u32,
    pub src_height: u32,
    pub dst_width: u32,
    pub dst_height: u32,
    /// Uniform scale applied to the source (`min(dst_w/src_w, dst_h/src_h)`).
    pub scale: f32,
    /// Left/top integer padding in destination pixels.
    pub pad_x: u32,
    pub pad_y: u32,
    /// Size of the resized (unpadded) image inside the destination, in pixels.
    pub new_width: u32,
    pub new_height: u32,
}

impl Letterbox {
    pub fn new(src_width: u32, src_height: u32, dst_width: u32, dst_height: u32) -> Result<Self> {
        ensure!(
            src_width > 0 && src_height > 0,
            "source frame must be non-empty"
        );
        ensure!(
            dst_width > 0 && dst_height > 0,
            "model input must be non-empty"
        );

        let scale =
            (dst_width as f32 / src_width as f32).min(dst_height as f32 / src_height as f32);
        let new_width = ((src_width as f32 * scale).round() as u32).clamp(1, dst_width);
        let new_height = ((src_height as f32 * scale).round() as u32).clamp(1, dst_height);
        let pad_x = (dst_width - new_width) / 2;
        let pad_y = (dst_height - new_height) / 2;

        Ok(Self {
            src_width,
            src_height,
            dst_width,
            dst_height,
            scale,
            pad_x,
            pad_y,
            new_width,
            new_height,
        })
    }

    /// Number of `f32` elements in the planar `[3, dst_h, dst_w]` tensor.
    pub fn tensor_len(&self) -> usize {
        3 * self.dst_width as usize * self.dst_height as usize
    }

    /// Maps a model-space point (letterboxed pixels) to normalized source coordinates `[0, 1]`.
    pub fn to_normalized(&self, x: f32, y: f32) -> (f32, f32) {
        let sx = (x - self.pad_x as f32) / self.new_width as f32;
        let sy = (y - self.pad_y as f32) / self.new_height as f32;
        (sx.clamp(0.0, 1.0), sy.clamp(0.0, 1.0))
    }
}

/// Reusable scratch buffers keeping [`letterbox_rgb_to_chw`] allocation-free on steady-state frames.
#[derive(Debug, Default)]
pub struct LetterboxScratch {
    pub input: Vec<f32>,
    x_map: Vec<(usize, usize, f32)>,
}

/// Resizes an interleaved RGB24 frame into `scratch.input` as planar CHW `f32` with letterbox
/// padding. Uses a 1:1 deinterleaving fast path when `src == new` (e.g., 640x480 -> 640x640)
/// and writes padding only to the border strips.
pub fn letterbox_rgb_to_chw(
    rgb: &[u8],
    lb: &Letterbox,
    scratch: &mut LetterboxScratch,
) -> Result<()> {
    let (sw, sh) = (lb.src_width as usize, lb.src_height as usize);
    let expected = sw
        .checked_mul(sh)
        .and_then(|px| px.checked_mul(3))
        .context("source frame dimensions overflow buffer size")?;
    ensure!(
        rgb.len() == expected,
        "RGB buffer length {} does not match {}x{}x3",
        rgb.len(),
        sw,
        sh
    );

    let (dw, dh) = (lb.dst_width as usize, lb.dst_height as usize);
    let plane = dw
        .checked_mul(dh)
        .context("destination tensor dimensions overflow")?;
    let total = plane
        .checked_mul(3)
        .context("destination tensor length overflows")?;
    if scratch.input.len() != total {
        scratch.input.resize(total, PAD_VALUE);
    }

    let (r_plane, rest) = scratch.input.split_at_mut(plane);
    let (g_plane, b_plane) = rest.split_at_mut(plane);

    let (nw, nh) = (lb.new_width as usize, lb.new_height as usize);
    let off_x = lb.pad_x as usize;
    let off_y = lb.pad_y as usize;
    let inv = 1.0_f32 / 255.0_f32;

    if sw == nw && sh == nh {
        for y in 0..sh {
            let src_row = &rgb[y * sw * 3..(y + 1) * sw * 3];
            let dst_off = (off_y + y) * dw + off_x;
            let r_dst = &mut r_plane[dst_off..dst_off + sw];
            let g_dst = &mut g_plane[dst_off..dst_off + sw];
            let b_dst = &mut b_plane[dst_off..dst_off + sw];
            for (x, px) in src_row.chunks_exact(3).enumerate() {
                r_dst[x] = px[0] as f32 * inv;
                g_dst[x] = px[1] as f32 * inv;
                b_dst[x] = px[2] as f32 * inv;
            }
        }
    } else {
        scratch.x_map.clear();
        scratch
            .x_map
            .extend((0..nw).map(|x| axis_taps(x, nw, sw)));

        for y in 0..nh {
            let (y0, y1, fy) = axis_taps(y, nh, sh);
            let row0 = &rgb[y0 * sw * 3..(y0 + 1) * sw * 3];
            let row1 = &rgb[y1 * sw * 3..(y1 + 1) * sw * 3];
            let dst_off = (off_y + y) * dw + off_x;
            let r_dst = &mut r_plane[dst_off..dst_off + nw];
            let g_dst = &mut g_plane[dst_off..dst_off + nw];
            let b_dst = &mut b_plane[dst_off..dst_off + nw];
            let wy0 = 1.0 - fy;

            for (x, &(x0, x1, fx)) in scratch.x_map.iter().enumerate() {
                let wx0 = 1.0 - fx;
                let i00 = x0 * 3;
                let i01 = x1 * 3;

                let r_top = row0[i00] as f32 * wx0 + row0[i01] as f32 * fx;
                let r_bot = row1[i00] as f32 * wx0 + row1[i01] as f32 * fx;
                r_dst[x] = (r_top * wy0 + r_bot * fy) * inv;

                let g_top = row0[i00 + 1] as f32 * wx0 + row0[i01 + 1] as f32 * fx;
                let g_bot = row1[i00 + 1] as f32 * wx0 + row1[i01 + 1] as f32 * fx;
                g_dst[x] = (g_top * wy0 + g_bot * fy) * inv;

                let b_top = row0[i00 + 2] as f32 * wx0 + row0[i01 + 2] as f32 * fx;
                let b_bot = row1[i00 + 2] as f32 * wx0 + row1[i01 + 2] as f32 * fx;
                b_dst[x] = (b_top * wy0 + b_bot * fy) * inv;
            }
        }
    }

    fill_letterbox_borders(r_plane, dw, dh, off_x, off_y, nw, nh);
    fill_letterbox_borders(g_plane, dw, dh, off_x, off_y, nw, nh);
    fill_letterbox_borders(b_plane, dw, dh, off_x, off_y, nw, nh);
    Ok(())
}

#[inline]
fn fill_letterbox_borders(
    plane: &mut [f32],
    dw: usize,
    dh: usize,
    off_x: usize,
    off_y: usize,
    nw: usize,
    nh: usize,
) {
    if off_y > 0 {
        plane[..off_y * dw].fill(PAD_VALUE);
    }
    let bottom_start = off_y + nh;
    if bottom_start < dh {
        plane[bottom_start * dw..dh * dw].fill(PAD_VALUE);
    }
    if off_x > 0 || off_x + nw < dw {
        for y in off_y..bottom_start {
            let row_base = y * dw;
            if off_x > 0 {
                plane[row_base..row_base + off_x].fill(PAD_VALUE);
            }
            if off_x + nw < dw {
                plane[row_base + off_x + nw..row_base + dw].fill(PAD_VALUE);
            }
        }
    }
}

/// Bilinear taps for destination index `d` along an axis resized from `src_len` to `dst_len`.
#[inline]
fn axis_taps(d: usize, dst_len: usize, src_len: usize) -> (usize, usize, f32) {
    let ratio = src_len as f32 / dst_len as f32;
    let s = ((d as f32 + 0.5) * ratio - 0.5).clamp(0.0, (src_len - 1) as f32);
    let i0 = s.floor() as usize;
    let i1 = (i0 + 1).min(src_len - 1);
    (i0, i1, s - i0 as f32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn landscape_frame_is_padded_top_and_bottom() {
        let lb = Letterbox::new(640, 480, 640, 640).unwrap();
        assert_eq!((lb.new_width, lb.new_height), (640, 480));
        assert_eq!(lb.pad_x, 0);
        assert_eq!(lb.pad_y, 80);
        assert!((lb.scale - 1.0).abs() < 1e-6);
    }

    #[test]
    fn portrait_frame_is_padded_left_and_right() {
        let lb = Letterbox::new(480, 640, 640, 640).unwrap();
        assert_eq!((lb.new_width, lb.new_height), (480, 640));
        assert_eq!(lb.pad_x, 80);
        assert_eq!(lb.pad_y, 0);
    }

    #[test]
    fn rejects_empty_dimensions() {
        assert!(Letterbox::new(0, 480, 640, 640).is_err());
        assert!(Letterbox::new(640, 480, 0, 640).is_err());
    }

    #[test]
    fn model_space_points_round_trip_to_normalized_source() {
        let lb = Letterbox::new(1280, 720, 640, 640).unwrap();
        // Center of the model input maps to the center of the source frame.
        let (cx, cy) = lb.to_normalized(320.0, 320.0);
        assert!((cx - 0.5).abs() < 1e-5 && (cy - 0.5).abs() < 1e-5);
        // Points inside the padding clamp to the frame edge instead of going negative.
        let (_, top) = lb.to_normalized(320.0, 0.0);
        assert_eq!(top, 0.0);
    }

    #[test]
    fn uniform_color_survives_resize_and_padding_is_gray() {
        let (w, h) = (64usize, 32usize);
        let rgb = vec![200u8; w * h * 3];
        let lb = Letterbox::new(w as u32, h as u32, 32, 32).unwrap();
        let mut scratch = LetterboxScratch::default();
        letterbox_rgb_to_chw(&rgb, &lb, &mut scratch).unwrap();
        assert_eq!(scratch.input.len(), 3 * 32 * 32);

        let plane = 32 * 32;
        let mid = (32 / 2) * 32 + 16; // inside the resized image
        for c in 0..3 {
            assert!((scratch.input[c * plane + mid] - 200.0 / 255.0).abs() < 1e-5);
            assert!((scratch.input[c * plane] - 114.0 / 255.0).abs() < 1e-6); // top-left is padding
        }
    }

    #[test]
    fn fast_path_1_to_1_deinterleaves_and_pads_borders() {
        let (w, h) = (4usize, 2usize);
        let mut rgb = Vec::with_capacity(w * h * 3);
        for _ in 0..(w * h) {
            rgb.extend_from_slice(&[255, 128, 0]);
        }
        let lb = Letterbox::new(4, 2, 4, 4).unwrap();
        assert_eq!((lb.pad_x, lb.pad_y, lb.new_width, lb.new_height), (0, 1, 4, 2));

        // Pre-seed stale data to confirm border strips are overwritten.
        let mut scratch = LetterboxScratch {
            input: vec![99.0; 3 * 4 * 4],
            ..Default::default()
        };
        letterbox_rgb_to_chw(&rgb, &lb, &mut scratch).unwrap();

        let plane = 16;
        // Row 0 and Row 3 are padding.
        for c in 0..3 {
            assert!((scratch.input[c * plane] - PAD_VALUE).abs() < 1e-6);
            assert!((scratch.input[c * plane + 3 * 4] - PAD_VALUE).abs() < 1e-6);
        }
        // Row 1 pixel 0 has [1.0, 128/255, 0.0].
        assert!((scratch.input[4] - 1.0).abs() < 1e-6);
        assert!((scratch.input[plane + 4] - 128.0 / 255.0).abs() < 1e-6);
        assert!((scratch.input[2 * plane + 4] - 0.0).abs() < 1e-6);
    }

    #[test]
    fn channel_planes_are_separated() {
        // 1x1 source, distinct channels, no resize.
        let lb = Letterbox::new(1, 1, 1, 1).unwrap();
        let mut scratch = LetterboxScratch::default();
        letterbox_rgb_to_chw(&[255, 0, 51], &lb, &mut scratch).unwrap();
        let expected = [1.0f32, 0.0, 0.2];
        assert_eq!(scratch.input.len(), 3);
        for (got, want) in scratch.input.iter().zip(expected) {
            assert!((got - want).abs() < 1e-6, "got {got}, want {want}");
        }
    }

    #[test]
    fn rejects_mismatched_buffer_length() {
        let lb = Letterbox::new(4, 4, 8, 8).unwrap();
        let mut scratch = LetterboxScratch::default();
        assert!(letterbox_rgb_to_chw(&[0u8; 10], &lb, &mut scratch).is_err());
    }
}
