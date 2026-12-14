use serde::{Deserialize, Serialize};

use crate::event::Detection;

pub const MAX_POLYGON_VERTICES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Point2D {
    pub x: f32,
    pub y: f32,
}

/// Named spatial polygon in normalized `[0.0, 1.0]` camera coordinates.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolygonZone {
    pub zone_id: String,
    pub camera_id: String,
    pub vertices: Vec<Point2D>,
    #[serde(default)]
    pub paired_sensor_id: Option<String>,
}

impl PolygonZone {
    /// Validates polygon metadata, bounds (`[0.0, 1.0]`), vertex count cap, and non-zero area.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.zone_id.trim().is_empty() || self.camera_id.trim().is_empty() {
            return Err("zone_id and camera_id must not be empty");
        }
        if !(3..=MAX_POLYGON_VERTICES).contains(&self.vertices.len()) {
            return Err("polygon must contain between 3 and 64 vertices");
        }
        for v in &self.vertices {
            if !v.x.is_finite()
                || !v.y.is_finite()
                || !(0.0..=1.0).contains(&v.x)
                || !(0.0..=1.0).contains(&v.y)
            {
                return Err("vertex coordinates must be finite numbers within [0.0, 1.0]");
            }
        }
        let n = self.vertices.len();
        let mut area2 = 0.0_f64;
        for i in 0..n {
            let a = self.vertices[i];
            let b = self.vertices[(i + 1) % n];
            area2 += (a.x as f64) * (b.y as f64) - (b.x as f64) * (a.y as f64);
        }
        if (0.5 * area2).abs() <= 1e-6 {
            return Err("polygon area must be non-zero (collinear or degenerate vertices)");
        }
        Ok(())
    }

    /// Ray-casting point-in-polygon check (`O(V)` where `V` is typically 4..8 vertices).
    pub fn contains_point(&self, px: f32, py: f32) -> bool {
        if !px.is_finite() || !py.is_finite() {
            return false;
        }
        let n = self.vertices.len();
        if n < 3 {
            return false;
        }
        let mut inside = false;
        let mut j = n - 1;
        for i in 0..n {
            let vi = self.vertices[i];
            let vj = self.vertices[j];
            let intersects = ((vi.y > py) != (vj.y > py))
                && (px < (vj.x - vi.x) * (py - vi.y) / (vj.y - vi.y) + vi.x);
            if intersects {
                inside = !inside;
            }
            j = i;
        }
        inside
    }

    /// Checks whether a detected bounding box's bottom-center foot anchor lies inside the zone,
    /// falling back to a 10% inset anchor when the detection is clipped at the bottom frame edge.
    pub fn contains_detection_foot(&self, det: &Detection) -> bool {
        let (fx, fy) = det.foot_anchor();
        if self.contains_point(fx, fy) {
            return true;
        }
        if det.bbox_norm[3] >= 0.99 {
            let (ix, iy) = det.bottom_inset_anchor();
            return self.contains_point(ix, iy);
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_polygon_bounds_and_area() {
        let ok = PolygonZone {
            zone_id: "left_door".into(),
            camera_id: "cam_door_01".into(),
            vertices: vec![
                Point2D { x: 0.2, y: 0.2 },
                Point2D { x: 0.8, y: 0.2 },
                Point2D { x: 0.8, y: 0.95 },
                Point2D { x: 0.2, y: 0.95 },
            ],
            paired_sensor_id: None,
        };
        assert!(ok.validate().is_ok());
        assert!(!ok.contains_point(f32::NAN, 0.5));

        let collinear = PolygonZone {
            vertices: vec![
                Point2D { x: 0.1, y: 0.1 },
                Point2D { x: 0.5, y: 0.5 },
                Point2D { x: 0.9, y: 0.9 },
            ],
            ..ok.clone()
        };
        assert!(collinear.validate().is_err());

        // Bottom-clipped person detection still hits zone ending at y=0.95.
        let clipped = Detection::new("person", 0.9, [0.4, 0.2, 0.6, 1.0]);
        assert!(ok.contains_detection_foot(&clipped));
    }
}
