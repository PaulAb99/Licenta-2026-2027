//! ONNX Runtime backend for Ultralytics YOLOv8 (`images` -> `output0 [1, 84, N]`).

use std::path::Path;
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::Instant;

use anyhow::{anyhow, ensure, Context, Result};
use licenta_core_types::Detection;
use ort::environment::Environment;
use ort::session::builder::GraphOptimizationLevel;
use ort::session::Session;
use ort::value::TensorRef;

use crate::detector::{Detector, FrameView, StageTimings};
use crate::preprocess::{letterbox_rgb_to_chw, Letterbox, LetterboxScratch};
use crate::yolo::{decode_yolov8, DecodeParams};

/// ONNX Runtime permits exactly one environment per process; serialize initialization so
/// concurrent callers cannot race `ort::init()`.
fn ort_environment() -> Result<&'static Environment> {
    static ENV: OnceLock<Environment> = OnceLock::new();
    static INIT_LOCK: Mutex<()> = Mutex::new(());

    if let Some(env) = ENV.get() {
        return Ok(env);
    }
    let _guard = INIT_LOCK
        .lock()
        .map_err(|_| anyhow!("ONNX Runtime environment init lock poisoned"))?;
    if let Some(env) = ENV.get() {
        return Ok(env);
    }
    let env = ort::init()
        .with_name("licenta-vision")
        .with_telemetry(false)
        .build()
        .map_err(|e| anyhow!("failed to initialize ONNX Runtime environment: {e}"))?;
    let _ = ENV.set(env);
    ENV.get()
        .ok_or_else(|| anyhow!("ONNX Runtime environment unavailable"))
}

/// Mutable state guarded by one lock: `Session::run` needs `&mut`, and reusing `LetterboxScratch`
/// keeps the hot path allocation-free.
struct Inner {
    session: Session,
    scratch: LetterboxScratch,
}

/// Options for opening a detector.
#[derive(Debug, Clone, Default)]
pub struct OnnxOptions {
    /// Requested input `(width, height)`. `None` uses the model's static size (640x640 if dynamic).
    pub input_size: Option<(u32, u32)>,
    pub decode: DecodeParams,
    /// Intra-op thread count; `0` lets ONNX Runtime choose.
    pub intra_threads: usize,
}

pub struct OnnxYoloDetector {
    inner: Mutex<Inner>,
    name: String,
    input_w: u32,
    input_h: u32,
    params: DecodeParams,
}

impl OnnxYoloDetector {
    pub fn open(model_path: impl AsRef<Path>, opts: &OnnxOptions) -> Result<Self> {
        let path = model_path.as_ref();
        ensure!(
            path.is_file(),
            "model file not found: {} (run tools/fetch_model.ps1)",
            path.display()
        );

        let mut builder = Session::builder(ort_environment()?)
            .map_err(|e| anyhow!("session builder: {e}"))?
            .with_optimization_level(GraphOptimizationLevel::Level3)
            .map_err(|e| anyhow!("optimization level: {e}"))?;
        if opts.intra_threads > 0 {
            builder = builder
                .with_intra_threads(opts.intra_threads)
                .map_err(|e| anyhow!("intra threads: {e}"))?;
        }
        let session = builder
            .commit_from_file(path)
            .map_err(|e| anyhow!("failed to load {}: {e}", path.display()))?;

        let (model_w, model_h) = static_input_size(&session)?;
        let (input_w, input_h) = match opts.input_size {
            Some((w, h)) => {
                if let Some(mw) = model_w {
                    ensure!(
                        w == mw,
                        "model {} has fixed input width {mw}; requested {w}",
                        path.display()
                    );
                }
                if let Some(mh) = model_h {
                    ensure!(
                        h == mh,
                        "model {} has fixed input height {mh}; requested {h}",
                        path.display()
                    );
                }
                (w, h)
            }
            None => (model_w.unwrap_or(640), model_h.unwrap_or(640)),
        };
        ensure!(
            input_w > 0 && input_h > 0 && input_w % 32 == 0 && input_h % 32 == 0,
            "input size must be positive and a multiple of 32, got {input_w}x{input_h}"
        );

        let name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("yolov8")
            .to_string();

        Ok(Self {
            inner: Mutex::new(Inner {
                session,
                scratch: LetterboxScratch::default(),
            }),
            name,
            input_w,
            input_h,
            params: opts.decode,
        })
    }
}

/// Reads fixed `(W, H)` from the model's first input (`[1, 3, H, W]`); `None` for dynamic axes.
fn static_input_size(session: &Session) -> Result<(Option<u32>, Option<u32>)> {
    let input = session.inputs().first().context("model has no inputs")?;
    let shape = input
        .dtype()
        .tensor_shape()
        .context("first model input is not a tensor")?;
    ensure!(shape.len() == 4, "expected NCHW input, got {}-D", shape.len());
    ensure!(
        shape[0] == 1 || shape[0] == -1,
        "expected batch dimension 1 or dynamic (-1), got {}",
        shape[0]
    );
    ensure!(
        shape[1] == 3,
        "expected 3 input channels (RGB), got {}",
        shape[1]
    );
    let dim = |i: usize| (shape[i] > 0).then(|| shape[i] as u32);
    Ok((dim(3), dim(2)))
}

impl Detector for OnnxYoloDetector {
    fn model_name(&self) -> &str {
        &self.name
    }

    fn input_size(&self) -> (u32, u32) {
        (self.input_w, self.input_h)
    }

    fn detect(&self, frame: &FrameView<'_>) -> Result<Vec<Detection>> {
        self.detect_timed(frame).map(|(d, _)| d)
    }

    fn detect_timed(&self, frame: &FrameView<'_>) -> Result<(Vec<Detection>, StageTimings)> {
        frame.validate()?;
        let lb = Letterbox::new(frame.width, frame.height, self.input_w, self.input_h)?;

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| anyhow!("detector lock poisoned by a previous panic"))?;
        let Inner { session, scratch } = &mut *guard;

        let t0 = Instant::now();
        letterbox_rgb_to_chw(frame.rgb_bytes, &lb, scratch)?;
        let preprocess = t0.elapsed();

        let t1 = Instant::now();
        let tensor = TensorRef::from_array_view((
            [1usize, 3, self.input_h as usize, self.input_w as usize],
            scratch.input.as_slice(),
        ))
        .map_err(|e| anyhow!("input tensor: {e}"))?;
        let outputs = session
            .run(ort::inputs![tensor])
            .map_err(|e| anyhow!("inference failed: {e}"))?;
        let inference = t1.elapsed();

        let t2 = Instant::now();
        let first_output = outputs
            .values()
            .next()
            .context("model produced no outputs")?;
        let (shape, data) = first_output
            .try_extract_tensor::<f32>()
            .map_err(|e| anyhow!("output extraction: {e}"))?;
        ensure!(
            shape.len() == 3 && shape[0] == 1 && shape[1] == 84 && shape[2] > 0,
            "unexpected output shape {:?}, expected [1, 84, N]",
            &shape[..]
        );
        let detections = decode_yolov8(data, shape[2] as usize, &lb, self.params)?;
        let postprocess = t2.elapsed();

        Ok((
            detections,
            StageTimings {
                preprocess,
                inference,
                postprocess,
            },
        ))
    }
}

/// Bounded pool of independent `OnnxYoloDetector` sessions so concurrent Cloud spillover
/// requests execute in parallel across sessions rather than serializing behind one mutex.
pub struct OnnxYoloPool {
    idle: Mutex<Vec<OnnxYoloDetector>>,
    avail: Condvar,
    name: String,
    input_size: (u32, u32),
}

impl OnnxYoloPool {
    pub fn open(model_path: impl AsRef<Path>, opts: &OnnxOptions, sessions: usize) -> Result<Self> {
        let count = sessions.max(1);
        let mut effective_opts = opts.clone();
        if effective_opts.intra_threads == 0 && count > 1 {
            let cpus = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4);
            effective_opts.intra_threads = (cpus / count).max(1);
        }

        let mut pool = Vec::with_capacity(count);
        for _ in 0..count {
            pool.push(OnnxYoloDetector::open(&model_path, &effective_opts)?);
        }
        let name = pool[0].model_name().to_owned();
        let input_size = pool[0].input_size();

        Ok(Self {
            idle: Mutex::new(pool),
            avail: Condvar::new(),
            name,
            input_size,
        })
    }

    pub fn sessions(&self) -> usize {
        self.idle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .capacity()
    }
}

struct PooledGuard<'a> {
    pool: &'a OnnxYoloPool,
    det: Option<OnnxYoloDetector>,
}

impl Drop for PooledGuard<'_> {
    fn drop(&mut self) {
        if let Some(det) = self.det.take() {
            let mut guard = self.pool.idle.lock().unwrap_or_else(|e| e.into_inner());
            guard.push(det);
            self.pool.avail.notify_one();
        }
    }
}

impl Detector for OnnxYoloPool {
    fn model_name(&self) -> &str {
        &self.name
    }

    fn input_size(&self) -> (u32, u32) {
        self.input_size
    }

    fn detect(&self, frame: &FrameView<'_>) -> Result<Vec<Detection>> {
        self.detect_timed(frame).map(|(d, _)| d)
    }

    fn detect_timed(&self, frame: &FrameView<'_>) -> Result<(Vec<Detection>, StageTimings)> {
        let det = {
            let mut guard = self
                .idle
                .lock()
                .map_err(|_| anyhow!("detector pool lock poisoned"))?;
            loop {
                if let Some(d) = guard.pop() {
                    break d;
                }
                guard = self
                    .avail
                    .wait(guard)
                    .map_err(|_| anyhow!("detector pool condvar wait failed"))?;
            }
        };
        let lease = PooledGuard {
            pool: self,
            det: Some(det),
        };
        lease
            .det
            .as_ref()
            .expect("pooled detector present")
            .detect_timed(frame)
    }
}
