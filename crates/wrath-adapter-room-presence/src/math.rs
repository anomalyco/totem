//! Deterministic ranging, smoothing and geometry for room-level BLE positioning.
//!
//! Everything in this module is a function from values to values: no device is read, no
//! network is touched, no wall time is consulted and no shared state exists. The same
//! measurement sequence therefore produces the same distances, the same smoothed value and the
//! same estimated position on every run and on every host.
//!
//! # Ranging model
//!
//! The log-distance path-loss model turns a received signal strength into an estimated
//! distance:
//!
//! ```text
//! d = 10 ^ ((tx_power - rssi) / (10 * n))
//! ```
//!
//! `tx_power` is the reference strength in dBm at one metre, `n` is the path-loss exponent
//! (about 2 in free space and higher indoors) and a per-scanner calibration offset corrects a
//! scanner whose antenna or enclosure biases its readings. The result is clamped to a
//! configured maximum and refused when it is not finite, so one corrupt reading can never move
//! a device to an absurd distance.
//!
//! # Smoothing
//!
//! Two deterministic smoothers are offered. Exponentially weighted moving average (EWMA) is a
//! one-line recursive filter. The scalar Kalman filter tracks both a value and its variance, so
//! its gain falls as readings accumulate and rises again when a reading disagrees strongly.
//! Both start from the first reading rather than from a fabricated zero, and both clamp their
//! output to the legal RSSI range.
//!
//! # Position
//!
//! [`multilaterate`] solves the linearised least-squares multilateration problem for three or
//! more scanners with known positions and estimated distances. It is deliberately optional:
//! room assignment works from distances alone, and the position is extra detail for a host that
//! wants an indoor map. A degenerate anchor layout returns `None` instead of an arbitrary point.
//!
//! # Sources
//!
//! The path-loss model and the linearised multilateration equations are standard textbook
//! formulas, restated here in original code. Nothing in this module is copied from another
//! project. See the crate documentation for the public references consulted.

/// A point in metres on a local indoor plane.
///
/// The origin is chosen by the deployment; the plane is never interpreted as latitude or
/// longitude, so no coordinate in this module is a geographic location.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Point {
    /// Offset along the deployment's x axis, in metres.
    pub x_m: f64,
    /// Offset along the deployment's y axis, in metres.
    pub y_m: f64,
}

impl Point {
    /// Builds a point from its two metre offsets.
    pub fn new(x_m: f64, y_m: f64) -> Self {
        Self { x_m, y_m }
    }

    /// Returns `true` when both offsets are finite.
    pub fn is_finite(&self) -> bool {
        self.x_m.is_finite() && self.y_m.is_finite()
    }
}

/// The smoothing strategy applied to one scanner's RSSI stream.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RssiSmoothing {
    /// Exponentially weighted moving average with a weight in `(0, 1]`.
    Ewma {
        /// Weight of the newest measurement.
        alpha: f64,
    },
    /// Scalar Kalman filter over RSSI.
    Kalman {
        /// Process noise added to the variance on every step.
        process_noise: f64,
        /// Measurement noise of one RSSI sample.
        measurement_noise: f64,
        /// Variance assigned before the first measurement.
        initial_variance: f64,
    },
}

impl Default for RssiSmoothing {
    fn default() -> Self {
        Self::Kalman {
            process_noise: 0.25,
            measurement_noise: 6.0,
            initial_variance: 16.0,
        }
    }
}

/// One scanner's recursive RSSI filter.
///
/// A filter is created the first time a scanner hears a device and then fed that device's
/// readings from that scanner in order. It is value state: cloning it clones its estimate, and
/// replaying the same readings reproduces the same output exactly.
#[derive(Debug, Clone, PartialEq)]
pub struct RssiFilter {
    smoothing: RssiSmoothing,
    value: f64,
    variance: f64,
    initialised: bool,
}

impl RssiFilter {
    /// Creates an uninitialised filter for `smoothing`.
    pub fn new(smoothing: RssiSmoothing) -> Self {
        let variance = match smoothing {
            RssiSmoothing::Kalman {
                initial_variance, ..
            } => initial_variance,
            RssiSmoothing::Ewma { .. } => 0.0,
        };
        Self {
            smoothing,
            value: 0.0,
            variance,
            initialised: false,
        }
    }

    /// Returns the current estimate, or `None` before the first measurement.
    pub fn value(&self) -> Option<f64> {
        if self.initialised {
            Some(self.value)
        } else {
            None
        }
    }

    /// Feeds one measurement and returns the new estimate.
    ///
    /// The first finite measurement becomes the estimate unchanged. A non-finite measurement is
    /// ignored and leaves the estimate untouched (or zero before the first measurement).
    pub fn update(&mut self, measurement: f64) -> f64 {
        if !measurement.is_finite() {
            return self.value;
        }
        let clamped = measurement.clamp(-127.0, 20.0);
        if !self.initialised {
            self.value = clamped;
            self.initialised = true;
            return self.value;
        }
        match self.smoothing {
            RssiSmoothing::Ewma { alpha } => {
                let alpha = alpha.clamp(0.0, 1.0);
                self.value = ewma_step(self.value, clamped, alpha);
            }
            RssiSmoothing::Kalman {
                process_noise,
                measurement_noise,
                ..
            } => {
                let (value, variance) = kalman_step(
                    self.value,
                    self.variance,
                    clamped,
                    process_noise,
                    measurement_noise,
                );
                self.value = value;
                self.variance = variance;
            }
        }
        self.value = self.value.clamp(-127.0, 20.0);
        self.value
    }
}

/// One EWMA recursion step.
#[allow(clippy::arithmetic_side_effects)]
fn ewma_step(previous: f64, measurement: f64, alpha: f64) -> f64 {
    alpha * measurement + (1.0 - alpha) * previous
}

/// One scalar Kalman predict-and-correct step.
#[allow(clippy::arithmetic_side_effects)]
fn kalman_step(
    previous: f64,
    variance: f64,
    measurement: f64,
    process_noise: f64,
    measurement_noise: f64,
) -> (f64, f64) {
    let predicted_variance = variance + process_noise.max(0.0);
    let denominator = predicted_variance + measurement_noise.max(0.0);
    if denominator <= 0.0 || !denominator.is_finite() {
        return (previous, predicted_variance.max(0.0));
    }
    let gain = predicted_variance / denominator;
    let value = previous + gain * (measurement - previous);
    let updated_variance = (1.0 - gain) * predicted_variance;
    (value, updated_variance.max(0.0))
}

/// Converts a smoothed RSSI reading to an estimated distance in metres.
///
/// `tx_power_dbm` is the reference strength at one metre, `calibration_offset_db` is added to
/// it to compensate a scanner-specific bias, and `path_loss_exponent` is the environment's `n`.
/// The result is clamped to `max_distance_m`.
///
/// Returns `None` when any input is not finite, the exponent is not positive, the maximum is not
/// positive, or the model produces a value that is not a finite distance. A reading at or below
/// the floor of the legal RSSI range therefore never yields an infinite room radius.
#[allow(clippy::arithmetic_side_effects)]
pub fn path_loss_distance_m(
    tx_power_dbm: f64,
    calibration_offset_db: f64,
    rssi_dbm: f64,
    path_loss_exponent: f64,
    max_distance_m: f64,
) -> Option<f64> {
    if !tx_power_dbm.is_finite()
        || !calibration_offset_db.is_finite()
        || !rssi_dbm.is_finite()
        || !path_loss_exponent.is_finite()
        || !max_distance_m.is_finite()
        || path_loss_exponent <= 0.0
        || max_distance_m <= 0.0
    {
        return None;
    }
    let effective_tx_power = tx_power_dbm + calibration_offset_db;
    let exponent = (effective_tx_power - rssi_dbm) / (10.0 * path_loss_exponent);
    if !exponent.is_finite() || !(-6.0..=6.0).contains(&exponent) {
        return None;
    }
    let distance = 10f64.powf(exponent);
    if !distance.is_finite() || distance < 0.0 {
        return None;
    }
    Some(distance.min(max_distance_m))
}

/// Combines distance and the gap to the runner-up room into a bounded confidence.
///
/// `distance_m` is the best distance for the chosen room, `second_best_m` the best distance for
/// any other room (or `None` when no other room has a fresh reading), and `supporting_scanners`
/// the number of fresh scanners that heard the device for that room. The result is always in
/// `0.0..=1.0`, so a payload can never carry an out-of-range confidence.
#[allow(clippy::arithmetic_side_effects)]
pub fn room_confidence(
    distance_m: f64,
    second_best_m: Option<f64>,
    supporting_scanners: usize,
    max_distance_m: f64,
    margin_m: f64,
) -> f64 {
    if !distance_m.is_finite() || !max_distance_m.is_finite() || max_distance_m <= 0.0 {
        return 0.0;
    }
    let distance_term = (1.0 - distance_m / max_distance_m).clamp(0.0, 1.0);
    let margin_reference = if margin_m.is_finite() && margin_m > 0.0 {
        margin_m
    } else {
        1.0
    };
    let margin_term = match second_best_m {
        Some(second) if second.is_finite() => {
            ((second - distance_m) / margin_reference).clamp(0.0, 1.0)
        }
        _ => 1.0,
    };
    let support_term = ((supporting_scanners as f64) / 3.0).clamp(0.0, 1.0);
    let confidence = 0.55 * distance_term + 0.30 * margin_term + 0.15 * support_term;
    confidence.clamp(0.0, 1.0)
}

/// Returns `true` when `challenger_m` is closer than `current_m` by at least `margin_m`.
///
/// A non-finite or negative margin is treated as zero, so a corrupt configuration can only make
/// the test stricter, never looser.
#[allow(clippy::arithmetic_side_effects)]
pub fn beats_by_margin(challenger_m: f64, current_m: f64, margin_m: f64) -> bool {
    if !challenger_m.is_finite() || !current_m.is_finite() {
        return false;
    }
    let margin = if margin_m.is_finite() && margin_m > 0.0 {
        margin_m
    } else {
        0.0
    };
    challenger_m + margin <= current_m
}

/// Rounds to `decimals` places, refusing absurd precision and non-finite input.
#[allow(clippy::arithmetic_side_effects)]
pub fn round_to(value: f64, decimals: u32) -> f64 {
    if !value.is_finite() || decimals > 6 {
        return 0.0;
    }
    let factor = 10f64.powi(decimals as i32);
    (value * factor).round() / factor
}

/// Returns `true` when two optional values differ by more than `threshold`.
///
/// A missing value on exactly one side counts as a difference; two missing values do not.
#[allow(clippy::arithmetic_side_effects)]
pub fn differs_by_more_than(left: Option<f64>, right: Option<f64>, threshold: f64) -> bool {
    match (left, right) {
        (Some(left), Some(right)) if left.is_finite() && right.is_finite() => {
            (left - right).abs() > threshold
        }
        (None, None) => false,
        _ => true,
    }
}

/// Estimates a 2-D position from three or more scanner anchors.
///
/// Each anchor pairs a scanner's known [`Point`] with the distance estimated from its RSSI. The
/// equations are linearised against the first anchor and solved as a two-by-two normal-equation
/// system. Returns `None` for fewer than three anchors, for non-finite inputs, or for an anchor
/// layout whose equations are degenerate (for example three scanners on one line).
///
/// The orientation of the plane is arbitrary: the caller chooses the coordinate frame, and this
/// function never turns a point into a geographic location.
#[allow(clippy::arithmetic_side_effects)]
pub fn multilaterate(anchors: &[(Point, f64)]) -> Option<Point> {
    if anchors.len() < 3 {
        return None;
    }
    let (first, first_distance) = *anchors.first()?;
    if !first.is_finite() || !first_distance.is_finite() || first_distance < 0.0 {
        return None;
    }

    let mut a00 = 0.0;
    let mut a01 = 0.0;
    let mut a11 = 0.0;
    let mut b0 = 0.0;
    let mut b1 = 0.0;
    let mut used = 0usize;

    for (point, distance) in anchors.iter().skip(1) {
        if !point.is_finite() || !distance.is_finite() || *distance < 0.0 {
            continue;
        }
        let ax = 2.0 * (point.x_m - first.x_m);
        let ay = 2.0 * (point.y_m - first.y_m);
        let rhs = first_distance * first_distance - distance * distance + point.x_m * point.x_m
            - first.x_m * first.x_m
            + point.y_m * point.y_m
            - first.y_m * first.y_m;
        if !ax.is_finite() || !ay.is_finite() || !rhs.is_finite() {
            continue;
        }
        a00 += ax * ax;
        a01 += ax * ay;
        a11 += ay * ay;
        b0 += ax * rhs;
        b1 += ay * rhs;
        used = used.saturating_add(1);
    }

    if used < 2 {
        return None;
    }
    let determinant = a00 * a11 - a01 * a01;
    if !determinant.is_finite() || determinant.abs() < 1e-9 {
        return None;
    }
    let x_m = (b0 * a11 - b1 * a01) / determinant;
    let y_m = (a00 * b1 - a01 * b0) / determinant;
    if !x_m.is_finite() || !y_m.is_finite() {
        return None;
    }
    Some(Point::new(x_m, y_m))
}
