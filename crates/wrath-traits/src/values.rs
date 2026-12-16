//! Portable scalar domains. Only explicit conversions clamp or round input.
use crate::Bounds;
use serde::{Deserialize, Serialize};

/// A default value is not evidence of a device reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Observed<T> {
    #[default]
    Unobserved,
    Observed(T),
}

macro_rules! bounded_float {
    ($(#[$attr:meta])* $name:ident, $min:expr, $max:expr) => {
        $(#[$attr])*
        #[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Serialize, Deserialize)]
        #[serde(try_from = "f64")]
        pub struct $name(f64);

        impl $name {
            pub const BOUNDS: Bounds = Bounds { min: $min, max: $max };

            pub fn try_new(value: f64) -> Option<Self> {
                (Self::BOUNDS.min..=Self::BOUNDS.max).contains(&value).then_some(Self(value))
            }

            pub const fn as_f64(self) -> f64 {
                self.0
            }
        }

        impl TryFrom<f64> for $name {
            type Error = &'static str;

            fn try_from(value: f64) -> Result<Self, Self::Error> {
                Self::try_new(value).ok_or(concat!(stringify!($name), " out of range"))
            }
        }
    };
}

bounded_float!(UnitFloat, 0., 1.);
bounded_float!(HueDegrees, 0., 360.);
bounded_float!(Percent, 0., 100.);
bounded_float!(Celsius, -100., 150.);
bounded_float!(
    /// Home command safety limits. Device reports remain unrestricted in
    /// `thermostat_fields`; an adapter may impose tighter limits on writes.
    ThermostatSetpointC,
    5.,
    35.
);

pub type Brightness = UnitFloat;
pub type Saturation = UnitFloat;
pub type Position = UnitFloat;
pub type Tilt = UnitFloat;
pub type HumidityPercent = Percent;

impl UnitFloat {
    /// Saturate infinities and treat NaN as zero. Use `try_new` for strict input.
    pub fn clamped(value: f64) -> Self {
        Self(Self::BOUNDS.clamp(value.max(0.)))
    }

    /// Convert whole percentage points, rounding only after clamping.
    pub fn from_percent(pct: f64) -> Self {
        Self(Percent::BOUNDS.clamp(pct.max(0.)).round() / 100.)
    }

    pub fn to_percent_u8(self) -> u8 {
        (self.0 * 100.).round() as u8
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u16")]
pub struct Kelvin(u16);

/// Store the source temperature at Kelvin precision. Many different Kelvin
/// values round to the same integer mired count. Only `as_u16` and the
/// mireds wire field discard that precision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "u16", try_from = "u16")]
pub struct Mireds(Kelvin);

fn reciprocal(value: u16) -> u16 {
    (1_000_000. / f64::from(value)).round() as u16
}

impl Kelvin {
    pub const MIN: u16 = 1_000;
    pub const MAX: u16 = 20_000;

    pub fn try_new(value: u16) -> Option<Self> {
        (Self::MIN..=Self::MAX)
            .contains(&value)
            .then_some(Self(value))
    }

    pub const fn as_u16(self) -> u16 {
        self.0
    }

    pub const fn to_mireds(self) -> Mireds {
        Mireds(self)
    }

    pub const fn from_mireds(value: Mireds) -> Self {
        value.0
    }
}

impl Mireds {
    pub const MIN: u16 = 50;
    pub const MAX: u16 = 1_000;
    pub const HAP_MIN: u16 = 140;
    pub const HAP_MAX: u16 = 500;

    pub fn try_new(value: u16) -> Option<Self> {
        (Self::MIN..=Self::MAX)
            .contains(&value)
            .then(|| Self(Kelvin(reciprocal(value))))
    }

    pub fn try_hap(value: u16) -> Option<Self> {
        Self::try_new(value).filter(|_| (Self::HAP_MIN..=Self::HAP_MAX).contains(&value))
    }

    pub fn as_u16(self) -> u16 {
        reciprocal(self.0.as_u16())
    }
}

impl From<Mireds> for u16 {
    fn from(value: Mireds) -> Self {
        value.as_u16()
    }
}

impl TryFrom<u16> for Mireds {
    type Error = &'static str;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        Self::try_new(value).ok_or("mireds out of range")
    }
}

impl TryFrom<u16> for Kelvin {
    type Error = &'static str;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        Self::try_new(value).ok_or("kelvin out of range")
    }
}
