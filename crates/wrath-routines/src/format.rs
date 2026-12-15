//! Plain-number formatting shared by every device readout.
//!
//! Every reading carries its unit, and temperatures follow the one display-unit setting, so a
//! thermostat and the sensor next to it never disagree about what a number means.

/// The temperature unit the household reads numbers in. The hub always speaks Celsius.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TempUnit {
    Celsius,
    #[default]
    Fahrenheit,
}

impl TempUnit {
    pub const ALL: [TempUnit; 2] = [Self::Celsius, Self::Fahrenheit];

    /// The word kept in the preferences file.
    pub fn key(self) -> &'static str {
        match self {
            Self::Celsius => "celsius",
            Self::Fahrenheit => "fahrenheit",
        }
    }

    /// Reads [`TempUnit::key`] back; anything else is `None`.
    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|u| u.key() == key)
    }

    /// The name shown in Settings.
    pub fn label(self) -> &'static str {
        match self {
            Self::Celsius => "Celsius",
            Self::Fahrenheit => "Fahrenheit",
        }
    }

    /// The unit suffix shown after a number (`°C`, `°F`).
    pub fn suffix(self) -> &'static str {
        match self {
            Self::Celsius => "°C",
            Self::Fahrenheit => "°F",
        }
    }

    /// Converts a hub Celsius value into this unit.
    pub fn from_celsius(self, celsius: f64) -> f64 {
        match self {
            Self::Celsius => celsius,
            Self::Fahrenheit => celsius * 9.0 / 5.0 + 32.0,
        }
    }

    /// Converts a value in this unit back into the Celsius the hub expects.
    pub fn to_celsius(self, value: f64) -> f64 {
        match self {
            Self::Celsius => value,
            Self::Fahrenheit => (value - 32.0) * 5.0 / 9.0,
        }
    }

    /// One press of a setpoint stepper, in Celsius: half a degree, or one whole Fahrenheit degree.
    pub fn step_celsius(self) -> f64 {
        match self {
            Self::Celsius => 0.5,
            Self::Fahrenheit => 5.0 / 9.0,
        }
    }
}

/// `21.5°C` / `71°F`.
pub fn temp(celsius: f64, unit: TempUnit) -> String {
    format!("{}{}", temp_number(celsius, unit), unit.suffix())
}

/// The bare number of a temperature (`21.5`, `71`), without its unit.
///
/// Celsius keeps one decimal (thermostats step in halves); Fahrenheit is whole degrees, which is
/// how people read it.
pub fn temp_number(celsius: f64, unit: TempUnit) -> String {
    let value = unit.from_celsius(celsius);
    match unit {
        TempUnit::Celsius => format!("{value:.1}"),
        TempUnit::Fahrenheit => format!("{:.0}", value.round()),
    }
}

/// Rounds a requested setpoint to what the stepper shows, then converts it to hub Celsius.
pub fn setpoint_celsius(celsius: f64, unit: TempUnit) -> f64 {
    match unit {
        TempUnit::Celsius => (celsius * 2.0).round() / 2.0,
        TempUnit::Fahrenheit => {
            let whole_f = unit.from_celsius(celsius).round();
            (unit.to_celsius(whole_f) * 10.0).round() / 10.0
        }
    }
}

/// `46%`.
pub fn percent(value: f64) -> String {
    format!("{:.0}%", value.clamp(0.0, 100.0).round())
}

/// `1.2 kW` above a kilowatt, `120 W` below.
pub fn power(watts: f64) -> String {
    if watts.abs() >= 1000.0 {
        format!("{:.1} kW", watts / 1000.0)
    } else {
        format!("{watts:.0} W")
    }
}

/// `3.4 kWh` (one decimal), `128 kWh` past a hundred.
pub fn energy(kwh: f64) -> String {
    if kwh.abs() >= 100.0 {
        format!("{kwh:.0} kWh")
    } else {
        format!("{kwh:.1} kWh")
    }
}

/// `320 lx`.
pub fn lux(lux: f64) -> String {
    format!("{:.0} lx", lux.max(0.0))
}

/// `820 ppm`.
pub fn ppm(level: f64) -> String {
    format!("{:.0} ppm", level.max(0.0))
}

/// `2 h 05 min`, `12 min`, `45 s`.
pub fn duration_secs(secs: u64) -> String {
    if secs >= 3600 {
        format!("{} h {:02} min", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("{} min", secs.div_ceil(60))
    } else {
        format!("{secs} s")
    }
}

/// `2700 K`.
pub fn kelvin(kelvin: u32) -> String {
    format!("{kelvin} K")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temperatures_follow_the_one_unit_setting() {
        assert_eq!(temp(20.2, TempUnit::default()), "68°F");
        assert_eq!(temp(21.5, TempUnit::Celsius), "21.5°C");
        assert_eq!(temp(21.5, TempUnit::Fahrenheit), "71°F");
        assert_eq!(temp(-3.25, TempUnit::Celsius), "-3.2°C");
        assert_eq!(temp_number(0.0, TempUnit::Fahrenheit), "32");
    }

    #[test]
    fn a_fahrenheit_step_lands_on_a_whole_degree() {
        let unit = TempUnit::Fahrenheit;
        let next = setpoint_celsius(21.0 + unit.step_celsius(), unit);
        // 21 °C is 69.8 °F; one step up shows 71 °F and sends its Celsius equivalent.
        assert_eq!(temp_number(next, unit), "71");
        assert!((next - 21.7).abs() < 0.05, "{next}");
        assert_eq!(setpoint_celsius(21.3, TempUnit::Celsius), 21.5);
    }

    #[test]
    fn readings_carry_their_units() {
        assert_eq!(power(118.4), "118 W");
        assert_eq!(power(2400.0), "2.4 kW");
        assert_eq!(energy(3.44), "3.4 kWh");
        assert_eq!(energy(128.2), "128 kWh");
        assert_eq!(lux(320.4), "320 lx");
        assert_eq!(ppm(815.0), "815 ppm");
        assert_eq!(percent(46.4), "46%");
        assert_eq!(kelvin(2700), "2700 K");
    }

    #[test]
    fn durations_read_like_a_person_would_say_them() {
        assert_eq!(duration_secs(45), "45 s");
        assert_eq!(duration_secs(120), "2 min");
        assert_eq!(duration_secs(121), "3 min");
        assert_eq!(duration_secs(7500), "2 h 05 min");
    }
}
