//! Pure hardware calibration, pin map and PWM mapping for the ESP32 node.
//!
//! Keeping these calculations in a host-testable crate lets the ESP32 board
//! driver stay a thin layer over `esp-hal` while the fixed-point mappings are
//! unit-tested on the host.
//!
//! # Pin map (ESP32-C6-DevKitC-1 / ESP32-C3-DevKitM-1 class)
//!
//! | Function              | GPIO | Peripheral / notes |
//! |-----------------------|------|--------------------|
//! | T (temperature)       | 0    | ADC1_CH0, `AdcCalCurve`, `_11dB` |
//! | pH                    | 1    | ADC1_CH1 |
//! | DO (dissolved oxygen) | 2    | ADC1_CH2 |
//! | OD (optical density)  | 3    | ADC1_CH3 |
//! | P (pressure)          | 4    | ADC1_CH4 |
//! | Heater PWM            | 5    | LEDC LowSpeed channel 0 (1 kHz) |
//! | Base pump PWM         | 6    | LEDC LowSpeed channel 1 (1 kHz) |
//! | O₂ valve PWM          | 7    | LEDC LowSpeed channel 2 (1 kHz) |
//! | Heartbeat LED         | 8    | GPIO output, active high |
//! | Agitator PWM          | 10   | LEDC LowSpeed channel 3 (1 kHz) |
//! | RPM tach input        | 18   | PCNT unit 0 channel 0, rising edges, pull-up |
//!
//! GPIO0..=4 are ADC1 on both chips (C3 ADC1 ends at GPIO4; C6 extends to
//! GPIO6). GPIO18 on C3 is USB D- and is free when USB-Serial-JTAG is not
//! used (serial logs use UART0 GPIO20/21); on C6 GPIO18 is a normal GPIO.
//! GPIO9 (boot strap / button) and GPIO20/21 (UART0) are deliberately unused.

use qrul::{Act, Actuators, Sensor};

/// Heartbeat LED GPIO.
pub const PIN_LED: u8 = 8;
/// Heater LEDC PWM GPIO.
pub const PIN_HEATER: u8 = 5;
/// Base pump LEDC PWM GPIO.
pub const PIN_BASE: u8 = 6;
/// O₂ valve LEDC PWM GPIO.
pub const PIN_VALVE: u8 = 7;
/// Agitator LEDC PWM GPIO.
pub const PIN_AGITATOR: u8 = 10;
/// Temperature ADC1_CH0 GPIO.
pub const PIN_T: u8 = 0;
/// pH ADC1_CH1 GPIO.
pub const PIN_PH: u8 = 1;
/// Dissolved oxygen ADC1_CH2 GPIO.
pub const PIN_DO: u8 = 2;
/// Optical density ADC1_CH3 GPIO.
pub const PIN_OD: u8 = 3;
/// Pressure ADC1_CH4 GPIO.
pub const PIN_P: u8 = 4;
/// RPM tachometer PCNT input GPIO.
pub const PIN_RPM_TACH: u8 = 18;

/// LEDC PWM carrier frequency (Hz).
pub const PWM_FREQ_HZ: u32 = 1_000;
/// Tachometer pulses per agitator revolution (10 PPR slotted encoder default).
pub const TACH_PULSES_PER_REV: u32 = 10;
/// Tach measurement window in control ticks (10 × 100 ms = 1 s).
pub const TACH_WINDOW_TICKS: u32 = 10;
/// Control tick period (ms); must match `esp32/src/main.rs` `TICK_MS`.
pub const TICK_MS: u32 = 100;

/// Full-scale ADC front-end voltage in millivolts (3.3 V nominal).
pub const ADC_FULL_MV: i32 = 3_300;

/// Fixed-point ×100 calibration constants.
pub const T_FIXED_PER_MV: i32 = 10; // LM35-style 10 mV/°C => 1 mV = 0.1°C = 10 (×100)
pub const PH_FULL_FIXED: i32 = 1_400; // 0..3.3 V => pH 0.00..14.00
pub const DO_FULL_FIXED: i32 = 10_000; // 0..3.3 V => DO 0.00..100.00 %
pub const OD_FULL_FIXED: i32 = 400; // 0..3.3 V => OD 0.00..4.00
pub const P_FULL_FIXED: i32 = 1_000; // 0..3.3 V => P 0.00..10.00 (bar)

/// Round-divided linear scale `mv * full_fixed / full_mv` (inputs non-negative).
fn scale_mv(mv: i32, full_fixed: i32) -> i32 {
    let mv = mv.clamp(0, ADC_FULL_MV);
    let numer = mv.saturating_mul(full_fixed);
    (numer + ADC_FULL_MV / 2) / ADC_FULL_MV
}

/// Convert a calibrated ADC1 reading (millivolts) to the QRUL fixed-point
/// sensor value for T/pH/DO/OD/P. Returns `None` for RPM/HB (not ADC channels).
///
/// Linear analog front-end assumptions are documented per constant above;
/// replace the calibration constants to match the fitted probe amplifier.
pub fn adc_mv_to_fixed(sensor: Sensor, mv: u16) -> Option<i32> {
    let mv = mv as i32;
    let value = match sensor {
        Sensor::T => mv.clamp(0, ADC_FULL_MV).saturating_mul(T_FIXED_PER_MV),
        Sensor::Ph => scale_mv(mv, PH_FULL_FIXED),
        Sensor::Do => scale_mv(mv, DO_FULL_FIXED),
        Sensor::Od => scale_mv(mv, OD_FULL_FIXED),
        Sensor::P => scale_mv(mv, P_FULL_FIXED),
        Sensor::Rpm | Sensor::Hb => return None,
    };
    Some(value)
}

/// Convert tachometer pulse count over `window_ms` to fixed-point ×100 RPM,
/// clamped to the QRUL agitator range 0..=120000 (0..=1200.00 rpm).
pub fn rpm_from_pulses(pulses: i32, window_ms: u32, pulses_per_rev: u32) -> i32 {
    if pulses <= 0 || window_ms == 0 || pulses_per_rev == 0 {
        return 0;
    }
    // rpm = pulses / (window_s * ppr); fixed×100 = pulses*60_000*100 / (window_ms*ppr)
    let numer = (pulses as i64) * 6_000_000;
    let denom = (window_ms as i64) * (pulses_per_rev as i64);
    let fixed = numer / denom;
    fixed.clamp(0, 120_000) as i32
}

/// Tach conversion for one measurement window with the firmware defaults.
pub fn rpm_from_window(pulses: i32) -> i32 {
    rpm_from_pulses(
        pulses,
        TICK_MS.saturating_mul(TACH_WINDOW_TICKS),
        TACH_PULSES_PER_REV,
    )
}

/// Map heater/base/valve fixed-point duty (0..=10000 = 0..100%) to LEDC percent.
pub fn percent_from_duty(value: i32) -> u8 {
    let v = value.clamp(0, 10_000);
    ((v + 50) / 100).min(100) as u8
}

/// Map agitator fixed-point rpm (0..=120000 = 0..1200 rpm) to LEDC percent.
pub fn percent_from_rpm(value: i32) -> u8 {
    let v = value.clamp(0, 120_000);
    ((v + 600) / 1_200).min(100) as u8
}

/// Compute LEDC duty percentages `[heater, base, valve, agitator]`.
///
/// `safe_state == true` forces all four outputs to 0% (fail closed),
/// regardless of the actuator table.
pub fn actuator_duties(acts: &Actuators, safe_state: bool) -> [u8; 4] {
    if safe_state {
        return [0; 4];
    }
    [
        percent_from_duty(acts.get(Act::Heater)),
        percent_from_duty(acts.get(Act::Base)),
        percent_from_duty(acts.get(Act::Valve)),
        percent_from_rpm(acts.get(Act::Agitator)),
    ]
}
