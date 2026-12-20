//! Hardware abstraction for the Q-SLIMS node.
//!
//! Everything chip/sensor/actuator specific lives behind [`Board`]. The main
//! loop only knows about QRUL readings and actuators, so a different carrier
//! board (or a test harness) can swap in another implementation without
//! touching the rule VM or safety logic.
//!
//! # Pin map assumptions (ESP32-C6-DevKitC-1 / ESP32-C3-DevKitM-1 class boards)
//!
//! | Function                    | GPIO | Notes |
//! |-----------------------------|------|-------|
//! | Heartbeat LED               | 8    | Onboard LED on common C6/C3 devkits. Some C6 boards fit a WS2812 on GPIO8; use an external LED if yours does. Active high. |
//! | Heater enable (stub)        | 4    | Logic-level stand-in for heater.duty. A production board drives a MOSFET/SSR here (PWM later); stub is on when duty > 0. |
//! | Base pump enable (stub)     | 5    | Logic-level stand-in for pump.base; on when duty > 0. |
//! | O₂ valve enable (stub)      | 6    | Logic-level stand-in for valve.o2; on when duty > 0. |
//! | Agitator enable (stub)      | 7    | Logic-level stand-in for agitator.rpm; on when rpm > 0. |
//! | Sensor bus (to be wired)    | 10/11| Reserved for I²C/SPI ADC front-end: T, pH, DO, OD, P. Not instantiated by this stub. |
//! | Heartbeat link (to be wired)| —    | HB (seconds since last server heartbeat); software timer once the link exists. Stubbed as missing. |
//!
//! No GPIO is driven high at boot. `SAFE_STATE` forces all four actuator
//! outputs low regardless of the actuator table. The heartbeat LED keeps
//! blinking in SAFE_STATE to show the MCU/watchdog is alive.
//!
//! The sensor/actuator drivers here are deliberately stubs: `read_sensor`
//! returns `None` (missing reading → rules never fire), and actuator writes
//! are on/off enables rather than calibrated PWM. The QRUL VM itself is fully
//! functional; hook real ADC/PWM drivers up in this module.

use esp_hal::{
    delay::Delay,
    gpio::{Level, Output, OutputConfig, OutputPin},
    peripherals::TIMG0,
    time::Duration,
    timer::timg::{MwdtStage, TimerGroup},
};
use qrul::{Act, Actuators, Sensor};

/// Heartbeat LED pin (see module docs).
#[allow(dead_code)]
pub const PIN_LED: u8 = 8;
/// Heater enable stand-in pin.
#[allow(dead_code)]
pub const PIN_HEATER: u8 = 4;
/// Base pump enable stand-in pin.
#[allow(dead_code)]
pub const PIN_BASE: u8 = 5;
/// O₂ valve enable stand-in pin.
#[allow(dead_code)]
pub const PIN_VALVE: u8 = 6;
/// Agitator enable stand-in pin.
#[allow(dead_code)]
pub const PIN_AGITATOR: u8 = 7;

/// Main-loop watchdog timeout. The loop feeds it twice per 100 ms tick; if
/// the loop hangs or panics (panic handler resets), hardware resets the chip
/// and all outputs return to their low boot state.
pub const WATCHDOG_TIMEOUT_MS: u64 = 5_000;

/// Board services used by the QRUL node loop.
pub trait Board {
    /// Read one fixed-point (×100) sensor value, or `None` when the channel is
    /// unavailable/not yet sampled. `None` makes rules on that sensor skip.
    fn read_sensor(&mut self, sensor: Sensor) -> Option<i32>;

    /// Latch actuator outputs. `safe_state == true` must force every output
    /// to its de-energised/safe level regardless of `acts`.
    fn write_actuators(&mut self, acts: &Actuators, safe_state: bool);

    /// Toggle the heartbeat indicator.
    fn heartbeat(&mut self);

    /// Pet the hardware watchdog.
    fn feed_watchdog(&mut self);

    /// Blocking delay for the control tick.
    fn delay_ms(&mut self, ms: u32);
}

/// ESP32-C6/C3 implementation of [`Board`].
pub struct EspBoard<'d> {
    led: Output<'d>,
    heater: Output<'d>,
    base: Output<'d>,
    valve: Output<'d>,
    agitator: Output<'d>,
    timg0: TimerGroup<'d, TIMG0<'d>>,
    delay: Delay,
}

impl<'d> EspBoard<'d> {
    /// Build the board from the pins listed in the module pin map plus TIMG0
    /// (used for the main watchdog). All outputs start low.
    pub fn new(
        led_pin: impl OutputPin + 'd,
        heater_pin: impl OutputPin + 'd,
        base_pin: impl OutputPin + 'd,
        valve_pin: impl OutputPin + 'd,
        agitator_pin: impl OutputPin + 'd,
        timg0_peripheral: TIMG0<'d>,
    ) -> Self {
        let mut timg0 = TimerGroup::new(timg0_peripheral);
        timg0.wdt.set_timeout(
            MwdtStage::Stage0,
            Duration::from_millis(WATCHDOG_TIMEOUT_MS),
        );
        timg0.wdt.enable();

        Self {
            led: Output::new(led_pin, Level::Low, OutputConfig::default()),
            heater: Output::new(heater_pin, Level::Low, OutputConfig::default()),
            base: Output::new(base_pin, Level::Low, OutputConfig::default()),
            valve: Output::new(valve_pin, Level::Low, OutputConfig::default()),
            agitator: Output::new(agitator_pin, Level::Low, OutputConfig::default()),
            timg0,
            delay: Delay::new(),
        }
    }
}

fn drive(out: &mut Output<'_>, active: bool) {
    if active {
        out.set_high();
    } else {
        out.set_low();
    }
}

impl Board for EspBoard<'_> {
    fn read_sensor(&mut self, _sensor: Sensor) -> Option<i32> {
        // Stub: no ADC front-end is fitted on the bare devkit. Wire the real
        // T/pH/DO/OD/P ADC (e.g. I²C ADS1115 or SPI ADC) here, returning
        // fixed-point ×100 values, and derive HB from the last server
        // heartbeat. Returning None keeps the rule VM fail-safe (no data = no
        // condition hits).
        None
    }

    fn write_actuators(&mut self, acts: &Actuators, safe_state: bool) {
        // Stub outputs: logic-level enables; SAFE_STATE de-energises all.
        let safe = safe_state;
        drive(&mut self.heater, !safe && acts.get(Act::Heater) > 0);
        drive(&mut self.base, !safe && acts.get(Act::Base) > 0);
        drive(&mut self.valve, !safe && acts.get(Act::Valve) > 0);
        drive(&mut self.agitator, !safe && acts.get(Act::Agitator) > 0);
    }

    fn heartbeat(&mut self) {
        self.led.toggle();
    }

    fn feed_watchdog(&mut self) {
        self.timg0.wdt.feed();
    }

    fn delay_ms(&mut self, ms: u32) {
        self.delay.delay_millis(ms);
    }
}
