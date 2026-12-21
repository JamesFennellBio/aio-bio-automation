//! Hardware abstraction for the Q-SLIMS ESP32-C6/C3 node.
//!
//! Everything chip/sensor/actuator specific lives behind [`Board`]. The main
//! loop only knows about QRUL readings and actuators, so a different carrier
//! board (or a test harness) can swap in another implementation without
//! touching the rule VM or safety logic.
//!
//! # Pin map (ESP32-C6-DevKitC-1 / ESP32-C3-DevKitM-1 class boards)
//!
//! | Function              | GPIO | Peripheral / notes |
//! |-----------------------|------|--------------------|
//! | T (temperature)       | 0    | ADC1_CH0, `AdcCalCurve` calibration, `_11dB` |
//! | pH                    | 1    | ADC1_CH1 |
//! | DO (dissolved oxygen) | 2    | ADC1_CH2 |
//! | OD (optical density)  | 3    | ADC1_CH3 |
//! | P (pressure)          | 4    | ADC1_CH4 |
//! | Heater PWM            | 5    | LEDC LowSpeed channel 0, 1 kHz |
//! | Base pump PWM         | 6    | LEDC LowSpeed channel 1, 1 kHz |
//! | O₂ valve PWM          | 7    | LEDC LowSpeed channel 2, 1 kHz |
//! | Heartbeat LED         | 8    | GPIO output, active high |
//! | Agitator PWM          | 10   | LEDC LowSpeed channel 3, 1 kHz |
//! | RPM tachometer input  | 18   | PCNT unit 0 channel 0, rising edges, pull-up |
//!
//! `HB` (seconds since last server heartbeat) is owned by the node-side link
//! client in `main.rs`: until an authenticated `PHeartbeatAck` arrives (or
//! while no network transport is attached) the reading is missing (`None`),
//! so HB-based rules do not fire. [`EspBoard::read_sensor`] returns `None`
//! for `Sensor::Hb`.
//!
//! All four LEDC channels are configured at 0% duty at boot. `SAFE_STATE`
//! forces every actuator duty to 0% regardless of the actuator table; the
//! heartbeat LED keeps blinking to show the MCU/watchdog is alive.

#[cfg(not(feature = "qemu"))]
use esp_hal::analog::adc::AdcCalCurve;
use esp_hal::{
    analog::adc::{Adc, AdcCalScheme, AdcChannel, AdcConfig, AdcPin, Attenuation},
    delay::Delay,
    gpio::{DriveMode, Level, Output, OutputConfig, OutputPin},
    ledc::{
        channel::{self, Channel, ChannelHW, ChannelIFace},
        timer::{self, LSClockSource, Timer, TimerIFace},
        LSGlobalClkSource, Ledc, LowSpeed,
    },
    peripherals::{ADC1, TIMG0},
    time::{Duration, Rate},
    timer::timg::{MwdtStage, TimerGroup},
    Blocking,
};
#[cfg(feature = "esp32c6")]
use esp_hal::{
    gpio::{Input, InputConfig, Pull},
    pcnt::{
        channel::{CtrlMode, EdgeMode},
        Pcnt,
    },
    peripherals::PCNT,
};
use qrul::{Actuators, Sensor};
use qslims_node::hardware;

pub use qslims_node::hardware::{
    PIN_AGITATOR, PIN_BASE, PIN_DO, PIN_HEATER, PIN_LED, PIN_OD, PIN_P, PIN_PH, PIN_RPM_TACH,
    PIN_T, PIN_VALVE,
};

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

    /// Blocking delay for the control tick (unused in the async `wifi` build,
    /// which awaits `net::delay_ms` so radio/network tasks get polled).
    #[cfg_attr(feature = "wifi", allow(dead_code))]
    fn delay_ms(&mut self, ms: u32);
}

/// Calibration scheme for the ADC pins: `AdcCalCurve` on hardware, raw
/// uncalibrated pins in the QEMU harness (eFuse calibration/ADC peripheral is
/// not modelled by the emulator and would block in the fallback loop).
#[cfg(feature = "qemu")]
type EspCal<'d> = ();
#[cfg(not(feature = "qemu"))]
type EspCal<'d> = AdcCalCurve<ADC1<'d>>;

/// ESP32-C6/C3 implementation of [`Board`].
#[cfg_attr(feature = "qemu", allow(dead_code))]
pub struct EspBoard<'d> {
    led: Output<'d>,
    heater: Channel<'d, LowSpeed>,
    base: Channel<'d, LowSpeed>,
    valve: Channel<'d, LowSpeed>,
    agitator: Channel<'d, LowSpeed>,
    adc: Adc<'d, ADC1<'d>, Blocking>,
    t_pin: AdcPin<esp_hal::peripherals::GPIO0<'d>, ADC1<'d>, EspCal<'d>>,
    ph_pin: AdcPin<esp_hal::peripherals::GPIO1<'d>, ADC1<'d>, EspCal<'d>>,
    do_pin: AdcPin<esp_hal::peripherals::GPIO2<'d>, ADC1<'d>, EspCal<'d>>,
    od_pin: AdcPin<esp_hal::peripherals::GPIO3<'d>, ADC1<'d>, EspCal<'d>>,
    p_pin: AdcPin<esp_hal::peripherals::GPIO4<'d>, ADC1<'d>, EspCal<'d>>,
    #[cfg(feature = "esp32c6")]
    _tach_pin: Input<'d>,
    #[cfg(feature = "esp32c6")]
    pcnt: Pcnt<'d>,
    #[cfg(feature = "esp32c6")]
    tach_ticks: u32,
    #[cfg(feature = "esp32c6")]
    tach_last_count: i16,
    #[cfg(feature = "esp32c6")]
    rpm_fixed: Option<i32>,
    timg0: TimerGroup<'d, TIMG0<'d>>,
    #[cfg_attr(feature = "wifi", allow(dead_code))]
    delay: Delay,
}

fn configure_pwm<'d>(channel: &mut Channel<'d, LowSpeed>, timer: &'d Timer<'d, LowSpeed>) {
    let cfg = channel::config::Config {
        timer,
        duty_pct: 0,
        drive_mode: DriveMode::PushPull,
    };
    if channel.configure(cfg).is_err() {
        // Panic handler resets the MCU; outputs return to low boot state.
        esp_hal::system::software_reset();
    }
}

impl<'d> EspBoard<'d> {
    /// Build the board from the pins in the module pin map, ADC1, PCNT,
    /// TIMG0 (main watchdog) and the configured 1 kHz LEDC timer. All outputs
    /// start at 0% duty / low.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        led_pin: impl OutputPin + 'd,
        heater_pin: impl OutputPin + 'd,
        base_pin: impl OutputPin + 'd,
        valve_pin: impl OutputPin + 'd,
        agitator_pin: impl OutputPin + 'd,
        t_pin: esp_hal::peripherals::GPIO0<'d>,
        ph_pin: esp_hal::peripherals::GPIO1<'d>,
        do_pin: esp_hal::peripherals::GPIO2<'d>,
        od_pin: esp_hal::peripherals::GPIO3<'d>,
        p_pin: esp_hal::peripherals::GPIO4<'d>,
        #[cfg(feature = "esp32c6")] tach_pin: esp_hal::peripherals::GPIO18<'d>,
        adc1: ADC1<'d>,
        #[cfg(feature = "esp32c6")] pcnt_peripheral: PCNT<'d>,
        pwm_timer: &'d Timer<'d, LowSpeed>,
        timg0_peripheral: TIMG0<'d>,
    ) -> Self {
        let mut timg0 = TimerGroup::new(timg0_peripheral);
        timg0.wdt.set_timeout(
            MwdtStage::Stage0,
            Duration::from_millis(WATCHDOG_TIMEOUT_MS),
        );
        timg0.wdt.enable();

        // LEDC PWM outputs, all configured at 0% duty.
        let mut heater = Channel::new(channel::Number::Channel0, heater_pin);
        configure_pwm(&mut heater, pwm_timer);
        let mut base = Channel::new(channel::Number::Channel1, base_pin);
        configure_pwm(&mut base, pwm_timer);
        let mut valve = Channel::new(channel::Number::Channel2, valve_pin);
        configure_pwm(&mut valve, pwm_timer);
        let mut agitator = Channel::new(channel::Number::Channel3, agitator_pin);
        configure_pwm(&mut agitator, pwm_timer);

        // ADC1 channels with eFuse curve calibration (read_oneshot returns mV).
        let mut adc_config = AdcConfig::new();
        #[cfg(not(feature = "qemu"))]
        let (mut t_pin, mut ph_pin, mut do_pin, mut od_pin, mut p_pin) = (
            adc_config.enable_pin_with_cal::<_, AdcCalCurve<ADC1<'d>>>(t_pin, Attenuation::_11dB),
            adc_config.enable_pin_with_cal::<_, AdcCalCurve<ADC1<'d>>>(ph_pin, Attenuation::_11dB),
            adc_config.enable_pin_with_cal::<_, AdcCalCurve<ADC1<'d>>>(do_pin, Attenuation::_11dB),
            adc_config.enable_pin_with_cal::<_, AdcCalCurve<ADC1<'d>>>(od_pin, Attenuation::_11dB),
            adc_config.enable_pin_with_cal::<_, AdcCalCurve<ADC1<'d>>>(p_pin, Attenuation::_11dB),
        );
        #[cfg(feature = "qemu")]
        let (mut t_pin, mut ph_pin, mut do_pin, mut od_pin, mut p_pin) = (
            adc_config.enable_pin(t_pin, Attenuation::_11dB),
            adc_config.enable_pin(ph_pin, Attenuation::_11dB),
            adc_config.enable_pin(do_pin, Attenuation::_11dB),
            adc_config.enable_pin(od_pin, Attenuation::_11dB),
            adc_config.enable_pin(p_pin, Attenuation::_11dB),
        );
        let adc = Adc::new(adc1, adc_config);
        // Keep the pin bindings alive inside the struct (they are used by
        // `read_sensor` through the fields below).
        let _ = (
            &mut t_pin,
            &mut ph_pin,
            &mut do_pin,
            &mut od_pin,
            &mut p_pin,
        );

        // PCNT unit 0 channel 0: count rising edges on the tach input.
        // ESP32-C3 has no PCNT driver in esp-hal 1.2.3, so RPM is unavailable
        // on C3 (kept `None`; documented in README).
        #[cfg(feature = "esp32c6")]
        let (tach_pin, pcnt) = {
            let pcnt = Pcnt::new(pcnt_peripheral);
            let _ = pcnt.unit0.set_high_limit(None);
            let _ = pcnt.unit0.set_low_limit(None);
            let _ = pcnt.unit0.set_filter(Some(1023));
            pcnt.unit0
                .channel0
                .set_ctrl_mode(CtrlMode::Keep, CtrlMode::Keep);
            pcnt.unit0
                .channel0
                .set_input_mode(EdgeMode::Hold, EdgeMode::Increment);
            let tach_pin = Input::new(tach_pin, InputConfig::default().with_pull(Pull::Up));
            let tach_signal = tach_pin.peripheral_input();
            pcnt.unit0.channel0.set_edge_signal(tach_signal);
            pcnt.unit0.clear();
            pcnt.unit0.resume();
            (tach_pin, pcnt)
        };

        Self {
            led: Output::new(led_pin, Level::Low, OutputConfig::default()),
            heater,
            base,
            valve,
            agitator,
            adc,
            t_pin,
            ph_pin,
            do_pin,
            od_pin,
            p_pin,
            #[cfg(feature = "esp32c6")]
            _tach_pin: tach_pin,
            #[cfg(feature = "esp32c6")]
            pcnt,
            #[cfg(feature = "esp32c6")]
            tach_ticks: 0,
            #[cfg(feature = "esp32c6")]
            tach_last_count: 0,
            #[cfg(feature = "esp32c6")]
            rpm_fixed: None,
            timg0,
            delay: Delay::new(),
        }
    }

    #[cfg_attr(feature = "qemu", allow(dead_code))]
    fn sample_adc_mv<PIN, CS>(
        adc: &mut Adc<'d, ADC1<'d>, Blocking>,
        pin: &mut AdcPin<PIN, ADC1<'d>, CS>,
    ) -> Option<u16>
    where
        PIN: AdcChannel,
        CS: AdcCalScheme<ADC1<'d>>,
    {
        let mut spins = 0u32;
        loop {
            match adc.read_oneshot(pin) {
                Ok(v) => return Some(v),
                Err(_) => {
                    spins += 1;
                    if spins > 50_000 {
                        return None;
                    }
                }
            }
        }
    }

    #[cfg(feature = "esp32c6")]
    fn sample_rpm(&mut self) -> Option<i32> {
        self.tach_ticks = self.tach_ticks.saturating_add(1);
        if self.tach_ticks >= hardware::TACH_WINDOW_TICKS {
            let current = self.pcnt.unit0.counter.get();
            let delta = current.wrapping_sub(self.tach_last_count) as i32;
            self.tach_last_count = current;
            self.tach_ticks = 0;
            self.rpm_fixed = Some(hardware::rpm_from_window(delta.max(0)));
        }
        self.rpm_fixed
    }

    #[cfg(not(feature = "esp32c6"))]
    fn sample_rpm(&mut self) -> Option<i32> {
        // ESP32-C3 has no PCNT peripheral driver; RPM reading stays missing.
        None
    }
}

fn set_pwm_duty(ch: &Channel<'_, LowSpeed>, pct: u8) {
    if ch.set_duty(pct.min(100)).is_err() {
        // Any driver error fails closed to 0% duty.
        ch.set_duty_hw(0);
    }
}

impl Board for EspBoard<'_> {
    fn read_sensor(&mut self, sensor: Sensor) -> Option<i32> {
        match sensor {
            Sensor::Rpm => self.sample_rpm(),
            Sensor::Hb => None, // driven by the authenticated link in main.rs
            #[cfg(not(feature = "qemu"))]
            Sensor::T => Self::sample_adc_mv(&mut self.adc, &mut self.t_pin)
                .and_then(|mv| hardware::adc_mv_to_fixed(sensor, mv)),
            #[cfg(not(feature = "qemu"))]
            Sensor::Ph => Self::sample_adc_mv(&mut self.adc, &mut self.ph_pin)
                .and_then(|mv| hardware::adc_mv_to_fixed(sensor, mv)),
            #[cfg(not(feature = "qemu"))]
            Sensor::Do => Self::sample_adc_mv(&mut self.adc, &mut self.do_pin)
                .and_then(|mv| hardware::adc_mv_to_fixed(sensor, mv)),
            #[cfg(not(feature = "qemu"))]
            Sensor::Od => Self::sample_adc_mv(&mut self.adc, &mut self.od_pin)
                .and_then(|mv| hardware::adc_mv_to_fixed(sensor, mv)),
            #[cfg(not(feature = "qemu"))]
            Sensor::P => Self::sample_adc_mv(&mut self.adc, &mut self.p_pin)
                .and_then(|mv| hardware::adc_mv_to_fixed(sensor, mv)),
            // QEMU harness: APB SARADC is not modelled, feed deterministic
            // synthetic probe mV values through the real calibration/conversion
            // path (T 14.0 C -> R2, pH 6.5 -> R4, DO 40% -> R7 on the default
            // table; OD 0.3, P 1.0 stable).
            #[cfg(feature = "qemu")]
            Sensor::T => hardware::adc_mv_to_fixed(sensor, 140),
            #[cfg(feature = "qemu")]
            Sensor::Ph => hardware::adc_mv_to_fixed(sensor, 1532),
            #[cfg(feature = "qemu")]
            Sensor::Do => hardware::adc_mv_to_fixed(sensor, 1320),
            #[cfg(feature = "qemu")]
            Sensor::Od => hardware::adc_mv_to_fixed(sensor, 248),
            #[cfg(feature = "qemu")]
            Sensor::P => hardware::adc_mv_to_fixed(sensor, 330),
        }
    }

    fn write_actuators(&mut self, acts: &Actuators, safe_state: bool) {
        // SAFE_STATE forces all four LEDC channels to 0% duty.
        let duties = hardware::actuator_duties(acts, safe_state);
        set_pwm_duty(&self.heater, duties[0]);
        set_pwm_duty(&self.base, duties[1]);
        set_pwm_duty(&self.valve, duties[2]);
        set_pwm_duty(&self.agitator, duties[3]);
    }

    fn heartbeat(&mut self) {
        self.led.toggle();
    }

    fn feed_watchdog(&mut self) {
        self.timg0.wdt.feed();
    }

    #[cfg_attr(feature = "wifi", allow(dead_code))]
    fn delay_ms(&mut self, ms: u32) {
        self.delay.delay_millis(ms);
    }
}

/// Ensure the LEDC timer configuration helper is available to main.
pub fn configure_pwm_timer(timer: &mut Timer<'_, LowSpeed>) -> Result<(), timer::Error> {
    timer.configure(timer::config::Config {
        duty: timer::config::Duty::Duty10Bit,
        clock_source: LSClockSource::APBClk,
        frequency: Rate::from_khz(hardware::PWM_FREQ_HZ / 1_000),
    })
}

/// Create and configure the LEDC timer 0 for the four actuator channels.
pub fn init_pwm_timer<'d>(ledc: &Ledc<'d>) -> Result<Timer<'d, LowSpeed>, timer::Error> {
    let mut timer = ledc.timer::<LowSpeed>(timer::Number::Timer0);
    configure_pwm_timer(&mut timer)?;
    Ok(timer)
}

/// Set the global LEDC clock source (must be called before init_pwm_timer).
pub fn set_ledc_clock(ledc: &mut Ledc<'_>) {
    ledc.set_global_slow_clock(LSGlobalClkSource::APBClk);
}
