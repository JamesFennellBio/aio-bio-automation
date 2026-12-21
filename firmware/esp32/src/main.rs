//! Q-SLIMS ESP32-C6 / ESP32-C3 node firmware.
//!
//! Minimal stable-Rust + esp-hal loop:
//!
//! 1. boot HAL, bring up LEDC PWM actuators, ADC1 sensors, PCNT tach,
//!    LED and TIMG0 watchdog,
//! 2. load the flash-linked signed QRUL table into the node `TableStore`
//!    (real Go Ed25519ctx signature verify against the pinned key + decode +
//!    validate; fail closed on any error),
//! 3. every 100 ms tick: pet the watchdog, sample ADC/tach sensors through
//!    `Board`, run `qrul::Table::step`, latch `SAFE_STATE`, drive LEDC PWM
//!    duties/heartbeat, poll the sealed-UDP link (when attached; otherwise
//!    `HB` stays missing), pet the watchdog again.
//!
//! No `unsafe` blocks, no allocator, no espup. Stable RISC-V targets only.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

mod board;
mod pinned_key;
mod table_source;

use board::{
    Board, EspBoard, PIN_AGITATOR, PIN_BASE, PIN_DO, PIN_HEATER, PIN_LED, PIN_OD, PIN_P, PIN_PH,
    PIN_RPM_TACH, PIN_T, PIN_VALVE,
};
use esp_hal::{clock::CpuClock, ledc::Ledc, main};
use esp_println::println;
use qrul::{Actuators, Readings, Sensor, Table};
use qslims_node::link::{NodeLink, NullTransport};
use qslims_node::sig::RuleTableVerifier;
use qslims_node::table::TableStore;
use table_source::{EmbeddedTable, TableSource};

/// Control tick period.
const TICK_MS: u32 = 100;
/// Toggle the heartbeat LED every N ticks (5 × 100 ms = 2 Hz blink).
const HEARTBEAT_EVERY_TICKS: u32 = 5;

/// Sensors polled in a fixed order every tick.
const SENSOR_ORDER: [Sensor; 7] = [
    Sensor::T,
    Sensor::Ph,
    Sensor::Do,
    Sensor::Rpm,
    Sensor::Od,
    Sensor::P,
    Sensor::Hb,
];

#[cfg(all(feature = "esp32c6", feature = "esp32c3"))]
compile_error!("enable exactly one chip feature: esp32c6 (default) or esp32c3");

#[cfg(not(any(feature = "esp32c6", feature = "esp32c3")))]
compile_error!("enable one chip feature: esp32c6 (default) or esp32c3");

/// Fail closed on panic: reset the MCU so pins return to their low boot state
/// (watchdog wiring keeps resets bounded if the fault persists).
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    esp_hal::system::software_reset()
}

#[main]
fn main() -> ! {
    let config = esp_hal::Config::default().with_cpu_clock(CpuClock::max());
    let peripherals = esp_hal::init(config);

    // LEDC 1 kHz timer for heater/base/valve/agitator PWM channels.
    let mut ledc = Ledc::new(peripherals.LEDC);
    board::set_ledc_clock(&mut ledc);
    let pwm_timer = match board::init_pwm_timer(&ledc) {
        Ok(t) => t,
        Err(_) => {
            println!("qsl: LEDC timer init failed");
            esp_hal::system::software_reset()
        }
    };

    let mut board = EspBoard::new(
        peripherals.GPIO8,  // LED (PIN_LED)
        peripherals.GPIO5,  // heater PWM (PIN_HEATER)
        peripherals.GPIO6,  // base pump PWM (PIN_BASE)
        peripherals.GPIO7,  // O2 valve PWM (PIN_VALVE)
        peripherals.GPIO10, // agitator PWM (PIN_AGITATOR)
        peripherals.GPIO0,  // T ADC1_CH0 (PIN_T)
        peripherals.GPIO1,  // pH ADC1_CH1 (PIN_PH)
        peripherals.GPIO2,  // DO ADC1_CH2 (PIN_DO)
        peripherals.GPIO3,  // OD ADC1_CH3 (PIN_OD)
        peripherals.GPIO4,  // P ADC1_CH4 (PIN_P)
        #[cfg(feature = "esp32c6")]
        peripherals.GPIO18, // RPM tach PCNT (PIN_RPM_TACH)
        peripherals.ADC1,
        #[cfg(feature = "esp32c6")]
        peripherals.PCNT,
        &pwm_timer,
        peripherals.TIMG0, // watchdog timer group
    );
    board.feed_watchdog();

    // Load the flash-linked signed QRUL table: verify the real Go `sig`
    // envelope (Ed25519ctx, purpose "qslims v1 rule table") against the pinned
    // Ed25519 key, then decode + validate. Any failure resets (fail closed).
    // Hybrid ML-DSA (flags & 0x01) pushes are rejected until an ML-DSA
    // verifier is linked.
    let verifier = RuleTableVerifier::new(pinned_key::PINNED_RULE_TABLE_ED25519);
    let mut table_source = EmbeddedTable;
    let raw_len = table_source.table_bytes().len();
    let signed_body = table_source.signed_table_body();
    let mut tables = TableStore::new();
    if let Err(e) = tables.apply_signed(signed_body, &verifier) {
        println!("qsl: bad signed QRUL table: {}", e);
        esp_hal::system::software_reset()
    }
    let table: &Table = match tables.table() {
        Some(t) => t,
        None => {
            println!("qsl: no QRUL table");
            esp_hal::system::software_reset()
        }
    };
    println!(
        "qsl: QRUL v{} loaded ({} rules, signed {} B / {} B table); pins LED={} HEATER={} BASE={} VALVE={} AGIT={} T={} PH={} DO={} OD={} P={} TACH={}",
        table.version(),
        table.len(),
        signed_body.len(),
        raw_len,
        PIN_LED,
        PIN_HEATER,
        PIN_BASE,
        PIN_VALVE,
        PIN_AGITATOR,
        PIN_T,
        PIN_PH,
        PIN_DO,
        PIN_OD,
        PIN_P,
        PIN_RPM_TACH
    );

    // Sealed UDP link: attach a real transport + derived session keys after
    // the PQ handshake. Until then HB stays missing/None and no heartbeat is
    // sent; the heartbeat LED/chaff/table pull hooks are ready in
    // qslims-node. `NowMs` is the monotonic control clock used for HB/RTT.
    let mut link: Option<NodeLink> = None;
    let mut link_transport = NullTransport;
    let mut now_ms: u64 = 0;

    let mut readings = Readings::new();
    let mut acts = Actuators::new();
    let mut safe_latched = false;
    let mut tick: u32 = 0;

    loop {
        // Watchdog first, then do work; fed again before the blocking delay.
        board.feed_watchdog();

        if let Some(l) = link.as_mut() {
            l.tick(&mut link_transport, now_ms);
        }

        readings.clear_all();
        for sensor in SENSOR_ORDER {
            let value = if sensor == Sensor::Hb {
                // HB = fixed-point ×100 seconds since last authenticated ack;
                // missing (None) until the sealed-UDP link is attached and has
                // received an authenticated PHeartbeatAck.
                link.as_ref().and_then(|l| l.heartbeat_lost(now_ms))
            } else {
                board.read_sensor(sensor)
            };
            if let Some(value) = value {
                readings.set(sensor, value);
            }
        }

        let out = table.step(&readings, &mut acts);

        // SAFE_STATE latches: once any rule fires safe (explicit or
        // fail-closed bad bytecode), outputs stay de-energised until the node
        // is power-cycled / reset by the operator.
        if out.safe_state {
            safe_latched = true;
        }
        if safe_latched {
            // De-energise all actuators (all LEDC duties 0%); discard changes.
            acts = Actuators::new();
            board.write_actuators(&acts, true);
        } else {
            board.write_actuators(&acts, false);
        }

        for fire in out.fires.iter() {
            if fire.safe {
                println!("qsl: R{} SAFE_STATE latched", fire.op);
            } else {
                match fire.actuated() {
                    Some(act) => {
                        println!("qsl: R{} {:?} {} -> {}", fire.op, act, fire.old, fire.new)
                    }
                    None => println!("qsl: R{} actuator change", fire.op),
                }
            }
        }

        tick = tick.wrapping_add(1);
        if tick.is_multiple_of(HEARTBEAT_EVERY_TICKS) {
            board.heartbeat();
        }

        board.feed_watchdog();
        board.delay_ms(TICK_MS);
        now_ms = now_ms.wrapping_add(TICK_MS as u64);
    }
}
