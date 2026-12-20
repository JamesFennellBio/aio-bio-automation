//! Q-SLIMS ESP32-C6 / ESP32-C3 node firmware.
//!
//! Minimal stable-Rust + esp-hal loop:
//!
//! 1. boot HAL, bring up the board (LED, actuator stubs, watchdog),
//! 2. read QRUL table bytes from flash (`table/default.qrul`), decode +
//!    validate them (fail closed on any error),
//! 3. every 100 ms tick: pet the watchdog, sample sensors through `Board`,
//!    run `qrul::Table::step`, latch `SAFE_STATE`, drive actuators/heartbeat,
//!    pet the watchdog again.
//!
//! No `unsafe` blocks, no allocator, no espup. Stable RISC-V targets only.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

mod board;
mod table_source;

use board::{Board, EspBoard, PIN_AGITATOR, PIN_BASE, PIN_HEATER, PIN_LED, PIN_VALVE};
use esp_hal::{clock::CpuClock, main};
use esp_println::println;
use qrul::{Actuators, Readings, Sensor, Table};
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

    let mut board = EspBoard::new(
        peripherals.GPIO8, // LED (PIN_LED)
        peripherals.GPIO4, // heater enable stub (PIN_HEATER)
        peripherals.GPIO5, // base pump enable stub (PIN_BASE)
        peripherals.GPIO6, // O2 valve enable stub (PIN_VALVE)
        peripherals.GPIO7, // agitator enable stub (PIN_AGITATOR)
        peripherals.TIMG0, // watchdog timer group
    );
    board.feed_watchdog();

    // Read table bytes (flash-linked default; swap TableSource for UART/flash).
    let mut table_source = EmbeddedTable;
    let table_bytes = table_source.table_bytes();
    let table = match Table::decode(table_bytes) {
        Ok(t) => t,
        Err(e) => {
            println!("qsl: bad QRUL table: {}", e);
            esp_hal::system::software_reset()
        }
    };
    if let Err(e) = table.validate() {
        println!("qsl: invalid QRUL table: {}", e);
        esp_hal::system::software_reset()
    }
    println!(
        "qsl: QRUL v{} loaded, {} rules, pins LED={} H={} B={} V={} A={}",
        table.version(),
        table.len(),
        PIN_LED,
        PIN_HEATER,
        PIN_BASE,
        PIN_VALVE,
        PIN_AGITATOR
    );

    let mut readings = Readings::new();
    let mut acts = Actuators::new();
    let mut safe_latched = false;
    let mut tick: u32 = 0;

    loop {
        // Watchdog first, then do work; fed again before the blocking delay.
        board.feed_watchdog();

        readings.clear_all();
        for sensor in SENSOR_ORDER {
            if let Some(value) = board.read_sensor(sensor) {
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
            // De-energise all actuators; discard any pending changes.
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
    }
}
