//! Q-SLIMS QRUL rule table and fail-closed VM (no_std, no allocator).
//!
//! This crate is the byte-for-byte Rust counterpart of `go/internal/rules`.
//! A QRUL table is:
//!
//! ```text
//! table  = "QRUL" ‖ ver u8 ‖ count u16 ‖ instr*
//! instr  = op u8 ‖ sensor u8 ‖ cmp u8 ‖ act u8 ‖ aop u8 ‖ thr i32 ‖ val i32
//! ```
//!
//! All fields are big endian and all numbers are fixed point ×100 (`45` → `4500`).
//! The node never parses the rule language: it decodes these bytes, optionally
//! validates them, and runs [`Table::step`] once per control period.
//!
//! Semantics match the Go VM exactly:
//!
//! * sensors `1..=7` (T, pH, DO, RPM, OD, P, heartbeat.lost),
//! * comparisons `1..=6` (`<`, `<=`, `>`, `>=`, `==`, `!=`),
//! * actuators `1..=5` (heater, base, valve, agitator, SAFE_STATE),
//! * assignment ops `1..=3` (`=`, `+=`, `-=`),
//! * unknown sensor, comparison or actuator fails closed to SAFE_STATE for
//!   every rule evaluation, even when no sensor readings are present,
//! * a missing reading (`ok == false`) skips that rule,
//! * unknown assignment op fails closed only if the rule's condition hits,
//! * rules run in table byte order and later rules see earlier actuator changes,
//! * actuators are clamped after every change: heater/base/valve `0..=10000`,
//!   agitator `0..=120000`,
//! * a rule whose condition hits but leaves the actuator unchanged (already at
//!   the value/limit) does **not** count as a fire and is not reported,
//! * `SAFE_STATE` hits are reported as safe fires and set [`StepOutput::safe_state`].
//!
//! Zero `unsafe`, zero dependencies, zero allocation.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![forbid(unsafe_op_in_unsafe_fn)]

use core::fmt;

/// QRUL table magic bytes.
pub const MAGIC: [u8; 4] = *b"QRUL";
/// Header length: magic(4) + version(1) + count(2).
pub const HEADER_LEN: usize = 7;
/// Encoded length of one instruction.
pub const INSTR_LEN: usize = 13;
/// Maximum number of rules a decoded [`Table`] can hold.
///
/// Go's `count` is a `u16`, but a no-allocation node needs a fixed upper bound.
/// 128 rules is 1.7 KiB of table bytes and comfortably covers laboratory
/// rulebooks; larger pushed tables are rejected by [`Table::decode`].
pub const MAX_RULES: usize = 128;
/// Fixed-point scale factor (×100).
pub const SCALE: i32 = 100;

/// Sensors, matching Go `rules.Sensor` constants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Sensor {
    /// Temperature (°C).
    T = 1,
    /// pH.
    Ph = 2,
    /// Dissolved oxygen (%).
    Do = 3,
    /// Agitator speed (rpm).
    Rpm = 4,
    /// Optical density.
    Od = 5,
    /// Pressure.
    P = 6,
    /// Seconds since last heartbeat.
    Hb = 7,
}

impl Sensor {
    /// Decode a raw sensor byte; `None` for anything outside `1..=7`.
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::T),
            2 => Some(Self::Ph),
            3 => Some(Self::Do),
            4 => Some(Self::Rpm),
            5 => Some(Self::Od),
            6 => Some(Self::P),
            7 => Some(Self::Hb),
            _ => None,
        }
    }

    /// Raw bytecode value.
    pub const fn raw(self) -> u8 {
        self as u8
    }

    /// Short label (matching Go `rules.sensorShort`).
    pub const fn short(self) -> &'static str {
        match self {
            Self::T => "t",
            Self::Ph => "ph",
            Self::Do => "do",
            Self::Rpm => "rpm",
            Self::Od => "od",
            Self::P => "p",
            Self::Hb => "hb",
        }
    }

    /// Display key (matching Go `rules.SensorKey`).
    pub const fn key(self) -> &'static str {
        match self {
            Self::T => "T",
            Self::Ph => "pH",
            Self::Do => "DO",
            Self::Rpm => "RPM",
            Self::Od => "OD",
            Self::P => "P",
            Self::Hb => "heartbeat.lost",
        }
    }
}

/// Actuators, matching Go `rules.Act` constants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Act {
    /// Heater duty, clamp `0..=10000`.
    Heater = 1,
    /// Pump base, clamp `0..=10000`.
    Base = 2,
    /// O₂ valve, clamp `0..=10000`.
    Valve = 3,
    /// Agitator speed, clamp `0..=120000`.
    Agitator = 4,
    /// SAFE_STATE (no operand, no actuator change).
    Safe = 5,
}

impl Act {
    /// Decode a raw actuator byte; `None` for anything outside `1..=5`.
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Heater),
            2 => Some(Self::Base),
            3 => Some(Self::Valve),
            4 => Some(Self::Agitator),
            5 => Some(Self::Safe),
            _ => None,
        }
    }

    /// Raw bytecode value.
    pub const fn raw(self) -> u8 {
        self as u8
    }

    /// Inclusive `(min, max)` actuator limits; `None` for [`Act::Safe`].
    pub const fn limits(self) -> Option<(i32, i32)> {
        match self {
            Self::Heater | Self::Base | Self::Valve => Some((0, 100 * SCALE)),
            Self::Agitator => Some((0, 1200 * SCALE)),
            Self::Safe => None,
        }
    }
}

/// Comparisons, matching Go `rules.Cmp` constants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Cmp {
    /// `<`
    Lt = 1,
    /// `<=`
    Le = 2,
    /// `>`
    Gt = 3,
    /// `>=`
    Ge = 4,
    /// `==`
    Eq = 5,
    /// `!=`
    Ne = 6,
}

impl Cmp {
    /// Decode a raw comparison byte; `None` for anything outside `1..=6`.
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Lt),
            2 => Some(Self::Le),
            3 => Some(Self::Gt),
            4 => Some(Self::Ge),
            5 => Some(Self::Eq),
            6 => Some(Self::Ne),
            _ => None,
        }
    }

    /// Raw bytecode value.
    pub const fn raw(self) -> u8 {
        self as u8
    }

    /// Symbol matching Go `rules.cmpSym`.
    pub const fn symbol(self) -> &'static str {
        match self {
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
            Self::Eq => "==",
            Self::Ne => "!=",
        }
    }
}

/// Assignment operations, matching Go `rules.Aop` constants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Aop {
    /// `=`
    Set = 1,
    /// `+=`
    Add = 2,
    /// `-=`
    Sub = 3,
}

impl Aop {
    /// Decode a raw assignment byte; `None` for anything outside `1..=3`.
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Set),
            2 => Some(Self::Add),
            3 => Some(Self::Sub),
            _ => None,
        }
    }

    /// Raw bytecode value.
    pub const fn raw(self) -> u8 {
        self as u8
    }

    /// Symbol matching Go `rules.aopSym`.
    pub const fn symbol(self) -> &'static str {
        match self {
            Self::Set => "=",
            Self::Add => "+=",
            Self::Sub => "-=",
        }
    }
}

/// One 13-byte QRUL instruction. Fields are kept raw so a decoded corrupted
/// table still reaches the VM and fails closed exactly like Go does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Instr {
    /// Rule opcode (`R<op>`, 1..=255; 0 is accepted by decode, like Go).
    pub op: u8,
    /// Sensor byte (`1..=7` valid).
    pub sensor: u8,
    /// Comparison byte (`1..=6` valid).
    pub cmp: u8,
    /// Actuator byte (`1..=5` valid; 5 = SAFE_STATE).
    pub act: u8,
    /// Assignment byte (`1..=3` valid, ignored for SAFE_STATE).
    pub aop: u8,
    /// Fixed-point threshold (×100).
    pub thr: i32,
    /// Fixed-point operand (×100).
    pub val: i32,
}

impl Instr {
    /// All-zero instruction, used only to initialise fixed storage.
    pub const ZERO: Self = Self {
        op: 0,
        sensor: 0,
        cmp: 0,
        act: 0,
        aop: 0,
        thr: 0,
        val: 0,
    };

    /// Construct an instruction from raw fields.
    pub const fn new(op: u8, sensor: u8, cmp: u8, act: u8, aop: u8, thr: i32, val: i32) -> Self {
        Self {
            op,
            sensor,
            cmp,
            act,
            aop,
            thr,
            val,
        }
    }

    /// Typed sensor if the byte is valid.
    pub const fn sensor_enum(&self) -> Option<Sensor> {
        Sensor::from_raw(self.sensor)
    }

    /// Typed comparison if the byte is valid.
    pub const fn cmp_enum(&self) -> Option<Cmp> {
        Cmp::from_raw(self.cmp)
    }

    /// Typed actuator if the byte is valid.
    pub const fn act_enum(&self) -> Option<Act> {
        Act::from_raw(self.act)
    }

    /// Typed assignment if the byte is valid.
    pub const fn aop_enum(&self) -> Option<Aop> {
        Aop::from_raw(self.aop)
    }
}

/// Errors from [`Table::decode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// Fewer than [`HEADER_LEN`] bytes.
    TooShort {
        /// Number of bytes supplied.
        got: usize,
    },
    /// First four bytes are not `"QRUL"`.
    BadMagic,
    /// Rule count exceeds [`MAX_RULES`].
    TooManyRules {
        /// Count field from the header.
        count: usize,
        /// Maximum supported rules.
        max: usize,
    },
    /// Byte length does not equal `7 + count * 13`.
    LengthMismatch {
        /// Count field from the header.
        count: usize,
        /// Required byte length.
        expected: usize,
        /// Supplied byte length.
        got: usize,
    },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { got } => write!(f, "qrul: table too short ({got} < {HEADER_LEN})"),
            Self::BadMagic => f.write_str("qrul: not a rule table (bad magic)"),
            Self::TooManyRules { count, max } => {
                write!(f, "qrul: too many rules ({count} > {max})")
            }
            Self::LengthMismatch {
                count,
                expected,
                got,
            } => write!(
                f,
                "qrul: table length mismatch (count {count} needs {expected}, got {got})"
            ),
        }
    }
}

impl core::error::Error for DecodeError {}

/// Errors from [`Table::encode_into`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncodeError {
    /// Output buffer is smaller than [`Table::encoded_len`].
    BufferTooSmall {
        /// Required bytes.
        needed: usize,
        /// Buffer length supplied.
        got: usize,
    },
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooSmall { needed, got } => {
                write!(f, "qrul: encode buffer too small ({got} < {needed})")
            }
        }
    }
}

impl core::error::Error for EncodeError {}

/// First problem found by [`Table::validate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValidationError {
    /// Rule has an unknown sensor byte.
    InvalidSensor {
        /// Zero-based rule index in the table.
        rule: usize,
        /// Raw sensor byte.
        value: u8,
    },
    /// Rule has an unknown comparison byte.
    InvalidCmp {
        /// Zero-based rule index in the table.
        rule: usize,
        /// Raw comparison byte.
        value: u8,
    },
    /// Rule has an unknown actuator byte.
    InvalidAct {
        /// Zero-based rule index in the table.
        rule: usize,
        /// Raw actuator byte.
        value: u8,
    },
    /// Non-SAFE_STATE rule has an unknown assignment byte.
    InvalidAop {
        /// Zero-based rule index in the table.
        rule: usize,
        /// Raw assignment byte.
        value: u8,
    },
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSensor { rule, value } => {
                write!(f, "qrul: rule {rule}: invalid sensor {value}")
            }
            Self::InvalidCmp { rule, value } => {
                write!(f, "qrul: rule {rule}: invalid cmp {value}")
            }
            Self::InvalidAct { rule, value } => {
                write!(f, "qrul: rule {rule}: invalid actuator {value}")
            }
            Self::InvalidAop { rule, value } => {
                write!(f, "qrul: rule {rule}: invalid aop {value}")
            }
        }
    }
}

impl core::error::Error for ValidationError {}

/// A decoded QRUL rule table with fixed inline storage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Table {
    version: u8,
    len: u16,
    rules: [Instr; MAX_RULES],
}

impl Table {
    /// Decode `bytes` into a table. Mirrors Go `rules.Decode`: magic and exact
    /// length are enforced; unknown instruction fields are **not** rejected
    /// here so [`Table::step`] can fail closed on them like the Go VM.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() < HEADER_LEN {
            return Err(DecodeError::TooShort { got: bytes.len() });
        }
        if bytes[0..4] != MAGIC {
            return Err(DecodeError::BadMagic);
        }
        let version = bytes[4];
        let count = u16::from_be_bytes([bytes[5], bytes[6]]) as usize;
        if count > MAX_RULES {
            return Err(DecodeError::TooManyRules {
                count,
                max: MAX_RULES,
            });
        }
        let expected = HEADER_LEN + count * INSTR_LEN;
        if bytes.len() != expected {
            return Err(DecodeError::LengthMismatch {
                count,
                expected,
                got: bytes.len(),
            });
        }
        let mut rules = [Instr::ZERO; MAX_RULES];
        for (i, slot) in rules.iter_mut().enumerate().take(count) {
            let p = &bytes[HEADER_LEN + i * INSTR_LEN..HEADER_LEN + (i + 1) * INSTR_LEN];
            *slot = Instr {
                op: p[0],
                sensor: p[1],
                cmp: p[2],
                act: p[3],
                aop: p[4],
                thr: i32::from_be_bytes([p[5], p[6], p[7], p[8]]),
                val: i32::from_be_bytes([p[9], p[10], p[11], p[12]]),
            };
        }
        Ok(Self {
            version,
            len: count as u16,
            rules,
        })
    }

    /// Table version byte (preserved verbatim; Go does not reject versions).
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// Number of rules in the table.
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// True when the table has no rules.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Borrow the decoded rules in table byte order.
    pub fn rules(&self) -> &[Instr] {
        &self.rules[..self.len as usize]
    }

    /// Byte length of the canonical encoding.
    pub const fn encoded_len(&self) -> usize {
        HEADER_LEN + (self.len as usize) * INSTR_LEN
    }

    /// Encode back to canonical QRUL bytes (big endian). Returns bytes written.
    pub fn encode_into(&self, out: &mut [u8]) -> Result<usize, EncodeError> {
        let needed = self.encoded_len();
        if out.len() < needed {
            return Err(EncodeError::BufferTooSmall {
                needed,
                got: out.len(),
            });
        }
        out[0..4].copy_from_slice(&MAGIC);
        out[4] = self.version;
        out[5..7].copy_from_slice(&self.len.to_be_bytes());
        for (i, r) in self.rules().iter().enumerate() {
            let p = &mut out[HEADER_LEN + i * INSTR_LEN..HEADER_LEN + (i + 1) * INSTR_LEN];
            p[0] = r.op;
            p[1] = r.sensor;
            p[2] = r.cmp;
            p[3] = r.act;
            p[4] = r.aop;
            p[5..9].copy_from_slice(&r.thr.to_be_bytes());
            p[9..13].copy_from_slice(&r.val.to_be_bytes());
        }
        Ok(needed)
    }

    /// Check every instruction field for recognised codes.
    ///
    /// [`Table::step`] already fails closed on bad fields at runtime; this is
    /// for the firmware's table loader to reject bad tables early (e.g. before
    /// latching a new signed table). Mirrors what the Go parser/compiler
    /// guarantees for locally-built tables. A `SAFE_STATE` rule's `aop`/`val`
    /// are ignored, matching the Go VM.
    pub fn validate(&self) -> Result<(), ValidationError> {
        for (i, r) in self.rules().iter().enumerate() {
            if Sensor::from_raw(r.sensor).is_none() {
                return Err(ValidationError::InvalidSensor {
                    rule: i,
                    value: r.sensor,
                });
            }
            if Cmp::from_raw(r.cmp).is_none() {
                return Err(ValidationError::InvalidCmp {
                    rule: i,
                    value: r.cmp,
                });
            }
            let act = match Act::from_raw(r.act) {
                Some(a) => a,
                None => {
                    return Err(ValidationError::InvalidAct {
                        rule: i,
                        value: r.act,
                    })
                }
            };
            if act != Act::Safe && Aop::from_raw(r.aop).is_none() {
                return Err(ValidationError::InvalidAop {
                    rule: i,
                    value: r.aop,
                });
            }
        }
        Ok(())
    }

    /// Run the table once, exactly like Go `(*rules.Table).Eval`.
    ///
    /// `readings` carries fixed-point values with per-sensor "known" flags;
    /// `acts` is updated in place as rules fire. Fires are returned in rule
    /// order. Fires whose actuator change was clamped to the old value are
    /// omitted, matching Go. If any rule fails closed or hits `SAFE_STATE`,
    /// [`StepOutput::safe_state`] is set.
    pub fn step(&self, readings: &Readings, acts: &mut Actuators) -> StepOutput {
        let mut out = StepOutput::new();
        for r in self.rules() {
            // Go: unknown sensor/cmp/act is checked before readings, so a
            // corrupted table always fails closed even with no sensor data.
            if Sensor::from_raw(r.sensor).is_none()
                || Cmp::from_raw(r.cmp).is_none()
                || Act::from_raw(r.act).is_none()
            {
                out.push_safe(r.op);
                continue;
            }
            let sensor = r.sensor as usize;
            if !readings.known[sensor] {
                continue;
            }
            let v = readings.values[sensor];
            let hit = match r.cmp {
                1 => v < r.thr,  // LT
                2 => v <= r.thr, // LE
                3 => v > r.thr,  // GT
                4 => v >= r.thr, // GE
                5 => v == r.thr, // EQ
                6 => v != r.thr, // NE
                _ => false,      // unreachable: validated above
            };
            if !hit {
                continue;
            }
            if r.act == Act::Safe as u8 {
                out.push_safe(r.op);
                continue;
            }
            let act = r.act as usize;
            let old = acts.values[act];
            // Go int32 arithmetic wraps modulo 2^32; mirror that explicitly so
            // debug builds do not panic on overflow and values clamp identically.
            let raw_new = match r.aop {
                1 => r.val,                   // Set
                2 => old.wrapping_add(r.val), // Add
                3 => old.wrapping_sub(r.val), // Sub
                _ => {
                    out.push_safe(r.op);
                    continue;
                }
            };
            let (lo, hi) = match r.act {
                1..=3 => (0, 100 * SCALE), // Heater, Base, Valve
                4 => (0, 1200 * SCALE),    // Agitator
                _ => (0, 0),               // unreachable: Safe handled above
            };
            let new = if raw_new < lo {
                lo
            } else if raw_new > hi {
                hi
            } else {
                raw_new
            };
            if new == old {
                // Already at the clamp / already set: nothing happened.
                continue;
            }
            acts.values[act] = new;
            out.push(Fire {
                op: r.op,
                safe: false,
                act: r.act,
                old,
                new,
            });
        }
        out
    }
}

/// Fixed-point sensor readings indexed by sensor code (`1..=7`).
///
/// `known[s] == false` means no data and every rule reading that sensor is
/// skipped, matching Go `Readings.OK`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Readings {
    values: [i32; 8],
    known: [bool; 8],
}

impl Readings {
    /// Empty readings: no sensor is known, so no condition can hit.
    pub const fn new() -> Self {
        Self {
            values: [0; 8],
            known: [false; 8],
        }
    }

    /// Set a known sensor reading. Values are raw fixed-point ×100; no
    /// validation or clamping is applied (sensors are compared signed).
    pub fn set(&mut self, sensor: Sensor, value: i32) {
        let i = sensor as usize;
        self.values[i] = value;
        self.known[i] = true;
    }

    /// Set a reading by raw sensor byte; returns `false` if the byte is invalid.
    pub fn set_raw(&mut self, sensor: u8, value: i32) -> bool {
        match Sensor::from_raw(sensor) {
            Some(s) => {
                self.set(s, value);
                true
            }
            None => false,
        }
    }

    /// Read a sensor value if it is known.
    pub fn get(&self, sensor: Sensor) -> Option<i32> {
        let i = sensor as usize;
        if self.known[i] {
            Some(self.values[i])
        } else {
            None
        }
    }

    /// Mark a sensor as missing again.
    pub fn clear(&mut self, sensor: Sensor) {
        let i = sensor as usize;
        self.values[i] = 0;
        self.known[i] = false;
    }

    /// Clear all readings.
    pub fn clear_all(&mut self) {
        self.values = [0; 8];
        self.known = [false; 8];
    }
}

impl Default for Readings {
    fn default() -> Self {
        Self::new()
    }
}

/// Actuator state indexed by actuator code (`1..=5`); slot 0 is unused.
///
/// Values may start anywhere (rules clamp on write, mirroring Go's acts map).
/// Use [`Act::Safe`] only as an enum marker; SAFE_STATE has no stored value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Actuators {
    values: [i32; 6],
}

impl Actuators {
    /// All actuators at 0.
    pub const fn new() -> Self {
        Self { values: [0; 6] }
    }

    /// Current raw value for a typed actuator. For [`Act::Safe`] returns 0.
    pub fn get(&self, act: Act) -> i32 {
        self.values[act as usize]
    }

    /// Assign a raw value without clamping (initial-state / test helper).
    /// Subsequent [`Table::step`] calls clamp whenever they change the actuator.
    pub fn set(&mut self, act: Act, value: i32) {
        self.values[act as usize] = value;
    }

    /// Current value by raw actuator byte (`1..=4`); `None` otherwise.
    pub fn get_raw(&self, act: u8) -> Option<i32> {
        if (1..=4).contains(&act) {
            Some(self.values[act as usize])
        } else {
            None
        }
    }

    /// Set a raw actuator byte (`1..=4`) to a raw value; returns `false` for
    /// invalid bytes. Does not clamp: rules clamp on write just like Go.
    pub fn set_raw(&mut self, act: u8, value: i32) -> bool {
        if (1..=4).contains(&act) {
            self.values[act as usize] = value;
            true
        } else {
            false
        }
    }

    /// Raw `[0, heater, base, valve, agitator, _]` snapshot.
    pub fn as_array(&self) -> [i32; 6] {
        self.values
    }
}

impl Default for Actuators {
    fn default() -> Self {
        Self::new()
    }
}

/// One reported rule fire. `act == 0` and `safe == true` means SAFE_STATE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fire {
    /// Rule opcode byte (`R<op>`).
    pub op: u8,
    /// True for SAFE_STATE (explicit rule or fail-closed bad bytecode).
    pub safe: bool,
    /// Actuator byte that changed; `0` for safe fires (Go stores zero there too).
    pub act: u8,
    /// Previous actuator value.
    pub old: i32,
    /// Clamped new actuator value.
    pub new: i32,
}

impl Fire {
    /// All-zero fire used to initialise fixed storage.
    pub const ZERO: Self = Self {
        op: 0,
        safe: false,
        act: 0,
        old: 0,
        new: 0,
    };

    /// Typed actuator for non-safe fires; `None` for safe fires.
    pub const fn actuated(&self) -> Option<Act> {
        if self.safe {
            None
        } else {
            Act::from_raw(self.act)
        }
    }
}

/// Fixed inline list of fires produced by one [`Table::step`] (max [`MAX_RULES`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fires {
    items: [Fire; MAX_RULES],
    len: usize,
}

impl Fires {
    /// Empty fire list.
    pub const fn new() -> Self {
        Self {
            items: [Fire::ZERO; MAX_RULES],
            len: 0,
        }
    }

    /// Number of fires.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// True if nothing fired.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Fires in rule order.
    pub fn as_slice(&self) -> &[Fire] {
        &self.items[..self.len]
    }

    /// Iterator over fires in rule order.
    pub fn iter(&self) -> core::slice::Iter<'_, Fire> {
        self.as_slice().iter()
    }
}

impl Default for Fires {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> IntoIterator for &'a Fires {
    type Item = &'a Fire;
    type IntoIter = core::slice::Iter<'a, Fire>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Result of one table evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StepOutput {
    /// Fires in rule order.
    pub fires: Fires,
    /// Sticky-for-this-step SAFE_STATE indicator: true if any rule fired safe
    /// or failed closed. Callers latch this into their own safe state.
    pub safe_state: bool,
}

impl StepOutput {
    const fn new() -> Self {
        Self {
            fires: Fires::new(),
            safe_state: false,
        }
    }

    fn push(&mut self, f: Fire) {
        debug_assert!(self.fires.len < MAX_RULES);
        if self.fires.len < MAX_RULES {
            self.fires.items[self.fires.len] = f;
            self.fires.len += 1;
        }
    }

    fn push_safe(&mut self, op: u8) {
        self.safe_state = true;
        self.push(Fire {
            op,
            safe: true,
            act: 0,
            old: 0,
            new: 0,
        });
    }
}

impl Default for StepOutput {
    fn default() -> Self {
        Self::new()
    }
}
