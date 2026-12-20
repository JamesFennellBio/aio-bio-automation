//! API, decode/validate and error-path unit tests for the QRUL crate.

use qrul::{
    Act, Actuators, Aop, Cmp, DecodeError, EncodeError, Fire, Fires, Instr, Readings, Sensor,
    Table, ValidationError, HEADER_LEN, INSTR_LEN, MAX_RULES, SCALE,
};

fn raw_table(version: u8, rules: &[Instr]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(b"QRUL");
    b.push(version);
    b.extend_from_slice(&(rules.len() as u16).to_be_bytes());
    for r in rules {
        b.extend_from_slice(&[r.op, r.sensor, r.cmp, r.act, r.aop]);
        b.extend_from_slice(&r.thr.to_be_bytes());
        b.extend_from_slice(&r.val.to_be_bytes());
    }
    b
}

fn valid_instr(op: u8) -> Instr {
    Instr::new(op, 1, 1, 3, 2, 1000, 1)
}

#[test]
fn constants_match_go() {
    assert_eq!(&qrul::MAGIC, b"QRUL");
    assert_eq!(qrul::MAGIC.len(), 4);
    assert_eq!(HEADER_LEN, 7);
    assert_eq!(INSTR_LEN, 13);
    assert_eq!(SCALE, 100);
    assert_eq!(raw_table(1, &[]).len(), HEADER_LEN);
    assert_eq!(
        raw_table(1, &[valid_instr(1)]).len(),
        HEADER_LEN + INSTR_LEN
    );
    assert_eq!(Act::Heater.limits(), Some((0, 10_000)));
    assert_eq!(Act::Base.limits(), Some((0, 10_000)));
    assert_eq!(Act::Valve.limits(), Some((0, 10_000)));
    assert_eq!(Act::Agitator.limits(), Some((0, 120_000)));
    assert_eq!(Act::Safe.limits(), None);
}

#[test]
fn enum_round_trips_and_symbols() {
    for raw in 1..=7u8 {
        let s = Sensor::from_raw(raw).unwrap();
        assert_eq!(s.raw(), raw);
        assert!(!s.short().is_empty());
        assert!(!s.key().is_empty());
    }
    assert_eq!(Sensor::from_raw(0), None);
    assert_eq!(Sensor::from_raw(8), None);

    for raw in 1..=6u8 {
        let c = Cmp::from_raw(raw).unwrap();
        assert_eq!(c.raw(), raw);
        assert!(!c.symbol().is_empty());
    }
    assert_eq!(Cmp::from_raw(0), None);
    assert_eq!(Cmp::from_raw(7), None);

    for raw in 1..=5u8 {
        let a = Act::from_raw(raw).unwrap();
        assert_eq!(a.raw(), raw);
    }
    assert_eq!(Act::from_raw(0), None);
    assert_eq!(Act::from_raw(6), None);

    for raw in 1..=3u8 {
        let a = Aop::from_raw(raw).unwrap();
        assert_eq!(a.raw(), raw);
        assert!(!a.symbol().is_empty());
    }
    assert_eq!(Aop::from_raw(0), None);
    assert_eq!(Aop::from_raw(4), None);

    let i = Instr::new(7, 3, 1, 3, 2, 4500, 500);
    assert_eq!(i.sensor_enum(), Some(Sensor::Do));
    assert_eq!(i.cmp_enum(), Some(Cmp::Lt));
    assert_eq!(i.act_enum(), Some(Act::Valve));
    assert_eq!(i.aop_enum(), Some(Aop::Add));
    let bad = Instr::ZERO;
    assert_eq!(bad.sensor_enum(), None);
    assert_eq!(bad.cmp_enum(), None);
    assert_eq!(bad.act_enum(), None);
    assert_eq!(bad.aop_enum(), None);
}

#[test]
fn decode_error_paths() {
    assert_eq!(
        Table::decode(&[]).unwrap_err(),
        DecodeError::TooShort { got: 0 }
    );
    assert_eq!(
        Table::decode(b"QRUL\x01\x00").unwrap_err(),
        DecodeError::TooShort { got: 6 }
    );
    assert_eq!(
        Table::decode(b"NOPE\x01\x00\x00").unwrap_err(),
        DecodeError::BadMagic
    );
    // count 1 but no instruction bytes
    assert_eq!(
        Table::decode(b"QRUL\x01\x00\x01").unwrap_err(),
        DecodeError::LengthMismatch {
            count: 1,
            expected: 20,
            got: 7
        }
    );
    let mut good = raw_table(1, &[valid_instr(1)]);
    good.pop();
    assert_eq!(
        Table::decode(&good).unwrap_err(),
        DecodeError::LengthMismatch {
            count: 1,
            expected: 20,
            got: 19
        }
    );
    let mut extra = raw_table(1, &[valid_instr(1)]);
    extra.push(0xAA);
    assert_eq!(
        Table::decode(&extra).unwrap_err(),
        DecodeError::LengthMismatch {
            count: 1,
            expected: 20,
            got: 21
        }
    );

    // 129 rules: count/exact length are consistent but exceeds MAX_RULES.
    let many: Vec<Instr> = (1..=129).map(valid_instr).collect();
    let bytes = raw_table(1, &many);
    assert_eq!(
        Table::decode(&bytes).unwrap_err(),
        DecodeError::TooManyRules {
            count: 129,
            max: MAX_RULES
        }
    );

    // Count 0 is a valid empty table (Go Decode accepts it), any version.
    let empty = raw_table(3, &[]);
    let t = Table::decode(&empty).unwrap();
    assert_eq!(t.version(), 3);
    assert!(t.is_empty());
    assert_eq!(t.len(), 0);
    assert_eq!(t.rules(), &[]);
    assert_eq!(t.encoded_len(), HEADER_LEN);
    let out = t.step(&Readings::new(), &mut Actuators::new());
    assert!(out.fires.is_empty());
    assert!(!out.safe_state);

    // Display impls are harmless and non-empty.
    assert!(!format!("{}", DecodeError::BadMagic).is_empty());
}

#[test]
fn encode_into_errors_and_round_trip() {
    let bytes = raw_table(
        9,
        &[valid_instr(2), Instr::new(1, 2, 4, 4, 1, -50, 120_500)],
    );
    let t = Table::decode(&bytes).unwrap();
    assert_eq!(t.encoded_len(), bytes.len());
    let mut small = vec![0u8; bytes.len() - 1];
    assert_eq!(
        t.encode_into(&mut small).unwrap_err(),
        EncodeError::BufferTooSmall {
            needed: bytes.len(),
            got: bytes.len() - 1
        }
    );
    let mut big = vec![0xEEu8; bytes.len() + 4];
    let n = t.encode_into(&mut big).unwrap();
    assert_eq!(n, bytes.len());
    assert_eq!(&big[..n], bytes.as_slice());
    assert_eq!(&big[n..], &[0xEE; 4]);
    assert!(!format!("{}", EncodeError::BufferTooSmall { needed: 2, got: 1 }).is_empty());
}

#[test]
fn validate_reports_first_bad_field_like_a_loader() {
    let good = Table::decode(&raw_table(1, &[valid_instr(1), valid_instr(2)])).unwrap();
    assert_eq!(good.validate(), Ok(()));

    let bad_sensor = Table::decode(&raw_table(
        1,
        &[valid_instr(1), Instr::new(2, 8, 1, 1, 2, 0, 0)],
    ))
    .unwrap();
    assert_eq!(
        bad_sensor.validate(),
        Err(ValidationError::InvalidSensor { rule: 1, value: 8 })
    );
    let bad_cmp = Table::decode(&raw_table(1, &[Instr::new(1, 1, 7, 1, 2, 0, 0)])).unwrap();
    assert_eq!(
        bad_cmp.validate(),
        Err(ValidationError::InvalidCmp { rule: 0, value: 7 })
    );
    let bad_act = Table::decode(&raw_table(1, &[Instr::new(1, 1, 1, 6, 2, 0, 0)])).unwrap();
    assert_eq!(
        bad_act.validate(),
        Err(ValidationError::InvalidAct { rule: 0, value: 6 })
    );
    let bad_aop = Table::decode(&raw_table(1, &[Instr::new(1, 1, 1, 3, 0, 0, 0)])).unwrap();
    assert_eq!(
        bad_aop.validate(),
        Err(ValidationError::InvalidAop { rule: 0, value: 0 })
    );
    // SAFE_STATE ignores aop/val, exactly like the Go VM.
    let safe_bad_aop = Table::decode(&raw_table(1, &[Instr::new(1, 1, 1, 5, 9, 0, 0)])).unwrap();
    assert_eq!(safe_bad_aop.validate(), Ok(()));
    // Duplicate opcodes and op 0 are not decode/validate errors (Go Compile
    // rejects duplicates, but decoding a pushed table does not).
    let dupes = Table::decode(&raw_table(1, &[valid_instr(1), valid_instr(1)])).unwrap();
    assert_eq!(dupes.validate(), Ok(()));
    let op0 = Table::decode(&raw_table(1, &[valid_instr(0)])).unwrap();
    assert_eq!(op0.validate(), Ok(()));
    assert!(!format!("{}", ValidationError::InvalidAct { rule: 3, value: 9 }).is_empty());
}

#[test]
fn readings_and_actuators_helpers() {
    let mut r = Readings::new();
    assert_eq!(r, Readings::default());
    assert_eq!(r.get(Sensor::T), None);
    assert!(r.set_raw(1, 37_500));
    assert!(!r.set_raw(0, 1));
    assert!(!r.set_raw(8, 1));
    assert_eq!(r.get(Sensor::T), Some(37_500));
    assert_eq!(r.get(Sensor::Do), None);
    r.set(Sensor::Do, -5);
    assert_eq!(r.get(Sensor::Do), Some(-5));
    r.clear(Sensor::T);
    assert_eq!(r.get(Sensor::T), None);
    assert_eq!(r.get(Sensor::Do), Some(-5));
    r.clear_all();
    assert_eq!(r, Readings::new());

    let mut a = Actuators::new();
    assert_eq!(a, Actuators::default());
    assert_eq!(a.as_array(), [0; 6]);
    a.set(Act::Heater, 123);
    a.set(Act::Agitator, 120_000);
    assert_eq!(a.get(Act::Heater), 123);
    assert_eq!(a.get(Act::Agitator), 120_000);
    assert_eq!(a.get(Act::Safe), 0); // Safe has no stored channel
    assert!(a.set_raw(3, 999));
    assert_eq!(a.get_raw(3), Some(999));
    assert_eq!(a.get_raw(1), Some(123));
    assert_eq!(a.get_raw(0), None);
    assert_eq!(a.get_raw(4), Some(120_000));
    assert_eq!(a.get_raw(5), None);
    assert!(!a.set_raw(0, 1));
    assert!(!a.set_raw(5, 1));
    assert!(!a.set_raw(6, 1));
    assert_eq!(a.as_array(), [0, 123, 0, 999, 120_000, 0]);
}

#[test]
fn step_state_is_updated_across_periods_and_fire_helpers() {
    // R1: IF T < 1000 THEN valve += 1
    let t = Table::decode(&raw_table(1, &[Instr::new(1, 1, 1, 3, 2, 1000, 1)])).unwrap();
    let mut rd = Readings::new();
    rd.set(Sensor::T, 500);
    let mut acts = Actuators::new();
    for expected in 1..=3 {
        let out = t.step(&rd, &mut acts);
        assert_eq!(out.fires.len(), 1);
        let f = out.fires.as_slice()[0];
        assert_eq!((f.op, f.old, f.new), (1, expected - 1, expected));
        assert!(!f.safe);
        assert_eq!(f.actuated(), Some(Act::Valve));
        assert_eq!(acts.get(Act::Valve), expected);
        assert!(!out.safe_state);
    }
    // Stop firing once reading no longer hits; state persists.
    rd.set(Sensor::T, 1000); // LT boundary is strict
    let out = t.step(&rd, &mut acts);
    assert!(out.fires.is_empty());
    assert_eq!(acts.get(Act::Valve), 3);

    let fires = Fires::new();
    assert_eq!(fires, Fires::default());
    assert_eq!(fires.len(), 0);
    assert!(fires.is_empty());
    assert_eq!(fires.as_slice(), &[]);
    assert_eq!(fires.iter().count(), 0);
    let count = (&fires).into_iter().count();
    assert_eq!(count, 0);

    let safe_fire = Fire {
        op: 9,
        safe: true,
        act: 0,
        old: 0,
        new: 0,
    };
    assert_eq!(safe_fire.actuated(), None);
    assert_eq!(Fire::ZERO.actuated(), None);
}

#[test]
fn table_is_clone_eq_and_accepts_max_rules() {
    let rules: Vec<Instr> = (0..MAX_RULES as u8).map(|i| valid_instr(i + 1)).collect();
    let bytes = raw_table(255, &rules);
    let t = Table::decode(&bytes).unwrap();
    assert_eq!(t.len(), MAX_RULES);
    assert_eq!(t.version(), 255);
    assert_eq!(t.validate(), Ok(()));
    let t2 = t.clone();
    assert_eq!(t, t2);
    let mut rd = Readings::new();
    rd.set(Sensor::T, 0);
    let mut acts = Actuators::new();
    let out = t.step(&rd, &mut acts);
    // Every rule hits and moves valve by +1: 128 fires, final valve 128.
    assert_eq!(out.fires.len(), MAX_RULES);
    assert_eq!(acts.get(Act::Valve), MAX_RULES as i32);
    assert!(!out.safe_state);
    for (i, f) in out.fires.iter().enumerate() {
        assert_eq!(f.op, i as u8 + 1);
        assert_eq!((f.old, f.new), (i as i32, i as i32 + 1));
    }
    // Fires is Copy/Clone/Default and safe to reuse.
    let copy = out.fires;
    assert_eq!(copy, out.fires);
    assert_eq!(copy.iter().count(), MAX_RULES);
}
