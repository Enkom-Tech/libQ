//! Fail-closed behaviour: every malformed header, out-of-range cost and bad input length returns
//! its typed error, and nothing is clamped or silently weakened.

use lib_q_pwhash::{
    ALG_TSMH1, DeviceClass, Error, HEADER_FIXED_LEN, HEADER_MAX_LEN, Header, Params, derive,
    derive_with_secret, limits,
};

const SALT: [u8; 16] = [0x42; 16];

fn small() -> Params {
    Params::new(8, 1, 1).expect("in range")
}

fn record_params() -> Params {
    Params::new(limits::RECORD_MIN_M_KIB, limits::RECORD_MIN_T, 1).expect("in range")
}

fn wide_ceiling() -> Params {
    Params::new(limits::MAX_M_KIB, limits::MAX_T, limits::MAX_P).expect("in range")
}

fn encoded(m_kib: u32, t: u32, p: u8, salt: &[u8]) -> Vec<u8> {
    let mut v = vec![ALG_TSMH1];
    v.extend_from_slice(&m_kib.to_le_bytes());
    v.extend_from_slice(&t.to_le_bytes());
    v.push(p);
    v.push(salt.len() as u8);
    v.extend_from_slice(salt);
    v
}

#[test]
fn params_out_of_range_are_refused() {
    for (m, t, p) in [
        (64, 1, 0),
        (64, 1, limits::MAX_P + 1),
        (64, 0, 1),
        (64, limits::MAX_T + 1, 1),
        (7, 1, 1),
        (31, 1, 4),
        (limits::MAX_M_KIB + 1, 1, 1),
    ] {
        assert_eq!(
            Params::new(m, t, p),
            Err(Error::CostOutOfRange),
            "({m}, {t}, {p})"
        );
    }
    assert!(Params::new(32, 1, 4).is_ok());
    assert!(Params::new(limits::MAX_M_KIB, limits::MAX_T, limits::MAX_P).is_ok());
}

#[test]
fn input_lengths_are_refused() {
    let p = small();
    let mut out = [0u8; 32];
    assert_eq!(
        derive(&p, b"pw", &[0; 15], b"c", &mut out),
        Err(Error::InvalidSalt)
    );
    assert_eq!(
        derive(&p, b"pw", &[0; 65], b"c", &mut out),
        Err(Error::InvalidSalt)
    );
    assert_eq!(
        derive(&p, b"pw", &SALT, b"", &mut out),
        Err(Error::InvalidContext)
    );
    assert_eq!(
        derive(&p, b"pw", &SALT, &[b'c'; 256], &mut out),
        Err(Error::InvalidContext)
    );
    assert_eq!(
        derive_with_secret(&p, b"pw", &SALT, &[0; 65], b"c", &mut out),
        Err(Error::InvalidSecret)
    );
    assert_eq!(
        derive(&p, b"pw", &SALT, b"c", &mut [0u8; 15]),
        Err(Error::InvalidOutputLength)
    );
    assert_eq!(
        derive(&p, b"pw", &SALT, b"c", &mut [0u8; 1025]),
        Err(Error::InvalidOutputLength)
    );
    // The boundaries themselves are accepted.
    assert!(derive(&p, b"pw", &[0; 64], &[b'c'; 255], &mut [0u8; 16]).is_ok());
    assert!(derive_with_secret(&p, b"", &[0; 16], &[0; 64], b"c", &mut [0u8; 1024]).is_ok());
}

#[test]
fn header_round_trips() {
    let h = Header::new(record_params(), &SALT).expect("valid");
    let bytes = h.encode();
    assert_eq!(bytes.len(), HEADER_FIXED_LEN + SALT.len());
    assert_eq!(
        bytes,
        encoded(limits::RECORD_MIN_M_KIB, limits::RECORD_MIN_T, 1, &SALT)
    );
    let back = Header::decode(&bytes, &wide_ceiling()).expect("decodes");
    assert_eq!(back, h);
    assert_eq!(back.salt(), SALT);
    assert_eq!(back.params(), record_params());
}

#[test]
fn unknown_algorithm_is_refused() {
    let mut bytes = encoded(limits::RECORD_MIN_M_KIB, 2, 1, &SALT);
    for alg in [0x00, 0x02, 0xFF] {
        bytes[0] = alg;
        assert_eq!(
            Header::decode(&bytes, &wide_ceiling()),
            Err(Error::UnknownAlgorithm(alg))
        );
    }
}

#[test]
fn malformed_headers_are_refused() {
    let good = encoded(limits::RECORD_MIN_M_KIB, 2, 1, &SALT);
    assert_eq!(
        Header::decode(&[], &wide_ceiling()),
        Err(Error::MalformedHeader)
    );
    for cut in 1..good.len() {
        assert_eq!(
            Header::decode(&good[..cut], &wide_ceiling()),
            Err(Error::MalformedHeader),
            "truncated to {cut}"
        );
    }
    let mut trailing = good.clone();
    trailing.push(0);
    assert_eq!(
        Header::decode(&trailing, &wide_ceiling()),
        Err(Error::MalformedHeader)
    );
    // Exactly the fixed prefix can only carry `salt_len == 0`, which is malformed: a header must
    // have room for a salt byte. (Review 9476: this case must be told apart from InvalidSalt.)
    let empty_salt = encoded(limits::RECORD_MIN_M_KIB, 2, 1, &[]);
    assert_eq!(empty_salt.len(), HEADER_FIXED_LEN);
    assert_eq!(
        Header::decode(&empty_salt, &wide_ceiling()),
        Err(Error::MalformedHeader)
    );
    let short_salt = encoded(limits::RECORD_MIN_M_KIB, 2, 1, &[0; 15]);
    assert_eq!(
        Header::decode(&short_salt, &wide_ceiling()),
        Err(Error::InvalidSalt)
    );
}

#[test]
fn stored_costs_out_of_range_below_floor_or_above_ceiling_are_refused() {
    let c = wide_ceiling();
    assert_eq!(
        Header::decode(&encoded(limits::RECORD_MIN_M_KIB, 2, 0, &SALT), &c),
        Err(Error::CostOutOfRange)
    );
    assert_eq!(
        Header::decode(&encoded(limits::RECORD_MIN_M_KIB, 0, 1, &SALT), &c),
        Err(Error::CostOutOfRange)
    );
    assert_eq!(
        Header::decode(&encoded(u32::MAX, 2, 1, &SALT), &c),
        Err(Error::CostOutOfRange)
    );
    assert_eq!(
        Header::decode(&encoded(limits::RECORD_MIN_M_KIB - 1, 2, 1, &SALT), &c),
        Err(Error::CostBelowFloor)
    );
    assert_eq!(
        Header::decode(&encoded(limits::RECORD_MIN_M_KIB, 1, 1, &SALT), &c),
        Err(Error::CostBelowFloor)
    );
    let phone = DeviceClass::Phone.ceiling();
    assert_eq!(
        Header::decode(&encoded(phone.m_kib() + 1, 2, 1, &SALT), &phone),
        Err(Error::CostAboveCeiling)
    );
    assert_eq!(
        Header::decode(&encoded(phone.m_kib(), phone.t() + 1, 1, &SALT), &phone),
        Err(Error::CostAboveCeiling)
    );
    assert!(Header::decode(&encoded(phone.m_kib(), phone.t(), 1, &SALT), &phone).is_ok());
    // A new record cannot be written below the floor either.
    assert_eq!(Header::new(small(), &SALT), Err(Error::CostBelowFloor));
}

#[test]
fn every_device_class_preset_is_a_valid_record_within_its_ceiling() {
    for class in [
        DeviceClass::Phone,
        DeviceClass::Desktop,
        DeviceClass::Server,
    ] {
        let p = class.params();
        assert_eq!(Params::new(p.m_kib(), p.t(), p.p()), Ok(p), "{class:?}");
        assert!(p.meets_record_floor(), "{class:?}");
        assert!(p.within(&class.ceiling()), "{class:?}");
        let h = Header::new(p, &SALT).expect("valid");
        assert_eq!(Header::decode(&h.encode(), &class.ceiling()), Ok(h));
    }
}

#[test]
fn rehash_only_ratchets_upward() {
    let h = Header::new(Params::new(32 * 1024, 2, 1).unwrap(), &SALT).unwrap();
    assert!(!h.needs_rehash(&h.params()));
    assert!(h.needs_rehash(&Params::new(64 * 1024, 2, 1).unwrap()));
    assert!(h.needs_rehash(&Params::new(32 * 1024, 3, 1).unwrap()));
    assert!(!h.needs_rehash(&Params::new(16 * 1024, 3, 1).unwrap()));
    assert!(!h.needs_rehash(&Params::new(64 * 1024, 1, 1).unwrap()));
}

#[test]
fn rehash_follows_the_target_lane_count() {
    // Lanes are outside the ratchet: memory and passes decide, and a lane-only change in either
    // direction re-derives.
    let h = Header::new(Params::new(32 * 1024, 2, 2).unwrap(), &SALT).unwrap();
    assert!(h.needs_rehash(&Params::new(32 * 1024, 2, 4).unwrap()));
    assert!(h.needs_rehash(&Params::new(32 * 1024, 2, 1).unwrap()));
    assert!(!h.needs_rehash(&Params::new(16 * 1024, 2, 4).unwrap()));
    assert!(!h.needs_rehash(&Params::new(32 * 1024, 1, 4).unwrap()));
}

#[test]
fn every_input_is_bound_into_the_output() {
    let base = |pw: &[u8], salt: &[u8], sec: &[u8], ctx: &[u8], p: Params, len: usize| {
        let mut out = vec![0u8; len];
        derive_with_secret(&p, pw, salt, sec, ctx, &mut out).unwrap();
        out
    };
    let p = Params::new(16, 1, 1).unwrap();
    let reference = base(b"pw", &SALT, b"", b"ctx", p, 32);
    let variants = [
        base(b"pW", &SALT, b"", b"ctx", p, 32),
        base(b"pw", &[0x43; 16], b"", b"ctx", p, 32),
        base(b"pw", &SALT, b"k", b"ctx", p, 32),
        base(b"pw", &SALT, b"", b"ctX", p, 32),
        base(
            b"pw",
            &SALT,
            b"",
            b"ctx",
            Params::new(20, 1, 1).unwrap(),
            32,
        ),
        base(
            b"pw",
            &SALT,
            b"",
            b"ctx",
            Params::new(16, 2, 1).unwrap(),
            32,
        ),
        base(
            b"pw",
            &SALT,
            b"",
            b"ctx",
            Params::new(16, 1, 2).unwrap(),
            32,
        ),
        base(b"pw", &SALT, b"", b"ctx", p, 33)[..32].to_vec(),
    ];
    for (i, v) in variants.iter().enumerate() {
        assert_ne!(*v, reference, "variant {i} did not change the output");
    }
    // Length-prefixing: moving a byte between password and context changes the output.
    assert_ne!(
        base(b"pwc", &SALT, b"", b"tx", p, 32),
        base(b"pw", &SALT, b"", b"ctx", p, 32)
    );
}

#[test]
fn header_derive_equals_direct_derive() {
    let p = record_params();
    let h = Header::new(p, &SALT).unwrap();
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    h.derive(b"pw", b"", b"ctx", &mut a).unwrap();
    derive(&p, b"pw", &SALT, b"ctx", &mut b).unwrap();
    assert_eq!(a, b);
}

#[test]
fn encoded_len_matches_the_encoding() {
    for salt_len in [16usize, 64] {
        let salt = vec![0x42u8; salt_len];
        let h = Header::new(record_params(), &salt).expect("valid");
        assert_eq!(h.encoded_len(), h.encode().len(), "salt {salt_len}");
        assert_eq!(h.encoded_len(), HEADER_FIXED_LEN + salt_len);
    }
}

#[test]
fn public_limits_are_pinned() {
    // Literal values, so a mutation of the arithmetic that defines them is caught rather than
    // silently followed.
    assert_eq!(HEADER_MAX_LEN, 75);
    assert_eq!(limits::MAX_M_KIB, 4 * 1024 * 1024);
    assert_eq!(limits::RECORD_MIN_M_KIB, 16 * 1024);

    // The largest memory is accepted; one KiB more is refused.
    assert!(Params::new(4 * 1024 * 1024, 1, 1).is_ok());
    assert_eq!(
        Params::new(4 * 1024 * 1024 + 1, 1, 1),
        Err(Error::CostOutOfRange)
    );

    // The record floor: 16384 KiB is a valid stored record, 16383 KiB is below the floor.
    let c = wide_ceiling();
    assert!(Header::decode(&encoded(16 * 1024, 2, 1, &SALT), &c).is_ok());
    assert_eq!(
        Header::decode(&encoded(16 * 1024 - 1, 2, 1, &SALT), &c),
        Err(Error::CostBelowFloor)
    );
}

#[test]
fn errors_render_their_message() {
    assert_eq!(
        Error::MalformedHeader.to_string(),
        "malformed password-hash header"
    );
    assert_eq!(
        Error::CostBelowFloor.to_string(),
        "stored cost parameters are below the floor"
    );
}

#[test]
fn header_debug_names_the_fields_and_hides_the_salt() {
    let salt = [0xABu8; 16];
    let h = Header::new(record_params(), &salt).unwrap();
    let debug = format!("{h:?}");
    assert!(debug.contains("salt_len"), "{debug}");
    assert!(!debug.contains("171"), "debug leaked salt bytes: {debug}");
    assert!(!debug.contains("ab"), "debug leaked salt bytes: {debug}");
}

#[test]
fn ceilings_are_four_times_the_presets() {
    // Literal presets and ceilings: a mutation of `ceiling`'s arithmetic must fail here rather
    // than be mirrored by the test's own expression.
    let cases = [
        (DeviceClass::Phone, 64 * 1024, 2u32),
        (DeviceClass::Desktop, 128 * 1024, 2u32),
        (DeviceClass::Server, 32 * 1024, 3u32),
    ];
    for (class, preset_m_kib, preset_t) in cases {
        let ceiling = class.ceiling();
        assert_eq!(ceiling.m_kib(), preset_m_kib * 4, "{class:?}");
        assert_eq!(ceiling.t(), preset_t * 4, "{class:?}");
        assert_eq!(ceiling.p(), 4, "{class:?}");
        assert!(
            Params::new(ceiling.m_kib(), ceiling.t(), ceiling.p()).is_ok(),
            "{class:?} ceiling is outside the accepted range"
        );
    }
}
