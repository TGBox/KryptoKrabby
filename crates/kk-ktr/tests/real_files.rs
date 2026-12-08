//! Tests against the cost carrier files published on gkv-datenaustausch.de
//! (downloaded 2026-12-08, `tests/data`).

use chrono::NaiveDate;
use kk_auftrag::Ik;
use kk_ktr::{CostCarrierDirectory, KtrError};

const FILES: [&[u8]; 8] = [
    include_bytes!("data/AO05Q127.ke1"),
    include_bytes!("data/AO05Q426.ke3"),
    include_bytes!("data/BK05Q426.ke0"),
    include_bytes!("data/BN050526.ke0"),
    include_bytes!("data/EK05Q426.ke2"),
    include_bytes!("data/EK05Q426.ke3"),
    include_bytes!("data/IK05Q426.ke0"),
    include_bytes!("data/LK05Q226.ke0"),
];

fn day() -> NaiveDate {
    NaiveDate::from_ymd_opt(2026, 12, 8).unwrap()
}

fn ik(value: &str) -> Ik {
    value.parse().unwrap()
}

fn directory() -> CostCarrierDirectory {
    let mut dir = CostCarrierDirectory::new();
    for file in FILES {
        assert!(dir.load(file).unwrap() > 0);
    }
    dir
}

#[test]
fn loads_all_files() {
    assert!(directory().len() > 1000);
}

#[test]
fn routes_to_acceptance_point_email() {
    let dir = directory();
    // AZE Emmendingen, acceptance point with decryption authority for several BKKs.
    let route = dir.route(&ik("107436557"), day()).unwrap();
    assert_eq!(route.email, "inbox@tp5.arz-emmendingen.de");
    assert_eq!(route.charset, "I8");
    assert_eq!(route.physical.ik, ik("107436557"));
}

#[test]
fn resolves_cost_carrier_to_decrypting_point() {
    let dir = directory();
    // SECURVITA BKK links to AZE Emmendingen (VKG 03, delivery 07).
    let dav = dir
        .decrypting_point_for(&ik("101320032"), "22", "02", day())
        .unwrap();
    assert_eq!(dav, ik("107436557"));
    assert!(dir.route(&dav, day()).is_ok());
}

#[test]
fn every_decrypting_point_has_a_route() {
    let dir = directory();
    let mut missing = Vec::new();
    let mut checked = 0;
    for file in FILES {
        let text: String = file.iter().map(|&b| char::from(b)).collect();
        for seg in text.split('\'') {
            let seg = seg.trim();
            if let Some(rest) = seg.strip_prefix("VKG+03+") {
                let target = ik(&rest[..9]);
                checked += 1;
                if let Err(err) = dir.route(&target, day()) {
                    missing.push((target.to_string(), err));
                }
            }
        }
    }
    assert!(checked > 100);
    // Report instead of hiding gaps in the published data.
    for (target, err) in &missing {
        eprintln!("{target}: {err}");
    }
    assert!(
        missing.len() * 20 < checked,
        "{} of {checked} links without route",
        missing.len()
    );
}

#[test]
fn unknown_ik_is_reported() {
    let err = directory().route(&ik("999999999"), day()).unwrap_err();
    assert_eq!(err, KtrError::UnknownIk("999999999".to_owned()));
}
