//! Bugs found by the review of 0.13.0, kept from coming back.

mod common;

use std::path::Path;
use std::sync::Arc;

use fhv_engine::columns::Kind;
use fhv_engine::export::{Format, export};
use fhv_engine::filter::{Engine, Expr, Op, Pred, Target};
use fhv_engine::{OpenOptions, Rows, Table};

fn open(dir: &Path, csv: &[u8]) -> Arc<Table> {
    let p = dir.join("t.csv");
    std::fs::write(&p, csv).unwrap();
    let mut o = OpenOptions::new(dir.join("cache"));
    o.use_cache = false;
    let t = Table::open(&p, o).unwrap();
    t.build().unwrap();
    Arc::new(t)
}

fn count(e: &Engine, target: Target, op: Op) -> u64 {
    e.eval(&Expr::Pred(Pred {
        target,
        op,
        case_sensitive: false,
    }))
    .unwrap()
    .len()
}

#[test]
fn read_error_does_not_leave_old_rows_under_new_numbers() {
    let d = tempfile::tempdir().unwrap();
    let mut s = String::from("Id,Text\n");
    for i in 0..2000 {
        s.push_str(&format!("{i},text number {i}\n"));
    }
    let t = open(d.path(), s.as_bytes());
    let mut rows = Rows::default();
    t.read_rows(0..10, &mut rows).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(d.path().join("t.csv"))
        .unwrap()
        .set_len(1000)
        .unwrap();
    let r = t.read_rows(1500..1510, &mut rows);
    assert!(r.is_err());
    assert_ne!(rows.cell(1500, 0), "0", "row 1500 shows row 0's cells");
}

fn dmy(n: usize, turn: usize) -> String {
    let mut s = String::from("Date,Msg\n");
    for i in 0..n {
        let day = if i < turn { 1 + i % 12 } else { 13 + i % 15 };
        s.push_str(&format!("{day:02}/03/2024 10:00:00,m{i}\n"));
    }
    s
}

#[test]
fn day_month_order_looks_past_the_first_ten_thousand_rows() {
    for n in [15_000usize, 19_999, 30_000] {
        let d = tempfile::tempdir().unwrap();
        let t = open(d.path(), dmy(n, 11_000).as_bytes());
        let e = Engine::new(t.clone());
        assert_eq!(e.unparsable(0).unwrap().1, 0, "n={n}");
    }
}

#[test]
fn versions_are_not_dates() {
    for vals in [
        ["6.1.7601", "6.3.9600"],
        ["10.0.7601", "6.1.7600"],
        ["1.2.2015", "3.4.2019"],
    ] {
        let d = tempfile::tempdir().unwrap();
        let mut s = String::from("Host,OSVersion\n");
        for i in 0..100 {
            s.push_str(&format!("h{i},{}\n", vals[i % 2]));
        }
        let t = open(d.path(), s.as_bytes());
        let e = Engine::new(t.clone());
        if vals[0] != "1.2.2015" {
            assert!(!matches!(e.kind(1), Kind::Time(_)), "{vals:?}");
        }
    }
}

#[test]
fn filter_to_the_shown_value_finds_the_row_with_invalid_utf8() {
    let d = tempfile::tempdir().unwrap();
    let mut s = b"Id,Path\n".to_vec();
    for i in 0..200_000 {
        s.extend(format!("{i},C:\\dir{i}\\caf").as_bytes());
        s.extend(if i == 190_000 {
            &b"\xE9.exe\n"[..]
        } else {
            &"é.exe\n".as_bytes()[..]
        });
    }
    let t = open(d.path(), &s);
    let shown = t.row_fields(190_000).unwrap()[1].clone();
    let e = Engine::new(t.clone());
    let got = (
        count(&e, Target::Column(1), Op::Equals(shown.clone())),
        count(&e, Target::Column(1), Op::In(vec![shown.clone()])),
        count(&e, Target::Column(1), Op::NotEquals(shown.clone())),
    );
    assert_eq!(got, (1, 1, 199_999));
}

#[test]
fn long_literal_regex_equals_naive() {
    let d = tempfile::tempdir().unwrap();
    for lead in ["", "a", "ab"] {
        let lit = format!("{lead}{}", "é".repeat(60));
        let mut s = String::from("Id,Text\n");
        for i in 0..3000 {
            s.push_str(&format!(
                "{i},row {i} {}\n",
                if i % 10 == 0 { &lit } else { "none" }
            ));
        }
        let t = open(d.path(), s.as_bytes());
        let e = Engine::new(t);
        for target in [Target::Column(1), Target::Any] {
            for cs in [false, true] {
                let p = Pred {
                    target: target.clone(),
                    op: Op::Regex(lit.clone()),
                    case_sensitive: cs,
                };
                let n = e.eval(&Expr::Pred(p)).unwrap().len();
                assert_eq!(n, 300, "lead={lead:?} {target:?} cs={cs}");
            }
        }
    }
}

#[test]
fn export_of_one_column_keeps_blank_rows() {
    let d = tempfile::tempdir().unwrap();
    let t = open(d.path(), b"Id,User\n1,a\n2,\n3,b\n4,\n");
    let mut out = Vec::new();
    export(&t, &[0, 1, 2, 3], &[1], Format::Csv, &mut out).unwrap();
    let d2 = tempfile::tempdir().unwrap();
    let back = open(d2.path(), &out);
    assert_eq!(back.row_count(), 4, "rows after reopening the export");
}

#[test]
fn text_sort_survives_a_replaced_file() {
    let d = tempfile::tempdir().unwrap();
    let mut s = String::from("Id,Text\n");
    for i in 0..5000 {
        s.push_str(&format!(
            "{i},common prefix longer than a key {:05}\n",
            (i * 7919) % 5000
        ));
    }
    let t = open(d.path(), s.as_bytes());
    let new = d.path().join("new.csv");
    std::fs::write(&new, "Id,Text\n1,x\n").unwrap();
    std::fs::rename(&new, d.path().join("t.csv")).unwrap();
    let e = Engine::new(t.clone());
    let q = fhv_engine::Query {
        filter: None,
        sort: vec![fhv_engine::SortKey {
            col: 1,
            desc: false,
        }],
    };
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        fhv_engine::view::run(&e, &q)
    }));
    match r {
        Err(_) => panic!("sort panicked"),
        Ok(Err(_)) => {}
        Ok(Ok(v)) => {
            let first = v.row_at(0).unwrap();
            assert_eq!((first * 7919) % 5000, 0, "wrong order");
        }
    }
}

#[test]
fn text_sort_after_a_replaced_file_of_the_same_length() {
    let d = tempfile::tempdir().unwrap();
    let body = |m: usize| {
        let mut s = String::from("Id,Text\n");
        for i in 0..5000 {
            s.push_str(&format!(
                "{i:05},common prefix longer than a key {:05}\n",
                (i * m) % 5000
            ));
        }
        s
    };
    let t = open(d.path(), body(7919).as_bytes());
    let new = d.path().join("new.csv");
    std::fs::write(&new, body(3331)).unwrap();
    std::fs::rename(&new, d.path().join("t.csv")).unwrap();
    let e = Engine::new(t.clone());
    let q = fhv_engine::Query {
        filter: None,
        sort: vec![fhv_engine::SortKey {
            col: 1,
            desc: false,
        }],
    };
    let v = fhv_engine::view::run(&e, &q).unwrap();
    let shown: Vec<String> = v
        .iter()
        .take(4)
        .map(|r| t.row_fields(r as u64).unwrap()[1].clone())
        .collect();
    let mut want = shown.clone();
    want.sort();
    assert_eq!(shown, want, "ascending sort");
}
