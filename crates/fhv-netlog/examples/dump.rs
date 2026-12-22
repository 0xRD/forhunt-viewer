//! Prints what is read from log lines on stdin, one JSON object per line:
//! to check the parsers against real logs.
use std::io::BufRead;

fn main() {
    let mut layout = fhv_netlog::Layout::default();
    for line in std::io::stdin().lock().split(b'\n') {
        let line = line.expect("stdin");
        let line = String::from_utf8_lossy(&line);
        let q = |s: &str| format!("{:?}", s);
        if line.starts_with('#') {
            layout.directive(&line);
            continue;
        }
        match fhv_netlog::parse_in(&layout, &line) {
            None => println!("null"),
            Some(r) => {
                let mut o = vec![format!("\"Product\":{}", q(r.product_name()))];
                if let Some(s) = r.stamp {
                    o.push(format!("\"Time\":{}", q(&s.text())));
                    o.push(format!(
                        "\"Zone\":{},\"Year\":{}",
                        s.offset.is_some(),
                        s.year
                    ));
                }
                for f in fhv_netlog::F::ALL {
                    if !r.get(*f).is_empty() {
                        o.push(format!("\"{}\":{}", f.name(), q(r.get(*f))));
                    }
                }
                let x: Vec<String> = r
                    .extra
                    .iter()
                    .map(|(k, v)| format!("{}:{}", q(k), q(v)))
                    .collect();
                println!("{{{},\"Fields\":{{{}}}}}", o.join(","), x.join(","));
            }
        }
    }
}
