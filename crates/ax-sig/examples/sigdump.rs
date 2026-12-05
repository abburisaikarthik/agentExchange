//! Print the signature of each record and variant in the test fixture.
fn main() {
    let path = std::env::args().nth(1).expect("fixture path");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    for r in v["records"].as_array().unwrap() {
        println!("===== {}", r["id"].as_str().unwrap());
        let show = |t: &str, tag: &str| {
            let s = ax_sig::signature(t);
            println!("  [{tag}] {:?}", s.ecosystem);
            for k in s.keys {
                println!("    {:?} {}", k.level, k.text);
            }
        };
        show(r["text"].as_str().unwrap(), "rec");
        for x in r["variants"].as_array().unwrap() {
            show(x.as_str().unwrap(), "var");
        }
    }
    for n in v["negatives"].as_array().unwrap() {
        let s = ax_sig::signature(n.as_str().unwrap());
        println!(
            "NEG {:?}",
            s.keys
                .iter()
                .filter(|k| k.level == ax_sig::Level::Exact)
                .map(|k| &k.text)
                .collect::<Vec<_>>()
        );
    }
}
