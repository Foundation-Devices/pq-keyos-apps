// Build with rustc -O --edition=2021 tools/host_check.rs
#[path = "../src/ring.rs"]
mod ring;
#[path = "../../SHRINCS/src/shrincs.rs"]
mod shrincs;
fn main() {
    let dir = std::env::args()
        .nth(1)
        .expect("output directory for benchmark vectors");
    for p in [ring::BALANCED, ring::COMPACT, ring::BGS] {
        for i in 0..3u8 {
            let msg = shrincs::sha256(&[i]);
            let now = std::time::Instant::now();
            let s = ring::sign(p, &msg, &mut |_| Ok(())).unwrap();
            let secs = now.elapsed().as_secs_f64();
            assert!(ring::verify(p, &msg, &s.bytes, s.root));
            let mut bad = s.bytes.clone();
            *bad.last_mut().unwrap() ^= 1;
            assert!(!ring::verify(p, &msg, &bad, s.root));
            std::fs::write(format!("{dir}/{}-{i}.bin", p.bytes), &s.bytes).unwrap();
            println!(
                "{} sample {} {:.3}s bottom {:.3}s counter {} root {:02x?}",
                p.bytes, i, secs, s.bottom_seconds, s.counter, s.root
            );
        }
    }
}
