mod heap;
mod ring;
#[path = "../../SHRINCS/src/shrincs.rs"]
mod shrincs;
mod theme;
use slint_keyos_platform::{app_ui2, slint::ComponentHandle};
use std::{
    cell::RefCell,
    rc::Rc,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    time::{Duration, Instant},
};
app_ui2!("Ring Bench");

const BALANCED_ROOT: ring::Node = [
    0x1b, 0xe0, 0x90, 0x64, 0x8b, 0xe3, 0xb5, 0x2f, 0x3b, 0x70, 0x2e, 0x90, 0x8c, 0x86, 0xa2, 0xe6,
];
const COMPACT_ROOT: ring::Node = [
    0x79, 0xf6, 0x1d, 0x32, 0x4c, 0xa0, 0xae, 0x6f, 0x5e, 0x82, 0x8a, 0xe8, 0x14, 0x38, 0x18, 0xef,
];

const BGS_ROOT: ring::Node = [
    0xe0, 0xee, 0x78, 0x56, 0x61, 0x9c, 0xc1, 0x0e, 0x9c, 0xfc, 0x6d, 0xd3, 0x11, 0x2f, 0xdc, 0xbf,
];

enum Event {
    Phase(String),
    Done(Result<String, &'static str>),
}
struct Job {
    rx: mpsc::Receiver<Event>,
    stop: Arc<AtomicBool>,
    start: Instant,
}
struct Sample {
    sign: f64,
    verify: f64,
    ring: f64,
    heap: usize,
}
fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(f64::total_cmp);
    v[v.len() / 2]
}
fn run(
    kind: i32,
    count: usize,
    tx: &mpsc::Sender<Event>,
    stop: &AtomicBool,
) -> Result<String, &'static str> {
    let (p, expected) = match kind {
        1 => (ring::COMPACT, COMPACT_ROOT),
        3 => (ring::BGS, BGS_ROOT),
        _ => (ring::BALANCED, BALANCED_ROOT),
    };
    let baseline = if kind == 2 {
        tx.send(Event::Phase("Preparing SHRINCS key".into())).ok();
        let shape = shrincs::FxmssStructure::new(shrincs::TreeShape::Balanced, 5)
            .map_err(|_| "Invalid baseline profile")?;
        Some(
            shrincs::shrincs_keygen(&[0x42; 48], shape)
                .map_err(|_| "Baseline key generation failed")?,
        )
    } else {
        None
    };
    #[cfg(target_os = "xous")]
    let mut last_yield = Instant::now();
    let mut samples = Vec::new();
    for i in 0..count {
        let message = shrincs::sha256(&[i as u8]);
        let mut last = "";
        let mut phase = |name: &'static str| {
            #[cfg(target_os = "xous")]
            if last_yield.elapsed() >= Duration::from_millis(16) {
                std::thread::sleep(Duration::from_millis(1));
                last_yield = Instant::now();
            }
            if stop.load(Ordering::Relaxed) {
                return Err("Run stopped");
            }
            if last != name {
                tx.send(Event::Phase(format!("{} of {} · {}", i + 1, count, name)))
                    .ok();
                last = name;
            }
            Ok(())
        };
        phase("Signing")?;
        let base = heap::start();
        let clock = Instant::now();
        let sample = if let Some((sk, pk)) = &baseline {
            let (s, _) = shrincs::shrincs_sign(&message, b"", sk, None, None)
                .map_err(|_| "Baseline signing failed")?;
            let sign = clock.elapsed().as_secs_f64();
            phase("Verifying")?;
            let check = Instant::now();
            if !shrincs::shrincs_verify(&message, &s, b"", pk) || s.len() != 5777 {
                return Err("Baseline verification failed");
            }
            Sample {
                sign,
                verify: check.elapsed().as_secs_f64(),
                ring: 0.,
                heap: heap::peak(base),
            }
        } else {
            let s = ring::sign(p, &message, &mut phase)?;
            let sign = clock.elapsed().as_secs_f64();
            log::info!("Message counter attempts: {}", u64::from(s.counter) + 1);
            phase("Verifying")?;
            let check = Instant::now();
            if s.root != expected || !ring::verify(p, &message, &s.bytes, expected) {
                return Err("Signature verification failed");
            }
            Sample {
                sign,
                verify: check.elapsed().as_secs_f64(),
                ring: s.bottom_seconds,
                heap: heap::peak(base),
            }
        };
        log::info!("Ring Bench profile={} sample={} sign_s={:.6} verify_s={:.6} bottom_s={:.6} heap_bytes={}",kind,i,sample.sign,sample.verify,sample.ring,sample.heap);
        samples.push(sample);
    }
    let sign = median(samples.iter().map(|s| s.sign).collect());
    let verify = median(samples.iter().map(|s| s.verify).collect());
    let ring = if kind == 2 {
        String::new()
    } else {
        format!(
            "\n{} portion    {:.3} s",
            if kind == 3 { "BGS-CC" } else { "Ring" },
            median(samples.iter().map(|s| s.ring).collect())
        )
    };
    let n = if kind == 2 { 5777 } else { p.bytes };
    let peak = samples.iter().map(|s| s.heap).max().unwrap();
    Ok(format!("Sign    {sign:.3} s{ring}\nVerify    {verify:.4} s\nSignature    {n} bytes\nPeak extra heap    {:.1} KiB",peak as f64/1024.))
}
fn app_main(_cx: AppContext, ui: AppWindow) {
    log_server::init_wait(env!("CARGO_CRATE_NAME")).unwrap();
    log::set_max_level(log::LevelFilter::Info);
    theme::init(&ui);
    let job: Rc<RefCell<Option<Job>>> = Rc::new(RefCell::new(None));
    let weak = ui.as_weak();
    let active = job.clone();
    ui.on_run_benchmark(move |kind, count| {
        let Some(ui) = weak.upgrade() else { return };
        if active.borrow().is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let cancel = stop.clone();
        *active.borrow_mut() = Some(Job {
            rx,
            stop,
            start: Instant::now(),
        });
        ui.set_running(true);
        ui.set_result("".into());
        ui.set_phase("Starting".into());
        ui.set_clock("0.0 s".into());
        std::thread::spawn(move || {
            // Allow the touch event to return and the first progress frame to paint.
            std::thread::sleep(Duration::from_millis(40));
            let res = run(kind, count as usize, &tx, &cancel);
            tx.send(Event::Done(res)).ok();
        });
    });
    let active = job.clone();
    let weak = ui.as_weak();
    ui.on_stop(move || {
        if let Some(j) = active.borrow().as_ref() {
            j.stop.store(true, Ordering::Relaxed);
            if let Some(ui) = weak.upgrade() {
                ui.set_phase("Stopping after current operation".into());
            }
        }
    });
    let weak = ui.as_weak();
    let timer = slint::Timer::default();
    timer.start(
        slint::TimerMode::Repeated,
        Duration::from_millis(200),
        move || {
            let Some(ui) = weak.upgrade() else { return };
            let mut cell = job.borrow_mut();
            let Some(j) = cell.as_ref() else { return };
            ui.set_clock(format!("{:.1} s", j.start.elapsed().as_secs_f64()).into());
            loop {
                match j.rx.try_recv() {
                    Ok(Event::Phase(s)) => ui.set_phase(s.into()),
                    Ok(Event::Done(result)) => {
                        match result {
                            Ok(body) => {
                                ui.set_phase("Verified".into());
                                ui.set_result(body.into());
                            }
                            Err(e) => ui.set_phase(e.into()),
                        }
                        ui.set_running(false);
                        *cell = None;
                        break;
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        ui.set_phase("Worker interrupted".into());
                        ui.set_running(false);
                        *cell = None;
                        break;
                    }
                }
            }
        },
    );
    ui.run().unwrap();
}
