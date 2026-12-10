mod protocol;
#[path = "../../SHRINCS/src/shrincs.rs"]
mod shrincs;
mod theme;
use protocol::{Coin, Keyset, Result, Signed, FEE, PATHS};
use serde::{Deserialize, Serialize};
use slint_keyos_platform::{app_ui2, fs, slint::ComponentHandle};
use std::{
    cell::RefCell,
    rc::Rc,
    sync::mpsc,
    time::{Duration, Instant},
};
app_ui2!("SHRINCSnet");
const FILE: &str = "shrincsnet-account-v1.json";
#[derive(Serialize, Deserialize, Clone)]
struct Account {
    keys: [Keyset; 2],
    next: u64,
    pending: Option<Signed>,
}
enum Outcome {
    Created([Keyset; 2]),
    Signed(Signed),
}
#[derive(PartialEq, Clone, Copy)]
enum Page {
    New,
    Home,
    Fund,
    Scan,
    Review,
    Generate,
    Signing,
    Signed,
    Send,
    Done,
    Error,
}
struct App {
    account: Option<Account>,
    page: Page,
    coin: Option<Coin>,
    path: usize,
    stateless: bool,
    addrs: [String; 2],
    session: String,
    job: Option<mpsc::Receiver<Result<Outcome>>>,
    start: Instant,
    last: Instant,
    input: String,
    error: String,
    serial: u64,
    blocked: bool,
}
impl App {
    fn save(&mut self, fs: &FileSystem, a: Account) -> Result<()> {
        let raw = serde_json::to_vec(&a).map_err(|e| e.to_string())?;
        if fs
            .durable_file_write(FILE, fs::Location::AppData, &raw)
            .is_err()
        {
            self.blocked = true;
            return Err("Account save failed. Reopen the app.".into());
        }
        self.account = Some(a);
        Ok(())
    }
    fn addresses(&mut self) -> Result<()> {
        if let Some(a) = &self.account {
            for (i, k) in a.keys.iter().enumerate() {
                self.addrs[i] = k.tree()?.addr();
            }
        }
        Ok(())
    }
    fn status(&mut self, ui: &AppWindow) {
        use Page::*;
        let mut address = String::new();
        let elapsed = format!("{:.1} s", self.start.elapsed().as_secs_f64());
        let (head, detail, primary, secondary, choice) = match self.page {
            New => (
                "Test account",
                "Create isolated keys on Passport for the public SHRINCSnet signet.".into(),
                "Create test account",
                "",
                "",
            ),
            Generate => (
                "Creating keys",
                format!("Building receive and reserve keys on Passport · {elapsed}"),
                "",
                "",
                "",
            ),
            Home => {
                address = self.addrs[0].clone();
                ("Receive test bitcoin","Receive address · public signet\nRequest a faucet deposit or find an existing output in either pocket.".into(),"Find spendable coins","Request 100,000 test sats","")
            }
            Fund | Scan => (
                "Waiting for companion",
                "The Mac is checking SHRINCSnet for a spendable output.".into(),
                "Back",
                "",
                "",
            ),
            Review => {
                let c = self.coin.as_ref().unwrap();
                address = self.addrs[1 - c.role].clone();
                let mode = if self.path >= 3 {
                    "ECC"
                } else if self.stateless || self.account.as_ref().unwrap().next > 16 {
                    "Stateless recovery"
                } else {
                    "Stateful"
                };
                ("Review signet transfer",format!("{} sats to your {}\nFee: {} sats · one input\n{} · {}\nPrevious output {}:{}\nDestination:",c.sats-FEE,if c.role==0{"reserve"}else{"receive pocket"},FEE,PATHS[self.path],mode,c.txid,c.vout),"Approve and sign","Change spending path",if self.path<3{"Toggle stateful / recovery"}else{""})
            }
            Signing => (
                "Signing on Passport",
                format!("{} · {elapsed}", PATHS[self.path]),
                "",
                "",
                "",
            ),
            Signed | Send | Done => {
                let s = self.account.as_ref().unwrap().pending.as_ref().unwrap();
                address = s.txid.clone();
                let msg = format!(
                    "{} sats · {}\nSigned on Passport in {:.2} s\nTransaction ID:",
                    s.amount,
                    PATHS[s.path],
                    s.ms as f64 / 1000.
                );
                match self.page {
                    Signed => (
                        "Payment signed",
                        msg,
                        "Broadcast on SHRINCSnet",
                        "Back to account",
                        "",
                    ),
                    Send => ("Submitting payment", msg, "Back to signed payment", "", ""),
                    _ => ("Seen on SHRINCSnet", msg, "Back to account", "", ""),
                }
            }
            Error => (
                "Needs attention",
                self.error.clone(),
                if self.blocked { "" } else { "Back" },
                "",
                "",
            ),
        };
        ui.set_heading(head.into());
        ui.set_detail(detail.into());
        ui.set_address(address.into());
        ui.set_primary(primary.into());
        ui.set_secondary(secondary.into());
        ui.set_choice(choice.into());
        ui.set_waiting(matches!(self.page, Fund | Scan | Send));
        ui.set_busy(matches!(self.page, Signing | Generate | Send | Scan | Fund));
    }
    fn publish(&mut self) {
        use Page::*;
        self.serial += 1;
        self.last = Instant::now();
        let session = &self.session;
        let serial = self.serial;
        let emit = |s: String| log::info!("SN1|{}|{}|{};", session, serial, s);
        match self.page {
            New => emit("NEW".into()),
            Home | Fund | Scan => emit(format!(
                "{}|{}|{}",
                if self.page == Fund {
                    "FUND"
                } else if self.page == Scan {
                    "SCAN"
                } else {
                    "HOME"
                },
                self.addrs[0],
                self.addrs[1]
            )),
            Send => {
                let s = self.account.as_ref().unwrap().pending.as_ref().unwrap();
                let n = s.raw.as_bytes().chunks(220).len();
                // Pace the large stateless witness so the USB debug FIFO retains every fragment.
                let batch = n.min(4);
                for offset in 0..batch {
                    let i = ((serial as usize % n) * batch + offset) % n;
                    let start = i * 220;
                    let p = &s.raw.as_bytes()[start..(start + 220).min(s.raw.len())];
                    emit(format!(
                        "PART|{}|{}|{}|{}",
                        s.txid,
                        i,
                        n,
                        std::str::from_utf8(p).unwrap()
                    ))
                }
            }
            Done | Signed => {
                let s = self.account.as_ref().unwrap().pending.as_ref().unwrap();
                emit(format!(
                    "{}|{}|{}|{}|{}",
                    if self.page == Done { "DONE" } else { "SIGNED" },
                    s.txid,
                    s.amount,
                    s.ms,
                    s.path
                ))
            }
            Review => emit(format!(
                "REVIEW|{}|{}|{}",
                self.coin.as_ref().unwrap().sats - FEE,
                FEE,
                PATHS[self.path]
            )),
            Signing => emit(format!("SIGNING|{}", self.start.elapsed().as_millis())),
            _ => {}
        }
    }
    fn worker(&mut self, p: Page, f: impl FnOnce() -> Result<Outcome> + Send + 'static) {
        let (tx, rx) = mpsc::channel();
        self.job = Some(rx);
        self.page = p;
        self.start = Instant::now();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(45));
            let _ = tx.send(f());
        });
    }
    fn act(&mut self, fs: &FileSystem, key: &str) -> Result<()> {
        use Page::*;
        if self.blocked {
            return Ok(());
        }
        match (self.page, key) {
            (New, "primary") => self.worker(Generate, || {
                let mut seed = [0; 48];
                getrandom::getrandom(&mut seed).map_err(|_| "Device entropy unavailable")?;
                Ok(Outcome::Created([
                    Keyset::from_seed(&seed, 0)?,
                    Keyset::from_seed(&seed, 1)?,
                ]))
            }),
            (Home, "primary") => self.page = Scan,
            (Home, "secondary") => self.page = Fund,
            (Scan | Fund, "primary") => self.page = Home,
            (Review, "secondary") => self.path = (self.path + 1) % 5,
            (Review, "choice") => self.stateless = !self.stateless,
            (Review, "primary") => {
                let mut a = self.account.clone().unwrap();
                let keys = a.keys.clone();
                let coin = self.coin.clone().unwrap();
                let path = self.path;
                let slot = if path < 3 && !self.stateless && a.next <= 16 {
                    let n = a.next;
                    a.next += 1;
                    self.save(fs, a)?;
                    Some(n)
                } else {
                    None
                };
                self.worker(Signing, move || {
                    let mut aux = [0; 32];
                    getrandom::getrandom(&mut aux).map_err(|_| "Device entropy unavailable")?;
                    protocol::spend(&keys, &coin, path, slot, aux).map(Outcome::Signed)
                });
            }
            (Signed, "primary") => self.page = Send,
            (Send, "primary") => self.page = Signed,
            (Done, "primary") | (Signed, "secondary") => {
                let mut a = self.account.clone().unwrap();
                a.pending = None;
                self.save(fs, a)?;
                self.page = Home;
            }
            (Error, "primary") => {
                self.page = if self.account.as_ref().is_some_and(|a| a.pending.is_some()) {
                    Signed
                } else if self.account.is_some() {
                    Home
                } else {
                    New
                }
            }
            _ => {}
        }
        self.input.clear();
        Ok(())
    }
    fn incoming(&mut self, txt: &str) -> Result<()> {
        for ch in txt.chars() {
            if ch == '~' {
                self.input = "~".into()
            } else if ch == '!' && self.input.starts_with('~') {
                let payload = std::mem::take(&mut self.input);
                let m = &payload[1..];
                if let Some(e) = m.strip_prefix("ERROR|") {
                    return Err(e.chars().take(120).collect());
                }
                if matches!(self.page, Page::Scan | Page::Fund) {
                    self.coin = Some(Coin::parse(m)?);
                    self.page = Page::Review;
                } else if self.page == Page::Send
                    && m.strip_prefix("OK|")
                        == self
                            .account
                            .as_ref()
                            .and_then(|a| a.pending.as_ref())
                            .map(|s| s.txid.as_str())
                {
                    self.page = Page::Done;
                }
            } else if !self.input.is_empty() && self.input.len() < 190 && ch.is_ascii_graphic() {
                self.input.push(ch)
            }
        }
        Ok(())
    }
    fn fail(&mut self, s: String) {
        self.page = Page::Error;
        self.error = s;
    }
    fn tick(&mut self, fs: &FileSystem) -> Result<()> {
        if let Some(rx) = &self.job {
            match rx.try_recv() {
                Ok(r) => {
                    self.job = None;
                    match r? {
                        Outcome::Created(keys) => {
                            self.save(
                                fs,
                                Account {
                                    keys,
                                    next: 0,
                                    pending: None,
                                },
                            )?;
                            self.addresses()?;
                            self.page = Page::Home
                        }
                        Outcome::Signed(s) => {
                            let mut a = self.account.clone().unwrap();
                            a.pending = Some(s);
                            self.save(fs, a)?;
                            self.page = Page::Signed
                        }
                    }
                }
                Err(mpsc::TryRecvError::Empty) => {}
                Err(_) => {
                    self.job = None;
                    return Err("Signing worker stopped".into());
                }
            }
        }
        Ok(())
    }
}
fn app_main(cx: AppContext, ui: AppWindow) {
    log_server::init_wait(env!("CARGO_CRATE_NAME")).unwrap();
    log::set_max_level(log::LevelFilter::Info);
    theme::init(&ui);
    let fs = cx.fs;
    let mut nonce = [0; 8];
    getrandom::getrandom(&mut nonce).expect("device entropy");
    let mut a = App {
        account: None,
        page: Page::New,
        coin: None,
        path: 0,
        stateless: false,
        addrs: Default::default(),
        session: hex::encode(nonce),
        job: None,
        start: Instant::now(),
        last: Instant::now(),
        input: String::new(),
        error: String::new(),
        serial: 0,
        blocked: false,
    };
    match fs.durable_file_read(FILE, fs::Location::AppData) {
        Ok(raw) => match serde_json::from_slice::<Account>(&raw) {
            Ok(account) => {
                a.page = if account.pending.is_some() {
                    Page::Signed
                } else {
                    Page::Home
                };
                a.account = Some(account);
                if let Err(e) = a.addresses() {
                    a.blocked = true;
                    a.fail(e)
                }
            }
            Err(_) => {
                a.blocked = true;
                a.fail("Cannot decode existing account".into())
            }
        },
        Err(fs::Error::FileNotFound) => {}
        Err(_) => {
            a.blocked = true;
            a.fail("Cannot read account".into())
        }
    }
    a.status(&ui);
    a.publish();
    let a = Rc::new(RefCell::new(a));
    let (ac, weak, storage) = (a.clone(), ui.as_weak(), fs.clone());
    ui.on_act(move |k| {
        let mut a = ac.borrow_mut();
        if let Err(e) = a.act(&storage, k.as_str()) {
            a.fail(e)
        }
        if let Some(u) = weak.upgrade() {
            a.status(&u)
        }
        a.publish()
    });
    let (ac, weak) = (a.clone(), ui.as_weak());
    ui.on_fragment(move |s| {
        let mut a = ac.borrow_mut();
        if !matches!(a.page, Page::Fund | Page::Scan | Page::Send) {
            return;
        }
        let before = a.page;
        if let Err(e) = a.incoming(s.as_str()) {
            a.fail(e)
        }
        if a.page != before {
            if let Some(u) = weak.upgrade() {
                a.status(&u)
            }
            a.publish()
        }
    });
    let weak = ui.as_weak();
    let timer = slint::Timer::default();
    timer.start(
        slint::TimerMode::Repeated,
        Duration::from_millis(250),
        move || {
            let mut a = a.borrow_mut();
            let p = a.page;
            if let Err(e) = a.tick(&fs) {
                a.fail(e)
            }
            if p != a.page || a.job.is_some() {
                if let Some(u) = weak.upgrade() {
                    a.status(&u)
                }
            }
            if p != a.page || a.page == Page::Send || a.last.elapsed() >= Duration::from_secs(2) {
                a.publish()
            }
        },
    );
    ui.run().unwrap();
}
