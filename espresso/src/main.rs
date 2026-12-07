mod theme;
mod wallet;
use pqsb_demo::Profile;
use serde::{Deserialize, Serialize};
use slint_keyos_platform::{
    app_ui2, fs,
    slint::{ComponentHandle, VecModel},
};
use std::{
    cell::RefCell,
    rc::Rc,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc, Arc,
    },
    time::{Duration, Instant},
};
use wallet::{format_sats as sats, Lock, Result, Signed, Wallet, EXAMPLE, FEE};

app_ui2!("Espresso");
const FILE: &str = "regtest-wallet-v1.json";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Welcome,
    Home,
    Receive,
    Funding,
    Deposit,
    Send,
    Review,
    Reserved,
    Signed,
    Broadcast,
    Confirmed,
    Locks,
    Services,
    Reset,
}
struct Search {
    rx: mpsc::Receiver<Result<Signed>>,
    count: Arc<AtomicU64>,
    start: Instant,
    elapsed_before: u64,
    last_save: Instant,
    pause: Arc<AtomicBool>,
}
#[derive(Clone, Default, Serialize, Deserialize)]
struct Accounts {
    // Preserve the v1 wallet fields at the root for existing installations.
    #[serde(flatten)]
    current: Wallet,
    #[serde(default)]
    other: Option<Wallet>,
}
struct App {
    other: Option<Wallet>,
    w: Wallet,
    page: Page,
    recipient: String,
    amount: u64,
    session: String,
    serial: u64,
    last_update: Instant,
    incoming: String,
    search: Option<Search>,
    blocked: bool,
}
fn landing(w: &Wallet) -> Page {
    if w.signed.is_some() {
        Page::Signed
    } else if w.draft.is_some() {
        Page::Reserved
    } else if w.funding_requested {
        Page::Funding
    } else if w.active.is_some() {
        Page::Home
    } else {
        Page::Welcome
    }
}
fn save(fs: &FileSystem, w: &Accounts) -> Result<()> {
    let bytes = serde_json::to_vec(w).map_err(|e| e.to_string())?;
    fs.durable_file_write(FILE, fs::Location::AppData, &bytes)
        .map_err(|e| format!("Could not save wallet ({e:?})."))
}
fn load(fs: &FileSystem) -> Result<Accounts> {
    match fs.durable_file_read(FILE, fs::Location::AppData) {
        Ok(b) => serde_json::from_slice(&b)
            .map_err(|_| "Account storage could not be read. Reopen the app.".into()),
        Err(fs::Error::FileNotFound) => Ok(Accounts::default()),
        Err(e) => Err(format!("Could not open account ({e:?}).")),
    }
}
fn row(title: &str, detail: impl Into<String>, action: &str) -> Row {
    Row {
        title: title.into(),
        detail: detail.into().into(),
        action: action.into(),
    }
}
fn short(s: &str) -> String {
    if s.len() < 24 {
        s.into()
    } else {
        format!("{}…{}", &s[..12], &s[s.len() - 8..])
    }
}
fn secs(ms: u64) -> String {
    format!("{:.2} s", ms as f64 / 1000.)
}

impl App {
    fn commit(&mut self, fs: &FileSystem, next: Wallet) -> Result<()> {
        if let Err(e) = save(
            fs,
            &Accounts {
                current: next.clone(),
                other: self.other.clone(),
            },
        ) {
            self.blocked = true;
            return Err(e + " Reopen the app before continuing.");
        }
        self.w = next;
        Ok(())
    }
    fn render(&mut self, ui: &AppWindow) {
        use Page::*;
        let w = &self.w;
        let profile = w.profile.label();
        let switch = if w.profile == Profile::Level80 {
            "Open level 64"
        } else {
            "Open level 80"
        };
        let addr = w.active.as_ref().map(|l| l.address.as_str()).unwrap_or("");
        let mut rows = vec![];
        let mut footer = String::new();
        let mut form = "";
        let mut slider = "";
        let mut back = true;
        let (title,head,note,primary,secondary)=match self.page {
            Welcome=>{back=false;
                ("Espresso","Choose a signing level".into(),"Level 64 takes seconds on Passport. Level 80 matches Espresso’s SegWit benchmark and can take days. Each level has its own regtest account.".into(),"Test level 64","Test level 80")}
            Home=>{
                back=false;
                if let Some(c)=&w.coin{rows.push(row(if w.history.is_empty(){"Deposit received"}else{"Change received"},format!("{} sats · Block {}",sats(c.value),c.height),"activity"));}
                rows.push(row("Locks",format!("{} retired · 1 current",w.history.len()),"locks"));
                rows.push(row("Demo settings",format!("Bitcoin Core regtest · {profile}"),"services"));
                ("Espresso",format!("{} sats",sats(w.balance())),format!("Bitcoin Core regtest · {profile}").into(),if w.coin.is_some(){"Send"}else{"Receive"},if w.coin.is_some(){"Locks"}else{""})
            }
            Receive=>{rows.push(row("Receive address",addr,""));("Receive","Your first lock".into(),format!("{profile} · This address accepts a regtest deposit.").into(),"Request demo deposit","")}
            Funding=>{("Receive","Waiting for deposit".into(),"Your Mac companion is funding this lock on regtest.".into(),"","")}
            Deposit=>{let c=w.coin.as_ref().unwrap();rows.push(row("Confirmed",format!("Regtest block {}",c.height),""));rows.push(row("Transaction",short(&c.txid),""));
                ("Received",format!("+{} sats",sats(c.value)),"Your one-time lock is funded.".into(),"View balance","")}
            Send=>{form="send";("Send bitcoin",format!("{} sats available",sats(w.balance())),"Enter a regtest recipient and payment amount.".into(),"Review payment","")}
            Review|Reserved=>{let (amount,recipient)=match &w.draft{Some(d)=>(d.amount,d.recipient.as_str()),None=>(self.amount,self.recipient.as_str())};
                rows.push(row("Recipient",recipient,""));rows.push(row("Network fee",format!("{} sats",sats(FEE)),""));
                rows.push(row("To a fresh change lock",format!("{} sats",sats(w.balance()-amount-FEE)),""));
                slider=if self.page==Reserved{"Slide to resume signing"}else{"Slide to sign"};
                back=self.page!=Reserved;
                ("Review payment",format!("{} sats",sats(amount)),if self.page==Reserved {
                    format!("{profile} · {} trials saved · {}. Resume this payment anytime.", sats(w.draft.as_ref().unwrap().completed),secs(w.draft.as_ref().unwrap().elapsed_ms))
                } else if w.profile==Profile::Level80 { "Level 80 · Allow several days on Passport. You can pause and resume.".into() } else { "Level 64 · Passport will use this lock once.".into() }.into(),"",if self.page==Reserved{switch}else{""})
            }
            Signed=>{back=false;let s=w.signed.as_ref().unwrap();let d=w.draft.as_ref().unwrap();
                rows.push(row(format!("Signed on Passport · {profile}").as_str(),format!("{} · {} trials",secs(s.ms),sats(s.trials)),""));
                rows.push(row("Transaction size",format!("{} vB",sats(s.vbytes as u64)),""));
                ("Payment signed",format!("{} sats",sats(d.amount)),"Ready to submit to Bitcoin Core.".into(),"Submit payment","")}
            Broadcast=>{("Submit payment","Sending signed payment".into(),"Your Mac companion will submit the transaction to Bitcoin Core over regtest.".into(),"","")}
            Confirmed=>{let h=w.history.last().unwrap();rows.push(row("Confirmed",format!("Regtest block {}",h.height),""));
                rows.push(row("Change received",format!("{} sats · Fresh one-time lock",sats(h.change)),""));
                rows.push(row("Transaction",short(&h.txid),""));("Payment confirmed",format!("{} sats sent",sats(h.amount)),"Bitcoin Core included the payment in a block.".into(),"View balance","")}
            Locks=>{rows.push(row("Current lock",addr,""));rows.push(row("Available",format!("{} sats · {}",sats(w.balance()),if w.coin.is_some(){"Ready to spend"}else{"Awaiting deposit"}),""));
                if !w.history.is_empty(){rows.push(row("Retired locks",format!("{} used for confirmed payments",w.history.len()),""));}
                ("Locks","One-time locks".into(),"Each payment moves change to a new regtest address.".into(),"Done","")}
            Services=>{rows.push(row(switch,format!("Current account · {profile}. Each level keeps its own balance."),"switch"));rows.push(row("Restart recording","Create a fresh disposable account for a new take.","reset"));
                ("Demo settings","Bitcoin Core regtest".into(),"The companion runs a private node on your Mac. Passport holds the signing keys.".into(),"Done","")}
            Reset=>{("Restart recording","Start a new take?".into(),"This discards only this app’s local regtest account and signing keys. Its previous test balance will no longer be spendable here.".into(),"Restart demo","Keep account")}
        };
        if self.page == Funding || self.page == Broadcast {
            footer = "Connected through the USB demo bridge.".into();
        }
        ui.set_page_title(title.into());
        ui.set_head(head.into());
        ui.set_note(note);
        ui.set_primary(primary.into());
        ui.set_secondary(secondary.into());
        ui.set_footer(footer.into());
        ui.set_back(back);
        ui.set_slider(slider.into());
        ui.set_form(form.into());
        ui.set_rows(Rc::new(VecModel::from(rows)).into());
        self.incoming.clear();
        ui.set_waiting(matches!(self.page, Funding | Broadcast));
        self.publish();
    }
    fn sign(&mut self, ui: &AppWindow, fs: &FileSystem) -> Result<()> {
        if self.w.draft.is_none() {
            let mut next = self.w.clone();
            next.reserve(&self.recipient, self.amount)?;
            self.commit(fs, next)?;
        }
        self.page = Page::Reserved;
        let wallet = self.w.clone();
        let (tx, rx) = mpsc::channel();
        let draft = wallet.draft.as_ref().unwrap();
        let count = Arc::new(AtomicU64::new(draft.completed));
        let pause = Arc::new(AtomicBool::new(false));
        let cancel = pause.clone();
        let progress = count.clone();
        self.search = Some(Search {
            rx,
            elapsed_before: draft.elapsed_ms,
            last_save: Instant::now(),
            pause,
            count,
            start: Instant::now(),
        });
        ui.set_busy(format!("Signing · {}", wallet.profile.label()).into());
        ui.set_progress_note("Preparing the one-time lock…".into());
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(32));
            let result = wallet.solve(
                |n| {
                    progress.store(n, Ordering::Relaxed);
                    std::thread::sleep(Duration::from_millis(1));
                },
                || cancel.load(Ordering::Relaxed),
            );
            let _ = tx.send(result);
        });
        Ok(())
    }
    fn action(&mut self, ui: &AppWindow, fs: &FileSystem, action: &str) -> Result<()> {
        use Page::*;
        if self.blocked {
            return Err("Reopen Espresso to reload its saved account.".into());
        }
        if let Some(search) = &self.search {
            if action == "pause" {
                search.pause.store(true, Ordering::Relaxed);
            }
            return Ok(());
        }
        if action == "dismiss" {
            ui.set_error("".into());
            return Ok(());
        }
        self.page = match (self.page, action) {
            (Welcome, "primary" | "secondary") | (Services, "switch") | (Reserved, "secondary") => {
                let profile = if self.page == Welcome {
                    if action == "primary" {
                        Profile::Level64
                    } else {
                        Profile::Level80
                    }
                } else if self.w.profile == Profile::Level64 {
                    Profile::Level80
                } else {
                    Profile::Level64
                };
                let mut next = if self.w.profile == profile {
                    self.w.clone()
                } else {
                    self.other.clone().unwrap_or_else(|| Wallet {
                        profile,
                        ..Wallet::default()
                    })
                };
                if next.active.is_none() {
                    next.active = Some(Lock::new(profile)?);
                }
                if self.w.profile != profile {
                    self.other = Some(self.w.clone());
                }
                self.commit(fs, next)?;
                landing(&self.w)
            }
            (Home, "primary") if self.w.coin.is_none() => Receive,
            (Home, "primary") => {
                ui.set_address(pqsb_demo::RECIPIENT.into());
                ui.set_amount(
                    EXAMPLE
                        .min(self.w.balance().saturating_sub(FEE + 546))
                        .to_string()
                        .into(),
                );
                Send
            }
            (Home, "activity") => {
                if self.w.history.is_empty() {
                    Deposit
                } else {
                    Confirmed
                }
            }
            (Home, "secondary" | "locks") => Locks,
            (Home, "services") => Services,
            (Services, "reset") => Reset,
            (Reset, "secondary" | "back") => Services,
            (Reset, "primary") => {
                self.commit(
                    fs,
                    Wallet {
                        profile: self.w.profile,
                        ..Wallet::default()
                    },
                )?;
                Welcome
            }
            (Receive, "primary") => {
                let mut next = self.w.clone();
                next.funding_requested = true;
                self.commit(fs, next)?;
                Funding
            }
            (Funding, "back") => Receive,
            (Broadcast, "back") => Signed,
            (Send, "primary") => {
                self.recipient = ui.get_address().trim().to_owned();
                wallet::script(&self.recipient)?;
                self.amount = ui
                    .get_amount()
                    .trim()
                    .parse()
                    .map_err(|_| "Enter an amount in whole sats.")?;
                if self.amount < 546 || self.amount > self.w.balance().saturating_sub(FEE + 546) {
                    return Err(
                        "Keep at least 546 sats for the recipient and change, plus the fee.".into(),
                    );
                }
                if self.recipient.eq_ignore_ascii_case(&self.w.lock()?.address) {
                    return Err("Choose a different recipient.".into());
                }
                Review
            }
            (Review, "back") => Send,
            (Review | Reserved, "sign") => return self.sign(ui, fs),
            (Signed, "primary") => Broadcast,
            (Deposit | Confirmed | Locks | Services, "primary") => Home,
            (_, "back") => Home,
            _ => self.page,
        };
        self.render(ui);
        Ok(())
    }
    fn tick(&mut self, ui: &AppWindow, fs: &FileSystem) {
        if let Some(s) = &mut self.search {
            let elapsed = s.elapsed_before + s.start.elapsed().as_millis() as u64;
            let completed = s.count.load(Ordering::Relaxed);
            match s.rx.try_recv() {
                Ok(result) => {
                    self.search = None;
                    ui.set_busy("".into());
                    if matches!(&result, Err(msg) if msg == "Signing paused.") {
                        let mut next = self.w.clone();
                        let draft = next.draft.as_mut().unwrap();
                        draft.completed = completed;
                        draft.elapsed_ms = elapsed;
                        if let Err(e) = self.commit(fs, next) {
                            ui.set_error(e.into());
                        }
                        self.render(ui);
                        return;
                    }
                    let saved = result.and_then(|signed| {
                        let mut next = self.w.clone();
                        next.signed = Some(signed);
                        next.active.as_mut().unwrap().seed = None;
                        self.commit(fs, next)
                    });
                    match saved {
                        Ok(()) => self.page = Page::Signed,
                        Err(e) => ui.set_error(e.into()),
                    }
                    self.render(ui);
                }
                Err(mpsc::TryRecvError::Empty) => {
                    ui.set_progress_note(
                        format!("{} trials · {}", sats(completed), secs(elapsed)).into(),
                    );
                    if !self.blocked && s.last_save.elapsed() >= Duration::from_secs(300) {
                        s.last_save = Instant::now();
                        let mut next = self.w.clone();
                        let draft = next.draft.as_mut().unwrap();
                        draft.completed = completed;
                        draft.elapsed_ms = elapsed;
                        if let Err(e) = self.commit(fs, next) {
                            self.search
                                .as_ref()
                                .unwrap()
                                .pause
                                .store(true, Ordering::Relaxed);
                            ui.set_error(e.into());
                        }
                    }
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.search = None;
                    self.page = Page::Reserved;
                    ui.set_busy("".into());
                    ui.set_error("Signing was interrupted. Resume the reserved payment.".into());
                    self.render(ui);
                }
            }
        }
        if self.last_update.elapsed() >= Duration::from_secs(2) {
            self.publish();
        }
    }

    // USB Developer Mode bridge: only public demo data. Never serialize Wallet or Lock here.
    fn publish(&mut self) {
        self.serial += 1;
        self.last_update = Instant::now();
        let session = &self.session;
        let serial = self.serial;
        let level = if self.w.profile == Profile::Level80 {
            80
        } else {
            64
        };
        let send = |msg: String| log::info!("BPQU2|{}|{}|L{}|{};", session, serial, level, msg);
        if let Some(search) = &self.search {
            send(format!(
                "SEARCH|{}|{}",
                search.count.load(Ordering::Relaxed),
                search.elapsed_before + search.start.elapsed().as_millis() as u64
            ));
            return;
        }
        let w = &self.w;
        let address = w.active.as_ref().map_or("", |lock| lock.address.as_str());
        match self.page {
            Page::Funding => send(format!("FUND|{address}")),
            Page::Broadcast => {
                if let Some(s) = &w.signed {
                    let chunks = s.raw.as_bytes().chunks(240);
                    let total = chunks.len();
                    for (i, chunk) in chunks.enumerate() {
                        send(format!(
                            "PART|{}|{}|{}|{}",
                            s.txid,
                            i,
                            total,
                            std::str::from_utf8(chunk).unwrap()
                        ));
                    }
                }
            }
            Page::Signed => {
                if let (Some(s), Some(d)) = (&w.signed, &w.draft) {
                    send(format!(
                        "SIGNED|{}|{}|{}|{}|{}|{}|{}",
                        s.txid,
                        s.ms,
                        s.trials,
                        s.vbytes,
                        d.amount,
                        FEE,
                        w.balance() - d.amount - FEE
                    ));
                }
            }
            Page::Reserved => {
                if let Some(d) = &w.draft {
                    send(format!(
                        "PAUSED|{}|{}|{}",
                        d.amount, d.completed, d.elapsed_ms
                    ));
                }
            }
            Page::Review => send(format!(
                "REVIEW|{}",
                w.draft.as_ref().map_or(self.amount, |d| d.amount)
            )),
            Page::Confirmed => {
                if let Some(r) = w.history.last() {
                    send(format!(
                        "CONFIRMED|{}|{}|{}|{}",
                        r.txid, r.height, r.ms, r.trials
                    ));
                }
            }
            Page::Welcome => send("WELCOME".into()),
            Page::Receive => send(format!("RECEIVE|{address}")),
            _ => send(format!("WALLET|{}", w.balance())),
        }
    }
    fn input(&mut self, ui: &AppWindow, fs: &FileSystem, text: &str) -> Result<()> {
        if self.blocked || !matches!(self.page, Page::Broadcast | Page::Funding) {
            return Ok(());
        }
        for c in text.chars() {
            match c {
                '~' => self.incoming = "~".into(),
                '!' if self.incoming.starts_with("~") => {
                    let m = std::mem::take(&mut self.incoming);
                    let mut next = self.w.clone();
                    next.receipt(&m[1..])?;
                    self.commit(fs, next)?;
                    self.page = if self.page == Page::Funding {
                        Page::Deposit
                    } else {
                        Page::Confirmed
                    };
                    self.render(ui);
                    break;
                }
                _ if !self.incoming.is_empty()
                    && self.incoming.len() < 220
                    && c.is_ascii_graphic() =>
                {
                    self.incoming.push(c)
                }
                _ => {}
            }
        }
        Ok(())
    }
}
fn app_main(cx: AppContext, ui: AppWindow) {
    log_server::init_wait(env!("CARGO_CRATE_NAME")).unwrap();
    log::set_max_level(log::LevelFilter::Info);
    theme::init(&ui);
    let result = load(&cx.fs);
    let blocked = result.is_err();
    let accounts = result.unwrap_or_else(|e| {
        ui.set_error(e.into());
        Accounts::default()
    });
    let w = accounts.current;
    let page = Page::Welcome;
    let mut session = [0; 8];
    getrandom::getrandom(&mut session).expect("demo session ID");
    let app = Rc::new(RefCell::new(App {
        w,
        other: accounts.other,
        page,
        recipient: String::new(),
        amount: EXAMPLE,
        session: hex::encode(session),
        serial: 0,
        last_update: Instant::now(),
        incoming: String::new(),
        search: None,
        blocked,
    }));
    app.borrow_mut().render(&ui);
    let a = app.clone();
    let weak = ui.as_weak();
    let fs = cx.fs.clone();
    ui.on_act(move |v| {
        if let Some(ui) = weak.upgrade() {
            if let Err(e) = a.borrow_mut().action(&ui, &fs, &v) {
                ui.set_error(e.into())
            }
        }
    });
    let a = app.clone();
    let weak = ui.as_weak();
    let fs = cx.fs.clone();
    ui.on_receipt_char(move |v| {
        if let Some(ui) = weak.upgrade() {
            if let Err(e) = a.borrow_mut().input(&ui, &fs, &v) {
                ui.set_error(e.into())
            }
        }
    });
    let timer = slint::Timer::default();
    let weak = ui.as_weak();
    let fs = cx.fs.clone();
    timer.start(
        slint::TimerMode::Repeated,
        Duration::from_millis(200),
        move || {
            if let Some(ui) = weak.upgrade() {
                app.borrow_mut().tick(&ui, &fs)
            }
        },
    );
    ui.run().expect("UI running");
}
