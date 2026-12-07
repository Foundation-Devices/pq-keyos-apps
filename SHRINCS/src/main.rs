// SPDX-License-Identifier: MIT
use bitcoin_2::wallet::{self, format_sats, Node, Plan, Result, Wallet, BUDGET};
use serde::{de::DeserializeOwned, Serialize};
use slint_keyos_platform::{
    app_ui2, fs, qrcode,
    slint::{Color, ComponentHandle, Model, SharedString, VecModel},
};
use std::sync::{mpsc, Arc};
app_ui2!("SHRINCS");
mod exchange_quote;
mod theme;
// Rehearsal prop for this app's disposable account. Never save manually entered words here.
const DEMO_WORDS: &str = "demo-word-card-v1.json";
const VAULT: &str = "account-v1.json";
const LEDGER: &str = "demo-ledger-v1.json";
const BACKUP: &str = "demo-checkpoint-v1.bin";
const LAST: &str = "last-payment-v1.json";

fn read<T: DeserializeOwned + Default>(fs: &FileSystem, path: &str) -> Result<T> {
    match fs.durable_file_read(path, fs::Location::AppData) {
        Ok(v) => serde_json::from_slice(&v).map_err(|_| format!("Could not read {path}.")),
        Err(fs::Error::FileNotFound) => Ok(T::default()),
        Err(e) => Err(format!("Storage read failed ({e:?}).")),
    }
}
fn write<T: Serialize>(fs: &FileSystem, path: &str, x: &T) -> Result<()> {
    let bytes = serde_json::to_vec(x).map_err(|e| e.to_string())?;
    save_bytes(fs, path, &bytes)
}
fn save_bytes(fs: &FileSystem, path: &str, bytes: &[u8]) -> Result<()> {
    fs.durable_file_write(path, fs::Location::AppData, bytes)
        .map_err(|e| format!("Storage write failed ({e:?})."))
}
#[derive(Default)]
struct View {
    title: String,
    head: String,
    note: String,
    footer: String,
    rows: Vec<(String, String, String)>,
    primary: String,
    secondary: String,
    slider: String,
    back: bool,
    form: String,
    qr: String,
    shown_words: Vec<String>,
    recovery_words: Vec<String>,
}
impl View {
    fn new(title: &str, head: impl Into<String>, note: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            head: head.into(),
            note: note.into(),
            back: true,
            ..Default::default()
        }
    }
    fn row(
        &mut self,
        title: impl Into<String>,
        detail: impl Into<String>,
        action: impl Into<String>,
    ) {
        self.rows.push((title.into(), detail.into(), action.into()))
    }
    fn buttons(&mut self, primary: &str, secondary: &str) {
        self.primary = primary.into();
        self.secondary = secondary.into()
    }
}
fn display(ui: &AppWindow, v: View) {
    if ui.get_form() != v.form.as_str() {
        let values = if v.form == "restore" && v.recovery_words.is_empty() {
            vec![SharedString::default(); 12]
        } else {
            v.recovery_words
                .into_iter()
                .map(SharedString::from)
                .collect()
        };
        set_seed_fields(ui, values);
    }
    ui.set_shown_words(
        std::rc::Rc::new(VecModel::from(
            v.shown_words
                .into_iter()
                .map(SharedString::from)
                .collect::<Vec<_>>(),
        ))
        .into(),
    );
    ui.set_page_title(v.title.into());
    ui.set_head(v.head.into());
    ui.set_note(v.note.into());
    ui.set_footer(v.footer.into());
    ui.set_form(v.form.into());
    ui.set_back(v.back);
    ui.set_primary(v.primary.into());
    ui.set_secondary(v.secondary.into());
    ui.set_slider(v.slider.into());
    ui.set_rows(
        std::rc::Rc::new(VecModel::from(
            v.rows
                .into_iter()
                .map(|(a, b, c)| Row {
                    title: a.into(),
                    detail: b.into(),
                    action: c.into(),
                })
                .collect::<Vec<_>>(),
        ))
        .into(),
    );
    ui.set_show_qr(!v.qr.is_empty());
    if !v.qr.is_empty() {
        ui.set_qr(qrcode::render(
            v.qr.as_bytes(),
            Color::from_rgb_u8(18, 18, 18),
            Color::from_rgb_u8(255, 255, 255),
        ));
    }
}
fn usd(sats: u64) -> String {
    let cents =
        ((sats as u128 * exchange_quote::BTC_USD_CENTS as u128 + 50_000_000) / 100_000_000) as u64;
    format!("≈ ${}.{:02}", format_sats(cents / 100), cents % 100)
}
fn grouped(addr: &str) -> String {
    addr.as_bytes()
        .chunks(4)
        .map(|p| std::str::from_utf8(p).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ")
}
fn remaining(k: &wallet::Key) -> String {
    match k.used {
        Some(n) => format!(
            "{} of {BUDGET} lower-fee signatures left",
            BUDGET.saturating_sub(n)
        ),
        None => "Unknown · recovery signing available".into(),
    }
}
#[derive(Default)]
struct Session {
    page: String,
    index: usize,
    words: String,
    review: Option<Plan>,
}
type Progress<'a> = dyn Fn(&str, &str) + 'a;
impl Session {
    fn view(&self, w: Option<&Wallet>, node: &Node) -> Result<View> {
        let start = || {
            View::new(
                "SHRINCS",
                "Your SHRINCS account",
                "Try receiving, sending and recovering funds on the demo network.",
            )
        };
        if self.page == "reset" {
            let mut v = View::new(
                "Restart demo",
                "Erase this demo?",
                "This clears this app’s account, backup, and local payment history so you can start a new recording.",
            );
            v.buttons("Erase demo and restart", "Cancel");
            return Ok(v);
        }
        if self.page == "words" {
            let mut v = View::new(
                "Create account",
                "Your demo words",
                "The demo saves a copy of these words for the recovery walkthrough.",
            );
            v.shown_words = self.words.split_whitespace().map(str::to_owned).collect();
            v.buttons("Create account", "");
            return Ok(v);
        }
        if self.page == "restore" {
            let title = if self.words.is_empty() {
                "Enter seed words"
            } else {
                "Demo words autofilled"
            };
            let mut v = View::new(title, "", "");
            v.recovery_words = self.words.split_whitespace().map(str::to_owned).collect();
            v.buttons("Restore account", "");
            v.form = "restore".into();
            return Ok(v);
        }
        let Some(w) = w else {
            let mut v = start();
            v.back = false;
            if node.descriptors.is_empty() {
                v.buttons("Create demo account", "")
            } else {
                v.head = "Recover your account".into();
                v.note = "Your device and its backup are unavailable. Your demo payments are still in the node’s public history.".into();
                v.buttons("Use recovery words", "Restart demo")
            }
            return Ok(v);
        };
        let bal = w.balance(node);
        if let Some(p) = &w.pending {
            let mut v = View::new("Payment", "", "");
            v.back = false;
            if p.reserved {
                v.head = "Signing was interrupted".into();
                v.note =
                    "Passport has retired the reserved slot. Review a new payment to try again."
                        .into();
                v.buttons("Discard interrupted payment", "");
            } else if p.proofs.len() > p.acknowledged {
                v.head = "Update Magic Backup".into();
                v.note = "The signed payment is held here until the encrypted signing record is saved and checked.".into();
                v.buttons("Retry backup", "");
            } else if p.acknowledged < p.plan.coins.len() {
                v.head = "Sign the next input".into();
                v.note = format!(
                    "{} of {} signatures backed up.",
                    p.acknowledged,
                    p.plan.coins.len()
                );
                v.buttons("Continue signing", "");
            } else {
                v.head = "Magic Backup updated".into();
                v.note = "The local demo backup confirmed the latest signing record. Your payment is ready to submit.".into();
                v.buttons("Submit payment", "Resend proof to Mac");
            }
            if let Some(last) = p.proofs.last() {
                v.row(
                    if last.slot.is_some() {
                        "Lower-fee signature verified"
                    } else {
                        "Recovery signature verified"
                    },
                    format!(
                        "{} bytes · signed in {:.2} seconds",
                        format_sats(last.signature_bytes() as u64),
                        last.micros as f64 / 1e6
                    ),
                    "",
                );
            }
            v.footer = "Demo backup and node run locally on this Passport.".into();
            return Ok(v);
        }
        let mut v = match self.page.as_str() {
            "received" => {
                let mut v = View::new(
                    "Receive",
                    "Deposit received",
                    "The demo node credited 250,000 sats to this address.",
                );
                v.buttons("View account", "");
                v
            }
            "receive" | "detail" => {
                let k = w.keys.get(self.index).ok_or("Address unavailable")?;
                let addr = k.public.address();
                let incoming = node
                    .coins
                    .iter()
                    .filter(|c| c.addr == addr)
                    .map(|c| c.sats)
                    .sum();
                let mut v = View::new(
                    if self.page == "receive" {
                        "Receive"
                    } else {
                        "Address details"
                    },
                    &k.public.name,
                    grouped(&addr),
                );
                v.qr = addr.clone();
                v.row(
                    remaining(k),
                    format!("{} sats on this address", format_sats(incoming)),
                    "",
                );
                if self.page == "receive" {
                    v.buttons("Receive demo deposit", "New address")
                }
                v
            }
            "addresses" => {
                let mut v = View::new(
                    "Addresses",
                    "Signing capacity",
                    "Each address has its own key. Receiving a payment uses zero signatures.",
                );
                for (i, k) in w.keys.iter().enumerate() {
                    v.row(&k.public.name, remaining(k), format!("key/{i}"));
                }
                v
            }
            "send" => {
                let mut v = View::new(
                    "Send",
                    "Make a payment",
                    "A demo recipient is filled in for this walkthrough.",
                );
                v.form = "send".into();
                v.buttons("Review payment", "");
                v
            }
            "review" => {
                let p = self.review.as_ref().ok_or("Review a new payment.")?;
                let mut v = View::new(
                    if p.sweep {
                        "Review cleanup"
                    } else {
                        "Review payment"
                    },
                    format!("{} sats", format_sats(p.amount)),
                    usd(p.amount),
                );
                v.row(
                    if p.sweep {
                        "Your fresh address"
                    } else {
                        "Recipient"
                    },
                    grouped(&p.to),
                    "",
                );
                v.row(
                    "Total network fee",
                    format!("{} sats ({}) · 2 sat/vB", format_sats(p.fee), usd(p.fee)),
                    "",
                );
                if !p.sweep {
                    v.row(
                        "Total leaving wallet",
                        format!("{} sats", format_sats(p.amount + p.fee)),
                        "",
                    );
                }
                let fallback = p.coins.iter().enumerate().any(|(i, c)| {
                    w.key(&c.addr).is_ok_and(|k| {
                        k.used.is_none_or(|n| {
                            usize::from(n)
                                + p.coins[..i].iter().filter(|x| x.addr == c.addr).count()
                                >= usize::from(BUDGET)
                        })
                    })
                });
                let (path, explanation) = if fallback {
                    ("Recovery signing","The old record is unavailable or used up. A larger signature lets you spend.")
                } else {
                    (
                        "Lower-fee signing",
                        "Passport will back up each signature before submission.",
                    )
                };
                v.row(path, explanation, "");
                if p.change > 0 {
                    v.row(
                        "Change to a fresh key",
                        format!("{} sats · {}", format_sats(p.change), p.next.name),
                        "",
                    );
                }
                v.slider = if p.sweep {
                    "Slide to move"
                } else {
                    "Slide to sign"
                }
                .into();
                v
            }
            "loss" => {
                let mut v = View::new(
                    "Simulate loss",
                    "Simulate losing Passport?",
                    "This clears the account and its backup. Recovery uses the seed words to find these funds again.",
                );
                v.row(
                    "Public history stays",
                    format!("{} sats on the demo node", format_sats(bal)),
                    "",
                );
                v.buttons("Simulate device and backup loss", "Cancel");
                v
            }
            "service" => {
                let mut v = View::new(
                    "Device services",
                    "Demo connection",
                    "Balances, payments and Magic Backup receipts use a local service for this demo.",
                );
                v.row(
                    "Bitcoin price",
                    format!(
                        "${}.{:02} · mempool.space",
                        format_sats(exchange_quote::BTC_USD_CENTS / 100),
                        exchange_quote::BTC_USD_CENTS % 100
                    ),
                    "",
                );
                v.row("Quote at build time", exchange_quote::AS_OF, "");
                v.row(
                    "Practice recovery",
                    "Lose access to this account and its backup.",
                    "loss",
                );
                if !node.descriptors.iter().any(|k| k.name == "Cleanup demo") {
                    v.row(
                        "Practice address cleanup",
                        "Load two deposits on a new key with two slots left.",
                        "fixture-info",
                    );
                }
                v.row(
                    "Restart demo",
                    "Erase this demo account and its history.",
                    "reset",
                );
                v
            }
            "fixture-info" => {
                let mut v = View::new(
                    "Demo scenario",
                    "A frequently used address",
                    "Add two demo deposits of 50,000 sats each. The scenario retires 30 signing slots on a separate key so you can review a cleanup.",
                );
                v.buttons("Load cleanup scenario", "");
                v
            }
            "replacement" => {
                let mut v = View::new(
                    "Recovery",
                    "Account recovered",
                    format!("{} sats found on the demo node.", format_sats(bal)),
                );
                v.row(
                    "Old signing records are unknown",
                    "Your words can still sign using the recovery path.",
                    "",
                );
                v.row(
                    "New Magic Backup",
                    "Set up a local demo destination for future signatures.",
                    "",
                );
                v.buttons("Set up replacement backup", "");
                v.back = false;
                v
            }
            "sent" => {
                let mut v = View::new(
                    "Payment",
                    "Payment accepted",
                    "The demo node verified each input and accepted the payment.",
                );
                v.row(
                    "Available balance",
                    format!("{} sats", format_sats(bal)),
                    "",
                );
                v.buttons("View addresses", "View account");
                v
            }
            _ => {
                let mut v = View::new(
                    "SHRINCS",
                    format!("{} sats", format_sats(bal)),
                    format!("{} · demo network", usd(bal)),
                );
                v.back = false;
                if w.cleanup(node).is_some() {
                    v.row("Move funds to a fresh address","One key has two or fewer lower-fee signatures left. Review the fee before moving funds.","cleanup");
                }
                if let Some(payment) = node.activity.last() {
                    v.row(
                        "Activity",
                        format!("{} · {} sats", payment.label, format_sats(payment.amount)),
                        "activity",
                    );
                }
                v.row("Addresses", "View each key’s signing capacity", "addresses");
                v.row(
                    "Device services",
                    "Demo node, Magic Backup and Bitcoin price",
                    "service",
                );
                if !w.backup_ready {
                    v.buttons("Set up replacement backup", "")
                } else {
                    v.buttons("Send", "Receive")
                }
                v
            }
        };
        if self.page == "activity" {
            v = View::new(
                "Activity",
                "Account history",
                "Accepted by the local demo node.",
            );
            for payment in node.activity.iter().rev() {
                let fee = if payment.fee == 0 {
                    String::new()
                } else {
                    format!(" · {} sat fee", format_sats(payment.fee))
                };
                v.row(
                    &payment.label,
                    format!("{} sats{fee}", format_sats(payment.amount)),
                    "",
                );
            }
        }
        Ok(v)
    }
    fn operate(
        &mut self,
        fs: &FileSystem,
        action: &str,
        fields: [String; 3],
        progress: &Progress,
    ) -> Result<View> {
        let mut vault: Option<Wallet> = read(fs, VAULT)?;
        let mut node: Node = read(fs, LEDGER)?;
        let [address, amount, words] = fields;
        if action == "open" || action == "dismiss" {
            if action == "open" {
                self.page = if vault.as_ref().is_some_and(|w| !w.backup_ready) {
                    "replacement"
                } else {
                    "home"
                }
                .into();
            }
            return self.view(vault.as_ref(), &node);
        }
        if self.page == "reset" {
            if action == "primary" {
                save_bytes(fs, BACKUP, &[])?;
                write(fs, LAST, &())?;
                write(fs, VAULT, &Option::<Wallet>::None)?;
                write(fs, DEMO_WORDS, &())?;
                write(fs, LEDGER, &Node::default())?;
                *self = Session::default();
                return self.view(None, &Node::default());
            }
            self.page = "home".into();
            return self.view(vault.as_ref(), &node);
        }
        if action == "reset"
            || (vault.is_none() && action == "secondary" && !node.descriptors.is_empty())
        {
            self.page = "reset".into();
            return self.view(vault.as_ref(), &node);
        }
        if vault.is_none() {
            match (self.page.as_str(), action) {
                (_, "back") => {
                    self.words.clear();
                    self.page = "home".into();
                }
                ("restore", "primary") | ("words", "primary") => {
                    let recover = self.page == "restore";
                    progress(
                        if recover {
                            "Finding your funds"
                        } else {
                            "Creating your account"
                        },
                        "Deriving your signing keys on Passport.",
                    );
                    let w = Wallet::from_words(
                        if recover {
                            words.as_str()
                        } else {
                            self.words.as_str()
                        },
                        &node,
                        recover,
                    )?;
                    if !recover {
                        write(
                            fs,
                            DEMO_WORDS,
                            &(w.keys[0].public.pk.as_str(), self.words.as_str()),
                        )?;
                    }
                    // The account commits first. Opening Receive registers its public key before funding.
                    write(fs, VAULT, &Some(&w))?;
                    node.register(&w.keys[0].public);
                    write(fs, LEDGER, &node)?;
                    self.words.clear();
                    self.page = if recover { "replacement" } else { "home" }.into();
                    vault = Some(w);
                }
                (_, "primary") => {
                    if node.descriptors.is_empty() {
                        self.words = wallet::new_words()?;
                        self.page = "words".into();
                    } else {
                        // The first public key binds the word card to this walkthrough.
                        // Accounts from older builds can still type their words normally.
                        self.words = read::<Option<(String, String)>>(fs, DEMO_WORDS)
                            .ok()
                            .flatten()
                            .filter(|(pk, _)| {
                                node.descriptors
                                    .iter()
                                    .any(|d| d.path == "receive/0" && d.pk == *pk)
                            })
                            .map(|(_, words)| words)
                            .unwrap_or_default();
                        self.page = "restore".into();
                    }
                }
                _ => return Err("Open the account first.".into()),
            }
            return self.view(vault.as_ref(), &node);
        }
        let w = vault.as_mut().unwrap();
        if w.pending.is_some() {
            if action == "secondary" {
                let p = w.pending.as_ref().unwrap();
                if p.acknowledged == p.proofs.len() && p.acknowledged == p.plan.coins.len() {
                    progress("Sending proof", "The Mac will verify each signed input.");
                    for (i, proof) in p.proofs.iter().enumerate() { proof.publish_demo_proof(&p.plan, i)?; }
                }
            }
            if action != "primary" {
                return self.view(Some(w), &node);
            }
            let p = w.pending.as_ref().unwrap();
            if p.reserved {
                w.pending = None;
                write(fs, VAULT, &Some(&w))?;
                self.page = "home".into();
            } else if p.proofs.len() > p.acknowledged {
                backup(fs, w, progress)?;
            } else if p.proofs.len() < p.plan.coins.len() {
                sign_one(fs, w, progress)?;
            } else {
                progress(
                    "Submitting payment",
                    "The demo node is verifying the signed inputs.",
                );
                let p = w.pending.as_ref().unwrap();
                node.submit(p)?;
                write(fs, LEDGER, &node)?;
                write(fs, LAST, p)?;
                w.apply_receipt(&node)?;
                write(fs, VAULT, &Some(&w))?;
                self.page = "sent".into();
            }
            return self.view(Some(w), &node);
        }
        let dest = match action {
            "back" => match self.page.as_str() {
                "detail" => "addresses",
                "review" if self.review.as_ref().is_some_and(|p| !p.sweep) => "send",
                "loss" | "fixture-info" => "service",
                _ => "home",
            },
            "addresses" | "service" | "loss" | "fixture-info" | "activity" => action,
            "cleanup" => {
                self.review = Some(w.plan(&node, "", 0, true)?);
                "review"
            }
            k if k.starts_with("key/") => {
                self.index = k[4..].parse().map_err(|_| "Invalid address")?;
                "detail"
            }
            "sign" if self.page == "review" => {
                let p = self.review.clone().ok_or("Review a new payment first.")?;
                w.begin(p)?;
                write(fs, VAULT, &Some(&w))?;
                self.review = None;
                sign_one(fs, w, progress)?;
                "pending"
            }
            "secondary" if self.page == "home" => {
                self.index = w
                    .keys
                    .iter()
                    .rposition(|k| k.public.path.starts_with("receive"))
                    .unwrap_or(0);
                "receive"
            }
            "secondary" if self.page == "receive" => {
                let key = w.add_receive()?;
                node.register(&key);
                write(fs, LEDGER, &node)?;
                write(fs, VAULT, &Some(&w))?;
                self.index = w.keys.len() - 1;
                "receive"
            }
            "secondary" if self.page == "sent" || self.page == "loss" => "home",
            "primary" => match self.page.as_str() {
                "receive" => {
                    let key = &w.keys[self.index].public;
                    node.deposit(key, 250_000, "walkthrough-deposit")?;
                    write(fs, LEDGER, &node)?;
                    "received"
                }
                "received" => "home",
                "sent" => "addresses",
                "send" => {
                    progress(
                        "Preparing payment",
                        "Selecting funds and preparing a fresh change key.",
                    );
                    let value = amount
                        .trim()
                        .replace(',', "")
                        .parse()
                        .map_err(|_| "Enter an amount in whole sats.")?;
                    self.review = Some(w.plan(&node, address.trim(), value, false)?);
                    "review"
                }
                "loss" => {
                    save_bytes(fs, BACKUP, &[])?;
                    write(fs, LAST, &())?;
                    write(fs, VAULT, &Option::<Wallet>::None)?;
                    self.words.clear();
                    self.review = None;
                    self.index = 0;
                    self.page = "home".into();
                    return self.view(None, &node);
                }
                "replacement" => {
                    let marker = serde_json::to_vec(&("empty replacement destination", &w.branch))
                        .map_err(|e| e.to_string())?;
                    save_bytes(fs, BACKUP, &marker)?;
                    w.backup_ready = true;
                    write(fs, VAULT, &Some(&w))?;
                    "home"
                }
                "fixture-info" => {
                    if node.descriptors.iter().any(|k| k.name == "Cleanup demo") {
                        return Err("The cleanup scenario was already loaded.".into());
                    }
                    w.add_receive()?;
                    let k = w.keys.last_mut().unwrap();
                    k.used = Some(BUDGET - 2);
                    k.public.name = "Cleanup demo".into();
                    // Commit burned slots before publishing or funding the key.
                    write(fs, VAULT, &Some(&w))?;
                    let k = &w.keys.last().unwrap().public;
                    node.deposit(k, 50_000, "cleanup-a")?;
                    node.deposit(k, 50_000, "cleanup-b")?;
                    write(fs, LEDGER, &node)?;
                    "home"
                }
                _ if !w.backup_ready => "replacement",
                _ => "send",
            },
            _ => return Err("This screen has changed. Open it again.".into()),
        };
        self.page = dest.into();
        self.view(Some(w), &node)
    }
}
fn backup(fs: &FileSystem, w: &mut Wallet, progress: &Progress) -> Result<()> {
    progress(
        "Updating Magic Backup",
        "Saving the encrypted signing record to the local demo backup.",
    );
    let started = std::time::Instant::now();
    save_bytes(fs, BACKUP, &w.backup()?)?;
    let stored = fs
        .durable_file_read(BACKUP, fs::Location::AppData)
        .map_err(|_| "Could not read the backup receipt.")?;
    w.ack(&stored)?;
    write(fs, VAULT, &Some(&*w))?;
    if let Some(p) = &w.pending {
        if let Some((i, proof)) = p.proofs.iter().enumerate().next_back() {
            proof.publish_demo_proof(&p.plan, i)?;
        }
    }
    // Keep short local acknowledgments readable during the demonstration.
    std::thread::sleep(std::time::Duration::from_millis(950).saturating_sub(started.elapsed()));
    Ok(())
}
fn sign_one(fs: &FileSystem, w: &mut Wallet, progress: &Progress) -> Result<()> {
    let slot = w.reserve()?;
    write(fs, VAULT, &Some(&w))?;
    progress(
        if slot.is_some() {
            "Signing payment"
        } else {
            "Signing with recovery path"
        },
        if slot.is_some() {
            "Creating and verifying the signature on Passport."
        } else {
            "Creating a larger signature with your recovered key. Keep Passport open."
        },
    );
    // Let KeyOS paint the dialog before the hash worker occupies the CPU.
    std::thread::sleep(std::time::Duration::from_millis(40));
    w.sign_reserved()?;
    write(fs, VAULT, &Some(&w))?;
    backup(fs, w, progress)
}
struct Request {
    action: String,
    fields: [String; 3],
}
fn dispatch(ui: &AppWindow, queue: &mpsc::Sender<Request>, action: String) {
    if ui.get_working() {
        return;
    }
    let fields = [
        ui.get_address().to_string(),
        ui.get_amount().to_string(),
        if action == "primary" && ui.get_form() == "restore" {
            entered_phrase(ui)
        } else {
            String::new()
        },
    ];
    ui.set_error(SharedString::default());
    ui.set_working(true);
    if action == "open" {
        ui.set_busy("Opening wallet".into());
        ui.set_progress_note("Reading the demo account.".into());
    }
    if queue.send(Request { action, fields }).is_err() {
        ui.set_working(false);
        ui.set_busy(SharedString::default());
        ui.set_error("Reopen SHRINCS to reconnect to the signing worker.".into());
    }
}
fn run_worker(weak: slint::Weak<AppWindow>, fs: Arc<FileSystem>, queue: mpsc::Receiver<Request>) {
    let mut session = Session::default();
    for request in queue {
        let progress = |title: &str, note: &str| {
            let weak = weak.clone();
            let title = title.to_owned();
            let note = note.to_owned();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = weak.upgrade() {
                    ui.set_busy(title.into());
                    ui.set_progress_note(note.into());
                }
            });
        };
        let result = session.operate(&fs, &request.action, request.fields, &progress);
        let weak = weak.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_working(false);
                ui.set_busy(SharedString::default());
                match result {
                    Ok(view) => {
                        display(&ui, view);
                    }
                    Err(err) => ui.set_error(err.into()),
                }
            }
        });
    }
}
fn entered_phrase(ui: &AppWindow) -> String {
    ui.get_seed_fields()
        .iter()
        .map(|w| w.to_string())
        .collect::<Vec<_>>()
        .join(" ")
}
fn validate_entry(ui: &AppWindow) {
    let fields = ui.get_seed_fields();
    let complete = fields.row_count() > 0 && fields.iter().all(|w| !w.is_empty());
    ui.set_phrase_complete(complete);
    ui.set_phrase_valid(
        complete
            && bip39::Mnemonic::parse_in_normalized(bip39::Language::English, &entered_phrase(ui))
                .is_ok(),
    );
}
fn set_seed_fields(ui: &AppWindow, values: Vec<SharedString>) {
    ui.set_seed_fields(std::rc::Rc::new(VecModel::from(values)).into());
    validate_entry(ui);
}
fn app_main(cx: AppContext, ui: AppWindow) {
    log_server::init_wait(env!("CARGO_CRATE_NAME")).unwrap();
    log::set_max_level(log::LevelFilter::Info);
    theme::init(&ui);
    ui.on_valid_word(|w| bip39::Language::English.find_word(w.as_str()).is_some());
    let weak = ui.as_weak();
    ui.on_edit_word(move |index, word| {
        if let Some(ui) = weak.upgrade() {
            ui.get_seed_fields().set_row_data(index as usize, word);
            validate_entry(&ui);
        }
    });
    let weak = ui.as_weak();
    ui.on_expand_words(move || {
        if let Some(ui) = weak.upgrade() {
            let mut words = ui.get_seed_fields().iter().collect::<Vec<_>>();
            words.resize(24, SharedString::default());
            set_seed_fields(&ui, words);
        }
    });
    ui.set_address(wallet::merchant().into());
    ui.set_amount("75000".into());
    let (tx, rx) = mpsc::channel();
    let weak = ui.as_weak();
    let fs = cx.fs.clone();
    std::thread::spawn(move || run_worker(weak, fs, rx));
    let weak = ui.as_weak();
    let input = tx.clone();
    ui.on_act(move |action| {
        if let Some(ui) = weak.upgrade() {
            dispatch(&ui, &input, action.to_string())
        }
    });
    dispatch(&ui, &tx, "open".into());
    ui.run().expect("Wallet UI");
}
