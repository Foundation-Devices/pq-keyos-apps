// SPDX-FileCopyrightText: 2026 Foundation Devices, Inc. <hello@foundation.xyz>
// SPDX-License-Identifier: MIT

mod shrincs;
mod theme;
mod vault;

use std::cell::RefCell;
use std::io::Write;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde::Serialize;
use slint_keyos_platform::{
    app_ui2, fs,
    gui_server_api::navigation::filepicker::{Location as PickerLocation, SelectFileOptions},
    navigation::select_file,
    qrcode,
    slint::{Color, ComponentHandle, Model, ModelRc, SharedString, VecModel},
};

use crate::shrincs::{
    sha256, shrincs_sign, shrincs_verify, SignaturePath, SHRINCS_PUBKEY_SIZE,
    SHRINCS_SL_SIGNATURE_SIZE,
};
use crate::vault::{load_profile, load_vault, save_profile, save_vault, KeyProfile, VaultRecord};

app_ui2!("SHRINCS Signer");

#[derive(Clone, Copy)]
struct TxPreset {
    header: &'static str,
    amount_btc: &'static str,
    amount_usd: &'static str,
    dest_label: &'static str,
    // Display the entire Bech32m address in four-character groups.
    full_address: &'static str,
    ctx: &'static str,
}

const EXAMPLE_FEE_RATE: usize = 10; // satoshis per virtual byte

const PRESETS: [TxPreset; 2] = [
    TxPreset {
        header: "Send Bitcoin",
        amount_btc: "0.25 BTC",
        amount_usd: "$24,500",
        dest_label: "Recipient Address",
        full_address: "bc1pn7skea9mawf5u6m2gh8kvx5j7mdt7345l6ecpyuu98ul3pt6jsusfzkjhw",
        ctx: "bitcoin-tx",
    },
    TxPreset {
        header: "Vault transfer",
        amount_btc: "2.50 BTC",
        amount_usd: "$245,000",
        dest_label: "Vault Destination Address",
        full_address: "bc1pn39ezwkv633apu6u0xlflaqe8axvnrelwy3dn94wsluj2660zx5qyp3prf",
        ctx: "bitcoin-tx",
    },
];

#[derive(Clone)]
struct SignedArtifact {
    pubkey: [u8; SHRINCS_PUBKEY_SIZE],
    message: [u8; 32],
    ctx: String,
    signature: Vec<u8>,
    path: SignaturePath,
    slot_used: Option<u64>,
    sign_us: u128,
    verify_us: u128,
    tamper_flipped: bool,
    saved_path: Option<String>,
    save_error: Option<&'static str>,
}

#[derive(Serialize)]
struct ExportProof<'a> {
    spec: &'static str,
    pubkey_hex: String,
    message_hex: String,
    ctx: &'a str,
    path: &'static str,
    sig_bytes: usize,
    signature_hex: String,
}

impl SignedArtifact {
    fn export_proof(&self) -> ExportProof<'_> {
        ExportProof {
            spec: "SHRINCS/shrincs-bip",
            pubkey_hex: hex::encode(self.pubkey),
            message_hex: hex::encode(self.message),
            ctx: &self.ctx,
            path: match self.path {
                SignaturePath::Stateful { .. } => "stateful",
                SignaturePath::Stateless => "stateless",
            },
            sig_bytes: self.signature.len(),
            signature_hex: hex::encode(&self.signature),
        }
    }
}

struct ControllerState {
    vault: Option<VaultRecord>,
    selected_profile: KeyProfile,
    default_profile: KeyProfile,
    selected_preset: usize,
    nonce: u64,
    last_sig: Option<SignedArtifact>,
    qr_frame_idx: usize,
}

impl ControllerState {
    fn new(default_profile: KeyProfile) -> Self {
        Self {
            vault: None,
            selected_profile: default_profile,
            default_profile,
            selected_preset: 0,
            nonce: 0,
            last_sig: None,
            qr_frame_idx: 0,
        }
    }

    fn current_message(&self) -> [u8; 32] {
        let preset = PRESETS[self.selected_preset];
        let material = format!(
            "{}:{}:{}:{}:{}",
            preset.header, preset.amount_btc, EXAMPLE_FEE_RATE, preset.full_address, self.nonce
        );
        sha256(material.as_bytes())
    }
}

fn address_chunks(addr: &str) -> ModelRc<SharedString> {
    let chunks: Vec<SharedString> = addr
        .as_bytes()
        .chunks(4)
        .map(|c| SharedString::from(std::str::from_utf8(c).unwrap_or("")))
        .collect();
    ModelRc::new(VecModel::from(chunks))
}

fn format_duration_us(us: u128) -> String {
    if us < 100 {
        "< 0.1 ms".to_string()
    } else if us < 1_000_000 {
        format!("{:.1} ms", (us as f64) / 1_000.0)
    } else {
        format!("{:.2} s", (us as f64) / 1_000_000.0)
    }
}

fn grouped(n: usize) -> String {
    if n < 1000 {
        return n.to_string();
    }
    format!("{},{:03}", n / 1000, n % 1000)
}

fn format_bytes_short(n: usize) -> String {
    format!("{} B", grouped(n))
}
fn format_bytes_long(n: usize) -> String {
    format!("{} bytes", grouped(n))
}

fn signature_fee(bytes: usize) -> String {
    // One witness byte weighs one weight unit; four weight units make one vbyte.
    let sats = (bytes * EXAMPLE_FEE_RATE + 2) / 4;
    format!("≈{} sats", grouped(sats))
}

fn render_qr_dark_on_white(payload: &str) -> slint::Image {
    qrcode::render(
        payload.as_bytes(),
        Color::from_rgb_u8(35, 31, 32),
        Color::from_rgb_u8(255, 255, 255),
    )
}

fn sync_ui(ui: &AppWindow, ctrl: &ControllerState) {
    let state = ui.global::<AppState>();

    state.set_tree_profile(ctrl.selected_profile.to_index());
    let tree = ctrl.selected_profile.structure();
    let first_fee = signature_fee(shrincs::expected_signature_size(tree, Some(0)));
    let last_fee = signature_fee(shrincs::expected_signature_size(
        tree,
        Some(tree.stateful_budget() - 1),
    ));
    let fee_example = if first_fee == last_fee {
        format!("{first_fee} each time")
    } else {
        format!("{first_fee} first · {last_fee} last")
    };
    state.set_setup_fee_example(fee_example.into());
    state.set_setup_count(tree.stateful_budget() as i32);
    state.set_setup_first_fee(first_fee.into());
    state.set_selected_preset(ctrl.selected_preset as i32);

    let preset = PRESETS[ctrl.selected_preset];
    state.set_tx_header_label(preset.header.into());
    state.set_tx_fee_label(format!("Example: {EXAMPLE_FEE_RATE} sat/vB").into());
    state.set_tx_amount_btc(preset.amount_btc.into());
    state.set_tx_amount_usd(preset.amount_usd.into());
    state.set_tx_dest_label(preset.dest_label.into());
    state.set_tx_addr_chunks(address_chunks(preset.full_address));

    if let Some(ref rec) = ctrl.vault {
        let budget = rec.stateful_budget();
        let used = rec.state_ctr.min(budget);
        let remaining = budget.saturating_sub(used);
        let is_stateless = rec.is_stateless_mode();
        let next_size = rec.next_signature_size();
        state.set_tx_signature_fee(signature_fee(next_size).into());

        state.set_has_key(true);
        if let Ok(structure) = rec.structure() {
            state.set_first_stateful_bytes(
                shrincs::expected_signature_size(structure, Some(0)) as i32
            );
        }
        state.set_is_stateless_mode(is_stateless);
        state.set_state_lost(rec.state_lost);
        state.set_next_sig_size_label(format_bytes_long(next_size).into());
        state.set_keygen_ms_label(format!("{} ms", rec.keygen_ms).into());
        let fp_raw: String = rec.pubkey_hex.chars().take(12).collect();
        let fp_grouped: String = fp_raw
            .as_bytes()
            .chunks(4)
            .filter_map(|c| std::str::from_utf8(c).ok())
            .collect::<Vec<_>>()
            .join(" ");
        state.set_vault_fingerprint(fp_grouped.into());
        state.set_vault_spends_summary(if rec.state_lost {
            "Unavailable".into()
        } else {
            format!("{remaining} of {budget} left").into()
        });

        if rec.state_lost {
            state.set_vault_hero("Seed-only recovery".into());
            state.set_vault_subtitle("Seed recovered · Stateless SHRINCS".into());
            state.set_home_explainer_title("How it works".into());
            state.set_home_explainer_body(
                "Your key is back. Without its signing history, Passport uses a higher-fee signature for your next payment."
                    .into(),
            );
        } else if rec.is_state_exhausted() {
            state.set_vault_hero("All low-fee slots used".into());
            state.set_vault_subtitle("Budget used · Stateless SHRINCS".into());
            state.set_home_explainer_title("How it works".into());
            state.set_home_explainer_body(
                "You can still spend with this key. Future signatures take more block space and cost more at the same fee rate.".into(),
            );
        } else {
            state.set_vault_hero(format!("{remaining} low-fee signatures left").into());
            state
                .set_vault_subtitle(format!("Budget {used} of {budget} · Stateful SHRINCS").into());
            state.set_home_explainer_title("Why this many signatures?".into());
            state.set_home_explainer_body(
                format!("This key was created with {budget} one-time slots. Passport tracks each one to avoid using it twice.").into(),
            );
        }

        if is_stateless {
            state.set_tx_sig_badge(
                format!(
                    "Stateless · {}",
                    format_bytes_long(SHRINCS_SL_SIGNATURE_SIZE)
                )
                .into(),
            );
            state.set_slide_thumb_label("Sign".into());
            state.set_slide_hint("Slide to sign".into());
        } else {
            state.set_tx_sig_badge(format!("Stateful · {}", format_bytes_long(next_size)).into());
            state.set_slide_thumb_label("Sign".into());
            state.set_slide_hint("Slide to sign".into());
        }
    } else {
        state.set_has_key(false);
        state.set_vault_hero("No key available".into());
        state.set_vault_subtitle("Creating Quantum Vault".into());
    }

    if let Some(ref art) = ctrl.last_sig {
        let mut candidate = art.signature.clone();
        if art.tamper_flipped && candidate.len() > 24 {
            candidate[24] ^= 0x01;
        }

        let t0 = Instant::now();
        let valid = shrincs_verify(&art.message, &candidate, art.ctx.as_bytes(), &art.pubkey);
        let live_verify_us = t0.elapsed().as_micros();
        let display_verify_us = if art.tamper_flipped {
            live_verify_us
        } else {
            art.verify_us
        };

        let is_sl = matches!(art.path, SignaturePath::Stateless);
        state.set_has_last_sig(true);
        state.set_verify_valid(valid);
        state.set_tamper_flipped(art.tamper_flipped);
        state.set_verify_is_stateless(is_sl);
        state.set_proof_saved(art.saved_path.is_some());

        if valid {
            state.set_verify_hero("Signature verified".into());
            state.set_verify_metrics(
                format!(
                    "{} · {}",
                    format_bytes_long(art.signature.len()),
                    format_duration_us(art.sign_us)
                )
                .into(),
            );
            state.set_verify_subline(if let Some(error) = art.save_error {
                error.into()
            } else if let Some(ref p) = art.saved_path {
                p.as_str().into()
            } else {
                format!(
                    "Verified on Passport in {}",
                    format_duration_us(display_verify_us)
                )
                .into()
            });
        } else {
            state.set_verify_hero("Changed signature rejected".into());
            state.set_verify_metrics("1 bit flipped in signature".into());
            state.set_verify_subline(
                format!(
                    "Caught on Passport in {}",
                    format_duration_us(display_verify_us)
                )
                .into(),
            );
        }

        state.set_verify_this_label(if is_sl {
            "Stateless SHRINCS".into()
        } else {
            format!("Stateful signature #{}", art.slot_used.unwrap_or(0) + 1).into()
        });
        state.set_verified_fee(signature_fee(art.signature.len()).into());
        state.set_verify_this_bytes(format_bytes_short(art.signature.len()).into());
        state.set_verify_this_ratio((art.signature.len() as f32 / 7856.0).clamp(0.05, 1.0));
    } else {
        state.set_has_last_sig(false);
        state.set_tamper_flipped(false);
    }
}

fn spawn_keygen(
    ui_weak: slint::Weak<AppWindow>,
    ctrl: Arc<Mutex<ControllerState>>,
    fs: Arc<FileSystem>,
    profile: KeyProfile,
) {
    if let Some(ui) = ui_weak.upgrade() {
        let state = ui.global::<AppState>();
        state.set_busy(true);
        state.set_busy_title("Creating demo key…".into());
        state.set_busy_detail("Preparing the signing key".into());
    }

    std::thread::spawn(move || {
        let result = VaultRecord::generate(profile);
        let _ = slint::invoke_from_event_loop(move || {
            let Some(ui) = ui_weak.upgrade() else {
                return;
            };
            let mut guard = ctrl.lock().unwrap();
            if let Ok((record, ms)) = result {
                let saved = save_vault(&fs, &record);
                log::info!(
                    "SHRINCS_KEYGEN,profile={},pubkey={},keygen_ms={},durable={}",
                    profile.badge(),
                    record.pubkey_hex,
                    ms,
                    saved
                );
                if !saved {
                    let state = ui.global::<AppState>();
                    state.set_busy(false);
                    state.set_error_message(
                        "Could not save the new demo key. Check storage and try again.".into(),
                    );
                    return;
                }
                guard.vault = Some(record);
                guard.last_sig = None;
                guard.nonce = 0;
                ui.global::<AppState>().set_page(0);
            } else {
                ui.global::<AppState>()
                    .set_error_message("Could not create a demo key. Try again.".into());
            }
            let state = ui.global::<AppState>();
            state.set_busy(false);
            sync_ui(&ui, &guard);
        });
    });
}

fn pick_folder_and_save(
    fs: &FileSystem,
    base: &str,
    bytes: &[u8],
) -> Result<Option<String>, &'static str> {
    let options = SelectFileOptions::default().with_dir_selection_mode(true);
    let selection = select_file::<gui_permissions::GuiPermissions>(options).map_err(|error| {
        log::warn!("Folder picker failed: {error:?}");
        "Could not open Files. Try again."
    })?;
    let Some((folder, selected)) = selection.as_ref().and_then(|result| result.files().first())
    else {
        return Ok(None);
    };
    let (location, label) = match selected {
        PickerLocation::Internal => (fs::Location::User, "Internal"),
        PickerLocation::Airlock => (fs::Location::Airlock, "Airlock"),
        PickerLocation::External => (fs::Location::Usb, "External"),
    };

    let folder = folder.trim_matches('/');
    let result = (|| -> Result<String, fs::Error> {
        let dir = fs.open_dir(folder, location)?;
        let name = dir.pick_next_filename(format!("shrincs-{base}.json"), None)?;
        let path = if folder.is_empty() {
            name
        } else {
            format!("{folder}/{name}")
        };
        let partial = format!("{path}.part");
        let mut file = fs.open_file(
            &partial,
            location,
            fs::OpenFlags {
                read: false,
                write: true,
                create: true,
            },
        )?;
        let write_result = (|| -> Result<(), fs::Error> {
            file.set_len(0)?;
            file.write_all(bytes)?;
            file.flush()?;
            Ok(())
        })();
        drop(file);
        if let Err(error) = write_result.and_then(|()| fs.rename(&partial, &path, location)) {
            let _ = fs.remove(&partial, location);
            return Err(error);
        }
        Ok(format!("{label}/{path}"))
    })();
    result.map(Some).map_err(|error| {
        log::warn!("Proof export failed in {label}: {error}");
        match error {
            fs::Error::AccessDenied => "Allow file access or choose another location.",
            fs::Error::NoMedia | fs::Error::FileInUse => {
                "Location unavailable. Choose another folder."
            }
            _ => "Could not save here. Check storage or choose another folder.",
        }
    })
}

fn app_main(cx: AppContext, ui: AppWindow) {
    log_server::init_wait(env!("CARGO_CRATE_NAME")).unwrap();
    log::set_max_level(log::LevelFilter::Info);
    theme::init(&ui);

    let fs = cx.fs.clone();
    let default_profile = load_profile(&fs).unwrap_or_else(|error| {
        log::warn!("Could not load signing settings: {error}");
        ui.global::<AppState>().set_error_message(
            "Could not read signing settings. Review the default before creating a key.".into(),
        );
        KeyProfile::default()
    });
    let ctrl = Arc::new(Mutex::new(ControllerState::new(default_profile)));
    let qr_parts: Rc<RefCell<Option<ModelRc<SharedString>>>> = Rc::new(RefCell::new(None));

    let existing = load_vault(&fs);
    {
        let mut guard = ctrl.lock().unwrap();
        if let Ok(Some(rec)) = existing {
            guard.vault = Some(rec);
            sync_ui(&ui, &guard);
        } else {
            sync_ui(&ui, &guard);
            drop(guard);
            if existing.is_ok() {
                ui.global::<AppState>().set_page(5);
            } else {
                ui.global::<AppState>().set_error_message(
                    "The saved key could not be read. Reopen the app to retry.".into(),
                );
            }
        }
    }

    {
        let ui_weak = ui.as_weak();
        let ctrl = ctrl.clone();
        ui.global::<Callbacks>().on_navigate(move |page| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let state = ui.global::<AppState>();
            let mut guard = ctrl.lock().unwrap();
            if page == 6 {
                state.set_settings_return_page(state.get_page());
                guard.selected_profile = guard.default_profile;
            } else if state.get_page() == 6 {
                guard.selected_profile = guard.default_profile;
            } else if page == 5 {
                state.set_setup_replaces_key(true);
                guard.selected_profile = guard.default_profile;
            }
            state.set_page(page.clamp(0, 6));
            sync_ui(&ui, &guard);
        });
    }

    {
        let ui_weak = ui.as_weak();
        let ctrl = ctrl.clone();
        ui.global::<Callbacks>().on_cycle_preset(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let mut guard = ctrl.lock().unwrap();
            guard.selected_preset = (guard.selected_preset + 1) % PRESETS.len();
            sync_ui(&ui, &guard);
        });
    }

    {
        let ui_weak = ui.as_weak();
        let ctrl = ctrl.clone();
        ui.global::<Callbacks>().on_select_tree_profile(move |idx| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let mut guard = ctrl.lock().unwrap();
            guard.selected_profile = KeyProfile::from_index(idx);
            sync_ui(&ui, &guard);
        });
    }

    {
        let ui_weak = ui.as_weak();
        let ctrl = ctrl.clone();
        let fs = fs.clone();
        ui.global::<Callbacks>().on_save_profile(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let state = ui.global::<AppState>();
            let mut guard = ctrl.lock().unwrap();
            if save_profile(&fs, guard.selected_profile).is_err() {
                state.set_error_message("Could not save signing settings. Try again.".into());
                return;
            }
            guard.default_profile = guard.selected_profile;
            state.set_page(state.get_settings_return_page());
            sync_ui(&ui, &guard);
        });
    }

    {
        let ui_weak = ui.as_weak();
        let ctrl = ctrl.clone();
        let fs = fs.clone();
        ui.global::<Callbacks>().on_generate_key(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            if ui.global::<AppState>().get_busy() || ui.global::<AppState>().get_page() != 5 {
                return;
            }
            let profile = ctrl.lock().unwrap().default_profile;
            spawn_keygen(ui_weak.clone(), ctrl.clone(), fs.clone(), profile);
        });
    }

    {
        let ui_weak = ui.as_weak();
        let ctrl = ctrl.clone();
        let fs = fs.clone();
        ui.global::<Callbacks>().on_simulate_seed_restore(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let mut guard = ctrl.lock().unwrap();
            if let Some(ref mut rec) = guard.vault {
                let mut restored = rec.clone();
                restored.state_lost = true;
                let saved = save_vault(&fs, &restored);
                if !saved {
                    ui.global::<AppState>().set_error_message(
                        "Could not save the recovery state. Check storage and try again.".into(),
                    );
                    return;
                }
                *rec = restored;
                log::info!(
                    "SHRINCS_SEED_RESTORE,pubkey={},state_lost=true,durable={}",
                    rec.pubkey_hex,
                    saved
                );
            }
            ui.global::<AppState>().set_page(0);
            sync_ui(&ui, &guard);
        });
    }

    {
        let ui_weak = ui.as_weak();
        let ctrl = ctrl.clone();
        let qr_parts = qr_parts.clone();
        ui.global::<Callbacks>().on_open_pubkey_qr(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let mut guard = ctrl.lock().unwrap();
            let payload = {
                let Some(ref rec) = guard.vault else { return };
                format!("shrincs-pk:{}", rec.pubkey_hex)
            };
            let qr_img = render_qr_dark_on_white(&payload);
            *qr_parts.borrow_mut() = None;
            guard.qr_frame_idx = 0;

            let state = ui.global::<AppState>();
            state.set_qr_return_page(state.get_page());
            state.set_qr_title("Public Key".into());
            state.set_qr_subtitle("48-byte SHRINCS public key".into());
            state.set_qr_caption("Scan to import or verify".into());
            state.set_qr_is_animated(false);
            state.set_qr_image(qr_img);
            state.set_page(4);
        });
    }

    {
        let ui_weak = ui.as_weak();
        let ctrl = ctrl.clone();
        let fs = fs.clone();
        ui.global::<Callbacks>().on_sign_payload(move || {
            let Some(ui) = ui_weak.upgrade() else { return };

            let (seckey, pubkey, message, ctx_str, use_ctr, is_stateless) = {
                let mut guard = ctrl.lock().unwrap();
                let Some(ref mut rec) = guard.vault else {
                    return;
                };
                let Some(seckey) = rec.seckey_bytes() else {
                    return;
                };
                let Some(pubkey) = rec.pubkey_bytes() else {
                    return;
                };

                let chosen_ctr = if let Some(ctr) = rec.next_state_ctr() {
                    rec.state_ctr = ctr.saturating_add(1);
                    if !save_vault(&fs, rec) {
                        let state = ui.global::<AppState>();
                        state.set_error_message(
                            "Could not save the signing counter. Check storage and try again."
                                .into(),
                        );
                        state.set_page(0);
                        sync_ui(&ui, &guard);
                        return;
                    }
                    Some(ctr)
                } else {
                    None
                };

                let preset = PRESETS[guard.selected_preset];
                let msg = guard.current_message();
                guard.nonce = guard.nonce.wrapping_add(1);
                (
                    seckey,
                    pubkey,
                    msg,
                    preset.ctx.to_string(),
                    chosen_ctr,
                    chosen_ctr.is_none(),
                )
            };

            {
                let state = ui.global::<AppState>();
                state.set_busy(true);
                if is_stateless {
                    state.set_busy_title("Signing Stateless…".into());
                    state.set_busy_detail("Computing stateless SHRINCS signature".into());
                } else {
                    state.set_busy_title("Signing Stateful…".into());
                    state.set_busy_detail("Computing stateful SHRINCS signature".into());
                }
            }

            let ui_weak = ui_weak.clone();
            let ctrl = ctrl.clone();
            std::thread::spawn(move || {
                let t0 = Instant::now();
                let signed = shrincs_sign(&message, ctx_str.as_bytes(), &seckey, use_ctr, None);
                let sign_us = t0.elapsed().as_micros();

                let artifact = signed.ok().and_then(|(signature, path)| {
                    let tv = Instant::now();
                    let ok = shrincs_verify(&message, &signature, ctx_str.as_bytes(), &pubkey);
                    let verify_us = tv.elapsed().as_micros();
                    if !ok {
                        return None;
                    }

                    let art = SignedArtifact {
                        pubkey,
                        message,
                        ctx: ctx_str,
                        signature,
                        path,
                        slot_used: use_ctr,
                        sign_us,
                        verify_us,
                        tamper_flipped: false,
                        saved_path: None,
                        save_error: None,
                    };
                    Some(art)
                });

                let _ = slint::invoke_from_event_loop(move || {
                    let Some(ui) = ui_weak.upgrade() else {
                        return;
                    };
                    let mut guard = ctrl.lock().unwrap();
                    let state = ui.global::<AppState>();
                    state.set_busy(false);
                    if let Some(art) = artifact {
                        guard.last_sig = Some(art);
                        state.set_page(2);
                    } else {
                        state.set_error_message(
                            "Could not create a verified signature. Please try again.".into(),
                        );
                        state.set_page(0);
                    }
                    sync_ui(&ui, &guard);
                });
            });
        });
    }

    {
        let ui_weak = ui.as_weak();
        let ctrl = ctrl.clone();
        ui.global::<Callbacks>().on_toggle_tamper_bit(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let mut guard = ctrl.lock().unwrap();
            if let Some(ref mut art) = guard.last_sig {
                art.tamper_flipped = !art.tamper_flipped;
            }
            sync_ui(&ui, &guard);
        });
    }

    {
        let ui_weak = ui.as_weak();
        let ctrl = ctrl.clone();
        let fs = fs.clone();
        ui.global::<Callbacks>().on_save_proof(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let state = ui.global::<AppState>();
            if state.get_busy() {
                return;
            }
            let (base, bytes) = {
                let guard = ctrl.lock().unwrap();
                let Some(art) = &guard.last_sig else { return };
                if art.tamper_flipped || art.saved_path.is_some() {
                    return;
                }
                let proof = art.export_proof();
                let Ok(bytes) = serde_json::to_vec_pretty(&proof) else {
                    state.set_error_message("Could not prepare the proof file.".into());
                    return;
                };
                (proof.path, bytes)
            };
            state.set_busy_title("Save to Files".into());
            state.set_busy_detail("Choose a folder for the proof.".into());
            state.set_busy(true);
            let ui_weak = ui_weak.clone();
            let ctrl = ctrl.clone();
            let fs = fs.clone();
            std::thread::spawn(move || {
                let result = pick_folder_and_save(&fs, base, &bytes);
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(ui) = ui_weak.upgrade() else { return };
                    let mut guard = ctrl.lock().unwrap();
                    if let Some(art) = &mut guard.last_sig {
                        match result {
                            Ok(path) => {
                                art.saved_path = path;
                                art.save_error = None;
                            }
                            Err(message) => art.save_error = Some(message),
                        }
                    }
                    ui.global::<AppState>().set_busy(false);
                    sync_ui(&ui, &guard);
                });
            });
        });
    }

    {
        let ui_weak = ui.as_weak();
        let ctrl = ctrl.clone();
        let qr_parts = qr_parts.clone();
        ui.global::<Callbacks>().on_open_proof_qr(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let mut guard = ctrl.lock().unwrap();
            let (payload_bytes, subtitle) = {
                let Some(ref art) = guard.last_sig else {
                    return;
                };
                let proof = art.export_proof();
                let Ok(bytes) = serde_json::to_vec(&proof) else {
                    return;
                };
                let sub = format!(
                    "{} · SHRINCS BIP Proof",
                    format_bytes_long(art.signature.len())
                );
                (bytes, sub)
            };

            let Ok(cbor) = minicbor::to_vec(minicbor::bytes::ByteVec::from(payload_bytes)) else {
                return;
            };
            let parts = qrcode::encode_qr_parts("bytes", cbor, 180);
            let first = parts.row_data(0).unwrap_or_default();
            let img = render_qr_dark_on_white(first.as_str());
            *qr_parts.borrow_mut() = Some(parts);
            guard.qr_frame_idx = 1;

            let state = ui.global::<AppState>();
            state.set_qr_return_page(state.get_page());
            state.set_qr_title("Proof QR".into());
            state.set_qr_subtitle(subtitle.into());
            state.set_qr_caption("Animated UR 2.0 · Frame 1".into());
            state.set_qr_is_animated(true);
            state.set_qr_image(img);
            state.set_page(4);
        });
    }

    {
        let ui_weak = ui.as_weak();
        let ctrl = ctrl.clone();
        let qr_parts = qr_parts.clone();
        ui.global::<Callbacks>().on_advance_qr_frame(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let parts_ref = qr_parts.borrow();
            let Some(ref parts) = *parts_ref else { return };
            let count = parts.row_count().max(1);
            let mut guard = ctrl.lock().unwrap();
            let idx = guard.qr_frame_idx % count;
            guard.qr_frame_idx += 1;
            let frame = guard.qr_frame_idx;
            let part = parts.row_data(idx).unwrap_or_default();
            let img = render_qr_dark_on_white(part.as_str());
            let state = ui.global::<AppState>();
            state.set_qr_image(img);
            state.set_qr_caption(format!("Animated UR 2.0 · Frame {frame}").into());
        });
    }

    {
        let ui_weak = ui.as_weak();
        let qr_parts = qr_parts.clone();
        ui.global::<Callbacks>().on_close_qr(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            *qr_parts.borrow_mut() = None;
            let state = ui.global::<AppState>();
            state.set_qr_is_animated(false);
            state.set_page(state.get_qr_return_page());
        });
    }

    ui.run().expect("UI running");
}
