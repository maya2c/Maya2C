//! Wallet screens.

use leptos::prelude::*;
use leptos::task::spawn_local;

use crate::amount;
use crate::bridge;
use crate::{AppState, Screen};

/// Shortens a hex string for display.
pub fn short(hash: &str) -> String {
    if hash.len() <= 18 {
        return hash.to_string();
    }
    format!("{}…{}", &hash[..10], &hash[hash.len() - 6..])
}

/// Groups digits in threes: `1234567` → `1,234,567`.
///
/// For counts only (heights, nonces). Amounts go through `show_amount`, which
/// formats whole coins at 24 decimals; this would drop the decimal point.
pub fn group_digits(n: impl std::fmt::Display) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// A base-unit decimal string from IPC as the whole-coin amount a person
/// reads. Empty means "not loaded yet" and reads as zero, as it always has.
pub fn show_amount(base: &str) -> String {
    match amount::parse_base_units(base) {
        Ok(value) => amount::format_display(value),
        Err(amount::AmountError::Empty) => amount::format_display(primitive_types::U256::zero()),
        Err(_) => "invalid amount".to_string(),
    }
}

/// A base-unit decimal string as a plain value an input field can hold.
pub fn input_amount(base: &str) -> String {
    amount::parse_base_units(base).map_or_else(|_| String::new(), amount::format_input)
}

/// What someone typed, a whole-coin decimal, as the base-unit string IPC takes.
/// Rejected text is an error the form shows, never a rounded value.
pub fn typed_amount(text: &str) -> Result<String, amount::AmountError> {
    amount::parse_display(text.trim()).map(|value| value.to_string())
}

/// A transfer the user reviewed: what the core showed, and the exact inputs it
/// was computed from. Signing replays these, never the live form fields, so
/// the reviewed transaction is the one `sign_transfer` is asked to sign.
#[derive(Clone)]
pub struct Review {
    pub confirmation: bridge::Confirmation,
    pub index: u32,
    pub recipient: String,
    pub amount: String,
    pub fee: String,
    pub nonce: u64,
    pub terms: bridge::FeeTerms,
}

// ---------------------------------------------------------------------------
// setup
// ---------------------------------------------------------------------------

/// First run: create a wallet or recover an existing one.
pub mod setup {
    use super::*;

    /// Create-or-recover screen; `from_unlock` opens it on the phrase form.
    #[component]
    pub fn Setup(#[prop(optional)] from_unlock: bool) -> impl IntoView {
        let state = expect_context::<AppState>();
        let passphrase = RwSignal::new(String::new());
        let confirm = RwSignal::new(String::new());
        let phrase = RwSignal::new(String::new());
        let recovering = RwSignal::new(from_unlock);
        let busy = RwSignal::new(false);

        // Validated live, so a mistyped word is caught while it is still easy
        // to fix rather than after the wallet is created.
        let phrase_ok = RwSignal::new(false);
        Effect::new(move |_| {
            let candidate = phrase.get();
            if candidate.split_whitespace().count() < 12 {
                phrase_ok.set(false);
                return;
            }
            spawn_local(async move {
                phrase_ok.set(bridge::check_phrase(&candidate).await.unwrap_or(false));
            });
        });

        let create = move |_| {
            if passphrase.get() != confirm.get() {
                state.fail("The passphrases do not match.");
                return;
            }
            if passphrase.get().is_empty() {
                state.fail("A passphrase is required.");
                return;
            }
            busy.set(true);
            state.clear();
            spawn_local(async move {
                match bridge::create_wallet("primary", &passphrase.get()).await {
                    Ok(created) => {
                        state.accounts.set(vec![created.account]);
                        state.screen.set(Screen::Backup(created.mnemonic));
                    }
                    Err(error) => state.fail(error),
                }
                busy.set(false);
            });
        };

        let recover = move |_| {
            if passphrase.get() != confirm.get() {
                state.fail("The passphrases do not match.");
                return;
            }
            busy.set(true);
            state.clear();
            spawn_local(async move {
                match bridge::recover_wallet("primary", &phrase.get(), &passphrase.get()).await {
                    Ok(account) => {
                        state.accounts.set(vec![account]);
                        state.inform("Wallet recovered.");
                        state.screen.set(Screen::Wallet);
                    }
                    Err(error) => state.fail(error),
                }
                busy.set(false);
            });
        };

        view! {
            <section class="card">
                <h1>"Set up your wallet"</h1>
                <p class="muted">
                    "Your keys are encrypted with this passphrase and stored in your \
                     operating system's keychain. They never leave this device."
                </p>

                <label>"Passphrase"</label>
                <input
                    type="password"
                    prop:value=move || passphrase.get()
                    on:input=move |ev| passphrase.set(event_target_value(&ev))
                />

                <label>"Confirm passphrase"</label>
                <input
                    type="password"
                    prop:value=move || confirm.get()
                    on:input=move |ev| confirm.set(event_target_value(&ev))
                />

                <Show when=move || recovering.get()>
                    <label>"Recovery phrase"</label>
                    <textarea
                        rows="4"
                        placeholder="twenty four words, separated by spaces"
                        prop:value=move || phrase.get()
                        on:input=move |ev| phrase.set(event_target_value(&ev))
                    ></textarea>
                    <p class=move || if phrase_ok.get() { "hint ok" } else { "hint" }>
                        {move || {
                            let count = phrase.get().split_whitespace().count();
                            if count == 0 {
                                "Enter your recovery phrase.".to_string()
                            } else if phrase_ok.get() {
                                format!("{count} words · checksum valid")
                            } else {
                                format!("{count} words · not yet a valid phrase")
                            }
                        }}
                    </p>
                </Show>

                <div class="row">
                    <Show
                        when=move || !recovering.get()
                        fallback=move || view! {
                            <button
                                class="primary"
                                disabled=move || busy.get() || !phrase_ok.get()
                                on:click=recover
                            >
                                "Recover wallet"
                            </button>
                        }
                    >
                        <button class="primary" disabled=move || busy.get() on:click=create>
                            "Create new wallet"
                        </button>
                    </Show>
                </div>

                <button
                    class="ghost wide"
                    on:click=move |_| {
                        state.clear();
                        recovering.update(|value| *value = !*value);
                    }
                >
                    {move || if recovering.get() {
                        "Create a new wallet instead"
                    } else {
                        "I already have a recovery phrase"
                    }}
                </button>
                <Show when=move || from_unlock>
                    <button
                        class="ghost wide"
                        on:click=move |_| {
                            state.clear();
                            state.screen.set(Screen::Unlock);
                        }
                    >
                        "Back to unlock"
                    </button>
                </Show>
            </section>
        }
    }
}

// ---------------------------------------------------------------------------
// backup
// ---------------------------------------------------------------------------

/// One-time display of a new recovery phrase.
pub mod backup {
    use super::*;

    /// Shows the phrase once and requires an explicit acknowledgement.
    #[component]
    pub fn Backup(phrase: String) -> impl IntoView {
        let state = expect_context::<AppState>();
        let acknowledged = RwSignal::new(false);
        let words: Vec<String> = phrase.split_whitespace().map(str::to_string).collect();

        let numbered: Vec<_> = words
            .iter()
            .enumerate()
            .map(|(index, word)| {
                view! {
                    <li><span class="index">{index + 1}</span>{word.clone()}</li>
                }
            })
            .collect();

        view! {
            <section class="card">
                <h1>"Write this down"</h1>
                <p class="warn">
                    "These twenty four words are the only way to recover this wallet. \
                     They are shown once and cannot be displayed again."
                </p>

                <ol class="phrase">{numbered}</ol>

                <label class="check">
                    <input
                        type="checkbox"
                        prop:checked=move || acknowledged.get()
                        on:change=move |ev| acknowledged.set(event_target_checked(&ev))
                    />
                    "I have written down my recovery phrase and stored it safely."
                </label>

                <button
                    class="primary wide"
                    disabled=move || !acknowledged.get()
                    on:click=move |_| {
                        state.inform("Wallet created.");
                        state.screen.set(Screen::Wallet);
                    }
                >
                    "Continue"
                </button>
            </section>
        }
    }
}

// ---------------------------------------------------------------------------
// unlock
// ---------------------------------------------------------------------------

/// Passphrase prompt for a stored wallet.
pub mod unlock {
    use super::*;

    /// Unlock screen.
    #[component]
    pub fn Unlock() -> impl IntoView {
        let state = expect_context::<AppState>();
        let passphrase = RwSignal::new(String::new());
        let busy = RwSignal::new(false);

        let submit = move || {
            busy.set(true);
            state.clear();
            spawn_local(async move {
                match bridge::unlock("primary", &passphrase.get(), 3).await {
                    Ok(accounts) => {
                        state.accounts.set(accounts);
                        passphrase.set(String::new());
                        state.screen.set(Screen::Wallet);
                    }
                    Err(error) => state.fail(error),
                }
                busy.set(false);
            });
        };

        view! {
            <section class="card">
                <h1>"Unlock"</h1>
                <label>"Passphrase"</label>
                <input
                    type="password"
                    prop:value=move || passphrase.get()
                    on:input=move |ev| passphrase.set(event_target_value(&ev))
                    on:keydown=move |ev| { if ev.key() == "Enter" { submit(); } }
                />
                <button
                    class="primary wide"
                    disabled=move || busy.get()
                    on:click=move |_| submit()
                >
                    {move || if busy.get() { "Unlocking…" } else { "Unlock" }}
                </button>
                <p class="muted small">
                    "Unlocking runs a memory-hard key derivation, so it takes a moment."
                </p>
                // Without this, a stored wallet hides recovery entirely: Setup
                // is shown only when no wallet exists.
                <button
                    class="ghost wide"
                    on:click=move |_| {
                        state.clear();
                        state.screen.set(Screen::Recover);
                    }
                >
                    "Forgot passphrase? Recover with your recovery phrase"
                </button>
            </section>
        }
    }
}

// ---------------------------------------------------------------------------
// wallet
// ---------------------------------------------------------------------------

/// The main wallet view: accounts, balance, history.
pub mod wallet {
    use super::*;

    /// Wallet home.
    #[component]
    pub fn WalletView() -> impl IntoView {
        let state = expect_context::<AppState>();

        let refresh = move || {
            spawn_local(async move {
                let accounts = state.accounts.get_untracked();
                let index = state.selected.get_untracked() as usize;
                let Some(account) = accounts.get(index) else {
                    return;
                };
                match bridge::fetch_account(&state.node_url.get_untracked(), &account.address).await
                {
                    Ok(info) => state.account_state.set(info),
                    // A node being unreachable is an ordinary offline state,
                    // not an error worth a red banner every few seconds.
                    Err(error) => state.fail(format!("Could not reach the node: {error}")),
                }
                if let Ok(history) = bridge::history().await {
                    state.history.set(history);
                }
            });
        };

        Effect::new(move |_| {
            let _ = state.selected.get();
            refresh();
        });

        // The account list is a selector, so without this the wallet could only
        // ever show the one account derived at setup.
        let adding = RwSignal::new(false);
        let add_account = move |_| {
            adding.set(true);
            state.clear();
            spawn_local(async move {
                // Derive the next unused index rather than `len()`, so a gap in
                // the derived set cannot silently re-derive an existing account.
                let next = state
                    .accounts
                    .get_untracked()
                    .iter()
                    .map(|account| account.index + 1)
                    .max()
                    .unwrap_or(0);
                match bridge::derive_account(next).await {
                    // Re-read from the core instead of pushing locally: the core
                    // owns the account set, and this keeps the two in step.
                    Ok(_) => match bridge::list_accounts().await {
                        Ok(accounts) => {
                            state.accounts.set(accounts);
                            state.selected.set(next);
                        }
                        Err(error) => state.fail(error),
                    },
                    Err(error) => state.fail(error),
                }
                adding.set(false);
            });
        };

        let account_rows = move || {
            state
                .accounts
                .get()
                .into_iter()
                .map(|account| {
                    let index = account.index;
                    let address = account.address.clone();
                    view! {
                        <button
                            class=move || if state.selected.get() == index {
                                "account selected"
                            } else {
                                "account"
                            }
                            on:click=move |_| state.selected.set(index)
                        >
                            <span class="label">{format!("Account {index}")}</span>
                            <span class="mono">{short(&address)}</span>
                        </button>
                    }
                })
                .collect::<Vec<_>>()
        };

        let history_rows = move || {
            let entries = state.history.get();
            if entries.is_empty() {
                return view! {
                    <div class="empty">
                        <p>"No activity yet."</p>
                        <p class="muted small">
                            "Use Receive to get your address, or ask the faucet on \
                             maya2c.dev for testnet coins."
                        </p>
                    </div>
                }
                .into_any();
            }

            entries
                .into_iter()
                .map(|entry| {
                    let status = entry.status.clone();
                    let pill_class = format!("pill {}", status.to_lowercase());
                    let detail = entry.detail.clone().unwrap_or_default();
                    let has_detail = !detail.is_empty();
                    view! {
                        <div class="tx">
                            <div class="tx-head">
                                <span class="mono">{short(&entry.transfer.txid)}</span>
                                <span class=pill_class>{status}</span>
                            </div>
                            <div class="tx-body">
                                <span>{format!("→ {}", short(&entry.transfer.recipient))}</span>
                                <span class="amount">
                                    {format!(
                                        "\u{2212}{} (+{} fee)",
                                        show_amount(&entry.transfer.amount),
                                        show_amount(&entry.transfer.fee),
                                    )}
                                </span>
                            </div>
                            <Show when=move || has_detail>
                                <p class="hint">{detail.clone()}</p>
                            </Show>
                        </div>
                    }
                })
                .collect::<Vec<_>>()
                .into_any()
        };

        let selected_address = move || {
            let index = state.selected.get();
            state
                .accounts
                .get()
                .into_iter()
                .find(|a| a.index == index)
                .map(|a| a.address)
                .unwrap_or_default()
        };
        let go = move |screen: Screen| {
            state.clear();
            state.screen.set(screen);
        };

        view! {
            <section class="hero-card enter">
                <div class="hero-top">
                    <span class="label">{move || format!("Account {}", state.selected.get())}</span>
                    <span class="mono faint">{move || short(&selected_address())}</span>
                </div>
                <div class="hero-balance">
                    <span class="value">
                        {move || show_amount(&state.account_state.get().balance)}
                    </span>
                    <span class="unit">{amount::TICKER}</span>
                </div>
                <Show when=move || state.network.get().is_none_or(|n| n.is_test_network())>
                    <span class="testnet-tag">"Testnet MAYA \u{b7} no value"</span>
                </Show>
                <div class="actions">
                    <button
                        class="action"
                        on:click=move |_| go(Screen::Send(bridge::PaymentRequest::default()))
                    >
                        <span class="icon" aria-hidden="true">"\u{2197}"</span>
                        "Send"
                    </button>
                    <button class="action" on:click=move |_| go(Screen::Receive)>
                        <span class="icon" aria-hidden="true">"\u{2199}"</span>
                        "Receive"
                    </button>
                    <button class="action" on:click=move |_| go(Screen::Scan)>
                        <span class="icon" aria-hidden="true">"\u{2b1a}"</span>
                        "Scan"
                    </button>
                    <button class="action" on:click=move |_| go(Screen::Contacts)>
                        <span class="icon" aria-hidden="true">"\u{263a}"</span>
                        "Contacts"
                    </button>
                </div>
            </section>

            <section class="card enter">
                <h2>"Accounts"</h2>
                <div class="accounts">{account_rows}</div>
                <button
                    class="ghost wide"
                    disabled=move || adding.get()
                    on:click=add_account
                >
                    {move || if adding.get() { "Deriving…" } else { "Add account" }}
                </button>
            </section>

            <section class="card enter">
                <h2>"Recent activity"</h2>
                {history_rows}
            </section>

            <details class="card settings">
                <summary>"Network settings"</summary>
                <label>"Node endpoint"</label>
                <input
                    class="mono"
                    prop:value=move || state.node_url.get()
                    on:input=move |ev| state.node_url.set(event_target_value(&ev))
                />
                <p class="hint">
                    "The Maya2C public testnet by default. For your own node, use \
                     http://127.0.0.1:8545."
                </p>
                <button class="ghost wide" on:click=move |_| refresh()>"Refresh"</button>
            </details>
        }
    }
}

// ---------------------------------------------------------------------------
// scan
// ---------------------------------------------------------------------------

/// Camera QR scanner.
pub mod scan {
    use super::*;
    use crate::camera;

    const VIDEO_ID: &str = "scanner-video";
    const CANVAS_ID: &str = "scanner-canvas";

    /// Scanner screen.
    #[component]
    pub fn Scan() -> impl IntoView {
        let state = expect_context::<AppState>();
        let starting = RwSignal::new(true);
        let manual = RwSignal::new(String::new());

        Effect::new(move |_| {
            spawn_local(async move {
                if let Err(error) = camera::start(VIDEO_ID).await {
                    state.fail(format!("{error}. You can paste an address instead."));
                }
                starting.set(false);
            });
        });

        let capture = move |_| {
            state.clear();
            match camera::capture_frame(VIDEO_ID, CANVAS_ID) {
                Ok(png) => spawn_local(async move {
                    // Decoded and parsed in Rust: a QR payload is
                    // attacker-controlled input.
                    match bridge::scan_qr(&png, &state.genesis()).await {
                        Ok(request) => {
                            camera::stop(VIDEO_ID);
                            state.screen.set(Screen::Send(request));
                        }
                        Err(error) => state.fail(error),
                    }
                }),
                Err(error) => state.fail(error),
            }
        };

        let use_manual = move |_| {
            let input = manual.get();
            state.clear();
            spawn_local(async move {
                match bridge::parse_payment_uri(&input, &state.genesis()).await {
                    Ok(request) => {
                        camera::stop(VIDEO_ID);
                        state.screen.set(Screen::Send(request));
                    }
                    Err(error) => state.fail(error),
                }
            });
        };

        view! {
            <section class="card">
                <h1>"Scan a payment code"</h1>
                <div class="viewfinder">
                    <video id=VIDEO_ID autoplay playsinline muted></video>
                    <canvas id=CANVAS_ID class="hidden"></canvas>
                    <div class="reticle"></div>
                </div>

                <button class="primary wide" on:click=capture>"Capture"</button>

                <label>"Or paste an address"</label>
                <input
                    class="mono"
                    placeholder="maya:… or a 64-character address"
                    prop:value=move || manual.get()
                    on:input=move |ev| manual.set(event_target_value(&ev))
                />
                <button class="secondary wide" on:click=use_manual>"Use this address"</button>

                <button
                    class="ghost wide"
                    on:click=move |_| {
                        camera::stop(VIDEO_ID);
                        state.clear();
                        state.screen.set(Screen::Wallet);
                    }
                >
                    "Cancel"
                </button>
            </section>
        }
    }
}

// ---------------------------------------------------------------------------
// send
// ---------------------------------------------------------------------------

/// Compose, confirm, sign, and broadcast a transfer.
pub mod send {
    use super::*;

    /// Send screen.
    #[component]
    pub fn Send(request: bridge::PaymentRequest) -> impl IntoView {
        let state = expect_context::<AppState>();

        let recipient = RwSignal::new(request.recipient.clone());
        // A payment request carries base units; the form edits whole coins.
        let amount = RwSignal::new(
            request
                .amount
                .as_deref()
                .map(input_amount)
                .unwrap_or_default(),
        );
        let fee = RwSignal::new(String::new());
        let label = request.label.clone();
        let message = request.message.clone();
        // A chat request rides to the signer, which refuses another chain or
        // a request already paid (ADR-088).
        let chat = StoredValue::new(request.chat.clone());
        let preview = RwSignal::new(None::<Review>);
        // The core's verdict on the recipient; Review waits for it, and for the
        // read-back to be acknowledged when the address is new.
        let checked = RwSignal::new(None::<bridge::PasteCheck>);
        let acknowledged = RwSignal::new(false);
        // Each check is numbered; a reply for an older recipient is dropped,
        // so a slow answer cannot mark a newer paste as saved or known.
        let check_seq = StoredValue::new(0u64);
        let expires_at = request.expires_at;
        Effect::new(move |_| {
            let text = recipient.get();
            check_seq.update_value(|n| *n += 1);
            let seq = check_seq.get_value();
            // Untracked: the header polls the node, and a re-check on every
            // poll would clear the acknowledgement under the person's cursor.
            let genesis = state.genesis();
            checked.set(None);
            acknowledged.set(false);
            preview.set(None);
            if text.trim().is_empty() {
                return;
            }
            spawn_local(async move {
                let reply = bridge::check_recipient(&text, &genesis).await;
                if check_seq.get_value() != seq {
                    return;
                }
                match reply {
                    Ok(check) => checked.set(Some(check)),
                    Err(error) => state.fail(error),
                }
            });
        });
        let ready = move || {
            checked
                .get()
                .is_some_and(|c| !c.new_recipient || acknowledged.get())
        };
        let signed = RwSignal::new(None::<bridge::SignedTransfer>);
        let busy = RwSignal::new(false);
        let fee_terms = RwSignal::new(bridge::FeeTerms::default());

        // Priced by the node: on a fee-market chain a flat guess is refused as
        // underpaid, and the fee must go to the collector the node names.
        Effect::new(move |_| {
            let node_url = state.node_url.get();
            let index = state.selected.get();
            let nonce = state.account_state.get().nonce;
            spawn_local(async move {
                match bridge::fee_options(&node_url, index, nonce).await {
                    Ok(terms) => {
                        // Standard, the second tier, is the default.
                        if let Some(standard) = terms.options.get(1) {
                            fee.set(input_amount(&standard.fee));
                        }
                        fee_terms.set(terms);
                    }
                    Err(error) => state.fail(format!("Could not read fees from the node: {error}")),
                }
            });
        });

        let build_preview = move |_| {
            let Ok(amount_value) = typed_amount(&amount.get()) else {
                state.fail(amount::decimal_places_message("Amount"));
                return;
            };
            let Ok(fee_value) = typed_amount(&fee.get()) else {
                state.fail(amount::decimal_places_message("Fee"));
                return;
            };
            state.clear();
            let index = state.selected.get();
            let nonce = state.account_state.get().nonce;
            let to = recipient.get();
            // Captured now: signing replays these terms, so the chain and the
            // collector the user reviewed cannot drift before the signature.
            let terms = fee_terms.get_untracked();

            spawn_local(async move {
                let outcome =
                    bridge::preview_transfer(index, &to, &amount_value, &fee_value, nonce, &terms)
                        .await;
                match outcome {
                    Ok(confirmation) => preview.set(Some(Review {
                        confirmation,
                        index,
                        recipient: to,
                        amount: amount_value,
                        fee: fee_value,
                        nonce,
                        terms,
                    })),
                    Err(error) => state.fail(error),
                }
            });
        };

        let sign = move |_| {
            let Some(review) = preview.get() else {
                return;
            };
            busy.set(true);
            let chat = chat.get_value();
            spawn_local(async move {
                let outcome = bridge::sign_transfer(
                    review.index,
                    &review.recipient,
                    &review.amount,
                    &review.fee,
                    review.nonce,
                    &review.terms,
                    &review.confirmation.signing_hash,
                    expires_at,
                    chat.as_ref(),
                )
                .await;
                match outcome {
                    Ok(transfer) => {
                        signed.set(Some(transfer));
                        state.inform("Signed. This transaction can be broadcast from any device.");
                        if let Ok(history) = bridge::history().await {
                            state.history.set(history);
                        }
                    }
                    Err(error) => state.fail(error),
                }
                busy.set(false);
            });
        };

        let send_now = move |_| {
            let Some(transfer) = signed.get() else {
                return;
            };
            busy.set(true);
            spawn_local(async move {
                let outcome =
                    bridge::broadcast(&state.node_url.get_untracked(), &transfer.raw_hex).await;
                match outcome {
                    Ok(txid) => {
                        let _ = bridge::record_outcome(&transfer.txid, true, None).await;
                        if let Ok(history) = bridge::history().await {
                            state.history.set(history);
                        }
                        state.clear();
                        state.screen.set(Screen::Sent(crate::receive::SentTransfer {
                            txid,
                            amount: transfer.amount.clone(),
                            recipient: transfer.recipient.clone(),
                        }));
                    }
                    Err(error) => {
                        let _ = bridge::record_outcome(&transfer.txid, false, Some(error.clone()))
                            .await;
                        state.fail(error);
                    }
                }
                busy.set(false);
            });
        };

        let fee_buttons = move || {
            fee_terms
                .get()
                .options
                .into_iter()
                .map(|option| {
                    let shown = input_amount(&option.fee);
                    let on_click = shown.clone();
                    let chip_value = show_amount(&option.fee);
                    view! {
                        <button
                            class=move || if fee.get() == shown {
                                "chip selected"
                            } else {
                                "chip"
                            }
                            on:click=move |_| fee.set(on_click.clone())
                        >
                            {option.label.clone()}
                            <span class="chip-value">{chip_value}</span>
                        </button>
                    }
                })
                .collect::<Vec<_>>()
        };

        view! {
            <section class="card">
                <h1>"Send"</h1>

                <Show when={let label = label.clone(); move || label.is_some()}>
                    <p class="hint">
                        {
                            let label = label.clone().unwrap_or_default();
                            format!("Requested by \u{201c}{label}\u{201d} — this name is \
                                     supplied by the payee and is not verified.")
                        }
                    </p>
                </Show>

                <Show when={let message = message.clone(); move || message.is_some()}>
                    <p class="hint">
                        {
                            let message = message.clone().unwrap_or_default();
                            format!("Message from the payee (not verified): \u{201c}{message}\u{201d}")
                        }
                    </p>
                </Show>

                <label>"Recipient (paste, scan or pick a contact)"</label>
                // Typing is refused: a recipient comes from the book, a scanned
                // code or a paste, and each paste is checked by the core.
                // Deleting stays allowed so the field can be cleared.
                <input
                    class="mono"
                    prop:value=move || recipient.get()
                    on:beforeinput=move |ev| {
                        let kind = js_sys::Reflect::get(&ev, &"inputType".into())
                            .ok()
                            .and_then(|v| v.as_string())
                            .unwrap_or_default();
                        if !(kind.starts_with("insertFromPaste") || kind.starts_with("delete")) {
                            ev.prevent_default();
                        }
                    }
                    on:input=move |ev| recipient.set(event_target_value(&ev))
                />
                <crate::contacts::RecipientCheck check=checked acknowledged=acknowledged/>

                <label>"Amount"</label>
                <input
                    type="number"
                    min="0"
                    prop:value=move || amount.get()
                    on:input=move |ev| amount.set(event_target_value(&ev))
                />

                <label>"Network fee"</label>
                <div class="chips">{fee_buttons}</div>
                <input
                    type="number"
                    min="0"
                    prop:value=move || fee.get()
                    on:input=move |ev| fee.set(event_target_value(&ev))
                />
                <p class="hint">
                    {move || if fee_terms.get().collector.is_some() {
                        "The network burns the base fee; anything above it tips the                          validators. Below Economy, the node refuses the transfer."
                    } else {
                        "This network charges no fee. Any fee you set is burned."
                    }}
                </p>

                <Show
                    when=move || preview.get().is_some()
                    fallback=move || view! {
                        <button class="primary wide" disabled=move || !ready() on:click=build_preview>"Review"</button>
                    }
                >
                    {move || {
                        let review = preview.get().expect("checked");
                        // Every line here is rendered from the core's confirmation;
                        // nothing is summarised in this file.
                        let c = review.confirmation;
                        let is_signed = signed.get().is_some();
                        let fee_exceeds = c.fee_exceeds_amount;
                        view! {
                            // The core's review, most severe first, above everything else.
                            {c.warnings
                                .into_iter()
                                .map(|w| view! { <p class="hint warning">{w}</p> })
                                .collect_view()}
                            <div class="summary">
                                <p class="description">{c.description}</p>
                                <div><span>"To"</span><span class="mono">{c.recipient.unwrap_or_default()}</span></div>
                                <div><span>"Amount"</span><span>{c.amount.unwrap_or_default()}</span></div>
                                <div><span>"Fee"</span><span>{c.fee.unwrap_or_default()}</span></div>
                                <div><span>"Network"</span><span>{c.network}</span></div>
                                <div><span>"Address prefix"</span><span class="mono">{c.address_prefix}</span></div>
                                <div><span>"Chain"</span><span class="mono">{c.chain_prefix}</span></div>
                                <div><span>"From"</span><span class="mono">{c.sender}</span></div>
                                <div><span>"Nonce"</span><span>{c.nonce}</span></div>
                                <div><span>"Valid until"</span><span>{c.valid_until}</span></div>
                                <div><span>"Signing hash"</span><span class="mono">{c.signing_hash}</span></div>
                                {c.details
                                    .into_iter()
                                    .map(|(label, value)| view! {
                                        <div><span>{label}</span><span class="mono">{value}</span></div>
                                    })
                                    .collect_view()}
                            </div>
                            // The collector itself is checked in the wallet core against
                            // the chain's fixed address; the size of the fee is the user's
                            // to judge, so an unusual one is called out before signing.
                            <Show when=move || fee_exceeds>
                                <p class="hint warning">
                                    "The fee is larger than the amount you are sending.                                      Check it before signing."
                                </p>
                            </Show>

                            <Show
                                when=move || is_signed
                                fallback=move || view! {
                                    <button
                                        class="primary wide"
                                        disabled=move || busy.get()
                                        on:click=sign
                                    >
                                        "Sign offline"
                                    </button>
                                }
                            >
                                <div class="raw">
                                    <label>"Signed transaction"</label>
                                    <textarea class="mono" rows="4" readonly>
                                        {move || signed.get().map(|t| t.raw_hex).unwrap_or_default()}
                                    </textarea>
                                    <p class="hint">
                                        "This hex is a complete transaction. It can be copied to \
                                         an online device and broadcast there, so this machine \
                                         never needs a network connection."
                                    </p>
                                </div>
                                <button
                                    class="primary wide"
                                    disabled=move || busy.get()
                                    on:click=send_now
                                >
                                    "Broadcast now"
                                </button>
                            </Show>
                        }
                    }}
                </Show>

                <button
                    class="ghost wide"
                    on:click=move |_| {
                        state.clear();
                        state.screen.set(Screen::Wallet);
                    }
                >
                    "Back"
                </button>
            </section>
        }
    }
}
