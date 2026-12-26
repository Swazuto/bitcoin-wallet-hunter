mod api;
mod cache;
mod config;
mod db;
mod notify;
mod sweep;
mod wallet;

use api::build_client;
use bip39::Mnemonic;
use bitcoin::secp256k1::Secp256k1;
use config::{parse_args, AddressKind, Config, Mode, HELP};
use dialoguer::Select;
use std::{
    collections::{HashMap, HashSet},
    env,
    fs::{self, OpenOptions},
    io::{BufRead, BufReader, IsTerminal, Write},
    path::PathBuf,
    str::FromStr,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use sysinfo::{Pid, System};
use tokio::time::sleep;
use wallet::{derive_addresses, generate_mnemonic, Derived};

fn print_banner() {
    print!("\x1b[2J\x1b[1;1H");
    println!(
        r#"
╔════════════════════════════════════════════════════════════════╗
║    ██████╗ ████████╗ ██████╗     ██╗  ██╗██╗   ██╗███╗   ██╗   ║
║    ██╔══██╗╚══██╔══╝██╔════╝     ██║  ██║██║   ██║████╗  ██║   ║
║    ██████╔╝   ██║   ██║          ███████║██║   ██║██╔██╗ ██║   ║
║    ██╔══██╗   ██║   ██║          ██╔══██║██║   ██║██║╚██╗██║   ║
║    ██████╔╝   ██║   ╚██████╗     ██║  ██║╚██████╔╝██║ ╚████║   ║
║    ╚═════╝    ╚═╝    ╚═════╝     ╚═╝  ╚═╝ ╚═╝  ╚═══╝   ║
║               B T C   W A L L E T   H U N T E R                ║
╚════════════════════════════════════════════════════════════════╝"#
    );
}

fn format_bytes(bytes: u64) -> String {
    let kb = bytes as f64 / 1024.0;
    let mb = kb / 1024.0;
    if mb >= 1.0 {
        format!("{mb:.2} MB")
    } else {
        format!("{kb:.2} KB")
    }
}

/// Reads addresses already saved in a "Addr: X | ..." log so restarts
/// do not duplicate found.txt / history.txt entries.
fn load_saved_addresses(path: &PathBuf) -> HashSet<String> {
    let Ok(file) = fs::File::open(path) else {
        return HashSet::new();
    };
    let mut out = HashSet::new();
    for line in BufReader::new(file).lines().flatten() {
        if let Some(rest) = line.strip_prefix("Addr: ") {
            if let Some(addr) = rest
                .split(" | ")
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                out.insert(addr.to_string());
            }
        }
    }
    out
}

async fn sweep_if_possible(
    client: &reqwest::Client,
    secp: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>,
    cfg: &Config,
    derived: &[wallet::Derived],
    hit: &api::Hit,
    seed: &str,
) {
    let Some(dest_str) = &cfg.destination_wallet else {
        return;
    };
    let dest = match bitcoin::Address::from_str(dest_str) {
        Ok(a) => match a.require_network(bitcoin::network::constants::Network::Bitcoin) {
            Ok(a) => a,
            Err(e) => {
                eprintln!("[!] DESTINATION_WALLET invalida: {e}");
                return;
            }
        },
        Err(e) => {
            eprintln!("[!] DESTINATION_WALLET invalida: {e}");
            return;
        }
    };
    let Some(d) = derived.iter().find(|d| d.address == hit.address) else {
        return;
    };
    let mnemonic = match bip39::Mnemonic::parse_in(bip39::Language::English, seed) {
        Ok(m) => m,
        Err(_) => return,
    };
    let privkey = match wallet::derive_private_key(secp, &mnemonic, cfg.kind, d.change, d.index) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("[!] sweep: chave nao derivada: {e}");
            return;
        }
    };
    let utxos = match sweep::fetch_utxos(client, &hit.address).await {
        Ok(u) if !u.is_empty() => u,
        Ok(_) => {
            println!("[~] sweep: {} sem UTXOs uteis, pulando", hit.address);
            return;
        }
        Err(e) => {
            eprintln!("[!] sweep: UTXOs indisponiveis para {}: {e}", hit.address);
            return;
        }
    };
    match sweep::build_sweep_tx(&utxos, &privkey, &dest, cfg.kind, cfg.sweep_fee_rate) {
        Ok((tx, fee)) => match sweep::broadcast_tx(client, &tx).await {
            Ok(txid) => println!(
                "[$$] sweep de {} para {}: tx {txid} (taxa {fee} sats)",
                hit.address, dest_str
            ),
            Err(e) => eprintln!("[!] sweep: broadcast falhou para {}: {e}", hit.address),
        },
        Err(e) => println!("[~] sweep pulado para {}: {e}", hit.address),
    }
}

fn append_line(path: &PathBuf, line: &str) -> std::io::Result<()> {
    let mut f = OpenOptions::new().append(true).create(true).open(path)?;
    writeln!(f, "{line}")?;
    f.sync_all().ok();
    Ok(())
}

struct Stats {
    seeds: u64,
    addresses: u64,
    hits: u64,
    errors: u64,
    skipped: u64,
    history: u64,
    started: Instant,
    seen_found: HashSet<String>,
    seen_history: HashSet<String>,
}

impl Stats {
    fn new() -> Self {
        Self {
            seeds: 0,
            addresses: 0,
            hits: 0,
            errors: 0,
            skipped: 0,
            history: 0,
            started: Instant::now(),
            seen_found: HashSet::new(),
            seen_history: HashSet::new(),
        }
    }

    fn report(&self, sys: &System, pid: Pid, net_up: &AtomicU64, net_down: &AtomicU64) {
        let elapsed = self.started.elapsed().as_secs_f64().max(0.001);
        let cpu = sys
            .process(pid)
            .map(|p| format!("{:.1}%", p.cpu_usage()))
            .unwrap_or_else(|| "-".into());
        let ram = sys
            .process(pid)
            .map(|p| format_bytes(p.memory()))
            .unwrap_or_else(|| "-".into());
        println!(
            "[{:.0}s] seeds={} enderecos={} achados={} historicos={} erros={} puladas={} | {:.1} seeds/s | CPU {cpu} RAM {ram} | up {} down {}",
            elapsed,
            self.seeds,
            self.addresses,
            self.hits,
            self.history,
            self.errors,
            self.skipped,
            self.seeds as f64 / elapsed,
            format_bytes(net_up.load(Ordering::Relaxed)),
            format_bytes(net_down.load(Ordering::Relaxed)),
        );
    }
}

/// Asks the interactive questions only when there is a terminal to ask on.
fn maybe_prompt(cfg: &mut Config, is_verifier: bool) {
    let kinds = [
        AddressKind::Bip32,
        AddressKind::Bip44,
        AddressKind::Bip49,
        AddressKind::Bip84,
    ];
    let labels: Vec<&str> = kinds.iter().map(|k| k.label()).collect();
    let default = kinds.iter().position(|k| *k == cfg.kind).unwrap_or(3);
    if let Ok(idx) = Select::new()
        .with_prompt("[Type] Escolha o padrao de endereco")
        .items(&labels)
        .default(default)
        .interact()
    {
        cfg.kind = kinds[idx];
    }
    if !is_verifier {
        let words = [12, 15, 18, 21, 24];
        let labels: Vec<String> = words
            .iter()
            .enumerate()
            .map(|(i, w)| {
                if i == 0 {
                    format!("{w} (Recomendado)")
                } else {
                    w.to_string()
                }
            })
            .collect();
        let default = words.iter().position(|w| *w == cfg.word_count).unwrap_or(0);
        if let Ok(idx) = Select::new()
            .with_prompt("[Words] Quantidade de palavras")
            .items(&labels)
            .default(default)
            .interact()
        {
            cfg.word_count = words[idx];
        }
    }
}

fn mnemonic_source(cfg: &Config) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    // Verifier mode: load all seeds once (invalid lines are skipped loudly).
    if cfg.mode != Mode::Verifier {
        return Ok(Vec::new());
    }
    let path = cfg.verify_file.as_deref().expect("verifier needs a file");
    let file =
        fs::File::open(path).map_err(|e| format!("nao consegui abrir {}: {e}", path.display()))?;
    let mut seeds = Vec::new();
    for (n, line) in BufReader::new(file).lines().enumerate() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if Mnemonic::parse_in(bip39::Language::English, trimmed).is_ok() {
            seeds.push(trimmed.to_string());
        } else {
            eprintln!("[!] linha {} ignorada: seed invalida", n + 1);
        }
    }
    Ok(seeds)
}

fn parse_env_f64(key: &str) -> Option<f64> {
    env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|v| *v > 0.0)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // .env from the working directory, then next to the executable.
    let _ = dotenvy::dotenv();
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            let _ = dotenvy::from_path(dir.join(".env"));
        }
    }

    let mut cfg = match parse_args(env::args()) {
        Ok(c) => c,
        Err(msg) if msg == HELP => {
            print!("{HELP}");
            return Ok(());
        }
        Err(msg) => {
            eprintln!("erro: {msg}\n\n{HELP}");
            std::process::exit(2);
        }
    };

    // .env / environment fallbacks (explicit CLI flags win).
    if cfg.webhook_url.is_none() {
        cfg.webhook_url = env::var("DISCORD_WEBHOOK_URL")
            .ok()
            .filter(|v| !v.trim().is_empty());
    }
    if cfg.seeds_per_second == 0.0 {
        cfg.seeds_per_second = parse_env_f64("SEEDS_PER_SECOND").unwrap_or(0.0);
    }
    if cfg.hashes_per_second == 0.0 {
        cfg.hashes_per_second = parse_env_f64("HASHES_PER_SECOND").unwrap_or(0.0);
    }
    if cfg.destination_wallet.is_none() {
        cfg.destination_wallet = env::var("DESTINATION_WALLET")
            .ok()
            .filter(|v| !v.trim().is_empty());
    }
    if env::var("SWEEP_ENABLED")
        .map(|v| v.eq_ignore_ascii_case("false"))
        .unwrap_or(false)
    {
        cfg.sweep_enabled = false;
    }
    if let Some(v) = env::var("SWEEP_MIN_BALANCE")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        cfg.sweep_min_balance = v;
    }
    if let Some(v) = env::var("SWEEP_FEE_RATE").ok().and_then(|v| v.parse().ok()) {
        cfg.sweep_fee_rate = v;
    }
    let rate_cap = config::effective_seeds_per_second(&cfg);
    if cfg.output_dir == PathBuf::from(".") {
        if let Ok(exe) = env::current_exe() {
            if let Some(dir) = exe.parent() {
                cfg.output_dir = dir.to_path_buf();
            }
        }
    }
    if cfg.mode == Mode::Verifier && cfg.verify_file.is_none() {
        let candidate = cfg.output_dir.join("verify.txt");
        if candidate.exists() {
            cfg.verify_file = Some(candidate);
        } else {
            eprintln!("modo verifier sem --verify-file e sem verify.txt ao lado do executavel");
            return Ok(());
        }
    }
    fs::create_dir_all(&cfg.output_dir)?;

    print_banner();
    // Prompt only when explicitly asked, or with no flags on a TTY;
    // scripts/CI keep the defaults.
    if cfg.interactive || (std::env::args().len() <= 1 && std::io::stdin().is_terminal()) {
        let is_verifier = cfg.mode == Mode::Verifier;
        maybe_prompt(&mut cfg, is_verifier);
    }

    let client = build_client()?;
    let secp = Secp256k1::new();
    let mut sys = System::new_all();
    let my_pid = Pid::from(std::process::id() as usize);

    let verifier_seeds = mnemonic_source(&cfg)?;
    let verifier_total = verifier_seeds.len();
    let mut verifier_iter = verifier_seeds.into_iter().peekable();

    let stop = Arc::new(AtomicBool::new(false));
    {
        let stop = stop.clone();
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            stop.store(true, Ordering::Relaxed);
        });
    }

    let cache_path = cache::resolve_cache_path(&cfg.output_dir, &cfg.cache_file);
    let db_path = cfg
        .db_file
        .clone()
        .unwrap_or_else(|| cfg.output_dir.join("hunter.db"));
    let db_url = config::effective_db_url(&cfg);
    let db_conn = if cfg.db {
        // Postgres may still be booting when the container starts; retry.
        let mut last_err = String::new();
        let mut conn = None;
        for attempt in 1..=15 {
            match db_url.as_deref() {
                Some(url) => match db::Db::open(Some(url), &db_path).await {
                    Ok(c) => {
                        conn = Some(c);
                        break;
                    }
                    Err(e) => last_err = e.to_string(),
                },
                None => match db::Db::open(None, &db_path).await {
                    Ok(c) => {
                        conn = Some(c);
                        break;
                    }
                    Err(e) => last_err = e.to_string(),
                },
            }
            if attempt < 15 {
                eprintln!("[DB] tentativa {attempt}/15 falhou ({last_err}), aguardando 2s...");
                sleep(Duration::from_secs(2)).await;
            }
        }
        match conn {
            Some(c) => Some(c),
            None => {
                eprintln!("[DB] sem conexao apos 15 tentativas ({last_err}); seguindo sem DB neste boot");
                None
            }
        }
    } else {
        None
    };
    if let Some(conn) = &db_conn {
        println!(
            "[DB] {} ({})",
            conn.kind(),
            db_url.as_deref().unwrap_or("arquivo local")
        );
    }
    let mut seen_seeds: HashSet<String> = match &db_conn {
        Some(conn) => conn.load_seed_hashes().await?,
        None if cfg.cache => cache::load_seen(&cache_path),
        _ => HashSet::new(),
    };
    if !seen_seeds.is_empty() {
        println!("[Cache] {} seed(s) ja testadas", seen_seeds.len());
    }

    let history_path = cfg
        .history_file
        .clone()
        .unwrap_or_else(|| cfg.output_dir.join("history.txt"));
    let found_path = cfg.output_dir.join("found.txt");

    let net_up = Arc::new(AtomicU64::new(0));
    let net_down = Arc::new(AtomicU64::new(0));
    let mut stats = Stats::new();
    stats.seen_found = load_saved_addresses(&found_path);
    stats.seen_history = load_saved_addresses(&history_path);
    let mut batches_done = 0usize;

    println!("[Type] {}", cfg.kind.label());
    println!(
        "[Mode] {} | palavras={} batch={} depth={} delay={}ms cache={}",
        if cfg.mode == Mode::Verifier {
            format!("Verifier ({})", verifier_total)
        } else {
            "Hunter".into()
        },
        cfg.word_count,
        cfg.batch,
        cfg.depth,
        cfg.delay_ms,
        cfg.cache,
    );
    println!(
        "[Limites] {} seeds/s | webhook={}",
        if rate_cap > 0.0 {
            format!("{rate_cap:.1}")
        } else {
            "sem teto".into()
        },
        if cfg.webhook_url.is_some() {
            "Discord"
        } else {
            "off"
        }
    );
    println!("[Saida] {}\n", cfg.output_dir.display());

    'outer: loop {
        let batch_started = Instant::now();
        if stop.load(Ordering::Relaxed) {
            println!("\n[!] interrompido pelo usuario");
            break;
        }
        if cfg.max_batches > 0 && batches_done >= cfg.max_batches {
            break;
        }

        let mut derived: Vec<Derived> = Vec::new();
        let mut batch_seeds: Vec<String> = Vec::new();
        let mut seed_count = 0usize;
        // Hunter retries generation on cache hits; verifier just advances.
        let mut attempts = 0usize;
        while seed_count < cfg.batch && attempts < cfg.batch * 10 {
            attempts += 1;
            let mnemonic: Mnemonic = if cfg.mode == Mode::Verifier {
                match verifier_iter.next() {
                    Some(s) => match Mnemonic::parse_in(bip39::Language::English, &s) {
                        Ok(m) => m,
                        Err(_) => continue,
                    },
                    None => break,
                }
            } else {
                generate_mnemonic(cfg.word_count)?
            };
            if cfg.cache && seen_seeds.contains(&cache::seed_hash(&mnemonic.to_string())) {
                stats.skipped += 1;
                continue;
            }
            seed_count += 1;
            batch_seeds.push(mnemonic.to_string());
            derived.extend(derive_addresses(&secp, &mnemonic, cfg.kind, cfg.depth)?);
        }
        if seed_count == 0 {
            break 'outer; // verifier list exhausted
        }
        stats.seeds += seed_count as u64;
        batches_done += 1;

        // One entry per address (last seed wins on the rare collision).
        let mut wallet_map: HashMap<String, String> = HashMap::new();
        for d in &derived {
            wallet_map.insert(d.address.clone(), d.mnemonic.clone());
        }
        stats.addresses += wallet_map.len() as u64;

        sys.refresh_process(my_pid);
        let addrs: Vec<String> = wallet_map.keys().cloned().collect();
        let (hits, errors) =
            api::check_batch(&client, &addrs, cfg.retries, &net_up, &net_down).await;
        stats.errors += errors as u64;

        for hit in &hits {
            if let Some(seed) = wallet_map.get(&hit.address) {
                // Wallets still holding funds go to found.txt; wallets that
                // only have movement (balance already spent) go to history.txt
                // so they can be revisited later.
                let has_balance = hit.final_balance_satoshis > 0;
                let seen = if has_balance {
                    &mut stats.seen_found
                } else {
                    &mut stats.seen_history
                };
                if seen.insert(hit.address.clone()) {
                    println!(
                        "\n{} {} saldo={} sats recebido={} sats n_tx={}",
                        if has_balance {
                            "[!] ENCONTRADO!"
                        } else {
                            "[~] HISTORICO (saldo zerado)"
                        },
                        hit.address,
                        hit.final_balance_satoshis,
                        hit.total_received_satoshis,
                        hit.n_tx
                    );
                    println!("    Semente: {seed}");
                    append_line(
                        if has_balance {
                            &found_path
                        } else {
                            &history_path
                        },
                        &format!(
                            "Addr: {} | Seed: {} | Saldo: {} sats | Recebido: {} sats | Tx: {}",
                            hit.address,
                            seed,
                            hit.final_balance_satoshis,
                            hit.total_received_satoshis,
                            hit.n_tx
                        ),
                    )?;
                    if !has_balance {
                        stats.history += 1;
                    } else if let Some(url) = &cfg.webhook_url {
                        notify::send_found_webhook(&client, url, hit, seed).await;
                    }
                    if has_balance
                        && cfg.sweep_enabled
                        && hit.final_balance_satoshis >= cfg.sweep_min_balance
                    {
                        sweep_if_possible(&client, &secp, &cfg, &derived, hit, seed).await;
                    }
                }
                stats.hits += 1;
            }
        }
        // verified.txt: only after a successful batch, so a failed batch
        // does not look like checked work.
        if errors == 0 {
            let mut v = String::new();
            for addr in &addrs {
                v.push_str(addr);
                v.push('\n');
            }
            fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(cfg.output_dir.join("verified.txt"))?
                .write_all(v.as_bytes())?;
            if let Some(conn) = &db_conn {
                let hit_by_addr: HashMap<&str, &api::Hit> =
                    hits.iter().map(|h| (h.address.as_str(), h)).collect();
                let seeds_with_hits: HashSet<&str> = hit_by_addr
                    .values()
                    .filter_map(|h| wallet_map.get(&h.address).map(String::as_str))
                    .collect();
                let seed_records: Vec<db::SeedRecord> = batch_seeds
                    .iter()
                    .map(|seed| db::SeedRecord {
                        hash: db::seed_hash_of(seed),
                        mnemonic: seeds_with_hits
                            .contains(seed.as_str())
                            .then(|| seed.clone()),
                        kind: cfg.kind.label().to_string(),
                        words: cfg.word_count as i64,
                        depth: cfg.depth as i64,
                    })
                    .collect();
                let addr_records: Vec<db::AddressRecord> = derived
                    .iter()
                    .map(|d| {
                        let hit = hit_by_addr.get(d.address.as_str());
                        let (status, balance, received, n_tx) = match hit {
                            Some(h) if h.final_balance_satoshis > 0 => (
                                "found",
                                h.final_balance_satoshis,
                                h.total_received_satoshis,
                                h.n_tx,
                            ),
                            Some(h) => (
                                "history",
                                h.final_balance_satoshis,
                                h.total_received_satoshis,
                                h.n_tx,
                            ),
                            None => ("empty", 0, 0, 0),
                        };
                        db::AddressRecord {
                            address: d.address.clone(),
                            seed_hash: db::seed_hash_of(&d.mnemonic),
                            kind: cfg.kind.label().to_string(),
                            purpose: d.purpose.map(|p| p as i64),
                            change: d.change as i64,
                            index: d.index as i64,
                            status,
                            final_balance_satoshis: balance as i64,
                            total_received_satoshis: received as i64,
                            n_tx: n_tx as i64,
                        }
                    })
                    .collect();
                conn.record_batch(&seed_records, &addr_records).await?;
            } else if cfg.cache {
                cache::append_seen(&cache_path, &batch_seeds)?;
            }
            for seed in &batch_seeds {
                seen_seeds.insert(cache::seed_hash(seed));
            }
        }

        stats.report(&sys, my_pid, &net_up, &net_down);
        // Pace the cycle so CPU/API use stays under the configured cap.
        let mut wait_ms = cfg.delay_ms;
        if rate_cap > 0.0 && seed_count > 0 {
            let target = seed_count as f64 / rate_cap;
            let elapsed = batch_started.elapsed().as_secs_f64();
            if target > elapsed {
                wait_ms = wait_ms.max(((target - elapsed) * 1000.0).ceil() as u64);
            }
        }
        if wait_ms > 0 {
            sleep(Duration::from_millis(wait_ms)).await;
        }
    }

    println!(
        "\n[FIM] seeds={} enderecos={} achados={} historicos={} erros={} em {:.1}s",
        stats.seeds,
        stats.addresses,
        stats.hits,
        stats.history,
        stats.errors,
        stats.started.elapsed().as_secs_f64()
    );
    Ok(())
}
