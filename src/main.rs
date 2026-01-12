use bitcoin::{
    bip32::{DerivationPath, ExtendedPrivKey},
    network::constants::Network,
    Address, PublicKey, PrivateKey,
};
use bip39::{Mnemonic, Language};
use dialoguer::Select;
use reqwest::Client;
use serde_json::Value;
use std::{
    collections::HashMap, 
    fs::{self, OpenOptions}, 
    io::{BufRead, BufReader, Write}, 
    str::FromStr, 
    time::Duration, 
    env,
    sync::{Arc, atomic::{AtomicU64, Ordering}}
};
use tokio::time::sleep;
use sysinfo::{System, Pid};
use indicatif::{MultiProgress, ProgressBar, ProgressStyle};

fn print_banner() {
    print!("\x1b[2J\x1b[1;1H");
    let banner = r#"
╔════════════════════════════════════════════════════════════════╗
║    ██████╗ ████████╗ ██████╗     ██╗  ██╗██╗   ██╗███╗   ██╗   ║
║    ██╔══██╗╚══██╔══╝██╔════╝     ██║  ██║██║   ██║████╗  ██║   ║
║    ██████╔╝   ██║   ██║          ███████║██║   ██║██╔██╗ ██║   ║
║    ██╔══██╗   ██║   ██║          ██╔══██║██║   ██║██║╚██╗██║   ║
║    ██████╔╝   ██║   ╚██████╗     ██║  ██║╚██████╔╝██║ ╚████║   ║
║    ╚═════╝    ╚═╝    ╚═════╝     ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ║
║               B T C   W A L L E T   H U N T E R                ║
╚════════════════════════════════════════════════════════════════╝"#;
    println!("{}", banner);
}

fn format_bytes(bytes: u64) -> String {
    let kb = bytes as f64 / 1024.0;
    let mb = kb / 1024.0;
    if mb >= 1.0 { format!("{:.2} MB", mb) }
    else { format!("{:.2} KB", kb) }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let exe_path = env::current_exe()?;
    let exe_dir = exe_path.parent().unwrap();
    let verify_file_path = exe_dir.join("verify.txt");
    let my_pid = Pid::from(std::process::id() as usize);

    print_banner();

    let types = vec!["BIP32", "BIP44", "BIP49", "BIP84 (Recomendado)", "BIP141"];
    let selection = Select::new().with_prompt("[Type] Escolha o Endereço").items(&types).default(3).interact()?;

    let path_str = match selection {
        0 => "m/0/0", 1 => "m/44'/0'/0'/0/0", 2 => "m/49'/0'/0'/0/0",
        3 => "m/84'/0'/0'/0/0", 4 => "m/141'/0'/0'/0/0", _ => "m/84'/0'/0'/0/0",
    };

    let client = Client::new();
    let mut sys = System::new_all();
    let secp = bitcoin::secp256k1::Secp256k1::new();

    let mut word_count = 12;
    let mut word_count_str = String::from("12 (Recomendado)");
    let is_verifier = verify_file_path.exists();

    if !is_verifier {
        let word_options = vec!["12 (Recomendado)", "15", "18", "21", "24"];
        let word_idx = Select::new().with_prompt("[Words] Quantidade de palavras").items(&word_options).default(0).interact()?;
        word_count = match word_idx { 0 => 12, 1 => 15, 2 => 18, 3 => 21, 4 => 24, _ => 12 };
        word_count_str = word_options[word_idx].to_string();
    }

    print_banner();
    println!("[Type] Endereço: {}", types[selection]);
    println!("[Mode] Modo de Funcionamento: {}", if is_verifier { "Verifier (verify.txt)" } else { "Hunter (Geração Aleatória)" });
    println!("[Words] Quantidade de palavras: {}", if is_verifier { "Detectado no arquivo" } else { &word_count_str });
    println!("");

    let multi = MultiProgress::new();
    let sty = ProgressStyle::with_template("{msg}").unwrap();
    
    let pb_cpu = multi.add(ProgressBar::new(0));
    let pb_ram = multi.add(ProgressBar::new(0));
    let pb_net_up = multi.add(ProgressBar::new(0));
    let pb_net_down = multi.add(ProgressBar::new(0));
    let pb_progresso = multi.add(ProgressBar::new(0));
    
    for pb in &[&pb_cpu, &pb_ram, &pb_net_up, &pb_net_down, &pb_progresso] {
        pb.set_style(sty.clone());
    }

    let net_up_counter = Arc::new(AtomicU64::new(0));
    let net_down_counter = Arc::new(AtomicU64::new(0));

    if is_verifier {
        let file = fs::File::open(&verify_file_path)?;
        let reader = BufReader::new(file);
        let mut lines = reader.lines().filter_map(|l| l.ok());
        let mut count = 0;
        
        loop {
            let mut wallet_map = HashMap::new();
            for _ in 0..50 {
                if let Some(mnemonic_str) = lines.next() {
                    if let Ok(mnemonic) = Mnemonic::parse_in(Language::English, &mnemonic_str) {
                        let seed = mnemonic.to_seed("");
                        let root = ExtendedPrivKey::new_master(Network::Bitcoin, &seed)?;
                        let path = DerivationPath::from_str(path_str)?;
                        let derived = root.derive_priv(&secp, &path)?;
                        let pk = PrivateKey::from_slice(&derived.private_key.secret_bytes(), Network::Bitcoin)?;
                        let pubkey = PublicKey::from_private_key(&secp, &pk);
                        let address = match selection {
                            2 => Address::p2shwpkh(&pubkey, Network::Bitcoin).expect("E2"),
                            3 => Address::p2wpkh(&pubkey, Network::Bitcoin).expect("E3"),
                            _ => Address::p2pkh(&pubkey, Network::Bitcoin),
                        };
                        wallet_map.insert(address.to_string(), mnemonic_str);
                    }
                } else { break; }
            }
            if wallet_map.is_empty() { break; }
            count += wallet_map.len();
            update_telemetry(&mut sys, my_pid, count, &pb_cpu, &pb_ram, &pb_net_up, &pb_net_down, &pb_progresso, &net_up_counter, &net_down_counter);
            process_batch(&client, &wallet_map, exe_dir, &multi, &net_up_counter, &net_down_counter).await?;
            sleep(Duration::from_millis(500)).await;
        }
        pb_progresso.finish_with_message(format!("[FIM] {} sementes verificadas.", count));
    } else {
        let mut count = 0;
        loop {
            let mut wallet_map = HashMap::new();
            for _ in 0..50 {
                let mnemonic = Mnemonic::generate_in(Language::English, word_count)?;
                let seed = mnemonic.to_seed("");
                let root = ExtendedPrivKey::new_master(Network::Bitcoin, &seed)?;
                let path = DerivationPath::from_str(path_str)?;
                let derived = root.derive_priv(&secp, &path)?;
                let pk = PrivateKey::from_slice(&derived.private_key.secret_bytes(), Network::Bitcoin)?;
                let pubkey = PublicKey::from_private_key(&secp, &pk);
                let address = match selection {
                    2 => Address::p2shwpkh(&pubkey, Network::Bitcoin).expect("E2"),
                    3 => Address::p2wpkh(&pubkey, Network::Bitcoin).expect("E3"),
                    _ => Address::p2pkh(&pubkey, Network::Bitcoin),
                };
                wallet_map.insert(address.to_string(), mnemonic.to_string());
            }
            count += 50;
            update_telemetry(&mut sys, my_pid, count, &pb_cpu, &pb_ram, &pb_net_up, &pb_net_down, &pb_progresso, &net_up_counter, &net_down_counter);
            process_batch(&client, &wallet_map, exe_dir, &multi, &net_up_counter, &net_down_counter).await?;
            sleep(Duration::from_millis(500)).await;
        }
    }
    Ok(())
}

fn update_telemetry(
    sys: &mut System, 
    pid: Pid, 
    count: usize, 
    cpu: &ProgressBar, 
    ram: &ProgressBar, 
    up: &ProgressBar, 
    down: &ProgressBar, 
    prog: &ProgressBar,
    net_up: &Arc<AtomicU64>,
    net_down: &Arc<AtomicU64>
) {
    sys.refresh_process(pid);
    if let Some(proc) = sys.process(pid) {
        cpu.set_message(format!("[CPU] Uso do Processador: {:.2}%", proc.cpu_usage()));
        ram.set_message(format!("[RAM] Uso da Memória Ram: {}", format_bytes(proc.memory())));
    }
    
    let uploaded = net_up.load(Ordering::Relaxed);
    let downloaded = net_down.load(Ordering::Relaxed);

    up.set_message(format!("[Network] Upload: ↑{}", format_bytes(uploaded)));
    down.set_message(format!("[Network] Download: ↓{}", format_bytes(downloaded)));
    prog.set_message(format!("[PROGRESSO] {} analisadas...", count));
}

async fn process_batch(
    client: &Client, 
    wallet_map: &HashMap<String, String>, 
    dir: &std::path::Path, 
    multi: &MultiProgress,
    net_up: &Arc<AtomicU64>,
    net_down: &Arc<AtomicU64>
) -> Result<(), Box<dyn std::error::Error>> {
    let addrs: Vec<String> = wallet_map.keys().cloned().collect();
    let url = format!("https://blockchain.info/balance?active={}", addrs.join("|"));
    
    net_up.fetch_add(url.len() as u64, Ordering::Relaxed);

    let resp = client.get(url).send().await?;
    let body_bytes = resp.bytes().await?;
    
    net_down.fetch_add(body_bytes.len() as u64, Ordering::Relaxed);

    if let Ok(data) = serde_json::from_slice::<Value>(&body_bytes) {
        if let Some(obj) = data.as_object() {
            for (addr, info) in obj {
                let bal = info["final_balance"].as_u64().unwrap_or(0);
                if bal > 0 || info["total_received"].as_u64().unwrap_or(0) > 0 {
                    let seed = wallet_map.get(addr).unwrap();
                    let log = format!("\n[!] ENCONTRADO!\nEndereço: {}\nSemente: {}\n", addr, seed);
                    multi.println(log).unwrap();
                    let mut f_file = OpenOptions::new().append(true).create(true).open(dir.join("found.txt"))?;
                    writeln!(f_file, "Addr: {} | Seed: {}", addr, seed)?;
                }
            }
        }
        let mut v_file = OpenOptions::new().append(true).create(true).open(dir.join("verified.txt"))?;
        for addr in wallet_map.keys() { writeln!(v_file, "{}", addr)?; }
    }
    Ok(())
}