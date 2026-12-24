use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressKind {
    Bip32,
    Bip44,
    Bip49,
    Bip84,
}

impl AddressKind {
    pub fn label(self) -> &'static str {
        match self {
            AddressKind::Bip32 => "BIP32",
            AddressKind::Bip44 => "BIP44",
            AddressKind::Bip49 => "BIP49",
            AddressKind::Bip84 => "BIP84 (SegWit nativo)",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "bip32" | "32" => Some(AddressKind::Bip32),
            "bip44" | "44" => Some(AddressKind::Bip44),
            "bip49" | "49" => Some(AddressKind::Bip49),
            // BIP141 is the SegWit encoding, not a derivation purpose:
            // it maps to the BIP84 path / native p2wpkh addresses.
            "bip84" | "84" | "bip141" | "141" => Some(AddressKind::Bip84),
            _ => None,
        }
    }

    /// Derivation purpose for this standard.
    pub fn purpose(self) -> Option<u32> {
        match self {
            AddressKind::Bip32 => None,
            AddressKind::Bip44 => Some(44),
            AddressKind::Bip49 => Some(49),
            AddressKind::Bip84 => Some(84),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Hunter,
    Verifier,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub kind: AddressKind,
    pub word_count: usize,
    pub batch: usize,
    pub depth: usize,
    pub delay_ms: u64,
    pub max_batches: usize,
    pub retries: usize,
    pub mode: Mode,
    pub verify_file: Option<PathBuf>,
    pub cache: bool,
    pub cache_file: Option<PathBuf>,
    pub history_file: Option<PathBuf>,
    pub db: bool,
    pub db_file: Option<PathBuf>,
    pub db_url: Option<String>,
    pub webhook_url: Option<String>,
    /// 0 = sem teto. Seeds (e derivados) por segundo para não saturar a CPU.
    pub seeds_per_second: f64,
    pub hashes_per_second: f64,
    pub destination_wallet: Option<String>,
    pub sweep_enabled: bool,
    pub sweep_min_balance: u64,
    pub sweep_fee_rate: u64, // sats / vbyte
    pub output_dir: PathBuf,
    pub interactive: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            kind: AddressKind::Bip84,
            word_count: 12,
            batch: 50,
            depth: 3,
            delay_ms: 500,
            max_batches: 0, // 0 = infinite
            retries: 3,
            mode: Mode::Hunter,
            verify_file: None,
            cache: true,
            cache_file: None,
            history_file: None,
            db: true,
            db_file: None,
            db_url: None,
            webhook_url: None,
            seeds_per_second: 0.0,
            hashes_per_second: 0.0,
            destination_wallet: None,
            sweep_enabled: true,
            sweep_min_balance: 10_000,
            sweep_fee_rate: 2,
            output_dir: PathBuf::from("."),
            interactive: false,
        }
    }
}

pub fn valid_word_counts() -> &'static [usize] {
    &[12, 15, 18, 21, 24]
}

pub fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Config, String> {
    let mut cfg = Config::default();
    let mut it = args.into_iter();
    let _ = it.next(); // argv[0]

    while let Some(arg) = it.next() {
        let mut take_value = |flag: &str| -> Result<String, String> {
            it.next()
                .ok_or_else(|| format!("{flag} precisa de um valor"))
        };
        match arg.as_str() {
            "--help" | "-h" => return Err(HELP.into()),
            "--interactive" | "-i" => cfg.interactive = true,
            "--hunter" => cfg.mode = Mode::Hunter,
            "--verifier" => cfg.mode = Mode::Verifier,
            "--type" | "-t" => {
                let v = take_value(&arg)?;
                cfg.kind = AddressKind::from_name(&v).ok_or_else(|| {
                    format!("tipo desconhecido: {v} (use bip32, bip44, bip49, bip84)")
                })?;
            }
            "--words" | "-w" => {
                cfg.word_count = take_value(&arg)?
                    .parse::<usize>()
                    .map_err(|_| "palavras deve ser um numero".to_string())?;
                if !valid_word_counts().contains(&cfg.word_count) {
                    return Err(format!(
                        "palavras deve ser uma de: {}",
                        valid_word_counts()
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
            }
            "--batch" => {
                cfg.batch = take_value(&arg)?
                    .parse()
                    .map_err(|_| "batch deve ser um numero".to_string())?;
                if cfg.batch == 0 {
                    return Err("batch deve ser >= 1".into());
                }
            }
            "--depth" => {
                cfg.depth = take_value(&arg)?
                    .parse()
                    .map_err(|_| "depth deve ser um numero".to_string())?;
                if cfg.depth == 0 || cfg.depth > 100 {
                    return Err("depth deve estar entre 1 e 100".into());
                }
            }
            "--delay" => {
                cfg.delay_ms = take_value(&arg)?
                    .parse()
                    .map_err(|_| "delay deve ser um numero (ms)".to_string())?
            }
            "--max-batches" => {
                cfg.max_batches = take_value(&arg)?
                    .parse()
                    .map_err(|_| "max-batches deve ser um numero".to_string())?
            }
            "--retries" => {
                cfg.retries = take_value(&arg)?
                    .parse()
                    .map_err(|_| "retries deve ser um numero".to_string())?
            }
            "--verify-file" => {
                cfg.verify_file = Some(PathBuf::from(take_value(&arg)?));
                cfg.mode = Mode::Verifier;
            }
            "--no-cache" => cfg.cache = false,
            "--cache-file" => cfg.cache_file = Some(PathBuf::from(take_value(&arg)?)),
            "--history-file" => cfg.history_file = Some(PathBuf::from(take_value(&arg)?)),
            "--no-db" => cfg.db = false,
            "--db-file" => cfg.db_file = Some(PathBuf::from(take_value(&arg)?)),
            "--db-url" => cfg.db_url = Some(take_value(&arg)?),
            "--webhook" => cfg.webhook_url = Some(take_value(&arg)?),
            "--seeds-per-second" => {
                cfg.seeds_per_second = take_value(&arg)?
                    .parse()
                    .map_err(|_| "seeds-per-second deve ser um numero".to_string())?;
            }
            "--hashes-per-second" => {
                cfg.hashes_per_second = take_value(&arg)?
                    .parse()
                    .map_err(|_| "hashes-per-second deve ser um numero".to_string())?;
            }
            "--destination" => cfg.destination_wallet = Some(take_value(&arg)?),
            "--no-sweep" => cfg.sweep_enabled = false,
            "--sweep-min-balance" => {
                cfg.sweep_min_balance = take_value(&arg)?
                    .parse()
                    .map_err(|_| "sweep-min-balance deve ser um numero".to_string())?;
            }
            "--sweep-fee-rate" => {
                cfg.sweep_fee_rate = take_value(&arg)?
                    .parse()
                    .map_err(|_| "sweep-fee-rate deve ser um numero".to_string())?;
            }
            "--out" | "-o" => cfg.output_dir = PathBuf::from(take_value(&arg)?),
            other if other.starts_with("--type=") => {
                cfg.kind = AddressKind::from_name(&other["--type=".len()..])
                    .ok_or_else(|| format!("tipo desconhecido: {other}"))?;
            }
            other if other.starts_with("--words=") => {
                cfg.word_count = other["--words=".len()..]
                    .parse()
                    .map_err(|_| "palavras deve ser um numero".to_string())?;
            }
            other if other.starts_with("--batch=") => {
                cfg.batch = other["--batch=".len()..]
                    .parse()
                    .map_err(|_| "batch deve ser um numero".to_string())?;
            }
            other if other.starts_with("--depth=") => {
                cfg.depth = other["--depth=".len()..]
                    .parse()
                    .map_err(|_| "depth deve ser um numero".to_string())?;
            }
            other if other.starts_with("--delay=") => {
                cfg.delay_ms = other["--delay=".len()..]
                    .parse()
                    .map_err(|_| "delay deve ser um numero (ms)".to_string())?;
            }
            other => return Err(format!("argumento desconhecido: {other}")),
        }
    }

    if matches!(cfg.mode, Mode::Verifier) && cfg.verify_file.is_none() {
        // Main fills this in from the executable directory when absent.
    }
    Ok(cfg)
}

pub fn is_postgres_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    lower.starts_with("postgres://") || lower.starts_with("postgresql://")
}

/// --db-url wins; otherwise DATABASE_URL if it points at Postgres;
/// otherwise None (SQLite file is used).
pub fn effective_db_url(cfg: &Config) -> Option<String> {
    if let Some(url) = &cfg.db_url {
        return Some(url.clone());
    }
    std::env::var("DATABASE_URL")
        .ok()
        .filter(|u| is_postgres_url(u))
}

/// Effective seeds/second cap from both limits. Each seed derives
/// depth * (1 receive + 1 change) addresses (BIP32: depth * 1), so a
/// hashes/second cap translates into a seeds cap. 0 = unlimited.
pub fn effective_seeds_per_second(cfg: &Config) -> f64 {
    let mut cap = cfg.seeds_per_second;
    if cfg.hashes_per_second > 0.0 {
        let per_seed = if cfg.kind == AddressKind::Bip32 {
            cfg.depth as f64
        } else {
            cfg.depth as f64 * 2.0
        };
        let from_hashes = cfg.hashes_per_second / per_seed.max(1.0);
        cap = if cap <= 0.0 || from_hashes < cap {
            from_hashes
        } else {
            cap
        };
    }
    cap
}

pub const HELP: &str = "\
Bitcoin Wallet Hunter — gera/verifica seeds e consulta saldo na blockchain.info

Uso:
  bitcoin_wallet_hunter [opções]

Opções:
  -t, --type <BIP32|BIP44|BIP49|BIP84>   padrão de endereço (padrão: BIP84)
  -w, --words <12|15|18|21|24>           palavras na seed (padrão: 12)
  --batch <n>                            seeds por lote de consulta (padrão: 50)
  --depth <n>                            índices por conta/camada (padrão: 3)
  --delay <ms>                           espera entre lotes (padrão: 500)
  --max-batches <n>                      para após n lotes (0 = infinito)
  --retries <n>                          tentativas por lote (padrão: 3)
  --verify-file <caminho>                lê seeds de um arquivo (modo verifier)
  --no-cache                             não usa o cache de seeds testadas (seen.txt)
  --cache-file <caminho>                 arquivo de cache (padrão: <out>/seen.txt)
  --history-file <caminho>               arquivo de wallets com histórico (padrão: <out>/history.txt)
  --no-db                                sem SQLite (usa só seen.txt)
  --db-file <caminho>                    banco SQLite (padrão: <out>/hunter.db)
  --db-url <postgres://...>              usa PostgreSQL (sobrescreve --db-file; env DATABASE_URL)
  --webhook <url>                        webhook Discord p/ contas com saldo (env DISCORD_WEBHOOK_URL)
  --seeds-per-second <n>                 teto de seeds/s (0 = sem teto; env SEEDS_PER_SECOND)
  --hashes-per-second <n>                teto de enderecos derivados/s (env HASHES_PER_SECOND)
  --destination <endereco>               wallet p/ varrer saldo achado (env DESTINATION_WALLET)
  --no-sweep                             nao varre automaticamente
  --sweep-min-balance <sats>             minimo p/ varrer (padrao: 10000)
  --sweep-fee-rate <sats/vB>             taxa da varredura (padrao: 2)
  -o, --out <dir>                        diretório de saída (padrão: pasta do executável)
  -i, --interactive                      pergunta tipo/quantidade de palavras
  -h, --help                             mostra esta ajuda

Exemplos:
  bitcoin_wallet_hunter --type bip84 --words 12 --depth 5 --max-batches 10
  bitcoin_wallet_hunter --verify-file verify.txt
";

#[cfg(test)]
mod tests {
    use super::*;

    fn args(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn defaults_are_bip84_12() {
        let cfg = parse_args(args(&["bin"])).unwrap();
        assert_eq!(cfg.kind, AddressKind::Bip84);
        assert_eq!(cfg.word_count, 12);
        assert_eq!(cfg.depth, 3);
    }

    #[test]
    fn parses_equals_and_space_forms() {
        let cfg = parse_args(args(&["bin", "--type=bip49", "--words", "24", "--depth=2"])).unwrap();
        assert_eq!(cfg.kind, AddressKind::Bip49);
        assert_eq!(cfg.word_count, 24);
        assert_eq!(cfg.depth, 2);
    }

    #[test]
    fn bip141_aliases_to_bip84() {
        assert_eq!(AddressKind::from_name("bip141"), Some(AddressKind::Bip84));
    }

    #[test]
    fn rejects_bad_words_and_depth() {
        assert!(parse_args(args(&["bin", "--words", "13"])).is_err());
        assert!(parse_args(args(&["bin", "--depth", "0"])).is_err());
        assert!(parse_args(args(&["bin", "--type", "bip999"])).is_err());
        assert!(parse_args(args(&["bin", "--nope"])).is_err());
    }

    #[test]
    fn cache_defaults_on_and_can_be_disabled() {
        assert!(parse_args(args(&["bin"])).unwrap().cache);
        let cfg = parse_args(args(&["bin", "--no-cache", "--cache-file", "c.txt"])).unwrap();
        assert!(!cfg.cache);
        assert_eq!(cfg.cache_file, Some(PathBuf::from("c.txt")));
    }

    #[test]
    fn rate_limits_combine() {
        let mut cfg = parse_args(args(&["bin"])).unwrap();
        assert_eq!(effective_seeds_per_second(&cfg), 0.0);
        cfg.seeds_per_second = 10.0;
        assert_eq!(effective_seeds_per_second(&cfg), 10.0);
        // depth 3 BIP84 -> 6 enderecos/seed; 30 hashes/s = 5 seeds/s
        cfg.hashes_per_second = 30.0;
        assert_eq!(effective_seeds_per_second(&cfg), 5.0);
        cfg.seeds_per_second = 2.0;
        assert_eq!(effective_seeds_per_second(&cfg), 2.0);
    }

    #[test]
    fn postgres_detection() {
        assert!(is_postgres_url("postgres://u:p@localhost/db"));
        assert!(is_postgres_url(
            "postgresql://u:p@localhost/db?sslmode=require"
        ));
        assert!(!is_postgres_url("sqlite:hunter.db"));
        assert!(!is_postgres_url(""));
    }

    #[test]
    fn history_file_is_optional() {
        assert_eq!(parse_args(args(&["bin"])).unwrap().history_file, None);
        let cfg = parse_args(args(&["bin", "--history-file", "hist.txt"])).unwrap();
        assert_eq!(cfg.history_file, Some(PathBuf::from("hist.txt")));
    }

    #[test]
    fn verify_file_implies_verifier() {
        let cfg = parse_args(args(&["bin", "--verify-file", "seeds.txt"])).unwrap();
        assert_eq!(cfg.mode, Mode::Verifier);
    }
}
