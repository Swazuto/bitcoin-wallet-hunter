# ₿ BTC WALLET HUNTER

Um gerador e verificador de carteiras Bitcoin escrito em Rust. O programa gera frases mnemônicas (seeds) aleatórias e verifica se o endereço correspondente possui saldo ou histórico de transações via API.

## 🚀 Funcionalidades

- **Múltiplos Padrões:** BIP32, BIP44, BIP49 e BIP84 (SegWit nativo; `BIP141` é aceito como alias de BIP84).
- **Derivação completa:** verifica `depth` índices de recebimento **e** de troco por conta (padrão: 3 + 3 por seed), em vez de só o índice 0 — carteiras que receberam fundos num outro índice não passam batido.
- **CLI + interativo:** rode com flags para scripts/CI (`--help`) ou sem argumentos no terminal para escolher as opções.
- **Resiliência de rede:** timeout de 15s, retry com backoff (429/5xx/rede), status HTTP validado e lote só vira `verified.txt` se a resposta for válida.
- **Telemetria:** seeds/s, contadores de seeds/endereços/achados/erros, CPU, RAM e tráfego por lote. `Ctrl+C` encerra limpo com resumo.
- **Modos de Operação:**
  - **Hunter Mode:** (Padrão) Gera frases mnemônicas aleatórias continuamente.
  - **Validator Mode:** `--verify-file verify.txt` (ou `verify.txt` ao lado do executável) lê as seeds, ignora linhas vazias/`#` e pula seeds inválidas com aviso.
- **Logs Automáticos:** `verified.txt` (endereços verificados); `found.txt` só para wallets que **ainda têm saldo**; `history.txt` para as que só têm histórico (receberam e já gastaram tudo) — guardadas separadas para revisitar depois. Ambos com saldo/recebido/nº de transações + seed, sem duplicatas entre execuções.
- **Cache persistente:** `seen.txt` guarda o SHA-256 de cada seed já testada (sem texto puro), então reexecuções não repetem trabalho. Um lote só entra no cache após resposta válida. Desligue com `--no-cache`.
- **Fallback de API:** se a blockchain.info falhar após os retries, o lote é consultado na mempool.space (8 endereços em paralelo).
- **Banco SQLite (`hunter.db`):** fonte da verdade do "já testado" — tabelas `seeds` (hash SHA-256; mnemonic só nas que deram hit/histórico) e `addresses` (índices por endereço e por seed, status `empty`/`history`/`found`, saldo/recebido/`n_tx`). Sobrevive a restarts e permite várias execuções sem repetir consulta. Os `.txt` continuam como export legível. `--no-db` volta ao `seen.txt`; `--db-file` muda o caminho. PostgreSQL só faz sentido com várias máquinas/processos ou um painel — um servidor para um único executável é overhead.
- **Testes:** `cargo test` cobre parsing de args, vetores BIP84/BIP44/BIP49 e parsing da resposta da API.

> Honestidade sobre o Hunter: uma seed aleatória de 12 palavras tem ~1 em 2¹²⁸ de chance de bater numa carteira real — é um projeto de estudo de derivação/consulta, não uma promessa de achar BTC. O modo Validator é o uso prático.

## 🛠️ Pré-requisitos

Para compilar o código fonte, você precisará de:

1. [Rust](https://www.rust-lang.org/tools/install) (Cargo)
2. **Windows Build Tools** (Visual Studio C++ Build Tools instalado)

## 📥 Instalação e Execução

1. Clone o repositório:
   ```bash
   git clone https://github.com/Swazuto/bitcoin-wallet-hunter.git
   cd bitcoin_wallet_hunter
   ```

2. Verificação de Erros (Sem Compilar): 
   ```bash
    cargo check
    ```

3. Modo Desenvolvimento (Teste Rápido):
   ```bash
   cargo run
   ```

4. Compilação para Produção (Executável Otimizado):
   ```bash
   cargo build --release
   ```
   O executável final será gerado em: target/release/bitcoin_wallet_hunter.exe

### 💻 Exemplos

```bash
# Hunter: BIP84, 12 palavras, 3 índices de recebimento + 3 de troco, 10 lotes
cargo run --release -- --type bip84 --words 12 --depth 3 --max-batches 10

# Validator: suas seeds, um lote de 50
cargo run --release -- --verify-file verify.txt --batch 50 --out ./saida

# Sem argumentos no terminal: escolhe tipo/palavras interativamente
cargo run --release
```

Opções: `-t/--type`, `-w/--words` (12/15/18/21/24), `--batch`, `--depth`, `--delay`, `--max-batches`, `--retries`, `-o/--out`. Veja `cargo run -- --help`.

### 📂 Como usar o Validator Mode
1. Crie um arquivo `verify.txt` na mesma pasta do executável (ou passe `--verify-file`).
2. Cole suas frases mnemônicas, uma seed phrase por linha.
3. Execute o programa. Ele detectará o arquivo automaticamente e iniciará a validação da sua lista.

## 🧹 Limpeza
Se desejar remover os arquivos de compilação e liberar espaço em disco:
```bash
cargo clean
```

---

## ⚠️ Aviso Legal (Disclaimer)

Este software foi desenvolvido exclusivamente para **fins educacionais e de pesquisa** sobre segurança criptográfica. 

1. **Sem Segundas Intenções:** O autor não incentiva, promove ou compactua com qualquer atividade ilícita. O objetivo deste projeto é demonstrar o funcionamento técnico da derivação de chaves sob os padrões BIP.
2. **Uso Responsável:** Qualquer tentativa de acessar fundos que não pertencem a você é ilegal e de sua inteira responsabilidade. 
3. **Sem Garantias:** O software é fornecido "como está" (AS IS), sem garantias de qualquer tipo. O autor não se responsabiliza por perdas financeiras, danos ao hardware ou quaisquer consequências decorrentes do uso desta ferramenta.

Ao baixar ou executar este código, você concorda que o faz por sua conta e risco, ciente de que o propósito desta ferramenta é puramente acadêmico.