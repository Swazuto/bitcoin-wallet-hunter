# ₿ BTC WALLET HUNTER

Um gerador e verificador de carteiras Bitcoin escrito em Rust. O programa gera frases mnemônicas (seeds) aleatórias e verifica se o endereço correspondente possui saldo ou histórico de transações via API.

## 🚀 Funcionalidades

- **Múltiplos Padrões:** Suporte para BIP32, BIP44, BIP49, BIP84 (SegWit Nativo) e BIP141.
- **Personalização:** Escolha entre seeds de 12, 15, 18, 21 ou 24 palavras.
- **Interface Interativa:** Painel visual no terminal com seleção de opções simplificada.
- **Telemetria em Tempo Real:** Monitoramento integrado de consumo de hardware e tráfego de rede durante a varredura.
- **Modos de Operação Duplos:**
  - **Hunter Mode:** (Padrão) Gera frases mnemônicas aleatórias continuamente.
  - **Validator Mode:** Se um arquivo `verify.txt` for encontrado na pasta do executável, o programa lerá as seeds deste arquivo (uma por linha) e verificará cada uma delas individualmente.
- **Logs Automáticos:** 
  - `verified.txt`: Lista todos os endereços verificados.
  - `found.txt`: Salva detalhes completos de carteiras encontradas com saldo ou movimentação.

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

### 📂 Como usar o Validator Mode
Para verificar uma lista de seeds que você já possui:
1. Crie um arquivo chamado `verify.txt` na mesma pasta do executável.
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