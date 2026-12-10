# javasast-rs 🛡️🦀

[English](README.md) | **Português (BR)**

![Rust](https://img.shields.io/badge/Rust-000000?style=for-the-badge&logo=rust&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Android%20(Termux)-green?style=for-the-badge)
![OWASP](https://img.shields.io/badge/OWASP-Top%2010-red?style=for-the-badge)
[![CI](https://github.com/LuizGrochevski/javasast-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/LuizGrochevski/javasast-rs/actions/workflows/ci.yml)
![License](https://img.shields.io/badge/License-MIT-blue?style=for-the-badge)

javasast-rs é uma ferramenta mínima de **análise estática (SAST)** para código-fonte Java, escrita em **Rust**. Varre arquivos `.java` em busca de padrões inseguros conhecidos, sem precisar de parser AST completo — rápida, paralelizada, simples de rodar em qualquer pipeline, e pensada pra fechar o ciclo "construir → atacar → analisar código" junto com o **[apisec-rs](https://github.com/LuizGrochevski/apisec-rs)**.

Faz parte da mesma família de projetos de segurança que o **[Sentinel-RS](https://github.com/LuizGrochevski/Sentinel-RS)**, **Subleak-RS**, **TrapRS** e **apisec-rs**. Os exemplos de saída abaixo rodam contra o **[insecure-java-lab](https://github.com/LuizGrochevski/insecure-java-lab)**, um repositório próprio de código Java deliberadamente vulnerável usado como alvo de teste.

---

## ⚡ Início rápido

```bash
cargo install --git https://github.com/LuizGrochevski/javasast-rs
javasast-rs --path ./src/main/java
```

---

## 🚀 Funcionalidades

- 📁 Varredura recursiva de diretórios ou de um único arquivo `.java`, **paralelizada com `rayon`**
- 🧠 **12 regras de detecção** baseadas em regex/análise textual (linha a linha e, quando necessário, arquivo inteiro)
- 🙈 Suporte a **.gitignore** nativo (via a mesma engine de travessia do ripgrep) — build output, `node_modules` etc são ignorados automaticamente
- 🎯 Exclusões manuais via `--exclude <substring>` (repetível)
- 🔇 **Supressão inline** por linha (`// javasast-ignore`), pra silenciar um falso positivo pontual sem desligar a regra inteira
- 🚦 **`--fail-on <low|medium|high>`** — exit code não-zero pra travar pipelines de CI quando achados daquela severidade (ou pior) aparecem. Códigos de saída: `0` limpo, `1` achados no limite ou acima, `2` erro de configuração (caminho inexistente ou nenhum `.java`) — um erro de digitação no workflow quebra o build em vez de passar em silêncio
- 🔤 **Encodings legados** — arquivos que não são UTF-8 válido são lidos como ISO-8859-1 (comum em código Java legado brasileiro) em vez de serem ignorados, com aviso no stderr
- 📊 Exportação de relatórios em **JSON, Markdown e SARIF 2.1.0** (compatível com GitHub Code Scanning, Semgrep, CodeQL), além do terminal colorido
- 📌 **Modo baseline** — grava os achados atuais como "conhecidos" e só alerta sobre novos findings dali pra frente, essencial pra adotar em código legado sem gerar ruído
- 🧪 **35 testes automatizados** cobrindo caso positivo e negativo de cada regra
- 🔌 **[Plugin Maven](https://github.com/LuizGrochevski/javasast-maven-plugin)** e **[Plugin Gradle](https://github.com/LuizGrochevski/javasast-gradle-plugin)** — rodam o scan como parte do build e falham se acharem algo grave

---

## 🔍 Regras de detecção

| Regra | OWASP | O que detecta |
|---|---|---|
| `sql_injection` | A03 | Query montada por concatenação de string em `Statement`/`executeQuery` em vez de `PreparedStatement` |
| `hardcoded_secret` | A07 | Senhas, API keys, tokens e chaves AWS hardcoded no código |
| `insecure_deserialization` | A08 | Uso de `ObjectInputStream`/`readObject`/`XMLDecoder` com dado potencialmente não confiável |
| `weak_crypto` | A02 | Hash fraco (MD5/SHA-1), cifra DES, modo ECB |
| `path_traversal` | A01 | `File`/`Paths.get` construído por concatenação — risco de `../` |
| `xxe` | A05 | Factory de parser XML sem hardening visível contra XML External Entity |
| `permissive_cors` | A05 | `@CrossOrigin`/`allowedOrigins` com wildcard `*` |
| `command_injection` | A03 | `Runtime.exec`/`ProcessBuilder` com comando concatenado ou vindo de variável não checada |
| `insecure_random` | A02 | `java.util.Random` usado perto de nomes como token/senha/session — deveria ser `SecureRandom` |
| `disabled_tls_verification` | A05 | `HostnameVerifier`/`TrustManager` que aceita qualquer certificado |
| `sensitive_data_logging` | A09 | Log/print contendo senha, token, secret etc |
| `ssrf` | A10 | URL/RestTemplate montado com input concatenado ou vindo de variável não validada |

Todas as regras são heurísticas baseadas em texto/regex — pensadas pra apontar candidatos de alta confiança pra revisão manual, não pra ser um substituto de uma ferramenta SAST completa com parsing de AST e data-flow analysis.

---

## 🧠 Arquitetura

```
Diretório ou arquivo .java
   ↓
Scanner (travessia .gitignore-aware via crate `ignore`, + --exclude, paralelizado via rayon)
   ↓
12 Regras (regex/análise textual, linha a linha ou arquivo inteiro)
   ↓
Supressão inline (// javasast-ignore) + comparação com baseline (--baseline)
   ↓
Relatório (terminal colorido, JSON, Markdown, SARIF) + exit code (--fail-on)
```

---

## 🛠️ Tecnologias

| Tecnologia | Uso |
|---|---|
| Rust | Linguagem principal |
| Clap | CLI arguments |
| Regex | Detecção de padrões |
| ignore | Travessia de diretórios .gitignore-aware (mesma engine do ripgrep) |
| Rayon | Paralelização do scan entre arquivos |
| Serde / serde_json | Serialização JSON e SARIF |
| Colored | Output colorido no terminal |
| Anyhow | Tratamento de erros |

---

## 📦 Instalação

### Com cargo
```bash
cargo install --git https://github.com/LuizGrochevski/javasast-rs
```

### A partir do código-fonte (Linux)
```bash
git clone https://github.com/LuizGrochevski/javasast-rs.git
cd javasast-rs
cargo build --release
```

### Termux (Android/ARM)
```bash
pkg update && pkg upgrade
pkg install rust clang make git
git clone https://github.com/LuizGrochevski/javasast-rs.git
cd javasast-rs
cargo build --release
```

---

## 📄 Exemplos de uso

**Scan básico de um diretório**
```bash
./javasast-rs --path ./src/main/java
```

**Excluindo uma pasta extra além do .gitignore**
```bash
./javasast-rs --path ./src --exclude generated --exclude test-fixtures
```

**Exportando relatório em Markdown, JSON ou SARIF**
```bash
./javasast-rs --path ./src/main/java --output markdown --out-file report.md
./javasast-rs --path ./src/main/java --output json --out-file report.json
./javasast-rs --path ./src/main/java --output sarif --out-file report.sarif
```

**Uso em CI — falha o build se houver achado HIGH**
```bash
./javasast-rs --path ./src/main/java --fail-on high
```

**Suprimindo um falso positivo específico**
```java
private String debugToken = "test-token-12345"; // javasast-ignore
```

**Adotando em código legado sem gerar ruído (modo baseline)**
```bash
# Roda uma vez, marca tudo que já existe como "conhecido"
./javasast-rs --path ./src/main/java --save-baseline baseline.txt

# Daqui pra frente, só mostra o que é NOVO
./javasast-rs --path ./src/main/java --baseline baseline.txt
```

**Como plugin Maven** — veja o [javasast-maven-plugin](https://github.com/LuizGrochevski/javasast-maven-plugin) pra rodar o scan como parte do `mvn verify`.

---

## 📊 Exemplo de saída

```
Scanning 3 Java file(s)...
[HIGH] VulnerableCode.java:25 — Possible SQL injection: query built with string concatenation instead of a parameterized query (use PreparedStatement) (sql_injection)
    ResultSet rs = stmt.executeQuery("SELECT * FROM users WHERE name = '" + userInput + "'");
[HIGH] VulnerableCode.java:93 — URL built via string concatenation and likely fetched — if any part comes from user input, this is a Server-Side Request Forgery risk (OWASP A10) (ssrf)
    URL url = new URL(base + path);
[HIGH] TrustAllTls.java:12 — HostnameVerifier found whose verify() always returns true — this disables hostname validation entirely, allowing MITM attacks even with TLS in use (disabled_tls_verification)
    public boolean verify(String hostname, SSLSession session) {

25 findings total
```

---

## 🛣️ Roadmap

**v1 (concluído)**
- [x] Scanner recursivo de arquivos `.java`
- [x] 12 regras: SQL injection, hardcoded secrets, insecure deserialization, weak crypto, path traversal, XXE, permissive CORS, command injection, insecure random, disabled TLS verification, sensitive data logging, SSRF
- [x] Exportação de relatório em JSON, Markdown e SARIF 2.1.0
- [x] Travessia .gitignore-aware + `--exclude`
- [x] Supressão inline (`// javasast-ignore`)
- [x] `--fail-on` para exit code em CI
- [x] 35 testes automatizados
- [x] Modo baseline (`--save-baseline`/`--baseline`)
- [x] Paralelização do scan com `rayon`
- [x] [Plugin Maven](https://github.com/LuizGrochevski/javasast-maven-plugin)
- [x] [Plugin Gradle](https://github.com/LuizGrochevski/javasast-gradle-plugin)

**Próximos passos**

---

## 👨‍💻 Autor

**Luiz Felipe Grochevski** — [LinkedIn](https://www.linkedin.com/in/luiz-felipe-grochevski) | [GitHub](https://github.com/LuizGrochevski)

---

## ⚠️ Aviso

Este projeto é destinado exclusivamente para fins educacionais e de auditoria de código próprio ou autorizado. As regras são heurísticas baseadas em texto — sempre revise manualmente os achados antes de tratá-los como confirmados, especialmente os classificados como de menor severidade.

