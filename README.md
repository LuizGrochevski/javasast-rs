# javasast-rs 🛡️🦀

![Rust](https://img.shields.io/badge/Rust-000000?style=for-the-badge&logo=rust&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Android%20(Termux)-green?style=for-the-badge)
![OWASP](https://img.shields.io/badge/OWASP-Top%2010-red?style=for-the-badge)
![License](https://img.shields.io/badge/License-Educational-orange?style=for-the-badge)

javasast-rs é uma ferramenta mínima de **análise estática (SAST)** para código-fonte Java, escrita em **Rust**. Varre arquivos `.java` em busca de padrões inseguros conhecidos, sem precisar de parser AST completo — rápida, simples de rodar em qualquer pipeline, e pensada pra fechar o ciclo "construir → atacar → analisar código" junto com o **[apisec-rs](https://github.com/LuizGrochevski/apisec-rs)**.

Faz parte da mesma família de projetos de segurança que o **[Sentinel-RS](https://github.com/LuizGrochevski/Sentinel-RS)**, **Subleak-RS**, **TrapRS** e **apisec-rs**.

---

## 🚀 Funcionalidades

- 📁 Varredura recursiva de diretórios ou de um único arquivo `.java`
- 🧠 **7 regras de detecção** baseadas em regex/análise textual (linha a linha e, quando necessário, arquivo inteiro)
- 🙈 Suporte a **.gitignore** nativo (via a mesma engine de travessia do ripgrep) — build output, `node_modules` etc são ignorados automaticamente
- 🎯 Exclusões manuais via `--exclude <substring>` (repetível)
- 🔇 **Supressão inline** por linha (`// javasast-ignore`), pra silenciar um falso positivo pontual sem desligar a regra inteira
- 🚦 **`--fail-on <low|medium|high>`** — exit code não-zero pra travar pipelines de CI quando achados daquela severidade (ou pior) aparecem
- 📊 Exportação de relatórios em **JSON e Markdown**, além do terminal colorido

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

Todas as regras são heurísticas baseadas em texto/regex — pensadas pra apontar candidatos de alta confiança pra revisão manual, não pra ser um substituto de uma ferramenta SAST completa com parsing de AST e data-flow analysis.

---

## 🧠 Arquitetura

```
Diretório ou arquivo .java
   ↓
Scanner (travessia .gitignore-aware via crate `ignore`, + --exclude)
   ↓
7 Regras (regex/análise textual, linha a linha)
   ↓
Supressão inline (// javasast-ignore)
   ↓
Relatório (terminal colorido, JSON, Markdown) + exit code (--fail-on)
```

---

## 🛠️ Tecnologias

| Tecnologia | Uso |
|---|---|
| Rust | Linguagem principal |
| Clap | CLI arguments |
| Regex | Detecção de padrões |
| ignore | Travessia de diretórios .gitignore-aware (mesma engine do ripgrep) |
| Serde / serde_json | Serialização JSON |
| Colored | Output colorido no terminal |
| Anyhow | Tratamento de erros |

---

## 📦 Instalação

### Linux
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

**Exportando relatório em Markdown**
```bash
./javasast-rs --path ./src/main/java --output markdown --out-file report.md
```

**Exportando relatório em JSON**
```bash
./javasast-rs --path ./src/main/java --output json --out-file report.json
```

**Uso em CI — falha o build se houver achado HIGH**
```bash
./javasast-rs --path ./src/main/java --fail-on high
```

**Suprimindo um falso positivo específico**
```java
private String debugToken = "test-token-12345"; // javasast-ignore
```

---

## 📊 Exemplo de saída

```
Scanning 1 Java file(s)...
[HIGH] VulnerableCode.java:19 — Possible SQL injection: query built with string concatenation instead of a parameterized query (use PreparedStatement) (sql_injection)
    ResultSet rs = stmt.executeQuery("SELECT * FROM users WHERE name = '" + userInput + "'");
[HIGH] VulnerableCode.java:13 — Possible hardcoded secret/credential — move to environment variables or a secrets manager (hardcoded_secret)
    private String password = "SuperSecret123";
[MEDIUM] VulnerableCode.java:50 — Wildcard CORS origin ('*') found — allows any site to make credentialed cross-origin requests; scope to specific trusted origins instead (permissive_cors)
    @CrossOrigin(origins = "*")

13 findings total
```

---

## 🛣️ Roadmap

**v1 (concluído)**
- [x] Scanner recursivo de arquivos `.java`
- [x] 7 regras: SQL injection, hardcoded secrets, insecure deserialization, weak crypto, path traversal, XXE, permissive CORS
- [x] Exportação de relatório em JSON e Markdown
- [x] Travessia .gitignore-aware + `--exclude`
- [x] Supressão inline (`// javasast-ignore`)
- [x] `--fail-on` para exit code em CI

**Próximos passos**
- [ ] Regra de **command injection** (`Runtime.exec`/`ProcessBuilder` com input concatenado)
- [ ] Regra de **insecure random** (`java.util.Random` usado pra token/senha em vez de `SecureRandom`)
- [ ] Regra de **TLS/verificação de certificado desabilitada** (`TrustManager`/`HostnameVerifier` que aceita tudo)
- [ ] Regra de **log de dado sensível** (senha/token sendo logado ou impresso)
- [ ] Regra de **SSRF** (request HTTP montado com URL vinda de input do usuário)
- [ ] Suíte de testes automatizados (uma regra = um teste, no mínimo)
- [ ] Exportação em **SARIF** (formato padrão usado por GitHub Code Scanning, Semgrep, CodeQL)
- [ ] **Modo baseline** — grava os achados atuais como "conhecidos" e só alerta sobre novos findings dali pra frente, pra adoção em código legado sem gerar ruído
- [ ] Paralelizar o scan com `rayon` para bases de código grandes
- [ ] Plugin Maven/Gradle (hoje só CLI)

---

## 👨‍💻 Autor

**Luiz Felipe Grochevski** — [LinkedIn](https://www.linkedin.com/in/luiz-felipe-grochevski) | [GitHub](https://github.com/LuizGrochevski)

---

## ⚠️ Aviso

Este projeto é destinado exclusivamente para fins educacionais e de auditoria de código próprio ou autorizado. As regras são heurísticas baseadas em texto — sempre revise manualmente os achados antes de tratá-los como confirmados, especialmente os classificados como de menor severidade.

