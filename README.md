# javasast-rs 🛡️🦀

**English** | [Português (BR)](README.pt-BR.md)

![Rust](https://img.shields.io/badge/Rust-000000?style=for-the-badge&logo=rust&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Android%20(Termux)-green?style=for-the-badge)
![OWASP](https://img.shields.io/badge/OWASP-Top%2010-red?style=for-the-badge)
[![CI](https://github.com/LuizGrochevski/javasast-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/LuizGrochevski/javasast-rs/actions/workflows/ci.yml)
![License](https://img.shields.io/badge/License-MIT-blue?style=for-the-badge)

javasast-rs is a minimal **static application security testing (SAST)** tool for Java source code, written in **Rust**. It scans `.java` files for known insecure patterns without needing a full AST parser — fast, parallel, easy to run in any pipeline, and designed to close the "build → attack → analyze the code" loop together with **[apisec-rs](https://github.com/LuizGrochevski/apisec-rs)**.

It belongs to the same family of security projects as **[Sentinel-RS](https://github.com/LuizGrochevski/Sentinel-RS)**, **Subleak-RS**, **TrapRS** and **apisec-rs**. The output examples below run against **[insecure-java-lab](https://github.com/LuizGrochevski/insecure-java-lab)**, my own repository of deliberately vulnerable Java code used as a test target.

---

## ⚡ Quick start

```bash
cargo install --git https://github.com/LuizGrochevski/javasast-rs
javasast-rs --path ./src/main/java
```

---

## 🚀 Features

- 📁 Recursive scan of a directory or a single `.java` file, **parallelized with `rayon`**
- 🧠 **12 detection rules** based on regex/text analysis (line by line and, when needed, the whole file)
- 🙈 Native **.gitignore** support (via the same traversal engine as ripgrep) — build output, `node_modules` etc. are skipped automatically
- 🎯 Manual exclusions with `--exclude <substring>` (repeatable)
- 🔇 **Inline suppression** per line (`// javasast-ignore`), to silence a one-off false positive without disabling the whole rule
- 🚦 **`--fail-on <low|medium|high>`** — non-zero exit code to block CI pipelines when findings of that severity (or worse) show up. Exit codes: `0` clean, `1` findings at/above the threshold, `2` configuration error (path not found or no `.java` files) — so a typo in a workflow fails the build instead of passing silently
- 🔤 **Legacy encodings** — files that aren't valid UTF-8 are decoded as ISO-8859-1 (common in older Brazilian Java codebases) instead of being skipped, with a warning on stderr
- 📊 Report export in **JSON, Markdown and SARIF 2.1.0** (compatible with GitHub Code Scanning, Semgrep, CodeQL), plus colored terminal output
- 📌 **Baseline mode** — records the current findings as "known" and only alerts on new findings from then on, essential for adopting it on legacy code without noise
- 🧪 **35 automated tests** covering a positive and a negative case for each rule
- 🔌 **[Maven plugin](https://github.com/LuizGrochevski/javasast-maven-plugin)** and **[Gradle plugin](https://github.com/LuizGrochevski/javasast-gradle-plugin)** — run the scan as part of the build and fail it on serious findings

---

## 🔍 Detection rules

| Rule | OWASP | What it detects |
|---|---|---|
| `sql_injection` | A03 | Query built by string concatenation in `Statement`/`executeQuery` instead of `PreparedStatement` |
| `hardcoded_secret` | A07 | Passwords, API keys, tokens and AWS keys hardcoded in the code |
| `insecure_deserialization` | A08 | Use of `ObjectInputStream`/`readObject`/`XMLDecoder` with potentially untrusted data |
| `weak_crypto` | A02 | Weak hash (MD5/SHA-1), DES cipher, ECB mode |
| `path_traversal` | A01 | `File`/`Paths.get` built by concatenation — `../` risk |
| `xxe` | A05 | XML parser factory with no visible hardening against XML External Entities |
| `permissive_cors` | A05 | `@CrossOrigin`/`allowedOrigins` with a `*` wildcard |
| `command_injection` | A03 | `Runtime.exec`/`ProcessBuilder` with a concatenated command or one coming from an unchecked variable |
| `insecure_random` | A02 | `java.util.Random` used near names like token/password/session — should be `SecureRandom` |
| `disabled_tls_verification` | A05 | `HostnameVerifier`/`TrustManager` that accepts any certificate |
| `sensitive_data_logging` | A09 | Log/print containing a password, token, secret etc. |
| `ssrf` | A10 | URL/RestTemplate built from concatenated input or from an unvalidated variable |

All rules are text/regex-based heuristics — meant to point out high-confidence candidates for manual review, not to replace a full SAST tool with AST parsing and data-flow analysis.

---

## 🧠 Architecture

```
Directory or .java file
   ↓
Scanner (.gitignore-aware traversal via the `ignore` crate, + --exclude, parallelized via rayon)
   ↓
12 Rules (regex/text analysis, line by line or whole file)
   ↓
Inline suppression (// javasast-ignore) + baseline comparison (--baseline)
   ↓
Report (colored terminal, JSON, Markdown, SARIF) + exit code (--fail-on)
```

---

## 🛠️ Tech stack

| Technology | Purpose |
|---|---|
| Rust | Main language |
| Clap | CLI arguments |
| Regex | Pattern detection |
| ignore | .gitignore-aware directory traversal (same engine as ripgrep) |
| Rayon | Parallel scanning across files |
| Serde / serde_json | JSON and SARIF serialization |
| Colored | Colored terminal output |
| Anyhow | Error handling |

---

## 📦 Installation

### With cargo
```bash
cargo install --git https://github.com/LuizGrochevski/javasast-rs
```

### From source (Linux)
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

## 📄 Usage examples

**Basic scan of a directory**
```bash
./javasast-rs --path ./src/main/java
```

**Excluding an extra folder besides .gitignore**
```bash
./javasast-rs --path ./src --exclude generated --exclude test-fixtures
```

**Exporting a report as Markdown, JSON or SARIF**
```bash
./javasast-rs --path ./src/main/java --output markdown --out-file report.md
./javasast-rs --path ./src/main/java --output json --out-file report.json
./javasast-rs --path ./src/main/java --output sarif --out-file report.sarif
```

**CI usage — fail the build on any HIGH finding**
```bash
./javasast-rs --path ./src/main/java --fail-on high
```

**Suppressing a specific false positive**
```java
private String debugToken = "test-token-12345"; // javasast-ignore
```

**Adopting it on legacy code without noise (baseline mode)**
```bash
# Run once, mark everything that already exists as "known"
./javasast-rs --path ./src/main/java --save-baseline baseline.txt

# From now on, only show what is NEW
./javasast-rs --path ./src/main/java --baseline baseline.txt
```

**As a Maven plugin** — see [javasast-maven-plugin](https://github.com/LuizGrochevski/javasast-maven-plugin) to run the scan as part of `mvn verify`.

---

## 📊 Sample output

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

**v1 (done)**
- [x] Recursive scanner for `.java` files
- [x] 12 rules: SQL injection, hardcoded secrets, insecure deserialization, weak crypto, path traversal, XXE, permissive CORS, command injection, insecure random, disabled TLS verification, sensitive data logging, SSRF
- [x] Report export in JSON, Markdown and SARIF 2.1.0
- [x] .gitignore-aware traversal + `--exclude`
- [x] Inline suppression (`// javasast-ignore`)
- [x] `--fail-on` for CI exit codes
- [x] 35 automated tests
- [x] Baseline mode (`--save-baseline`/`--baseline`)
- [x] Parallel scanning with `rayon`
- [x] [Maven plugin](https://github.com/LuizGrochevski/javasast-maven-plugin)
- [x] [Gradle plugin](https://github.com/LuizGrochevski/javasast-gradle-plugin)

---

## 👨‍💻 Author

**Luiz Felipe Grochevski** — [LinkedIn](https://www.linkedin.com/in/luiz-felipe-grochevski) | [GitHub](https://github.com/LuizGrochevski)

---

## ⚠️ Disclaimer

This project is intended solely for educational purposes and for auditing your own or authorized code. The rules are text-based heuristics — always review findings manually before treating them as confirmed, especially lower-severity ones.

## License

[MIT](LICENSE)
