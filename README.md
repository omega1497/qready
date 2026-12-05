# qready: Quantum Readiness Scanner

Find quantum-vulnerable cryptography (RSA, ECC, DH, DSA) and already-broken crypto (MD5, SHA-1, DES, RC4) in your
**source code, config files, keys, certificates, dependencies and live TLS endpoints**. Get a prioritised
migration plan and a standard **CycloneDX 1.6 CBOM** (Cryptography Bill of Materials).

Runs 100% locally. Your code never leaves your machine (the optional `--ai` plan sends only an aggregated summary).

## Why

- The EU PQC roadmap and Germany's BSI guideline require high-risk systems to be quantum-safe by **end of 2030**, the rest largely by **2035**.
- Every roadmap starts with the same step: **a cryptographic inventory**.
- NIS2 (in force in Germany since 6 Dec 2025) makes management liable for "state of the art" security.

## Install & run

```bash
pip install -e .            # or: pip install -e ".[ai,dev]"
qready scan path/to/repo
qready scan path/to/repo --tls example.com --tls mail.example.com:465
qready scan --ssh git.example.com          # SSH server: PQC key exchange + weak algorithms (no login)
qready scan . --exclude-tests --fail-on broken        # CI gate
ANTHROPIC_API_KEY=... qready scan . --ai --no-paths   # AI migration plan (summary only)
```

### Survey many domains (e.g. a "Quantum Readiness Index")

```bash
qready index examples/dax40_domains.csv --title "Quantum Readiness Index: DAX 40" --out dax40-index
```

For each domain it does one normal TLS handshake (protocol, cipher, certificate) and one minimal ClientHello that
offers **only** the hybrid post-quantum group X25519MLKEM768, to see whether the server supports it.
Passive and public: no content is requested. Writes `results.csv`, `summary.md` and `summary.json`.

> Run TLS checks from a normal network. Corporate TLS-inspection proxies (Zscaler, Netskope, ...) replace
> certificates; qready detects this and refuses to report wrong results.

Output of `qready scan` in `qready-report/`:

| File | What |
|---|---|
| `report.html` | Readiness score (0-100, A-F), migration plan, top findings |
| `report.md` | Same as Markdown (paste into tickets/wiki) |
| `cbom.json` | CycloneDX 1.6 CBOM (works with Dependency-Track etc.) |
| `findings.json` | Raw findings for your own tooling |

## What it detects

| Status | Examples | Meaning |
|---|---|---|
| broken | MD5, SHA-1, DES/3DES, RC4, AES-ECB, DSA, RSA < 2048 | Fix now, independent of quantum |
| quantum-vulnerable | RSA, ECDSA, EdDSA, ECDH/X25519, DH, RS256/ES256 JWT, ssh-rsa | Broken by Shor's algorithm |
| weakened | AES-128 | Grover halves security; prefer AES-256 |
| quantum-safe | ML-KEM, ML-DSA, SLH-DSA, AES-256, X25519MLKEM768 | Good |

Prioritisation boosts key exchange ("store now, decrypt later"), deployed assets (certs, TLS, key files) and
**private keys committed to the repo**; test/example code is down-ranked.

## BSI TR-02102 mode

```bash
qready scan path/to/repo --tls example.com --policy bsi
```

Rates every finding against BSI TR-02102-1/-2/-4 (version 2026-01): not recommended, recommended until end of 2031
(classical key agreement), until end of 2035 (classical signatures), hybrid only, or recommended, each with chapter and page.
Writes a German summary to `bsi-report.md`. Automated technical assessment, not a certification or legal advice.

## Demo

`examples/demo-mittelstand` is a deliberately flawed sample project (fictional "Musterfirma GmbH"):

```bash
qready scan examples/demo-mittelstand --policy bsi --out demo-report
# open demo-report/bsi-report.html and print it to PDF
```

## Tests

```bash
pip install -e ".[dev]" && pytest -q
```

## Known limitations (MVP)

- Regex-based detection: also matches comments/docs; misses indirect usage. Next step: AST/data-flow analysis
  or plug in PQCA CBOMkit / sonar-cryptography as additional engines.
- TLS check measures *support* for hybrid X25519MLKEM768, not what every client negotiates.
- No binary/container scanning yet (CBOMkit-theia can be integrated).

## Roadmap to paid product

1. Multi-repo dashboard with history (score over time) and GitHub/GitLab app
2. Network/TLS inventory of all company domains + certificate expiry
3. NIS2 / BSI report templates in German, supplier questionnaire generator
4. Code-fix suggestions as pull requests (crypto-agility wrappers, hybrid ML-KEM)
