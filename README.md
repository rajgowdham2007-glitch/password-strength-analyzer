# CipherGauge — Password Strength Analyzer & Security Lab

A local, privacy-first **Password Strength Analyzer** web application built with **FastAPI** and **vanilla HTML/CSS/JS**. Designed both as a polished college/portfolio project and an interactive **cybersecurity classroom demo** showing the gap between *naive* password entropy and *real-world* cracking resistance.

---

## Key Features

- **Real-Time Strength Analyzer**
  - 5-level strength classification (`Very Weak` → `Very Strong`), 0–100 score, and character-pool coverage.
  - Compares **Naive Pool Entropy** ($L \times \log_2 R$) against **Effective Pattern-Adjusted Entropy** in real time.
  - **NIST SP 800-63B** inspired policy checklist and prioritized improvement guidance.
- **Pattern X-Ray (Interactive Weakness Highlighting)**
  - Pinpoints exact substrings in the password (with safe masking when hidden) and shows each pattern's entropy penalty:
    - Top common passwords & leetspeak obfuscations (`P@ssw0rd!` → `password`)
    - QWERTY & numpad keyboard walks (`qwerty`, `1qaz`, `asdf`)
    - Ascending & descending sequences (`abc`, `9876`, `xyz`)
    - Repeated characters & multi-character chunks (`aaaa`, `zx9zx9`)
    - Calendar dates & years (`1999`, `2025`, `15/08/1998`)
    - Dictionary words (`Winter`, `Lantern`)
- **Attack & Math Lab (Cybersecurity Demo)**
  - Visualizes the **"Illusion Gap"** between raw pool entropy and effective strength.
  - Live step-by-step formula substitution using the active password.
  - Interactive **Attack Speed Simulator** ($10^1$ to $10^{14}$ guesses/sec) with presets (`Web Login`, `Argon2id`, `Single RTX 4090`, `8-GPU Rig`, `ASIC Cluster`).
  - Toggle between **Effective (Real-World)** and **Raw Pool (Naive)** entropy models to demonstrate why complexity rules alone fail.
  - Reference comparison table for **MD5**, **SHA-256**, **PBKDF2**, **bcrypt**, and **Argon2id**.
- **CSPRNG Generator**
  - Uses Python's cryptographically secure `secrets` module (never `random`).
  - **Random Password** generator (8–64 chars, configurable character classes, exclude ambiguous `0/O 1/l/I`).
  - **Memorable Passphrase** generator (3–8 words from a 787-word curated list, custom separators, capitalization, optional number/symbol).
  - One-click **"Analyze in Lab →"** sends generated values straight into the Analyzer & Math Lab.

---

## Project Structure

```text
password-strength-analyzer/
├── app/
│   ├── __init__.py
│   ├── main.py          # FastAPI server, API routes, static mount & security headers
│   ├── models.py        # Pydantic request schemas
│   ├── analyzer.py      # Entropy math, passphrase model, crack-time simulator & checks
│   ├── patterns.py      # Non-overlapping weakness detection & leetspeak normalization
│   ├── generator.py     # CSPRNG password & Diceware-style passphrase generator
│   └── wordlists.py     # Offline common passwords, dictionary words & passphrase list
├── static/
│   ├── index.html       # Semantic HTML5 SPA (Analyzer, Attack & Math Lab, Generator)
│   ├── styles.css       # Editorial security-lab design system (responsive vanilla CSS)
│   └── app.js           # Debounced API calls, Pattern X-Ray, live math & simulator
├── tests/
│   ├── test_analyzer.py
│   ├── test_patterns.py
│   ├── test_generator.py
│   └── test_api.py
├── requirements.txt
└── README.md
```

---

## The Math Behind CipherGauge

### 1. Naive Character-Pool Entropy
$$E_{\text{raw}} = L \times \log_2(R)$$
Where $L$ is password length and $R$ is the sum of detected character sets (lowercase `+26`, uppercase `+26`, digits `+10`, symbols `+32`, space `+1`, Unicode `+64`).

### 2. Effective Pattern-Adjusted Entropy
$$E_{\text{eff}} = \max\bigl(E_{\text{raw}} - \sum P_{\text{pattern}} - P_{\text{repeat}},\ 1\bigr)$$
Human-chosen passwords contain predictable structures. `Qwerty2025!` has a raw pool entropy of **72.1 bits** (looks "strong" to a naive meter!), yet after subtracting the keyboard walk (`Qwerty`) and year (`2025`), its effective entropy collapses to **17.9 bits** — cracked almost instantly.

### 3. Multi-Word Passphrases (xkcd #936 / NIST SP 800-63B)
Genuine multi-word passphrases (3+ distinct separated words, such as `amber-lantern-prairie-quartz-velvet`) are evaluated using a word-list entropy model (~12.92 bits/word for 4+ words, aligned with Diceware/EFF long lists) rather than being unfairly penalized as single dictionary words.

> **Note on Generator vs. Analyzer Passphrase Entropy:** The built-in generator draws from a self-contained **787-word** list ($\log_2(787) \approx 9.62\text{ bits/word}$), reported accurately as `generator_entropy_bits`. Under Kerckhoffs's principle, an attacker who knows the exact 787-word list faces 9.62 bits/word, whereas an attacker guessing against a broader dictionary faces higher entropy.

### 4. Median Time to Crack
$$T_{\text{median}} = \frac{2^{E - 1}}{G}$$
Where $G$ is the attacker's guess rate (guesses/second), and subtracting 1 bit reflects finding the password after searching 50% of the keyspace on average.

---

## Quick Demo Walkthrough

Try these built-in sample buttons in the UI during a presentation:

| Sample | Raw Entropy | Effective Entropy | Offline SHA-256 (100B/s) | Key Lesson |
| :--- | :---: | :---: | :---: | :--- |
| `password123` | 56.9 bits | 6.7 bits | Instant (< 1 ms) | Common passwords fail immediately |
| `Qwerty2025!` | 72.1 bits | 17.9 bits | Instant (< 1 ms) | Uppercase + digit + symbol ≠ strong |
| `P@ssw0rd!` | 59.0 bits | 21.6 bits | Instant (< 1 ms) | Attack rules reverse leetspeak |
| `Winter@1999!` | 78.7 bits | 29.3 bits | ~3 ms | Dictionary word + year is weak |
| `amber-lantern-prairie-quartz-velvet` | 205.0 bits | 64.6 bits | ~4.4 years | Length & randomness beat complexity |
| `k9#Vm2!xQ7&pL4$zR8@n` | 131.1 bits | 131.1 bits | ~10²⁰ years | True CSPRNG entropy resists brute force |

---

## Running Locally

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Start the FastAPI server
uvicorn app.main:app --reload --port 8000
```

Open `http://localhost:8000` in your browser. Interactive OpenAPI docs are available at `http://localhost:8000/docs`.

---

## Running Tests

```bash
pytest -v
```

---

## API Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Service status and wordlist counts |
| `POST` | `/api/analyze` | Analyze `{ "password": "..." }` and return full metrics, spans, checks & math steps |
| `POST` | `/api/generate/password` | Generate a CSPRNG random password with full analysis |
| `POST` | `/api/generate/passphrase` | Generate a CSPRNG passphrase with exact wordlist entropy |
| `GET` | `/api/demo/samples` | Curated sample passwords for classroom demos |
| `GET` | `/api/reference/hashes` | Educational hash algorithm speed & defense table |

---

## Privacy & Security Design

- **Zero persistence:** Submitted passwords are analyzed strictly in memory and are never written to disk, databases, or logs.
- **No-store API headers:** All `/api/*` responses include `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `X-Frame-Options: DENY`.
- **CSPRNG only:** Password and passphrase generation uses Python's `secrets` module (including Fisher–Yates shuffling with `secrets.randbelow`).

---

## Possible Future Extensions

- Optional **HaveIBeenPwned k-anonymity** breach check (sends only the first 5 SHA-1 hex characters, keeping the full password private).
- Expanding the offline dictionary and passphrase list to the full 7,776-word EFF Long Wordlist (~12.92 exact bits/word).
- Live local benchmarking module comparing actual hashing speeds of `SHA-256`, `PBKDF2`, and `scrypt`/`Argon2id`.
