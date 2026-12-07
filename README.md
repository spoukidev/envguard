# EnvGuard

Offline `.env` and configuration security auditor with secret detection, `.env.example` schema parity checks, template scrubbing, and **SARIF 2.1.0** export for CI/CD.

Built with **zero external runtime dependencies** (pure Python 3.10+ standard library).

## Features

- **Secret & Entropy Detection (`EG001`, `EG002`)**: Flags leaked API keys/tokens (OpenAI, Anthropic, AWS, GitHub, Stripe, Slack, PEM private keys, JWTs) and high-entropy values accidentally committed in `.env.example` templates.
- **Configuration Hygiene (`EG003`–`EG006`, `EG008`)**: Detects weak/default secrets, disabled TLS verification (`NODE_TLS_REJECT_UNAUTHORIZED=0`, `SSL_VERIFY=false`), wildcard CORS (`*`), production `DEBUG=true`, non-TLS remote `http://` URLs, duplicate keys, and missing `.env` entries in `.gitignore`.
- **Schema Parity Checks (`EG007`)**: Compares `.env` against `.env.example` to surface missing required variables, empty keys, and undocumented entries.
- **Safe Template Generation**: Generate a clean `.env.example` from an existing `.env` file while keeping comments, ordering, and benign defaults intact.
- **CI-Ready Outputs**: Export human-readable text, structured JSON, or GitHub Code Scanning **SARIF 2.1.0** with configurable `--fail-on` severity thresholds.

## Installation

```bash
pip install -e .
```

Or run directly from source without installing:

```bash
PYTHONPATH=src python -m envguard --version
```

## Usage

### Audit a project directory

```bash
envguard scan .
```

### Export SARIF for GitHub Code Scanning

```bash
envguard scan . --format sarif --fail-on high > envguard.sarif
```

### Generate a sanitized `.env.example`

```bash
envguard template .env -o .env.example
```

## Rule Reference

| Rule | Default Severity | Description |
| --- | --- | --- |
| `EG001` | `CRITICAL` / `HIGH` | Hardcoded secret token or private key pattern |
| `EG002` | `HIGH` | High-entropy value in sensitive key inside an example/template file |
| `EG003` | `MEDIUM` | Weak or default secret value in an active `.env` file |
| `EG004` | `HIGH` / `MEDIUM` | Disabled TLS verification, wildcard CORS, or production `DEBUG=true` |
| `EG005` | `MEDIUM` | Unencrypted remote `http://` endpoint (non-localhost) |
| `EG006` | `LOW` | Duplicate key in the same `.env` file |
| `EG007` | `MEDIUM` / `LOW` | Schema drift between `.env` and `.env.example` |
| `EG008` | `HIGH` | Active `.env` file not ignored in `.gitignore` |

## Development & Testing

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](./LICENSE).
