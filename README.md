# EnvGuard

Scan `.env` and `.env.example` files for security risks — detect exposed secrets, missing `.gitignore` entries, and unsafe defaults.

## Install

```bash
pip install .
```

## Usage

```bash
# Scan current directory
envguard

# Scan a specific project
envguard scan /path/to/project

# Auto-fix .gitignore issues
envguard fix

# Also untrack .env files from git
envguard fix --untrack
```

## What it checks

| Check | Severity | Description |
|-------|----------|-------------|
| Git-tracked .env files | Critical | `.env` is committed to git history |
| Hardcoded DB URLs | Critical | Database connection strings with real values |
| Hardcoded secrets | Critical | Private keys, client secrets in plaintext |
| Hardcoded API keys | High | API keys, access tokens with real values |
| Hardcoded passwords | High | Password fields with actual values |
| Missing .gitignore | High | No `.gitignore` in project root |
| .env not in .gitignore | High | `.gitignore` exists but ignores `.env*` |
| Suspicious base64 values | High | Values matching base64 patterns (~secrets) |
| Long random tokens | Medium | Values >40 chars (possible tokens) |
| .env.example defaults | Medium | Example files with real-looking values |

## License

MIT