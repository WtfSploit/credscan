# credscan

```
╔══════════════════════════════════════╗
║   CredScan v2.0 — credential scan   ║
╚══════════════════════════════════════╝
```

You pushed a secret. We'll find it.

## What

CredScan finds credentials in git repositories. API keys, tokens, private keys, database URLs — if it looks like a secret, it probably is.

Scans both the working tree and git history. Supports GitHub (via `gh`), GitLab, Gitea, Codeberg, Forgejo, and local directories.

## Why

Because `gitleaks` is great but sometimes you want something that:
- Works with self-hosted forges (Gitea, Forgejo, GitLab)
- Doesn't require a config file for basic usage
- Scans accounts and instances, not just single repos
- Has cute box-drawing UI

## Patterns

50+ patterns. A few highlights:

| Pattern | Severity | Example |
|---|---|---|
| AWS Access Key | CRITICAL | `AKIA...` |
| OpenAI API Key | CRITICAL | `sk-proj-...` |
| GitHub PAT | CRITICAL | `ghp_...` |
| Slack Bot Token | CRITICAL | `xoxb-...` |
| Stripe Live Secret | CRITICAL | `sk_live_...` |
| RSA Private Key | CRITICAL | `-----BEGIN RSA PRIVATE KEY-----` |
| Database URL w/ password | CRITICAL | `postgres://user:pass@...` |
| Telegram Bot Token | HIGH | `123456:ABC...` |
| Discord Bot Token | HIGH | `MTA...` |
| Google API Key | HIGH | `AIza...` |

Custom TOML rules supported via `--config`.

## Usage

```
# Search GitHub for repos about "llm" in Python
credscan -q "llm" -l python -n 10

# Scan all repos of a user
credscan -user lekt9

# Scan an account on any forge
credscan -account gitlab:myuser
credscan -account codeberg:myuser
credscan -account gitea:https://gitea.example.com:myuser

# Scan a self-hosted instance
credscan -instance forgejo:https://forgejo.example.com

# Scan a local directory
credscan -local . --config custom-rules.toml

# Scan a specific repo
credscan -repo owner/name
```

## Self-hosted instances

For Gitea/Forgejo instances you need an API token:

```bash
credscan -instance forgejo:https://forgejo.example.com -gitea-token YOUR_TOKEN
```

Without a token, only public repos are visible (and the API may rate-limit or 403).

## Custom rules

Write a TOML file:

```toml
[[rules]]
id = "my-custom-api-key"
description = "My SaaS API Key"
regex = '''sk_myapp_[A-Za-z0-9]{48}'''
tags = ["CRITICAL"]
```

Run with:

```bash
credscan -local . --config custom-rules.toml
```

## Output modes

- Default: human-readable with severity coloring
- `--json`: JSON lines, one finding per line + stats at the end
- `-s` / `--silent`: only findings, no banners or progress

## Finding format

```
CRITICAL main.go:42
    GitHub PAT ghp_****...****36
```

With history scan:

```
HIGH config.yml:15 @abc12345 [history]
    Stripe Live Secret sk_live_****...****abcd
```

## Build

```bash
cd credscan
go build -o credscan .
```

Go 1.23+. External deps: `github.com/BurntSushi/toml` for custom rules.

## Auth

| Source | Method | Limit |
|---|---|---|
| GitHub search | `gh` CLI or `GITHUB_TOKEN` | 1,000/hr authed |
| GitLab | `GITLAB_TOKEN` or `--gitlab-token` | depends on plan |
| Gitea/Forgejo | `GITEA_TOKEN` or `--gitea-token` | depends on instance |
| Local dir | filesystem | unlimited |

## Files scanned

`.env`, `.py`, `.js`, `.ts`, `.go`, `.rs`, `.yml`, `.yaml`, `.json`, `.xml`, `.sh`, `.tf`, `.sql`, `Dockerfile`, Jenkinsfile, and more. See `main.go:ScanExtensions`.

## Why the name

Because "credential-scanner" is too long and `credscan` was available.

## Disclaimer

Security research tool. Don't scan repos you don't own.
