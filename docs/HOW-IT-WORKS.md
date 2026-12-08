# How gizli-kalsin works

[← README](../README.md) · Setup: [INSTALL.md](INSTALL.md)

## How it behaves (FAQ)

**How can Claude edit a file it only sees placeholders for?**
Claude Code reads the real file from disk. gizli-kalsin swaps sensitive values for tokens before the content goes to the model. The model writes its edit using those tokens, e.g. `old_string: password: "RDX_SECRET_a93ab0e4a3ad"`. On the way back, the tokens are turned back into the real values before Claude Code runs the edit, so the edit matches the file and writes real values. Tokens are deterministic: the same value always gets the same token, in every file and every turn. That's how Claude can tell "the host in `values.yaml`" and "the host in the log" are the same thing.

**Should I type real values or placeholders?**
Type the real values ("the db at 10.20.30.40 is slow"). Your prompt is redacted like everything else, so the model gets `RDX_IPPRIV_…`. Pasting a placeholder also works. Don't paste raw passwords into prompts; refer to them by name ("the DB password in .env"). `password: x`, `şifre: x` and "the password is x" are caught, but a bare random string in prose isn't.

**What do I see in my terminal?**
Real values: Claude's replies, the tool calls it runs, and their output (`restore_in_text: true`). You see placeholders in only three places: a blocked command's message, Claude's thinking, and a token the vault doesn't know. Set `restore_in_text: false` if you'd rather see placeholders, e.g. when screen-sharing.

**Are commands obfuscated too?**
Yes, in both directions. The model only ever sees commands and their output with tokens. When a command comes back to run locally:
- **Hosts, IPs, users, emails and names are restored** in the command itself, so `ssh RDX_USER_…@RDX_IPPRIV_…` and `git commit --author …` work.
- **Secrets and ID numbers are never put into a shell command.** That covers VKN, TCKN, IBAN, card and phone numbers, and any value that *looks* like a credential, whatever it was classified as (e.g. a GitHub token in a git remote URL). The command is replaced with an `exit 126` message telling Claude to use an env var such as `"$DB_PASSWORD"` instead.
- **Every other tool gets nothing restored:** web and MCP tools, subagent prompts, todos, `SendMessage`, Monitor's WebSocket URL, and any tool a future Claude Code version adds. Their inputs may leave your machine, and they work fine on tokens.

**Are git names and emails hidden?**
Yes. These are all covered:
- `git log` / `git show`: Author, Commit, Tagger
- Trailers: `Co-authored-by`, `Signed-off-by`, `Reviewed-by`, …
- `git blame` (normal and porcelain) and `git shortlog -sn`
- `.gitconfig` `[user] name`, and `user.name=` in `git config --list`
- `GIT_AUTHOR_NAME=`, `"author": "Name <email>"` in package.json, `authors = [{name=…}]` in pyproject
- Any `Name <email>` pair

A name learned once is then hidden everywhere, e.g. in `# TODO(Ayşe Demir)`. Bots and Claude's own trailer stay readable (`allow_names`). Two optional git hooks make sure a placeholder never lands in a commit ([INSTALL.md](INSTALL.md), step B3).

**Are API tokens hidden?**
Yes. Any value under a secret-like key is hidden, and so are these formats, even without a key:
- AWS, GitHub `ghp_`/`github_pat_`, GitLab `glpat-`, Slack, Stripe, Google, OpenAI/Anthropic `sk-`, npm, Hugging Face, SendGrid, DigitalOcean, Shopify, and ~220 more from the bundled Gitleaks rules
- JWTs, `Authorization:` and `Cookie:` headers
- `.npmrc` `_authToken`/`_auth`
- Docker `config.json` `auth`, plus its decoded `user:pass`
- `.netrc`, `.git-credentials`, `.pgpass`, and remote URLs with embedded tokens (`https://<token>@github.com/…`)
- High-entropy strings, PEM key lines even when read without the `BEGIN` line

**What about `${NAME:default}` placeholders and URL-valued keys?**
Defaults are redacted by what the key means, and the structure stays readable:
```yaml
DIS_SERVIS: ${_DIS_SERVIS:http://RDX_HOST_…:8080/dis/api}   # host hidden, port + path readable
dbPassword: ${DB_PASSWORD:RDX_SECRET_…}                      # default password hidden
logLevel: ${LOG_LEVEL:info}                                   # left alone
_VERIFICATION_RS_URL: https://RDX_HOST_…/api/v1/verify
MY_SERVER_ADDRESS2: RDX_HOST_…
```
Spring (`${a:b}`) and shell (`${A:-b}`, `${A:=b}`) forms are both handled, nested ones too. Keys ending in `url`, `uri`, `endpoint`, `address`, `server`, `host`, `servis`, `service`, `gateway`, `broker`, … (with suffixes like `_LOCAL` or `2`) get their host tokenized unless it's public (github.com, maven central, …).

---

## The layers

| # | Layer | What it stops | Where |
|---|---|---|---|
| 1 | **Redaction** (gateway or proxy) | Secrets/PII in prompts, file contents, tool output, tool definitions, the system prompt, history, and the Remote Control mirror | `gizli_kalsin/` |
| 2 | **Restore policy** | Real secrets, ID numbers and anything credential-shaped going into shell commands; *anything* going into web, MCP, subagent or unknown tools | `policy.py`, `engine.py` |
| 3 | **Leak canary + fail-closed** | Any known value surviving redaction, in any letter case, inside a word or base64-encoded; the same value **re-encoded** (hex, `\x`/`\u`/`U+`/`%`/HTML escapes, decimal or octal character codes, binary, xxd/od/hexdump output, spaced or split letters, reversed, rot13, base64 at any offset); vault-key bytes in a request; malformed or uncheckable requests and responses. Applies to the Remote Control uplink too | `engine.py`, `encodings.py`, `uplink.py`, `server.py`, `mitm_addon.py` |
| 4 | **PreToolUse hook** | DB clients, also run indirectly; DB URIs and driver code; tunnels and raw sockets; secret stores; DB files recognised by content under any name; running a DB script Claude wrote; vault access, globs included; reading Claude Code's own transcripts, prompt history, file backups and shell snapshots (`~/.claude/projects`, `history.jsonl`, `file-history`, `shell-snapshots`, `debug`, or under `CLAUDE_CONFIG_DIR`); git hook bypass | `hooks/guard.py`, `policy.py` |
| 5 | **UserPromptSubmit hook** | Sending a prompt unless the traffic provably goes through your gizli-kalsin; hostile project settings; OTEL prompt logging | `hooks/guard.py`, `healthproof.py` |
| 6 | **Permission deny rules** | DB clients and files, plus edits to gizli-kalsin itself, enforced by Claude Code | `settings/` |
| 7 | **Isolated install** | Claude's shell reading the vault key or editing gizli-kalsin | `scripts/linux/`, `scripts/windows/install.ps1` |
| 8 | **Network boundary**: Bash sandbox (Linux/macOS/WSL2), egress allowlist (proxy mode), Windows Firewall / VM network | Exfiltration from the shell; direct DB connections | `settings/`, `config/`, `scripts/windows/` |
| 9 | **Git hooks** | Placeholders landing in commits or commit messages | `scripts/` |
| 10 | **Managed settings** *(optional)* | Any file loosening 4–6 or re-routing traffic | `settings/managed-additions.json` |
| 11 | **Container mode** *(optional, strongest)* | Everything: no route to your LAN, DBs or the internet except via the gateway | `container/` |

The layers overlap, but they aren't fully independent: the command checks (2, 4, 6) are pattern-based and can be evaded by a determined prompt injection. What holds regardless is **1 + 3** for what reaches the model, and **7 + 8** for what a shell can reach.

### "Claude can never read the databases": what actually holds
- **Network databases:** the network boundary (8) is what makes them unreachable: the sandbox, firewall or VM rules, or container mode. The command checks (2, 4, 6) stop the obvious and many non-obvious attempts (indirect execution, dynamic command names, tunnels, raw sockets, HTTP DB APIs, cloud data-plane CLIs, `kubectl exec`), but they are a blocklist.
- **No credentials:** DB passwords reach Claude only as tokens, and tokens are never restored into shell commands. Windows integrated auth needs no password; there, only the network layer helps.
- **Local DB files:** the hook recognises SQLite, pg_dump, Redis RDB, Access, DuckDB and MDF files by content under any name, and blocks reading them and running scripts Claude wrote that contain DB driver code. That's best effort: a database file outside the project, or a pre-existing script, is reachable. Keep database files out of the projects you open, or use container mode.

---

## What's detected

| Class | Examples |
|---|---|
| `SECRET` | Any value under a secret-like key (`password`, `*_TOKEN`, `api_key`, `client_secret`, `dsn`, `auth`, `basicAuthenticationPassword`, …). This applies across YAML, .env, .properties, JSON, ini, TOML, XML, HCL, CLI flags and logs, and includes `${NAME:default}` defaults. Also covered: Kubernetes/ECS `name:`/`value:` env pairs; YAML block scalars (`password: \|`); .NET `<add key=… value=…/>`; Terraform `sensitive` outputs; `.pgpass` lines; Kubernetes `Secret` data, plus the decoded value. Keys written obfuscated are caught too: zero-width characters, Cyrillic look-alikes, `&#61;`, `\u0077`, and `"a" + "b"` concatenation. So are prose ("the password is …", `şifre: …`, "veritabanı şifresi …", `parola: …`), URI passwords, token-only URL userinfo, `Authorization`/`Cookie` headers, known token formats, JWTs and high-entropy strings |
| `PRIVKEY` | PEM/OpenSSH/PGP private key blocks, also inside escaped JSON, and key body lines read without the `BEGIN` line |
| `USER` | Keyed usernames (`db_user`, `basicAuthUsername`), URI user parts, `ssh deploy@host`, `/home/<you>/` paths, users in DB error messages (`for user "orders_admin"`, `'root'@'10.0.0.9'`) |
| `PERSON` | Git identities (see the FAQ), plus your names list |
| `EMAIL`, `PHONE` | Emails (with an allowlist for bots); Turkish mobiles (`+90 5xx`) and landlines (`0212 555 12 34`), international numbers |
| `IP`, `IPPRIV`, `IPV6` | All non-loopback addresses. Private ranges stay distinguishable, so Claude can still reason about the network |
| `HOST` | Hosts under `*.internal`, `*.corp`, `*.local`, …, your domains, managed cloud DB endpoints (`*.rds.amazonaws.com`, `*.database.windows.net`, `*.mongodb.net`, …), the host part of values under URL-, address- and host-like keys (`jdbc:` URLs included), and hosts in DB error messages. Public hosts (github.com, maven central, …) stay readable |
| `TCKN`, `VKN`, `IBAN`, `CARD` | Labelled numbers are always hidden (`VKN: …`, `vergi no`, `TC kimlik no`, `tax_id=`), also with spaces or dashes (`TC 100 000 001 46`). Unlabelled ones are hidden only when checksum-valid (TCKN/VKN, IBAN mod-97 in any case, Luhn including Diners and dotted cards). Unlabelled 10-digit numbers in the Unix-timestamp range, or starting with 5, are left alone |
| `CUSTOM` | Your regexes |

Works on Claude Code's Read output (`12<tab>line`) and `grep -n` output (`file:12:line`) exactly as on plain files. The `file:` prefixes are checked too, since a path can hold a hostname.

- **Exact-match memory:** once a value has been seen in context, it's replaced *everywhere*, e.g. the DB password showing up bare in a stack trace. For random-looking secrets that includes other letter cases, inside longer words, and their base64 forms. This survives restarts (the vault is encrypted at rest). Dictionary-word defaults like `postgres` aren't replaced everywhere, so "we run postgres 16" stays readable. Single-label hostnames (`http://kafka:9092`) are replaced only where they're used as a host, so `eureka.client.*` keys stay intact.
- **Allowlisting a value without writing it down:** run `python -m gizli_kalsin digest`, type the value (it isn't echoed or saved), then put the printed hash under `detectors.allow_digests`.
- **Kept readable on purpose:** `${VAR}`, `{{ .Values.x }}`, `secretKeyRef`, `existingSecret: name`, `max_tokens`, type annotations (`Final[str]`), code identifiers (`proxy_auth=proxy_auth`, `host = flow.request.host`), versions, git SHAs, SRI hashes, Unix timestamps. Over-redaction is always safe, because the round trip restores it byte for byte. Under-redaction is the leak, so when in doubt it redacts.

### Where tokens are restored

| Tool category | Restored | Why |
|---|---|---|
| `Edit`, `MultiEdit`, `Write`, `NotebookEdit` | everything | edits to secret-bearing files must land exactly |
| `Read`, `Grep`, `Glob` | everything | local and read-only; the output is re-redacted anyway |
| `Bash`, `PowerShell`, `Monitor` | the `command` (and `cwd`) only: hosts, IPs, users, emails, names. **Never secrets, ID numbers or credential-shaped values** | a command containing a secret token is replaced by an explanatory `exit 126` |
| `WebFetch`, `WebSearch`, `mcp__*`, and every other tool | nothing | they may leave your machine |
| Claude's visible text | everything | shown only in your terminal |

Override per category under `restore:` in the config.

---

## Similar projects, and what gizli-kalsin borrowed

None of them handle Claude Code's Remote Control upload, which is why this project exists, but they had good ideas:

| Project | What it is | Borrowed / compared |
|---|---|---|
| [KeyClaw](https://docs.rs/crate/keyclaw/latest) (Rust) | Local HTTPS proxy with a vault and placeholders, restored in HTTP/SSE/WebSocket | **Borrowed:** `doctor` command, allowlist by SHA-256 digest, Gitleaks rules |
| [mirage-proxy](https://docs.rs/crate/mirage-proxy/latest) (Rust) | Replaces secrets with *plausible fakes* | **Compared:** fakes read more naturally, but can't be told apart from real values. gizli-kalsin keeps explicit `RDX_` tokens that the git hooks can catch |
| [agent-proxy](https://pkg.go.dev/github.com/muthuishere/agent-proxy) (Go) | Local MITM proxy for AI agents | **Borrowed:** chaining behind a corporate proxy with system-proxy auto-detection |
| [LocalAI MITM proxy](https://localai.io/docs/features/mitm-proxy/) | PII filter for Claude Code / Codex through `HTTPS_PROXY` | Confirms the proxy-mode approach works with Pro/Max subscriptions |
| [iron-proxy](https://github.com/ironsh/iron-proxy) | Egress allowlist and secret swapping for agents and CI | Same idea as the egress allowlist |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Secret scanner | **Bundled:** its ~220 provider rules (MIT) as an extra detector |

---

## Files

```
gizli_kalsin/
  vault.py       deterministic HMAC tokens (12-char, no digit runs), encrypted persistence, key canary markers
  detectors.py   all detectors, in priority order
  engine.py      request walking (messages, tools, unknown blocks), Read/grep prefixes, restore, canary
  exactindex.py  incremental index for the exact-match pass and the canary
  policy.py      restore classes per tool, DB/secret/tunnel/vault blocking, DB files by content (shared with hooks)
  healthproof.py HMAC health proof for the prompt hook
  sse.py         streaming restore (split-token safe; tool input buffered + policed)
  server.py      aiohttp gateway, fail-closed, keepalives during buffering
  egress.py      host allowlist (proxy mode + container mode)
  uplink.py      redaction of Remote Control / other Anthropic uploads (proxy mode)
  mitm_addon.py  proxy mode: mitmproxy addon (decrypts only Anthropic/Claude hosts)
  __main__.py    serve | proxy | scan | audit | doctor | digest
  upstream.py    chaining behind your existing proxy (detection, auth, CA bundle)
  gitleaks.py    Gitleaks rules as a detector (rules/gitleaks.toml, MIT)
  doctor.py      setup checks
hooks/guard.py               PreToolUse + UserPromptSubmit
settings/                    settings template, managed additions, CLAUDE.md snippet
scripts/render_settings.py   print / --apply / --managed
scripts/pre-commit, commit-msg, install-git-hook.sh
scripts/linux/               install-system.sh + gizli-kalsin.service (isolated install)
scripts/windows/             install.ps1 (isolated by default), firewall-block-db.ps1, install-git-hook.ps1
container/                   compose, Dockerfiles, container settings
config/                      host + container configs
docs/                        INSTALL.md, HOW-IT-WORKS.md, SECURITY-REVIEW.md (attack checklist),
                             REVIEW-FINDINGS.md (findings + status)
tests/                       unit/integration tests; e2e/run.sh, run_proxy.sh, run_chain.sh (real Claude Code CLI)
```
