# gizli-kalsin

**English** · [Türkçe](README.tr.md)

Keep passwords, hosts, usernames, tokens and personal data (including Turkish ID numbers and IBANs) out of everything Claude Code sends to the model, while Claude can still read and **edit** the `.env`, Helm, YAML and log files that hold them. Formerly called redact-guard.

> **In plain words:** gizli-kalsin is a guard at your machine's door. Before anything Claude Code sends leaves your computer, it finds the passwords, IPs, hostnames, usernames, tokens, git names and emails, and Turkish IDs, IBANs and phone numbers, and swaps each one for a nickname like `RDX_SECRET_8353e04b5851`. Claude only ever sees the nicknames. When Claude edits a file, the guard swaps the nickname back to the real value **on your machine only**, so your files stay correct. The nickname list sits in an encrypted vault that nothing Claude runs can open. Claude can never read your databases.

## What the model sees

Your `.env` on disk:

```dotenv
DB_HOST=orders-db.acme.internal
DB_USER=orders_admin
DB_PASSWORD=Xk9#mP2$vL8q
DB_URL=jdbc:postgresql://10.20.30.40:5432/orders
SUPPORT_EMAIL=ayse.demir@acme-corp.com.tr
OWNER_TCKN=10000000146
REFUND_IBAN=TR33 0006 1005 1978 6457 8413 26
LOG_LEVEL=info
```

What reaches the model (output of `python -m gizli_kalsin scan .env`):

```dotenv
DB_HOST=RDX_HOST_f88e6f2c1929
DB_USER=RDX_USER_edb548f2727d
DB_PASSWORD=RDX_SECRET_349bfec6714e
DB_URL=jdbc:postgresql://RDX_IPPRIV_7f9100c13ee3:5432/orders
SUPPORT_EMAIL=RDX_EMAIL_51b883c3f5d7
OWNER_TCKN=RDX_TCKN_4a90d70bdbf4
REFUND_IBAN=RDX_IBAN_3dfe6eb6c5b2
LOG_LEVEL=info
```

When Claude edits the file, it writes `RDX_SECRET_349bfec6714e`, and gizli-kalsin puts `Xk9#mP2$vL8q` back on your machine before the edit runs. Ports, paths and ordinary settings stay readable.

## Quick start

You need Python 3.10+ and Claude Code with a claude.ai login (Pro, Max, Team or Enterprise) or an API key.

**Windows 11** (also inside a VM). From an elevated PowerShell:

```powershell
git clone https://github.com/msakirc/gizli-kalsin C:\gizli-kalsin     # or unzip a release there
cd C:\gizli-kalsin
notepad config\gizli-kalsin.yaml        # add your company's domains under extra_internal_domains
powershell -ExecutionPolicy Bypass -File scripts\windows\install.ps1 -ApplySettings
```

**Linux** (systemd):

```bash
git clone https://github.com/msakirc/gizli-kalsin ~/tools/gizli-kalsin && cd ~/tools/gizli-kalsin
$EDITOR config/gizli-kalsin.yaml           # add your company's domains under extra_internal_domains
sudo scripts/linux/install-system.sh
```

Then, as yourself and **not** elevated, from a project folder:

```powershell
# Windows
C:\gizli-kalsin\.venv\Scripts\python.exe -m gizli_kalsin doctor -c C:\gizli-kalsin\config\gizli-kalsin.yaml
C:\gizli-kalsin\.venv\Scripts\python.exe -m gizli_kalsin audit .
```
```bash
# Linux
/opt/gizli-kalsin/.venv/bin/python -m gizli_kalsin doctor -c /etc/gizli-kalsin/gizli-kalsin.yaml
/opt/gizli-kalsin/.venv/bin/python -m gizli_kalsin audit .
```

`doctor` should show PASS on every line (each FAIL comes with a hint), and `audit` lists what would be hidden in the project. Then run `claude` as usual: you see real values, the model sees tokens.

The installers run gizli-kalsin as a separate account (SYSTEM on Windows, a service user on Linux), so nothing Claude runs can read the vault key. They also set up Claude Code's settings and hooks. Full steps, per-user installs, the firewall layer and container mode: **[docs/INSTALL.md](docs/INSTALL.md)**.

## How it works

```
             your machine                                         Anthropic API
┌──────────────────────────────────────────────┐
│ Claude Code ── /v1/messages ──► gizli-kalsin ├──► sees: password: "RDX_SECRET_a93ab0e4a3ad"
│    ▲  real values on disk          │ vault   │
│    └── tool calls with REAL values ◄─────────┤◄── Edit(old: "RDX_SECRET_a93ab0e4a3ad", ...)
└──────────────────────────────────────────────┘
```

- **Proxy mode** (default): Claude Code keeps talking to `api.anthropic.com` through a local HTTPS proxy, so **Remote Control from the Claude app keeps working**. Its session mirror is redacted too, so your phone sees tokens.
- **Gateway mode**: `ANTHROPIC_BASE_URL` points at gizli-kalsin. Simpler, but Claude Code then turns Remote Control off.
- **Tokens** are stable (`RDX_<CLASS>_<12 hex>`, the same value always gets the same token) and kept in an encrypted vault. They are turned back into real values only where it's safe: file edits get them, shell commands get hosts and users but never secrets, and web or MCP tools get nothing.
- **Beyond redaction:** hooks block database clients and reading the vault, the prompt hook refuses to send unless traffic provably goes through your gizli-kalsin, and a final check refuses any request where a known value survives, even re-encoded (hex, character codes, spaced letters, base64).

All 11 layers, what is detected, and where tokens are restored: **[docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md)**.

## How it compares

As each project documents itself, December 2026:

| | gizli-kalsin | [Cloakroom](https://pypi.org/project/cloakroom) | [KeyClaw](https://docs.rs/crate/keyclaw/latest) | [shim-cli](https://www.producthunt.com/products/shim-cli) | [ctxcop](https://webflow.com/blog/securing-secrets) | [ggshield AI hooks](https://docs.gitguardian.com/endpoint-protection/ai-hooks) |
|---|---|---|---|---|---|---|
| How | Proxy + hooks + encrypted vault | Hooks | HTTPS proxy + vault | Hooks + local proxy | Hooks | Hooks |
| Agents | Claude Code only | Claude Code, Codex, Gemini CLI, Cursor CLI | See project | Claude Code | See project | Claude Code, Cursor, Codex, Copilot CLI and more |
| Real values back for edits | Yes | Yes | In responses | No | No (mask only) | No (blocks) |
| Remote Control mirror redacted | Yes | Not documented | Not documented | Not documented | Not documented | Not documented |
| Turkish IDs with checksums | Yes | Not documented | No | Yes | No | No |
| Re-encoded leaks (hex, spaced, base64) | Refused | Not documented | Not documented | Not documented | Not documented | Not documented |
| Windows | Yes, incl. behind a TLS-inspecting proxy | Not documented | Not documented | No (macOS, Linux) | Not documented | Yes |
| License | PolyForm Strict | Apache-2.0 | MIT | Apache-2.0 | MIT | Free CLI, paid platform |

If you only use Claude Code on a personal machine and don't need edits to land on secret-bearing files, a hook-based tool is simpler to set up. Projects gizli-kalsin learned from are credited in [docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md#similar-projects-and-what-gizli-kalsin-borrowed).

## Testing and review

- **Tests:** the Windows installer runs the unit and integration suite before it installs anything. End-to-end runs drive the real Claude Code CLI against a scripted model: proxy mode and proxy behind a TLS-inspecting corporate proxy pass with Claude Code 2.1.339. Gateway mode last passed with 2.1.330.
- **Attack review:** before release, a **separate AI agent** (a Claude subagent, not an independent human reviewer) was given the code, the checklist in [docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md) and a scripted prompt-injection model, and told to break it. It found 22 issues. 15 are fixed; the other 7 are fixed in part or mitigated, and what remains is written down as a limit. Its attack scripts were re-run against the fixed code. Later findings, such as re-encoded leaks, are tracked in the same file: [docs/REVIEW-FINDINGS.md](docs/REVIEW-FINDINGS.md).
- **Field use:** it runs on the author's locked-down Windows 11 VM, behind a TLS-inspecting proxy with endpoint protection, driven from a phone through Remote Control. Each problem that only showed up there has a regression test.

## Known limits (read this)

- **Detection is best effort.** A random string under a neutral key (`X=Zq8!wLm2`) is caught only if it's high-entropy or was already seen somewhere keyed. People's names in prose, hostnames outside your configured domains (`db-prod-01`), and IPs written in decimal, hex or full-width digits aren't recognised. Run `audit` and `scan` on your real files and add domains, names and rules.
- **The command checks are a blocklist.** They catch indirect execution, but not `make db-shell`, `npm run db:query` or a script that already exists. That's why the network boundary and the isolated install matter.
- **Hooks fail open if their interpreter is missing**: Claude Code only blocks on exit code 2. The installers use an absolute path, and the isolated install makes it read-only, but `doctor` is your check.
- **Native Windows:** a process Claude starts that ignores `HTTPS_PROXY` can still reach any host on port 443 unless the VM's network restricts it.
- **Images and PDFs can't be redacted.** They're replaced with a note by default (`binary_blocks: strip`).
- **Thinking blocks are forwarded unchanged**, because their signatures must match. They only ever contain what the model saw, which is tokens.
- **Body rewriting:** gizli-kalsin only changes string *values*, including tool descriptions. It never drops fields or touches `cache_control`, thinking signatures, the first (attribution) system block, or headers. When the vault learns a new value, older history gets re-tokenized once, which costs one prompt-cache miss.
- **Two Claude Code calls go straight to `api.anthropic.com`** in gateway mode: the fast-mode availability check and the WebFetch domain safety check. Neither carries your files. In proxy mode they go through the proxy.
- **Local transcripts** (`~/.claude/projects/*.jsonl`) contain real values, because they record what Claude Code executed. They stay on your disk. Tools may not read them ([layer 4](docs/HOW-IT-WORKS.md#the-layers)), because an agent that reads a real value can re-encode it so a plain-text filter misses it ([NVIDIA OpenShell research, Sep 2026](https://nvidia.github.io/OpenShell-Research/dev-notes/posts/2026-09-26-network-redaction-is-not-enough/)). The canary (layer 3) decodes common re-encodings as a second line. It is not a proof: an encoding it doesn't know (a custom cipher, a value split across two requests) or a whole-home search (`grep -r x ~`) can still get past both layers. That's why the network boundary ([layer 8](docs/HOW-IT-WORKS.md#the-layers)) matters.
- **Hooks in the e2e test:** the hooks are tested as subprocesses fed the real JSON (including against the real proxy), but the build environment's Claude Code couldn't load hooks, so they were off in the real-CLI runs. Check `/hooks` on your machine.
- **"refused to forward" errors:** the canary found a known value in a field the walker didn't cover. This is the system failing safe. Report the request *shape*, not its content.

## Upgrading from redact-guard

The project was called redact-guard until 2026-12-08. Upgrading keeps every token, the vault and the trusted CA, as long as the install type stays the same. This upgrade path is new and has not run on Windows yet (see "Tested on Windows" in [docs/INSTALL.md](docs/INSTALL.md#windows-11-including-a-windows-vm)).

- **Windows:** put the new version in its own folder (for example `C:\gizli-kalsin`) and run `install.ps1 -ApplySettings` there, elevated, with the options you used before (`-PerUser` if you had it). It refuses to switch between isolated and per-user on its own, and keeps the old mode unless you pass `-Mode`. It stops the old `redact-guard` task, moves `C:\ProgramData\redact-guard` to `C:\ProgramData\gizli-kalsin`, and removes the old task only once that worked (if the move fails, the old task starts again). Settings from your old `config\redact-guard.yaml`, and files next to it such as a names list, are copied over. The old hooks in your Claude Code settings are replaced.
- **Then, on Windows:** if you used `firewall-block-db.ps1`, run it again with the same options as before (`-Strict`, `-ProxyPorts`, `-BlockClaudeDirect`, `-RegisterRefreshTask`): it replaces the old rules and refresh task. If you installed managed settings (A5), render and copy them again. Only then delete the old folder. If you upgraded inside the old folder (for example with `git pull` in `C:\redact-guard`), keep it: it is the install now.
- **Linux:** run `install-system.sh` from the new clone. It builds the new install first, carries over settings you made in `/etc/redact-guard/redact-guard.yaml`, then stops the old service and moves `/var/lib/redact-guard`. It warns if your managed settings still run the old hooks, and prints the command that removes the old files and user. Git hooks installed from the old clone point into it: install them again.
- **Per-user installs** keep using `~/.local/share/redact-guard` and `~/.config/redact-guard` where they are. If you start gizli-kalsin yourself (a systemd user unit, a launchd job, your own task), change its command to `python -m gizli_kalsin … -c config/gizli-kalsin.yaml`. `REDACT_GUARD_*` environment variables still work.
- **Container mode** keeps its old volumes. Stop the old containers first, keeping the volumes: `docker compose -p redact-guard -f container/docker-compose.yml down` (without `-v`), then start the new ones.

## Security

Found a way around it? Please report it privately. See [SECURITY.md](SECURITY.md).

## License

[PolyForm Strict License 1.0.0](LICENSE.md). Individuals may use gizli-kalsin for personal, noncommercial purposes, and so may charities, schools, public research bodies and government institutions. **Companies need written permission**, and nobody may change or redistribute it. For a license, [contact me on GitHub](https://github.com/msakirc). The bundled Gitleaks rules keep their MIT license ([THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)).
