# Security policy

gizli-kalsin is a security tool, so a way around it is a serious bug. Thank you for looking.

## Reporting a vulnerability

- **Don't open a public issue** for a vulnerability.
- Report it privately through GitHub: **Security → Report a vulnerability** on this repository (<https://github.com/msakirc/gizli-kalsin/security/advisories/new>).
- If that isn't available, contact me through <https://github.com/msakirc> and ask for a private channel. Leave the details out of that first message.

Please include:

- the gizli-kalsin version: the installer prints it on its first line, and `python -c "import gizli_kalsin; print(gizli_kalsin.__version__)"` with the install's Python shows it (it's dated, like `2026-12-08a`)
- your OS, the mode (proxy or gateway), the install type (isolated or per-user) and the Claude Code version
- the steps, what you expected and what happened

Use made-up values only. Never send a real secret, even one you think is harmless.

## What counts

In scope:

- A known secret, ID number or other vaulted value reaching the model, the Remote Control upload or a remote tool, readable or re-encoded.
- A prompt sent without going through your gizli-kalsin: a hook bypass, or a look-alike endpoint passing the health proof.
- Claude's shell or tools reading the vault, the vault key or the local CA key on an isolated install.
- A real secret restored into a shell command or a remote tool.
- A database reached from Claude's shell on a setup that has the network boundary configured.
- An installer or upgrade leaving the state folder readable by the user account Claude runs as.

Known limits, not vulnerabilities (see [Known limits](README.md#known-limits-read-this)):

- A value with no context that the detectors don't recognise. Please report it as a normal issue, with a made-up example.
- Getting past the command blocklist on a setup without a network boundary.
- An encoding the canary doesn't know, such as a custom cipher or a value split across two requests.
- On native Windows, a process that ignores `HTTPS_PROXY` on a VM whose network isn't filtered.
- Problems in Claude Code or Anthropic's services. Report those to Anthropic.

## Supported versions

Only the latest dated build gets fixes.

## What to expect

gizli-kalsin has one maintainer. I aim to answer within 7 days, agree on a fix and a disclosure date with you, and credit you in [docs/REVIEW-FINDINGS.md](docs/REVIEW-FINDINGS.md) unless you'd rather not be named.

## Testing it

The [license](LICENSE.md) allows noncommercial use, which covers personal security research. Testing on behalf of a company needs permission first. Test only on machines and accounts you own, and never against Anthropic's or anyone else's services beyond normal use.
