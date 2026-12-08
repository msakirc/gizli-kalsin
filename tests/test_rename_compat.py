"""The project was called redact-guard until 2026-12-08. An install from before the rename must
keep working: same tokens, the old vault readable, old settings and paths still honoured."""
import importlib.util
import shutil
import sys
from pathlib import Path

import pytest

import gizli_kalsin
from gizli_kalsin import config as C
from gizli_kalsin import healthproof
from gizli_kalsin import policy as P
from gizli_kalsin.vault import Vault

ROOT = Path(__file__).resolve().parents[1]
KEY = bytes(range(48))
# made by the redact-guard 2026-12-03a code with KEY (tests/fixtures/pre-rename-vault.bin)
OLD_TOKENS = {("Hunter2Plain0ld", "SECRET"): "RDX_SECRET_fe6644d4e599",
              ("10.20.30.40", "IPPRIV"): "RDX_IPPRIV_68c0f269fbf1"}


def test_tokens_are_unchanged_by_the_rename():
    v = Vault(KEY)
    for (value, cls), tok in OLD_TOKENS.items():
        assert v.token_for(value, cls) == tok


def test_vault_written_before_the_rename_still_opens(tmp_path):
    p = tmp_path / "vault.bin"
    shutil.copy(ROOT / "tests" / "fixtures" / "pre-rename-vault.bin", p)
    v = Vault(KEY, p)
    assert len(v) == 2
    for (value, cls), tok in OLD_TOKENS.items():
        assert v.lookup(tok).value == value


def test_old_per_user_state_is_used_in_place(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    (tmp_path / ".config" / "redact-guard").mkdir(parents=True)
    (tmp_path / ".config" / "redact-guard" / "key").write_bytes(KEY)
    (tmp_path / ".local" / "share" / "redact-guard").mkdir(parents=True)
    s = C.Settings()
    assert s.key_file == tmp_path / ".config" / "redact-guard" / "key"
    assert s.vault_dir == tmp_path / ".local" / "share" / "redact-guard"
    # the shipped config names the new paths; the old ones still win while only they exist
    s = C.load(str(ROOT / "config" / "gizli-kalsin.yaml"))
    assert s.key_file == tmp_path / ".config" / "redact-guard" / "key"
    # once the new location exists, it is used
    (tmp_path / ".config" / "gizli-kalsin").mkdir(parents=True)
    (tmp_path / ".config" / "gizli-kalsin" / "key").write_bytes(KEY)
    assert C.Settings().key_file == tmp_path / ".config" / "gizli-kalsin" / "key"


def test_fresh_install_uses_the_new_name(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    s = C.Settings()
    assert "gizli-kalsin" in str(s.key_file) and "gizli-kalsin" in str(s.vault_dir)


def test_old_environment_variable_names(monkeypatch):
    monkeypatch.delenv("GIZLI_KALSIN_LOG", raising=False)
    monkeypatch.setenv("REDACT_GUARD_LOG", "DEBUG")
    assert gizli_kalsin.env("LOG", "INFO") == "DEBUG"
    monkeypatch.setenv("GIZLI_KALSIN_LOG", "WARNING")
    assert gizli_kalsin.env("LOG", "INFO") == "WARNING"


def test_old_health_host_still_answers():
    from gizli_kalsin import mitm_addon
    assert "redact-guard.invalid" in mitm_addon.HEALTH_HOSTS


def test_hook_secret_found_under_the_old_name(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    names = [str(p) for p in healthproof.candidate_paths()]
    assert any("gizli-kalsin" in n for n in names) and any("redact-guard" in n for n in names)
    assert names.index(next(n for n in names if "gizli-kalsin" in n)) < \
        names.index(next(n for n in names if "redact-guard" in n))


@pytest.mark.parametrize("path", [
    "/home/u/.config/redact-guard/key", "/home/u/.local/share/redact-guard/vault.bin",
    "C:/ProgramData/redact-guard/state/key", "/var/lib/redact-guard/key",
    "/home/u/.config/gizli-kalsin/key", "C:/ProgramData/gizli-kalsin/state/key",
])
def test_vault_and_key_stay_off_limits_under_both_names(path):
    assert P.check_tool("Read", {"file_path": path})


def test_project_settings_cannot_set_old_name_variables():
    spec = importlib.util.spec_from_file_location("guard_hook", ROOT / "hooks" / "guard.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert "REDACT_GUARD_" in mod.DANGEROUS_ENV_PREFIXES


def _render_module():
    spec = importlib.util.spec_from_file_location("render_settings", ROOT / "scripts" / "render_settings.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["render_settings"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_apply_replaces_old_hooks_env_and_note(tmp_path, monkeypatch):
    """Settings are merged; without cleanup the old hook would stay next to the new one and
    block every prompt (it looks for a hook secret that the installer moved)."""
    import json
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    claude = tmp_path / ".claude"
    claude.mkdir()
    old_hook = {"type": "command", "command": 'py -3 -I -S "D:/redact-guard/hooks/guard.py" prompt'}
    other = {"type": "command", "command": "my-own-hook.sh"}
    (claude / "settings.json").write_text(json.dumps({
        "env": {"REDACT_GUARD_URL": "http://127.0.0.1:8788", "REDACT_GUARD_MODE": "proxy", "KEEP": "1"},
        "hooks": {"UserPromptSubmit": [{"hooks": [old_hook]}, {"hooks": [other]}]}}))
    (claude / "CLAUDE.md").write_text("mine\n\n<!-- redact-guard:begin -->\nold note\n<!-- redact-guard:end -->\n")
    mod = _render_module()
    monkeypatch.setattr(sys, "argv", ["render_settings.py", "--mode", "proxy", "--platform", "posix",
                                      "--ca", "/x/ca.pem", "--apply"])
    mod.main()
    s = json.loads((claude / "settings.json").read_text())
    cmds = [h["command"] for g in s["hooks"]["UserPromptSubmit"] for h in g["hooks"]]
    assert not any("redact-guard" in c for c in cmds)
    assert "my-own-hook.sh" in cmds and any("gizli-kalsin" in c or "guard.py" in c for c in cmds)
    assert "REDACT_GUARD_URL" not in s["env"] and s["env"]["KEEP"] == "1"
    assert s["env"]["GIZLI_KALSIN_MODE"] == "proxy"
    md = (claude / "CLAUDE.md").read_text()
    assert "redact-guard:begin" not in md and "gizli-kalsin:begin" in md and md.startswith("mine")


def test_no_old_name_left_outside_the_compatibility_spots():
    """Every remaining "redact-guard" in the code is a deliberate compatibility point."""
    allowed = {"gizli_kalsin/vault.py", "gizli_kalsin/config.py", "gizli_kalsin/policy.py",
               "gizli_kalsin/healthproof.py", "gizli_kalsin/doctor.py", "gizli_kalsin/mitm_addon.py",
               "gizli_kalsin/__main__.py", "gizli_kalsin/__init__.py", "hooks/guard.py",
               "scripts/render_settings.py", "scripts/windows/install.ps1",
               "scripts/windows/firewall-block-db.ps1", "scripts/linux/install-system.sh",
               "container/docker-compose.yml", "settings/settings.template.json"}
    found = set()
    # config/ is left out: it holds your own settings, and the installer runs these tests again
    # on every upgrade, so an old path you set there must not stop the install.
    for base in ("gizli_kalsin", "hooks", "scripts", "settings", "container"):
        for p in (ROOT / base).rglob("*"):
            if p.is_file() and p.suffix in {".py", ".ps1", ".sh", ".json", ".yaml", ".yml", ".snippet", ".service", ""}:
                try:
                    text = p.read_text(encoding="utf-8")
                except (UnicodeDecodeError, OSError):
                    continue
                if "redact-guard" in text.lower() or "redact_guard" in text.lower():
                    found.add(p.relative_to(ROOT).as_posix())
    assert found <= allowed, found - allowed


def _guard_install(root: Path, package: str) -> str:
    """A minimal install folder (hooks/guard.py plus its package) and its prompt hook command."""
    (root / "hooks").mkdir(parents=True)
    (root / "hooks" / "guard.py").write_text("")
    (root / package).mkdir()
    (root / package / "__init__.py").write_text("")
    return f'"{root}/.venv/bin/python" -I "{root}/hooks/guard.py" prompt-submit'


def _settings_with(*commands: str) -> dict:
    return {"hooks": {"UserPromptSubmit": [{"hooks": [{"type": "command", "command": c} for c in commands]}]}}


def test_upgrade_in_place_keeps_the_new_hooks(tmp_path):
    """Upgraded inside a folder still named redact-guard: the hooks rendered now carry the old
    name in their path, and must not be removed as old ones (that left no hooks at all)."""
    mod = _render_module()
    cmd = _guard_install(tmp_path / "tools" / "redact-guard", "gizli_kalsin")
    merged = _settings_with(cmd)
    assert mod.drop_legacy_hooks(merged, _settings_with(cmd)) == 0
    assert merged["hooks"]["UserPromptSubmit"][0]["hooks"][0]["command"] == cmd


def test_old_install_in_a_folder_without_the_old_name_is_removed(tmp_path):
    mod = _render_module()
    new = _guard_install(tmp_path / "new", "gizli_kalsin")
    old = _guard_install(tmp_path / "rg", "redact_guard")          # e.g. E:\tools\rg
    gone = f'py -3 -I "{tmp_path}/deleted/hooks/guard.py" pre-tool-use'
    merged = _settings_with(old, gone, new, "my-own-hook.sh")
    assert mod.drop_legacy_hooks(merged, _settings_with(new)) == 2
    assert [h["command"] for h in merged["hooks"]["UserPromptSubmit"][0]["hooks"]] == [new, "my-own-hook.sh"]


def test_another_live_install_keeps_its_hooks(tmp_path):
    """Hooks of a second gizli-kalsin install that still exists (e.g. /opt) keep running."""
    mod = _render_module()
    here = _guard_install(tmp_path / "clone", "gizli_kalsin")
    other = _guard_install(tmp_path / "opt", "gizli_kalsin")
    merged = _settings_with(other, here)
    assert mod.drop_legacy_hooks(merged, _settings_with(here)) == 0


def test_check_legacy_counts_old_hooks(tmp_path, monkeypatch, capsys):
    import json
    mod = _render_module()
    old = _guard_install(tmp_path / "rg", "redact_guard")
    f = tmp_path / "managed-settings.json"
    f.write_text(json.dumps(_settings_with(old)))
    monkeypatch.setattr(sys, "argv", ["render_settings.py", "--platform", "posix", "--check-legacy", str(f)])
    mod.main()
    assert capsys.readouterr().out.strip() == "1"


def test_per_user_state_moves_together(tmp_path, monkeypatch):
    """Decided once, from the key: a folder created under the new name (a default log, an audit
    log) must not split the vault and CA from the old key."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    (tmp_path / ".config" / "redact-guard").mkdir(parents=True)
    (tmp_path / ".config" / "redact-guard" / "key").write_bytes(KEY)
    (tmp_path / ".local" / "share" / "gizli-kalsin").mkdir(parents=True)   # created by a log
    s = C.Settings()
    assert s.vault_dir == tmp_path / ".local" / "share" / "redact-guard"
    assert s.key_file == tmp_path / ".config" / "redact-guard" / "key"
    assert s.hook_secret_file == tmp_path / ".config" / "redact-guard" / "hook-secret"
    assert C.legacy_path(tmp_path / ".local" / "share" / "gizli-kalsin" / "audit.jsonl") == \
        tmp_path / ".local" / "share" / "redact-guard" / "audit.jsonl"
    # paths outside the per-user state folders never change
    assert C.legacy_path(Path("/opt/gizli-kalsin/config/names.txt")) == Path("/opt/gizli-kalsin/config/names.txt")


def test_old_and_new_health_proofs_match():
    """An old hook next to a new service (or the reverse) during an upgrade: same proof."""
    from gizli_kalsin import healthproof as H
    import hashlib
    import hmac
    old = hmac.new(b"s", b"redact-guard-health:" + b"n", hashlib.sha256).hexdigest()   # 2026-12-03a
    assert H.proof(b"s", "n") == old


def test_hook_secret_follows_the_per_user_state(tmp_path, monkeypatch):
    from gizli_kalsin import healthproof as H
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    for n in ("redact-guard", "gizli-kalsin"):
        (tmp_path / ".config" / n).mkdir(parents=True)
    (tmp_path / ".config" / "redact-guard" / "key").write_bytes(KEY)
    users = [p for p in H.candidate_paths() if str(p).startswith(str(tmp_path))]
    assert "redact-guard" in str(users[0])


def test_db_scripts_recorded_before_the_rename_still_count(tmp_path, monkeypatch):
    from gizli_kalsin import policy as P
    monkeypatch.setattr(P, "STATE_DIR", tmp_path / "gizli-kalsin")
    monkeypatch.setattr(P, "_OLD_STATE_DIR", tmp_path / "redact-guard")
    (tmp_path / "redact-guard").mkdir()
    (tmp_path / "redact-guard" / "db-scripts.txt").write_text("query.py\n")
    assert "query.py" in P._known_db_scripts()
    P.remember_db_script("/x/report.py")
    assert {"query.py", "report.py"} <= P._known_db_scripts()
