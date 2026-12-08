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
               "container/docker-compose.yml"}
    found = set()
    for base in ("gizli_kalsin", "hooks", "scripts", "settings", "config", "container"):
        for p in (ROOT / base).rglob("*"):
            if p.is_file() and p.suffix in {".py", ".ps1", ".sh", ".json", ".yaml", ".yml", ".snippet", ".service", ""}:
                try:
                    text = p.read_text(encoding="utf-8")
                except (UnicodeDecodeError, OSError):
                    continue
                if "redact-guard" in text.lower() or "redact_guard" in text.lower():
                    found.add(p.relative_to(ROOT).as_posix())
    assert found <= allowed, found - allowed
