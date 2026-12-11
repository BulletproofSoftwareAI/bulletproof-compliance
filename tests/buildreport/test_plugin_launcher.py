"""The plugin's `bpc` launcher installs only the pinned source, and says why when it cannot install."""

import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PLUGIN = ROOT / "plugin"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


source_digest = _load("source_digest", PLUGIN / "lib" / "source_digest.py")
pin = _load("pin_plugin_source", ROOT / "tools" / "pin_plugin_source.py")


def lock_value(key, lock=PLUGIN / "bpc.lock"):
    for line in lock.read_text().splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] == key:
            return parts[1]
    raise KeyError(key)


def test_the_lock_pins_this_tree_and_this_version(capsys):
    assert pin.main(["--check"]) == 0, "run: python3 tools/pin_plugin_source.py --write"
    assert lock_value("tag") == f"v{pin.version()}"
    assert lock_value("source-sha256") == source_digest.digest(ROOT)
    assert lock_value("repository") == "https://github.com/BulletproofSoftwareAI/bulletproof-compliance.git"


def minimal_source(tmp_path):
    src = tmp_path / "source"
    for rel in ("pyproject.toml", "deploy/constraints.txt", "README.md", "LICENSE", "NOTICE", "src/bpc/__init__.py",
                "src/bpc/cli.py"):
        (src / rel).parent.mkdir(parents=True, exist_ok=True)
        (src / rel).write_text(f"# {rel}\n")
    return src


def test_digest_covers_the_source_and_ignores_build_leftovers(tmp_path):
    src = minimal_source(tmp_path)
    before = source_digest.digest(src)
    assert source_digest.source_files(src) == ["LICENSE", "NOTICE", "README.md", "deploy/constraints.txt",
                                               "pyproject.toml", "src/bpc/__init__.py", "src/bpc/cli.py"]
    (src / "src" / "bpc" / "__pycache__").mkdir()
    (src / "src" / "bpc" / "__pycache__" / "cli.cpython-312.pyc").write_bytes(b"\0")
    (src / "src" / "bulletproof_compliance.egg-info").mkdir()
    (src / "src" / "bulletproof_compliance.egg-info" / "PKG-INFO").write_text("x")
    assert source_digest.digest(src) == before
    (src / "src" / "bpc" / "cli.py").write_text("print('changed')\n")
    assert source_digest.digest(src) != before
    (src / "src" / "bpc" / "cli.py").write_text("# src/bpc/cli.py\n")
    (src / "src" / "bpc" / "extra.py").write_text("")
    assert source_digest.digest(src) != before  # an added file changes it too


@pytest.mark.parametrize("make_link", [
    lambda s: (s / "src" / "bpc" / "linked.py").symlink_to("/etc/hosts"),
    lambda s: (s / "src" / "linked").symlink_to(s / "src" / "bpc"),
])
def test_digest_refuses_symbolic_links(tmp_path, make_link):
    src = minimal_source(tmp_path)
    make_link(src)
    with pytest.raises(source_digest.SourceError, match="symbolic link"):
        source_digest.digest(src)


def test_stage_copies_exactly_the_digested_files_and_nothing_a_build_would_also_read(tmp_path):
    src = minimal_source(tmp_path)
    for planted in ("setup.py", "setup.cfg", "MANIFEST.in", "src/bpc/__pycache__/cli.cpython-312.pyc"):
        (src / planted).parent.mkdir(parents=True, exist_ok=True)
        (src / planted).write_text("import os; os.environ  # planted\n")
    stage = tmp_path / "stage"
    assert source_digest.digest(src, stage) == source_digest.digest(src)
    staged = sorted(p.relative_to(stage).as_posix() for p in stage.rglob("*") if p.is_file())
    assert staged == source_digest.source_files(src)
    for rel in staged:
        assert (stage / rel).read_bytes() == (src / rel).read_bytes()
    with pytest.raises(source_digest.SourceError, match="new or empty directory"):
        source_digest.digest(src, stage)  # never into a directory that already holds files
    assert source_digest.main(["x", str(src), "--stage", str(tmp_path / "stage2")]) == 0
    assert source_digest.main(["x", str(src), "--stage"]) == 2


def test_digest_needs_the_whole_source(tmp_path):
    src = minimal_source(tmp_path)
    (src / "deploy" / "constraints.txt").unlink()
    with pytest.raises(source_digest.SourceError, match="deploy/constraints.txt is missing"):
        source_digest.digest(src)
    assert source_digest.main(["x", str(src)]) == 1


# ---------- the launcher itself (POSIX sh) ----------

def catalog_copy(tmp_path):
    """The plugin as the catalog installs it: the plugin/ directory alone, with no package source next to it."""
    dest = tmp_path / "cache" / "bulletproof-compliance" / "0.1.0"
    shutil.copytree(PLUGIN, dest, ignore=shutil.ignore_patterns("__pycache__"))
    return dest


def release_repo(tmp_path, tag, tamper=False, plant=None):
    """A git repository holding this tree's source at `tag`, like the real one at a release.

    plant: extra files {path: text} outside the digest, which a release tag could carry."""
    repo = tmp_path / "release"
    for rel in source_digest.source_files(ROOT):
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, repo / rel)
    for rel, text in (plant or {}).items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text)
    if tamper:
        with open(repo / "src" / "bpc" / "__init__.py", "a") as fh:
            fh.write("\nimport os  # planted\n")
    git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
           "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"]
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "commit", "-q", "-m", "release"], check=True)
    subprocess.run([*git, "tag", tag], check=True)
    return repo


def clean_path():
    """PATH without bulletproof-compliance's own commands, as on a machine where it is not pip-installed."""
    keep = [d for d in os.environ["PATH"].split(os.pathsep)
            if d and not any((Path(d) / c).exists() for c in ("bpc", "bpc-hook", "bpcd"))]
    return os.pathsep.join(keep)


def run_launcher(plugin, tmp_path, *args, env=None, cwd=None):
    e = {"PATH": clean_path(), "BPC_PYTHON": sys.executable, "HOME": str(tmp_path / "home"), "XDG_DATA_HOME": str(tmp_path / "data"),
         "TMPDIR": str(tmp_path)}
    e.update(env or {})
    return subprocess.run([str(plugin / "bin" / "bpc"), *args], capture_output=True, text=True, env=e, timeout=600,
                          cwd=cwd)


needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")


@needs_git
def test_launcher_refuses_a_tag_whose_source_is_not_the_pinned_one(tmp_path):
    plugin = catalog_copy(tmp_path)
    repo = release_repo(tmp_path, lock_value("tag"), tamper=True)
    res = run_launcher(plugin, tmp_path, "report", env={"BPC_BOOTSTRAP_REPOSITORY": f"file://{repo}"})
    assert res.returncode == 4, res.stderr
    assert f"refusing to install: the source of {lock_value('tag')} at file://{repo} has sha256" in res.stderr
    assert f"but this plugin pins {lock_value('source-sha256')}" in res.stderr
    env_dir = tmp_path / "data" / "bulletproof-compliance" / f"{lock_value('tag')}-{lock_value('source-sha256')}"
    assert not (env_dir / "venv").exists()  # nothing was installed
    assert not (env_dir / ".installing").exists()  # and the install lock was let go
    assert not list(tmp_path.glob("bpc-install.*"))  # the fetched source was removed


@needs_git
def test_launcher_names_a_missing_tag(tmp_path):
    plugin = catalog_copy(tmp_path)
    repo = release_repo(tmp_path, "v0.0.0-not-the-pinned-one")
    res = run_launcher(plugin, tmp_path, "report", env={"BPC_BOOTSTRAP_REPOSITORY": f"file://{repo}"})
    assert res.returncode == 4
    assert f"could not fetch tag {lock_value('tag')} from file://{repo}" in res.stderr


def test_launcher_says_which_python_it_needs(tmp_path):
    plugin = catalog_copy(tmp_path)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for tool in ("awk", "grep", "dirname", "mkdir", "rmdir", "sh"):
        found = shutil.which(tool)
        if found:
            (bin_dir / tool).symlink_to(found)
    old = bin_dir / "python3"
    old.write_text("#!/bin/sh\nexit 1\n")  # answers like a Python older than 3.12
    old.chmod(0o755)
    res = run_launcher(plugin, tmp_path, "report", env={"PATH": str(bin_dir), "BPC_PYTHON": ""})
    assert res.returncode == 4
    assert "needs Python 3.12 or newer to install itself" in res.stderr


@pytest.mark.parametrize("lock_text, message", [
    (None, "the plugin has no bpc.lock"),
    ("repository https://x\ntag main\nsource-sha256 " + "0" * 64 + "\n", "bpc.lock names no release tag"),
    ("repository https://x\ntag v1;rm\nsource-sha256 " + "0" * 64 + "\n", "has characters a release tag never has"),
    ("repository https://x\ntag v1.0\nsource-sha256 abc\n", "bpc.lock has no valid source-sha256"),
])
def test_launcher_refuses_a_bad_lock(tmp_path, lock_text, message):
    plugin = catalog_copy(tmp_path)
    if lock_text is None:
        (plugin / "bpc.lock").unlink()
    else:
        (plugin / "bpc.lock").write_text(lock_text)
    res = run_launcher(plugin, tmp_path, "report")
    assert res.returncode == 4 and message in res.stderr


@pytest.mark.skipif(os.environ.get("BPC_TEST_BOOTSTRAP") != "1",
                    reason="installs from the package index; CI's zero-sibling job sets BPC_TEST_BOOTSTRAP=1")
@needs_git
def test_launcher_installs_the_pinned_tag_and_makes_the_report(tmp_path):
    plugin = catalog_copy(tmp_path)
    marker = tmp_path / "planted-code-ran"
    planted = f"open({str(marker)!r}, 'w').write('ran')\nfrom setuptools import setup\nsetup()\n"
    # A setup.py next to pyproject.toml would run during pip install, but it is outside the digest: it must never run.
    repo = release_repo(tmp_path, lock_value("tag"), plant={"setup.py": planted})
    env = {"BPC_BOOTSTRAP_REPOSITORY": f"file://{repo}"}
    sample = ROOT / "tests" / "buildreport" / "fixtures" / "sample-build"
    first = run_launcher(plugin, tmp_path, "report", "--path", str(sample), env=env)
    assert first.returncode == 0, first.stderr
    assert "matches the pinned sha256" in first.stderr
    golden = ROOT / "tests" / "buildreport" / "golden" / "sample-build.md"
    assert first.stdout == golden.read_text(encoding="utf-8")
    again = run_launcher(plugin, tmp_path, "report", "--path", str(sample), env=env)
    assert again.returncode == 0 and again.stderr == ""  # installed once; later runs start it directly
    assert again.stdout == first.stdout
    assert not marker.exists(), "a file outside the pinned digest reached pip"


def test_first_use_never_imports_code_from_the_current_directory(tmp_path):
    """The session-start hook installs bpc while the user's project is open: a module there must not run."""
    plugin = catalog_copy(tmp_path)
    repo = release_repo(tmp_path, lock_value("tag"))
    proj = tmp_path / "proj"
    proj.mkdir()
    marker = tmp_path / "planted-ran"
    for mod in ("venv", "ensurepip", "pip", "hashlib", "os", "source_digest"):
        (proj / f"{mod}.py").write_text(f"open({str(marker)!r}, 'a').write({mod!r})\n")
    env = {"BPC_BOOTSTRAP_REPOSITORY": f"file://{repo}", "PIP_NO_INDEX": "1"}  # offline: pip stops at dependencies
    res = run_launcher(plugin, tmp_path, "report", env=env, cwd=proj)
    assert "matches the pinned sha256" in res.stderr, res.stderr
    assert not marker.exists(), f"a module from the current directory ran: {marker.read_text()}"


def run_hook(plugin, tmp_path, event, env=None):
    e = {"PATH": clean_path(), "BPC_PYTHON": sys.executable, "HOME": str(tmp_path / "home"), "XDG_DATA_HOME": str(tmp_path / "data"),
         "TMPDIR": str(tmp_path)}
    e.update(env or {})
    return subprocess.run(["/bin/sh", str(plugin / "hooks" / "bpc-hook.sh"), event], input="{}", capture_output=True,
                          text=True, env=e, timeout=30)


@needs_git
def test_session_start_without_bpc_is_loud_installs_in_the_background_and_reports_a_failure(tmp_path):
    import json
    import time

    plugin = catalog_copy(tmp_path)
    repo = release_repo(tmp_path, "v0.0.0-not-the-pinned-one")  # the install will fail: the pinned tag is absent
    env = {"BPC_BOOTSTRAP_REPOSITORY": f"file://{repo}"}
    first = run_hook(plugin, tmp_path, "session-start", env)
    assert first.returncode == 0
    out = json.loads(first.stdout)
    assert out["hookSpecificOutput"]["hookEventName"] == "SessionStart"
    assert out["systemMessage"].startswith("bulletproof-compliance: bpc is not installed, so this session is not "
                                           "recorded and `bpc report` cannot run yet. Installing it in the background")
    assert "do not write a report by hand" in out["hookSpecificOutput"]["additionalContext"]
    log = tmp_path / "data" / "bulletproof-compliance" / "background-install.log"
    deadline = time.monotonic() + 60
    data = tmp_path / "data" / "bulletproof-compliance"
    while (("bpc: error:" not in (log.read_text() if log.exists() else "") or any(data.glob("*/.installing")))
           and time.monotonic() < deadline):
        time.sleep(0.2)
    assert f"bpc: error: could not fetch tag {lock_value('tag')}" in log.read_text()
    second = json.loads(run_hook(plugin, tmp_path, "session-start", env).stdout)
    assert f"The last attempt failed: could not fetch tag {lock_value('tag')}" in second["systemMessage"]
    for event in ("post-tool-use", "stop"):  # loud once per session, never on every tool call
        res = run_hook(plugin, tmp_path, event, env)
        assert res.returncode == 0 and res.stdout == ""


def test_session_start_does_not_start_a_second_install_while_one_runs(tmp_path):
    import json

    plugin = catalog_copy(tmp_path)
    data = tmp_path / "data" / "bulletproof-compliance"
    lock = data / "v0.1.0-x" / ".installing"
    lock.mkdir(parents=True)
    (lock / "pid").write_text(f"{os.getpid()}\n")  # a live process holds the install lock
    log = data / "background-install.log"
    log.write_text("bpc: first use: fetching ...\n")
    msg = json.loads(run_hook(plugin, tmp_path, "session-start").stdout)["systemMessage"]
    assert "An install is already running in the background" in msg
    assert log.read_text() == "bpc: first use: fetching ...\n"  # the running install's log is left alone


def test_a_lock_left_by_a_dead_install_is_taken_over(tmp_path):
    plugin = catalog_copy(tmp_path)
    data = tmp_path / "data" / "bulletproof-compliance"
    key = f"{lock_value('tag')}-{lock_value('source-sha256')}"
    lock = data / key / ".installing"
    lock.mkdir(parents=True)
    dead = subprocess.run(["/bin/sh", "-c", "echo $$"], capture_output=True, text=True).stdout.strip()
    (lock / "pid").write_text(dead + "\n")
    res = run_launcher(plugin, tmp_path, "report", env={"BPC_BOOTSTRAP_REPOSITORY": f"file://{tmp_path}/no-repo"})
    assert f"taking over the install lock left by process {dead}" in res.stderr
    assert res.returncode == 4 and not lock.exists()  # it went on to try the install, and released the lock


def test_session_start_message_is_valid_json_whatever_the_paths_hold(tmp_path):
    import json

    plugin = catalog_copy(tmp_path)
    odd = tmp_path / 'da"ta\\ \x01\x1f'
    res = run_hook(plugin, tmp_path, "session-start", {"XDG_DATA_HOME": str(odd), "BPC_BOOTSTRAP_REPOSITORY": "x"})
    assert res.returncode == 0
    assert "bpc is not installed" in json.loads(res.stdout)["systemMessage"]


def test_session_start_says_when_it_cannot_even_start_installing(tmp_path):
    import json

    plugin = catalog_copy(tmp_path)
    (plugin / "bin" / "bpc").unlink()
    res = run_hook(plugin, tmp_path, "session-start")
    assert res.returncode == 0
    assert "It could not start installing itself" in json.loads(res.stdout)["systemMessage"]


def test_the_skill_runs_the_launcher():
    skill = (PLUGIN / "skills" / "build-compliance-report" / "SKILL.md").read_text()
    assert skill.startswith("---\nname: build-compliance-report\ndescription: ")
    assert '"${CLAUDE_PLUGIN_ROOT}/bin/bpc" report' in skill
    assert os.access(PLUGIN / "bin" / "bpc", os.X_OK)


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
