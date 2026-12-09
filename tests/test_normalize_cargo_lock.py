"""
Tests normalize_cargo_lock.py.
"""

import subprocess
import sys
from types import SimpleNamespace

import pytest

import normalize_cargo_lock
from normalize_cargo_lock import (
    collect_lock_metadata,
    get_bundled_crates,
    normalize,
    normalize_source_tree,
    parse_bundled_crates,
    render_cargo_lock,
)

PROVIDES = """\
rust-foo
bundled(crate(serde)) = 1.0.228
bundled(crate(sequoia-openpgp)) = 2.5.0
bundled(crate(rustls)) = 0.24.0~rc.8
bundled(crate(no-version))
bundled(crate(serde)) = 1.0.228
libfoo.so.1()(64bit)
"""


def _fake_rpm_query(provides_by_rpm, queried=None):
    """Return a replacement for run_command that answers `rpm -qp --provides`."""

    def run_command(cmd, **_kwargs):
        assert cmd[:3] == ["rpm", "-qp", "--provides"]
        if queried is not None:
            queried.append(cmd[3])
        value = provides_by_rpm[cmd[3].rsplit("/", 1)[-1]]
        if isinstance(value, Exception):
            raise value
        return SimpleNamespace(stdout=value)

    return run_command


def _touch(path, content=""):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _lockfiles(root):
    return sorted(str(p.relative_to(root)) for p in root.rglob("Cargo.lock"))


def test_parse_bundled_crates():
    """Crate provides are parsed, pre-releases converted, everything else ignored."""
    assert parse_bundled_crates(PROVIDES) == {
        ("serde", "1.0.228"),
        ("sequoia-openpgp", "2.5.0"),
        ("rustls", "0.24.0-rc.8"),
    }


def test_parse_bundled_crates_empty():
    """No provides means no crates."""
    assert parse_bundled_crates("") == set()
    assert parse_bundled_crates("rust-foo\nlibfoo.so.1()(64bit)\n") == set()


def test_render_sorted_and_escaped():
    """The lockfile lists crates in sorted order and escapes TOML strings."""
    text = render_cargo_lock({("b", "2.0.0"), ("a", "1.0.0"), ('we"ird', "1.0.0")})
    assert text.startswith("# Generated from the bundled(crate(...)) provides")
    assert "version = 4" in text
    assert text.index('name = "a"') < text.index('name = "b"')
    assert 'name = "we\\"ird"' in text
    assert text.count("[[package]]") == 3


def test_tree_replaces_every_lockfile(tmp_path):
    """All nested lockfiles are replaced by one at the root; other files stay."""
    _touch(tmp_path / "Cargo.lock", "old root")
    _touch(tmp_path / "vendor" / "foo" / "Cargo.lock", "foo lock")
    _touch(tmp_path / "vendor" / "bar" / "deep" / "Cargo.lock", "bar lock")
    _touch(tmp_path / "vendor" / "foo" / "Cargo.toml", "keep")
    _touch(tmp_path / "Cargo.lock.orig", "keep")

    removed = normalize_source_tree(str(tmp_path), {("serde", "1.0.228")})

    assert removed == 3
    assert _lockfiles(tmp_path) == ["Cargo.lock"]
    content = (tmp_path / "Cargo.lock").read_text(encoding="utf-8")
    assert 'name = "serde"' in content and 'version = "1.0.228"' in content
    assert (tmp_path / "vendor" / "foo" / "Cargo.toml").read_text(encoding="utf-8") == "keep"
    assert (tmp_path / "Cargo.lock.orig").exists()
    assert not (tmp_path / "Cargo.lock.bundled").exists()


REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


def _package(name, version, source=None, checksum=None):
    lines = ["[[package]]", f'name = "{name}"', f'version = "{version}"']
    if source:
        lines.append(f'source = "{source}"')
    if checksum:
        lines.append(f'checksum = "{checksum}"')
    return "\n".join(lines) + "\n\n"


def test_collect_metadata_prefers_checksum(tmp_path):
    """An entry with a checksum wins over one without; invalid lockfiles are skipped."""
    _touch(tmp_path / "Cargo.lock", "version = 4\n" + _package("serde", "1.0.228") + _package("rand", "0.9.0", REGISTRY, "aa"))
    _touch(tmp_path / "vendor" / "x" / "Cargo.lock", "version = 4\n" + _package("serde", "1.0.228", REGISTRY, "bb"))
    _touch(tmp_path / "vendor" / "y" / "Cargo.lock", "this is = = not toml")

    assert collect_lock_metadata(str(tmp_path)) == {
        ("serde", "1.0.228"): {"source": REGISTRY, "checksum": "bb"},
        ("rand", "0.9.0"): {"source": REGISTRY, "checksum": "aa"},
    }


def test_render_recovered_metadata():
    """Source and checksum follow the version; crates without metadata get none."""
    text = render_cargo_lock(
        {("a", "1.0.0"), ("b", "2.0.0")}, {("a", "1.0.0"): {"source": REGISTRY, "checksum": "aa"}})
    assert f'name = "a"\nversion = "1.0.0"\nsource = "{REGISTRY}"\nchecksum = "aa"\n' in text
    assert text.endswith('name = "b"\nversion = "2.0.0"\n')


def test_tree_recovers_metadata_only_for_bundled_crates(tmp_path):
    """The new lockfile keeps checksums of bundled crates and drops the other crates."""
    _touch(tmp_path / "Cargo.lock", "version = 4\n" + _package("serde", "1.0.228", REGISTRY, "aa")
           + _package("unbundled", "1.0.0", REGISTRY, "cc"))

    normalize_source_tree(str(tmp_path), {("serde", "1.0.228"), ("new", "0.1.0")})

    content = (tmp_path / "Cargo.lock").read_text(encoding="utf-8")
    assert 'checksum = "aa"' in content
    assert "unbundled" not in content and 'checksum = "cc"' not in content
    assert 'name = "new"\nversion = "0.1.0"\n' in content


def test_tree_without_lockfile(tmp_path):
    """A tree without any Cargo.lock still gets the generated one."""
    _touch(tmp_path / "src" / "main.rs", "fn main() {}")
    assert normalize_source_tree(str(tmp_path), {("serde", "1.0.228")}) == 0
    assert _lockfiles(tmp_path) == ["Cargo.lock"]


def test_queries_only_binary_rpms(tmp_path, monkeypatch):
    """Source RPMs and non-RPM files are not queried; provides are merged."""
    for name in ("a.x86_64.rpm", "b.noarch.rpm", "c.src.rpm", "notes.txt"):
        _touch(tmp_path / name)
    queried = []
    monkeypatch.setattr(normalize_cargo_lock, "run_command", _fake_rpm_query({
        "a.x86_64.rpm": "bundled(crate(serde)) = 1.0.0\n",
        "b.noarch.rpm": "bundled(crate(rand)) = 0.9.0\nbundled(crate(serde)) = 1.0.0\n",
    }, queried))

    assert get_bundled_crates(str(tmp_path)) == {("serde", "1.0.0"), ("rand", "0.9.0")}
    assert sorted(path.rsplit("/", 1)[-1] for path in queried) == ["a.x86_64.rpm", "b.noarch.rpm"]


def _layout(tmp_path):
    results = tmp_path / "results"
    extracted = tmp_path / "rpm-extracted"
    _touch(results / "pkg-1-1.x86_64.rpm")
    _touch(results / "pkg-1-1.src.rpm")
    _touch(extracted / "pkg-1-1.src" / "Cargo.lock", "old")
    _touch(extracted / "pkg-1-1.src" / "vendor" / "foo" / "Cargo.lock", "old")
    _touch(extracted / "pkg-1-1.x86_64" / "usr" / "share" / "Cargo.lock", "binary rpm payload")
    return results, extracted


def test_normalize_touches_only_source_trees(tmp_path, monkeypatch):
    """Only extracted *.src directories are rewritten, not binary RPM payloads."""
    results, extracted = _layout(tmp_path)
    monkeypatch.setattr(normalize_cargo_lock, "run_command", _fake_rpm_query({
        "pkg-1-1.x86_64.rpm": PROVIDES,
    }))

    assert normalize(str(results), str(extracted)) == 1

    assert _lockfiles(extracted / "pkg-1-1.src") == ["Cargo.lock"]
    assert 'name = "sequoia-openpgp"' in (extracted / "pkg-1-1.src" / "Cargo.lock").read_text(encoding="utf-8")
    assert (extracted / "pkg-1-1.x86_64" / "usr" / "share" / "Cargo.lock").read_text(
        encoding="utf-8") == "binary rpm payload"


def test_no_bundled_crates_no_change(tmp_path, monkeypatch):
    """With no bundled(crate(...)) provides every lockfile stays as it was."""
    results, extracted = _layout(tmp_path)
    monkeypatch.setattr(normalize_cargo_lock, "run_command", _fake_rpm_query({
        "pkg-1-1.x86_64.rpm": "libfoo.so.1()(64bit)\n",
    }))

    assert normalize(str(results), str(extracted)) == 0

    assert _lockfiles(extracted / "pkg-1-1.src") == ["Cargo.lock", "vendor/foo/Cargo.lock"]
    assert (extracted / "pkg-1-1.src" / "Cargo.lock").read_text(encoding="utf-8") == "old"


def test_rpm_error_leaves_sources_alone(tmp_path, monkeypatch):
    """An unreadable RPM raises before any lockfile is touched."""
    results, extracted = _layout(tmp_path)
    monkeypatch.setattr(normalize_cargo_lock, "run_command", _fake_rpm_query({
        "pkg-1-1.x86_64.rpm": subprocess.CalledProcessError(1, ["rpm"]),
    }))

    with pytest.raises(subprocess.CalledProcessError):
        normalize(str(results), str(extracted))

    assert _lockfiles(extracted / "pkg-1-1.src") == ["Cargo.lock", "vendor/foo/Cargo.lock"]
    assert not (extracted / "pkg-1-1.src" / "Cargo.lock.bundled").exists()


def test_main_runs_normalize(tmp_path, monkeypatch):
    """The command line wires the two directories through to normalize()."""
    results, extracted = _layout(tmp_path)
    monkeypatch.setattr(normalize_cargo_lock, "run_command", _fake_rpm_query({
        "pkg-1-1.x86_64.rpm": PROVIDES,
    }))
    monkeypatch.setattr(sys, "argv", ["normalize_cargo_lock.py", str(results), str(extracted)])

    normalize_cargo_lock.main()

    assert _lockfiles(extracted / "pkg-1-1.src") == ["Cargo.lock"]
