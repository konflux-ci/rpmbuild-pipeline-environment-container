#! /usr/bin/python3
"""
Replace the Cargo.lock files in the extracted SRPM sources with one lockfile
that lists exactly the crates bundled into the built RPMs.

The SBOM generator scans the extracted SRPM.  For Rust packages that tree holds
the unpatched Source0 Cargo.lock (SRPM patches are never applied) and the
Cargo.lock files shipped inside vendored crates (Cargo ignores those for
consumers).  The SBOM then lists crate versions that are not in the RPM.

The built RPMs declare what they really bundle through
"bundled(crate(NAME)) = VERSION" provides.  When they declare any, every
Cargo.lock below each extracted "*.src" directory is replaced by a single
Cargo.lock listing exactly those crates, so the SBOM generator reports the
bundled crates through its regular cargo support.  If no built RPM declares a
bundled crate, nothing is changed.

The "source" and "checksum" of each listed crate are recovered from the
original Cargo.lock files, which are read before they are replaced.  A crate
that appears in none of them is listed with its name and version only.

Only the extracted copy is modified, never the built artifacts.  Errors are
raised, not swallowed, so the caller decides whether they are fatal.
"""

import argparse
import logging
import os
import sys
import tomllib

from common_utils import run_command, setup_logging

PROVIDE_PREFIX = "bundled(crate("
LOCKFILE = "Cargo.lock"
# Written first and renamed last, so that a failure before the original
# lockfiles are removed leaves the extracted sources untouched.
TEMP_LOCKFILE = "Cargo.lock.bundled"
# Cargo.lock package fields carried over from the original lockfiles.
RECOVERED_FIELDS = ("source", "checksum")


def parse_bundled_crates(provides):
    """
    Parse "bundled(crate(NAME)) = VERSION" lines out of `rpm --provides` output.

    RPM spells a pre-release "~" (0.6.0~rc.8) while Cargo.lock uses "-"
    (0.6.0-rc.8), so the version is converted.  Lines that are not crate
    provides, or that carry no version, are ignored.

    :param provides: Text output of `rpm -qp --provides`
    :type provides: str
    :returns: Set of (name, version) tuples
    :rtype: set
    """
    crates = set()
    for line in provides.splitlines():
        if not line.startswith(PROVIDE_PREFIX):
            continue
        name, _, rest = line[len(PROVIDE_PREFIX):].partition("))")
        version = rest.partition("=")[2].strip()
        if name and version:
            crates.add((name, version.replace("~", "-")))
    return crates


def get_bundled_crates(results_dir):
    """
    Collect the crates bundled into all binary RPMs in results_dir.

    :param results_dir: Directory with the built RPMs
    :type results_dir: str
    :returns: Set of (name, version) tuples
    :rtype: set
    :raises subprocess.CalledProcessError: if an RPM cannot be queried
    """
    crates = set()
    for entry in sorted(os.listdir(results_dir)):
        if not entry.endswith(".rpm") or entry.endswith(".src.rpm"):
            continue
        result = run_command(["rpm", "-qp", "--provides", os.path.join(results_dir, entry)])
        crates |= parse_bundled_crates(result.stdout)
    return crates


def _toml_string(value):
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def collect_lock_metadata(src_dir):
    """
    Read the source and checksum of every package in the Cargo.lock files
    below src_dir.

    The same crate usually appears in several lockfiles.  An entry that has a
    checksum wins over one that has none; otherwise the first one found (in
    sorted path order) is kept.  A lockfile that is not valid TOML is skipped
    with a warning, since the metadata is a best-effort addition.

    :param src_dir: Extracted source tree
    :type src_dir: str
    :returns: Dict mapping (name, version) to a dict of recovered fields
    :rtype: dict
    """
    metadata = {}
    for current, dirs, files in os.walk(src_dir):
        dirs.sort()
        if LOCKFILE not in files:
            continue
        path = os.path.join(current, LOCKFILE)
        try:
            with open(path, "rb") as handle:
                packages = tomllib.load(handle).get("package", [])
        except tomllib.TOMLDecodeError as error:
            logging.warning("Ignoring %s while recovering crate metadata: %s", path, error)
            continue
        for package in packages:
            name, version = package.get("name"), package.get("version")
            if not name or not version:
                continue
            fields = {key: package[key] for key in RECOVERED_FIELDS if key in package}
            known = metadata.get((name, version))
            if known is None or ("checksum" not in known and "checksum" in fields):
                metadata[(name, version)] = fields
    return metadata


def render_cargo_lock(crates, metadata=None):
    """
    Render a minimal Cargo.lock listing the given crates, sorted.

    :param crates: Iterable of (name, version) tuples
    :type crates: iterable
    :param metadata: Optional dict from collect_lock_metadata(); the source and
        checksum it holds for a crate are written after its version
    :type metadata: dict
    :returns: Cargo.lock file content
    :rtype: str
    """
    lines = [
        "# Generated from the bundled(crate(...)) provides of the built RPMs.",
        "version = 4",
        "",
    ]
    metadata = metadata or {}
    for name, version in sorted(crates):
        lines += ["[[package]]", f"name = {_toml_string(name)}", f"version = {_toml_string(version)}"]
        fields = metadata.get((name, version), {})
        lines += [f"{key} = {_toml_string(fields[key])}" for key in RECOVERED_FIELDS if key in fields]
        lines.append("")
    return "\n".join(lines)


def normalize_source_tree(src_dir, crates):
    """
    Replace every Cargo.lock below src_dir with a single one listing crates.

    :param src_dir: Extracted source tree
    :type src_dir: str
    :param crates: Iterable of (name, version) tuples
    :type crates: iterable
    :returns: Number of replaced Cargo.lock files
    :rtype: int
    """
    temp_path = os.path.join(src_dir, TEMP_LOCKFILE)
    with open(temp_path, "w", encoding="utf-8") as handle:
        handle.write(render_cargo_lock(crates, collect_lock_metadata(src_dir)))
    removed = 0
    for current, _, files in os.walk(src_dir):
        if LOCKFILE in files:
            os.remove(os.path.join(current, LOCKFILE))
            removed += 1
    os.replace(temp_path, os.path.join(src_dir, LOCKFILE))
    return removed


def normalize(results_dir, extracted_root):
    """
    Normalize the Cargo.lock files of every extracted SRPM tree.

    :param results_dir: Directory with the built RPMs
    :type results_dir: str
    :param extracted_root: Directory with one extracted subdirectory per RPM
    :type extracted_root: str
    :returns: Number of normalized source trees
    :rtype: int
    """
    crates = get_bundled_crates(results_dir)
    if not crates:
        logging.info("No bundled(crate(...)) provides in the built RPMs; "
                     "leaving the extracted sources unchanged")
        return 0
    normalized = 0
    for entry in sorted(os.listdir(extracted_root)):
        path = os.path.join(extracted_root, entry)
        if not entry.endswith(".src") or not os.path.isdir(path):
            continue
        removed = normalize_source_tree(path, crates)
        logging.info("%s: replaced %d %s files with one listing %d bundled crates",
                     path, removed, LOCKFILE, len(crates))
        normalized += 1
    return normalized


def get_params():
    """
    Parse command-line arguments.
    """
    parser = argparse.ArgumentParser(description=__doc__.strip().split("\n\n", maxsplit=1)[0])
    parser.add_argument("results_dir", help="Directory with the built RPMs (for one architecture)")
    parser.add_argument("extracted_root", help="Directory with the extracted RPMs, one subdirectory each")
    parser.add_argument("--debug", action="store_true", default=False, help="Enable debug logging")
    return parser.parse_args()


def main():
    """
    Entry point.
    """
    args = get_params()
    setup_logging(args.debug)
    normalize(args.results_dir, args.extracted_root)


if __name__ == "__main__":
    sys.exit(main())
