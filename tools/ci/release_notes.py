"""Write release notes and SHA-256 checksums for packaged 08it release assets."""

from __future__ import annotations

import argparse
import hashlib
from html import escape
from pathlib import Path
import re
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[2]

HEADINGS = ("Features", "Fixes", "Refactoring", "Docs, CI, and other changes")
COMMIT_TYPES = {
    "feat": HEADINGS[0],
    "fix": HEADINGS[1],
    "refactor": HEADINGS[2],
}
CONVENTIONAL_SUBJECT = re.compile(r"^([a-z]+)(?:\(([^()]+)\))?!?: (.+)$")

DEFAULT_ASSETS = (("Pre-built SH-4 firmware blobs (X2J92044)", "sh4-blobs.zip"),)


def _git_executable() -> str:
    git_bin = shutil.which("git")
    if git_bin is None:
        raise RuntimeError("git executable not found")
    return git_bin


def git(root: Path, *arguments: str) -> str:
    return subprocess.check_output(  # noqa: S603
        [_git_executable(), *arguments],
        cwd=root,
        encoding="utf-8",
    ).strip()


def previous_build(root: Path, commit: str) -> str | None:
    # Exclude tags pointing at this commit so a rerun keeps the same history boundary.
    current_tags = git(
        root, "tag", "--list", "build-*", "--points-at", commit
    ).splitlines()
    exclusions = [f"--exclude={tag}" for tag in current_tags]
    result = subprocess.run(  # noqa: S603
        [
            _git_executable(),
            "describe",
            "--tags",
            "--first-parent",
            "--abbrev=0",
            "--match=build-*",
            *exclusions,
            commit,
        ],
        cwd=root,
        capture_output=True,
        encoding="utf-8",
        check=False,
    )
    if result.returncode != 0:
        return None
    return result.stdout.strip() or None


def markdown(text: str) -> str:
    return re.sub(r"([\\`*_\[\]~])", r"\\\1", escape(text, quote=False))


def write_release_notes(
    assets: Path,
    output: Path,
    *,
    revision: str = "HEAD",
    root: Path = ROOT,
    asset_specs: tuple[tuple[str, str], ...] = DEFAULT_ASSETS,
) -> None:
    commit = git(root, "rev-parse", "--verify", f"{revision}^{{commit}}")
    previous = previous_build(root, commit)

    artifact_rows: list[str] = []
    checksums: list[str] = []
    for label, filename in asset_specs:
        asset_path = assets / filename
        if not asset_path.is_file():
            raise FileNotFoundError(f"Expected release asset not found: {asset_path}")
        with asset_path.open("rb") as source:
            digest = hashlib.file_digest(source, "sha256").hexdigest()
        artifact_rows.append(f"| {label} | `{filename}` | `{digest}` |")
        checksums.append(f"{digest}  {filename}")

    lines = [f"Build from commit `{commit}`.", ""]
    if previous is not None:
        lines.extend([f"Changes since `{previous}`.", ""])
        history = [f"{previous}..{commit}"]
    else:
        lines.extend(["Up to 20 recent commits.", ""])
        history = ["--max-count=20", commit]

    groups: dict[str, list[str]] = {heading: [] for heading in HEADINGS}
    for entry in git(root, "log", "--format=%h%x09%s", *history).splitlines():
        short, _, subject = entry.partition("\t")
        heading = HEADINGS[-1]
        if match := CONVENTIONAL_SUBJECT.fullmatch(subject):
            kind, scope, subject = match.groups()
            heading = COMMIT_TYPES.get(kind, heading)
            subject = (
                f"**{markdown(scope)}** - {markdown(subject)}"
                if scope
                else markdown(subject)
            )
        else:
            subject = markdown(subject)
        groups[heading].append(f"- {subject} (`{short}`)")

    for heading, entries in groups.items():
        if entries:
            lines.extend([f"## {heading}", "", *entries, ""])

    lines.extend(
        [
            "## Artifacts",
            "",
            "| Artifact | File | SHA-256 |",
            "| --- | --- | --- |",
            *artifact_rows,
            "",
            "The checksums are also available in `SHA256SUMS.txt`.",
        ]
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    (assets / "SHA256SUMS.txt").write_text(
        "\n".join(checksums) + "\n",
        encoding="ascii",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", default="HEAD")
    parser.add_argument("--assets", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    write_release_notes(args.assets, args.output, revision=args.commit)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
