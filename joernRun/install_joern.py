"""
Install modern Joern (joernio) from pre-built joern-cli.zip.

Uses: https://github.com/joernio/joern/releases (no Ant, no mlsec.org).
Works on Mac M1 (JVM-based). See https://docs.joern.io/installation/
"""

import os
import shutil
import stat
import sys
import urllib.request
import zipfile

JOERN_CLI_ZIP_URL = "https://github.com/joernio/joern/releases/latest/download/joern-cli.zip"


def _make_executable(root_dir: str) -> None:
    for dirpath, _dirnames, filenames in os.walk(root_dir):
        for name in filenames:
            path = os.path.join(dirpath, name)
            need_x = (
                name.endswith(".sh")
                or os.path.basename(dirpath) == "bin"
                or os.path.basename(dirpath) == "joern-cli"
            )
            if need_x:
                try:
                    st = os.stat(path)
                    os.chmod(path, st.st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
                except OSError:
                    pass


def _download(url: str, dest_path: str) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": "joern-install/1.0"})
    with urllib.request.urlopen(req, timeout=300) as resp:
        with open(dest_path, "wb") as f:
            shutil.copyfileobj(resp, f)


def ensure_joern_installed(cache_dir: str, force_rebuild: bool = False) -> str:
    """
    Ensure Joern CLI is installed under cache_dir. Downloads joern-cli.zip and unzips.
    Returns path to the joern-cli directory (contains joern, c2cpg.sh, etc.).
    """
    cache_dir = os.path.abspath(cache_dir)
    os.makedirs(cache_dir, exist_ok=True)
    joern_cli_dir = os.path.join(cache_dir, "joern-cli")
    c2cpg = os.path.join(joern_cli_dir, "c2cpg.sh")
    if os.path.isfile(c2cpg) and not force_rebuild:
        _make_executable(cache_dir)
        return joern_cli_dir

    zip_path = os.path.join(cache_dir, "joern-cli.zip")
    if not os.path.isfile(zip_path) or force_rebuild:
        print("Downloading Joern CLI (joernio)...")
        _download(JOERN_CLI_ZIP_URL, zip_path)

    print("Extracting Joern CLI...")
    with zipfile.ZipFile(zip_path, "r") as zf:
        zf.extractall(cache_dir)

    _make_executable(cache_dir)

    if not os.path.isfile(c2cpg):
        alt_c2cpg = os.path.join(cache_dir, "c2cpg.sh")
        if os.path.isfile(alt_c2cpg):
            return cache_dir
        raise RuntimeError("c2cpg.sh not found after unzip; joern-cli layout may have changed")

    print(f"Joern installed at {joern_cli_dir}")
    return joern_cli_dir


def main() -> int:
    import argparse
    parser = argparse.ArgumentParser(
        description="Download and install Joern CLI (joernio) into cache dir."
    )
    parser.add_argument(
        "--cache-dir",
        default=os.path.join(os.path.dirname(__file__), "joern_install"),
        help="Directory to install Joern into",
    )
    parser.add_argument("--force", action="store_true", help="Re-download even if present")
    args = parser.parse_args()
    try:
        path = ensure_joern_installed(args.cache_dir, force_rebuild=args.force)
        print(path)
        return 0
    except Exception as e:
        print(str(e), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
