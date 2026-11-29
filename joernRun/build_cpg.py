"""
Build a Code Property Graph with Joern.

Supports:
- Modern Joern (joernio): with --auto-install, downloads joern-cli.zip and runs c2cpg.
  Output: CPG file (e.g. cpg.bin.zip) in output dir. See https://docs.joern.io/installation/
- Classic Joern (fabsx00): JOERN_HOME with bin/joern.jar; creates .joernIndex for Neo4j.
"""

import argparse
import os
import subprocess
import sys


def build_cpg(
    code_directory: str,
    joern_jar: str | None = None,
    output_dir: str | None = None,
    java_heap_gb: int = 8,
    auto_install: bool = False,
    install_cache_dir: str | None = None,
) -> int:
    """
    Build CPG from C/C++ source (e.g. Zephyr).

    With modern Joern (auto_install): runs c2cpg.sh, writes cpg.bin.zip to output_dir.
    With classic Joern (joern_jar): runs java -jar joern.jar, creates .joernIndex.
    """
    code_directory = os.path.abspath(code_directory)
    if not os.path.isdir(code_directory):
        print(f"Code directory not found: {code_directory}", file=sys.stderr)
        return 1

    out_dir = output_dir or os.getcwd()
    os.makedirs(out_dir, exist_ok=True)

    jar = joern_jar or os.path.join(os.environ.get("JOERN_HOME", ""), "bin", "joern.jar")
    use_modern = False
    joern_cli_dir = None

    if not os.path.isfile(jar) and auto_install:
        import importlib.util
        _install_path = os.path.join(os.path.dirname(__file__), "install_joern.py")
        _spec = importlib.util.spec_from_file_location("install_joern", _install_path)
        _mod = importlib.util.module_from_spec(_spec)
        _spec.loader.exec_module(_mod)
        cache = install_cache_dir or os.path.join(os.path.dirname(__file__), "joern_install")
        joern_cli_dir = _mod.ensure_joern_installed(cache)
        if os.path.isdir(joern_cli_dir):
            use_modern = True

    if use_modern and joern_cli_dir:
        c2cpg = os.path.join(joern_cli_dir, "c2cpg.sh")
        if not os.path.isfile(c2cpg):
            c2cpg = os.path.join(joern_cli_dir, "c2cpg")
        if not os.path.isfile(c2cpg):
            print("c2cpg.sh not found in Joern CLI dir", file=sys.stderr)
            return 1
        cpg_output = os.path.join(out_dir, "cpg.bin.zip")
        cmd = [
            "bash",
            c2cpg,
            f"-J-Xmx{java_heap_gb}g",
            code_directory,
            "--output",
            cpg_output,
        ]
        print(f"Running: {' '.join(cmd)}")
        return subprocess.run(cmd, cwd=joern_cli_dir).returncode

    if not os.path.isfile(jar):
        print(f"joern.jar not found: {jar}", file=sys.stderr)
        print("Set JOERN_HOME, pass --joern, or use --auto-install (modern Joern)", file=sys.stderr)
        return 1

    cmd = [
        "java",
        f"-Xmx{java_heap_gb}g",
        "-jar",
        os.path.abspath(jar),
        code_directory,
    ]
    print(f"Running: {' '.join(cmd)}")
    print(f"Output DB: {os.path.join(out_dir, '.joernIndex')}")
    return subprocess.run(cmd, cwd=out_dir).returncode


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build Joern CPG from C/C++ source (e.g. Zephyr)."
    )
    parser.add_argument(
        "code_directory",
        nargs="?",
        default=os.environ.get("ZEPHYR_SRC", ""),
        help="Path to source tree (default: ZEPHYR_SRC)",
    )
    parser.add_argument(
        "--joern",
        default=os.environ.get("JOERN_HOME", ""),
        help="Classic Joern: dir with bin/joern.jar, or path to joern.jar",
    )
    parser.add_argument(
        "-o",
        "--output-dir",
        default=None,
        help="Output directory for CPG (default: current dir)",
    )
    parser.add_argument(
        "--heap",
        type=int,
        default=8,
        help="Java heap size in GB (default: 8)",
    )
    parser.add_argument(
        "--auto-install",
        action="store_true",
        default=True,
        help="If no classic Joern, install modern Joern (joern-cli) and use c2cpg (default: on)",
    )
    parser.add_argument(
        "--no-auto-install",
        action="store_true",
        help="Do not auto-install; fail if Joern is missing",
    )
    parser.add_argument(
        "--install-cache-dir",
        default=None,
        help="Directory for auto-installed Joern (default: joern/joern_install)",
    )
    args = parser.parse_args()
    if not args.code_directory:
        parser.error("code_directory required (or set ZEPHYR_SRC)")
    joern_jar = None
    if args.joern:
        p = args.joern.rstrip("/")
        if p.endswith(".jar"):
            joern_jar = p
        else:
            joern_jar = os.path.join(p, "bin", "joern.jar")
    return build_cpg(
        code_directory=args.code_directory,
        joern_jar=joern_jar,
        output_dir=args.output_dir,
        java_heap_gb=args.heap,
        auto_install=args.auto_install and not args.no_auto_install,
        install_cache_dir=args.install_cache_dir,
    )


if __name__ == "__main__":
    sys.exit(main())
