"""Install exactly one reviewed wheel into a temporary verification venv."""
import argparse
import platform
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("transport", choices=("ha", "mqtt", "introspection"))
    mode = parser.parse_args().transport
    if (sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 14)
            or sys.platform != "linux" or platform.machine() != "x86_64"):
        raise SystemExit("fixture requires CPython 3.14 Linux amd64")
    root = Path(__file__).resolve().parents[1]
    if mode == "introspection":
        subprocess.run([sys.executable, "-m", "tools.introspection_tls_fixture"],
                       check=True, timeout=30, cwd=root)
        return
    with TemporaryDirectory(prefix="relay-transport-") as directory:
        venv = Path(directory) / "venv"
        subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True, timeout=30)
        python = str(venv / "bin" / "python")
        subprocess.run([
            python, "-m", "pip", "--isolated", "install", "--no-index",
            "--no-deps", "--only-binary=:all:", "--require-hashes", "--no-cache-dir",
            "--find-links", "/wheelhouse", "-r",
            str(root / f"requirements-{mode}-linux-amd64.txt"),
        ], check=True, timeout=30)
        subprocess.run([python, "-m", "tools.optional_transport_fixture", mode],
                       check=True, timeout=20, cwd=root)


if __name__ == "__main__":
    main()
