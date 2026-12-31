"""Collect license and attribution texts for bundled dependencies."""
import json
import os
from pathlib import Path
import re
import subprocess

root = Path(__file__).resolve().parents[1]
web = root / "pilot/web"
notices = [(root / "NOTICE").read_text(), "\nSealMX – third-party notices\n\nOriginal SealMX code is Apache-2.0. The components below retain their own licenses.\n"]
def notice(name, folder):
    files = sorted(p for p in folder.iterdir() if p.name.lower() in {
        "license", "license.txt", "license.md", "notice", "notice.txt", "copying"
    })
    if not any(p.name.lower().startswith(("license", "copying")) for p in files):
        raise RuntimeError(f"No license found for {name}")
    notices.append("\n\n===== " + name + " =====\n")
    for p in files:
        notices.append(p.read_text())

def go(*args):
    return subprocess.check_output(["go", *args], cwd=root / "pilot", text=True).strip()

notices.append("\nGo standard library\n"+(root/"licenses/Go.txt").read_text())
modules = go("list", "-deps", "-f", "{{if .Module}}{{if .Module.Version}}{{.Module.Path}} {{.Module.Version}} {{.Module.Dir}}{{end}}{{end}}", ".")
for module in sorted(set(modules.splitlines())):
    if module:
        name, version, path = module.split(" ", 2)
        notice(name + " " + version, Path(path))
notice("MoonBit core", Path(os.environ.get("MOON_HOME",Path.home()/".moon"))/"lib/core")
# The build plan names every package that can reach the Wasm reader.
plan = subprocess.check_output(
    ["moon", "build", "pilot/reader", "--target", "wasm-gc", "--release", "--dry-run"], cwd=root, text=True)
mooncakes = sorted(set(re.findall(r"\.mooncakes/([\w-]+/[\w-]+)/", plan)))
if "moonbitstack/moonzip" not in mooncakes:
    raise RuntimeError("Unable to list the MoonBit packages in the reader")
for name in mooncakes:
    notice(name, root/".mooncakes"/name)
lock = json.loads((root/"package-lock.json").read_text())["packages"]
for path, meta in sorted(lock.items()):
    if path.startswith(("node_modules/@noble/", "node_modules/@scure/")) or path in {
        "node_modules/age-encryption","node_modules/postal-mime","node_modules/fzstd"
    }:
        notice(path.split("node_modules/")[-1]+" "+meta["version"],root/path)
notices.append("\nStatic musl runtime\n" + (root/"licenses/musl.txt").read_text())
rust_docs = Path(subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()) / "share/doc/rust"
notices.append("\nRust standard library and dependencies\n")
notices.append((rust_docs/"COPYRIGHT-library.html").read_text())
rust = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", "x86_64-unknown-linux-musl"],
    cwd=root / "pilot/verifier"))
for crate in rust["packages"]:
    if not crate["source"]:
        continue
    folder = Path(crate["manifest_path"]).parent
    notices.append(f"\n\n===== {crate['name']} {crate['version']} ({crate['license']}) =====\n")
    if crate["name"] == "aws-lc-sys":
        notices.append((folder/"aws-lc/LICENSE").read_text())
    for item in sorted(folder.iterdir()):
        if item.is_file() and item.name.lower().startswith(("license", "licence", "notice", "copying", "copyright")):
            notices.append(item.read_text())
(web/"notices.txt").write_text("".join(notices))
