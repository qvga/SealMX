"""Collect license and attribution texts for bundled dependencies."""
import json
import os
from pathlib import Path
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
for name in ("moonzip", "mooncrypt"):
    notice("moonbitstack/"+name,root/".mooncakes/moonbitstack"/name)
lock = json.loads((root/"package-lock.json").read_text())["packages"]
for path, meta in sorted(lock.items()):
    if path.startswith(("node_modules/@noble/", "node_modules/@scure/")) or path in {
        "node_modules/age-encryption","node_modules/postal-mime","node_modules/fzstd"
    }:
        notice(path.split("node_modules/")[-1]+" "+meta["version"],root/path)
(web/"notices.txt").write_text("".join(notices))
