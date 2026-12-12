"""Build the public source offer from an explicit list, never a working-directory snapshot."""
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile

root = Path(__file__).resolve().parents[1]
web = root / "pilot/web"
notices = ["SealMX – third-party notices\n\nOriginal SealMX code is AGPL-3.0-only. The components below retain their own licenses.\n"]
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

# Include only reviewed, redistributable files. Keep this manifest in sync with new source files.
files = (root/"pilot/source-files.txt").read_text().splitlines()
with tarfile.open(web/"source.tar.gz","w:gz",format=tarfile.USTAR_FORMAT) as tar:
    for name in sorted(files):
        p = root/name
        if not p.is_file() or p.resolve()!=p or not p.is_relative_to(root) or ".." in p.parts:
            raise ValueError(f"Invalid source entry {name}")
        data=p.read_bytes()
        info=tarfile.TarInfo("SealMX/"+name)
        info.size=len(data)
        info.mode=0o755 if p.stat().st_mode & 0o111 else 0o644
        tar.addfile(info,io.BytesIO(data))
