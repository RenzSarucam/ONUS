"""Select only the packaged passive-baseline add-ons during image construction."""
from pathlib import Path
import xml.etree.ElementTree as ET
from zipfile import ZipFile


def select(folder):
    required = {"automation", "callhome", "commonlib", "database", "network", "pscan", "pscanrules", "reports", "spider"}
    selected = {}
    packages = list(folder.glob("*.zap"))
    for path in packages:
        identity = path.name.split("-", 1)[0]
        if identity not in required:
            continue
        with ZipFile(path) as archive:
            version = ET.fromstring(archive.read("ZapAddOn.xml")).findtext("version")
        key = tuple(int(part) for part in version.split("."))
        if identity not in selected or key > selected[identity][0]:
            selected[identity] = (key, path)
    if set(selected) != required:
        raise ValueError("Pinned ZAP base lacks required passive-baseline add-ons")
    keep = {item[1] for item in selected.values()}
    for path in packages:
        if path not in keep:
            path.unlink()
    print("Selected packaged baseline add-ons:", ", ".join(sorted(p.name for p in keep)))


if __name__ == "__main__":
    select(Path("/zap/plugin"))
