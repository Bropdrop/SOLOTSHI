"""Read ordinary source/documentation members of a pinned RAR via RARLAB unrar."""
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess

MAX_MEMBER = 8 * 1024 * 1024
MAX_TOTAL = 48 * 1024 * 1024
SUPPORT = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".inl",
           ".vc", ".txt", ".md", ".sdf", ".html", ".fbp", ".rc", ".mak", ".dsp",
           ".dsw", ".sln", ".vcproj", ".asm", ".inc"}
NAME = re.compile(r"[A-Za-z0-9_./ ()+,-]+")


def iter_members(path, *, all_members=False):
    """Yield path and bytes without restoring archived paths or executable bits."""
    exe = os.environ.get("SOLOTSHI_UNRAR") or shutil.which("unrar") or shutil.which("unrar-nonfree")
    if not exe:
        raise RuntimeError("RAR 0.1.3 needs RARLAB unrar; set SOLOTSHI_UNRAR to its path")
    archive = str(Path(path).resolve())
    env = dict(os.environ, LC_ALL="C")
    listing = subprocess.run([exe, "lt", "-cfg-", "-c-", "-p-", "--", archive],
                             env=env, stdout=subprocess.PIPE, check=True, timeout=60)
    total = 0
    seen = set()
    for block in listing.stdout.decode("ascii").split("\n\n"):
        fields = {}
        for line in block.splitlines():
            key, sep, value = line.strip().partition(": ")
            if sep:
                fields[key] = value
        if fields.get("Type") != "File":
            continue
        # This module handles the examined historical archive format only.
        name = fields["Name"].replace("\\", "/")
        parts = name.split("/")
        if (not NAME.fullmatch(name) or any(part in {"", ".", ".."} for part in parts)
                or name in seen or name.startswith("-")):
            raise ValueError("Unsupported or duplicate RAR member name")
        seen.add(name)
        item = PurePosixPath(name)
        if not all_members and item.suffix.lower() not in SUPPORT and item.name.lower() != "makefile":
            continue
        size = int(fields["Size"])
        total += size
        if size < 0 or size > MAX_MEMBER or total > MAX_TOTAL:
            raise ValueError("RAR source size limit exceeded")
        output = subprocess.run([exe, "p", "-cfg-", "-inul", "-p-", "--", archive, name],
                                env=env, stdout=subprocess.PIPE, check=True, timeout=60).stdout
        if len(output) != size:
            raise ValueError("RAR member length mismatch")
        yield name, output
