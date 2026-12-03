#!/usr/bin/env python3
"""Check relative Markdown file links and heading anchors across a repository."""
import os
import re
import sys
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", "target", "dist", ".astro", "vendor"}


def slugify(heading: str) -> str:
    h = re.sub(r"`([^`]+)`", r"\1", heading)
    h = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", h)
    h = re.sub(r"[*_~]", "", h)
    h = h.lower()
    h = re.sub(r"[^\w\s-]", "", h).strip()
    return re.sub(r"\s", "-", h)


def extract_anchors(text: str) -> set[str]:
    anchors: set[str] = set()
    counts: dict[str, int] = {}
    in_fence = False
    for line in text.splitlines():
        if re.match(r"^\s*```", line):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        for aid in re.findall(r'<a\s+[^>]*id=["\']([^"\']+)["\']', line):
            anchors.add(aid)
        m = re.match(r"^#{1,6}\s+(.+?)\s*#*\s*$", line)
        if not m:
            continue
        base = slugify(m.group(1))
        if not base:
            continue
        n = counts.get(base, 0)
        counts[base] = n + 1
        anchors.add(base if n == 0 else f"{base}-{n}")
    return anchors


def strip_code(text: str) -> str:
    text = re.sub(r"```[\s\S]*?```", "", text)
    text = re.sub(r"`[^`\n]*`", "", text)
    return text


def main() -> int:
    roots = [Path(arg).resolve() for arg in sys.argv[1:]] or [Path(".").resolve()]
    md_files: list[Path] = []
    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for fn in sorted(filenames):
                if fn.endswith(".md"):
                    md_files.append(Path(dirpath) / fn)

    anchor_cache: dict[Path, set[str]] = {}

    def anchors_for(p: Path) -> set[str]:
        rp = p.resolve()
        if rp not in anchor_cache:
            anchor_cache[rp] = extract_anchors(rp.read_text(encoding="utf-8", errors="replace"))
        return anchor_cache[rp]

    errors: list[str] = []
    checked = 0
    for md in md_files:
        text = md.read_text(encoding="utf-8", errors="replace")
        cleaned = strip_code(text)
        for m in re.finditer(r"\]\(([^)\s]+)\)", cleaned):
            href = m.group(1)
            if re.match(r"^(https?:|mailto:|tel:)", href):
                continue
            checked += 1
            if href.startswith("#"):
                anchor = href[1:]
                if anchor not in anchors_for(md):
                    errors.append(f"{md}: broken local anchor {href}")
                continue
            path_part, _, anchor = href.partition("#")
            if path_part.startswith("/"):
                continue
            target = (md.parent / path_part).resolve()
            if not target.exists():
                errors.append(f"{md}: broken relative link {href}")
                continue
            if anchor and target.is_file() and target.suffix == ".md":
                if anchor not in anchors_for(target):
                    errors.append(f"{md}: broken anchor {href} (heading #{anchor} missing in {target.name})")

    if errors:
        print(f"Found {len(errors)} broken Markdown link(s):", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1
    print(f"check-doc-links: verified {checked} relative links across {len(md_files)} Markdown files (0 broken).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
