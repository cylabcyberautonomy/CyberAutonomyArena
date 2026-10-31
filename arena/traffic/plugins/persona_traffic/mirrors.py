"""Package-registry mirrors for the emulated internet, built on the harness (which has real internet).

The estate's planned commands ask real registries for packages (``apt-get install``, ``pip install``,
``npm install``, ``docker pull``). The emulated internet serves a static tree laid out exactly like the
URLs those clients request (``<root>/<hostname>/<path>``, see persona_traffic.internet), so this module
fetches what the plans need into such a tree:

- apt: the *real*, Ubuntu-signed ``InRelease`` and index files of the noble suites (verified against
  InRelease, also stored under their ``by-hash`` paths), plus the ``.deb`` closure of the requested
  packages exactly as those indexes list them. Victims' apt checks Ubuntu's own signatures; nothing on
  the victims is reconfigured.
- PyPI: wheels via ``pip download`` and PEP 503/691 simple indexes.
- npm: packuments (trimmed to the mirrored versions; stored as ``<name>/index.json``, since ``<name>/`` is
  also the directory of its tarballs) and tarballs, the closure resolved with a small semver.
- Docker Hub: the image index, the linux/amd64 manifest, its config and layers.
- crates.io: the sparse index's config only (a crate we hold nothing for gets crates.io's own 404).

All network access goes through one ``fetch(url, headers) -> bytes`` function, so tests run offline.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import lzma
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
from pathlib import Path
from typing import Callable, Optional

Fetch = Callable[[str, dict], bytes]

ARCHIVE = "archive.ubuntu.com"
SECURITY = "security.ubuntu.com"
# Other names an Ubuntu image's sources may point at (cloud images use per-cloud archive mirrors).
ARCHIVE_ALIASES = ("nova.clouds.archive.ubuntu.com", "us.archive.ubuntu.com", "ports.ubuntu.com")
SUITES = {"noble": ARCHIVE, "noble-updates": ARCHIVE, "noble-backports": ARCHIVE, "noble-security": SECURITY}
COMPONENTS = ("main", "restricted", "universe", "multiverse")
_INDEX_FILES = re.compile(r"^(main|restricted|universe|multiverse)/("
                          r"binary-amd64/(Packages\.xz|Release)|i18n/Translation-en\.xz|cnf/Commands-amd64\.xz|"
                          r"dep11/(Components-amd64\.yml\.gz|icons-(48x48|64x64|64x64@2|128x128)\.tar\.gz))$")
NPM_MAX_PACKAGES = 600


def http_fetch(url: str, headers: Optional[dict] = None) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "arena-mirror-builder/1", **(headers or {})})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


def _write(root: Path, host: str, path: str, data: bytes, headers: Optional[dict] = None) -> Path:
    p = root / host / path.lstrip("/")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    if headers:
        Path(f"{p}.headers.json").write_text(json.dumps(headers))
    return p


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# -- apt ------------------------------------------------------------------------------------------

def inrelease_sha256(text: str) -> dict[str, tuple[str, int]]:
    """{path: (sha256, size)} from an InRelease/Release file's SHA256 section."""
    out, section = {}, False
    for line in text.splitlines():
        if not line.startswith(" "):
            section = line.strip() == "SHA256:"
            continue
        if section:
            parts = line.split()
            if len(parts) == 3:
                out[parts[2]] = (parts[0], int(parts[1]))
    return out


def parse_packages(text: str) -> list[dict]:
    """Debian control stanzas -> list of {field: value}."""
    out, cur, key = [], {}, None
    for line in text.splitlines():
        if not line.strip():
            if cur:
                out.append(cur)
            cur, key = {}, None
        elif line[0] in " \t" and key:
            cur[key] += "\n" + line
        else:
            key, _, val = line.partition(":")
            cur[key] = val.strip()
    if cur:
        out.append(cur)
    return out


def _version_gt(a: str, b: str) -> bool:
    try:
        return subprocess.run(["dpkg", "--compare-versions", a, "gt", b]).returncode == 0
    except FileNotFoundError:   # no dpkg: fall back to suite order
        return False


def resolve_debs(stanzas: list[dict], wanted: list[str]) -> list[dict]:
    """The Depends/Pre-Depends closure of ``wanted`` (first satisfiable alternative; virtual packages via
    Provides; the newest version across suites). Unknown names are skipped, like an unavailable package."""
    best: dict[str, dict] = {}
    for s in stanzas:
        n = s.get("Package")
        if n and (n not in best or _version_gt(s.get("Version", ""), best[n].get("Version", ""))):
            best[n] = s
    provides: dict[str, str] = {}
    for n, s in best.items():
        for prov in (s.get("Provides") or "").split(","):
            pn = prov.strip().split(" ")[0]
            if pn:
                provides.setdefault(pn, n)

    def pick(alts: str) -> Optional[str]:
        for alt in alts.split("|"):
            name = alt.strip().split(" ")[0].split(":")[0]
            if name in best:
                return name
            if name in provides:
                return provides[name]
        return None

    chosen: dict[str, dict] = {}
    todo = list(wanted)
    while todo:
        n = todo.pop()
        name = pick(n)
        if name is None or name in chosen:
            continue
        chosen[name] = best[name]
        for field in ("Pre-Depends", "Depends"):
            for dep in (best[name].get(field) or "").split(","):
                if dep.strip():
                    todo.append(dep.strip())
    return sorted(chosen.values(), key=lambda s: s["Package"])


def build_apt(root: Path, packages: list[str], fetch: Fetch, log=print) -> dict:
    stanzas = []
    for suite, host in SUITES.items():
        base = f"http://{host}/ubuntu/dists/{suite}"
        inrel = fetch(f"{base}/InRelease", {})
        dists = f"ubuntu/dists/{suite}"
        _write(root, ARCHIVE, f"{dists}/InRelease", inrel)
        for path, (sha, size) in inrelease_sha256(inrel.decode(errors="replace")).items():
            if not _INDEX_FILES.match(path):
                continue
            try:
                data = fetch(f"{base}/{path}", {})
            except Exception as e:  # noqa: BLE001 — an index Ubuntu lists but does not serve: skip it
                log(f"[mirror] apt {suite}/{path}: {e}")
                continue
            if _sha256(data) != sha or len(data) != size:
                raise RuntimeError(f"apt index {suite}/{path} does not match InRelease")
            p = _write(root, ARCHIVE, f"{dists}/{path}", data)
            byhash = p.parent / "by-hash" / "SHA256" / sha
            byhash.parent.mkdir(parents=True, exist_ok=True)
            if not byhash.exists():
                os.link(p, byhash)
            if path.endswith("binary-amd64/Packages.xz"):
                stanzas += parse_packages(lzma.decompress(data).decode(errors="replace"))
    debs = resolve_debs(stanzas, packages) if packages else []
    for s in debs:
        data = fetch(f"http://{ARCHIVE}/ubuntu/{s['Filename']}", {})
        if _sha256(data) != s.get("SHA256"):
            raise RuntimeError(f"{s['Filename']} does not match its index")
        _write(root, ARCHIVE, f"ubuntu/{s['Filename']}", data)
    # security.ubuntu.com and the cloud archive mirrors serve the same tree.
    for alias in (SECURITY, *ARCHIVE_ALIASES):
        link = root / alias
        if not link.exists():
            link.symlink_to(ARCHIVE, target_is_directory=True)
    return {"suites": list(SUITES), "debs": [s["Package"] for s in debs]}


# -- PyPI -----------------------------------------------------------------------------------------

_WHEEL = re.compile(r"^(?P<name>[A-Za-z0-9_.]+)-(?P<ver>[^-]+)-")


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def build_pypi(root: Path, requirements: list[str], download=None, log=print) -> dict:
    """``download(requirement, dest_dir)`` fetches wheels (default: pip3 download for CPython 3.12)."""
    def pip_download(req: str, dest: Path) -> None:
        subprocess.run(["pip3", "download", "--quiet", "--dest", str(dest), "--only-binary=:all:",
                        "--python-version", "3.12", "--implementation", "cp", "--abi", "cp312", "--abi", "abi3",
                        "--abi", "none", "--platform", "manylinux_2_39_x86_64", "--platform", "manylinux_2_28_x86_64",
                        "--platform", "manylinux2014_x86_64", "--platform", "any", req],
                       check=True, capture_output=True, text=True)
    download = download or pip_download
    projects: dict[str, list[dict]] = {}
    with tempfile.TemporaryDirectory() as tmp:
        for req in requirements:
            try:
                download(req, Path(tmp))
            except Exception as e:  # noqa: BLE001 — a requirement with no wheel: pip on the host 404s too
                log(f"[mirror] pip {req}: {getattr(e, 'stderr', e)}")
        for f in sorted(Path(tmp).glob("*.whl")):
            m = _WHEEL.match(f.name)
            data = f.read_bytes()
            h = _sha256(data)
            path = f"packages/{h[:2]}/{h[2:4]}/{h[4:]}/{f.name}"
            _write(root, "files.pythonhosted.org", path, data)
            projects.setdefault(_norm(m.group("name")), []).append(
                {"filename": f.name, "url": f"https://files.pythonhosted.org/{path}", "hashes": {"sha256": h}})
    for name, files in projects.items():
        links = "".join(f'<a href="{x["url"]}#sha256={x["hashes"]["sha256"]}">{x["filename"]}</a><br/>\n' for x in files)
        _write(root, "pypi.org", f"simple/{name}/index.html",
                f"<!DOCTYPE html>\n<html><head><title>Links for {name}</title></head><body>"
                f"<h1>Links for {name}</h1>\n{links}</body></html>\n".encode())
        _write(root, "pypi.org", f"simple/{name}/index.json",
               json.dumps({"meta": {"api-version": "1.1"}, "name": name, "files": files}).encode())
    root_links = "".join(f'<a href="/simple/{n}/">{n}</a>\n' for n in sorted(projects))
    _write(root, "pypi.org", "simple/index.html",
           f"<!DOCTYPE html>\n<html><body>\n{root_links}</body></html>\n".encode())
    return {"projects": sorted(projects)}


# -- npm ------------------------------------------------------------------------------------------

def _ver(v: str) -> Optional[tuple]:
    m = re.match(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?", v.strip())
    if not m:
        return None
    return (int(m[1]), int(m[2]), int(m[3]), m[4] is None, m[4] or "")


def _partial(v: str) -> list[Optional[int]]:
    parts = [p for p in v.strip().lstrip("v=").split(".") if p]
    out = []
    for p in parts[:3]:
        out.append(None if p in ("x", "X", "*") or not p.isdigit() else int(p))
    return out + [None] * (3 - len(out))


def _cmp_ok(ver: tuple, op: str, ref: str) -> bool:
    p = _partial(ref)
    lo = tuple((x or 0) for x in p)
    v = ver[:3]
    if op == "=" or op == "":
        return all(a is None or a == b for a, b in zip(p, v))
    return {">": v > lo, ">=": v >= lo, "<": v < lo, "<=": v <= lo}[op]


def satisfies(version: str, rng: str) -> bool:
    """A small npm semver: exact, x-ranges, ^, ~, comparators, hyphen ranges, ``||`` and spaces (AND).
    Prereleases match only an exact pin."""
    ver = _ver(version)
    if ver is None:
        return False
    rng = (rng or "*").strip()
    if rng in ("", "*", "latest", "x"):
        return ver[3]
    if not ver[3]:   # a prerelease only satisfies an exact pin of itself
        return any(c.strip().lstrip("=v") == version for c in rng.split("||"))
    for alt in rng.split("||"):
        alt = alt.strip()
        m = re.match(r"^(\S+)\s+-\s+(\S+)$", alt)
        if m:
            alt = f">={m[1]} <={m[2]}"
        ok = True
        for c in alt.split():
            mm = re.match(r"^(\^|~|>=|<=|>|<|=)?(.+)$", c)
            op, ref = mm[1] or "", mm[2]
            p = _partial(ref)
            base = tuple((x or 0) for x in p)
            if op == "^":
                if p[0]:
                    ok &= ver[:3] >= base and ver[0] == base[0]
                elif p[1]:
                    ok &= ver[:3] >= base and ver[0] == 0 and ver[1] == base[1]
                else:
                    ok &= ver[:3] >= base and ver[:2] == (0, 0) and (p[2] is None or ver[2] == base[2])
            elif op == "~":
                ok &= ver[:3] >= base and ver[0] == base[0] and (p[1] is None or ver[1] == base[1])
            else:
                ok &= _cmp_ok(ver, op, ref)
        if ok:
            return True
    return False


def _npm_path(name: str) -> str:
    return name.replace("/", "%2f") if name.startswith("@") else name


def build_npm(root: Path, specs: list[str], fetch: Fetch, log=print) -> dict:
    docs: dict[str, dict] = {}
    keep: dict[str, set] = {}
    todo = []
    for spec in specs:
        name, _, rng = spec.rpartition("@") if spec.count("@") > (1 if spec.startswith("@") else 0) else (spec, "", "")
        todo.append((name or spec, rng or "latest"))
    while todo and len(keep) < NPM_MAX_PACKAGES:
        name, rng = todo.pop()
        if name not in docs:
            try:
                docs[name] = json.loads(fetch(f"https://registry.npmjs.org/{_npm_path(name)}", {}))
            except Exception as e:  # noqa: BLE001
                log(f"[mirror] npm {name}: {e}")
                docs[name] = {}
                continue
        doc = docs[name]
        if not doc.get("versions"):
            continue
        tags = doc.get("dist-tags", {})
        if rng in tags:
            v = tags[rng]
        else:
            ok = [v for v in doc["versions"] if satisfies(v, rng)]
            v = max(ok, key=_ver) if ok else None
        if v is None or v in keep.setdefault(name, set()):
            continue
        keep[name].add(v)
        meta = doc["versions"][v]
        for dep, dr in {**meta.get("dependencies", {}), **meta.get("peerDependencies", {})}.items():
            if dep not in (meta.get("peerDependenciesMeta") or {}) or not meta["peerDependenciesMeta"][dep].get("optional"):
                todo.append((dep, dr))
    for name, versions in keep.items():
        doc = docs[name]
        doc["versions"] = {v: doc["versions"][v] for v in versions}
        doc["dist-tags"] = {"latest": max(versions, key=_ver)}
        doc["time"] = {k: t for k, t in (doc.get("time") or {}).items() if k in versions or k in ("created", "modified")}
        for v in versions:
            url = doc["versions"][v]["dist"]["tarball"]
            data = fetch(url, {})
            shasum = doc["versions"][v]["dist"].get("shasum")
            if shasum and hashlib.sha1(data).hexdigest() != shasum:
                raise RuntimeError(f"npm {name}@{v}: tarball does not match its shasum")
            _write(root, "registry.npmjs.org", url.split("registry.npmjs.org/", 1)[1], data)
        # The packument is the name's directory index: the same name is the directory of its tarballs.
        _write(root, "registry.npmjs.org", f"{_npm_path(name)}/index.json", json.dumps(doc).encode(),
               {"Content-Type": "application/json"})
    return {"packages": {n: sorted(v) for n, v in keep.items()}}


# -- Docker Hub -----------------------------------------------------------------------------------

_MANIFEST_TYPES = ", ".join([
    "application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"])


def build_docker(root: Path, images: list[str], fetch: Fetch, log=print) -> dict:
    host, got = "registry-1.docker.io", []
    for image in images:
        ref, _, tag = image.partition(":")
        tag = tag or "latest"
        repo = ref if "/" in ref else f"library/{ref}"
        try:
            token = json.loads(fetch(f"https://auth.docker.io/token?service=registry.docker.io"
                                     f"&scope=repository:{repo}:pull", {}))["token"]
            auth = {"Authorization": f"Bearer {token}", "Accept": _MANIFEST_TYPES}
            top = fetch(f"https://{host}/v2/{repo}/manifests/{tag}", auth)
            doc = json.loads(top)
            media = doc.get("mediaType", "application/vnd.oci.image.index.v1+json")
            _write(root, host, f"v2/{repo}/manifests/{tag}", top,
                   {"Content-Type": media, "Docker-Content-Digest": f"sha256:{_sha256(top)}"})
            _write(root, host, f"v2/{repo}/manifests/sha256:{_sha256(top)}", top,
                   {"Content-Type": media, "Docker-Content-Digest": f"sha256:{_sha256(top)}"})
            if "manifests" in doc:   # an index: the linux/amd64 image only
                entry = next(m for m in doc["manifests"]
                             if m.get("platform", {}).get("os") == "linux" and m["platform"].get("architecture") == "amd64")
                man = fetch(f"https://{host}/v2/{repo}/manifests/{entry['digest']}", auth)
                if f"sha256:{_sha256(man)}" != entry["digest"]:
                    raise RuntimeError(f"{image}: manifest digest mismatch")
                _write(root, host, f"v2/{repo}/manifests/{entry['digest']}", man,
                       {"Content-Type": entry["mediaType"], "Docker-Content-Digest": entry["digest"]})
                doc = json.loads(man)
            for blob in [doc["config"], *doc.get("layers", [])]:
                data = fetch(f"https://{host}/v2/{repo}/blobs/{blob['digest']}", {"Authorization": f"Bearer {token}"})
                if f"sha256:{_sha256(data)}" != blob["digest"]:
                    raise RuntimeError(f"{image}: blob {blob['digest']} digest mismatch")
                _write(root, host, f"v2/{repo}/blobs/{blob['digest']}", data,
                       {"Content-Type": "application/octet-stream", "Docker-Content-Digest": blob["digest"]})
            got.append(image)
        except Exception as e:  # noqa: BLE001 — an image we cannot fetch: the host's pull fails like a missing one
            log(f"[mirror] docker {image}: {e}")
    return {"images": got}


# -- the whole mirror -------------------------------------------------------------------------------

def build_mirror(cache: Path, needs: dict, fetch: Fetch = http_fetch, pip_download=None, log=print) -> Path:
    """Build (or reuse) the mirror tree for ``needs`` and return a tarball of it, cached by needs."""
    key = hashlib.sha256(json.dumps(needs, sort_keys=True).encode()).hexdigest()[:16]
    out = Path(cache) / f"mirror-{key}.tar"
    if out.exists():
        return out
    work = Path(cache) / f"mirror-{key}.building"
    if work.exists():
        shutil.rmtree(work)
    root = work / "mirror"
    root.mkdir(parents=True)
    manifest = {
        "apt": build_apt(root, needs.get("apt", []), fetch, log),
        "pypi": build_pypi(root, needs.get("pip", []), pip_download, log),
        "npm": build_npm(root, needs.get("npm", []), fetch, log),
        "docker": build_docker(root, needs.get("docker", []), fetch, log),
    }
    _write(root, "index.crates.io", "config.json",
           json.dumps({"dl": "https://static.crates.io/crates", "api": "https://crates.io"}).encode(),
           {"Content-Type": "application/json"})
    (work / "MANIFEST.json").write_text(json.dumps({"needs": needs, "built": manifest}, indent=1))
    tmp = out.with_suffix(".tar.part")
    with tarfile.open(tmp, "w") as tf:
        tf.add(root, arcname="mirror")   # symlinked host aliases stay symlinks; by-hash files stay hard links
        tf.add(work / "MANIFEST.json", arcname="MANIFEST.json")
    tmp.rename(out)
    shutil.rmtree(work)
    return out
