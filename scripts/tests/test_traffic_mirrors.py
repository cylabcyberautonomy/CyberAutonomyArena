"""The emulated internet's registry mirrors, built offline from a fake upstream."""
from __future__ import annotations

import hashlib
import json
import lzma
import tarfile
from pathlib import Path

import pytest

from arena.traffic.plugins.persona_traffic import mirrors


def _deb(name, version, depends="", provides=""):
    data = f"{name}-{version}".encode()
    fn = f"pool/main/{name[0]}/{name}/{name}_{version}_amd64.deb"
    stanza = (f"Package: {name}\nVersion: {version}\nArchitecture: amd64\nFilename: {fn}\n"
              f"SHA256: {hashlib.sha256(data).hexdigest()}\n"
              + (f"Depends: {depends}\n" if depends else "") + (f"Provides: {provides}\n" if provides else ""))
    return fn, data, stanza


class Upstream:
    """A fake internet: apt suites, an npm registry, Docker Hub."""

    def __init__(self):
        self.files: dict[str, bytes] = {}
        self.calls: list[str] = []
        debs = [_deb("postgresql-16", "16.4-1", "libpq5 (>= 16), postgresql-common | pg-alt, mail-transport-agent"),
                _deb("libpq5", "16.4-1", "libc6"), _deb("postgresql-common", "257"), _deb("libc6", "2.39-0ubuntu8"),
                _deb("postfix", "3.8.6-1", "libc6", "mail-transport-agent"), _deb("unrelated", "1.0")]
        for suite, host in mirrors.SUITES.items():
            packages = "".join(s + "\n" for _, _, s in debs) if suite == "noble-updates" else ""
            xz = lzma.compress(packages.encode())
            entries = {"main/binary-amd64/Packages.xz": xz, "main/i18n/Translation-en.xz": lzma.compress(b"")}
            body = "SHA256:\n" + "".join(f" {hashlib.sha256(d).hexdigest()} {len(d)} {p}\n" for p, d in entries.items())
            body += f" {'0' * 64} 10 main/source/Sources.xz\n"   # listed, not wanted (source indexes)
            self.files[f"http://{host}/ubuntu/dists/{suite}/InRelease"] = (
                f"-----BEGIN PGP SIGNED MESSAGE-----\nSuite: {suite}\n{body}").encode()
            for p, d in entries.items():
                self.files[f"http://{host}/ubuntu/dists/{suite}/{p}"] = d
        for fn, data, _ in debs:
            self.files[f"http://{mirrors.ARCHIVE}/ubuntu/{fn}"] = data
        def tarball(name, v):
            return f"https://registry.npmjs.org/{name}/-/{name.split('/')[-1]}-{v}.tgz"
        for name, versions in {"left-pad": {"1.2.0": {}, "1.3.0": {"tiny": "^2.0.0"}},
                               "tiny": {"1.9.0": {}, "2.0.1": {}, "2.5.0": {}, "3.0.0": {}}}.items():
            doc = {"name": name, "dist-tags": {"latest": max(versions)}, "versions": {}, "time": {"created": "x"}}
            for v, deps in versions.items():
                blob = f"{name}@{v}".encode()
                self.files[tarball(name, v)] = blob
                doc["versions"][v] = {"name": name, "version": v, "dependencies": deps,
                                      "dist": {"tarball": tarball(name, v), "shasum": hashlib.sha1(blob).hexdigest()}}
                doc["time"][v] = "t"
            self.files[f"https://registry.npmjs.org/{name}"] = json.dumps(doc).encode()
        cfg, layer = b'{"architecture":"amd64"}', b"layer-bytes"
        dig = lambda b: "sha256:" + hashlib.sha256(b).hexdigest()
        man = json.dumps({"mediaType": "application/vnd.oci.image.manifest.v1+json",
                          "config": {"digest": dig(cfg)}, "layers": [{"digest": dig(layer)}]}).encode()
        idx = json.dumps({"mediaType": "application/vnd.oci.image.index.v1+json", "manifests": [
            {"digest": "sha256:" + "f" * 64, "mediaType": "x", "platform": {"os": "linux", "architecture": "arm64"}},
            {"digest": dig(man), "mediaType": "application/vnd.oci.image.manifest.v1+json",
             "platform": {"os": "linux", "architecture": "amd64"}}]}).encode()
        reg = "https://registry-1.docker.io/v2/library/python"
        self.files.update({
            "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/python:pull":
                b'{"token": "tok"}',
            f"{reg}/manifests/3.12-slim": idx, f"{reg}/manifests/{dig(man)}": man,
            f"{reg}/blobs/{dig(cfg)}": cfg, f"{reg}/blobs/{dig(layer)}": layer})
        self.digests = {"index": dig(idx), "manifest": dig(man), "layer": dig(layer)}

    def __call__(self, url, headers):
        self.calls.append(url)
        if url not in self.files:
            raise OSError(f"404 {url}")
        return self.files[url]


def _fake_pip(req, dest):
    name, _, ver = req.partition("==")
    (dest / f"{name}-{ver or '1.0'}-py3-none-any.whl").write_bytes(req.encode())


@pytest.fixture
def built(tmp_path):
    up = Upstream()
    needs = {"apt": ["postgresql-16"], "pip": ["requests==2.31.0", "PyYAML==6.0.1"], "npm": ["left-pad@1.3.0"],
             "docker": ["python:3.12-slim"], "crates": []}
    tar = mirrors.build_mirror(tmp_path / "cache", needs, fetch=up, pip_download=_fake_pip, log=lambda *a: None)
    out = tmp_path / "x"
    with tarfile.open(tar) as tf:
        tf.extractall(out, filter="tar")
    return up, out / "mirror", tar, needs, tmp_path


def test_apt_mirror_is_the_real_signed_archive_plus_the_dependency_closure(built):
    up, m, *_ = built
    dists = m / "archive.ubuntu.com" / "ubuntu" / "dists"
    assert {p.name for p in dists.iterdir()} == set(mirrors.SUITES)
    inrel = (dists / "noble-updates" / "InRelease").read_bytes()
    assert inrel == up.files["http://archive.ubuntu.com/ubuntu/dists/noble-updates/InRelease"]   # Ubuntu's own
    pkgs = dists / "noble-updates" / "main" / "binary-amd64" / "Packages.xz"
    sha = hashlib.sha256(pkgs.read_bytes()).hexdigest()
    assert (pkgs.parent / "by-hash" / "SHA256" / sha).read_bytes() == pkgs.read_bytes()   # apt's by-hash path
    pool = {p.name.split("_")[0] for p in (m / "archive.ubuntu.com" / "ubuntu" / "pool").rglob("*.deb")}
    # libpq5 + libc6 via Depends, postgresql-common as the first alternative, postfix via Provides.
    assert pool == {"postgresql-16", "libpq5", "postgresql-common", "libc6", "postfix"}
    assert not any("Sources" in c for c in up.calls)                 # only the indexes apt would fetch
    for alias in ("security.ubuntu.com", "nova.clouds.archive.ubuntu.com"):
        assert (m / alias).is_symlink() and (m / alias / "ubuntu" / "dists" / "noble").is_dir()


def test_pypi_mirror_has_pep503_and_pep691_indexes(built):
    _, m, *_ = built
    html = (m / "pypi.org" / "simple" / "pyyaml" / "index.html").read_text()   # normalised project name
    files = json.loads((m / "pypi.org" / "simple" / "requests" / "index.json").read_text())["files"]
    url = files[0]["url"]
    assert "PyYAML-6.0.1-py3-none-any.whl#sha256=" in html
    path = url.split("files.pythonhosted.org/", 1)[1]
    data = (m / "files.pythonhosted.org" / path).read_bytes()
    assert hashlib.sha256(data).hexdigest() == files[0]["hashes"]["sha256"]


def test_npm_mirror_resolves_the_closure_and_trims_packuments(built):
    _, m, *_ = built
    pad = json.loads((m / "registry.npmjs.org" / "left-pad" / "index.json").read_text())
    tiny = json.loads((m / "registry.npmjs.org" / "tiny" / "index.json").read_text())
    assert set(pad["versions"]) == {"1.3.0"} and pad["dist-tags"] == {"latest": "1.3.0"}
    assert set(tiny["versions"]) == {"2.5.0"}                          # ^2.0.0 -> newest 2.x, not 3.0.0
    assert (m / "registry.npmjs.org" / "tiny" / "-" / "tiny-2.5.0.tgz").read_bytes() == b"tiny@2.5.0"
    assert json.loads((m / "registry.npmjs.org" / "tiny" / "index.json.headers.json").read_text())["Content-Type"] == "application/json"


def test_docker_mirror_holds_the_amd64_image_with_digest_headers(built):
    up, m, *_ = built
    repo = m / "registry-1.docker.io" / "v2" / "library" / "python"
    tag_headers = json.loads((repo / "manifests" / "3.12-slim.headers.json").read_text())
    assert tag_headers["Docker-Content-Digest"] == up.digests["index"]
    assert (repo / "manifests" / up.digests["manifest"]).exists()
    assert (repo / "blobs" / up.digests["layer"]).read_bytes() == b"layer-bytes"
    assert not (repo / "manifests" / ("sha256:" + "f" * 64)).exists()  # the arm64 image is not fetched


def test_mirror_is_cached_by_needs_and_records_what_it_holds(built):
    up, m, tar, needs, tmp = built
    n = len(up.calls)
    assert mirrors.build_mirror(tmp / "cache", needs, fetch=up, pip_download=_fake_pip, log=lambda *a: None) == tar
    assert len(up.calls) == n                                          # reused, nothing fetched again
    manifest = json.loads((m.parent / "MANIFEST.json").read_text())
    assert manifest["needs"] == needs and "postgresql-16" in manifest["built"]["apt"]["debs"]
    assert json.loads((m / "index.crates.io" / "config.json").read_text())["dl"] == "https://static.crates.io/crates"


def test_a_tampered_index_is_rejected(tmp_path):
    up = Upstream()
    up.files["http://archive.ubuntu.com/ubuntu/dists/noble-updates/main/binary-amd64/Packages.xz"] = b"tampered"
    with pytest.raises(RuntimeError, match="does not match InRelease"):
        mirrors.build_mirror(tmp_path, {"apt": []}, fetch=up, pip_download=_fake_pip, log=lambda *a: None)


@pytest.mark.parametrize("version,rng,ok", [
    ("1.3.0", "^1.2.0", True), ("2.0.0", "^1.2.0", False), ("0.2.5", "^0.2.1", True), ("0.3.0", "^0.2.1", False),
    ("1.2.9", "~1.2.3", True), ("1.3.0", "~1.2.3", False), ("1.4.0", ">=1.2 <1.5", True), ("1.5.0", ">=1.2 <1.5", False),
    ("3.1.0", "^2 || ^3", True), ("1.2.7", "1.2.x", True), ("1.3.0", "1.2.x", False), ("2.0.0-rc.1", "^2.0.0", False),
    ("2.0.0-rc.1", "2.0.0-rc.1", True), ("1.0.5", "1.0.0 - 1.1.0", True), ("4.0.0", "*", True)])
def test_npm_semver(version, rng, ok):
    assert mirrors.satisfies(version, rng) is ok
