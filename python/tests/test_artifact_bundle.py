from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import socket
import subprocess
import uuid
from pathlib import Path

import pytest

from fusion_executor.artifact_bundle import (
    ArtifactBundleBuilder,
    ArtifactBundleConfig,
    ArtifactError,
    image_tag_from_manifest,
)

DOCKER_AVAILABLE = (
    shutil.which("docker") is not None
    and subprocess.run(["docker", "info", "--format", "ok"], capture_output=True, text=True, timeout=15).returncode == 0
)

FAKE_DIGEST = "sha256:" + "a" * 64


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _make_context(tmp_path: Path) -> Path:
    ctx = tmp_path / "ctx"
    ctx.mkdir(exist_ok=True)
    (ctx / "Dockerfile").write_text("FROM scratch\nCOPY hello.txt /hello.txt\n", encoding="utf-8")
    (ctx / "hello.txt").write_text("hi\n", encoding="utf-8")
    return ctx


def _bundle_inputs(tmp_path: Path) -> dict[str, str]:
    install = tmp_path / "install.sh"
    install.write_text("#!/bin/sh\necho installed\n", encoding="utf-8")
    readme = tmp_path / "README.md"
    readme.write_text("# demo\n", encoding="utf-8")
    manifest = tmp_path / "compose.yaml"
    manifest.write_text("services: {}\n", encoding="utf-8")
    return {"install_sh": str(install), "readme": str(readme), "deployment_manifest": str(manifest)}


@pytest.fixture
def fake_docker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    script = bin_dir / "docker"
    script.write_text(
        "#!/bin/sh\n"
        'case "$1 $2" in\n'
        '  "image inspect") echo \'["reg.example/tool@' + FAKE_DIGEST + "\"]' ;;\n"
        "  *) exit 0 ;;\n"
        "esac\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script


def _cfg(tmp_path: Path, **kw) -> ArtifactBundleConfig:
    base = dict(
        name="tool",
        version="v1",
        build_context=str(_make_context(tmp_path)),
        out_dir=str(tmp_path / "out"),
        **_bundle_inputs(tmp_path),
    )
    base.update(kw)
    return ArtifactBundleConfig(**base)


def test_image_tag_with_and_without_registry(tmp_path):
    c = ArtifactBundleConfig(name="tool", version="v1", build_context=str(_make_context(tmp_path)))
    assert c.image_tag() == "tool:v1"
    c2 = ArtifactBundleConfig(
        name="ns/tool", version="v1", build_context=str(_make_context(tmp_path)), registry="reg.example:5000"
    )
    assert c2.image_tag() == "reg.example:5000/ns/tool:v1"


def test_validation_errors(tmp_path):
    ctx = _make_context(tmp_path)
    with pytest.raises(ArtifactError, match="invalid artifact name"):
        ArtifactBundleConfig(name="Tool!", version="v1", build_context=str(ctx)).validate_model()
    with pytest.raises(ArtifactError, match="invalid artifact version"):
        ArtifactBundleConfig(name="tool", version="v 1", build_context=str(ctx)).validate_model()
    with pytest.raises(ArtifactError, match="push=true requires registry"):
        ArtifactBundleConfig(name="tool", version="v1", build_context=str(ctx), push=True).validate_model()
    with pytest.raises(ArtifactError, match="build_context is not a directory"):
        ArtifactBundleConfig(name="tool", version="v1", build_context=str(tmp_path / "nope")).validate_model()
    with pytest.raises(ArtifactError, match="dockerfile not found"):
        ArtifactBundleConfig(name="tool", version="v1", build_context=str(ctx), dockerfile="Missing").validate_model()


def test_bundle_only_manifest_has_no_image_key(tmp_path):
    cfg = _cfg(tmp_path)
    m = ArtifactBundleBuilder().build(cfg)
    assert "image" not in m
    assert image_tag_from_manifest(Path(cfg.out_dir) / "artifact-manifest.json") is None
    assert m["name"] == "tool" and m["version"] == "v1"
    assert set(m["files"]) == {"install_sh", "readme", "deployment_manifest"}
    for v in m["files"].values():
        p = Path(v["path"])
        assert p.is_file()
        assert v["sha256"] == hashlib.sha256(p.read_bytes()).hexdigest()
    install = Path(m["files"]["install_sh"]["path"])
    assert os.access(install, os.X_OK)


def test_bundle_only_optional_files_omitted(tmp_path):
    cfg = _cfg(tmp_path, install_sh=None, readme=None, deployment_manifest=None)
    m = ArtifactBundleBuilder().build(cfg)
    assert m["files"] == {}
    assert "image" not in m
    assert "signature" not in m


def test_build_push_records_exact_tag(fake_docker, tmp_path):
    cfg = _cfg(tmp_path, registry="reg.example:5000", push=True)
    b = ArtifactBundleBuilder(docker_bin=str(fake_docker))
    m = b.build(cfg)
    assert m["image"]["tag"] == "reg.example:5000/tool:v1"
    assert m["image"]["digest"] == FAKE_DIGEST
    manifest_path = Path(cfg.out_dir) / "artifact-manifest.json"
    assert image_tag_from_manifest(manifest_path) == "reg.example:5000/tool:v1"


def test_push_without_resolvable_digest_fails(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin2"
    bin_dir.mkdir()
    script = bin_dir / "docker"
    script.write_text(
        '#!/bin/sh\ncase "$1 $2" in\n  "image inspect") echo "[]" ;;\n  *) exit 0 ;;\nesac\n',
        encoding="utf-8",
    )
    script.chmod(0o755)
    # no curl on PATH -> registry probe unavailable -> digest unresolvable
    empty_bin = tmp_path / "bin3"
    empty_bin.mkdir()
    b = ArtifactBundleBuilder(docker_bin=str(script), extra_env={"PATH": str(empty_bin)})
    with pytest.raises(ArtifactError, match="could not resolve registry digest"):
        b.build(_cfg(tmp_path, registry="reg.example:5000", push=True))


def test_registry_probe_digest_via_curl(tmp_path):
    bin_dir = tmp_path / "bin2"
    bin_dir.mkdir()
    script = bin_dir / "docker"
    script.write_text(
        '#!/bin/sh\ncase "$1 $2" in\n  "image inspect") echo "[]" ;;\n  *) exit 0 ;;\nesac\n',
        encoding="utf-8",
    )
    script.chmod(0o755)
    curl_dir = tmp_path / "curlbin"
    curl_dir.mkdir()
    curl = curl_dir / "curl"
    curl.write_text(
        '#!/bin/sh\nprintf "HTTP/1.1 200 OK\\r\\nDocker-Content-Digest: ' + FAKE_DIGEST + '\\r\\n"\n',
        encoding="utf-8",
    )
    curl.chmod(0o755)
    b = ArtifactBundleBuilder(docker_bin=str(script), extra_env={"PATH": f"{curl_dir}:{os.environ.get('PATH', '')}"})
    m = b.build(_cfg(tmp_path, registry="reg.example:5000", push=True))
    assert m["image"]["digest"] == FAKE_DIGEST


def test_docker_build_failure_surfaces(tmp_path):
    bin_dir = tmp_path / "bin4"
    bin_dir.mkdir()
    script = bin_dir / "docker"
    script.write_text("#!/bin/sh\necho boom >&2\nexit 7\n", encoding="utf-8")
    script.chmod(0o755)
    b = ArtifactBundleBuilder(docker_bin=str(script))
    with pytest.raises(ArtifactError, match="docker build failed \\(exit 7\\)"):
        b.build(_cfg(tmp_path, registry="reg.example:5000", push=True))


def test_signed_manifest_verifies_with_openssl(tmp_path):
    key = tmp_path / "sign.pem"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(key)],
        capture_output=True,
        check=True,
    )
    cfg = _cfg(tmp_path, signing_key=str(key))
    m = ArtifactBundleBuilder().build(cfg)
    sig = m["signature"]
    assert sig["alg"] == "openssl-dgst-sha256" and len(sig["key_id"]) == 16
    core = {k: m[k] for k in ("name", "version", "created_at", "files")}
    payload = json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    pub = tmp_path / "pub.pem"
    subprocess.run(["openssl", "pkey", "-in", str(key), "-pubout", "-out", str(pub)], capture_output=True, check=True)
    sig_file = tmp_path / "sig.bin"
    sig_file.write_bytes(base64.b64decode(sig["value"]))
    r = subprocess.run(
        ["openssl", "dgst", "-sha256", "-verify", str(pub), "-signature", str(sig_file)],
        input=payload,
        capture_output=True,
    )
    assert r.returncode == 0 and b"Verified OK" in r.stdout
    # tamper with files -> signature no longer covers the tampered core
    core2 = dict(core, version="v2")
    payload2 = json.dumps(core2, sort_keys=True, separators=(",", ":")).encode("utf-8")
    r2 = subprocess.run(
        ["openssl", "dgst", "-sha256", "-verify", str(pub), "-signature", str(sig_file)],
        input=payload2,
        capture_output=True,
    )
    assert r2.returncode != 0


def test_signing_key_missing_fails(tmp_path):
    with pytest.raises(ArtifactError, match="signing key not found"):
        ArtifactBundleBuilder().build(_cfg(tmp_path, signing_key=str(tmp_path / "nokey.pem")))


def test_bundle_file_missing_fails(tmp_path):
    with pytest.raises(ArtifactError, match="install_sh file not found"):
        ArtifactBundleBuilder().build(_cfg(tmp_path, install_sh=str(tmp_path / "missing.sh")))


def _start_registry(port: int) -> str:
    name = f"artifact-test-registry-{uuid.uuid4().hex[:8]}"
    subprocess.run(
        ["docker", "run", "-d", "--rm", "-p", f"127.0.0.1:{port}:5000", "--name", name, "registry:2"],
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
    )
    return name


def _stop_registry(name: str) -> None:
    subprocess.run(["docker", "rm", "-f", name], capture_output=True, text=True, timeout=60)


@pytest.mark.skipif(not DOCKER_AVAILABLE, reason="docker daemon not available")
def test_live_build_push_and_registry_resolve(tmp_path):
    port = _free_port()
    reg_name = _start_registry(port)
    try:
        ctx = _make_context(tmp_path)
        registry = f"127.0.0.1:{port}"
        cfg = ArtifactBundleConfig(
            name="artifact-fixture",
            version="v1",
            build_context=str(ctx),
            registry=registry,
            push=True,
            install_sh=str(_bundle_inputs(tmp_path)["install_sh"]),
            out_dir=str(tmp_path / "out"),
            build_timeout_sec=300.0,
        )
        m = ArtifactBundleBuilder().build(cfg)
        assert m["image"]["tag"] == f"{registry}/artifact-fixture:v1"
        assert m["image"]["digest"] and m["image"]["digest"].startswith("sha256:")
        # acceptance: tag resolves in the registry
        out = subprocess.run(
            [
                "curl",
                "-fsSI",
                "-H",
                "Accept: application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json,"
                " application/vnd.docker.distribution.manifest.v2+json",
                f"http://{registry}/v2/artifact-fixture/manifests/v1",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert out.returncode == 0 and "200" in out.stdout.splitlines()[0]
        assert m["image"]["digest"] in out.stdout
        # negative path: bundle-only run has no image key
        cfg2 = ArtifactBundleConfig(
            name="artifact-fixture",
            version="v2",
            build_context=str(ctx),
            out_dir=str(tmp_path / "out2"),
        )
        m2 = ArtifactBundleBuilder().build(cfg2)
        assert "image" not in m2
        assert image_tag_from_manifest(Path(cfg2.out_dir) / "artifact-manifest.json") is None
    finally:
        _stop_registry(reg_name)
