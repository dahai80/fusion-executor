from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)

BUILD_TIMEOUT_SEC = 1800.0
PUSH_TIMEOUT_SEC = 1800.0
REGISTRY_VERIFY_TIMEOUT_SEC = 30.0
NAME_RE = r"^[a-z0-9][a-z0-9._/-]*$"
VERSION_RE = r"^[A-Za-z0-9][A-Za-z0-9._-]*$"
IMAGE_TAG_MANIFEST_KEY = "image"


class ArtifactError(RuntimeError):
    pass


class ArtifactBundleConfig(BaseModel):
    name: str
    version: str
    build_context: str
    dockerfile: str = "Dockerfile"
    registry: str | None = None
    push: bool = False
    install_sh: str | None = None
    readme: str | None = None
    deployment_manifest: str | None = None
    signing_key: str | None = None
    out_dir: str | None = None
    build_timeout_sec: float = Field(default=BUILD_TIMEOUT_SEC, gt=0)

    def image_tag(self) -> str:
        if self.registry:
            return f"{self.registry}/{self.name}:{self.version}"
        return f"{self.name}:{self.version}"

    def validate_model(self) -> None:
        if not re.match(NAME_RE, self.name):
            raise ArtifactError(f"invalid artifact name: {self.name!r} (must match {NAME_RE})")
        if not re.match(VERSION_RE, self.version):
            raise ArtifactError(f"invalid artifact version: {self.version!r} (must match {VERSION_RE})")
        if self.push and not self.registry:
            raise ArtifactError("push=true requires registry — no destination configured")
        if self.registry and not re.match(r"^[A-Za-z0-9][A-Za-z0-9._:/-]*$", self.registry):
            raise ArtifactError(f"invalid registry: {self.registry!r}")
        ctx = Path(self.build_context).expanduser()
        if not ctx.is_dir():
            raise ArtifactError(f"build_context is not a directory: {self.build_context}")
        if not (ctx / self.dockerfile).is_file():
            raise ArtifactError(f"dockerfile not found in build context: {ctx / self.dockerfile}")


class ArtifactBundleBuilder:
    def __init__(self, docker_bin: str = "docker", extra_env: dict[str, str] | None = None) -> None:
        self.docker_bin = docker_bin
        self.extra_env = dict(extra_env or {})

    def _ensure_docker(self) -> None:
        if shutil.which(self.docker_bin) is None:
            raise ArtifactError(f"{self.docker_bin} not found on PATH — image builds require docker")

    def _run(self, cmd: list[str], *, cwd: Path | None, timeout: float, what: str) -> str:
        logger.info("[artifact] cmd what=%s cmd=%s cwd=%s", what, " ".join(cmd), cwd)
        try:
            env = {**os.environ, **self.extra_env}
            r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env)
        except subprocess.TimeoutExpired as e:
            raise ArtifactError(f"{what} timed out after {timeout}s") from e
        except FileNotFoundError as e:
            raise ArtifactError(f"{what} failed — binary not found: {cmd[0]}") from e
        if r.returncode != 0:
            tail = (r.stderr or r.stdout or "").strip()[-800:]
            raise ArtifactError(f"{what} failed (exit {r.returncode}): {tail}")
        return r.stdout

    def _sha256_file(self, p: Path) -> str:
        h = hashlib.sha256()
        with p.open("rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()

    def _registry_digest(self, image_tag: str) -> str | None:
        # tag lives after the last colon WHEN that colon is after the last slash (registry host:port colons don't count)
        slash = image_tag.rfind("/")
        colon = image_tag.rfind(":")
        full = image_tag
        tag = "latest"
        if colon > slash:
            full, tag = image_tag[:colon], image_tag[colon + 1 :]
        idx = full.rfind("/")
        if idx < 0:
            return None
        host = full[:idx]
        repo_path = full[idx + 1 :]
        url = f"http://{host}/v2/{repo_path}/manifests/{tag}"
        cmd = [
            "curl",
            "-fsSI",
            "-H",
            "Accept: application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json,"
            " application/vnd.docker.distribution.manifest.v2+json, application/vnd.docker.distribution.manifest.list.v2+json",
            url,
        ]
        try:
            out = self._run(cmd, cwd=None, timeout=REGISTRY_VERIFY_TIMEOUT_SEC, what="registry manifest probe")
        except ArtifactError as e:
            logger.warning("[artifact] registry probe failed url=%s err=%s", url, e)
            return None
        for line in out.splitlines():
            if line.lower().startswith("docker-content-digest:"):
                return line.split(":", 1)[1].strip()
        logger.warning("[artifact] registry probe returned no docker-content-digest url=%s out=%s", url, out[:200])
        return None

    def _push_and_verify(self, cfg: ArtifactBundleConfig) -> dict:
        tag = cfg.image_tag()
        self._run([self.docker_bin, "push", tag], cwd=None, timeout=PUSH_TIMEOUT_SEC, what="docker push")
        digest = None
        out = self._run(
            [self.docker_bin, "image", "inspect", "--format", "{{json .RepoDigests}}", tag],
            cwd=None,
            timeout=60.0,
            what="docker image inspect",
        )
        try:
            digests = json.loads(out.strip() or "[]")
        except json.JSONDecodeError:
            digests = []
        if digests:
            digest = digests[0].split("@")[-1]
        if digest is None:
            digest = self._registry_digest(tag)
        if digest is None:
            raise ArtifactError(f"pushed {tag} but could not resolve registry digest — image not verifiable")
        logger.info("[artifact] image pushed tag=%s digest=%s", tag, digest)
        return {"tag": tag, "digest": digest}

    def _bundle_file(self, src: str, dest_dir: Path, key: str) -> dict:
        sp = Path(src).expanduser()
        if not sp.is_file():
            raise ArtifactError(f"{key} file not found: {src}")
        dest = dest_dir / sp.name
        shutil.copy2(sp, dest)
        if key == "install_sh":
            dest.chmod(0o755)
        return {"path": str(dest), "sha256": self._sha256_file(dest)}

    def _sign(self, core: dict, key_path: str, out_dir: Path) -> dict:
        kp = Path(key_path).expanduser()
        if not kp.is_file():
            raise ArtifactError(f"signing key not found: {key_path}")
        payload = json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")
        payload_file = out_dir / ".signing-payload.json"
        payload_file.write_bytes(payload)
        sig_file = out_dir / ".signing-sig.bin"
        self._run(
            ["openssl", "dgst", "-sha256", "-sign", str(kp), "-out", str(sig_file), str(payload_file)],
            cwd=None,
            timeout=60.0,
            what="openssl sign",
        )
        pub_file = out_dir / ".signing-pub.pem"
        self._run(
            ["openssl", "pkey", "-in", str(kp), "-pubout", "-out", str(pub_file)],
            cwd=None,
            timeout=60.0,
            what="openssl pubkey derive",
        )
        # verify signature before shipping — fail loud on any mismatch
        self._run(
            ["openssl", "dgst", "-sha256", "-verify", str(pub_file), "-signature", str(sig_file), str(payload_file)],
            cwd=None,
            timeout=60.0,
            what="openssl verify",
        )
        key_id = hashlib.sha256(pub_file.read_bytes()).hexdigest()[:16]
        sig = base64.b64encode(sig_file.read_bytes()).decode("ascii")
        for f in (payload_file, sig_file, pub_file):
            f.unlink(missing_ok=True)
        logger.info("[artifact] bundle signed key_id=%s", key_id)
        return {"alg": "openssl-dgst-sha256", "key_id": key_id, "value": sig}

    def build(self, cfg: ArtifactBundleConfig) -> dict:
        cfg.validate_model()
        out_dir = (
            Path(cfg.out_dir).expanduser()
            if cfg.out_dir
            else Path(cfg.build_context).expanduser() / "dist" / "artifacts"
        )
        out_dir.mkdir(parents=True, exist_ok=True)
        ctx = Path(cfg.build_context).expanduser()

        image = None
        if cfg.registry and cfg.push:
            self._ensure_docker()
            tag = cfg.image_tag()
            self._run(
                [self.docker_bin, "build", "-f", str(ctx / cfg.dockerfile), "-t", tag, str(ctx)],
                cwd=ctx,
                timeout=cfg.build_timeout_sec,
                what="docker build",
            )
            logger.info("[artifact] image built tag=%s", tag)
            image = self._push_and_verify(cfg)
        else:
            logger.info("[artifact] no push requested — bundle-only artifact, no image tag")

        files: dict[str, dict] = {}
        if cfg.install_sh:
            files["install_sh"] = self._bundle_file(cfg.install_sh, out_dir, "install_sh")
        if cfg.readme:
            files["readme"] = self._bundle_file(cfg.readme, out_dir, "readme")
        if cfg.deployment_manifest:
            files["deployment_manifest"] = self._bundle_file(cfg.deployment_manifest, out_dir, "deployment_manifest")

        core = {
            "name": cfg.name,
            "version": cfg.version,
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "files": files,
        }
        if image is not None:
            core[IMAGE_TAG_MANIFEST_KEY] = {k: v for k, v in image.items() if v is not None}

        signature = None
        if cfg.signing_key:
            signature = self._sign(core, cfg.signing_key, out_dir)

        manifest = dict(core)
        if signature is not None:
            manifest["signature"] = signature
        manifest_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
        manifest["manifest_sha256"] = hashlib.sha256(manifest_bytes).hexdigest()

        mp = out_dir / "artifact-manifest.json"
        tmp = out_dir / ".artifact-manifest.tmp"
        tmp.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, mp)
        logger.info("[artifact] manifest written path=%s image_tag=%s", mp, (image or {}).get("tag"))
        return manifest


def image_tag_from_manifest(manifest_path: str | Path) -> str | None:
    """Read the image tag from an artifact manifest — None when no image was pushed (negative path)."""
    p = Path(manifest_path).expanduser()
    try:
        m = json.loads(p.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as e:
        raise ArtifactError(f"artifact manifest unreadable: {p} ({e})") from e
    img = m.get(IMAGE_TAG_MANIFEST_KEY)
    if not img:
        return None
    return img.get("tag")
