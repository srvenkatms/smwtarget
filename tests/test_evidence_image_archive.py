import hashlib
import io
import json
import tarfile

import pytest

from verify_evidence_image import archive_config_id


def fixture_archive(tmp_path, *, oci=True, mismatch=False):
    config = json.dumps({"architecture": "amd64", "os": "linux"}).encode()
    config_id = "sha256:" + hashlib.sha256(config).hexdigest()
    config_name = "blobs/sha256/" + config_id[7:]
    entries = {config_name: config, "manifest.json": json.dumps([
        {"Config": config_name, "RepoTags": ["target-runtime:build"], "Layers": []}]).encode()}
    tested_id = config_id
    if oci:
        platform = json.dumps({"config": {"digest": "sha256:" + "0" * 64 if mismatch else config_id}}).encode()
        platform_id = "sha256:" + hashlib.sha256(platform).hexdigest()
        index = json.dumps({"manifests": [{"digest": platform_id,
                            "platform": {"architecture": "amd64", "os": "linux"}}]}).encode()
        tested_id = "sha256:" + hashlib.sha256(index).hexdigest()
        entries["blobs/sha256/" + platform_id[7:]] = platform
        entries["blobs/sha256/" + tested_id[7:]] = index
        entries["index.json"] = json.dumps({"manifests": [{"digest": tested_id}]}).encode()
    archive = tmp_path / "runtime.tar"
    with tarfile.open(archive, "w") as saved:
        for name, content in entries.items():
            member = tarfile.TarInfo(name)
            member.size = len(content)
            saved.addfile(member, io.BytesIO(content))
    sha = hashlib.sha256(archive.read_bytes()).hexdigest()
    return archive, sha, tested_id, config_id


@pytest.mark.parametrize("oci", [False, True])
def test_verified_classic_and_oci_archive_resolve_the_same_platform_config(tmp_path, oci):
    archive, sha, tested_id, config_id = fixture_archive(tmp_path, oci=oci)
    assert archive_config_id(archive, sha, tested_id) == config_id


def test_wrong_trusted_archive_hash_is_not_accepted(tmp_path):
    archive, _, tested_id, _ = fixture_archive(tmp_path)
    with pytest.raises(ValueError, match="hosted build hash"):
        archive_config_id(archive, "0" * 64, tested_id)


def test_oci_platform_cannot_substitute_a_different_saved_config(tmp_path):
    archive, sha, tested_id, _ = fixture_archive(tmp_path, mismatch=True)
    with pytest.raises(ValueError, match="differs from the tested"):
        archive_config_id(archive, sha, tested_id)


def test_private_publication_uses_frozen_image_id_not_a_shared_mutable_tag(monkeypatch):
    import images
    image_id = "sha256:" + "a" * 64
    registry = "acrtgtfixture.azurecr.io"
    published = registry + "/target-runtime@sha256:" + "b" * 64
    calls = []
    monkeypatch.setattr("verify.private_endpoint", lambda endpoint: None)
    monkeypatch.setattr(images, "context", lambda: None)
    def run(args, **kwargs):
        calls.append(args)
        if args[:3] == ["docker", "image", "inspect"]:
            return json.dumps([published]) if "RepoDigests" in args[4] else image_id
        return ""
    monkeypatch.setattr(images, "run", run)
    assert images.publish_hmi_runtime(registry, "c" * 40, tag_prefix="evidence", image=image_id) == published
    assert [args for args in calls if args[:2] == ["docker", "tag"]][0][2] == image_id
    assert all("target-runtime:build" not in args for args in calls)
    assert calls[-1] == ["docker", "logout", registry]


def test_private_publication_rejects_an_unverified_foreign_image_tag():
    import images
    with pytest.raises(ValueError, match="immutable verified image"):
        images.publish_hmi_runtime("acrtgtfixture.azurecr.io", "c" * 40, image="foreign:latest")
