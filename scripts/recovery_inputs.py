"""Encrypted local recovery inputs; never exports, restores or deletes Azure resources."""
import argparse
import base64
import hashlib
import io
import json
import os
import re
import stat
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from lifecycle import CONFIG, GROUPS, SUBSCRIPTION, TENANT
from publish_context import validate

MAGIC = b"TARGET-RECOVERY-INPUTS-1\n"
LIMIT = 64 * 1024 * 1024
METADATA_LIMIT = 64 * 1024
SECRET_NAMES = {"password", "adminpassword", "clientsecret", "accesstoken", "refreshtoken",
                "privatekey", "connectionstring", "accountkey", "sharedaccesssignature",
                "secretvalue", "apikey"}


def digest(body):
    return hashlib.sha256(body).hexdigest()


def json_document(body):
    def unique(pairs):
        result = {}
        for name, value in pairs:
            if name in result:
                raise ValueError("Duplicate recovery JSON fields are not allowed")
            result[name] = value
        return result

    def finite(value):
        raise ValueError("Non-finite recovery JSON numbers are not allowed")

    return json.loads(body, object_pairs_hook=unique, parse_constant=finite)


def checked_path(path):
    path = Path(path).absolute()
    if any(item.is_symlink() or getattr(item, "is_junction", lambda: False)()
           for item in (path, *path.parents)):
        raise ValueError("Recovery paths cannot traverse symlinks or junctions")
    return path


def read_bounded(path, limit=LIMIT):
    with checked_path(path).open("rb") as stream:
        body = stream.read(limit + 1)
    if len(body) > limit:
        raise ValueError("Recovery input exceeds its size limit")
    return body


def no_plaintext_credentials(value):
    if isinstance(value, dict):
        for name, child in value.items():
            if re.sub(r"[^a-z]", "", name.lower()) in SECRET_NAMES:
                raise ValueError("Core recovery JSON must contain secret references, not credential fields")
            no_plaintext_credentials(child)
    elif isinstance(value, list):
        for child in value:
            no_plaintext_credentials(child)
    elif isinstance(value, str):
        if re.search(r"-----BEGIN .*PRIVATE KEY|[?&]sig=", unquote(value), re.IGNORECASE):
            raise ValueError("Core recovery JSON contains a private key or signed credential URL")


def core_inputs(files):
    manifest = json_document(files["deployment.json"])
    if not isinstance(manifest, dict):
        raise ValueError("Recovery deployment input must be a JSON object")
    no_plaintext_credentials(manifest)
    if (manifest.get("tenantId") != TENANT or manifest.get("subscriptionId") != SUBSCRIPTION
            or manifest.get("resourceGroups") != GROUPS):
        raise ValueError("Recovery manifest is outside the exact Target scope")
    for field, repository in (("runtimeImage", "runtime"), ("openplcImage", "openplc")):
        if not isinstance(manifest.get(field), str) or not re.fullmatch(
                rf"[a-z0-9]+\.azurecr\.io/target-{repository}@sha256:[a-f0-9]{{64}}", manifest[field]):
            raise ValueError("Recovery requires immutable runtime and OpenPLC image references")
    context = json_document(files["context.json"])
    if not isinstance(context, dict):
        raise ValueError("Recovery context input must be a JSON object")
    no_plaintext_credentials(context)
    validate(context)


def safe_name(name):
    if name in ("deployment.json", "context.json"):
        return True
    if not isinstance(name, str) or not re.fullmatch(r"exports/[a-z0-9][a-z0-9_-]{0,63}\.bin", name):
        return False
    stem = name.split("/")[1].split(".")[0]
    return not re.fullmatch(r"con|prn|aux|nul|com[0-9]|lpt[0-9]", stem)


def key_from_environment():
    try:
        key = base64.b64decode(os.environ["TARGET_RECOVERY_KEY_B64"], validate=True)
    except (KeyError, ValueError) as error:
        raise ValueError("Supply an external base64 AES-256 key in TARGET_RECOVERY_KEY_B64") from error
    if len(key) != 32:
        raise ValueError("Recovery requires an external 32-byte AES-256 key")
    return key


def write_new(path, body):
    path = checked_path(path)
    with path.open("xb") as stream:
        os.chmod(path, 0o600)
        stream.write(body)
        stream.flush()
        os.fsync(stream.fileno())


def bundle(manifest, context, exports, source_commit, output, key):
    if len(key) != 32:
        raise ValueError("Recovery requires a 32-byte AES-256 key")
    if not re.fullmatch(r"[a-f0-9]{40}", source_commit):
        raise ValueError("An exact source commit SHA is required")
    if len(exports) > 64 or any(not safe_name(name) or not name.startswith("exports/") for name in exports):
        raise ValueError("At most 64 safely named export files are allowed")
    files = {}
    for name, path in {"deployment.json": manifest, "context.json": context, **exports}.items():
        files[name] = read_bounded(path, LIMIT - sum(map(len, files.values())))
    core_inputs(files)
    metadata = {
        "format": 1, "environment": CONFIG["environment"], "tenantId": TENANT,
        "subscriptionId": SUBSCRIPTION, "resourceGroups": GROUPS,
        "sourceCommit": source_commit, "createdAt": datetime.now(timezone.utc).isoformat(),
        "cloudRestoreVerified": False, "cloudExportCompletenessVerified": False,
        "files": {name: digest(body) for name, body in files.items()},
    }
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("metadata.json", json.dumps(metadata, sort_keys=True, allow_nan=False))
        for name, body in files.items():
            archive.writestr(name, body)
    nonce = os.urandom(12)
    sealed = MAGIC + nonce + AESGCM(key).encrypt(nonce, buffer.getvalue(), MAGIC)
    output = checked_path(output)
    handle, temporary = tempfile.mkstemp(prefix=".target-recovery-", dir=output.parent)
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(sealed)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, output)
    finally:
        Path(temporary).unlink()
    return digest(sealed)


def verify(path, fingerprint, key):
    if len(key) != 32:
        raise ValueError("Recovery requires a 32-byte AES-256 key")
    sealed = read_bounded(path, LIMIT + METADATA_LIMIT + 128 * 1024)
    if not re.fullmatch(r"[a-f0-9]{64}", fingerprint) or digest(sealed) != fingerprint:
        raise ValueError("Archive does not match the independently retained SHA-256 fingerprint")
    if not sealed.startswith(MAGIC) or len(sealed) < len(MAGIC) + 28:
        raise ValueError("Unsupported encrypted recovery format")
    offset = len(MAGIC)
    try:
        plaintext = AESGCM(key).decrypt(sealed[offset:offset + 12], sealed[offset + 12:], MAGIC)
    except InvalidTag as error:
        raise ValueError("Recovery authentication failed: wrong key or tampered archive") from error
    with zipfile.ZipFile(io.BytesIO(plaintext)) as archive:
        entries = archive.infolist()
        names = [entry.filename for entry in entries]
        if (len(entries) > 67 or len(set(names)) != len(names) or "metadata.json" not in names
                or any(entry.orig_filename != entry.filename or "\\" in entry.orig_filename for entry in entries)
                or any(name != "metadata.json" and not safe_name(name) for name in names)):
            raise ValueError("Duplicate, unexpected or unsafe recovery archive entries")
        if (any(entry.compress_type != zipfile.ZIP_STORED or entry.flag_bits & 1 or entry.is_dir()
                or stat.S_IFMT(entry.external_attr >> 16) not in (0, stat.S_IFREG) for entry in entries)
                or sum(entry.file_size for entry in entries) > LIMIT + METADATA_LIMIT
                or archive.getinfo("metadata.json").file_size > METADATA_LIMIT):
            raise ValueError("Recovery archive contains unsupported types, compression or oversized content")
        metadata = json_document(archive.read("metadata.json"))
        expected = {"format", "environment", "tenantId", "subscriptionId", "resourceGroups",
                    "sourceCommit", "createdAt", "cloudRestoreVerified",
                    "cloudExportCompletenessVerified", "files"}
        if (not isinstance(metadata, dict) or set(metadata) != expected or type(metadata["format"]) is not int
                or metadata["format"] != 1 or metadata["environment"] != CONFIG["environment"]
                or metadata["tenantId"] != TENANT or metadata["subscriptionId"] != SUBSCRIPTION
                or metadata["resourceGroups"] != GROUPS
                or metadata["cloudRestoreVerified"] is not False
                or metadata["cloudExportCompletenessVerified"] is not False
                or not isinstance(metadata["sourceCommit"], str)
                or not re.fullmatch(r"[a-f0-9]{40}", metadata["sourceCommit"])):
            raise ValueError("Recovery metadata has wrong scope or unsupported acceptance claims")
        if not isinstance(metadata["createdAt"], str) or not datetime.fromisoformat(
                metadata["createdAt"].replace("Z", "+00:00")).tzinfo:
            raise ValueError("Recovery creation timestamp requires a timezone")
        if not isinstance(metadata["files"], dict) or set(metadata["files"]) != set(names) - {"metadata.json"}:
            raise ValueError("Recovery file inventory is incomplete")
        if not {"deployment.json", "context.json"} <= set(metadata["files"]):
            raise ValueError("Core recovery inputs are missing")
        files = {name: archive.read(name) for name in metadata["files"]}
        if sum(map(len, files.values())) > LIMIT:
            raise ValueError("Combined recovery inputs exceed 64 MiB")
        if any(metadata["files"][name] != digest(body) for name, body in files.items()):
            raise ValueError("Recovery content hash mismatch")
        core_inputs(files)
    return metadata, files


def restore(path, fingerprint, key, destination):
    metadata, files = verify(path, fingerprint, key)
    destination = checked_path(destination)
    destination.mkdir(mode=0o700, parents=False, exist_ok=False)
    try:
        for name, body in files.items():
            target = destination.joinpath(*name.split("/"))
            if name.startswith("exports/"):
                target.parent.mkdir(mode=0o700, exist_ok=True)
            write_new(target, body)
            if digest(read_bounded(target)) != metadata["files"][name]:
                raise ValueError("Restored file failed readback verification")
        receipt = {"archiveSha256": fingerprint, "sourceCommit": metadata["sourceCommit"],
                   "filesVerified": metadata["files"], "cloudRestoreVerified": False,
                   "azureChangesPerformed": False}
        write_new(destination / "local-restore-receipt.json", json.dumps(receipt, indent=2).encode())
    except (OSError, ValueError) as error:
        raise ValueError("Local restore incomplete; inspect the protected destination before retrying") from error
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    pack = commands.add_parser("bundle")
    pack.add_argument("--manifest", type=Path, required=True)
    pack.add_argument("--context", type=Path, required=True)
    pack.add_argument("--source-commit", required=True)
    pack.add_argument("--output", type=Path, required=True)
    pack.add_argument("--export", action="append", default=[], metavar="NAME=PATH")
    for name in ("verify", "restore-local"):
        command = commands.add_parser(name)
        command.add_argument("--archive", type=Path, required=True)
        command.add_argument("--sha256", required=True)
        if name == "restore-local":
            command.add_argument("--destination", type=Path, required=True)
            command.add_argument("--confirm", required=True, choices=("RESTORE LOCAL FILES ONLY",))
    args = parser.parse_args()
    try:
        key = key_from_environment()
        if args.command == "bundle":
            exports = {}
            for item in args.export:
                name, separator, path = item.partition("=")
                name = f"exports/{name}.bin"
                if not separator or not path or name in exports:
                    raise ValueError("Exports require unique NAME=PATH pairs")
                exports[name] = Path(path)
            fingerprint = bundle(args.manifest, args.context, exports, args.source_commit, args.output, key)
            print(f"Encrypted local inputs saved. Retain SHA-256 separately: {fingerprint}")
        elif args.command == "verify":
            verify(args.archive, args.sha256, key)
            print("Encrypted local input hashes verified; Azure export completeness and restore remain unverified.")
        else:
            restore(args.archive, args.sha256, key, args.destination)
            print("Local files restored and readback-verified; no Azure resources or data were restored.")
    except (ValueError, OSError, zipfile.BadZipFile, KeyError, TypeError) as error:
        parser.exit(1, f"BLOCKED: {error}\n")


if __name__ == "__main__":
    main()
