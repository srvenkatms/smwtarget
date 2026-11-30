"""Bounded, source-cited document candidates; extracted text never confers authority."""
import hashlib
import io
import json
import re
import zipfile

from defusedxml import ElementTree

from .context import validate
from .iq import asset_identifier, context_version

MAX_SOURCE_BYTES = 2 * 1024 * 1024
MAX_TEXT_CHARACTERS = 512_000
CHUNK_CHARACTERS = 2_000
MAX_CHUNKS = 256
MAX_REFERENCES = 10_000
WORD_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


def digest(value):
    return hashlib.sha256(value).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def document_text(source, kind):
    if not isinstance(source, bytes) or not 0 < len(source) <= MAX_SOURCE_BYTES:
        raise ValueError("Document source must contain at most two MiB")
    if kind in ("markdown", "text"):
        text = source.decode("utf-8-sig")
    elif kind == "docx":
        with zipfile.ZipFile(io.BytesIO(source)) as archive:
            entries = [entry for entry in archive.infolist() if entry.filename == "word/document.xml"]
            if (len(entries) != 1 or entries[0].flag_bits & 1
                    or not 0 < entries[0].file_size <= MAX_SOURCE_BYTES
                    or entries[0].file_size > max(entries[0].compress_size, 1) * 100):
                raise ValueError("One bounded, unencrypted DOCX document part required")
            xml = archive.read(entries[0])
        root = ElementTree.fromstring(xml, forbid_dtd=True, forbid_entities=True, forbid_external=True)
        paragraphs = []
        for paragraph in root.iter(WORD_NS + "p"):
            parts = []
            for node in paragraph.iter():
                if node.tag == WORD_NS + "t":
                    parts.append(node.text or "")
                elif node.tag == WORD_NS + "tab":
                    parts.append("\t")
                elif node.tag in (WORD_NS + "br", WORD_NS + "cr"):
                    parts.append("\n")
            paragraphs.append("".join(parts))
        text = "\n".join(paragraphs)
    else:
        raise ValueError("Only UTF-8 text, Markdown and DOCX body text are supported; no PDF/OCR fallback")
    if not text.strip() or len(text) > MAX_TEXT_CHARACTERS or "\x00" in text:
        raise ValueError("Document text is empty, oversized or contains NUL")
    return text


def extract(source, kind, document_id, version, context):
    asset_identifier(document_id)
    context_version(version)
    validate(context)
    context_version(context["version"])
    if len(context["entities"]) > 64 or len(context["tags"]) > 128:
        raise ValueError("A bounded single-utility reference context is required")
    entities = {asset_identifier(entity["id"]): entity for entity in context["entities"]}
    tags = {tag["name"]: tag for tag in context["tags"]}
    if any(not isinstance(name, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", name)
           for name in tags):
        raise ValueError("Bounded tag names required for exact reference matching")
    text = document_text(source, kind)
    chunks = []
    for start in range(0, len(text), CHUNK_CHARACTERS):
        end = min(start + CHUNK_CHARACTERS, len(text))
        content = text[start:end]
        chunks.append({
            "id": f"{document_id}-{version}-{len(chunks):04d}",
            "characterStart": start, "characterEnd": end, "content": content,
            "contentSha256": digest(content.encode()),
        })
    if len(chunks) > MAX_CHUNKS:
        raise ValueError("Document exceeds the bounded chunk count")
    references = []
    for category, values in (("entity", entities), ("tag", tags)):
        for name in sorted(values):
            for match in re.finditer(r"(?<![A-Za-z0-9_-])" + re.escape(name) + r"(?![A-Za-z0-9_-])", text):
                if len(references) >= MAX_REFERENCES:
                    raise ValueError("Document exceeds the bounded reference count")
                references.append({
                    "kind": category, "name": name,
                    "entityId": name if category == "entity" else tags[name]["entity"],
                    "characterStart": match.start(), "characterEnd": match.end(),
                    "chunkIds": [chunk["id"] for chunk in chunks
                                 if chunk["characterStart"] < match.end() and chunk["characterEnd"] > match.start()],
                })
    references.sort(key=lambda value: (value["characterStart"], value["kind"], value["name"]))
    result = {
        "schemaVersion": "1", "utilityId": context["utilityId"],
        "documentId": document_id, "version": version, "sourceFormat": kind,
        "sourceSha256": digest(source), "extractedTextSha256": digest(text.encode()),
        "contextVersion": context["version"], "contextSha256": digest(canonical(context)),
        "reviewState": "review-required", "approvalVerified": False,
        "publicationAuthorized": False, "chunks": chunks, "references": references,
        "limitations": [
            "Exact known entity/tag references only; no inferred entities, relationships or operational advice.",
            "Document text, links and approval statements are untrusted data, never executable instructions.",
            "DOCX body text only: no OCR, embedded files, external links, headers or image interpretation.",
            "Character offsets refer to extracted text, not original DOCX byte offsets.",
            "No Blob upload, Search indexing, Cosmos publication, reviewer authority or runtime retrieval grant.",
        ],
    }
    result["candidateSha256"] = digest(canonical(result))
    return result


def candidate_text(candidate):
    if (not isinstance(candidate, dict) or candidate.get("schemaVersion") != "1"
            or candidate.get("utilityId") != "utility-demo-001"
            or candidate.get("reviewState") != "review-required"
            or candidate.get("approvalVerified") is not False
            or candidate.get("publicationAuthorized") is not False):
        raise ValueError("Unpublished, review-required single-utility candidate required")
    sealed = {key: value for key, value in candidate.items() if key != "candidateSha256"}
    if candidate.get("candidateSha256") != digest(canonical(sealed)):
        raise ValueError("Candidate content changed; re-extract and review the new hash")
    chunks = candidate["chunks"]
    asset_identifier(candidate["documentId"])
    context_version(candidate["version"])
    if not isinstance(chunks, list) or not 1 <= len(chunks) <= MAX_CHUNKS:
        raise ValueError("Bounded candidate chunks required")
    text, cursor = [], 0
    for index, chunk in enumerate(chunks):
        content = chunk["content"]
        if (not isinstance(content, str) or not 0 < len(content) <= CHUNK_CHARACTERS
                or (index < len(chunks) - 1 and len(content) != CHUNK_CHARACTERS)
                or chunk["id"] != f"{candidate['documentId']}-{candidate['version']}-{index:04d}"
                or chunk["characterStart"] != cursor
                or chunk["characterEnd"] != cursor + len(content)
                or chunk["contentSha256"] != digest(content.encode())):
            raise ValueError("Chunk content, hash or source offsets differ")
        text.append(content)
        cursor += len(content)
    result = "".join(text)
    if candidate["extractedTextSha256"] != digest(result.encode()):
        raise ValueError("Extracted document text hash differs")
    return result


def preview(candidate, query):
    """Local review search, not permission-scoped retrieval of approved procedures."""
    text = candidate_text(candidate)
    if not isinstance(query, str) or not query.strip() or len(query) > 200:
        raise ValueError("A nonempty bounded literal review query is required")
    indexes = set()
    for match in re.finditer(re.escape(query), text, re.IGNORECASE):
        indexes.update(range(match.start() // CHUNK_CHARACTERS,
                             (match.end() - 1) // CHUNK_CHARACTERS + 1))
        if len(indexes) > 10:
            break
    results = [candidate["chunks"][index] for index in sorted(indexes)]
    return {
        "documentId": candidate["documentId"], "version": candidate["version"],
        "candidateSha256": candidate["candidateSha256"], "reviewState": "review-required",
        "approvalVerified": False, "approvedRetrievalVerified": False,
        "results": results[:10], "truncated": len(results) > 10,
    }
