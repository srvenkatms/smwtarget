"""Extract local review candidates and preview literal cited matches; never publish."""
import argparse
import json
from pathlib import Path
import sys
import zipfile
from xml.etree.ElementTree import ParseError

from defusedxml.common import DefusedXmlException

import lifecycle
import session_lifecycle

sys.path.insert(0, str(lifecycle.ROOT / "site"))
from target import knowledge


def source_path(value, max_bytes=knowledge.MAX_SOURCE_BYTES):
    path = Path(value).resolve()
    if not path.is_relative_to(lifecycle.ROOT.resolve()) or not path.is_file():
        raise ValueError("Source document must be an existing file inside this worktree")
    if path.stat().st_size > max_bytes:
        raise ValueError("Input exceeds its bounded source/candidate size")
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["extract", "preview"])
    parser.add_argument("--source", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--document-id")
    parser.add_argument("--version")
    parser.add_argument("--context", default="seed\\context.json")
    parser.add_argument("--query")
    args = parser.parse_args()
    try:
        source = source_path(args.source, 16 * 1024 * 1024 if args.operation == "preview"
                             else knowledge.MAX_SOURCE_BYTES)
        destination = session_lifecycle.safe_path(args.output).resolve()
        if (not destination.is_relative_to((lifecycle.ROOT / ".local").resolve())
                or destination.suffix.lower() != ".json"):
            raise ValueError("Review output must be a JSON file beneath this worktree's .local directory")
        if destination.exists():
            raise ValueError("Review output already exists; do not overwrite a reviewed artifact")
        if args.operation == "extract":
            kind = {".md": "markdown", ".txt": "text", ".docx": "docx"}.get(source.suffix.lower())
            if kind is None:
                raise ValueError("Unsupported source format; no implicit PDF/OCR conversion")
            context = json.loads(source_path(args.context).read_text(encoding="utf-8"))
            result = knowledge.extract(source.read_bytes(), kind, args.document_id, args.version, context)
        else:
            result = knowledge.preview(json.loads(source.read_text(encoding="utf-8")), args.query)
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open("x", encoding="utf-8") as stream:
            json.dump(result, stream, indent=2, allow_nan=False)
        print(json.dumps({
            "output": str(destination.relative_to(lifecycle.ROOT)),
            "documentId": result["documentId"], "version": result["version"],
            "chunks": len(result.get("chunks", [])), "references": len(result.get("references", [])),
            "previewMatches": len(result.get("results", [])),
            "approvalVerified": False, "published": False,
        }))
    except (ValueError, TypeError, KeyError, OSError, zipfile.BadZipFile, DefusedXmlException, ParseError) as error:
        print(f"BLOCKED: {error}", file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
