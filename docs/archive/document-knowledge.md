# WaterGuard - Document knowledge ingestion

*Cybersecurity investigation and response coordination for small water utilities.*

Archived design reference; commands below assume the repository root.

The first source slice extracts bounded UTF-8 Markdown/text or DOCX body text
into hash-bound, unpublished review candidates. It identifies only exact
existing asset IDs and tag names from the supplied context. It does not infer
new equipment, relationships, approval or operating instructions.

```powershell
python scripts\knowledge_documents.py extract `
  --source docs\archive\target-architecture.md --document-id target-architecture `
  --version 1.0.0 --context seed\context.json `
  --output .local\knowledge-target-architecture.json
python scripts\knowledge_documents.py preview `
  --source .local\knowledge-target-architecture.json --query tank-01 `
  --output .local\knowledge-target-architecture-preview.json
```

Each candidate retains the original byte hash, extracted-text hash, context
hash/version, chunk hashes and exact text-character offsets. A reference
crossing a chunk boundary cites both chunks. Text is untrusted data: embedded
approval claims, links and instructions cannot authorize publication.
DOCX parsing rejects DTD/entities and bounded ZIP expansion; images, headers,
embedded documents, PDF and OCR are not silently interpreted.

Preview is a local literal search with up to ten source-cited matches. It is
**not** approved procedure retrieval or an authorization mechanism. Candidates
are review-required, approval-unverified and publication-unauthorized; edits
invalidate their hash and require a new extraction/review artifact. No Azure
calls, model calls, grants or persistent store writes occur.

## Remaining reviewed publication and runtime retrieval gates

The current `approved-knowledge-v1` Search index is a foundation schema, not an
approved-document corpus. Do not upload these candidates directly into it or
reuse their text as reviewed Cosmos relationships.

Publication needs a defined authorized reviewer/publisher, independently
verified approval bound to the exact source/candidate/context versions, source
classification and access scope. An explicit versioned index/schema migration
must preserve immutable Blob sources, chunk citations and approved publication
metadata without changing the existing index in place. Cosmos publication
remains the separate reviewed semantic-context operation; not all document
chunks or KQL observations belong in Cosmos.

Runtime retrieval must independently enforce caller/utility/document access,
approved publication/version validity and source/hash citations. Its private
Blob/Search reader roles, configuration and actual live acceptance are not
enabled by this source slice. No reviewer authority, retention policy, new
runtime grant, publication, document-advisory answer or deployment is inferred.
Existing deployed cloud-only IQ remains unchanged; VMs/firewall stay parked,
case persistence stays off and Perception stays parked.

## Private web test surface

The Document review tab exposes transient extraction through the existing
assigned-reader authorization. The user selects an authorized Markdown, text or
DOCX source up to 128 KiB and supplies a document ID/version. The API reads the
existing pinned Cosmos context 1.0.0; it does not fall back to bundled seed data.
It returns hash-bound unreviewed chunks and exact known references. A literal
search runs in browser memory and displays up to ten cited chunks, not approved
guidance. Switching source inputs, signing out or expiry clears the current
result. Source text is never rendered as HTML or logged by the application.
No documents are saved to Blob, indexed in Search or written into Cosmos;
the browser holds the candidate only until the view is cleared/reloaded.
This does not admit a document corpus or change reviewer/publisher authority.
