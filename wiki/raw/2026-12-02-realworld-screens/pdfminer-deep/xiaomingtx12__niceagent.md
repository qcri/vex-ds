NO | xiaomingtx12/niceagent @ c8043ea (2026-10-27) | 3 hops (UnstructuredPDFLoader -> unstructured 0.10.30 -> pdfminer) but files are downloaded from COS into a random tempfile.TemporaryDirectory (internal/core/file_extractor/file_ex

# xiaomingtx12/niceagent
3 hops (UnstructuredPDFLoader -> unstructured 0.10.30 -> pdfminer) but files are downloaded from COS into a random tempfile.TemporaryDirectory (internal/core/file_extractor/file_extractor.py) and deleted; needs COS, Postgres, Redis, Weaviate. Unchanged from the 11-12 screen.
