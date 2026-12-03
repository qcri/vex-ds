NO | 8pig/llm-ops @ 9b71e3b (2026-11-03) | Same LLMOps course template as niceagent: api/internal/core/file_extractor/file_extractor.py:43-45 writes into `tempfile.TemporaryDirectory()` (random, removed) from object storage

# 8pig/llm-ops
Same LLMOps course template as niceagent: api/internal/core/file_extractor/file_extractor.py:43-45 writes into `tempfile.TemporaryDirectory()` (random, removed) from object storage before UnstructuredPDFLoader. No attacker-known path.
