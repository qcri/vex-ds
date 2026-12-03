NO | codemie-ai/codemie @ 780a7626 (2026-11-02) | HEAD poetry.lock pins pdfminer-six 20251230 / pdfplumber 0.11.9 (fixed)

# codemie-ai/codemie
HEAD poetry.lock pins pdfminer-six 20251230 / pdfplumber 0.11.9 (fixed). Its own PDFPlumberLoader (src/codemie/datasource/loader/binary/pdf_plumber_loader.py:21) calls pdfplumber directly (2 hops) and is used only in tests; file extraction uses NamedTemporaryFile (file_extraction_utils.py:166).
