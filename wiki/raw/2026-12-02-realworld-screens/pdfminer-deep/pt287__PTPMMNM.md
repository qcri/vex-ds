NO | pt287/PTPMMNM @ 6d65839 (2026-05-14) | PDFPlumberLoader appears only in UI text (app.py:131,145,175); the parse is direct pdfplumber (rag_engine.py:259-264, 2 hops) on NamedTemporaryFile names (rag_engine.py:312-315); b

# pt287/PTPMMNM
PDFPlumberLoader appears only in UI text (app.py:131,145,175); the parse is direct pdfplumber (rag_engine.py:259-264, 2 hops) on NamedTemporaryFile names (rag_engine.py:312-315); backend.py:839-843 allows only .pdf/.docx. Pins pdfminer 20231228 / pdfplumber 0.11.4.
