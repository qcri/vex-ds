NO | Ajay2478/rag-document-assistant @ bcaa358 (2026-05-19) | Would be ideal 3 hops (backend/main.py:190-207: runtime_uploads/<file.filename>, no ext check, PDFPlumberLoader) but pins pdfminer.six==20251107 / pdfplumber==0.11.8 (fixed), and t

# Ajay2478/rag-document-assistant
Would be ideal 3 hops (backend/main.py:190-207: runtime_uploads/<file.filename>, no ext check, PDFPlumberLoader) but pins pdfminer.six==20251107 / pdfplumber==0.11.8 (fixed), and the first commit is 2025-12-05 (after the fix; the earlier unpinned `pdfplumber` resolves to 0.11.8+).
