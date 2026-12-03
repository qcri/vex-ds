NO (near miss) | rohan-uiuc/pdf-processor @ d2a601c (2025-01-17) | 2 hops (app -> unstructured partition_pdf hi_res -> pdfminer); needs Postgres (ARRAY columns), hi_res layout + PaddleOCR models; not runnable without sidecars

# rohan-uiuc/pdf-processor (clone ~/vexds-work/realapps/rohan-uiuc__pdf-processor; 42 commits 2024-12-08..2025-01-17)
App: Gradio UI, `demo.launch(server_name="0.0.0.0", server_port=7860, share=True)` (app.py:844-848), docker-compose.
Pins: requirements.txt unstructured==0.15.10, unstructured_inference==0.7.36; pdfminer.six, gradio, langchain unpinned
(commit-date resolution 2025-01: pdfminer 20240706 or 20231228, vulnerable).
Route: gr.File(file_types=[".pdf"]) (app.py:733-736) -> save_files (:50-100) copies Gradio uploads to
uploaded_files/<original name> only if the suffix is .pdf (:83) -> partition_pdf (:102) -> processors/pdf_processor.py:108-111
`unstructured.partition.pdf.partition_pdf(strategy="hi_res")` -> unstructured's pdfminer processing -> pdfminer. 2 hops.
(a) Pickle placement would have to use Gradio's own /upload endpoint (stores <tmp>/gradio/<sha>/<name> and returns the
path, as in docsifer, screen-pdfminer-saved-2026-11-12); the app's own copy keeps only .pdf.
Why NO: database.py:100-108 uses Postgres (default URL postgresql://...@supabase_default) with ARRAY columns, and hi_res
runs the layout model (unstructured_inference, HF download) and PaddleOCR; heavy and needs services at start. 2 hops anyway.
