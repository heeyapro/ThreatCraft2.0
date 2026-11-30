# ThreatCraft

## Run locally

Install Python 3.10+ and Graphviz (`dot` on PATH).

```sh
python -m pip install -r requirements-docker.txt
python run_web.py
```

Open http://127.0.0.1:8765. On Windows, `Start_ThreatCraft_Web.bat` also starts the server. Keep the terminal running; Ctrl+C stops it.

## Run with Docker (optional)

```sh
docker compose up --build
```

Open the same URL. For a containerized Ollama service, use `docker compose --profile ollama up --build`, then in another terminal `docker compose exec ollama ollama pull llama3.1:8b` (or your configured model). Select Ollama in the web settings.

## Workflow

Domain Selection → Start → Analysis Settings → Asset Mapping Configuration → Analysis Results. The results workspace contains Asset Mapping, Attack Paths, System-Level Review, Functional-Level Scenarios and Final Report tabs. The Asset Mapping and Attack Paths tabs share the Attack Graph and show details for the selected row below the table. Open Report or Open PDF opens the generated report in a separate browser tab.
Select Automotive, ICS or Enterprise, click Start, and upload a TM7 file. Enter Target Asset and Trust Boundary directly; exact matches are highlighted in the DFD. Asset mapping supports multiple categories, property selection, CWE counts and reset. Leave the Gemini/GPT API key blank for rule-based analysis only; provide a valid key or configure Ollama for AI analysis.

Drag diagram elements to adjust their display position, or drag the selected element’s corner handle to resize it. Fit width, Fit, Full screen and Reset layout are available. These visual changes do not modify the input TM7 or analysis data.

The Attack Graph is drawn directly as interactive SVG from the existing graph data; click an asset for details. The System-Level Review and Functional-Level Scenarios tabs contain the domain-specific AI results with summaries, selectable rows, and details. Results are saved in `web_output/<run ID>/` by default; a custom local Output Folder can be entered. HTML reports use their original visualization resources; some require Internet access. PDF conversion uses the existing backend method and requires the appropriate system dependencies.

`code/backend/` contains the original rule engines and threat libraries; `code/frontend/` contains the domain-specific mapping, path processing and AI analysis modules; `web/` contains the browser UI and server. `smoke_test.py` is the original backend test. Example TM7 inputs and reference material are included.
