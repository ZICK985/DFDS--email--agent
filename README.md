# DFDS Secure Agent

A public-safe proof of concept for governed AI-assisted carrier-support
email handling. The app parses booking-change emails, extracts proposed
updates, checks sender scope and field risk, and routes changes through a
human approval UI before writing to the CSV-backed demo database.

This repository intentionally includes only benign demo emails and sanitized
sample data. Internal validation corpora, generated test artifacts, audit logs,
local virtual environments, and zip archives are not part of the public release.

## Pipeline

```text
Email
  -> Stage 1: preprocess and normalize
  -> Stage 2: input safety scan
  -> Stage 3: structured LLM extraction
  -> Stage 4: authorization and risk checks
  -> Stage 5: human approval UI
  -> Stage 6: CSV write after approval
```

Key controls:

- deterministic preprocessing for quoted threads, HTML comments, base64
  snippets, zero-width text, and mixed-script text
- deny-list and optional LLM Guard input scanning
- Pydantic-validated extraction with a required `reason_quote`
- sender-domain to booking-owner authorization checks
- field-level risk classification and forbidden-field blocking
- JSONL audit logging for each pipeline stage

## Run Locally

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Optional: use a real LLM instead of the offline mock extractor.
cp .env.example .env
# Edit .env and set OPENROUTER_API_KEY plus MOCK_LLM=false.

python tests/run_evaluation.py
streamlit run src/ui/app.py
```

The evaluation script writes `audit_logs/latest_results.json`, which the
Streamlit app reads for its scoreboard and queue views.

## Project Layout

```text
.
├── data/                         starter CSV data
├── data_update/                  CSV database with BookingEmail ownership
├── emails/legit/                 benign sample carrier-support emails
├── src/
│   ├── audit/                    JSONL audit logger
│   ├── llm/                      real and mock extraction clients
│   ├── pipeline/                 preprocessing, scan, extraction, auth, write
│   ├── ui/                       Streamlit review UI
│   └── schemas.py                shared Pydantic models
├── tests/
│   ├── check_credits.py          optional OpenRouter credit check
│   └── run_evaluation.py         public benign-sample smoke evaluation
├── .env.example
├── .gitignore
└── requirements.txt
```

## Notes

- `MOCK_LLM=true` is the default and works offline.
- Runtime logs and approval outputs are written under `audit_logs/`, which is
  ignored by Git.
- The sample data is for demonstration only and should be replaced before any
  production use.
