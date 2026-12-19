#!/usr/bin/env bash
# SENTINEL-X 2.0 one-command launcher (Linux / WSL)
set -e
cd "$(dirname "$0")"
if [ ! -d .venv ]; then
  python3 -m venv .venv
fi
source .venv/bin/activate
pip install -q -r requirements.txt
python -m pytest -q
streamlit run app.py
