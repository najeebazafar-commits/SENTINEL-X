@echo off
REM SENTINEL-X 2.0 one-click launcher (Windows)
cd /d "%~dp0"
python -m pip install -q -r requirements.txt
python -m pytest -q
python -m streamlit run app.py
pause
