# TRUST TRACE – AI-Powered Digital Scam Investigation and Intelligence Platform
**Tagline:** Don't Just Detect Scams. Trace Them.

## Architecture Overview (Through Phase 2)
- **IDE / Code Editor:** Visual Studio Code (`.vscode/` preconfigured)
- **Frontend:** HTML5, CSS3, JavaScript, Bootstrap 5 (`templates/`, `static/`)
- **Backend:** Python 3, Flask (`app.py`, `config.py`, `routes/`, `detector/`)
- **Machine Learning:** Scikit-learn `RandomForestClassifier`, Pandas, NumPy, Joblib (`detector/url_features.py`, `detector/train_url_model.py`, `models/`)
- **Database:** SQLite (`database/db_manager.py` -> `database/trust_trace.db`)

## Quick Start (Windows)
1. Open the extracted `TRUST_TRACE_Phase2` folder in Visual Studio Code.
2. Create and activate a virtual environment:
   ```powershell
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   ```
3. Install dependencies:
   ```powershell
   pip install -r requirements.txt
   ```
4. (Optional) Place your labeled CSV dataset at `datasets/phishing_urls.csv` (with `url` and `label` columns) and train the Random Forest model:
   ```powershell
   python -m detector.train_url_model
   ```
   *(A sample starter dataset `datasets/sample_urls.csv` is included so you can test training immediately.)*
5. Run the Flask server:
   ```powershell
   python app.py
   ```
6. Open `http://127.0.0.1:5000` in your browser.
