# Phishing URL Detection Website

This project is a complete end-to-end web application for detecting phishing URLs using a trained machine learning model (`rf_model.pkl`). It consists of a Flask backend API and a simple frontend that allows users to submit URLs and see whether they are classified as **SAFE** or **PHISHING**.

> **Note:** The model file `rf_model.pkl` is **not** included in this repository. You must provide it yourself under `backend/model/`.

---

## Project structure

```text
phishing_detector_website/
│
├── backend/
│   ├── app.py                  # Flask API
│   ├── model/
│   │   └── rf_model.pkl        # Your trained model (not tracked)
│   ├── utils/
│   │   └── feature_extractor.py
│   ├── requirements.txt
│
├── frontend/
│   ├── index.html              # Web UI
│   ├── style.css               # Styling
│   ├── script.js               # Frontend logic
│
├── model_training/
│   └── train_model.py          # Placeholder for training code
│
└── documentation/
		└── README.md               # This file
```

---

## 1. Backend setup

### 1.1. Create and activate a virtual environment (recommended)

From the `phishing_detector_website/backend` directory:

```bash
cd phishing_detector_website/backend

# Create virtual environment (macOS / Linux)
python3 -m venv .venv

# Activate it (zsh)
source .venv/bin/activate
```

### 1.2. Install backend dependencies

With the virtual environment activated, install the required packages from `requirements.txt`:

```bash
pip install --upgrade pip
pip install -r requirements.txt
```

This installs:

- `flask`
- `pandas`
- `scikit-learn`
- `tldextract`
- `joblib`
- `numpy`

### 1.3. Place the trained model file

Copy your trained model file `rf_model.pkl` into the `backend/model/` directory:

```text
phishing_detector_website/
	backend/
		model/
			rf_model.pkl   <-- place model here
```

The backend automatically loads this file at startup. If the file is missing or invalid, the `/predict` endpoint will respond with an error message instead of crashing.

---

## 2. Running the Flask server

From the `backend` directory (with the virtual environment activated):

```bash
cd phishing_detector_website/backend
source .venv/bin/activate  # if not already active
python app.py
```

The server will start on:

- **Host:** `0.0.0.0`
- **Port:** `5000`

So the base URL for the API on your machine is:

- `http://127.0.0.1:5000/`

### 2.1. Available endpoints

- `GET /`
	- Health check endpoint.
	- Returns: `"Phishing Detection API is running"`.

- `GET /predict?url=<URL_TO_CHECK>`
	- Example:
		- `http://127.0.0.1:5000/predict?url=https%3A%2F%2Fexample.com`
	- Returns JSON:
		```json
		{
			"url": "http://example.com",
			"prediction": 0,
			"result": "SAFE",
			"confidence": 0.97
		}
		```

- `POST /predict` with JSON body
	- Body example:
		```json
		{ "url": "http://example.com" }
		```
	- Returns the same JSON structure as above.

If the model cannot be loaded or prediction fails, the endpoint responds with a JSON error message and a relevant HTTP status code.

---

## 3. Frontend usage

The frontend is a static website that talks to the Flask API running on `http://127.0.0.1:5000`.

### 3.1. Opening the frontend

You have two simple options:

1. **Open directly in the browser**
	 - Navigate to the `frontend` folder in your file explorer.
	 - Open `index.html` with your browser (double-click).

	 > Note: Some browsers restrict `fetch` calls from `file://` pages. If you run into CORS or mixed content issues, use option 2 instead.

2. **Serve the frontend through a simple local server** (recommended)

	 From the project root `phishing_detector_website/`:

	 ```bash
	 cd phishing_detector_website/frontend
	 python3 -m http.server 8000
	 ```

	 Then open:

	 - `http://127.0.0.1:8000/index.html`

### 3.2. Using the UI

1. Make sure the Flask backend is running on `http://127.0.0.1:5000`.
2. Open the frontend as described above.
3. Enter a URL in the input box (e.g., `https://example.com`).
4. Click **"Scan URL"** or press **Enter**.
5. The page will display:
	 - **SAFE** (green) or **PHISHING** (red).
	 - Confidence (percentage).
	 - The scanned URL.

---

## 4. How the system works

### 4.1. Feature extraction

When a URL is sent to `/predict`, the backend imports `extract_features` from `backend/utils/feature_extractor.py`. This function:

- Parses the URL safely (handles missing schemes, malformed URLs, and empty strings).
- Computes a fixed set of numeric features, matching those used in model training:
	- `url_length`
	- `hostname_length`
	- `path_length`
	- `count_dots`
	- `count_hyphens`
	- `count_at`
	- `count_question`
	- `count_equal`
	- `count_digits`
	- `has_ip` (1 if the hostname is an IP address, else 0)
	- `has_https` (1 if HTTPS is detected, else 0)
	- `count_subdirs`
	- `tld_length` (top-level domain length)

The extractor is defensive by design:

- It never raises exceptions for bad input.
- It gracefully handles malformed URLs and empty strings.
- It always returns a complete feature dictionary.

### 4.2. Model prediction

Inside `backend/app.py`:

1. The model is loaded at startup using `joblib.load("backend/model/rf_model.pkl")`.
2. For each incoming URL:
	 - `extract_features(url)` is called.
	 - The features are ordered into a numeric vector for the model.
	 - `model.predict` is used to get the predicted class (0 or 1).
	 - If available, `model.predict_proba` is used to compute a confidence score.
3. The prediction is interpreted as:
	 - `0` → `"SAFE"`
	 - `1` → `"PHISHING"`

The JSON response returned to the frontend is:

```json
{
	"url": "http://example.com",
	"prediction": 0,
	"result": "SAFE",
	"confidence": 0.97
}
```

---

## 5. Model file and training

### 5.1. Model file (`rf_model.pkl`)

- The backend expects a **scikit-learn compatible model** stored with `joblib.dump` (or equivalent) as `rf_model.pkl`.
- It should be trained using the exact same feature set and order used in `feature_extractor.py`.
- Replace or update the model file as needed; the backend will pick up whatever is stored as `rf_model.pkl`.

### 5.2. Training script placeholder

- `model_training/train_model.py` is a **placeholder**.
- You can implement your data loading, feature engineering, model training, and `joblib.dump` logic there.
- Ensure that the training pipeline uses the exact same feature names and order as the runtime extractor.

---

## 6. Troubleshooting

- **Import errors (Flask, numpy, etc.)**
	- Make sure the virtual environment is activated and `pip install -r requirements.txt` has completed successfully.

- **Model not found / Model not available**
	- Confirm that `rf_model.pkl` is present in `backend/model/`.
	- Check file permissions and that the file is not corrupted.

- **CORS or network errors from the frontend**
	- Ensure the Flask server is running on `http://127.0.0.1:5000`.
	- If opening `index.html` directly from the file system causes issues, serve it via `python3 -m http.server` as described above.

- **Unexpected predictions**
	- Double-check that the model was trained with the same feature definitions.
	- Inspect the feature extractor if you previously changed it since training.

---

Happy phishing detection!
