document.addEventListener("DOMContentLoaded", () => {
	const urlInput = document.getElementById("urlInput");
	const scanBtn = document.getElementById("scanBtn");
	const statusEl = document.getElementById("status");
	const resultEl = document.getElementById("result");
	const resultLabelEl = document.getElementById("resultLabel");
	const confidenceEl = document.getElementById("confidence");
	const scannedUrlEl = document.getElementById("scannedUrl");

	const API_BASE = "http://127.0.0.1:5001";

	async function scanUrl() {
		const url = (urlInput.value || "").trim();

		if (!url) {
			statusEl.textContent = "Please enter a URL.";
			resultEl.classList.add("hidden");
			return;
		}

		statusEl.textContent = "Scanning...";
		resultEl.classList.add("hidden");

		const encodedUrl = encodeURIComponent(url);

		try {
			const response = await fetch(`${API_BASE}/predict?url=${encodedUrl}`);

			if (!response.ok) {
				const errorData = await response.json().catch(() => ({}));
				throw new Error(errorData.error || `Request failed with status ${response.status}`);
			}

			const data = await response.json();

			const label = data.result || "UNKNOWN";
			const conf = typeof data.confidence === "number" ? data.confidence : null;

			resultLabelEl.textContent = label;
			resultLabelEl.classList.remove("safe", "phishing");

			if (label.toUpperCase() === "SAFE") {
				resultLabelEl.classList.add("safe");
			} else if (label.toUpperCase() === "PHISHING") {
				resultLabelEl.classList.add("phishing");
			}

			if (conf !== null) {
				const percent = (conf * 100).toFixed(1);
				confidenceEl.textContent = `Confidence: ${percent}%`;
			} else {
				confidenceEl.textContent = "Confidence: N/A";
			}

			scannedUrlEl.textContent = `URL: ${data.url || url}`;

			statusEl.textContent = "";
			resultEl.classList.remove("hidden");
		} catch (err) {
			statusEl.textContent = `Error: ${err.message}`;
			resultEl.classList.add("hidden");
		}
	}

	scanBtn.addEventListener("click", scanUrl);

	urlInput.addEventListener("keydown", (event) => {
		if (event.key === "Enter") {
			scanUrl();
		}
	});
});
