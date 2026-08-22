const form = document.getElementById("check-form");
const input = document.getElementById("url-input");
const submitBtn = document.getElementById("submit-btn");
const btnLabel = submitBtn.querySelector(".btn-label");
const btnSpinner = submitBtn.querySelector(".btn-spinner");
const errorBox = document.getElementById("error-box");
const resultSection = document.getElementById("result-section");

const GAUGE_CIRCUMFERENCE = 2 * Math.PI * 52; // matches r=52 in the SVG

function setLoading(loading) {
  submitBtn.disabled = loading;
  btnSpinner.hidden = !loading;
  btnLabel.textContent = loading ? "Checking..." : "Check URL";
}

function showError(message) {
  errorBox.textContent = message;
  errorBox.hidden = false;
}

function hideError() {
  errorBox.hidden = true;
  errorBox.textContent = "";
}

function scoreColor(score) {
  if (score >= 80) return "#34d399";
  if (score >= 50) return "#fbbf24";
  return "#f87171";
}

function renderResult(data) {
  resultSection.hidden = false;

  const label = document.getElementById("result-label");
  label.textContent = data.label;
  label.className = "result-label " + (data.label === "Phishing" ? "warn" : "safe");

  const score = typeof data.safe_score === "number" ? data.safe_score : 0;
  const gaugeFill = document.getElementById("gauge-fill");
  const offset = GAUGE_CIRCUMFERENCE * (1 - score / 100);
  gaugeFill.style.stroke = scoreColor(score);
  // reset then animate on next frame so the transition always fires
  gaugeFill.style.strokeDashoffset = GAUGE_CIRCUMFERENCE;
  requestAnimationFrame(() => {
    gaugeFill.style.strokeDashoffset = offset;
  });
  document.getElementById("gauge-score").textContent = Math.round(score);

  document.getElementById("metric-model").textContent =
    data.model_prob === null || data.model_prob === undefined
      ? "unavailable"
      : `${Math.round(data.model_prob * 100)}% phishing`;

  document.getElementById("metric-vt").textContent = data.vt
    ? `${Math.round((data.vt.vt_score || 0) * 100)}% suspicious`
    : "not available";

  document.getElementById("metric-domain").textContent =
    (data.features && data.features.registered_domain) || "-";

  const vtLink = document.getElementById("vt-link");
  if (data.vt && data.vt.permalink) {
    vtLink.href = data.vt.permalink;
    vtLink.hidden = false;
  } else {
    vtLink.hidden = true;
  }

  const grid = document.getElementById("features-grid");
  grid.innerHTML = "";
  const feats = data.features || {};
  Object.keys(feats)
    .filter((k) => !["domain", "registered_domain", "subdomain"].includes(k))
    .forEach((key) => {
      const item = document.createElement("div");
      item.className = "feature-item";
      item.innerHTML = `<span>${key}</span><span>${feats[key]}</span>`;
      grid.appendChild(item);
    });
}

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  hideError();
  const url = input.value.trim();
  if (!url) return;

  setLoading(true);
  try {
    const res = await fetch("/api/check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    const data = await res.json();
    if (!res.ok) {
      showError(data.error || "Something went wrong.");
      resultSection.hidden = true;
      return;
    }
    renderResult(data);
  } catch (err) {
    showError("Network error - please try again.");
  } finally {
    setLoading(false);
  }
});

// Clear selection on Escape or when clicking on empty background areas
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    window.getSelection().removeAllRanges();
  }
});

document.addEventListener("mousedown", (e) => {
  if (
    e.target === document.body ||
    e.target.classList.contains("bg-glow") ||
    e.target.classList.contains("container") ||
    e.target.tagName.toLowerCase() === "main"
  ) {
    window.getSelection().removeAllRanges();
  }
});
