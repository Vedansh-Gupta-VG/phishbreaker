import csv
import os
import traceback
from datetime import datetime, timezone

from flask import Flask, jsonify, render_template, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from src.config import Config
from src.predict import model_status, predict_url
from src.security import is_url_safe_to_fetch, normalize_url

limiter = Limiter(
    key_func=get_remote_address, default_limits=[Config.RATELIMIT_DEFAULT]
)


def create_app() -> Flask:
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config["SECRET_KEY"] = Config.SECRET_KEY
    app.config["DEBUG"] = Config.DEBUG

    if Config.RATELIMIT_ENABLED:
        limiter.init_app(app)
        app.config["RATELIMIT_STORAGE_URI"] = Config.RATELIMIT_STORAGE_URI
    else:
        limiter.enabled = False

    os.makedirs(Config.LOG_DIR, exist_ok=True)
    log_file = os.path.join(Config.LOG_DIR, "predictions.csv")
    if Config.LOG_PREDICTIONS and not os.path.exists(log_file):
        with open(log_file, "w", newline="", encoding="utf8") as f:
            csv.writer(f).writerow(
                [
                    "timestamp",
                    "url",
                    "label",
                    "model_prob",
                    "vt_score",
                    "safe_score",
                    "registered_domain",
                ]
            )

    def log_prediction(url: str, result: dict):
        if not Config.LOG_PREDICTIONS:
            return
        registered = result.get("features", {}).get("registered_domain", "")
        vt_score = (result.get("vt") or {}).get("vt_score")
        row = [
            datetime.now(timezone.utc).isoformat(),
            url,
            result.get("label"),
            result.get("model_prob"),
            vt_score,
            result.get("safe_score"),
            registered,
        ]
        try:
            with open(log_file, "a", newline="", encoding="utf8") as f:
                csv.writer(f).writerow(row)
        except OSError:
            pass

    def run_check(raw_url: str) -> dict:
        url = normalize_url(raw_url)
        if not url:
            raise ValueError("Please enter a URL.")
        if len(url) > 2048:
            raise ValueError("URL is too long.")

        safe, reason = is_url_safe_to_fetch(
            url, check_dns=Config.INCLUDE_NETWORK_FEATURES
        )
        if not safe:
            raise ValueError(f"This URL can't be checked: {reason}")

        out = predict_url(url, include_reputation=True)
        log_prediction(url, out)
        return out

    @app.get("/")
    def index():
        return render_template("index.html", status=model_status())

    @app.post("/api/check")
    @limiter.limit(Config.RATELIMIT_CHECK)
    def api_check():
        data = request.get_json(silent=True) or {}
        url = (data.get("url") or "").strip()
        if not url:
            return jsonify({"error": "No url provided"}), 400
        try:
            out = run_check(url)
            return jsonify(out)
        except ValueError as e:
            return jsonify({"error": str(e)}), 400
        except Exception as e:  # noqa: BLE001
            app.logger.error("Prediction failed: %s\n%s", e, traceback.format_exc())
            return jsonify({"error": "Internal error while analyzing the URL."}), 500

    @app.get("/api/health")
    def health():
        status = model_status()
        return jsonify(
            {
                "status": "ok" if status["loaded"] else "degraded",
                "model_loaded": status["loaded"],
                "model_error": status["error"],
            }
        ), (200 if status["loaded"] else 503)

    @app.errorhandler(429)
    def rate_limited(_e):
        return jsonify(
            {"error": "Too many requests - please slow down and try again shortly."}
        ), 429

    @app.errorhandler(404)
    def not_found(_e):
        return jsonify({"error": "Not found"}), 404

    @app.errorhandler(500)
    def server_error(_e):
        return jsonify({"error": "Internal server error"}), 500

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")), debug=Config.DEBUG)
