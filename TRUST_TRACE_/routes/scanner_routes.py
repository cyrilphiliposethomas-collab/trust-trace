from urllib.parse import urlparse
from flask import Blueprint, render_template, request, redirect, url_for, flash
from detector.live_checker import check_live_website
from detector.rule_engine import analyze_url, analyze_message
from database.db_manager import save_scan_result, get_scan_by_id, get_all_scans

scanner_bp = Blueprint("scanner", __name__)


def _has_valid_domain_format(raw_input):
    url = raw_input.strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    host = urlparse(url).netloc.lower().split(":")[0]
    # Must contain at least one dot (e.g., example.com) and no spaces
    return bool(host) and "." in host and " " not in host


@scanner_bp.route("/")
def index():
    recent_scans = get_all_scans()[:5]
    return render_template("index.html", recent_scans=recent_scans)


@scanner_bp.route("/url-scanner", methods=["GET", "POST"])
def url_scanner():
    if request.method == "POST":
        target_url = request.form.get("url_input", "").strip()
        if not target_url:
            flash("Please enter a valid website URL to investigate.", "danger")
            return redirect(url_for("scanner.url_scanner"))

        # Step 1: Check valid domain format & whether the site exists on the internet
        if not _has_valid_domain_format(target_url):
            flash(f"No site is available in this name ('{target_url}'). Please enter a valid domain like example.com.", "warning")
            return redirect(url_for("scanner.url_scanner"))

        live_status = check_live_website(target_url)
        if not live_status["dns_resolved"] and not live_status["is_online"]:
            flash(f"No site is available in this name ('{target_url}'). The domain could not be found on the internet.", "warning")
            return redirect(url_for("scanner.url_scanner"))

        # Step 2: Site exists on the internet -> run multi-rule + ML investigation
        result = analyze_url(target_url, run_live_check=True)
        scan_id = save_scan_result("URL Scan", target_url, result)
        return redirect(url_for("scanner.scan_result", scan_id=scan_id))

    return render_template("url_scanner.html")


@scanner_bp.route("/message-scanner", methods=["GET", "POST"])
def message_scanner():
    if request.method == "POST":
        msg_type = request.form.get("message_type", "SMS")
        message_text = request.form.get("message_input", "").strip()
        if not message_text:
            flash("Please paste the SMS or Email content you want to analyze.", "danger")
            return redirect(url_for("scanner.message_scanner"))

        result = analyze_message(message_text)
        scan_id = save_scan_result(f"{msg_type} Scan", message_text, result)
        return redirect(url_for("scanner.scan_result", scan_id=scan_id))

    return render_template("message_scanner.html")


@scanner_bp.route("/results/<int:scan_id>")
def scan_result(scan_id):
    scan = get_scan_by_id(scan_id)
    if not scan:
        flash("Requested investigation report was not found.", "warning")
        return redirect(url_for("scanner.index"))
    return render_template("results.html", scan=scan)


@scanner_bp.route("/history")
def scan_history():
    scans = get_all_scans()
    return render_template("history.html", scans=scans)