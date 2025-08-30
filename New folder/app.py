import os
import time
import sqlite3
from datetime import datetime
from flask import Flask, request, render_template, jsonify, flash, redirect, url_for
from werkzeug.utils import secure_filename
import requests
from dotenv import load_dotenv

# Initialize Flask
app = Flask(__name__)
app.secret_key = 'supersecretkey'
app.config['UPLOAD_FOLDER'] = 'uploads'

# Ensure upload folder exists
if not os.path.exists(app.config['UPLOAD_FOLDER']):
    os.makedirs(app.config['UPLOAD_FOLDER'])

# Load environment variables
load_dotenv()
VT_API_KEY = os.getenv('VT_API_KEY')
if not VT_API_KEY:
    raise Exception("❌ VirusTotal API Key not found! Please set it in .env file.")
VT_HEADERS = {"x-apikey": VT_API_KEY}

# ----------- Helper Functions -----------

def scan_url_with_virustotal(url):
    scan_url = "https://www.virustotal.com/api/v3/urls"
    response = requests.post(scan_url, headers=VT_HEADERS, data={"url": url})

    if response.status_code == 401:
        return {"error": "Unauthorized. Check your VirusTotal API key."}
    elif response.status_code != 200:
        return {"error": f"VirusTotal scan failed. Status: {response.status_code}"}

    data_id = response.json()["data"]["id"]

    report_url = f"https://www.virustotal.com/api/v3/analyses/{data_id}"

    # Polling for analysis completion
    max_attempts = 10
    attempt = 0
    while attempt < max_attempts:
        report_response = requests.get(report_url, headers=VT_HEADERS)
        if report_response.status_code != 200:
            return {"error": "Failed to retrieve analysis report."}
        result = report_response.json()
        status = result.get("data", {}).get("attributes", {}).get("status")
        if status == "completed":
            scan_result = result.get("data", {}).get("attributes", {}).get("stats", {})
            malicious = scan_result.get("malicious", 0)
            harmless = scan_result.get("harmless", 0)
            return {
                "date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "type": "URL",
                "target": url,
                "status": "Completed",
                "result": f"Malicious: {malicious} | Clean: {harmless}",
                "malicious": malicious,
                "harmless": harmless
            }
        else:
            time.sleep(3)
            attempt += 1

    return {"error": "Analysis timed out. Please try again later."}

def save_scan_to_db(scan_type, target, status, result):
    conn = sqlite3.connect("viroscan.db")
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO scan_history (date, scan_type, target, status, result) VALUES (?, ?, ?, ?, ?)",
        (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), scan_type, target, status, result)
    )
    conn.commit()
    conn.close()

def save_report_to_db(name, target, email, issue):
    conn = sqlite3.connect("viroscan.db")
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO suspicious_reports (name, target, email, issue) VALUES (?, ?, ?, ?)",
        (name, target, email, issue)
    )
    conn.commit()
    conn.close()

# ----------- Routes -----------

@app.route('/')
def index():
    conn = sqlite3.connect("viroscan.db")
    cursor = conn.cursor()
    cursor.execute("SELECT id, date, scan_type, target, status, result FROM scan_history ORDER BY id DESC LIMIT 3")
    records = cursor.fetchall()
    conn.close()
    # Parse malicious count for each record
    parsed_records = []
    for record in records:
        malicious = 0
        if record[5]:
            parts = record[5].split('|')
            for part in parts:
                if 'Malicious:' in part:
                    try:
                        malicious = int(part.split(':')[1].strip())
                    except:
                        malicious = 0
        # Append a dict instead of tuple for easier template access
        parsed_records.append({
            'record': record,
            'malicious': malicious
        })
    return render_template('index.html', scan_history=parsed_records)

@app.route('/full-history')
def full_history():
    conn = sqlite3.connect("viroscan.db")
    cursor = conn.cursor()
    cursor.execute("SELECT id, date, scan_type, target, status, result FROM scan_history ORDER BY id DESC")
    records = cursor.fetchall()
    conn.close()
    # Parse malicious count for each record
    parsed_records = []
    for record in records:
        malicious = 0
        if record[5]:
            parts = record[5].split('|')
            for part in parts:
                if 'Malicious:' in part:
                    try:
                        malicious = int(part.split(':')[1].strip())
                    except:
                        malicious = 0
        parsed_records.append({
            'record': record,
            'malicious': malicious
        })
    return render_template('full_history.html', scan_history=parsed_records)

from flask import jsonify

@app.route('/scan-url', methods=['POST'])
def scan_url():
    url = request.form.get('url')
    result = scan_url_with_virustotal(url)

    scan_data = {
        "date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "type": "URL",
        "target": url,
        "status": "Completed" if 'result' in result else "Failed",
        "result": result.get("result", result.get("error", "Error during scan")),
        "malicious": result.get("malicious", 0),
        "harmless": result.get("harmless", 0)
    }

    save_scan_to_db(scan_data['type'], scan_data['target'], scan_data['status'], scan_data['result'])

    if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        # Return JSON response for AJAX requests
        return jsonify(scan_data)

    if 'result' in result:
        flash("✅ URL scanned successfully! Result: " + scan_data['result'], "url_scan")
    else:
        flash(f"❌ URL scan failed: {result.get('error', 'Unknown error')}", "url_scan")

    return redirect(url_for('index') + '#scan-section')

@app.route('/scan_file', methods=['POST'])
def scan_file():
    if 'file' not in request.files:
        flash("❌ No file part in the request.", "file_scan")
        return redirect(url_for('index') + '#scan-section')

    file = request.files['file']
    if file.filename == '':
        flash("⚠️ No file selected.", "file_scan")
        return redirect(url_for('index') + '#scan-section')

    filename = secure_filename(file.filename)
    file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
    file.save(file_path)

    # Fix for Windows path issue: use absolute path with forward slashes
    abs_file_path = os.path.abspath(file_path).replace("\\", "/")

    # Fix for Windows path issue: open file using raw string path
    raw_path = r"{}".format(abs_file_path)

    # Upload file to VirusTotal for scanning
    with open(raw_path, 'rb') as f:
        files = {'file': (filename, f)}
        response = requests.post('https://www.virustotal.com/api/v3/files', headers=VT_HEADERS, files=files)

    if response.status_code != 200:
        flash(f"❌ File scan failed. Status: {response.status_code}", "file_scan")
        return redirect(url_for('index') + '#scan-section')

    data = response.json()
    data_id = data.get('data', {}).get('id')
    file_hash = data.get('data', {}).get('attributes', {}).get('sha256')  # Extract SHA-256 hash

    if not data_id:
        flash("❌ Failed to get scan ID from VirusTotal.", "file_scan")
        return redirect(url_for('index') + '#scan-section')

    report_url = f"https://www.virustotal.com/api/v3/analyses/{data_id}"

    # Polling for analysis completion
    max_attempts = 10
    attempt = 0
    scan_result = None
    malicious = 0
    harmless = 0
    while attempt < max_attempts:
        report_response = requests.get(report_url, headers=VT_HEADERS)
        if report_response.status_code != 200:
            flash("❌ Failed to retrieve analysis report.", "file_scan")
            return redirect(url_for('index') + '#scan-section')
        result = report_response.json()
        status = result.get("data", {}).get("attributes", {}).get("status")
        if status == "completed":
            scan_stats = result.get("data", {}).get("attributes", {}).get("stats", {})
            malicious = scan_stats.get("malicious", 0)
            harmless = scan_stats.get("harmless", 0)
            scan_result = f"Malicious: {malicious} | Clean: {harmless}"
            break
        else:
            time.sleep(3)
            attempt += 1

    if scan_result is None:
        flash("❌ Analysis timed out. Please try again later.", "file_scan")
        return redirect(url_for('index') + '#scan-section')

    scan_data = {
        "date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "type": "File",
        "target": filename,
        "file_hash": file_hash,  # Store the SHA-256 hash
        "status": "Completed",
        "result": scan_result,
        "malicious": malicious,
        "harmless": harmless
    }

    # Save scan data including file_hash in the database
    conn = sqlite3.connect("viroscan.db")
    cursor = conn.cursor()
    # Check if scan_history table has file_hash column, else fallback to storing in result
    try:
        cursor.execute("INSERT INTO scan_history (date, scan_type, target, file_hash, status, result) VALUES (?, ?, ?, ?, ?, ?)",
                       (scan_data['date'], scan_data['type'], scan_data['target'], scan_data['file_hash'], scan_data['status'], scan_data['result']))
    except sqlite3.OperationalError:
        # If file_hash column does not exist, store file_hash in result field appended
        result_with_hash = scan_data['result'] + f" | SHA256: {scan_data['file_hash']}"
        cursor.execute("INSERT INTO scan_history (date, scan_type, target, status, result) VALUES (?, ?, ?, ?, ?)",
                       (scan_data['date'], scan_data['type'], scan_data['target'], scan_data['status'], result_with_hash))
    conn.commit()
    conn.close()

    flash("✅ File scanned successfully! Result: " + scan_data['result'], "file_scan")
    return redirect(url_for('index') + '#scan-section')

@app.route('/report', methods=['POST'])
def report():
    name = request.form.get('name')
    target = request.form.get('target')
    email = request.form.get('email')
    issue = request.form.get('message')

    if name and target and email and issue:
        save_report_to_db(name, target, email, issue)
        flash("Your report has been submitted successfully!", "report")
    else:
        flash("Please fill in all fields.", "report")

    return redirect(url_for('index') + "#contact")


# ----------- Run App -----------

@app.route('/scan_report/<int:scan_id>')
def scan_report(scan_id):
    def fetch_virustotal_file_details(file_hash):
        url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
        response = requests.get(url, headers=VT_HEADERS)
        if response.status_code != 200:
            return {}
        data = response.json().get("data", {}).get("attributes", {})
        # Extract relevant fields with fallback to None
        return {
            "md5": data.get("md5"),
            "sha1": data.get("sha1"),
            "sha256": data.get("sha256"),
            "ssdeep": data.get("ssdeep"),
            "tlsh": data.get("tlsh"),
            "file_type": data.get("type_description"),
            "source": data.get("meaningful_name"),
            "magic": data.get("magic"),
            "trid": data.get("trid", {}).get("file_type", None) if data.get("trid") else None,
            "magika": data.get("magik", None),  # Note: field name might differ
            "file_size": data.get("size")
        }

    def fetch_virustotal_url_details(url_id):
        url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        response = requests.get(url, headers=VT_HEADERS)
        if response.status_code != 200:
            return {}
        data = response.json().get("data", {}).get("attributes", {})
        # Extract relevant URL details
        return {
            "last_final_url": data.get("last_final_url"),
            "reputation": data.get("reputation"),
            "categories": data.get("categories"),
            "last_analysis_stats": data.get("last_analysis_stats"),
            "last_analysis_results": data.get("last_analysis_results")
        }

    conn = sqlite3.connect("viroscan.db")
    cursor = conn.cursor()
    cursor.execute("SELECT id, date, scan_type, target, status, result FROM scan_history WHERE id = ?", (scan_id,))
    record = cursor.fetchone()
    conn.close()
    if record is None:
        return "Scan report not found", 404
    # Convert tuple to dict for template usage
    scan_dict = {
        'id': record[0],
        'date': record[1],
        'scan_type': record[2],
        'target': record[3],
        'status': record[4],
        'result': record[5]
    }
    # Parse malicious and harmless counts from result string
    malicious = 0
    harmless = 0
    file_hash = None
    if scan_dict['result']:
        parts = scan_dict['result'].split('|')
        for part in parts:
            if 'Malicious:' in part:
                try:
                    malicious = int(part.split(':')[1].strip())
                except:
                    malicious = 0
            elif 'Clean:' in part:
                try:
                    harmless = int(part.split(':')[1].strip())
                except:
                    harmless = 0
            elif 'SHA256:' in part:
                try:
                    file_hash = part.split(':')[1].strip()
                except:
                    file_hash = None
    scan_dict['malicious'] = malicious
    scan_dict['harmless'] = harmless

    # Determine file hash to query VirusTotal
    if not file_hash:
        # Fallback: check if target looks like a hash
        target = scan_dict.get('target')
        if target:
            if len(target) == 64 and all(c in '0123456789abcdefABCDEF' for c in target):
                file_hash = target.lower()
            elif len(target) == 32 and all(c in '0123456789abcdefABCDEF' for c in target):
                file_hash = target.lower()

    # Fetch file or URL details from VirusTotal
    file_details = {}
    url_details = {}
    if scan_dict['scan_type'].lower() == 'file' and file_hash:
        file_details = fetch_virustotal_file_details(file_hash)
    elif scan_dict['scan_type'].lower() == 'url':
        # For URL, encode target to URL ID format used by VirusTotal (base64 without padding)
        import base64
        url_id = base64.urlsafe_b64encode(scan_dict['target'].encode()).decode().rstrip("=")
        url_details = fetch_virustotal_url_details(url_id)

    # Merge file details into scan_dict with fallback to None
    scan_dict.update({
        "md5": file_details.get("md5"),
        "sha1": file_details.get("sha1"),
        "sha256": file_details.get("sha256"),
        "ssdeep": file_details.get("ssdeep"),
        "tlsh": file_details.get("tlsh"),
        "file_type": file_details.get("file_type"),
        "source": file_details.get("source"),
        "magic": file_details.get("magic"),
        "trid": file_details.get("trid"),
        "magika": file_details.get("magika"),
        "file_size": file_details.get("file_size"),
        "url_last_final_url": url_details.get("last_final_url"),
        "url_reputation": url_details.get("reputation"),
        "url_categories": url_details.get("categories"),
        "url_last_analysis_stats": url_details.get("last_analysis_stats"),
        "url_last_analysis_results": url_details.get("last_analysis_results")
    })

    return render_template('report_detail.html', scan=scan_dict)

from flask import send_file
import io

@app.route('/download_report/<int:scan_id>')
def download_report(scan_id):
    conn = sqlite3.connect("viroscan.db")
    cursor = conn.cursor()
    cursor.execute("SELECT result FROM scan_history WHERE id = ?", (scan_id,))
    record = cursor.fetchone()
    conn.close()
    if record is None:
        return "Report not found", 404
    report_content = record[0]
    # Create a BytesIO stream and write the report content
    buffer = io.BytesIO()
    buffer.write(report_content.encode('utf-8'))
    buffer.seek(0)
    return send_file(buffer, as_attachment=True, download_name=f"scan_report_{scan_id}.txt", mimetype='text/plain')

@app.route('/rescan/<int:scan_id>')
def rescan(scan_id):
    # Implement rescan logic here, for now just redirect to index or show a message
    flash(f"Rescan requested for scan ID {scan_id}. Feature not implemented yet.", "info")
    return redirect(url_for('index'))

@app.route('/login')
def login():
    """Render the login page"""
    return render_template('login.html')

@app.route('/login', methods=['POST'])
def login_post():
    """Handle login form submission (placeholder)"""
    flash("Login functionality not implemented yet", "info")
    return redirect(url_for('index'))

@app.route('/signup', methods=['POST'])
def signup_post():
    """Handle signup form submission (placeholder)"""
    flash("Signup functionality not implemented yet", "info")
    return redirect(url_for('index'))

@app.route('/forgot_password')
def forgot_password():
    """Render forgot password page (placeholder)"""
    return "Forgot password page - Not implemented yet"

@app.route('/google_login')
def google_login():
    """Google login (placeholder)"""
    flash("Google login not implemented yet", "info")
    return redirect(url_for('login'))

@app.route('/facebook_login')
def facebook_login():
    """Facebook login (placeholder)"""
    flash("Facebook login not implemented yet", "info")
    return redirect(url_for('login'))

@app.route('/twitter_login')
def twitter_login():
    """Twitter login (placeholder)"""
    flash("Twitter login not implemented yet", "info")
    return redirect(url_for('login'))

@app.route('/terms')
def terms():
    """Terms of service page (placeholder)"""
    return "Terms of Service - Not implemented yet"

@app.route('/privacy')
def privacy():
    """Privacy policy page (placeholder)"""
    return "Privacy Policy - Not implemented yet"

if __name__ == '__main__':
    app.run(debug=True)
