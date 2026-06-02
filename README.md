<p align="center">
  <pre style="font-family: 'JetBrains Mono', 'Courier New', monospace; background: #0d0d0d; color: #00ff41; padding: 20px; border-radius: 8px; border: 1px solid #303030;">
╔══════════════════════════════════════════════════════════════╗
║           PENTEST GUIDE GENERATOR v2.0                       ║
║           Automated Recon & Exploitation Guide Engine          ║
╚══════════════════════════════════════════════════════════════╝
  </pre>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.10%2B-00ff41?style=flat-square&logo=python&logoColor=white&labelColor=0d0d0d&color=00ff41">
  <img src="https://img.shields.io/badge/django-5.0%2B-00ff41?style=flat-square&logo=django&logoColor=white&labelColor=0d0d0d&color=00ff41">
  <img src="https://img.shields.io/badge/license-MIT-00ff41?style=flat-square&labelColor=0d0d0d&color=00ff41">
  <img src="https://img.shields.io/badge/status-active-00ff41?style=flat-square&labelColor=0d0d0d&color=00ff41">
</p>

---

## Overview

**Pentest Guide Generator** is a Django-based web application that profiles target web applications and generates comprehensive penetration testing guides. It performs passive reconnaissance by fingerprinting the target's technology stack (CMS, frameworks, WAF, security headers) and outputs a structured, command-ready penetration testing methodology covering recon, vulnerability discovery, and exploitation.

> **Disclaimer:** This tool is for **authorized security testing and educational purposes only**. Unauthorized use against targets you do not own is illegal.

---

## Features

- **Target Profiling** — Scans any domain/IP and extracts server type, CMS, JS frameworks, WAF, security headers, and HTTP status
- **Comprehensive Guide Generation** — Produces a full pentest methodology with ready-to-run commands
- **Terminal-Style UI** — Matrix rain animation, boot sequence, loading bars, typing effects
- **Copy-to-Clipboard** — One-click copy of the entire generated guide
- **Scan History** — All scans are stored in a database with timestamps
- **Extensible Architecture** — Modular service layer for profiling and LLM integration

---

## Tech Stack

| Layer   | Technology                         |
| ------- | ---------------------------------- |
| Backend | Django 5.0, Python 3.10+           |
| Frontend | HTML5, CSS3, Vanilla JavaScript    |
| Database | SQLite (default, swappable)        |
| Profiling | requests, BeautifulSoup4           |
| AI      | OpenAI API (optional integration)  |

---

## Directory Structure

```
pentest-guide-generator/
├── manage.py                  # Django management script
├── requirements.txt           # Python dependencies
├── db.sqlite3                 # SQLite database (auto-created)
├── pentest_guide/             # Django project settings
│   ├── settings.py            # App configuration
│   ├── urls.py                # Root URL routing
│   ├── wsgi.py                # WSGI entry point
│   └── asgi.py                # ASGI entry point
├── scanner/                   # Main application
│   ├── views.py               # Request handlers (index, generate)
│   ├── models.py              # ScanHistory model
│   ├── urls.py                # App-level URL routing
│   ├── admin.py               # Django admin registration
│   ├── apps.py                # App configuration
│   ├── tests.py               # Unit tests
│   ├── services/              # Business logic layer
│   │   ├── profiler.py        # Target profiling (HTTP, CMS, WAF detection)
│   │   └── llm_service.py     # Guide generation engine
│   └── templates/scanner/     # HTML templates
│       └── index.html         # Main terminal UI
├── static/                    # Static assets
│   ├── css/
│   │   └── style.css          # Terminal-themed styles
│   └── js/
│       └── script.js          # UI logic, animations, API calls
└── templates/                 # Global templates directory
```

---

## Installation

### Prerequisites

- Python 3.10 or higher
- pip (Python package manager)
- Git

### Setup

```bash
# Clone the repository
git clone  https://github.com/Ruushy/SahalHadiye.git
cd pentest-guide-generator

# Create a virtual environment
python -m venv venv

# Activate it
# Windows:
venv\Scripts\activate
# Linux/macOS:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Run database migrations
python manage.py migrate

# Create a superuser (optional, for admin panel)
python manage.py createsuperuser

# Start the development server
python manage.py runserver
```

Open your browser and navigate to `http://127.0.0.1:8000`.

---

## Usage

1. Enter a target domain or IP in the terminal-style input field (e.g., `example.com`)
2. Press **Enter** or click **[ EXECUTE ]**
3. Watch the live progress bar as the engine profiles the target
4. Receive a full penetration testing guide organized into phases:
   - **Target Intelligence** — CMS, frameworks, WAF, security headers
   - **Phase 1: Passive Reconnaissance** — Google Dorks, Shodan, Wayback Machine, Certificate Transparency, DNS, WHOIS
   - **Phase 2: Active Reconnaissance** — Subdomain enumeration, port scanning, directory fuzzing, parameter fuzzing, JS analysis
   - **Phase 3: Vulnerability Discovery** — SQLi, XSS, Command Injection, LFI/RFI, SSRF, IDOR, Open Redirect, File Upload Bypass, Rate Limiting, Nuclei
   - **Toolbox Summary** — Quick reference of recommended tools per category
5. Click **[ COPY_TO_CLIPBOARD ]** to copy the full guide
6. Click **[ NEW_SCAN ]** to start over

---

## Example Output

```
╔══════════════════════════════════════════════╗
║           TARGET INTELLIGENCE                ║
╚══════════════════════════════════════════════╝

  [+] Domain  : example.com
  [+] Server  : NGINX
  [+] CMS     : WordPress
  [+] WAF     : Cloudflare

  ── Technologies ──
  ├── Server: nginx/1.24.0
  ├── CMS: WordPress
  ├── JS Framework: React
  └── Security Header: HSTS

╔══════════════════════════════════════════════╗
║     PHASE 1: PASSIVE RECONNAISSANCE          ║
╚══════════════════════════════════════════════╝
  ...
```

---

## API Endpoints

| Method | Endpoint      | Description                     |
| ------ | ------------- | ------------------------------- |
| GET    | `/`           | Main terminal UI                |
| POST   | `/generate/`  | Submit target, receive guide    |

### POST `/generate/`

**Request:**
```json
{
  "target": "example.com"
}
```

**Response:**
```json
{
  "guide": "╔═════════════════════════════..."
}
```

---

## Models

### ScanHistory

| Field           | Type       | Description                    |
| --------------- | ---------- | ------------------------------ |
| `target`        | CharField  | Target URL/IP (max 500 chars)  |
| `generated_guide` | TextField | Full generated pentest guide   |
| `created_at`    | DateTimeField | Auto-set on creation        |

---

## Development

### Running Tests

```bash
python manage.py test scanner
```

### Adding a New Detection Module

1. Create a new function in `scanner/services/profiler.py`
2. Call it from `profile_target()` and add the result to the profile dict
3. Update `llm_service.py` to render the new data in the guide output

### Customizing the UI

- **Styles:** Edit `static/css/style.css` (CSS variables in `:root` control the terminal theme)
- **Animations:** Edit `static/js/script.js` (boot sequence, loading statuses, typing speed)
- **Templates:** Edit `scanner/templates/scanner/index.html`

---

## Dependencies

```
django>=5.0,<6.0
requests>=2.32.0
beautifulsoup4>=4.14.0
openai>=2.0.0
```

---

## 

**Arkani**

<p align="left">
  <a href="https://youtube.com/@arkani659"><img src="https://img.shields.io/badge/YouTube-FF0000?style=flat-square&logo=youtube&logoColor=white"></a>
  <a href="https://github.com/Ruushy"><img src="https://img.shields.io/badge/GitHub-181717?style=flat-square&logo=github&logoColor=white"></a>
  <a href="https://t.me/hacking_akhlaaqyin"><img src="https://img.shields.io/badge/Telegram-2CA5E0?style=flat-square&logo=telegram&logoColor=white"></a>
  <a href="https://discord.gg/55GhmhcSY"><img src="https://img.shields.io/badge/Discord-5865F2?style=flat-square&logo=discord&logoColor=white"></a>
  <a href="https://instagram.com/arkani659"><img src="https://img.shields.io/badge/Instagram-E4405F?style=flat-square&logo=instagram&logoColor=white"></a>
  <a href="https://ruushy.github.io/protfolio/"><img src="https://img.shields.io/badge/Portfolio-00ff41?style=flat-square&logo=aboutdotme&logoColor=white"></a>
</p>

---



---

<p align="center">
  <sub>Built with ❤️ for the security community</sub>
  <br>
  <sub>For authorized security testing and educational purposes only.</sub>
</p>
