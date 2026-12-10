"""Build a static copy of the dashboard for GitHub Pages.

The Python backend is not rewritten: its source is zipped into the site and run in
the visitor's browser by Pyodide (see static/js/pyodide-bridge.js).

    python scripts/build_static.py            # -> _site/
    python scripts/build_static.py --out DIR

Needs Flask installed (to render the page) and network access to PyPI (to download
the pure-Python wheels Flask needs inside Pyodide).
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

PY_SOURCES = ["app.py", "config.py", "pipeline.py", "common", "database", "detection", "evaluation", "simulator"]
# Pure-Python wheels Flask needs; markupsafe comes from the Pyodide distribution.
WHEELS = ["flask==3.1.*", "werkzeug==3.1.*", "jinja2==3.1.*", "itsdangerous==2.2.*", "click==8.1.*", "blinker==1.9.*"]


def zip_app(dest):
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zf:
        for item in PY_SOURCES:
            path = os.path.join(ROOT, item)
            files = [path] if os.path.isfile(path) else [
                os.path.join(d, f) for d, dirs, fs in os.walk(path)
                if (dirs.__setitem__(slice(None), [x for x in dirs if x != "__pycache__"]) or True) for f in fs]
            for f in files:
                if f.endswith((".py", ".sql")):
                    zf.write(f, os.path.relpath(f, ROOT).replace(os.sep, "/"))
        # templates are only needed because create_app() registers the page routes
        for name in os.listdir(os.path.join(ROOT, "templates")):
            zf.write(os.path.join(ROOT, "templates", name), "templates/" + name)


def download_wheels(dest):
    subprocess.run([sys.executable, "-m", "pip", "download", "--quiet", "--no-deps", "--only-binary=:all:",
                    "--python-version", "3.12", "--implementation", "py", "-d", dest, *WHEELS], check=True)
    wheels = sorted(f for f in os.listdir(dest) if f.endswith("-none-any.whl"))
    if len(wheels) != len(WHEELS):
        raise SystemExit(f"expected {len(WHEELS)} pure-Python wheels, got {wheels}")
    return wheels


PAGES = {                      # output file -> (Flask route, the page's own script)
    "index.html": ("/", "live.js"),
    "analysis.html": ("/analysis", "dashboard.js"),
}


def render_page(client, route, script):
    html = client.get(route).get_data(as_text=True)
    html = html.replace('"/static/', '"static/')                     # site is served from a sub-path
    html, n = re.subn(rf'<script src="static/js/{re.escape(script)}"></script>',
                      f'<script src="static/js/pyodide-bridge.js" data-app="{script}"></script>', html)
    if n != 1:
        raise SystemExit(f"could not find the {script} script tag in {route}")
    return html.replace(">Simulated data</span>", ">Simulated data &middot; runs in your browser</span>")                .replace(">Simulated network</span>", ">Simulated network &middot; runs in your browser</span>")


def render_pages():
    from app import create_app
    with tempfile.TemporaryDirectory() as tmp:
        client = create_app(os.path.join(tmp, "build.db")).test_client()
        return {name: render_page(client, route, script) for name, (route, script) in PAGES.items()}


def build(out):
    if os.path.isdir(out):
        shutil.rmtree(out)
    os.makedirs(os.path.join(out, "pyapp"))
    shutil.copytree(os.path.join(ROOT, "static"), os.path.join(out, "static"))
    for name, html in render_pages().items():
        with open(os.path.join(out, name), "w", encoding="utf-8") as fh:
            fh.write(html)
    zip_app(os.path.join(out, "pyapp", "rbs_app.zip"))
    wheels = download_wheels(os.path.join(out, "pyapp"))
    with open(os.path.join(out, "pyapp", "manifest.json"), "w", encoding="utf-8") as fh:
        json.dump({"app": "rbs_app.zip", "wheels": wheels}, fh, indent=2)
    open(os.path.join(out, ".nojekyll"), "w").close()
    print(f"static site written to {out}: app + {len(wheels)} wheels")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(ROOT, "_site"))
    build(os.path.abspath(ap.parse_args().out))
