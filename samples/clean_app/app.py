"""Small sample application that passes the pipeline checks."""
import json
import subprocess
import shlex

import httpx
import yaml


def run_report(name: str) -> str:
    if not name.isalnum():
        raise ValueError("report name must be alphanumeric")
    out = subprocess.run(["generate-report", shlex.quote(name)], capture_output=True, check=True, text=True)
    return out.stdout


def load_config(text: str) -> dict:
    return yaml.safe_load(text)


def load_profile(text: str) -> dict:
    return json.loads(text)


def fetch(url: str) -> httpx.Response:
    return httpx.get(url, timeout=5)
