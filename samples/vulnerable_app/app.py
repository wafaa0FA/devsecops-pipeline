"""Deliberately weak sample application used to test the pipeline. Never deploy this file."""
import pickle
import subprocess

import requests
import yaml

API_TOKEN = "ghp_SYNTHETIC0PLACEHOLDER0000"  # sample secret for the scanner test


def run_report(name):
    return subprocess.run("generate-report " + name, shell=True, capture_output=True)


def load_profile(blob):
    return pickle.loads(blob)


def load_config(text):
    return yaml.load(text)


def calculate(expr):
    return eval(expr)


def fetch(url):
    return requests.get(url, verify=False, timeout=5)
