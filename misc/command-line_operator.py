#!/usr/bin/env python3
"""CLI helper for the Secure File Storage System.
Usage:  export GITHUB_TOKEN=...  ; python command-line_operator.py upload report.pdf
"""
import argparse
import getpass
import os
import sys

import requests

BASE = os.environ.get("SSFS_URL", "http://127.0.0.1:5000")
HEAD = {"Authorization": f"Bearer {os.environ.get('GITHUB_TOKEN', '')}"}


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    for c in ("upload", "retrieve", "download", "delete"):
        sub.add_parser(c).add_argument("target")
    a = p.parse_args()
    if not os.environ.get("GITHUB_TOKEN"):
        p.error("Set GITHUB_TOKEN before using the CLI.")
    if a.cmd == "download" and os.path.exists(a.target):
        p.error("Destination already exists. Download from an empty directory.")

    if a.cmd == "list":
        r = requests.get(f"{BASE}/file_list", headers=HEAD, timeout=30)
    elif a.cmd == "upload":
        pw = getpass.getpass("Encryption password: ")
        with open(a.target, "rb") as fh:
            r = requests.post(f"{BASE}/file_upload", headers=HEAD, data={"password": pw}, files={"file": fh}, timeout=60)
    elif a.cmd == "retrieve":
        pw = getpass.getpass("Password: ")
        r = requests.post(f"{BASE}/file_retrieve/{a.target}", headers=HEAD, data={"password": pw}, timeout=60)
    elif a.cmd == "download":
        r = requests.get(f"{BASE}/file_download/{a.target}", headers=HEAD, timeout=60)
        if r.ok:
            with open(a.target, "xb") as output:
                output.write(r.content)
            print("saved", a.target)
            return
    else:
        r = requests.delete(f"{BASE}/file_delete/{a.target}", headers=HEAD, timeout=30)
    print(r.status_code, r.text)
    sys.exit(0 if r.ok else 1)


if __name__ == "__main__":
    main()
