import os
import sys

import requests

API = "https://api.github.com"


def github_headers():
    # token from the environment variable GITHUB_TOKEN (never print it or return it in an answer)
    # without a token GitHub allows 60 requests per hour and no private repositories
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if not token:
        return {}
    return {"Authorization": f"Bearer {token}"}


def fetch_commit(owner, repo, sha):
    url = f"{API}/repos/{owner}/{repo}/commits/{sha}"
    response = requests.get(url, headers=github_headers(), timeout=10)
    response.raise_for_status()
    return response.json()


def fetch_file(owner, repo, sha, path):
    # full text of one file as it is after the commit (bytes, so line numbers stay the same)
    url = f"https://raw.githubusercontent.com/{owner}/{repo}/{sha}/{path}"
    response = requests.get(url, headers=github_headers(), timeout=10)
    response.raise_for_status()
    return response.content


def main():
    if len(sys.argv) != 4:
        print("Usage: python fetch_diff.py <owner> <repo> <sha>")
        print("Example: python fetch_diff.py oiibar commit-guard 610db04")
        sys.exit(1)

    owner, repo, sha = sys.argv[1], sys.argv[2], sys.argv[3]
    data = fetch_commit(owner, repo, sha)
    print("Message:", data["commit"]["message"])
    for f in data["files"]:
        print(f["filename"], f["status"])
        print(f.get("patch", "(no patch: binary or too large file)"))
        print()


if __name__ == "__main__":
    main()