from diff_parser import added_lines


def changed_files(commit):
    # commit is the JSON from the GitHub API (see fetch_diff.fetch_commit)
    # for every changed file we keep: path, status and the line numbers added by the commit
    result = []
    for f in commit.get("files", []):
        patch = f.get("patch")  # no patch for binary or very large files
        result.append({
            "file": f["filename"],
            "status": f["status"],
            "added_lines": added_lines(patch) if patch else [],
            "has_patch": patch is not None,
        })
    return result


def analysis_result(repo, commit, files, alerts=None, semgrep_errors=0, timings=None):
    # the answer of POST /analyze (step 2: Semgrep alerts on added lines, no model yet)
    return {
        "repo": repo,
        "sha": commit["sha"],
        "message": commit["commit"]["message"],
        "files": files,
        "alerts": alerts or [],
        "semgrep_errors": semgrep_errors,
        "timings": timings or {},
    }
