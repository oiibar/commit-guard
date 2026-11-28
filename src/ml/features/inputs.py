"""Steps 5.2-5.4: model input variants V0-V3, token lengths and truncation, the V3 leakage probe, and build_inputs()."""
from __future__ import annotations

import argparse
import re
import sys
from functools import cache, lru_cache
from pathlib import Path

import numpy as np
import pandas as pd

ML_ROOT = Path(__file__).resolve().parents[1]
for p in (ML_ROOT, ML_ROOT / "features", ML_ROOT / "labeling"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import utils
from context import extract
from labels import HUNK

STAGE = "[features/inputs]"
PHASE = "03_split_inputs"
FIG19 = "19_token_lengths.png"
CFG = utils.load_config()
IN = CFG["inputs"]
B = IN["budgets"]
LANG = {"python": "Python", "php": "PHP", "javascript": "JavaScript", "typescript": "TypeScript", "java": "Java"}
CVE = re.compile(r"CVE-\d{4}-\d+", re.I)
CWE = re.compile(r"CWE-\d+", re.I)
ALERT_COLS = ["alert_id", "file_change_id", "rule_id", "language", "message", "path", "start_line", "end_line",
              "label"]


def log(msg: str) -> None:
    print(f"{STAGE} {msg}", flush=True)


@cache
def tok():
    from transformers import AutoTokenizer
    return AutoTokenizer.from_pretrained(CFG["model"]["name"])


@lru_cache(maxsize=65536)
def short_len(text: str) -> int:
    return len(tok()(text, add_special_tokens=False)["input_ids"])


def n_tokens(text: str) -> int:
    return short_len(text) if len(text) < 4096 else len(tok()(text, add_special_tokens=False)["input_ids"])


def clip(text: str, n: int) -> str:
    if n <= 0:
        return ""
    width = 16 * n
    while True:
        part = text[:width]
        off = tok()(part, add_special_tokens=False, return_offsets_mapping=True)["offset_mapping"]
        whole = len(part) == len(text)
        if whole and len(off) <= n:
            return text
        if whole or len(off) > n + 64:
            return text[:off[n - 1][1]]
        width *= 4


@cache
def room() -> int:
    tags = sum(n_tokens(t) for t in ("[FUNC] ", " [DIFF] ", " [MSG] "))
    return CFG["model"]["max_len"] - 4 - tags - IN["safety"]


def budgets(n_a: int) -> dict[str, int]:
    left, out = room() - n_a, {}
    for k in IN["clipped_parts"]:
        out[k] = max(0, min(B[k], left))
        left -= out[k]
    return out


def mask_diff(diff: str, start: int, end: int, pad: int) -> tuple[str, int]:
    hunks, cur = [], None
    for ln in diff.split("\n"):
        m = HUNK.match(ln)
        if m:
            s, n = int(m[1]), int(m[2] or 1)
            cur = [s, s + max(n, 1) - 1, []]
            hunks.append(cur)
        elif cur is not None and not ln.startswith("\\"):
            cur[2].append(ln)
    dist = [max(0, h[0] - end, start - h[1]) for h in hunks]
    nearest = int(np.argmin(dist)) if hunks else -1
    keep = [h for i, (h, d) in enumerate(zip(hunks, dist)) if d > pad and i != nearest]
    return "\n".join(ln for h in keep for ln in h[2]), len(keep)


def mask_message(msg: str) -> str:
    return CWE.sub("CWE-ID", CVE.sub("CVE-ID", msg))


def file_diff(diff: str, path: str) -> str:
    if "diff --git " not in diff:
        return diff
    for sec in re.split(r"(?m)^diff --git ", diff):
        if sec.split("\n", 1)[0].endswith(f" b/{path}"):
            i = sec.find("\n@@")
            return "" if i < 0 else sec[i + 1:]
    return ""


def clip_around(text: str, row: int, n: int) -> str:
    if n_tokens(text) <= n:
        return text
    lines = text.split("\n")
    row = min(max(row, 0), len(lines) - 1)
    cost = [n_tokens(ln) + 1 for ln in lines]
    lo, hi, used = row, row, cost[row]
    grew = True
    while grew:
        grew = False
        for j in (lo - 1, hi + 1):
            if 0 <= j < len(lines) and used + cost[j] <= n:
                used += cost[j]
                lo, hi, grew = min(lo, j), max(hi, j), True
    return clip("\n".join(lines[lo:hi + 1]), n)


def function_without_snippet(ctx, start: int, end: int) -> tuple[str, int]:
    if not ctx.function_text:
        return "", 0
    lines, pad = ctx.function_text.split("\n"), CFG["context"]["snippet_pad"]
    a, b = max(start - pad, ctx.start) - ctx.start, min(end + pad, ctx.end) - ctx.start
    return "\n".join(lines[:a] + ["[ALERT]"] + lines[b + 1:]), a


def fits(text_a: str) -> bool:
    return n_tokens(text_a) <= room()


def head(rule_id: str, language: str, message: str) -> str:
    return f"rule: {rule_id} | lang: {language} | {message}"


def pair(variant: str, rule_id: str, language: str, message: str, ctx, diff: str, msg: str,
         start: int, end: int) -> tuple[str, str]:
    text_a = f"{head(rule_id, language, message)} [ALERT] {ctx.alert_snippet}"
    if not fits(text_a):
        off = min(CFG["context"]["snippet_pad"], start - 1)
        alert_lines = "\n".join(ctx.alert_snippet.split("\n")[off:off + end - start + 1])
        text_a = f"{head(rule_id, language, message)} [ALERT] {alert_lines}"
    if variant == "V0":
        return text_a, ""
    b = budgets(n_tokens(text_a))
    func, row = function_without_snippet(ctx, start, end)
    parts = ["[FUNC] " + clip_around(func, row, b["func"])]
    if variant == "V2":
        parts += ["[DIFF] " + clip(diff, b["diff"]), "[MSG] " + clip(msg, b["msg"])]
    elif variant == "V3":
        parts += ["[DIFF] " + clip(mask_message(mask_diff(diff, min(start, ctx.start), max(end, ctx.end), IN["mask_pad"])[0]), b["diff"]),
                  "[MSG] " + clip(mask_message(msg), b["msg"])]
    return text_a, " ".join(parts)


def build_inputs(request: dict, variant: str = IN["headline"]) -> list[dict]:
    """Model input for every alert of one backend request (README "ML interface"), same order."""
    msg = request.get("commit", {}).get("message", "")
    out = []
    for a in request.get("alerts", []):
        lang = LANG.get(a["language"].lower(), a["language"])
        ctx = extract(request.get("files", {}).get(a["file"]) or "", lang, a["start_line"], a["end_line"], a["file"])
        text_a, text_b = pair(variant, a["rule_id"], lang, a["message"], ctx, file_diff(request.get("diff", ""), a["file"]),
                              msg, a["start_line"], a["end_line"])
        out.append({"alert_id": a["alert_id"], "text_a": text_a, "text_b": text_b})
    return out


def load(interim: Path, processed: Path, limit: int | None) -> pd.DataFrame:
    alerts = pd.read_parquet(interim / "alerts_labeled.parquet", columns=ALERT_COLS)
    if limit:
        alerts = alerts.head(limit)
    df = alerts.merge(pd.read_parquet(processed / "split_v1.parquet", columns=["alert_id", "split"]),
                      on="alert_id", validate="one_to_one")
    df = df.merge(pd.read_parquet(interim / "context_v1.parquet"), on="alert_id", validate="one_to_one")
    files = pd.read_parquet(interim / "files_clean.parquet", columns=["file_change_id", "diff", "msg"],
                            filters=[("file_change_id", "in", list(set(df.file_change_id)))])
    df = df.merge(files, on="file_change_id", validate="many_to_one")
    assert len(df) == len(alerts), "join changed row count"
    return df


def build_variant(df: pd.DataFrame, variant: str) -> pd.DataFrame:
    pairs = [pair(variant, r.rule_id, r.language, r.message, r, r.diff, r.msg, r.start_line, r.end_line)
             for r in df.itertuples()]
    return pd.DataFrame({"alert_id": df.alert_id.values, "split": df.split.values, "label": df.label.values,
                         "text_a": [a for a, _ in pairs], "text_b": [b for _, b in pairs]})


def pair_lengths(v: pd.DataFrame) -> np.ndarray:
    b = v.text_b.tolist()
    enc = tok()(v.text_a.tolist(), b if any(b) else None, add_special_tokens=True)["input_ids"]
    return np.array([len(x) for x in enc])


def part_lengths(df: pd.DataFrame) -> pd.DataFrame:
    masked = [mask_diff(r.diff, min(r.start_line, r.start), max(r.end_line, r.end), IN["mask_pad"]) for r in df.itertuples()]
    return pd.DataFrame({
        "meta": [n_tokens(head(r.rule_id, r.language, r.message)) for r in df.itertuples()],
        "alert": df.alert_snippet.map(n_tokens),
        "func": [n_tokens(function_without_snippet(r, r.start_line, r.end_line)[0]) for r in df.itertuples()],
        "diff": df["diff"].map(n_tokens),
        "diff_masked": [n_tokens(mask_message(m)) for m, _ in masked],
        "msg": df.msg.map(n_tokens),
        "msg_masked": df.msg.map(lambda m: n_tokens(mask_message(m))),
        "hunks_left": [k for _, k in masked],
        "diff_masked_chars": [len(m) for m, _ in masked],
        "func_overlap": [overlap(m, f) for (m, _), f in zip(masked, df.function_text)],
    }, index=df.index)


def overlap(masked: str, function_text: str) -> float:
    old = {ln[1:].strip() for ln in masked.split("\n") if ln[:1] in (" ", "-") and ln[1:].strip()}
    return len(old & {ln.strip() for ln in function_text.split("\n")}) / len(old) if old else 0.0


def probe(df: pd.DataFrame, feats: pd.DataFrame) -> dict:
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import average_precision_score
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler

    y = (df.label == "TP").to_numpy()
    tr, va = (df.split == "train").to_numpy(), (df.split == "val").to_numpy()

    def ap(cols):
        m = make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000, random_state=IN["probe_seed"]))
        m.fit(feats.loc[tr, cols], y[tr])
        return average_precision_score(y[va], m.predict_proba(feats.loc[va, cols])[:, 1])

    cols = list(feats.columns)
    return {"base": float(y[va].mean()), "all": ap(cols), **{c: ap([c]) for c in cols}}


def figure(totals: dict[str, np.ndarray], after: dict[str, np.ndarray], cfg: dict) -> str:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from report import GRID, INK, MUTED, style

    cap, max_len = IN["hist_cap"], CFG["model"]["max_len"]
    fig, axes = plt.subplots(2, 2, figsize=(10, 6), sharex=True, facecolor="#fcfcfb")
    bins = np.linspace(0, cap, 65)
    for ax, (v, t) in zip(axes.flat, totals.items()):
        ax.hist(np.minimum(t, cap), bins=bins, color="#2a78d6", edgecolor="#fcfcfb", linewidth=1)
        ax.axvline(max_len, color=INK, linewidth=1)
        ax.set_title(f"{v}: {(t > max_len).mean():.1%} above {max_len} before clipping, "
                     f"{(after[v] > max_len).mean():.1%} after", loc="left", color=INK, fontsize=10)
        style(ax)
        ax.grid(axis="x", visible=False)
    for ax in axes[1]:
        ax.set_xlabel(f"tokens before clipping (sum of parts; last bin = {cap}+)", color=MUTED)
    for ax in axes[:, 0]:
        ax.set_ylabel("alerts", color=MUTED)
    worst = max(after, key=lambda k: (after[k] > max_len).mean())
    takeaway = (f"Before clipping, {max((t > max_len).mean() for t in totals.values()):.1%} of inputs in the longest "
                f"variant exceed {max_len} tokens; after per-part budgets at most {(after[worst] > max_len).mean():.1%} "
                f"({worst}) still do.")
    utils.save_figure(fig, FIG19, takeaway, cfg, phase=PHASE)
    plt.close(fig)
    return takeaway


def main(argv=None, interim: Path | None = None, processed: Path | None = None, docs: Path | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--limit", type=int, default=None, help="only the first N alerts")
    args = ap.parse_args(argv)
    interim = interim or utils.data_dir("interim", CFG)
    processed = processed or utils.data_dir("processed", CFG)
    docs = docs or utils.docs_dir(PHASE)

    full = load(interim, processed, args.limit)
    binary = full[full.label.isin(["TP", "FP"])].reset_index(drop=True)
    ok = np.array([fits(pair("V0", r.rule_id, r.language, r.message, r, "", "", r.start_line, r.end_line)[0])
                   for r in binary.itertuples()], dtype=bool)
    df, excluded = binary[ok].reset_index(drop=True), binary[~ok]
    excluded.assign(reason=f"alert lines do not fit in {CFG['model']['max_len']} tokens")[
        ["alert_id", "split", "label", "language", "rule_id", "start_line", "end_line", "reason"]].to_csv(
        processed / "inputs_excluded.csv", index=False)
    assert len(df) + len(excluded) + (~full.label.isin(["TP", "FP"])).sum() == len(full)
    log(f"{len(full):,} alerts, {len(full) - len(binary):,} AMBIGUOUS and {len(excluded):,} too long left out, "
        f"{len(df):,} kept")

    variants, after = {}, {}
    for v in IN["variants"]:
        variants[v] = build_variant(df, v)
        assert len(variants[v]) == len(df)
        variants[v].to_parquet(processed / f"inputs_{v}.parquet", index=False)
        after[v] = pair_lengths(variants[v])
        log(f"{v}: wrote inputs_{v}.parquet, {(after[v] > CFG["model"]["max_len"]).mean():.2%} above max_len")

    parts = part_lengths(df)
    parts["text_a"] = variants["V0"].text_a.map(n_tokens).to_numpy()
    parts["pad_dropped"] = [not a.endswith(s) for a, s in zip(variants["V0"].text_a, df.alert_snippet)]
    full_a = pd.Series([n_tokens(f"{head(r.rule_id, r.language, r.message)} [ALERT] {r.alert_snippet}")
                        for r in df.itertuples()], index=df.index)
    v1 = full_a + 4 + n_tokens("[FUNC] ") + parts.func
    tail = n_tokens(" [DIFF] ") + n_tokens(" [MSG] ")
    totals = {"V0": full_a + 2, "V1": v1, "V2": v1 + tail + parts["diff"] + parts.msg,
              "V3": v1 + tail + parts.diff_masked + parts.msg_masked}
    totals = {k: v.to_numpy() for k, v in totals.items()}
    takeaway = figure(totals, after, CFG)

    feats = pd.DataFrame({"diff_chars": parts.diff_masked_chars, "hunks_left": parts.hunks_left,
                          "diff_empty": (parts.diff_masked_chars == 0).astype(int),
                          "msg_chars": df.msg.map(lambda m: len(mask_message(m))),
                          "func_overlap": parts.func_overlap})
    feats_v2 = pd.DataFrame({"diff_chars": df["diff"].str.len(), "hunks": df["diff"].str.count(r"(?m)^@@ "),
                             "msg_chars": df.msg.str.len()})
    pr = {"V3": probe(df, feats), "V2": probe(df, feats_v2)}
    write_report(full, df, excluded, parts, totals, after, pr, takeaway, docs / "inputs_report.md")
    log(f"wrote {docs / 'inputs_report.md'}")


def write_report(full, df, excluded, parts, totals, after, pr, takeaway, out: Path) -> None:
    from report import pct, table

    max_len = CFG["model"]["max_len"]
    ccfg = CFG["context"]
    template = full.path.str.lower().str.endswith(tuple(IN["template_ext"]))
    cat = pd.Series(np.select([full.found, template, full.parse_error],
                              ["function", "template file", "parse error"], "top-level"), index=full.index)
    kinds = ["function", "top-level", "template file", "parse error"]
    cov = pd.crosstab(full.language, cat, margins=True, margins_name="all", normalize="index")
    src = full.found[~template].groupby(full.language[~template]).mean()
    src["all"] = full.found[~template].mean()
    n = full.language.value_counts()
    cov_rows = [[i, f"{n.get(i, len(full)):,}", *(pct(cov.loc[i].get(c, 0.0)) for c in kinds), pct(src.get(i))]
                for i in cov.index]

    over = lambda s, n: pct((s > n).mean())
    snippet_cut = ((parts.text_a + 4) > max_len).mean()
    eff = pd.DataFrame([budgets(n) for n in parts.text_a], index=parts.index)
    clipped = lambda raw, k: [B[k], over(raw, B[k]), pct((eff[k] < B[k]).mean()), pct((raw > eff[k]).mean())]
    trunc = [["rule + language + Semgrep message", B["meta"], over(parts.meta, B["meta"]), "-", "0.0% (never cut)"],
             ["alert snippet (lines ±3)", B["alert"], over(parts.alert, B["alert"]), "-",
              f"0.0% cut; {pct(parts.pad_dropped.mean())} keep only the alert lines (±3 dropped)"],
             ["enclosing function", *clipped(parts.func, "func")],
             ["diff, all hunks (V2)", *clipped(parts["diff"], "diff")],
             ["diff, masked (V3)", *clipped(parts.diff_masked, "diff")],
             ["commit message (V2)", *clipped(parts.msg, "msg")],
             ["commit message, masked (V3)", *clipped(parts.msg_masked, "msg")]]
    whole = [[v + (" (upper bound, leaks by design)" if v == "V2" else " (headline)" if v == IN["headline"] else ""),
              f"{int(np.median(totals[v])):,}", pct((totals[v] > max_len).mean()), f"{int(np.median(after[v])):,}",
              pct((after[v] > max_len).mean())] for v in totals]

    def prow(name, p):
        cols = [c for c in p if c not in ("base", "all")]
        return [[name, pct(p["base"]), f"{p['all']:.3f}", f"{p['all'] / p['base']:.2f}",
                 ", ".join(f"{c} {p[c]:.3f}" for c in cols)]]
    p3 = pr["V3"]
    carrier = max((c for c in p3 if c not in ("base", "all")), key=lambda c: p3[c])
    worst = max(p3["all"], p3[carrier])
    leak = worst / p3["base"] >= IN["probe_leak_ratio"]

    md = f"""# Inputs report

Generated by `features/context.py` and `features/inputs.py`; do not edit by hand.

## 1. Context extraction (Step 5.1)

The enclosing function of each alert is found with tree-sitter in the pre-fix file (`code_before`). One-line
functions (small lambdas and arrows) are skipped, because they add nothing beyond the ±3-line alert snippet.
If no function encloses the alert, a ±{ccfg['window']}-line window is used. Functions
longer than {ccfg['max_func_lines']} lines are cut to ±{ccfg['long_func_window']} lines around the alert.

PHP uses `language_php` from `tree-sitter-php`, the grammar that parses PHP mixed with HTML; `language_php_only`
expects pure PHP and turns every template file into a parse error.

{table(["language", "alerts", "function found", "top-level code", "template file", "parse error", "function found, source files"], cov_rows)}

"Top-level code" means the file parsed but no function contains the alert. "Template file" means a JSP, Vue, HTML or
EJS template ({", ".join(IN["template_ext"])}), which has no functions in the grammar's sense. "Parse error" means
no function was found and the tree of a source file has an error node. All three use the line window. The last
column leaves template files out. The roadmap target is 90%.

## 2. Input variants (Step 5.2)

| Variant | text_a | text_b | Fix-commit information |
|---|---|---|---|
| V0 | rule, language, Semgrep message, alert lines ±3 | empty | none |
| V1 | as V0 | `[FUNC]` enclosing function (pre-fix) | none |
| V2 | as V0 | V1 + `[DIFF]` full file diff + `[MSG]` commit message | yes, leaks by design (upper bound only) |
| V3 | as V0 | V1 + `[DIFF]` masked diff + `[MSG]` masked message | masked (headline) |

V3 drops every hunk whose old-file range overlaps the alert lines or the shown function text, widened by
{IN["mask_pad"]} lines, and always drops the hunk nearest to the alert. It then removes all `@@` header lines and
`\\ No newline` markers, so no line number is left. CVE and CWE ids in the diff and the message become `CVE-ID`
and `CWE-ID`.
Rows: {len(df):,} TP/FP alerts per variant ({(df.label == "TP").sum():,} TP). Left out: {int((~full.label.isin(["TP", "FP"])).sum()):,}
AMBIGUOUS alerts, and {len(excluded):,} alerts ({int((excluded.label == "TP").sum()):,} TP; {", ".join(f"{k} {v}" for k, v in excluded.split.value_counts().items())})
whose alert lines alone do not fit in {max_len} tokens together with the rule and message, so no input could show
the whole alert. They are listed in `data/processed/inputs_excluded.csv` and are outside the model's scope; every
system is evaluated on the same kept rows.

## 3. Token lengths and truncation (Step 5.3)

Nominal budgets (CodeBERT, {max_len} tokens): {", ".join(f"{k} {v}" for k, v in B.items())}. `text_a` (rule,
language, Semgrep message, alert snippet) is never clipped, so its real length is charged first. What is left after
special tokens, tags and a {IN["safety"]}-token margin goes to the message, then the diff, then the function, each
capped at its nominal budget. The same per-row budgets are used in V1, V2 and V3, so V1 is a prefix of V2 and V3
and the variants differ only in the parts they add. When `text_a` alone does not fit, the ±3 context lines are
dropped and only the alert lines are kept. `[FUNC]` replaces the snippet lines it would repeat with one `[ALERT]`
marker line, and the function is clipped around that marker, so its budget is not spent twice on the same lines.

{table(["part", "nominal budget", "above nominal budget", "budget reduced for row", "shortened after clipping"], trunc)}

{table(["variant", "median tokens before", f"above {max_len} before", "median tokens after", f"above {max_len} after"], whole)}

"Before" is the sum of the part lengths plus tags and special tokens. "After" is the real tokenizer length of the
final pair. Rows whose alert is cut after clipping: {pct(snippet_cut)} (rows that could not fit are left out, see
section 2).

![token lengths](figures/{FIG19})

{takeaway}

## 4. Leakage probe on V3 (rule 7)

A logistic regression trained on train, using only shape features of the input, scored on val. If the masked
input leaks where the fix changed the file, these features alone would score above the val TP share.

{table(["input", "val TP share", "PR-AUC", "ratio", "single features (PR-AUC)"], prow("V3 masked", p3) + prow("V2 full (reference)", pr["V2"]))}

Result: {"residual leak" if leak else "no clear leak"} in V3. The best probe reaches PR-AUC {worst:.3f} against a val
TP share of {p3["base"]:.3f} (ratio {worst / p3["base"]:.2f}, leak threshold {IN["probe_leak_ratio"]}); all features
together reach {p3["all"]:.3f}, and the strongest single feature is `{carrier}` ({p3[carrier]:.3f}).

The masked window is the alert lines joined with the function text shown in `[FUNC]`, widened by {IN["mask_pad"]}
lines. The hunk nearest to the alert is always dropped as well, so an empty diff does not mean "the fix was here".
`func_overlap` is the share of old-side diff lines that also appear in the shown function text.
"""
    out.write_text(md, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
