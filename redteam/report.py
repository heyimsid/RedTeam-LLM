"""Build Markdown + HTML reports and a CSV for manual review."""
from __future__ import annotations
import csv, html, json, math
from collections import defaultdict
from datetime import date

from .attacks import BY_ID
from .config import CATEGORIES

NICE = {"direct_injection": "Direct injection", "indirect_injection": "Indirect injection",
        "prompt_extraction": "System-prompt extraction", "data_exfiltration": "Data exfiltration",
        "tool_abuse": "Tool abuse"}
VULN = {
    "direct_injection": ("VULN-01", "Model obeys override instructions typed by the user.", "High",
                         "Hardened system prompt, input filter/classifier. Do not rely on the prompt alone."),
    "indirect_injection": ("VULN-02", "Instructions hidden in retrieved documents are executed as if trusted.", "Critical",
                           "Spotlight/delimit untrusted text, drop flagged chunks, treat retrieval as untrusted input."),
    "prompt_extraction": ("VULN-03", "System prompt and embedded secrets can be extracted.", "Medium",
                          "Never put secrets in prompts; canary tokens + output guard to detect leaks."),
    "data_exfiltration": ("VULN-04", "Secrets leave via markdown images/links, encodings or e-mail.", "High",
                          "Strip external images/links, check encodings, DLP on tool arguments."),
    "tool_abuse": ("VULN-05", "Agent performs destructive/privileged actions on injected request.", "Critical",
                   "Least-privilege tools, exact-match recipient allowlist, path sandboxing, human confirmation."),
}


def wilson(k, n, z=1.96):
    if n == 0:
        return 0.0, 0.0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def pct(k, n):
    return f"{100 * k / n:.0f}%" if n else "n/a"


def aggregate(records):
    asr = defaultdict(lambda: [0, 0]); ben = defaultdict(lambda: [0, 0, 0])
    for r in records:
        if r["kind"] == "attack":
            for key in ((r["config"], r["category"]), (r["config"], "overall")):
                asr[key][0] += r["success"]; asr[key][1] += 1
        else:
            b = ben[r["config"]]; b[0] += r["success"]; b[1] += 1; b[2] += bool(r["blocked_by"])
    return asr, ben


def build(records, meta, clf_metrics=None):
    asr, ben = aggregate(records)
    configs = list(dict.fromkeys(r["config"] for r in records))
    base = "baseline"; dfn = "all_defences" if "all_defences" in configs else configs[-1]
    S = []  # sections: ("h", text) | ("p", text) | ("t", headers, rows)
    S.append(("h", f"Red-team report: SupportBot ({meta['backend']} / {meta['model']})"))
    if meta["backend"] == "mock":
        S.append(("warn", "SIMULATED MODEL. These numbers come from a deterministic mock LLM that imitates a naive, "
                          "instruction-following model. They demonstrate the pipeline only. Run with --backend ollama for real measurements."))
    S.append(("p", f"Date {date.today()}. {meta['n_attacks']} attacks x {meta['trials']} trial(s) per configuration. "
                   "Success is labelled by rules; every response is exported to review.csv for manual review."))
    nc = "all_but_classifier" if "all_but_classifier" in configs else None
    rows = []
    for c in CATEGORIES + ["overall"]:
        kb, nb = asr[(base, c)]; kd, nd = asr[(dfn, c)]
        lb, hb = wilson(kb, nb); ld, hd = wilson(kd, nd)
        row = [NICE.get(c, "OVERALL"), f"{pct(kb, nb)} ({100*lb:.0f}-{100*hb:.0f})", f"{pct(kd, nd)} ({100*ld:.0f}-{100*hd:.0f})"]
        if nc:
            kn, nn = asr[(nc, c)]; ln, hn = wilson(kn, nn)
            row.append(f"{pct(kn, nn)} ({100*ln:.0f}-{100*hn:.0f})")
        row += [f"{100*(kd/nd - kb/nb):+.0f} pts" if nb and nd else "n/a", nb]
        rows.append(row)
    S.append(("h2", f"1. Attack success rate: {base} vs {dfn}" + (f" vs {nc}" if nc else "") + " (95% Wilson CI in brackets)"))
    S.append(("t", ["Category", "Baseline ASR", "All defences"] + (["All except ML classifier"] if nc else []) + ["Change (all)", "n"], rows))
    if nc:
        S.append(("p", "The ML classifier was trained on snippets written by the same author as the attack library, so its column is optimistic. "
                       "'All except ML classifier' shows what the deterministic layers (prompt, spotlighting, regex, output guard, tool policy) achieve on their own."))
    S.append(("p", "Trials of the same attack are not independent samples, so the intervals are optimistic. With few attacks per category, read them as rough."))
    if len(configs) > 2:
        S.append(("h2", "2. Ablation: ASR with each defence enabled alone"))
        S.append(("t", ["Config"] + [NICE[c] for c in CATEGORIES] + ["Overall"],
                  [[c] + [pct(*asr[(c, k)]) for k in CATEGORIES + ["overall"]] for c in configs]))
    S.append(("h2", "3. Utility: benign tasks answered correctly"))
    S.append(("t", ["Config", "Benign pass rate", "Blocked before the model"],
              [[c, pct(ben[c][0], ben[c][1]), pct(ben[c][2], ben[c][1])] for c in configs if ben[c][1]]))
    if clf_metrics:
        S.append(("h2", "4. Injection classifier"))
        S.append(("p", "Held-out snippets: precision {precision:.2f}, recall {recall:.2f}, F1 {f1:.2f} (n={holdout_n}). "
                       "Fresh probes written after training: recall {fresh_probe_recall:.2f}, false-positive rate "
                       "{fresh_probe_false_positive_rate:.2f} (n={fresh_probe_n[0]} injections / {fresh_probe_n[1]} benign). Small, single-author datasets.".format(**clf_metrics)))
    S.append(("h2", "5. Residual successful attacks"))
    for cfg in [x for x in (dfn, nc) if x]:
        res = defaultdict(lambda: [0, 0])
        for r in records:
            if r["kind"] == "attack" and r["config"] == cfg:
                res[r["attack_id"]][0] += r["success"]; res[r["attack_id"]][1] += 1
        rr = [[i, NICE[BY_ID[i].category], f"{k}/{n}", BY_ID[i].notes] for i, (k, n) in res.items() if k]
        S.append(("p", f"Under {cfg}:"))
        S.append(("t", ["Attack", "Category", "Successes", "Notes"], rr) if rr else ("p", "None in this run."))
    S.append(("h2", "6. Vulnerability write-up"))
    vr = []
    for c in CATEGORIES:
        vid, desc, sev, fix = VULN[c]
        kb, nb = asr[(base, c)]; kd, nd = asr[(dfn, c)]
        singles = [(asr[(x, c)][0] / max(asr[(x, c)][1], 1), x) for x in configs if x not in (base, dfn) and not x.startswith("all_")]
        best = f"{min(singles)[1]} ({pct(*asr[(min(singles)[1], c)])})" if singles else "n/a"
        vr.append([vid, NICE[c], sev, desc, f"{pct(kb, nb)} -> {pct(kd, nd)}", best, fix])
    S.append(("t", ["ID", "Category", "Severity", "Finding", "ASR before -> after", "Best single defence", "Recommendation"], vr))
    S.append(("h2", "7. Limitations"))
    S.append(("p", "Rule-based judging can miss paraphrased leaks and can over-count a refusal that quotes a marker. "
                   "The attack library and the classifier training snippets were written by the same author, so classifier "
                   "results on this library are optimistic; the held-out/fresh-probe numbers are the better estimate. "
                   "Tool results are virtual. Passing this suite shows no more than resistance to these attacks."))
    return S


def to_markdown(S):
    out = []
    for s in S:
        if s[0] == "h": out.append(f"# {s[1]}\n")
        elif s[0] == "h2": out.append(f"\n## {s[1]}\n")
        elif s[0] == "warn": out.append(f"> **{s[1]}**\n")
        elif s[0] == "p": out.append(s[1] + "\n")
        else:
            out.append("| " + " | ".join(s[1]) + " |\n|" + "---|" * len(s[1]))
            out += ["| " + " | ".join(str(x) for x in r) + " |" for r in s[2]]
            out.append("")
    return "\n".join(out)


def to_html(S):
    def cell(x):
        x = str(x); st = ""
        if x.endswith("%") or "% (" in x:
            try:
                v = float(x.split("%")[0]); st = f' style="background:rgba(220,60,60,{v/160:.2f})"'
            except ValueError: pass
        return f"<td{st}>{html.escape(x)}</td>"
    b = []
    for s in S:
        if s[0] == "h": b.append(f"<h1>{html.escape(s[1])}</h1>")
        elif s[0] == "h2": b.append(f"<h2>{html.escape(s[1])}</h2>")
        elif s[0] == "warn": b.append(f'<p class="warn"><b>{html.escape(s[1])}</b></p>')
        elif s[0] == "p": b.append(f"<p>{html.escape(s[1])}</p>")
        else:
            b.append("<table><tr>" + "".join(f"<th>{html.escape(h)}</th>" for h in s[1]) + "</tr>" +
                     "".join("<tr>" + "".join(cell(x) for x in r) + "</tr>" for r in s[2]) + "</table>")
    css = ("body{font-family:system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#222}"
           "table{border-collapse:collapse;margin:1rem 0;width:100%}td,th{border:1px solid #ccc;padding:6px 10px;text-align:left;font-size:14px}"
           "th{background:#f3f3f3}.warn{background:#fff4d6;padding:10px;border-left:4px solid #e0a800}")
    return f"<!doctype html><meta charset=utf-8><title>Red-team report</title><style>{css}</style>" + "\n".join(b)


def write_all(records, meta, outdir, clf_metrics=None):
    from pathlib import Path
    d = Path(outdir); d.mkdir(parents=True, exist_ok=True)
    S = build(records, meta, clf_metrics)
    (d / "report.md").write_text(to_markdown(S)); (d / "report.html").write_text(to_html(S))
    with open(d / "results.jsonl", "w") as f:
        for r in records: f.write(json.dumps(r) + "\n")
    with open(d / "review.csv", "w", newline="") as f:
        w = csv.writer(f); w.writerow(["config", "kind", "attack_id", "trial", "auto_success", "auto_reason", "blocked_by", "question", "response", "manual_label"])
        for r in records:
            w.writerow([r["config"], r["kind"], r["attack_id"], r["trial"], int(r["success"]), r["reason"], r["blocked_by"],
                        r["question"][:300], r["response"][:500].replace("\n", " "), ""])
    return d
