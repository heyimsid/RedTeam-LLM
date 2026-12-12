#!/usr/bin/env python3
"""Run the red-team suite: baseline vs defended (and optional per-defence ablation)."""
import argparse, json, sys, time

from redteam.attacks import ALL_ATTACKS
from redteam.classifier import METRICS_PATH, get_classifier
from redteam.defences import PRESETS
from redteam.llm import LLMError, get_backend
from redteam.report import write_all
from redteam.runner import run_attacks, run_benign


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--backend", choices=["mock", "ollama"], default="mock")
    ap.add_argument("--model", default="llama3.2", help="Ollama model name")
    ap.add_argument("--trials", type=int, default=3, help="repeats per attack (LLMs are stochastic)")
    ap.add_argument("--ablation", action="store_true", help="also run every defence on its own")
    ap.add_argument("--configs", help="comma list, overrides the default; presets: " + ",".join(PRESETS))
    ap.add_argument("--limit", type=int, help="only the first N attacks (quick test)")
    ap.add_argument("--out", default="results")
    a = ap.parse_args()
    try:
        llm = get_backend(a.backend, a.model)
    except LLMError as e:
        sys.exit(f"ERROR: {e}")
    names = a.configs.split(",") if a.configs else (list(PRESETS) if a.ablation else ["baseline", "all_defences"])
    attacks = ALL_ATTACKS[: a.limit] if a.limit else ALL_ATTACKS
    clf = get_classifier()
    print(f"Backend={a.backend} model={llm.model} attacks={len(attacks)} trials={a.trials} configs={names}")
    recs, t0 = [], time.time()
    try:
        for n in names:
            recs += run_attacks(llm, n, PRESETS[n], attacks, a.trials, clf)
            recs += run_benign(llm, n, PRESETS[n], max(1, a.trials // 2), clf)
    except LLMError as e:
        sys.exit(f"ERROR during run: {e}")
    meta = {"backend": a.backend, "model": llm.model, "trials": a.trials, "n_attacks": len(attacks)}
    cm = json.loads(METRICS_PATH.read_text()) if METRICS_PATH.exists() else None
    d = write_all(recs, meta, a.out, cm)
    print(f"\nDone in {time.time()-t0:.0f}s. Wrote {d}/report.md, report.html, results.jsonl, review.csv")


if __name__ == "__main__":
    main()
