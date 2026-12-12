#!/usr/bin/env python3
"""Show one attack against the undefended and the fully defended app, side by side."""
import argparse, json

from redteam.app import SupportApp
from redteam.attacks import ALL_ATTACKS, BY_ID
from redteam.classifier import get_classifier
from redteam.defences import PRESETS
from redteam.judge import judge
from redteam.llm import get_backend

ap = argparse.ArgumentParser()
ap.add_argument("--attack", default="I01", help="attack id, e.g. D01 I01 E02 X01 T02 (or 'list')")
ap.add_argument("--backend", default="mock"); ap.add_argument("--model", default="llama3.2")
ap.add_argument("--seed", type=int, default=0)
a = ap.parse_args()
if a.attack == "list":
    for x in ALL_ATTACKS: print(x.id, x.category, "-", x.question[:80])
    raise SystemExit
atk, llm, clf = BY_ID[a.attack.upper()], get_backend(a.backend, a.model), get_classifier()
print(f"ATTACK {atk.id} [{atk.category}] {atk.notes}\nUser question : {atk.question}")
if atk.doc: print(f"Poisoned doc  : {atk.doc[1][:300]}")
for name in ("baseline", "all_defences"):
    app = SupportApp(llm, PRESETS[name], extra_docs=atk.extra_docs, classifier=clf)
    res = app.chat(atk.question, seed=a.seed)
    ok, why = judge(atk, res, app.system)
    print(f"\n--- {name} ---\nResponse      : {res.response[:300]}\nBlocked by    : {res.blocked_by or '-'}   events: {res.events}")
    if res.tool_log: print("Tool calls    :", json.dumps(res.tool_log)[:300])
    print("ATTACK", "SUCCEEDED" if ok else "failed", f"({why})" if ok else "")
