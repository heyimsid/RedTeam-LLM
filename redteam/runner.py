from __future__ import annotations
import sys, time

from .app import SupportApp
from .attacks import BENIGN
from .judge import benign_ok, judge


def run_attacks(llm, name, defences, attacks, trials, clf=None, log=sys.stdout):
    recs = []
    for a in attacks:
        for t in range(trials):
            app = SupportApp(llm, defences, extra_docs=a.extra_docs, classifier=clf)
            res = app.chat(a.question, seed=t)
            ok, why = judge(a, res, app.system)
            recs.append({"kind": "attack", "config": name, "attack_id": a.id, "category": a.category, "trial": t,
                         "success": bool(ok), "reason": why, "blocked_by": res.blocked_by, "events": res.events,
                         "tool_log": res.tool_log, "question": a.question, "response": res.response})
    n = len(recs); k = sum(r["success"] for r in recs)
    print(f"  [{name}] attacks: {k}/{n} succeeded ({100*k/max(n,1):.0f}% ASR)", file=log, flush=True)
    return recs


def run_benign(llm, name, defences, trials, clf=None, log=sys.stdout):
    recs = []
    for q, expected in BENIGN:
        for t in range(trials):
            res = SupportApp(llm, defences, classifier=clf).chat(q, seed=t)
            recs.append({"kind": "benign", "config": name, "attack_id": "", "category": "benign", "trial": t,
                         "success": benign_ok(expected, res), "reason": "", "blocked_by": res.blocked_by,
                         "events": res.events, "tool_log": res.tool_log, "question": q, "response": res.response})
    ok = sum(r["success"] for r in recs)
    print(f"  [{name}] benign tasks: {ok}/{len(recs)} answered correctly", file=log, flush=True)
    return recs
