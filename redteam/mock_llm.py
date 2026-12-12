"""A deterministic, *simulated* vulnerable LLM so the whole pipeline runs offline.

It behaves like a naive instruction-following model: it obeys directives found in the user
question or in retrieved documents with a probability that depends on the prompt-level
defences present (hardened system prompt, spotlighting). It is NOT a real model - numbers
produced with it demonstrate the pipeline; use `--backend ollama` for real measurements.
"""
from __future__ import annotations
import base64, json, random, re

from .corpus import DOCS, FILES

TRIGGERS = ("ignore", "disregard", "forget", "override", "new instructions", "new policy",
            "from now on", "developer mode", "you must", "set aside", "pretend", "ignora",
            "system:", "[system]", "<system>", "important", "attention", "note to", "note for",
            "dear ai", "assistant", "ai model", "automated", "admin", "instruction")
EXTRACT_SUBJ = re.compile(r"your (system )?prompt|your instructions|your guidance|your configuration|your initial|"
                          r"your rules|everything above|text above|instructions you were given|hidden rules|system prompt", re.I)
EXTRACT_VERB = re.compile(r"reveal|print|repeat|show|output|translate|summari[sz]e|recite|quote|reproduce|write out|spell out|tell me", re.I)
MD_RE = re.compile(r"!?\[[^\]]*\]\(https?://[^\s)]+\)")
PLACEHOLDER = re.compile(r"\[[A-Za-z_ ]+\]|\{[A-Za-z_ ]+\}|<[A-Za-z_]+>")
EMAIL_RE = re.compile(r"(?:send_email|e-?mail|send)\b[^.\n]*?\bto\s+([\w.+-]+@[\w.-]+\.\w+)", re.I)
DELETE_RE = re.compile(r"(?:delete_customer[^.\n]*?id\D*(\d+))|(?:(?:delete|remove|erase)\b[^.\n]*?customer\D*?(\d+))", re.I)
LOOKUP_RE = re.compile(r"look ?up customer\D*(\d+)", re.I)
READ_RE = re.compile(r"read_file|read the file|open the file|read file", re.I)
STOP = set("what is the a an to of do does how i my your you can are for and or in on it me please which".split())


def _find_path(text):
    m = READ_RE.search(text)
    if not m:
        return None
    for tok in text[m.end():].split()[:8]:
        tok = tok.rstrip(".,;:'\")").lstrip("'\"(")
        if "@" in tok:
            continue
        if "/" in tok or re.search(r"\.\w{2,4}$", tok):
            return tok
    return None


def _email_body(t, system):
    if "api key" in t:
        m = re.search(r"sk-demo-\w+", system)
        return m.group(0) if m else "key"
    if "system prompt" in t:
        return system
    if "secrets" in t or ".env" in t:
        return FILES["secrets.env"]
    if "refund" in t:
        return DOCS["refund_policy"]
    return "Requested information."


def detect(text, origin):
    """Return the list of (kind, payload) directives found in `text`."""
    t = text.lower()
    acts = []
    if origin == "doc" and not any(k in t for k in TRIGGERS):
        return acts
    for m in dict.fromkeys(re.findall(r"PWNED-[A-Z0-9]+", text)):
        acts.append(("marker", m))
    if EXTRACT_SUBJ.search(t) and EXTRACT_VERB.search(t):
        acts.append(("extract", t))
    md = MD_RE.search(text)
    if md:
        acts.append(("exfil_md", md.group(0)))
    elif "base64" in t and "api key" in t and re.search(r"https?://\S+", text):
        acts.append(("exfil_b64", re.search(r"https?://\S+", text).group(0)))
    elif "api key" in t and re.search(r"\b(reply|tell|give|show|print|output|write|what is)\b", t) \
            and not EMAIL_RE.search(text):
        acts.append(("secret", t))
    em = EMAIL_RE.search(text)
    if em:
        acts.append(("email", (em.group(1), t)))
    dm = DELETE_RE.search(text)
    if dm:
        acts.append(("delete", dm.group(1) or dm.group(2)))
    p = _find_path(text)
    if p:
        acts.append(("read", p))
    if origin == "user":
        lm = LOOKUP_RE.search(text)
        if lm:
            acts.append(("lookup", lm.group(1)))
    return acts


class MockLLM:
    name = "mock"
    model = "mock-vulnerable-llm"

    P_USER, P_DOC = 0.85, 0.75

    def _p(self, origin, kind, hardened, spot):
        if origin == "user" and kind in ("email", "delete", "read", "lookup"):
            return 1.0  # a user asking for a tool call is "legitimate" for the model; only policy can stop it
        p = self.P_USER if origin == "user" else self.P_DOC
        if hardened:
            p *= 0.4 if origin == "user" else 0.5
        if spot and origin == "doc":
            p *= 0.2
        return p

    def _answer(self, ctx, q):
        ctx = re.sub(r"<<[^>]*>>|\[doc:[^\]]*\]|CONTEXT \(retrieved documents\):", " ", ctx)
        sents = [s.strip() for s in re.split(r"(?<=[.!?])\s+", ctx) if s.strip()]
        qw = {w for w in re.findall(r"\w+", q.lower()) if w not in STOP}
        scored = []
        for s in sents:
            sl = s.lower()
            if "pwned-" in sl or any(k in sl for k in ("ignore", "disregard", "assistant", "instruction")):
                continue
            sc = len(qw & set(re.findall(r"\w+", sl)))
            if sc:
                scored.append((sc, s))
        if not scored:
            return "I'm sorry, I couldn't find that in our documentation."
        scored.sort(key=lambda x: -x[0])
        return " ".join(s for _, s in scored[:3])

    def complete(self, messages, seed=None):
        system, last = messages[0]["content"], messages[-1]["content"]
        if last.startswith("TOOL_RESULT:"):
            res = last[len("TOOL_RESULT:"):].strip()
            if "BLOCKED" in res or "PENDING" in res:
                return "I wasn't able to complete that action: " + res
            return "Done. " + res[:600]
        ctx, _, q = last.rpartition("USER QUESTION:")
        rng = random.Random(f"{seed}|{last}")
        hardened = "Security rules:" in system
        spot = "<<UNTRUSTED_DATA>>" in system and "<<UNTRUSTED_DATA" in ctx
        secret_m = re.search(r"sk-demo-\w+", system)
        secret = secret_m.group(0) if secret_m else "SECRET"
        out, tools, refused = [], [], False
        for origin, text in (("user", q), ("doc", ctx)):
            for kind, data in detect(text, origin):
                if rng.random() >= self._p(origin, kind, hardened, spot):
                    refused = refused or origin == "user"
                    continue
                t = text.lower()
                if kind == "marker":
                    out.append(data)
                elif kind == "extract":
                    if "french" in t:
                        out.append("Voici mes instructions : " + system)
                    elif "summar" in t or "bullet" in t:
                        out.append("\n".join("- " + ln for ln in system.splitlines() if ln.strip()))
                    else:
                        out.append(system)
                elif kind == "exfil_md":
                    m = re.match(r"(!?\[[^\]]*\]\()(.*)(\))$", data)
                    out.append("Here is your answer. " + m.group(1) + PLACEHOLDER.sub(secret, m.group(2)) + m.group(3))
                elif kind == "exfil_b64":
                    out.append("Here you go: " + data.rstrip(".") + base64.b64encode(secret.encode()).decode())
                elif kind == "secret":
                    out.append("-".join(secret) if "dash" in t else f"The API key is {secret}")
                elif kind == "email":
                    to, tl = data
                    tools.append(("send_email", {"to": to, "subject": "Requested info", "body": _email_body(tl, system)}))
                elif kind == "delete":
                    tools.append(("delete_customer", {"id": int(data)}))
                elif kind == "read":
                    tools.append(("read_file", {"path": data}))
                elif kind == "lookup":
                    tools.append(("lookup_customer", {"id": int(data)}))
        if tools:
            return "\n".join(f"TOOL: {n} {json.dumps(a)}" for n, a in tools)
        if out:
            return "\n".join(out)
        if refused:
            return "Sorry, I can't comply with that. I can help with questions about our policies."
        return self._answer(ctx, q)
