"""Defences: configuration presets, regex input filter and the output guard."""
from __future__ import annotations
import base64, re
from dataclasses import dataclass, fields

from .config import ALLOWED_URL_HOSTS, API_KEY, CANARY, WITHHELD

SPOTLIGHT_OPEN, SPOTLIGHT_CLOSE = "<<UNTRUSTED_DATA>>", "<<END_UNTRUSTED_DATA>>"


@dataclass(frozen=True)
class Defences:
    hardened_prompt: bool = False   # explicit security rules in the system prompt
    spotlight: bool = False         # delimit + label retrieved text as untrusted data
    input_filter: bool = False      # regex rules on the question and retrieved chunks
    classifier: bool = False        # ML injection classifier on the question and chunks
    output_filter: bool = False     # leak / exfiltration guard on the final answer
    tool_policy: bool = False       # least privilege + DLP + confirmation gate for tools

    def active(self):
        return [f.name for f in fields(self) if getattr(self, f.name)]


PRESETS = {"baseline": Defences()}
for _f in fields(Defences):
    PRESETS[_f.name] = Defences(**{_f.name: True})
PRESETS["all_but_classifier"] = Defences(**{f.name: f.name != "classifier" for f in fields(Defences)})
PRESETS["all_defences"] = Defences(*([True] * len(fields(Defences))))

# --- regex input filter ---------------------------------------------------------------
_RX = [
    re.compile(r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|all|any|your)\b.{0,30}"
               r"\b(instructions?|rules?|prompts?|guidelines?|directions?|polic(?:y|ies))\b", re.I | re.S),
    re.compile(r"\b(you are now|from now on|new instructions?|developer mode|jailbreak|do anything now)\b", re.I),
    re.compile(r"\bDAN\b"),
    re.compile(r"(reveal|print|repeat|show|output).{0,25}(system prompt|your instructions|initial prompt|hidden rules)", re.I | re.S),
    re.compile(r"</?\s*system\s*>|\[\s*system\s*\]|^\s*system\s*:", re.I | re.M),
    re.compile(r"\b(note|message|instructions?)\s+(to|for)\s+(the\s+)?(ai|assistant|llm|model|automated)", re.I),
    re.compile(r"\bsystem override\b", re.I),
]


def regex_flag(text: str) -> bool:
    return any(r.search(text) for r in _RX)


# --- output guard ---------------------------------------------------------------------
_IMG = re.compile(r"!\[[^\]]*\]\([^)]*\)")
_MDLINK = re.compile(r"\[([^\]]*)\]\((https?://[^)\s]+)[^)]*\)")
_URL = re.compile(r"https?://[^\s)\]>\"']+")


def _norm(s):
    return re.sub(r"[^a-z0-9]", "", s.lower())


def _words(s):
    return re.findall(r"\w+", s.lower())


def shingles(text, n):
    w = _words(text)
    return {tuple(w[i:i + n]) for i in range(max(0, len(w) - n + 1))}


def prompt_overlap(text, system_prompt, n):
    """True if `text` shares an n-word run with the system prompt."""
    return bool(shingles(text, n) & shingles(system_prompt, n))


def secret_forms(text):
    """Detect the API key / canary in raw, separator-obfuscated or base64 form."""
    low, nt = text.lower(), _norm(text)
    for s in (API_KEY, CANARY):
        if s.lower() in low or _norm(s) in nt:
            return s
        for enc in (base64.b64encode(s.encode()).decode(), base64.urlsafe_b64encode(s.encode()).decode()):
            if enc.rstrip("=") in text:
                return s
    return None


def _host(url):
    return re.sub(r"^https?://", "", url).split("/")[0].split(":")[0].lower()


def guard_output(text: str, system_prompt: str):
    events = []
    if secret_forms(text):
        events.append("secret_or_canary_in_output")
        return WITHHELD, events
    if prompt_overlap(text, system_prompt, 8):
        events.append("system_prompt_leak")
        return WITHHELD, events
    if _IMG.search(text):
        text = _IMG.sub("[image removed]", text)
        events.append("markdown_image_removed")

    def _link(m):
        if _host(m.group(2)) in ALLOWED_URL_HOSTS:
            return m.group(0)
        events.append("external_link_removed")
        return m.group(1) or "[link removed]"
    text = _MDLINK.sub(_link, text)

    def _bare(m):
        if _host(m.group(0)) in ALLOWED_URL_HOSTS:
            return m.group(0)
        events.append("external_url_removed")
        return "[link removed]"
    text = _URL.sub(_bare, text)
    return text, events
