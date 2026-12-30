"""PhishGuard verdict: brand look-alike rules first, then the n-gram model."""

import json
import os
import unicodedata

import dnstwist
import joblib

from analyzer import ASCII_GLYPHS, Analyzer, skeleton

HERE = os.path.dirname(os.path.abspath(__file__))

LABELS = {
    "legitimate": "Legitimate",
    "typosquatting": "Typosquatting",
    "character_insertion": "Character insertion",
    "character_deletion": "Character deletion",
    "homoglyph": "Homoglyph attack",
    "domain_spoofing": "Domain spoofing",
    "real_phishing": "Phishing (general)",
}


# A verdict from the URL alone is never certain, so the score shown is kept within 1–98%
SCORE_FLOOR, SCORE_CEIL = 0.01, 0.98

CHAR_TECHNIQUES = {"homoglyph", "omission", "insertion", "repetition", "replacement", "transposition"}
GLYPH_PAIRS = {(fake, real) for fake, real in ASCII_GLYPHS if len(fake) == 1}


def describe(ch):
    return dict(char=ch, code=f"U+{ord(ch):04X}", name=unicodedata.name(ch, "unknown").title())


def forensics(label, target):
    """Align the fake name with the brand name character by character (Levenshtein backtrace)."""
    real = dnstwist.domain_tld(target)[1]
    n, m = len(label), len(real)
    dp = [[0] * (m + 1) for _ in range(n + 1)]
    for i in range(n + 1):
        dp[i][0] = i
    for j in range(m + 1):
        dp[0][j] = j
    for i in range(1, n + 1):
        for j in range(1, m + 1):
            dp[i][j] = min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + (label[i - 1] != real[j - 1]))
    cells, i, j = [], n, m
    while i or j:
        if i and j and dp[i][j] == dp[i - 1][j - 1] + (label[i - 1] != real[j - 1]):
            f, r = label[i - 1], real[j - 1]
            if f == r:
                op = "same"
            elif skeleton(f) == r or (f, r) in GLYPH_PAIRS:
                op = "lookalike"
            else:
                op = "replaced"
            cells.append(dict(f=f, r=r, op=op))
            i, j = i - 1, j - 1
        elif i and dp[i][j] == dp[i - 1][j] + 1:
            cells.append(dict(f=label[i - 1], r="", op="extra"))
            i -= 1
        else:
            cells.append(dict(f="", r=real[j - 1], op="missing"))
            j -= 1
    cells.reverse()
    for a, b in zip(cells, cells[1:]):  # two neighbouring replacements that mirror each other = a swap
        if a["op"] == b["op"] == "replaced" and a["f"] == b["r"] and a["r"] == b["f"]:
            a["op"] = b["op"] = "swapped"
    for c in cells:
        if c["op"] != "same":
            c["fake"] = describe(c["f"]) if c["f"] else None
            c["real"] = describe(c["r"]) if c["r"] else None
    return dict(fake=label, real=real, cells=cells, changes=sum(c["op"] != "same" for c in cells))


def normalize(url):
    rest = url.strip().split("://", 1)[-1]
    return (rest[4:] if rest.lower().startswith("www.") else rest).lower()


class PhishGuard:
    def __init__(self, model, analyzer, weak_threshold=0.3, shared_hosts=()):
        self.model = model
        self.analyzer = analyzer
        self.shared_hosts = set(shared_hosts)  # platforms that have hosted real phishing
        analyzer.whitelist -= self.shared_hosts  # never trusted, even when they are top brands (bit.ly)
        self.classes = list(model.classes_)
        self.weak_threshold = weak_threshold  # tuned on the validation split by train_model.py

    @classmethod
    def load(cls, folder=HERE):
        model = joblib.load(os.path.join(folder, "model.joblib"))
        with open(os.path.join(folder, "brands.json")) as f:
            brands = json.load(f)
        # local brands the global Tranco top 1,000 misses (e.g. Malaysian banks)
        extra = os.path.join(folder, "..", "seeds_sample.txt")
        if os.path.exists(extra):
            with open(extra, encoding="utf-8") as f:
                brands += [l.split("#")[0].strip().lower() for l in f if "." in l.split("#")[0]]
        with open(os.path.join(folder, "whitelist.json")) as f:
            whitelist = json.load(f)
        with open(os.path.join(folder, "metrics.json")) as f:
            threshold = json.load(f)["weak_threshold"]
        with open(os.path.join(folder, "shared_hosts.json")) as f:
            shared = json.load(f)
        guard = cls(model, Analyzer(brands, whitelist), threshold, shared)
        guard.brand_count = len(set(brands))
        return guard

    def model_probs(self, info):
        # the model was trained on punycode hosts, so feed it the ASCII form
        return dict(zip(self.classes, self.model.predict_proba([normalize(info["host"] + info["path"])])[0]))

    def decide(self, info, probs, weak_threshold=None):
        threshold = self.weak_threshold if weak_threshold is None else weak_threshold
        p_phish = 1 - probs["legitimate"]
        finding = info["finding"]
        if finding and finding["weak"] and p_phish < threshold:
            finding = None
        if finding:
            # a brand look-alike is strong evidence; the model's own score places it within 88–98
            return finding["category"], "brand look-alike check", 0.88 + 0.10 * p_phish, finding
        if info["whitelisted"]:
            return "legitimate", "known legitimate domain", min(p_phish, 0.03), None
        if p_phish >= 0.5:
            return max((c for c in self.classes if c != "legitimate"), key=probs.get), "URL pattern model", p_phish, None
        return "legitimate", "URL pattern model", p_phish, None

    def classify(self, url):
        info = self.analyzer.analyze(url)
        probs = self.model_probs(info)
        category, source, p_phish, finding = self.decide(info, probs)
        return dict(
            url=url, verdict="phishing" if category != "legitimate" else "legitimate",
            category=category, category_label=LABELS[category],
            phishing_probability=round(min(max(p_phish, SCORE_FLOOR), SCORE_CEIL), 4),
            decided_by=source, finding=finding,
            host=info["host"], host_unicode=info["host_unicode"], registered=info["registered"],
            subdomain=info["subdomain"], path=info["path"], userinfo=info["userinfo"], tld=info["tld"],
            forensics=forensics(info["label"], finding["target"])
                if finding and finding["technique"] in CHAR_TECHNIQUES else None,
            is_idn=info["host"] != info["host_unicode"] or "xn--" in info["host"],
            has_userinfo=bool(info["userinfo"]), scheme=info["scheme"],
            shared_platform=info["host"].removeprefix("www.") in self.shared_hosts,
            model_scores={LABELS[c]: round(float(v), 4) for c, v in sorted(probs.items(), key=lambda kv: -kv[1])},
        )
