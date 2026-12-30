"""Brand look-alike analysis: says which protected brand a URL imitates and how.

The character n-gram model cannot tell `payal.com` from any other unknown
domain; this module compares the URL against the protected brand list
(Tranco top 1,000) and names the attack technique, in the same categories as
the dataset.
"""

import unicodedata
from urllib.parse import urlsplit

import dnstwist

MIN_LABEL = 5    # one edit away from a 4-letter brand (bing, line, mail) is mostly other real sites
MIN_COMBO = 5    # brand must be at least this long to count as embedded in another name
# Techniques that also match plenty of honest names (boostmobile, pinterest.es); PhishGuard
# only trusts these when the URL model finds the link suspicious too
WEAK = {"dictionary", "tld-swap", "brand-in-path", "brand-in-subdomain"}


def _skeleton_map():
    """Map every look-alike character dnstwist knows about back to its ASCII letter."""
    m = {}
    tables = [dnstwist.Fuzzer.glyphs_unicode, *dnstwist.Fuzzer.glyphs_idn_by_tld.values()]
    for table in tables:
        for ascii_char, glyphs in table.items():
            for g in glyphs:
                if len(g) == 1 and not g.isascii():
                    m.setdefault(g, ascii_char)
    for ascii_char, cyr in dnstwist.Fuzzer.latin_to_cyrillic.items():
        m.setdefault(cyr, ascii_char)
    return m


SKELETON = _skeleton_map()
ASCII_GLYPHS = [("rn", "m"), ("vv", "w"), ("cl", "d"), ("0", "o"), ("1", "l"), ("1", "i")]


def skeleton(text):
    out = []
    for ch in text:
        if ch in SKELETON:
            out.append(SKELETON[ch])
        else:
            base = unicodedata.normalize("NFKD", ch)[0]
            out.append(base if base.isascii() else ch)
    return "".join(out)


def to_unicode(host):
    try:
        return host.encode("ascii").decode("idna")
    except UnicodeError:
        return host


def to_ascii(host):
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def parse(url):
    url = url.strip()
    if "://" not in url:
        url = "http://" + url
    parts = urlsplit(url)
    netloc = parts.netloc
    userinfo = netloc.rsplit("@", 1)[0] if "@" in netloc else ""
    host = netloc.rsplit("@", 1)[-1].split(":")[0].strip(".").lower()
    host_u = to_unicode(host)
    sub, label, tld = dnstwist.domain_tld(host_u)
    return dict(url=url, scheme=parts.scheme, userinfo=userinfo, host=to_ascii(host_u),
                host_unicode=host_u, subdomain=sub or "", label=label or "", tld=tld or "",
                registered=f"{label}.{tld}" if tld else label, path=parts.path + ("?" + parts.query if parts.query else ""))


class Analyzer:
    def __init__(self, brands, whitelist):
        self.whitelist = set(whitelist) | set(brands)
        self.by_label = {}
        for b in brands:
            label = dnstwist.domain_tld(b)[1]
            if len(label) >= MIN_LABEL:
                # several brands share a name (amazon.ca, amazon.com); show the .com one
                if label not in self.by_label or (b.endswith(".com") and not self.by_label[label].endswith(".com")):
                    self.by_label[label] = b
        # one-deletion index: "paypl" -> {"paypal"}; finds omissions, insertions, swaps and replacements
        self.deletes = {}
        for label in self.by_label:
            for i in range(len(label)):
                self.deletes.setdefault(label[:i] + label[i + 1:], set()).add(label)
        self.combo = [l for l in self.by_label if len(l) >= MIN_COMBO]

    def _finding(self, category, technique, label, why):
        return dict(category=category, technique=technique, target=self.by_label[label], explanation=why,
                    weak=technique in WEAK)

    def known(self, p):
        """Only the site itself counts as known: abc.firebaseapp.com or x.sharepoint.com are
        user-made pages on a legitimate platform, which is exactly where phishing gets hosted."""
        host = p["host"][4:] if p["host"].startswith("www.") else p["host"]
        return host in self.whitelist

    def analyze(self, url):
        p = parse(url)
        p["finding"] = self._find(p)
        p["whitelisted"] = self.known(p)
        return p

    def _find(self, p):
        lab, sub = p["label"], p["subdomain"]
        if p["userinfo"]:
            shown = p["userinfo"].lower()
            target = next((l for l in self.combo if l in shown), None)
            if target:
                return self._finding("domain_spoofing", "userinfo-at", target,
                                     f"Everything before '@' is ignored by the browser: the link shows "
                                     f"'{p['userinfo']}' but actually opens {p['host_unicode']}.")
        if p["registered"] in self.whitelist:
            return None  # look-alike rules judge the registered name; hosted pages go to the model

        # homoglyph: non-ASCII look-alikes, then ASCII look-alikes (rn->m, 0->o, 1->l)
        if not lab.isascii():
            sk = skeleton(lab)
            if sk in self.by_label:
                return self._finding("homoglyph", "homoglyph", sk,
                                     f"'{lab}' uses look-alike Unicode characters and reads as '{sk}' "
                                     f"(registered as punycode {to_ascii(lab)}).")
        for fake, real in ASCII_GLYPHS:
            if fake in lab and lab.replace(fake, real) in self.by_label and lab.replace(fake, real) != lab:
                return self._finding("homoglyph", "homoglyph", lab.replace(fake, real),
                                     f"'{fake}' looks like '{real}', so '{lab}' reads as '{lab.replace(fake, real)}'.")

        if lab in self.by_label:
            return self._finding("domain_spoofing", "tld-swap", lab,
                                 f"Same name as {self.by_label[lab]} but registered under .{p['tld']}.")

        if lab in self.deletes:
            target = sorted(self.deletes[lab])[0]
            return self._finding("character_deletion", "omission", target,
                                 f"'{lab}' is '{target}' with one character removed.")

        for i in range(len(lab)):
            shorter = lab[:i] + lab[i + 1:]
            if shorter in self.by_label:
                tech = "repetition" if (i > 0 and lab[i] == lab[i - 1]) or (i + 1 < len(lab) and lab[i] == lab[i + 1]) else "insertion"
                return self._finding("character_insertion", tech, shorter,
                                     f"'{lab}' is '{shorter}' with an extra '{lab[i]}'.")

        for i in range(len(lab)):
            for target in self.deletes.get(lab[:i] + lab[i + 1:], ()):
                if len(target) != len(lab):
                    continue
                diff = [j for j in range(len(lab)) if lab[j] != target[j]]
                if len(diff) == 1:
                    return self._finding("typosquatting", "replacement", target,
                                         f"'{lab}' swaps '{target[diff[0]]}' for '{lab[diff[0]]}' in '{target}'.")
                if len(diff) == 2 and diff[1] == diff[0] + 1 and lab[diff[0]] == target[diff[1]]:
                    return self._finding("typosquatting", "transposition", target,
                                         f"'{lab}' swaps two neighbouring letters of '{target}'.")

        if "-" in lab and lab.replace("-", "") in self.by_label:
            return self._finding("domain_spoofing", "hyphenation", lab.replace("-", ""),
                                 f"'{lab}' is '{lab.replace('-', '')}' with a hyphen added.")

        last_sub = sub.split(".")[-1] if sub else ""
        if last_sub and (last_sub + lab) in self.by_label:
            return self._finding("domain_spoofing", "subdomain", last_sub + lab,
                                 f"A dot splits '{last_sub + lab}' so the real domain is {p['registered']}.")

        for part in sub.split("."):
            if part in self.by_label and len(part) >= MIN_COMBO:
                return self._finding("domain_spoofing", "brand-in-subdomain", part,
                                     f"'{part}' appears only as a subdomain; the site really belongs to {p['registered']}.")

        target = next((l for l in self.combo if l in lab), None)
        if target:
            return self._finding("domain_spoofing", "dictionary", target,
                                 f"'{lab}' glues extra words onto the brand '{target}' (combosquatting).")

        path = p["path"].lower()
        target = next((l for l in self.combo if self.by_label[l] in path), None)
        if target:
            return self._finding("domain_spoofing", "brand-in-path", target,
                                 f"{self.by_label[target]} appears only in the path; the site is {p['registered']}.")
        return None
