"""Python reference results for the JS parity test (tools/parity_test.js).

    PYTHONHASHSEED=0 python tools/parity_reference.py <dataset_combined.csv> <out.jsonl>
"""
import csv
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "phishguard"))
from engine import PhishGuard  # noqa: E402

csv.field_size_limit(10_000_000)
EDGE = [
    "https://paypa1.com/signin", "https://xn--80aa0cbo65f.com/account", "http://maybnk2u.com.my/login",
    "https://paypla.com/verify", "https://paypal.com@help-billing.io/login", "https://www.maybank2u.com.my/home",
    "paypal-online.com", "HTTPS://WWW.PAYPAL.COM/", "https://paypal.com.help-billing.io/", "https://раураӏ.com/x",
    "https://secure-paypal.com.example.xyz:8443/a?b=c#frag", "ftp://example.com", "not_a_url", "http://",
    "https://bit.ly/3abc", "https://docs.google.com/forms/d/e/abc/viewform", "https://xn--pple-43d.com/",
    "https://xn--invalid-.com/", "https://a..b.com/", "https://例え.jp/パス", "  https://amazon.co.uk/  ",
    "http://192.168.0.1/login", "https://github.com/login", "https://www.google.com.evil.co/", "https://g00gle.com",
    "https://rnicrosoft.com/", "https://faceb00k.com/", "https://amaz0n-security.net/verify?id=1&x=2",
    "https://xn--80ak6aa92e.com/", "http://user:pass@example.com:80/path", "https://www.lazada.com.my.verify-login.top/",
    "https://xn--mxail5aa.com", "https://www.netflix.com/browse", "https://login.microsoftonline.com/common",
]

guard = PhishGuard.load()
rows = []
with open(sys.argv[1], encoding="utf-8") as f:
    for r in csv.DictReader(f):
        if r["split"] == "test":
            rows.append((r["attack_category"], r["url"]))
rng = random.Random(1)
by = {}
for cat, url in rows:
    by.setdefault(cat, []).append(url)
sample = []
for cat, urls in sorted(by.items()):
    sample += rng.sample(urls, min(1000, len(urls)))
urls = EDGE + sample

with open(sys.argv[2], "w", encoding="utf-8") as out:
    for url in urls:
        try:
            res = guard.classify(url.strip())
        except Exception as e:  # app.py would answer with a server error
            res = {"error": f"{type(e).__name__}: {e}"}
        out.write(json.dumps({"url": url.strip(), "res": res}, ensure_ascii=False) + "\n")
print(len(urls), "URLs")
