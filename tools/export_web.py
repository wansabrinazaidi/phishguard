"""Export PhishGuard's model and lookup data for the browser version (docs/).

    python tools/export_web.py        (run with the same scikit-learn that saved model.joblib)

docs/data/
  vocab.json      the 400,000 character n-grams, in column order
  idf.f32         TF-IDF idf weights, Float32 little-endian
  coef.i16        classifier weights, Int16 little-endian, one row per class (scaled per class)
  model.json      classes, per-class scales, intercepts, vectoriser settings
  lookup.json     brands, whitelist, shared platforms, weak-rule threshold, look-alike map, character names
"""
import json
import os
import sys
import unicodedata

import joblib
import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
APP = os.path.join(ROOT, "phishguard")
OUT = os.path.join(ROOT, "docs", "data")
sys.path.insert(0, APP)
import analyzer  # noqa: E402

os.makedirs(OUT, exist_ok=True)
pipe = joblib.load(os.path.join(APP, "model.joblib"))
vec, clf = pipe.steps[0][1], pipe.steps[-1][1]
assert vec.analyzer == "char" and vec.ngram_range == (2, 5) and vec.sublinear_tf and vec.norm == "l2"

vocab = [None] * len(vec.vocabulary_)
for gram, idx in vec.vocabulary_.items():
    vocab[idx] = gram
with open(os.path.join(OUT, "vocab.json"), "w", encoding="utf-8") as f:
    json.dump(vocab, f, ensure_ascii=False, separators=(",", ":"))
vec.idf_.astype("<f4").tofile(os.path.join(OUT, "idf.f32"))

coef = clf.coef_
scales = np.abs(coef).max(axis=1) / 32767.0
np.round(coef / scales[:, None]).astype("<i2").tofile(os.path.join(OUT, "coef.i16"))
with open(os.path.join(OUT, "model.json"), "w") as f:
    json.dump(dict(classes=[str(c) for c in clf.classes_], scales=scales.tolist(),
                   intercepts=clf.intercept_.tolist(), n_features=len(vocab),
                   ngram_range=list(vec.ngram_range), lowercase=vec.lowercase), f)

brands = json.load(open(os.path.join(APP, "brands.json")))
with open(os.path.join(ROOT, "seeds_sample.txt"), encoding="utf-8") as f:
    brands += [l.split("#")[0].strip().lower() for l in f if "." in l.split("#")[0]]
chars = set(map(chr, range(0x20, 0x7F))) | set(map(chr, range(0xA0, 0x530))) | set(analyzer.SKELETON)
names = {c: unicodedata.name(c).title() for c in sorted(chars) if unicodedata.name(c, "")}
lookup = dict(
    brands=brands,
    whitelist=json.load(open(os.path.join(APP, "whitelist.json"))),
    shared_hosts=json.load(open(os.path.join(APP, "shared_hosts.json"))),
    weak_threshold=json.load(open(os.path.join(APP, "metrics.json")))["weak_threshold"],
    skeleton=analyzer.SKELETON,
    char_names=names,
)
with open(os.path.join(OUT, "lookup.json"), "w", encoding="utf-8") as f:
    json.dump(lookup, f, ensure_ascii=False, separators=(",", ":"))

for name in sorted(os.listdir(OUT)):
    print(f"{name:12} {os.path.getsize(os.path.join(OUT, name)) / 1e6:6.2f} MB")
