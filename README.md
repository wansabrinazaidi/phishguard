# PhishGuard

Paste a URL to get a verdict, the attack type (typosquatting, homoglyph, domain spoofing and so on),
the brand being imitated and a plain-English explanation.

How it decides:
1. **Brand look-alike check** (`analyzer.py`): compares the domain with the protected brands
   (Tranco top 1,000 plus `seeds_sample.txt`).
2. **Known legitimate site**: an exact host match in the training whitelist.
3. **URL pattern model** (`model.joblib`): TF-IDF of 2–5 character n-grams with logistic regression.

The website only reads the text of the URL; it never visits the link. A "legitimate" result is not a
guarantee that a site is safe.

## Live site (GitHub Pages)

**https://wansabrinazaidi.github.io/phishguard/**

The `docs/` folder is a static version that runs entirely in the browser: `docs/engine.js` is a
line-by-line JavaScript port of `analyzer.py` and `engine.py`, and `docs/data/` holds the same model
exported by `tools/export_web.py`. On 5,974 test URLs it gives the same verdict, attack type, brand and
explanation as the Python app (largest score difference 0.0001); check with `tools/parity_reference.py`
and `node tools/parity_test.js`.

**Exhibition game:** https://wansabrinazaidi.github.io/phishguard/game/ (`docs/game/index.html`).
"Spot the Legitimate URL" shows seven scam messages, each with a real and a phishing link, and keeps a
leaderboard in the browser of the device it is played on.

## Run locally

```bash
pip install -r requirements.txt
cd phishguard
python app.py          # http://127.0.0.1:5050
```

## Deploy

`render.yaml` deploys it as a free Render web service (gunicorn, Python 3.13). The model was saved with
scikit-learn 1.9.1, so keep that version pinned.
