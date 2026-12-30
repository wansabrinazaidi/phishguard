/* PhishGuard engine for the browser: a line-by-line port of phishguard/analyzer.py and
   phishguard/engine.py, with the TF-IDF + logistic regression model from docs/data/
   (exported by tools/export_web.py). Works in the browser and in Node (for the parity test). */
(function (root) {
  "use strict";

  // ---------- punycode (RFC 3492) ----------
  const BASE = 36, TMIN = 1, TMAX = 26, SKEW = 38, DAMP = 700, INITIAL_BIAS = 72, INITIAL_N = 128;
  function adapt(delta, numPoints, firstTime) {
    let k = 0;
    delta = firstTime ? Math.floor(delta / DAMP) : delta >> 1;
    delta += Math.floor(delta / numPoints);
    for (; delta > ((BASE - TMIN) * TMAX) >> 1; k += BASE) delta = Math.floor(delta / (BASE - TMIN));
    return Math.floor(k + ((BASE - TMIN + 1) * delta) / (delta + SKEW));
  }
  const digitToBasic = (d) => d + 22 + 75 * (d < 26);
  function basicToDigit(c) {
    if (c - 48 < 10) return c - 22;
    if (c - 65 < 26) return c - 65;
    if (c - 97 < 26) return c - 97;
    return BASE;
  }
  function punyDecode(input) {
    const out = [];
    let n = INITIAL_N, i = 0, bias = INITIAL_BIAS;
    let b = input.lastIndexOf("-");
    if (b < 0) b = 0;
    for (let j = 0; j < b; j++) {
      if (input.charCodeAt(j) >= 0x80) throw new Error("punycode");
      out.push(input.charCodeAt(j));
    }
    for (let idx = b > 0 ? b + 1 : 0; idx < input.length;) {
      const oldi = i;
      for (let w = 1, k = BASE; ; k += BASE) {
        if (idx >= input.length) throw new Error("punycode");
        const digit = basicToDigit(input.charCodeAt(idx++));
        if (digit >= BASE) throw new Error("punycode");
        i += digit * w;
        const t = k <= bias ? TMIN : k >= bias + TMAX ? TMAX : k - bias;
        if (digit < t) break;
        w *= BASE - t;
      }
      const len = out.length + 1;
      bias = adapt(i - oldi, len, oldi === 0);
      n += Math.floor(i / len);
      i %= len;
      if (n > 0x10ffff) throw new Error("punycode");
      out.splice(i++, 0, n);
    }
    return String.fromCodePoint(...out);
  }
  function punyEncode(str) {
    const input = Array.from(str, (c) => c.codePointAt(0));
    let n = INITIAL_N, delta = 0, bias = INITIAL_BIAS;
    const out = [];
    for (const c of input) if (c < 0x80) out.push(String.fromCharCode(c));
    const basic = out.length;
    let h = basic;
    if (basic) out.push("-");
    while (h < input.length) {
      let m = 0x10ffff;
      for (const c of input) if (c >= n && c < m) m = c;
      delta += (m - n) * (h + 1);
      n = m;
      for (const c of input) {
        if (c < n) delta++;
        if (c === n) {
          let q = delta;
          for (let k = BASE; ; k += BASE) {
            const t = k <= bias ? TMIN : k >= bias + TMAX ? TMAX : k - bias;
            if (q < t) break;
            out.push(String.fromCharCode(digitToBasic(t + ((q - t) % (BASE - t)))));
            q = Math.floor((q - t) / (BASE - t));
          }
          out.push(String.fromCharCode(digitToBasic(q)));
          bias = adapt(delta, h + 1, h === basic);
          delta = 0;
          h++;
        }
      }
      delta++; n++;
    }
    return out.join("");
  }

  // ---------- Python helpers ----------
  const isAscii = (s) => /^[\x00-\x7f]*$/.test(s);
  const cps = (s) => Array.from(s);
  const PY_WS = "\\s\\x1c-\\x1f\\x85";  // str.strip() also strips these
  const pyStrip = (s) => s.replace(new RegExp(`^[${PY_WS}]+|[${PY_WS}]+$`, "gu"), "");
  const stripDots = (s) => s.replace(/^\.+|\.+$/g, "");
  // nameprep (RFC 3491), close enough for host names: drop B.1 characters, case-fold, NFKC
  const B1 = /[­͏᠆᠋-᠍​-‍⁠︀-️﻿]/g;
  const nameprep = (label) => label.replace(B1, "").toLowerCase().normalize("NFKC");

  function idnaToAsciiLabel(label) {  // encodings.idna.ToASCII
    if (isAscii(label)) {
      if (label.length > 0 && label.length < 64) return label;
      throw new Error("label empty or too long");
    }
    label = nameprep(label);
    if (isAscii(label)) {
      if (label.length > 0 && label.length < 64) return label;
      throw new Error("label empty or too long");
    }
    if (label.toLowerCase().startsWith("xn--")) throw new Error("Label starts with ACE prefix");
    label = "xn--" + punyEncode(label);
    if (label.length > 0 && label.length < 64) return label;
    throw new Error("label empty or too long");
  }
  function idnaEncode(host) {  // str.encode("idna")
    if (!host) return "";
    if (isAscii(host)) {
      const labels = host.split(".");
      for (const l of labels.slice(0, -1)) if (!(l.length > 0 && l.length < 64)) throw new Error("label empty or too long");
      if (labels[labels.length - 1].length >= 64) throw new Error("label too long");
      return host;
    }
    const labels = host.split(/[.。．｡]/);
    let trail = "";
    if (labels.length && !labels[labels.length - 1]) { trail = "."; labels.pop(); }
    return labels.map(idnaToAsciiLabel).join(".") + trail;
  }
  function idnaDecode(host) {  // bytes.decode("idna") on an ASCII host
    if (!host) return "";
    if (!host.toLowerCase().includes("xn--")) return host;
    const labels = host.split(".");
    let trail = "";
    if (labels.length && labels[labels.length - 1] === "") { trail = "."; labels.pop(); }
    return labels.map((label) => {
      if (label.length > 1024) throw new Error("label too long");
      if (label.slice(0, 4).toLowerCase() !== "xn--") return label;
      const result = punyDecode(label.slice(4));
      if (label.toLowerCase() !== idnaToAsciiLabel(result)) throw new Error("IDNA does not round-trip");
      return result;
    }).join(".") + trail;
  }
  function toUnicode(host) { try { return isAscii(host) ? idnaDecode(host) : host; } catch (e) { return host; } }
  function toAscii(host) { try { return idnaEncode(host); } catch (e) { return host; } }

  const SCHEME_CHARS = /^[A-Za-z0-9+\-.]*$/;
  function urlsplit(url) {  // urllib.parse.urlsplit (Python 3.13)
    url = url.replace(/^[\x00-\x20]+/, "").replace(/[\t\r\n]/g, "");
    let scheme = "", netloc = "", query = "";
    const i = url.indexOf(":");
    if (i > 0 && /^[A-Za-z]/.test(url[0]) && SCHEME_CHARS.test(url.slice(0, i))) {
      scheme = url.slice(0, i).toLowerCase();
      url = url.slice(i + 1);
    }
    if (url.slice(0, 2) === "//") {
      let delim = url.length;
      for (const c of "/?#") { const w = url.indexOf(c, 2); if (w >= 0) delim = Math.min(delim, w); }
      netloc = url.slice(2, delim); url = url.slice(delim);
      if ((netloc.includes("[") && !netloc.includes("]")) || (netloc.includes("]") && !netloc.includes("[")))
        throw new Error("Invalid IPv6 URL");
    }
    const h = url.indexOf("#"); if (h >= 0) url = url.slice(0, h);
    const q = url.indexOf("?"); if (q >= 0) { query = url.slice(q + 1); url = url.slice(0, q); }
    return { scheme, netloc, path: url, query };
  }

  const CTLD = ["org", "com", "net", "gov", "edu", "co", "mil", "nom", "ac", "info", "biz", "ne"];
  function domainTld(domain) {  // dnstwist.domain_tld without the optional tld package
    const parts = domain.split(".");
    const d = parts.length > 4 ? [parts.slice(0, parts.length - 3).join("."), ...parts.slice(-3)] : parts;
    if (d.length < 2) return ["", d[0], ""];
    if (d.length === 2) return ["", d[0], d[1]];
    if (CTLD.includes(d[d.length - 2])) return [d.slice(0, -3).join("."), d[d.length - 3], d.slice(-2).join(".")];
    return [d.slice(0, -2).join("."), d[d.length - 2], d[d.length - 1]];
  }

  // ---------- analyzer.py ----------
  const MIN_LABEL = 5, MIN_COMBO = 5;
  const WEAK = new Set(["dictionary", "tld-swap", "brand-in-path", "brand-in-subdomain"]);
  const ASCII_GLYPHS = [["rn", "m"], ["vv", "w"], ["cl", "d"], ["0", "o"], ["1", "l"], ["1", "i"]];
  let SKELETON = {};

  function skeleton(text) {
    return cps(text).map((ch) => {
      if (Object.prototype.hasOwnProperty.call(SKELETON, ch)) return SKELETON[ch];
      const base = cps(ch.normalize("NFKD"))[0];
      return isAscii(base) ? base : ch;
    }).join("");
  }

  function parse(url) {
    url = pyStrip(url);
    if (!url.includes("://")) url = "http://" + url;
    const parts = urlsplit(url);
    const netloc = parts.netloc;
    const at = netloc.lastIndexOf("@");
    const userinfo = at >= 0 ? netloc.slice(0, at) : "";
    const host = stripDots((at >= 0 ? netloc.slice(at + 1) : netloc).split(":")[0]).toLowerCase();
    const hostU = toUnicode(host);
    const [sub, label, tld] = domainTld(hostU);
    return { url, scheme: parts.scheme, userinfo, host: toAscii(hostU), host_unicode: hostU,
             subdomain: sub || "", label: label || "", tld: tld || "",
             registered: tld ? `${label}.${tld}` : label,
             path: parts.path + (parts.query ? "?" + parts.query : "") };
  }

  class Analyzer {
    constructor(brands, whitelist) {
      this.whitelist = new Set([...whitelist, ...brands]);
      this.byLabel = new Map();
      for (const b of brands) {
        const label = domainTld(b)[1];
        if (cps(label).length >= MIN_LABEL)
          if (!this.byLabel.has(label) || (b.endsWith(".com") && !this.byLabel.get(label).endsWith(".com")))
            this.byLabel.set(label, b);
      }
      this.deletes = new Map();
      for (const label of this.byLabel.keys()) {
        const c = cps(label);
        for (let i = 0; i < c.length; i++) {
          const k = [...c.slice(0, i), ...c.slice(i + 1)].join("");
          if (!this.deletes.has(k)) this.deletes.set(k, new Set());
          this.deletes.get(k).add(label);
        }
      }
      this.combo = [...this.byLabel.keys()].filter((l) => cps(l).length >= MIN_COMBO);
    }
    finding(category, technique, label, why) {
      return { category, technique, target: this.byLabel.get(label), explanation: why, weak: WEAK.has(technique) };
    }
    known(p) {
      const host = p.host.startsWith("www.") ? p.host.slice(4) : p.host;
      return this.whitelist.has(host);
    }
    analyze(url) {
      const p = parse(url);
      p.finding = this.find(p);
      p.whitelisted = this.known(p);
      return p;
    }
    find(p) {
      const lab = p.label, sub = p.subdomain, L = cps(lab);
      if (p.userinfo) {
        const shown = p.userinfo.toLowerCase();
        const target = this.combo.find((l) => shown.includes(l));
        if (target) return this.finding("domain_spoofing", "userinfo-at", target,
          `Everything before '@' is ignored by the browser: the link shows '${p.userinfo}' but actually opens ${p.host_unicode}.`);
      }
      if (this.whitelist.has(p.registered)) return null;

      if (!isAscii(lab)) {
        const sk = skeleton(lab);
        if (this.byLabel.has(sk)) return this.finding("homoglyph", "homoglyph", sk,
          `'${lab}' uses look-alike Unicode characters and reads as '${sk}' (registered as punycode ${toAscii(lab)}).`);
      }
      for (const [fake, real] of ASCII_GLYPHS) {
        const swapped = lab.split(fake).join(real);
        if (lab.includes(fake) && this.byLabel.has(swapped) && swapped !== lab)
          return this.finding("homoglyph", "homoglyph", swapped, `'${fake}' looks like '${real}', so '${lab}' reads as '${swapped}'.`);
      }
      if (this.byLabel.has(lab)) return this.finding("domain_spoofing", "tld-swap", lab,
        `Same name as ${this.byLabel.get(lab)} but registered under .${p.tld}.`);
      if (this.deletes.has(lab)) {
        const target = [...this.deletes.get(lab)].sort()[0];
        return this.finding("character_deletion", "omission", target, `'${lab}' is '${target}' with one character removed.`);
      }
      for (let i = 0; i < L.length; i++) {
        const shorter = [...L.slice(0, i), ...L.slice(i + 1)].join("");
        if (this.byLabel.has(shorter)) {
          const tech = (i > 0 && L[i] === L[i - 1]) || (i + 1 < L.length && L[i] === L[i + 1]) ? "repetition" : "insertion";
          return this.finding("character_insertion", tech, shorter, `'${lab}' is '${shorter}' with an extra '${L[i]}'.`);
        }
      }
      for (let i = 0; i < L.length; i++) {
        for (const target of this.deletes.get([...L.slice(0, i), ...L.slice(i + 1)].join("")) || []) {
          const T = cps(target);
          if (T.length !== L.length) continue;
          const diff = [];
          for (let j = 0; j < L.length; j++) if (L[j] !== T[j]) diff.push(j);
          if (diff.length === 1) return this.finding("typosquatting", "replacement", target,
            `'${lab}' swaps '${T[diff[0]]}' for '${L[diff[0]]}' in '${target}'.`);
          if (diff.length === 2 && diff[1] === diff[0] + 1 && L[diff[0]] === T[diff[1]])
            return this.finding("typosquatting", "transposition", target, `'${lab}' swaps two neighbouring letters of '${target}'.`);
        }
      }
      const dehyph = lab.split("-").join("");
      if (lab.includes("-") && this.byLabel.has(dehyph)) return this.finding("domain_spoofing", "hyphenation", dehyph,
        `'${lab}' is '${dehyph}' with a hyphen added.`);
      const lastSub = sub ? sub.split(".").pop() : "";
      if (lastSub && this.byLabel.has(lastSub + lab)) return this.finding("domain_spoofing", "subdomain", lastSub + lab,
        `A dot splits '${lastSub + lab}' so the real domain is ${p.registered}.`);
      for (const part of sub.split(".")) {
        if (this.byLabel.has(part) && cps(part).length >= MIN_COMBO) return this.finding("domain_spoofing", "brand-in-subdomain", part,
          `'${part}' appears only as a subdomain; the site really belongs to ${p.registered}.`);
      }
      let target = this.combo.find((l) => lab.includes(l));
      if (target) return this.finding("domain_spoofing", "dictionary", target,
        `'${lab}' glues extra words onto the brand '${target}' (combosquatting).`);
      const path = p.path.toLowerCase();
      target = this.combo.find((l) => path.includes(this.byLabel.get(l)));
      if (target) return this.finding("domain_spoofing", "brand-in-path", target,
        `${this.byLabel.get(target)} appears only in the path; the site is ${p.registered}.`);
      return null;
    }
  }

  // ---------- engine.py ----------
  const LABELS = {
    legitimate: "Legitimate", typosquatting: "Typosquatting", character_insertion: "Character insertion",
    character_deletion: "Character deletion", homoglyph: "Homoglyph attack", domain_spoofing: "Domain spoofing",
    real_phishing: "Phishing (general)",
  };
  const SCORE_FLOOR = 0.01, SCORE_CEIL = 0.98;
  const CHAR_TECHNIQUES = new Set(["homoglyph", "omission", "insertion", "repetition", "replacement", "transposition"]);
  const GLYPH_PAIRS = new Set(ASCII_GLYPHS.filter(([f]) => f.length === 1).map(([f, r]) => f + "\u0000" + r));
  let CHAR_NAMES = {};

  function describe(ch) {
    const code = "U+" + ch.codePointAt(0).toString(16).toUpperCase().padStart(4, "0");
    return { char: ch, code, name: CHAR_NAMES[ch] || "Unknown" };
  }

  function forensics(labelStr, target) {
    const label = cps(labelStr), real = cps(domainTld(target)[1]);
    const n = label.length, m = real.length;
    const dp = Array.from({ length: n + 1 }, () => new Array(m + 1).fill(0));
    for (let i = 0; i <= n; i++) dp[i][0] = i;
    for (let j = 0; j <= m; j++) dp[0][j] = j;
    for (let i = 1; i <= n; i++)
      for (let j = 1; j <= m; j++)
        dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + (label[i - 1] !== real[j - 1] ? 1 : 0));
    const cells = [];
    let i = n, j = m;
    while (i || j) {
      if (i && j && dp[i][j] === dp[i - 1][j - 1] + (label[i - 1] !== real[j - 1] ? 1 : 0)) {
        const f = label[i - 1], r = real[j - 1];
        let op;
        if (f === r) op = "same";
        else if (skeleton(f) === r || GLYPH_PAIRS.has(f + "\u0000" + r)) op = "lookalike";
        else op = "replaced";
        cells.push({ f, r, op }); i--; j--;
      } else if (i && dp[i][j] === dp[i - 1][j] + 1) {
        cells.push({ f: label[i - 1], r: "", op: "extra" }); i--;
      } else {
        cells.push({ f: "", r: real[j - 1], op: "missing" }); j--;
      }
    }
    cells.reverse();
    for (let k = 0; k + 1 < cells.length; k++) {
      const a = cells[k], b = cells[k + 1];
      if (a.op === "replaced" && b.op === "replaced" && a.f === b.r && a.r === b.f) a.op = b.op = "swapped";
    }
    for (const c of cells) if (c.op !== "same") { c.fake = c.f ? describe(c.f) : null; c.real = c.r ? describe(c.r) : null; }
    return { fake: labelStr, real: real.join(""), cells, changes: cells.filter((c) => c.op !== "same").length };
  }

  function normalize(url) {
    const s = pyStrip(url);
    const k = s.indexOf("://");
    const rest = k >= 0 ? s.slice(k + 3) : s;
    return (rest.toLowerCase().startsWith("www.") ? rest.slice(4) : rest).toLowerCase();
  }

  const round4 = (x) => Math.round(x * 1e4) / 1e4;

  class Model {  // TfidfVectorizer(analyzer="char", ngram_range=(2, 5), sublinear_tf=True) + SGDClassifier(log_loss)
    constructor(meta, vocab, idf, coef) {
      this.classes = meta.classes; this.scales = meta.scales; this.intercepts = meta.intercepts;
      this.nmin = meta.ngram_range[0]; this.nmax = meta.ngram_range[1];
      this.F = meta.n_features; this.idf = idf; this.coef = coef;
      this.index = new Map();
      for (let i = 0; i < vocab.length; i++) this.index.set(vocab[i], i);
    }
    predictProba(text) {
      text = text.toLowerCase().replace(/\s\s+/gu, " ");
      const c = cps(text), tf = new Map();
      for (let n = this.nmin; n < Math.min(this.nmax + 1, c.length + 1); n++)
        for (let i = 0; i + n <= c.length; i++) {
          const idx = this.index.get(c.slice(i, i + n).join(""));
          if (idx !== undefined) tf.set(idx, (tf.get(idx) || 0) + 1);
        }
      const feats = [];
      let norm = 0;
      for (const [idx, count] of tf) { const v = (Math.log(count) + 1) * this.idf[idx]; feats.push([idx, v]); norm += v * v; }
      norm = Math.sqrt(norm) || 1;
      const probs = this.classes.map((_, k) => {
        let d = this.intercepts[k];
        const off = k * this.F, s = this.scales[k];
        for (const [idx, v] of feats) d += (v / norm) * this.coef[off + idx] * s;
        return 1 / (1 + Math.exp(-d));
      });
      const sum = probs.reduce((a, b) => a + b, 0);
      const out = {};
      this.classes.forEach((cl, k) => { out[cl] = probs[k] / sum; });
      return out;
    }
  }

  class PhishGuard {
    constructor(model, analyzer, weakThreshold, sharedHosts) {
      this.model = model; this.analyzer = analyzer; this.weakThreshold = weakThreshold;
      this.sharedHosts = new Set(sharedHosts);
      for (const h of this.sharedHosts) analyzer.whitelist.delete(h);
      this.classes = model.classes;
    }
    modelProbs(info) { return this.model.predictProba(normalize(info.host + info.path)); }
    decide(info, probs) {
      const pPhish = 1 - probs.legitimate;
      let finding = info.finding;
      if (finding && finding.weak && pPhish < this.weakThreshold) finding = null;
      if (finding) return [finding.category, "brand look-alike check", 0.88 + 0.10 * pPhish, finding];
      if (info.whitelisted) return ["legitimate", "known legitimate domain", Math.min(pPhish, 0.03), null];
      if (pPhish >= 0.5) {
        let best = null;
        for (const c of this.classes) if (c !== "legitimate" && (best === null || probs[c] > probs[best])) best = c;
        return [best, "URL pattern model", pPhish, null];
      }
      return ["legitimate", "URL pattern model", pPhish, null];
    }
    classify(url) {
      const info = this.analyzer.analyze(url);
      const probs = this.modelProbs(info);
      const [category, source, pPhish, finding] = this.decide(info, probs);
      const scores = {};
      Object.entries(probs).sort((a, b) => b[1] - a[1]).forEach(([c, v]) => { scores[LABELS[c]] = round4(v); });
      return {
        url, verdict: category !== "legitimate" ? "phishing" : "legitimate",
        category, category_label: LABELS[category],
        phishing_probability: round4(Math.min(Math.max(pPhish, SCORE_FLOOR), SCORE_CEIL)),
        decided_by: source, finding,
        host: info.host, host_unicode: info.host_unicode, registered: info.registered,
        subdomain: info.subdomain, path: info.path, userinfo: info.userinfo, tld: info.tld,
        forensics: finding && CHAR_TECHNIQUES.has(finding.technique) ? forensics(info.label, finding.target) : null,
        is_idn: info.host !== info.host_unicode || info.host.includes("xn--"),
        has_userinfo: Boolean(info.userinfo), scheme: info.scheme,
        shared_platform: this.sharedHosts.has(info.host.startsWith("www.") ? info.host.slice(4) : info.host),
        model_scores: scores,
      };
    }
    check(url) {  // the /api/check endpoint of app.py
      url = pyStrip(url || "");
      if (!url || url.length > 2048) throw new Error("Enter a URL up to 2,048 characters.");
      return this.classify(url);
    }
  }

  function build({ meta, vocab, idf, coef, lookup }) {
    SKELETON = lookup.skeleton; CHAR_NAMES = lookup.char_names;
    const analyzer = new Analyzer(lookup.brands, lookup.whitelist);
    return new PhishGuard(new Model(meta, vocab, idf, coef), analyzer, lookup.weak_threshold, lookup.shared_hosts);
  }

  async function load(base = "data/") {
    const get = (f) => fetch(base + f).then((r) => { if (!r.ok) throw new Error("Failed to fetch"); return r; });
    const [meta, vocab, idf, coef, lookup] = await Promise.all([
      get("model.json").then((r) => r.json()), get("vocab.json").then((r) => r.json()),
      get("idf.f32").then((r) => r.arrayBuffer()), get("coef.i16").then((r) => r.arrayBuffer()),
      get("lookup.json").then((r) => r.json()),
    ]);
    return build({ meta, vocab, idf: new Float32Array(idf), coef: new Int16Array(coef), lookup });
  }

  root.PhishGuardEngine = { load, build, _internals: { punyEncode, punyDecode, toAscii, toUnicode, domainTld, urlsplit, parse } };
})(typeof window !== "undefined" ? window : globalThis);
