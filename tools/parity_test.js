// Compare docs/engine.js with the Python engine:  node tools/parity_test.js <reference.jsonl>
const fs = require("fs");
const path = require("path");
require(path.join(__dirname, "..", "docs", "engine.js"));

const D = path.join(__dirname, "..", "docs", "data");
const buf = (f, T) => { const b = fs.readFileSync(path.join(D, f)); const a = new ArrayBuffer(b.length); new Uint8Array(a).set(b); return new T(a); };
const guard = globalThis.PhishGuardEngine.build({
  meta: JSON.parse(fs.readFileSync(path.join(D, "model.json"))),
  vocab: JSON.parse(fs.readFileSync(path.join(D, "vocab.json"), "utf8")),
  idf: buf("idf.f32", Float32Array), coef: buf("coef.i16", Int16Array),
  lookup: JSON.parse(fs.readFileSync(path.join(D, "lookup.json"), "utf8")),
});

const lines = fs.readFileSync(process.argv[2], "utf8").trim().split("\n").map(JSON.parse);
let n = 0, verdict = 0, category = 0, decided = 0, finding = 0, host = 0, forens = 0, maxDiff = 0, errors = 0;
const bad = [];
for (const { url, res: py } of lines) {
  n++;
  let js;
  try { js = guard.classify(url); } catch (e) { js = { error: e.message }; }
  if (py.error || js.error) { if (!(py.error && js.error)) bad.push(["error", url, py.error, js.error]); else errors++; continue; }
  const d = Math.abs(py.phishing_probability - js.phishing_probability);
  maxDiff = Math.max(maxDiff, d);
  if (py.verdict === js.verdict) verdict++; else bad.push(["verdict", url, py.verdict, js.verdict, py.phishing_probability, js.phishing_probability]);
  if (py.category === js.category) category++; else bad.push(["category", url, py.category, js.category]);
  if (py.decided_by === js.decided_by) decided++; else bad.push(["decided_by", url, py.decided_by, js.decided_by]);
  const pf = py.finding ? `${py.finding.technique}|${py.finding.target}|${py.finding.explanation}` : "";
  const jf = js.finding ? `${js.finding.technique}|${js.finding.target}|${js.finding.explanation}` : "";
  if (pf === jf) finding++; else bad.push(["finding", url, pf, jf]);
  const ph = [py.host, py.host_unicode, py.registered, py.subdomain, py.path, py.userinfo, py.tld, py.is_idn, py.shared_platform].join("|");
  const jh = [js.host, js.host_unicode, js.registered, js.subdomain, js.path, js.userinfo, js.tld, js.is_idn, js.shared_platform].join("|");
  if (ph === jh) host++; else bad.push(["parse", url, ph, jh]);
  if (JSON.stringify(py.forensics) === JSON.stringify(js.forensics)) forens++; else bad.push(["forensics", url]);
}
const ok = n - errors;
console.log(`${n} URLs (${errors} rejected by both)`);
for (const [k, v] of [["verdict", verdict], ["category", category], ["decided_by", decided], ["finding", finding], ["parsed fields", host], ["forensics", forens]])
  console.log(`  ${k.padEnd(14)} ${v}/${ok} match`);
console.log(`  largest phishing-score difference: ${maxDiff.toFixed(4)}`);
for (const b of bad.slice(0, 25)) console.log("  DIFF", JSON.stringify(b));
console.log(`  ${bad.length} differences in total`);
