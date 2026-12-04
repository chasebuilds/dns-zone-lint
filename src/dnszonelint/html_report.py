"""Self-contained frosted-glass HTML report (no external requests)."""

from __future__ import annotations

import json

from . import __version__
from .lint import LintResult
from .names import relativize
from .rules import RULES


def _payload(result: LintResult) -> dict:
    zones = []
    for z in result.zones:
        zones.append({
            "origin": z.origin,
            "file": z.file,
            "includes": z.includes,
            "records": [{"o": r.owner, "rel": relativize(r.owner, z.origin), "ttl": r.ttl, "t": r.rtype,
                         "d": " ".join(r.rdata)[:160], "line": r.line, "file": r.file} for r in z.records],
        })
    return {
        "version": __version__,
        "counts": result.counts(),
        "suppressed": result.suppressed,
        "zones": zones,
        "findings": [f.to_dict() for f in result.findings],
        "email": result.email,
        "rules": [{"code": r.code, "title": r.title, "severity": r.severity, "category": r.category,
                   "citation": r.citation, "hint": r.hint} for r in RULES.values()],
    }


def to_html(result: LintResult, title: str = "Zone report") -> str:
    data = json.dumps(_payload(result)).replace("</", "<\\/")
    return TEMPLATE.replace("__TITLE__", title).replace("__DATA__", data)


TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<style>
:root {
  --wall: #cdb9a3; --wall-2: #e9ddcf; --wood: #6b4a33; --wood-2: #8a6447; --floor: #b89a80; --glow: #fff6e6; --leaf: #6f7f52; --sofa-1: #4a3a30; --sofa-2: #2c221c;
  --rack: #2b2622; --rack-2: #3d3530; --led: #5fd39a; --led-2: #ffb347;
  --ink: #2a2019; --ink-2: rgba(42, 32, 25, .62); --ink-3: rgba(42, 32, 25, .38);
  --glass: rgba(255, 250, 244, .20); --glass-edge: rgba(255, 255, 255, .55); --card: rgba(255, 252, 248, .52); --card-hi: rgba(255, 255, 255, .78); --solidcard: rgba(255, 252, 248, .84);
  --shadow: rgba(70, 40, 20, .22);
  --me: #e2583a; --good: #1f9a72; --good-bg: rgba(31, 154, 114, .14); --bad: #c8452c; --bad-bg: rgba(226, 88, 58, .14); --warn: #a8670f; --warn-bg: rgba(200, 130, 20, .15);
  --solid: #2a2019; --solid-fg: #fbf5ee; --orb-hi: #fff; --orb-lo: #3f6532;
  --f-ui: "Onest", "Segoe UI", system-ui, -apple-system, sans-serif; --f-num: "Geist Mono", "Cascadia Mono", ui-monospace, Consolas, monospace;
  --r-lg: 28px; --r-md: 18px; --r-pill: 999px;
}
@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) {
  --wall: #2a1f19; --wall-2: #3b2c22; --wood: #1d140e; --wood-2: #33241a; --floor: #241a14; --glow: #ffb867; --leaf: #2f3a24; --rack: #120d0a; --rack-2: #231a15;
  --ink: #f6ece2; --ink-2: rgba(246, 236, 226, .66); --ink-3: rgba(246, 236, 226, .38);
  --glass: rgba(34, 24, 18, .32); --glass-edge: rgba(255, 255, 255, .14); --card: rgba(48, 36, 28, .55); --card-hi: rgba(70, 54, 42, .75); --solidcard: rgba(40, 30, 23, .9);
  --shadow: rgba(0, 0, 0, .45); --me: #ff7a55; --good: #4fd1a1; --good-bg: rgba(79, 209, 161, .14); --bad: #ff8a6a; --bad-bg: rgba(255, 122, 85, .16); --warn: #f0b45a; --warn-bg: rgba(240, 180, 90, .15);
  --solid: #f6ece2; --solid-fg: #2a2019; color-scheme: dark } }
:root[data-theme="dark"] {
  --wall: #2a1f19; --wall-2: #3b2c22; --wood: #1d140e; --wood-2: #33241a; --floor: #241a14; --glow: #ffb867; --leaf: #2f3a24; --rack: #120d0a; --rack-2: #231a15;
  --ink: #f6ece2; --ink-2: rgba(246, 236, 226, .66); --ink-3: rgba(246, 236, 226, .38);
  --glass: rgba(34, 24, 18, .32); --glass-edge: rgba(255, 255, 255, .14); --card: rgba(48, 36, 28, .55); --card-hi: rgba(70, 54, 42, .75); --solidcard: rgba(40, 30, 23, .9);
  --shadow: rgba(0, 0, 0, .45); --me: #ff7a55; --good: #4fd1a1; --good-bg: rgba(79, 209, 161, .14); --bad: #ff8a6a; --bad-bg: rgba(255, 122, 85, .16); --warn: #f0b45a; --warn-bg: rgba(240, 180, 90, .15);
  --solid: #f6ece2; --solid-fg: #2a2019; color-scheme: dark }
* { box-sizing: border-box }
html, body { min-height: 100%; margin: 0 }
body { background: var(--wall); color: var(--ink); font-family: var(--f-ui); font-size: 14px; line-height: 1.5; -webkit-font-smoothing: antialiased }
.num, code { font-family: var(--f-num); font-variant-numeric: tabular-nums; letter-spacing: -.02em }
code { font-size: 12px; word-break: break-all }
.room { position: fixed; inset: 0; z-index: 0; overflow: hidden;
  background: radial-gradient(60% 50% at 78% 18%, var(--glow), transparent 70%), linear-gradient(180deg, var(--wall-2) 0%, var(--wall) 62%, var(--floor) 62.2%, var(--floor) 100%) }
.room i { position: absolute; display: block }
.room .panel { left: 0; top: 0; width: 13%; height: 70%; background: repeating-linear-gradient(90deg, var(--wood) 0 18px, var(--wood-2) 18px 22px) }
.room .window { right: 34%; top: 11%; width: 18%; height: 30%; border-radius: 4px; background: linear-gradient(160deg, var(--glow), var(--wall-2)); opacity: .9 }
.room .rack { right: 7%; top: 12%; width: 17%; height: 62%; border-radius: 8px; background: linear-gradient(90deg, var(--rack-2), var(--rack) 12%, var(--rack) 88%, var(--rack-2));
  box-shadow: inset 0 0 0 6px var(--rack-2), 0 30px 50px -20px rgba(0,0,0,.4) }
.room .rack b { position: absolute; left: 10%; right: 10%; height: 7%; border-radius: 3px; background: linear-gradient(180deg, #4a403a, #2a2420) }
.room .rack b::after { content: ""; position: absolute; right: 10%; top: 40%; width: 6px; height: 6px; border-radius: 50%; background: var(--led); box-shadow: -14px 0 0 var(--led-2), 0 0 8px var(--led); animation: blink 2.4s infinite steps(2) }
.room .rack b:nth-child(2n)::after { animation-delay: -.8s }
.room .rack b:nth-child(3n)::after { animation-delay: -1.5s }
@keyframes blink { 50% { opacity: .25 } }
.room .sofa { left: -4%; bottom: 8%; width: 34%; height: 22%; border-radius: 40px 40px 12px 12px; background: linear-gradient(180deg, var(--sofa-1), var(--sofa-2)) }
.room .lamp { left: 26%; top: 18%; width: 160px; height: 160px; border-radius: 50%; background: radial-gradient(circle, var(--glow) 0%, transparent 65%) }
.room .plant { right: 1%; bottom: 10%; width: 110px; height: 220px; border-radius: 60px 60px 20px 20px; background: radial-gradient(ellipse at 50% 30%, var(--leaf), transparent 70%) }
.room .table { left: 40%; bottom: 4%; width: 26%; height: 9%; border-radius: 50%; background: radial-gradient(ellipse, var(--wood-2), var(--wood) 70%, transparent 72%) }
.glass { background: var(--glass); -webkit-backdrop-filter: blur(26px) saturate(150%); backdrop-filter: blur(26px) saturate(150%);
  border: 1px solid var(--glass-edge); box-shadow: inset 0 1px 0 var(--glass-edge), 0 24px 60px -20px var(--shadow) }
.card { background: var(--card); border: 1px solid var(--glass-edge); border-radius: var(--r-md); box-shadow: inset 0 1px 0 var(--glass-edge); transition: transform .25s cubic-bezier(.2,.8,.2,1), background .25s }
.card.lift:hover { transform: translateY(-4px); background: var(--card-hi) }
.card.solid-read { background: var(--solidcard) }
.app { position: relative; z-index: 1; max-width: 1180px; margin: 0 auto; display: flex; flex-direction: column; gap: 14px; padding: 18px 16px 110px }
.bar { display: flex; align-items: center; gap: 12px; padding: 7px 8px; border-radius: var(--r-pill) }
.who { display: flex; align-items: center; gap: 10px; font-weight: 600; font-size: 13px; white-space: nowrap }
.who b { width: 30px; height: 30px; border-radius: 50%; display: grid; place-items: center; background: var(--solid); color: var(--solid-fg); font-size: 10px; letter-spacing: .04em }
.mid { flex: 1; min-width: 0; display: flex; align-items: center; gap: 8px; max-width: 460px; margin: 0 auto; padding: 7px 14px; border-radius: var(--r-pill); background: var(--card); font-size: 13px; color: var(--ink-2); overflow: hidden; white-space: nowrap; text-overflow: ellipsis }
.mid .orb { flex: none; width: 14px; height: 14px; border-radius: 50%; background: radial-gradient(circle at 35% 35%, var(--orb-hi), var(--me) 55%, var(--orb-lo)) }
.chip { font-size: 12px; padding: 6px 12px; border-radius: var(--r-pill); background: var(--card); white-space: nowrap; color: var(--ink-2); border: 0; font-family: inherit; cursor: pointer }
.chip[aria-pressed="true"] { background: var(--solid); color: var(--solid-fg) }
.stage { border-radius: var(--r-lg); padding: clamp(18px, 3vw, 30px); min-height: 60vh }
.head { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: 12px; margin-bottom: 20px }
h1 { margin: 0; font-size: clamp(24px, 3.4vw, 32px); font-weight: 600; letter-spacing: -.025em }
.sub { margin: 4px 0 0; color: var(--ink-2); max-width: 70ch }
.tag { font-family: var(--f-num); font-size: 11px; padding: 7px 12px; border-radius: var(--r-pill); background: var(--solid); color: var(--solid-fg); white-space: nowrap }
.view { animation: unfrost .45s cubic-bezier(.2,.8,.2,1) both; display: flex; flex-direction: column; gap: 14px }
@keyframes unfrost { from { filter: blur(14px); opacity: .25; transform: scale(.985) } to { filter: none; opacity: 1; transform: none } }
.tiles { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px }
.tile { padding: 16px 18px; display: flex; flex-direction: column; gap: 6px; min-width: 0 }
.tile .lbl { font-size: 12px; color: var(--ink-2) }
.tile .big { font-size: 30px; font-weight: 500 }
.tile.solid { background: var(--solid); color: var(--solid-fg); border-color: transparent }
.tile.solid .lbl, .tile.solid .note { color: inherit; opacity: .75 }
.note { font-size: 12px; color: var(--ink-2) }
.pill { display: inline-flex; align-items: center; gap: 4px; font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: var(--r-pill); width: fit-content; white-space: nowrap }
.pill.good { background: var(--good-bg); color: var(--good) } .pill.bad, .pill.error { background: var(--bad-bg); color: var(--bad) }
.pill.warn, .pill.warning { background: var(--warn-bg); color: var(--warn) } .pill.flat, .pill.info { background: var(--card); color: var(--ink-2) }
.grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 340px), 1fr)); gap: 14px }
.panel-card { padding: 18px 20px; min-width: 0 }
.panel-card h2 { margin: 0 0 10px; font-size: 15px; font-weight: 600; display: flex; align-items: center; gap: 8px; flex-wrap: wrap }
.panel-card p { margin: 0 0 10px; max-width: 70ch }
.auth { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 200px), 1fr)); gap: 10px }
.auth .card { padding: 12px 14px; display: flex; flex-direction: column; gap: 4px; min-width: 0 }
.auth .k { font-size: 12px; color: var(--ink-2); display: flex; justify-content: space-between; gap: 6px; align-items: center }
.auth .v { font-size: 15px; font-weight: 600 }
.fc { display: grid; grid-template-columns: minmax(120px, 260px) minmax(0, 1fr) auto; column-gap: 14px; row-gap: 4px; align-items: center }
.fc .name { font-size: 13px; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap }
.ftrack { position: relative; height: 22px; border-radius: 6px }
.ftrack::before { content: ""; position: absolute; inset: 9px 0 auto; height: 4px; background: var(--ink-3); opacity: .25; border-radius: 4px }
.ftrack .fill { position: absolute; left: 0; top: 5px; height: 12px; border-radius: 0 4px 4px 0; background: var(--c) }
table { width: 100%; border-collapse: collapse; font-size: 13px }
th { text-align: left; font-weight: 500; color: var(--ink-2); font-size: 12px; padding: 0 10px 10px; white-space: nowrap }
td { padding: 9px 10px; border-top: 1px solid var(--glass-edge); vertical-align: top }
tbody tr:hover td { background: var(--card) }
td.n { text-align: right; white-space: nowrap }
.scroll { overflow-x: auto } .scroll table { min-width: 560px }
.hint { font-size: 12px; color: var(--ink-2); margin-top: 3px }
.filters { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 10px }
.tree { font-size: 13px }
.tree details { margin-left: 16px; border-left: 1px dashed var(--ink-3); padding-left: 10px }
.tree > details { margin-left: 0; border-left: 0; padding-left: 0 }
.tree summary { cursor: pointer; padding: 3px 0; display: flex; gap: 8px; align-items: center; flex-wrap: wrap; list-style: none }
.tree summary::-webkit-details-marker { display: none }
.tree summary::before { content: "+"; font-family: var(--f-num); width: 14px; color: var(--ink-3) }
.tree details[open] > summary::before { content: "-" }
.tree .leaf::before { content: " " }
.tree .lbl { font-weight: 600 }
.tree .rr { margin: 2px 0 2px 24px; display: grid; grid-template-columns: 70px 64px minmax(0, 1fr) 46px; gap: 8px; font-size: 12px; color: var(--ink-2) }
.tree .rr b { color: var(--ink); font-weight: 600 }
.ty { font-family: var(--f-num); font-size: 10.5px; padding: 1px 6px; border-radius: 6px; background: var(--card-hi); color: var(--ink-2) }
.steps { margin: 0; padding: 0; list-style: none; display: flex; flex-direction: column; gap: 4px; font-size: 12.5px }
.steps li { display: flex; gap: 8px; align-items: baseline }
.dock { position: fixed; z-index: 5; left: 50%; transform: translateX(-50%); bottom: 16px; display: flex; gap: 4px; padding: 6px; border-radius: var(--r-pill); max-width: calc(100vw - 24px); overflow-x: auto }
.dock button { font: inherit; font-size: 13px; font-weight: 500; color: var(--ink-2); background: transparent; border: 0; padding: 9px 15px; border-radius: var(--r-pill); cursor: pointer; white-space: nowrap }
.dock button:hover { color: var(--ink) }
.dock button[aria-current="page"] { background: var(--card-hi); color: var(--ink); box-shadow: 0 4px 14px -6px var(--shadow) }
button:focus-visible, summary:focus-visible { outline: 2px solid var(--me); outline-offset: 2px }
.empty { color: var(--ink-2); padding: 10px 0 }
@media (prefers-reduced-motion: reduce) { .view, .room .rack b::after { animation: none } .card { transition: none } }
@media (max-width: 860px) { .tiles { grid-template-columns: repeat(2, minmax(0, 1fr)) } .bar .chip { display: none } .room .rack { opacity: .5 } }
@media (max-width: 520px) { .who span { display: none } .fc { grid-template-columns: minmax(0, 1fr) auto } .fc .ftrack { display: none } .tree .rr { grid-template-columns: 56px minmax(0, 1fr) } .tree .rr .ttl, .tree .rr .ln { display: none } }
</style>
</head>
<body>
<div class="room" aria-hidden="true"><i class="panel"></i><i class="window"></i><i class="lamp"></i><i class="rack"><b style="top:6%"></b><b style="top:16%"></b><b style="top:26%"></b><b style="top:36%"></b><b style="top:46%"></b><b style="top:56%"></b><b style="top:66%"></b><b style="top:76%"></b><b style="top:86%"></b></i><i class="sofa"></i><i class="plant"></i><i class="table"></i></div>
<div class="app">
  <header class="bar glass">
    <div class="who"><b>DNS</b><span>dns-zone-lint</span></div>
    <div class="mid"><span class="orb" aria-hidden="true"></span><span id="mid"></span></div>
    <span class="chip" id="ver"></span>
  </header>
  <main class="stage glass" id="stage"></main>
</div>
<nav class="dock glass" aria-label="Views">
  <button type="button" data-view="overview">Overview</button>
  <button type="button" data-view="findings">Findings</button>
  <button type="button" data-view="tree">Zone tree</button>
  <button type="button" data-view="email">Email auth</button>
  <button type="button" data-view="rules">Rules</button>
</nav>
<script id="data" type="application/json">__DATA__</script>
<script>
const D = JSON.parse(document.getElementById("data").textContent);
const stage = document.getElementById("stage");
const esc = s => String(s == null ? "" : s).replace(/[&<>"']/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
const C = D.counts, zones = D.zones.map(z => z.origin).join(", ");
document.getElementById("mid").textContent = `${D.zones.length} zone(s): ${zones}`;
document.getElementById("ver").textContent = `v${D.version}, offline`;
const SEVC = {error: "var(--me)", warning: "var(--warn)", info: "var(--ink-3)"};
let sevFilter = new Set(["error", "warning", "info"]);

function status(ok, warn) { return ok ? `<span class="pill good">ok</span>` : warn ? `<span class="pill warn">check</span>` : `<span class="pill bad">missing</span>` }

function authCard(e) {
  const spf = e.spf, dm = e.dmarc;
  const spfPill = !spf ? status(false) : spf.errors.length || spf.lookups > 10 || /^\+?all$/.test(spf.all || "") ? `<span class="pill bad">problem</span>` : (spf.unknown.length || (spf.all || "").startsWith("?")) ? status(false, true) : status(true);
  const dmPill = !dm ? status(false) : dm.errors.length ? `<span class="pill bad">invalid</span>` : dm.policy === "none" ? `<span class="pill warn">p=none</span>` : status(true);
  const keys = e.dkim.filter(k => !k.revoked);
  const weak = keys.filter(k => k.type === "rsa" && k.bits && k.bits < 2048);
  const dkPill = !e.dkim.length ? `<span class="pill flat">none seen</span>` : weak.length || keys.some(k => k.errors.length) ? `<span class="pill warn">check</span>` : status(true);
  return `<div class="auth">
    <div class="card"><span class="k">SPF ${spfPill}</span><span class="v num">${spf ? `${spf.lookups}${spf.unknown.length ? "+" : ""} / 10` : "none"}</span>
      <span class="note">${spf ? `lookups; ends ${esc(spf.all || "with no all")}${spf.unknown.length ? `; ${spf.unknown.length} external include(s) of unknown cost` : ""}` : "no v=spf1 TXT at the apex"}</span></div>
    <div class="card"><span class="k">DMARC ${dmPill}</span><span class="v">${dm ? `p=${esc(dm.policy)}${dm.pct < 100 ? ` pct=${dm.pct}` : ""}` : "none"}</span>
      <span class="note">${dm ? (dm.rua.length ? `reports to ${esc(dm.rua.join(", "))}` : "no aggregate reports (rua)") : "no _dmarc record"}</span></div>
    <div class="card"><span class="k">DKIM ${dkPill}</span><span class="v">${keys.length} key(s)</span>
      <span class="note">${e.dkim.map(k => `${esc(k.selector)}: ${k.revoked ? "revoked" : esc(k.type) + (k.bits ? " " + k.bits + " bit" : "")}${k.testing ? " (t=y)" : ""}`).join("; ") || "selectors cannot be listed offline; only ones in the zone show"}</span></div>
    <div class="card"><span class="k">MTA-STS / TLS-RPT ${e.mta_sts && e.tls_rpt ? status(true) : e.mx.length ? status(false, true) : `<span class="pill flat">no MX</span>`}</span>
      <span class="v">${e.mta_sts ? "STS" : "no STS"} / ${e.tls_rpt ? "RPT" : "no RPT"}</span><span class="note">${e.mx.length} MX host(s)</span></div>
  </div>`;
}

function overview() {
  const byCode = {};
  D.findings.forEach(f => { byCode[f.code] = byCode[f.code] || {n: 0, sev: f.severity, title: f.title}; byCode[f.code].n++ });
  const rows = Object.entries(byCode).sort((a, b) => b[1].n - a[1].n).slice(0, 12);
  const max = Math.max(1, ...rows.map(r => r[1].n));
  const recs = D.zones.reduce((s, z) => s + z.records.length, 0);
  return `<div class="head"><div><h1>Zone lint report</h1><p class="sub">Static checks of the zone files below. Nothing was resolved over the network, so delegation and takeover findings are hints to verify, not proof.</p></div><span class="tag">${D.zones.length} zone(s), ${recs} records</span></div>
  <div class="tiles">
    <div class="card lift tile solid"><span class="lbl">Errors</span><span class="big num">${C.error}</span><span class="note">break resolution or mail auth</span></div>
    <div class="card lift tile"><span class="lbl">Warnings</span><span class="big num">${C.warning}</span><span class="pill warn">should fix</span></div>
    <div class="card lift tile"><span class="lbl">Info</span><span class="big num">${C.info}</span><span class="pill flat">worth a look</span></div>
    <div class="card lift tile"><span class="lbl">Suppressed</span><span class="big num">${D.suppressed}</span><span class="note">by dnslint: disable comments</span></div>
  </div>
  ${Object.values(D.email).map(e => `<section class="card panel-card"><h2>Email auth: ${esc(e.domain)}</h2>${authCard(e)}</section>`).join("")}
  <section class="card panel-card"><h2>Findings by rule</h2>${rows.length ? `<div class="fc">${rows.map(([code, r]) => `<div class="name"><b class="num">${code}</b> ${esc(r.title)}</div>
    <div class="ftrack"><i class="fill" style="width:${r.n / max * 100}%;--c:${SEVC[r.sev]}"></i></div><div class="num">${r.n}</div>`).join("")}</div>` : `<p class="empty">No findings.</p>`}</section>`;
}

function findings() {
  const list = D.findings.filter(f => sevFilter.has(f.severity));
  const chips = ["error", "warning", "info"].map(s => `<button type="button" class="chip" data-sev="${s}" aria-pressed="${sevFilter.has(s)}">${s} (${C[s]})</button>`).join("");
  return `<div class="head"><div><h1>Findings</h1><p class="sub">Each finding names its rule, the spec it comes from, and a fix. Silence one on its line with <code>; dnslint: disable=CODE</code>.</p></div></div>
  <div class="filters">${chips}</div>
  <section class="card panel-card solid-read"><div class="scroll"><table><thead><tr><th>Where</th><th>Rule</th><th>Finding</th></tr></thead><tbody>
  ${list.map(f => `<tr><td class="num">${esc(f.file)}:${f.line}</td><td><span class="pill ${f.severity}">${f.code}</span></td>
    <td>${esc(f.message)}<div class="hint">${esc(f.hint)} <i>${esc(f.citation)}</i></div></td></tr>`).join("") || `<tr><td colspan="3" class="empty">Nothing at this severity.</td></tr>`}
  </tbody></table></div></section>`;
}

function buildTree(z) {
  const root = {label: z.origin, kids: {}, rrs: [], issues: 0};
  const issuesAt = {};
  D.findings.filter(f => f.zone === z.origin).forEach(f => { issuesAt[f.name] = (issuesAt[f.name] || 0) + 1 });
  z.records.forEach(r => {
    let node = root;
    if (r.rel !== "@") {
      const labels = r.rel === r.o ? [r.o] : r.rel.split(".").reverse();
      for (const l of labels) { node = node.kids[l] = node.kids[l] || {label: l, kids: {}, rrs: [], issues: 0} }
    }
    node.rrs.push(r);
    node.issues = issuesAt[r.o] || 0;
  });
  return root;
}
function renderNode(n, depth) {
  const kids = Object.values(n.kids).sort((a, b) => a.label.localeCompare(b.label));
  const types = [...new Set(n.rrs.map(r => r.t))];
  const sum = `<summary class="${kids.length || n.rrs.length ? "" : "leaf"}"><span class="lbl">${esc(n.label)}</span>${types.map(t => `<span class="ty">${t}</span>`).join("")}${n.issues ? `<span class="pill bad">${n.issues} finding(s)</span>` : ""}</summary>`;
  const rrs = n.rrs.map(r => `<div class="rr"><b>${r.t}</b><span class="ttl num">${r.ttl}</span><code>${esc(r.d)}</code><span class="ln num">L${r.line}</span></div>`).join("");
  return `<details ${depth < 2 ? "open" : ""}>${sum}${rrs}${kids.map(k => renderNode(k, depth + 1)).join("")}</details>`;
}
function tree() {
  return `<div class="head"><div><h1>Zone tree</h1><p class="sub">Names laid out label by label from the apex. Badges show record types; red pills count findings at that name.</p></div></div>
  ${D.zones.map(z => `<section class="card panel-card solid-read"><h2>${esc(z.origin)} <span class="pill flat">${esc(z.file)}</span>${z.includes.length ? `<span class="pill flat">includes ${esc(z.includes.join(", "))}</span>` : ""}</h2><div class="tree">${renderNode(buildTree(z), 0)}</div></section>`).join("")}`;
}

function email() {
  const zonesE = Object.values(D.email);
  return `<div class="head"><div><h1>Email authentication</h1><p class="sub">SPF lookups are counted only through zones given to the linter. External includes cost one lookup each plus an unknown nested amount; they are never resolved.</p></div></div>
  ${zonesE.map(e => `<section class="card panel-card"><h2>${esc(e.domain)}</h2>${authCard(e)}
    <div class="grid2" style="margin-top:12px">
      <div class="card panel-card solid-read"><h2>SPF lookup path</h2>${e.spf ? `<p><code>${esc(e.spf.text)}</code></p><ul class="steps">${e.spf.steps.map(s => `<li style="padding-left:${s.depth * 16}px"><span class="pill ${s.cost == null ? "warn" : s.note.includes("void") || s.note.includes("no SPF") ? "bad" : "flat"} num">${s.cost == null ? "1+?" : s.cost}</span><code>${esc(s.term)}</code><span class="note">${esc(s.note)}</span></li>`).join("") || "<li class='note'>no DNS-querying terms</li>"}</ul>` : `<p class="empty">No SPF record at the apex.</p>`}</div>
      <div class="card panel-card solid-read"><h2>DMARC and DKIM</h2>${e.dmarc ? `<p><code>${esc(e.dmarc.text)}</code></p>` : `<p class="empty">No DMARC record.</p>`}
        ${e.dkim.length ? `<table><thead><tr><th>Selector</th><th>Key</th><th>Flags</th></tr></thead><tbody>${e.dkim.map(k => `<tr><td>${esc(k.selector)}</td><td class="num">${k.revoked ? "revoked" : esc(k.type) + " " + (k.bits || "?")}</td><td>${k.testing ? "t=y" : ""}${k.errors.length ? " malformed" : ""}</td></tr>`).join("")}</tbody></table>` : `<p class="note">No DKIM selectors in the zone.</p>`}</div>
    </div></section>`).join("") || `<p class="empty">No zones with records.</p>`}`;
}

function rules() {
  return `<div class="head"><div><h1>Rules</h1><p class="sub">${D.rules.length} rules with their spec references.</p></div></div>
  <section class="card panel-card solid-read"><div class="scroll"><table><thead><tr><th>Code</th><th>Rule</th><th>Default</th><th>Reference</th></tr></thead><tbody>
  ${D.rules.map(r => `<tr><td class="num">${r.code}</td><td>${esc(r.title)}<div class="hint">${esc(r.hint)}</div></td><td><span class="pill ${r.severity}">${r.severity}</span></td><td>${esc(r.citation)}</td></tr>`).join("")}
  </tbody></table></div></section>`;
}

const VIEWS = {overview, findings, tree, email, rules};
let current = "overview";
function show(name, keepHash) {
  current = VIEWS[name] ? name : "overview";
  stage.innerHTML = `<div class="view">${VIEWS[current]()}</div>`;
  document.querySelectorAll(".dock button").forEach(b => b.dataset.view === current ? b.setAttribute("aria-current", "page") : b.removeAttribute("aria-current"));
  stage.querySelectorAll("[data-sev]").forEach(b => b.addEventListener("click", () => {
    const s = b.dataset.sev; sevFilter.has(s) ? sevFilter.delete(s) : sevFilter.add(s); show("findings", true);
  }));
  if (!keepHash) { try { history.replaceState(null, "", "#" + current) } catch (_) {} scrollTo({top: 0}) }
}
document.querySelectorAll(".dock button").forEach(b => b.addEventListener("click", () => show(b.dataset.view)));
addEventListener("hashchange", () => show(location.hash.slice(1), true));
show(location.hash.slice(1), true);
</script>
</body>
</html>
"""
