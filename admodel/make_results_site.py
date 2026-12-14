#!/usr/bin/env python3
"""make_results_site.py - build ONE self-contained results website (results_site.html) that
lets you browse every ML test record and every measured result of the project.


It reads what exists and skips what does not, so re-run it whenever new results appear
(eval_extras.json, ablation_window.json, ml_live_scores.csv ...). Open results_site.html in
any browser. No internet, no server, no dependencies beyond the Python standard library.

Inputs (all optional except results.json):
  results/results.json, results_supervised.json, resource_usage.json, comparison.json,
  results/eval_extras.json, results/ablation_window.json
  dashboard.html            (its embedded per-window test scores; made by make_dashboard.py)
  ../fusion_runs_final.csv, ../wazuh_runs_final.csv, ../wazuh_scores.csv
  ml_live_scores.csv        (output of score_ml_live.py, copy it next to this script)
"""
from __future__ import annotations
import csv
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
RES = HERE / "results"
RAW = HERE.parent


def jload(p):
    try:
        return json.loads(Path(p).read_text(encoding="utf-8"))
    except Exception:
        return None


def cload(p):
    try:
        return list(csv.DictReader(open(p, encoding="utf-8", newline="")))
    except Exception:
        return None


def dash_data():
    try:
        s = (HERE / "dashboard.html").read_text(encoding="utf-8")
        i = s.index("const DATA = ") + len("const DATA = ")
        return json.loads(s[i:s.index(";\n", i)])
    except Exception:
        return None


def collect() -> dict:
    d = {
        "anomaly": jload(RES / "results.json"),
        "supervised": jload(RES / "results_supervised.json"),
        "resources": jload(RES / "resource_usage.json"),
        "rules_window": jload(RAW / "adpipe" / "data" / "processed" / "rules_window_scores.json")
                        or jload(HERE.parent / "adpipe" / "data" / "processed" / "rules_window_scores.json"),
        "dash": dash_data(),
        "extras": jload(RES / "eval_extras.json"),
        "ablation": jload(RES / "ablation_window.json"),
        "fusion_runs": cload(RAW / "fusion_runs_final.csv"),
        "wazuh_scores": cload(RAW / "wazuh_scores.csv"),
        "live": cload(HERE / "ml_live_scores.csv"),
        "dataset": jload(HERE.parent / "adpipe" / "data" / "processed" / "dataset_report.json"),
        # measured earlier in the project; sources named so the report can cite them
        "response": {
            "ar": [
                {"rule": 100510, "attack": "AS-REP roasting", "account": "maya", "mttr_s": 1.27},
                {"rule": 100512, "attack": "Kerberoasting (burst)", "account": "svc_sql", "mttr_s": 2.28},
                {"rule": 100514, "attack": "DCSync", "account": "adm.rthapa", "mttr_s": 1.46}],
            "mttr_mean_s": 1.67, "false_containment_rate": 0.0, "fcr_runs": 19,
            "source": "alerts.json alert timestamp to active-responses.log ACTION line; 1 s log resolution"},
    }
    return {k: v for k, v in d.items()}


HTML = r"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AD Threat Detection — Results Explorer</title>
<style>
:root{--bg:#0b0f17;--panel:#121826;--line:#1f2a3c;--ink:#e6edf6;--sub:#8aa0bd;--benign:#3b82f6;
--attack:#f59e0b;--hit:#22c55e;--miss:#ef4444;--acc:#a78bfa;--lstm:#38bdf8;--bilstm:#f472b6;--logbert:#a3e635}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px Inter,"Segoe UI",system-ui,Arial}
.wrap{max-width:1180px;margin:0 auto;padding:22px}h1{font-size:21px;margin:0 0 2px}
.sub{color:var(--sub);font-size:13px;margin-bottom:14px}
.tabs{display:flex;gap:8px;flex-wrap:wrap;margin:12px 0}
.tab{padding:8px 14px;border:1px solid var(--line);background:var(--panel);color:var(--sub);border-radius:8px;cursor:pointer;font-weight:600}
.tab.on{color:var(--ink);border-color:var(--acc);box-shadow:0 0 0 1px var(--acc) inset}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px;margin-bottom:16px}
.panel h2{font-size:15px;margin:0 0 4px}.panel p.n{color:var(--sub);font-size:12.5px;margin:2px 0 10px}
.cards{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:14px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:12px 16px;min-width:170px;flex:1}
.card .v{font-size:24px;font-weight:700}.card .l{color:var(--sub);font-size:12px}
table{width:100%;border-collapse:collapse}th,td{padding:7px 9px;text-align:left;border-bottom:1px solid var(--line);white-space:nowrap}
th{color:var(--sub);font-weight:600;position:sticky;top:0;background:var(--panel)}
td.best{color:var(--hit);font-weight:700}td.num{text-align:right;font-variant-numeric:tabular-nums}
.scroll{max-height:520px;overflow:auto;border:1px solid var(--line);border-radius:8px}
.row{display:flex;gap:16px;flex-wrap:wrap}.col{flex:1;min-width:320px}
select,input{background:#0e1420;color:var(--ink);border:1px solid var(--line);border-radius:6px;padding:6px 8px}
.filters{display:flex;gap:12px;flex-wrap:wrap;align-items:center;margin-bottom:10px;color:var(--sub);font-size:12.5px}
canvas{width:100%;background:#0e1420;border-radius:8px;display:block}
.pill{display:inline-block;padding:1px 8px;border-radius:10px;font-size:11.5px;font-weight:700}
.TP{background:#14532d;color:#86efac}.FP{background:#7c2d12;color:#fdba74}.FN{background:#7f1d1d;color:#fca5a5}.TN{background:#1e293b;color:#94a3b8}
.bar{height:8px;border-radius:4px;background:var(--acc);min-width:2px}.barbg{background:#0e1420;border-radius:4px;width:120px}
.muted{color:var(--sub)}.warn{border-left:3px solid var(--attack);padding:8px 12px;background:#1a1409;border-radius:6px;color:#fcd34d;font-size:12.5px;margin:8px 0}
.legend span{margin-right:14px;color:var(--sub);font-size:12px}.dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:5px}
</style></head><body><div class="wrap">
<h1>Active Directory Threat Detection — Results Explorer</h1>
<div class="sub">Rule-based SIEM, packet inspection and learned detectors (LSTM / BiLSTM / LogBERT) on one labelled lab dataset. Every number on this page comes from all real attack detection of my own result files.</div>
<div class="tabs" id="tabs"></div><div id="view"></div>
</div>
<script>
const D = __DATA__;
const $ = (s,e=document)=>e.querySelector(s);
const f3 = v => v==null||isNaN(v)?"–":Number(v).toFixed(3);
const ms = o => o? (o.mean.toFixed(3)+" ± "+o.std.toFixed(3)) : "–";
const COL = {lstm:"#38bdf8",bilstm:"#f472b6",logbert:"#a3e635"};
const NAMES = {lstm:"LSTM",bilstm:"BiLSTM",logbert:"LogBERT"};
function table(head, rows, opts={}){
  let h = "<table><thead><tr>"+head.map(x=>"<th>"+x+"</th>").join("")+"</tr></thead><tbody>";
  for(const r of rows){ h += "<tr>"+r.map((c,i)=>{
      let cls=""; if(c&&c.best){cls=" class='best'";c=c.v;} else if(c&&c.raw!==undefined){c=c.raw;}
      return "<td"+cls+">"+c+"</td>"}).join("")+"</tr>"; }
  return "<div class='scroll'"+(opts.max?" style='max-height:"+opts.max+"px'":"")+">"+h+"</tbody></table></div>";
}
function best(rows, col, hi=true){ // mark best numeric in column (rows have numeric helpers)
  return rows; }
function missing(msg){ return "<div class='warn'>"+msg+"</div>"; }

/* ---------- tabs ---------- */
const TABS = [["overview","Overview"],["records","Test records"],["curves","ROC / PR"],["attack","Per attack"],
  ["cost","Operational cost"],["runs","Run-level & response"],["extras","Confidence & ablation"],["live","Live ML test"]];
const tabsEl = $("#tabs"); let cur = "overview";
TABS.forEach(([k,t])=>{const b=document.createElement("div");b.className="tab";b.textContent=t;b.dataset.k=k;
  b.onclick=()=>{cur=k;render();};tabsEl.appendChild(b);});
function render(){ [...tabsEl.children].forEach(b=>b.classList.toggle("on",b.dataset.k===cur));
  $("#view").innerHTML=""; VIEWS[cur]($("#view")); }

/* ---------- overview ---------- */
function overview(el){
  const A=D.anomaly||{}, S=D.supervised||{}, ds=D.dataset;
  const t = ds? ds.splits.test : null;
  const P = t? t.attack_windows : null, Nneg = (t)? t.windows-t.attack_windows : null;
  const acc = (recall, fpr) => (P==null||Nneg==null||recall==null||fpr==null) ? null :
    (recall*P + (1-fpr)*Nneg) / (P+Nneg);
  let cards = "";
  if(t) cards += `<div class='card'><div class='v'>${t.windows}</div><div class='l'>test windows (${t.attack_windows} attack)</div></div>`;
  if(ds) cards += `<div class='card'><div class='v'>${ds.splits.train.windows+ds.splits.val.windows+t.windows}</div><div class='l'>windows in dataset · vocab ${ds.vocab_size}</div></div>`;
  const R=D.response; cards += `<div class='card'><div class='v'>${R.mttr_mean_s.toFixed(2)} s</div><div class='l'>mean time to respond (Active Response)</div></div>`;
  cards += `<div class='card'><div class='v'>${(R.false_containment_rate*100).toFixed(0)}%</div><div class='l'>false containment rate (${R.fcr_runs} valid runs)</div></div>`;
  el.innerHTML = "<div class='cards'>"+cards+"</div>";
  const rows=[]; const add=(n,g,r)=>rows.push({n,g,r});
  for(const k of ["lstm","bilstm","logbert"]) if(A[k]) add(NAMES[k],"anomaly (benign-only)",A[k]);
  for(const k of ["lstm","bilstm"]) if(S[k]) add(NAMES[k],"supervised",S[k]);
  rows.forEach(r=>{ const rc=r.r.recall?r.r.recall.mean:null, fp=r.r.fpr?r.r.fpr.mean:null;
    const a=acc(rc,fp); r.r.accuracy = a==null? null : {mean:a, std:null}; });
  const cols=["precision","recall","f1","fpr","accuracy","roc_auc","pr_auc"];
  const bestIdx={}; cols.forEach(c=>{let b=null;rows.forEach((r,i)=>{const v=r.r[c]?r.r[c].mean:null; if(v==null)return;
     if(b===null|| (c==="fpr"? v<rows[b].r[c].mean : v>rows[b].r[c].mean)) b=i;}); bestIdx[c]=b;});
  const fmt=(c,v)=> c==="accuracy" ? f3(v.mean) : ms(v);
  const body = rows.map((r,i)=>[r.n,r.g,...cols.map(c=>{const v=r.r[c]; if(!v)return "–";
     const s=fmt(c,v); return bestIdx[c]===i?{best:1,v:s}:s;})]);
  const W=D.rules_window;
  if(W){ const wAcc = acc(W.recall, W.fpr);
    body.push(["Custom rules","as alerted Nov 9 / Oct 22",f3(W.precision),f3(W.recall),f3(W.f1),f3(W.fpr),wAcc==null?"–":f3(wAcc),"–","–"]); }
  el.innerHTML += `<div class='panel'><h2>Window-level detection on the held-out test split</h2>
   <p class='n'>Mean ± std over seeds. Accuracy is shown as mean only — it is derived from Recall and FPR given the fixed test-split class counts (${t?t.attack_windows:13} attack / ${t?t.windows-t.attack_windows:"?"} benign), not an independently measured metric, and is dominated by the benign majority class: it is not a meaningful ranking metric on this imbalanced split, unlike Precision/Recall/F1/FPR. Green = best learned model for that column (lowest for FPR). Differences between the learned models are inside the noise.</p>`+
   table(["Detector","Training","Precision","Recall","F1","FPR","Accuracy","ROC-AUC","PR-AUC"],body)+"</div>";
  el.innerHTML += missing("The rule row uses the ruleset that was active when the Nov 9 / Oct 22 data was collected. The authoritative rule, packet and fusion results are run-level (see the Run-level tab).");
}

/* ---------- test records ---------- */
function records(el){
  if(!D.dash){ el.innerHTML=missing("No per-window records found. Run make_dashboard.py first (it embeds the test-window scores in dashboard.html), then re-run make_results_site.py."); return; }
  const M=D.dash.models; const atks=[...new Set(M.lstm.windows.map(w=>w.a))];
  el.innerHTML = `<div class='panel'><h2>Every held-out test window, with each model's verdict</h2>
   <p class='n'>${D.dash.test_n} windows, ${D.dash.attack_n} attacks. Score is normalised 0–1 per model; a window is flagged when its score reaches that model's validation-chosen threshold. TP/FP/FN/TN are relative to ground truth.</p>
   <div class='filters'>Model <select id='fm'>${Object.keys(M).map(k=>`<option value='${k}'>${NAMES[k]}</option>`).join("")}</select>
   Attack <select id='fa'><option value=''>all</option>${atks.map(a=>`<option>${a}</option>`).join("")}</select>
   Outcome <select id='fo'><option value=''>all</option><option>TP</option><option>FP</option><option>FN</option><option>TN</option></select>
   <span id='cnt'></span></div><div id='tbl'></div></div>`;
  const draw=()=>{
    const m=$("#fm").value, a=$("#fa").value, o=$("#fo").value; const thr=M[m].threshold;
    const rows=[]; let c={TP:0,FP:0,FN:0,TN:0};
    M[m].windows.forEach((w,i)=>{const flag=w.s>=thr?1:0; const out=w.y?(flag?"TP":"FN"):(flag?"FP":"TN"); c[out]++;
      if((a&&w.a!==a)||(o&&out!==o)) return;
      rows.push([i,w.a,w.y?"attack":"benign",
        `<div style='display:flex;align-items:center;gap:8px'><div class='barbg'><div class='bar' style='width:${(w.s*100).toFixed(0)}%;background:${flag?COL[m]:"#475569"}'></div></div>${w.s.toFixed(3)}</div>`,
        flag?"flagged":"–", `<span class='pill ${out}'>${out}</span>`]);});
    $("#tbl").innerHTML=table(["#","Attack type","Truth","Score (threshold "+thr.toFixed(3)+")","Verdict","Outcome"],rows);
    $("#cnt").innerHTML=`· TP ${c.TP} · FP ${c.FP} · FN ${c.FN} · TN ${c.TN} · showing ${rows.length}`;};
  ["fm","fa","fo"].forEach(id=>$("#"+id).onchange=draw); draw();
}

/* ---------- curves ---------- */
function curve(canvas, series, xl, yl){
  const c=canvas, w=c.width=c.clientWidth*2, h=c.height=c.clientHeight*2, g=c.getContext("2d");
  const L=70,B=60,T=20,Rr=20; g.clearRect(0,0,w,h); g.font="22px sans-serif"; g.lineWidth=2;
  g.strokeStyle="#1f2a3c"; g.fillStyle="#8aa0bd";
  for(let i=0;i<=4;i++){const x=L+(w-L-Rr)*i/4,y=T+(h-T-B)*i/4;
    g.beginPath();g.moveTo(x,T);g.lineTo(x,h-B);g.stroke();g.beginPath();g.moveTo(L,y);g.lineTo(w-Rr,y);g.stroke();
    g.fillText((i/4).toFixed(2),x-18,h-B+26);g.fillText((1-i/4).toFixed(2),12,y+7);}
  g.fillText(xl,w/2-40,h-10); g.save();g.translate(18,h/2+40);g.rotate(-Math.PI/2);g.fillText(yl,0,0);g.restore();
  series.forEach(s=>{g.strokeStyle=s.color;g.lineWidth=3;g.beginPath();
    s.pts.forEach(([x,y],i)=>{const X=L+(w-L-Rr)*x,Y=T+(h-T-B)*(1-y); i?g.lineTo(X,Y):g.moveTo(X,Y);});g.stroke();});
}
function curves(el){
  if(!D.dash){el.innerHTML=missing("Curves need dashboard.html (make_dashboard.py).");return;}
  const M=D.dash.models, ser=(k)=>Object.keys(M).map(m=>({color:COL[m],pts:M[m][k]}));
  const leg=Object.keys(M).map(m=>`<span><span class='dot' style='background:${COL[m]}'></span>${NAMES[m]} (ROC-AUC ${M[m].metrics.roc_auc}, PR-AUC ${M[m].metrics.pr_auc})</span>`).join("");
  el.innerHTML=`<div class='panel'><h2>ROC and precision-recall curves (seed 0, test split)</h2>
   <p class='n'>Threshold-free view. The PR curve is the honest one here: the test set is about 7% attack windows.</p><div class='legend'>${leg}</div>
   <div class='row'><div class='col'><canvas id='c1' style='height:320px'></canvas></div><div class='col'><canvas id='c2' style='height:320px'></canvas></div></div></div>`;
  curve($("#c1"),ser("roc"),"False positive rate","True positive rate");
  curve($("#c2"),ser("pr"),"Recall","Precision");
}

/* ---------- per attack ---------- */
function attack(el){
  const ds=D.dataset, S=D.supervised, A=D.anomaly, M=D.dash?D.dash.models:null;
  let h="";
  if(ds){const t=ds.splits;
    h+=`<div class='panel'><h2>Dataset by attack type</h2><p class='n'>Windows per split, and runs per split. Kerberoasting has runs in test but no attack windows (see note).</p>`+
    table(["Attack","Train windows","Val windows","Test windows","Train runs","Val runs","Test runs"],
      ["asrep","dcsync","kerberoast","spray"].map(a=>[a,t.train.by_attack[a]||0,t.val.by_attack[a]||0,t.test.by_attack[a]||0,
        ds.runs_per_split.train[a]||0,ds.runs_per_split.val[a]||0,ds.runs_per_split.test[a]||0]))+"</div>";}
  const rows=[];
  const cell=v=>v==null?"–":(v*100).toFixed(0)+"%";
  ["asrep","dcsync","spray"].forEach(a=>{
    const r=[a];
    if(M) Object.keys(M).forEach(m=>r.push(cell(M[m].per_attack[a])));
    ["lstm","bilstm"].forEach(m=>r.push(S&&S[m]?cell(S[m].per_attack_recall_last[a]):"–"));
    rows.push(r);});
  rows.push(["kerberoast"].concat(Array(5).fill("n/a — see note")));
  h+=`<div class='panel'><h2>Per-attack recall on the test split</h2><p class='n'>Window-level recall, single seed. Each cell is a handful of windows (asrep 5, dcsync 4, spray 4), so one window moves a value by 20–25 points.</p>`+
    table(["Attack","LSTM anomaly","BiLSTM anomaly","LogBERT anomaly","LSTM supervised","BiLSTM supervised"],rows)+"</div>";
  h+=missing("Kerberoasting has 0 test windows at every window length tested (10/20/30 events — confirmed via the window-length ablation). Its two test-assigned runs have only 3 and 9 labelled events, below even the smallest window length tested, so the segment-length cutoff in build_windows() drops them before a single window can be built. This reflects the attack's short real-world footprint (a brief burst of TGS requests), not a labelling defect. Run-level detection is unaffected — Wazuh rules and packet inspection detect Kerberoasting fine (see Run-level & response).");
  el.innerHTML=h;
}

/* ---------- operational cost ---------- */
function cost(el){
  const A=D.anomaly,R=D.resources; if(!A){el.innerHTML=missing("results.json missing.");return;}
  const rows=["lstm","bilstm","logbert"].map(k=>[NAMES[k],A[k].params.toLocaleString(),ms(A[k].latency_single_ms),ms(A[k].latency_batched_ms),
     R&&R[k]?R[k].memory_mb_delta_peak:"–",R&&R[k]?R[k].windows_scored.toLocaleString():"–",R&&R[k]?R[k].cpu_percent_mean_of_system+"%":"–"]);
  el.innerHTML=`<div class='panel'><h2>Inference latency and resource use (RQ4)</h2>
   <p class='n'>CPU-only PyTorch, 16 logical cores. Memory = peak above a per-process baseline (about 317–322 MB). Throughput = windows scored in 10 s of sustained inference. CPU is about half the machine for all three, so it does not separate them.</p>`+
   table(["Model","Parameters","Latency single (ms)","Latency batched (ms)","Peak memory above baseline (MB)","Windows / 10 s","CPU (% of system)"],rows)+"</div>";
}

/* ---------- run-level & response ---------- */
function runs(el){
  const F=D.fusion_runs, R=D.response; let h="";
  if(F){
    const by={}; F.forEach(r=>{const a=by[r.attack]=by[r.attack]||{n:0,w:0,p:0,any:0,both:0};a.n++;a.w+=+r.wazuh;a.p+=+r.packet;a.any+=+r.any_of;a.both+=+r.both;});
    const sum=Object.entries(by).map(([a,v])=>[a,v.n,v.w+" / "+v.n,v.p+" / "+v.n,v.any+" / "+v.n,v.both+" / "+v.n]);
    const tot=Object.values(by).reduce((s,v)=>({n:s.n+v.n,w:s.w+v.w,p:s.p+v.p,any:s.any+v.any}),{n:0,w:0,p:0,any:0});
    sum.push(["<b>all</b>",tot.n,tot.w+" / "+tot.n,tot.p+" / "+tot.n,tot.any+" / "+tot.n,"–"]);
    h+=`<div class='panel'><h2>Rules, packet inspection and fusion (run level, final ruleset)</h2>
     <p class='n'>Per ground-truth run: did Wazuh custom rules fire, did the packet detector fire, either source (any-of), both.</p>`+
     table(["Attack","Runs","Wazuh rules","Packet detector","Either (any-of)","Both"],sum)+"</div>";
    const miss=F.filter(r=>+r.any_of===0);
    h+=`<div class='panel'><h2>Every run</h2>`+(miss.length?`<p class='n'>${miss.length} run(s) were detected by neither source: ${miss.map(r=>r.run_id).join(", ")}. The 19 of 19 headline figure excludes these as invalid runs; confirm each against its evidence file before citing.</p>`:"")+
     table(["Run","Attack","Rules","Packets","Either","Both"],F.map(r=>[r.run_id,r.attack,+r.wazuh?"✓":"–",+r.packet?"✓":"–",+r.any_of?"✓":"<span style='color:#f87171'>✗</span>",+r.both?"✓":"–"]),{max:420})+"</div>";
  }
  if(D.wazuh_scores){const w=D.wazuh_scores.filter(r=>r.attack!=="TEST"); const det=w.reduce((s,r)=>s+(+r.default_detected),0), n=w.reduce((s,r)=>s+(+r.runs),0);
    h+=`<div class='panel'><h2>Default Wazuh rules baseline</h2><p class='n'>Earlier cumulative scoring: default rules detected ${det} of ${n} runs (${(100*det/n).toFixed(1)}%). The custom-rule columns in that file predate the final ruleset and are not used here.</p>`+
    table(["Attack","Runs","Default detected","Default rate"],w.map(r=>[r.attack,r.runs,r.default_detected,(+r.default_detect_rate*100).toFixed(1)+"%"]))+"</div>";}
  h+=`<div class='panel'><h2>Automated response (Active Response, live-fire)</h2><p class='n'>${R.source}. Mean ${R.mttr_mean_s.toFixed(2)} s; false containment rate ${(R.false_containment_rate*100).toFixed(0)}% over ${R.fcr_runs} valid runs.</p>`+
    table(["Rule","Attack","Account contained","Time to respond (s)"],R.ar.map(a=>[a.rule,a.attack,a.account,a.mttr_s.toFixed(2)]))+"</div>";
  el.innerHTML=h;
}

/* ---------- confidence & ablation ---------- */
function extras(el){
  let h=""; const E=D.extras, B=D.ablation;
  if(E){ const rows=[]; for(const k of Object.keys(E)){const e=E[k],c=e.confusion,ci=e.ci95_bootstrap;
      const f=(m)=>`${f3(e.point[m])} [${ci[m]?ci[m][0]+", "+ci[m][1]:"–"}]`;
      const accPt=(c.tp+c.tn)/(c.tp+c.fp+c.fn+c.tn);
      rows.push([NAMES[k]||k,`${c.tp} / ${c.fp} / ${c.fn} / ${c.tn}`,f("precision"),f("recall"),f("f1"),f("fpr"),f3(accPt),`${e.roc_auc} [${ci.roc_auc?ci.roc_auc.join(", "):"–"}]`]);}
    h+=`<div class='panel'><h2>Confusion matrices and bootstrap 95% confidence intervals</h2><p class='n'>Seed-0 bundles on the test split, 2,000 bootstrap resamples. Accuracy is computed exactly from the confusion counts shown (no bootstrap CI — not resampled by eval_extras.py) and, like the Overview tab's figure, is dominated by the benign majority class on this imbalanced split: treat it as a sanity check, not a ranking metric. Wide intervals on the other columns are the finding: the models cannot be ranked with this much data.</p>`+
      table(["Model","TP / FP / FN / TN","Precision [95% CI]","Recall [95% CI]","F1 [95% CI]","FPR [95% CI]","Accuracy","ROC-AUC [95% CI]"],rows)+"</div>";
  } else h+=missing("Not run yet: <code>python eval_extras.py</code> (writes results/eval_extras.json), then re-run make_results_site.py.");
  if(B){ const rows=[]; for(const w of Object.keys(B)) for(const m of Object.keys(B[w].results)){const r=B[w].results[m];
      rows.push([w,NAMES[m]||m,B[w].test_attack_windows,ms(r.f1),ms(r.precision),ms(r.recall),ms(r.fpr),ms(r.pr_auc)]);}
    h+=`<div class='panel'><h2>Window-length ablation</h2><p class='n'>Dataset rebuilt at each window length (stride = half the window); mean ± std over the seeds used.</p>`+
      table(["Window","Model","Test attack windows","F1","Precision","Recall","FPR","PR-AUC"],rows)+"</div>";
  } else h+=missing("Not run yet: <code>python ablation_window.py</code> (writes results/ablation_window.json), then re-run make_results_site.py.");
  el.innerHTML=h;
}

/* ---------- live ---------- */
function live(el){
  const L=D.live; if(!L){el.innerHTML=missing("No live results yet. Run score_ml_live.py on the manager after a fresh batch, copy ml_live_scores.csv next to make_results_site.py, then re-run it.");return;}
  const by={}; L.forEach(r=>{const a=by[r.attack]=by[r.attack]||{n:0,d:0,lat:[]};a.n++;a.d+=+r.detected; if(r.first_alert_s!=="")a.lat.push(+r.first_alert_s);});
  const med=a=>{if(!a.length)return "–";a=[...a].sort((x,y)=>x-y);return a[Math.floor(a.length/2)].toFixed(1);};
  const rows=Object.entries(by).map(([a,v])=>[a,v.n,v.d+" / "+v.n,(100*v.d/v.n).toFixed(0)+"%",med(v.lat)]);
  el.innerHTML=`<div class='panel'><h2>Live ML alerting through Wazuh (rule 100600) on fresh runs</h2><p class='n'>Advisory alerts only; not wired to Active Response. Detected = an ML alert inside the run window (10 s before to 30 s after).</p>`+
   table(["Attack","Runs","Detected","Rate","Median seconds to first alert"],rows)+"</div>"+
   `<div class='panel'><h2>Per run</h2>`+table(["Run","Attack","Detected","Alerts","First alert (s)"],L.map(r=>[r.run_id,r.attack,+r.detected?"✓":"✗",r.n_alerts,r.first_alert_s||"–"]),{max:420})+"</div>";
}
const VIEWS={overview,records,curves,attack,cost,runs,extras,live};
render();
</script></body></html>"""


def main() -> int:
    data = collect()
    blob = json.dumps(data, separators=(",", ":")).replace("</", "<\\/")
    out = HERE / "results_site.html"
    out.write_text(HTML.replace("__DATA__", blob), encoding="utf-8")
    have = [k for k, v in data.items() if v]
    miss = [k for k, v in data.items() if not v]
    print(f"wrote {out}  ({out.stat().st_size // 1024} KB)")
    print("included:", ", ".join(have))
    if miss:
        print("not found (tabs will show a hint):", ", ".join(miss))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())