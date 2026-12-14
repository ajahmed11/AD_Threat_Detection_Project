#!/usr/bin/env python3
"""
patch_timeline_curve.py — replaces the Alert Activity histogram (discrete
bars) with a smooth filled-area curve, styled consistently with the Model
Monitor score charts. Bucket/counting logic is untouched; only the
rendering inside drawTimeline() changes.

Usage: python3 patch_timeline_curve.py /path/to/new_dash.py
"""
import sys, shutil, datetime

path = sys.argv[1] if len(sys.argv) > 1 else "new_dash.py"

backup = f"{path}.bak.{datetime.datetime.now().strftime('%Y%m%d%H%M%S')}"
shutil.copy(path, backup)
print(f"[ok] backed up to {backup}")

with open(path, "r") as f:
    content = f.read()

OLD = '''function drawTimeline(events) {
  const canvas = document.getElementById("timeline");
  const ctx = canvas.getContext("2d");
  const w = canvas.width, h = canvas.height;
  ctx.clearRect(0, 0, w, h);

  const now = Date.now();
  const buckets = 30;
  const bucketMs = 5 * 60 * 1000 / (buckets / 2);
  const counts = new Array(buckets).fill(0);

  for (const ev of events) {
    const t = new Date(ev.received_at).getTime();
    const diff = now - t;
    const idx = buckets - 1 - Math.floor(diff / bucketMs);
    if (idx >= 0 && idx < buckets) counts[idx]++;
  }

  const maxC = Math.max(1, ...counts);
  const barW = w / buckets;
  for (let i = 0; i < buckets; i++) {
    const barH = (counts[i] / maxC) * (h - 6);
    ctx.globalAlpha = counts[i] > 0 ? 0.9 : 0.12;
    ctx.fillStyle = "#0b8f82";
    ctx.fillRect(i * barW + 1, h - barH, barW - 2, barH || 2);
  }
  ctx.globalAlpha = 1;
}'''

NEW = '''function drawTimeline(events) {
  const canvas = document.getElementById("timeline");
  const ctx = canvas.getContext("2d");
  const w = canvas.width, h = canvas.height;
  ctx.clearRect(0, 0, w, h);

  const now = Date.now();
  const buckets = 30;
  const bucketMs = 5 * 60 * 1000 / (buckets / 2);
  const counts = new Array(buckets).fill(0);

  for (const ev of events) {
    const t = new Date(ev.received_at).getTime();
    const diff = now - t;
    const idx = buckets - 1 - Math.floor(diff / bucketMs);
    if (idx >= 0 && idx < buckets) counts[idx]++;
  }

  const maxC = Math.max(1, ...counts);
  const padT = 8, padB = 4;
  const stepX = w / (buckets - 1);
  const toY = v => h - padB - (v / maxC) * (h - padT - padB);

  ctx.strokeStyle = "rgba(20,28,39,0.06)";
  ctx.lineWidth = 1;
  for (let g = 0; g <= 3; g++) {
    const y = padT + ((h - padT - padB) / 3) * g;
    ctx.beginPath();
    ctx.moveTo(0, y); ctx.lineTo(w, y);
    ctx.stroke();
  }

  const pts = counts.map((c, i) => ({ x: i * stepX, y: toY(c) }));

  ctx.beginPath();
  ctx.moveTo(pts[0].x, h - padB);
  ctx.lineTo(pts[0].x, pts[0].y);
  for (let i = 1; i < pts.length; i++) {
    const midX = (pts[i - 1].x + pts[i].x) / 2;
    const midY = (pts[i - 1].y + pts[i].y) / 2;
    ctx.quadraticCurveTo(pts[i - 1].x, pts[i - 1].y, midX, midY);
  }
  ctx.lineTo(pts[pts.length - 1].x, pts[pts.length - 1].y);
  ctx.lineTo(pts[pts.length - 1].x, h - padB);
  ctx.closePath();
  const grad = ctx.createLinearGradient(0, padT, 0, h - padB);
  grad.addColorStop(0, "rgba(11,143,130,0.28)");
  grad.addColorStop(1, "rgba(11,143,130,0.02)");
  ctx.fillStyle = grad;
  ctx.fill();

  ctx.beginPath();
  ctx.moveTo(pts[0].x, pts[0].y);
  for (let i = 1; i < pts.length; i++) {
    const midX = (pts[i - 1].x + pts[i].x) / 2;
    const midY = (pts[i - 1].y + pts[i].y) / 2;
    ctx.quadraticCurveTo(pts[i - 1].x, pts[i - 1].y, midX, midY);
  }
  ctx.lineTo(pts[pts.length - 1].x, pts[pts.length - 1].y);
  ctx.strokeStyle = "#0b8f82";
  ctx.lineWidth = 2;
  ctx.lineJoin = "round";
  ctx.stroke();

  const last = pts[pts.length - 1];
  ctx.beginPath();
  ctx.arc(last.x, last.y, 3.2, 0, Math.PI * 2);
  ctx.fillStyle = "#0b8f82";
  ctx.fill();
}'''

n = content.count(OLD)
if n != 1:
    print(f"[error] expected exactly 1 match for the old drawTimeline() function, found {n} — aborting, no changes written")
    sys.exit(1)

content = content.replace(OLD, NEW, 1)

with open(path, "w") as f:
    f.write(content)

print("[ok] drawTimeline() replaced with smooth filled-area curve")

import py_compile
try:
    py_compile.compile(path, doraise=True)
    print("[ok] file still compiles as valid Python")
except py_compile.PyCompileError as e:
    print(f"[error] patched file failed to compile: {e}")
    print("[action] restoring backup")
    shutil.copy(backup, path)
    sys.exit(1)

print("[done] Alert Activity is now a smooth curve")
