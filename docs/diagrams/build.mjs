// Builds the threat-model diagrams: one spec -> <name>.drawio (editable) + <name>.svg (rendered).
// Usage: node build.mjs <out_dir>
// Palette: navy / petrol / teal / sand / bronze. The script also checks the geometry (text fit, overlaps, crossings).
import fs from 'node:fs';
import path from 'node:path';

const NAVY = '#0F172A', PETROL = '#123B4A', TEAL = '#14B8A6', SAND = '#E8E3D9',
  BRONZE = '#B87333', RAISED = '#16243D', SANDMU = '#A9A395';
const FONT = 'Helvetica, Arial, sans-serif';
const LH = 1.35;

// ---------- text width estimate (Helvetica metrics, rounded up) ----------
function cw(ch) {
  if (" .,:;'|!ijl".includes(ch)) return 0.28;
  if ('ftrI()-/'.includes(ch)) return 0.34;
  if ('mwMW'.includes(ch)) return 0.86;
  if (ch >= 'A' && ch <= 'Z') return 0.70;
  if (ch >= '0' && ch <= '9') return 0.56;
  return 0.56;
}
function tw(s, size, bold) {
  let w = 0;
  for (const ch of s) w += cw(ch);
  return w * size * (bold ? 1.08 : 1.0);
}
const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

// ---------- spec builders ----------
function diagram(name, w, h, tag) {
  return { name, w, h, tag, groups: [], boxes: [], edges: [], texts: [] };
}
function group(d, x, y, w, h, label, o = {}) {
  d.groups.push({ id: o.id, x, y, w, h, label, stroke: o.stroke || TEAL, dashed: !!o.dashed, fill: o.fill || RAISED, font: o.font || o.stroke || TEAL });
}
function box(d, id, x, y, w, h, lines, o = {}) {
  d.boxes.push({
    id, x, y, w, h, lines, size: o.size || 12, align: o.align || 'center',
    fill: o.fill || PETROL, stroke: o.stroke || TEAL, font: o.font || SAND,
    dashed: !!o.dashed, bold1: o.bold1 !== false,
  });
}
function edge(d, pts, o = {}) {
  d.edges.push({ pts, src: o.src, dst: o.dst, color: o.color || TEAL, dashed: !!o.dashed, arrow: o.arrow !== false });
}
function text(d, x, y, s, o = {}) {
  d.texts.push({ x, y, s, anchor: o.anchor || 'middle', size: o.size || 12, color: o.color || SAND, bold: !!o.bold });
}

// ---------- geometry checks ----------
function textBBox(t) {
  const w = tw(t.s, t.size, t.bold), h = t.size * 1.2;
  const x0 = t.anchor === 'middle' ? t.x - w / 2 : t.anchor === 'end' ? t.x - w : t.x;
  return { x0: x0 - 2, y0: t.y - t.size, x1: x0 + w + 2, y1: t.y - t.size + h, what: `text "${t.s}"` };
}
const rectOf = (b, what) => ({ x0: b.x, y0: b.y, x1: b.x + b.w, y1: b.y + b.h, what });
const hit = (a, b) => a.x0 < b.x1 && b.x0 < a.x1 && a.y0 < b.y1 && b.y0 < a.y1;
function segHits(p, q, r, pad = 0) {
  const x0 = Math.min(p[0], q[0]), x1 = Math.max(p[0], q[0]), y0 = Math.min(p[1], q[1]), y1 = Math.max(p[1], q[1]);
  return x0 < r.x1 - pad && r.x0 + pad < x1 + 0.01 && y0 < r.y1 - pad && r.y0 + pad < y1 + 0.01
    && !(x1 <= r.x0 + pad || x0 >= r.x1 - pad) && !(y1 <= r.y0 + pad || y0 >= r.y1 - pad);
}
function onBorder(p, b) {
  const [x, y] = p;
  const inX = x >= b.x && x <= b.x + b.w, inY = y >= b.y && y <= b.y + b.h;
  return (inX && (y === b.y || y === b.y + b.h)) || (inY && (x === b.x || x === b.x + b.w));
}
function check(d) {
  const problems = [];
  const boxes = d.boxes.map((b) => rectOf(b, `box ${b.id}`));
  const texts = d.texts.map(textBBox);
  const canvas = { x0: 0, y0: 0, x1: d.w, y1: d.h };
  // box label fits
  for (const b of d.boxes) {
    const pad = b.align === 'left' ? 24 : 16;
    b.lines.forEach((line, i) => {
      const w = tw(line, b.size, b.bold1 && i === 0);
      if (w > b.w - pad) problems.push(`box ${b.id}: line "${line}" is ${w.toFixed(0)} px, box inner ${b.w - pad}`);
    });
    const need = b.lines.length * b.size * LH + 10;
    if (need > b.h) problems.push(`box ${b.id}: ${b.lines.length} lines need ${need.toFixed(0)} px, box has ${b.h}`);
    if (b.x < 0 || b.y < 0 || b.x + b.w > d.w || b.y + b.h > d.h) problems.push(`box ${b.id}: outside canvas`);
  }
  // boxes do not overlap
  for (let i = 0; i < boxes.length; i++) for (let j = i + 1; j < boxes.length; j++)
    if (hit(boxes[i], boxes[j])) problems.push(`${boxes[i].what} overlaps ${boxes[j].what}`);
  // free texts: inside canvas, clear of boxes, of each other, of group labels and of group borders
  const groupLabels = d.groups.filter((g) => g.label).map((g) => ({
    x0: g.x + 8, y0: g.y + 5, x1: g.x + 12 + tw(g.label, 11, true), y1: g.y + 22, what: `group label "${g.label}"` }));
  for (const g of d.groups) {
    const lab = groupLabels.find((l) => l.what === `group label "${g.label}"`);
    if (lab && lab.x1 > g.x + g.w - 4) problems.push(`${lab.what} wider than its group`);
    for (const b of boxes) if (lab && hit(lab, b)) problems.push(`${lab.what} overlaps ${b.what}`);
  }
  texts.forEach((t, i) => {
    if (t.x0 < 0 || t.y0 < 0 || t.x1 > canvas.x1 || t.y1 > canvas.y1) problems.push(`${t.what}: outside canvas`);
    for (const b of boxes) if (hit(t, b)) problems.push(`${t.what} overlaps ${b.what}`);
    for (const l of groupLabels) if (hit(t, l)) problems.push(`${t.what} overlaps ${l.what}`);
    for (let j = i + 1; j < texts.length; j++) if (hit(t, texts[j])) problems.push(`${t.what} overlaps ${texts[j].what}`);
    for (const g of d.groups) {
      const sides = [[[g.x, g.y], [g.x + g.w, g.y]], [[g.x, g.y + g.h], [g.x + g.w, g.y + g.h]],
        [[g.x, g.y], [g.x, g.y + g.h]], [[g.x + g.w, g.y], [g.x + g.w, g.y + g.h]]];
      for (const [p, q] of sides) if (segHits(p, q, t)) problems.push(`${t.what} crosses the border of group "${g.label}"`);
    }
  });
  // edges: endpoints on the border of their boxes; segments clear of other boxes and of texts
  d.edges.forEach((e, n) => {
    const name = `edge ${n} (${e.src || '-'} -> ${e.dst || '-'})`;
    const byId = (id) => d.boxes.find((b) => b.id === id) || d.groups.find((g) => g.id === id);
    if (e.src && !onBorder(e.pts[0], byId(e.src))) problems.push(`${name}: start not on the border of ${e.src}`);
    if (e.dst && !onBorder(e.pts[e.pts.length - 1], byId(e.dst))) problems.push(`${name}: end not on the border of ${e.dst}`);
    for (let i = 0; i + 1 < e.pts.length; i++) {
      const [p, q] = [e.pts[i], e.pts[i + 1]];
      if (p[0] !== q[0] && p[1] !== q[1]) problems.push(`${name}: segment ${i} is not orthogonal`);
      for (const b of d.boxes) if (segHits(p, q, rectOf(b), 1)) problems.push(`${name}: segment ${i} passes through box ${b.id}`);
      for (const t of texts) if (segHits(p, q, t)) problems.push(`${name}: segment ${i} crosses ${t.what}`);
      for (const l of groupLabels) if (segHits(p, q, l)) problems.push(`${name}: segment ${i} crosses ${l.what}`);
    }
  });
  // edges crossing each other
  const segs = [];
  d.edges.forEach((e, n) => { for (let i = 0; i + 1 < e.pts.length; i++) segs.push({ n, p: e.pts[i], q: e.pts[i + 1] }); });
  for (let i = 0; i < segs.length; i++) for (let j = i + 1; j < segs.length; j++) {
    const a = segs[i], b = segs[j];
    if (a.n === b.n) continue;
    const r = { x0: Math.min(b.p[0], b.q[0]) - 0.5, x1: Math.max(b.p[0], b.q[0]) + 0.5, y0: Math.min(b.p[1], b.q[1]) - 0.5, y1: Math.max(b.p[1], b.q[1]) + 0.5 };
    if (segHits(a.p, a.q, r)) problems.push(`edge ${a.n} crosses edge ${b.n}`);
  }
  return problems;
}

// ---------- SVG ----------
function arrowhead(x, y, dx, dy, color) {
  const n = Math.hypot(dx, dy) || 1, ux = dx / n, uy = dy / n, px = -uy, py = ux, L = 10, W = 4;
  const bx = x - ux * L, by = y - uy * L;
  return `<path d="M ${(bx + px * W).toFixed(1)} ${(by + py * W).toFixed(1)} L ${x} ${y} L ${(bx - px * W).toFixed(1)} ${(by - py * W).toFixed(1)} Z" fill="${color}"/>`;
}
function svg(d) {
  const o = [];
  o.push(`<svg xmlns="http://www.w3.org/2000/svg" version="1.1" width="${d.w}" height="${d.h}" viewBox="0 0 ${d.w} ${d.h}" font-family="${FONT}">`);
  o.push(`<title>${esc(d.tag)}</title>`);
  o.push(`<rect x="0" y="0" width="${d.w}" height="${d.h}" fill="${NAVY}"/>`);
  o.push(`<text x="40" y="38" fill="${TEAL}" font-size="11" font-weight="bold">${esc(d.tag)}</text>`);
  for (const g of d.groups) {
    const dash = g.dashed ? ' stroke-dasharray="8 6"' : '';
    o.push(`<rect x="${g.x}" y="${g.y}" width="${g.w}" height="${g.h}" rx="8" ry="8" fill="${g.fill}" stroke="${g.stroke}" stroke-width="1.5"${dash}/>`);
    if (g.label) o.push(`<text x="${g.x + 10}" y="${g.y + 18}" fill="${g.font}" font-size="11" font-weight="bold">${esc(g.label)}</text>`);
  }
  for (const e of d.edges) {
    const dash = e.dashed ? ' stroke-dasharray="6 5"' : '';
    o.push(`<path d="M ${e.pts.map((p) => p.join(' ')).join(' L ')}" fill="none" stroke="${e.color}" stroke-width="2" stroke-linejoin="round"${dash}/>`);
    if (e.arrow) {
      const [x2, y2] = e.pts[e.pts.length - 1], [x1, y1] = e.pts[e.pts.length - 2];
      o.push(arrowhead(x2, y2, x2 - x1, y2 - y1, e.color));
    }
  }
  for (const b of d.boxes) {
    const dash = b.dashed ? ' stroke-dasharray="6 5"' : '';
    o.push(`<rect x="${b.x}" y="${b.y}" width="${b.w}" height="${b.h}" rx="9" ry="9" fill="${b.fill}" stroke="${b.stroke}" stroke-width="2"${dash}/>`);
    const lh = b.size * LH, total = b.lines.length * lh;
    const y0 = b.y + (b.h - total) / 2 + b.size * 0.98;
    const x = b.align === 'left' ? b.x + 12 : b.x + b.w / 2;
    const anchor = b.align === 'left' ? 'start' : 'middle';
    b.lines.forEach((line, i) => {
      const weight = b.bold1 && i === 0 ? ' font-weight="bold"' : '';
      o.push(`<text x="${x}" y="${(y0 + i * lh).toFixed(1)}" fill="${b.font}" font-size="${b.size}" text-anchor="${anchor}"${weight}>${esc(line)}</text>`);
    });
  }
  for (const t of d.texts) {
    const weight = t.bold ? ' font-weight="bold"' : '';
    o.push(`<text x="${t.x}" y="${t.y}" fill="${t.color}" font-size="${t.size}" text-anchor="${t.anchor}"${weight}>${esc(t.s)}</text>`);
  }
  o.push('</svg>');
  return o.join('\n') + '\n';
}

// ---------- draw.io ----------
function drawio(d) {
  const c = [];
  let n = 100;
  const id = () => `c${++n}`;
  const cell = (cid, x, y, w, h, style, value) =>
    `        <mxCell id="${cid}" value="${esc(value)}" style="${style}" vertex="1" parent="1">\n` +
    `          <mxGeometry x="${x}" y="${y}" width="${w}" height="${h}" as="geometry" />\n        </mxCell>`;
  c.push(cell('tag', 40, 24, Math.ceil(tw(d.tag, 11, true)) + 20, 20,
    `text;html=1;strokeColor=none;fillColor=none;align=left;verticalAlign=middle;whiteSpace=nowrap;fontColor=${TEAL};fontFamily=Helvetica;fontSize=11;fontStyle=1;`, d.tag));
  for (const g of d.groups) {
    c.push(cell(g.id || id(), g.x, g.y, g.w, g.h,
      `rounded=1;arcSize=4;whiteSpace=wrap;html=1;fillColor=${g.fill};strokeColor=${g.stroke};strokeWidth=1.5;${g.dashed ? 'dashed=1;dashPattern=8 6;' : ''}` +
      `verticalAlign=top;align=left;spacingLeft=10;spacingTop=4;fontStyle=1;fontSize=11;fontColor=${g.font};fontFamily=Helvetica;`, g.label || ''));
  }
  for (const b of d.boxes) {
    const value = b.lines.map((l, i) => (b.bold1 && i === 0 ? `<b>${esc(l)}</b>` : esc(l))).join('<br>');
    c.push(cell(b.id, b.x, b.y, b.w, b.h,
      `rounded=1;arcSize=15;whiteSpace=wrap;html=1;fillColor=${b.fill};strokeColor=${b.stroke};strokeWidth=2;fontColor=${b.font};fontFamily=Helvetica;fontSize=${b.size};` +
      `${b.dashed ? 'dashed=1;' : ''}${b.align === 'left' ? 'align=left;spacingLeft=12;' : ''}`, value));
  }
  for (const e of d.edges) {
    const first = e.pts[0], last = e.pts[e.pts.length - 1];
    const byId = (bid) => d.boxes.find((b) => b.id === bid) || d.groups.find((g) => g.id === bid);
    const rel = (p, b) => [((p[0] - b.x) / b.w).toFixed(4), ((p[1] - b.y) / b.h).toFixed(4)];
    let style = `edgeStyle=orthogonalEdgeStyle;rounded=1;orthogonalLoop=1;jettySize=auto;html=1;strokeColor=${e.color};strokeWidth=2;fillColor=${e.color};` +
      `${e.dashed ? 'dashed=1;' : ''}${e.arrow ? 'endArrow=block;endFill=1;' : 'endArrow=none;'}`;
    let ends = '';
    if (e.src) { const [rx, ry] = rel(first, byId(e.src)); style += `exitX=${rx};exitY=${ry};exitDx=0;exitDy=0;`; ends += ` source="${e.src}"`; }
    if (e.dst) { const [rx, ry] = rel(last, byId(e.dst)); style += `entryX=${rx};entryY=${ry};entryDx=0;entryDy=0;`; ends += ` target="${e.dst}"`; }
    const mids = e.pts.slice(1, -1).map((p) => `<mxPoint x="${p[0]}" y="${p[1]}" />`).join('');
    const way = mids ? `\n            <Array as="points">${mids}</Array>` : '';
    const sp = e.src ? '' : `\n            <mxPoint x="${first[0]}" y="${first[1]}" as="sourcePoint" />`;
    const tp = e.dst ? '' : `\n            <mxPoint x="${last[0]}" y="${last[1]}" as="targetPoint" />`;
    c.push(`        <mxCell id="${id()}" value="" style="${style}" edge="1" parent="1"${ends}>\n` +
      `          <mxGeometry relative="1" as="geometry">${sp}${tp}${way}\n          </mxGeometry>\n        </mxCell>`);
  }
  for (const t of d.texts) {
    const w = Math.ceil(tw(t.s, t.size, t.bold)) + 12, h = Math.ceil(t.size * 1.6);
    const x = t.anchor === 'middle' ? t.x - w / 2 : t.anchor === 'end' ? t.x - w + 6 : t.x - 6;
    const align = { start: 'left', middle: 'center', end: 'right' }[t.anchor];
    c.push(cell(id(), Math.round(x), Math.round(t.y - t.size * 1.15), w, h,
      `text;html=1;strokeColor=none;fillColor=none;align=${align};verticalAlign=middle;whiteSpace=nowrap;fontColor=${t.color};fontFamily=Helvetica;fontSize=${t.size};${t.bold ? 'fontStyle=1;' : ''}`, t.s));
  }
  return `<?xml version="1.0" encoding="UTF-8"?>\n<mxfile host="app.diagrams.net">\n  <diagram name="${esc(d.name)}" id="${esc(d.name)}">\n` +
    `    <mxGraphModel dx="1200" dy="800" grid="0" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="0" pageScale="1" pageWidth="${d.w}" pageHeight="${d.h}" math="0" shadow="0" background="${NAVY}">\n` +
    `      <root>\n        <mxCell id="0" />\n        <mxCell id="1" parent="0" />\n${c.join('\n')}\n      </root>\n    </mxGraphModel>\n  </diagram>\n</mxfile>\n`;
}

const closedBox = { fill: NAVY, stroke: BRONZE, size: 12 };
const noteBox = { fill: NAVY, stroke: BRONZE, dashed: true, align: 'left', size: 12 };

// =============================== (a) architecture ===============================
function architecture() {
  const d = diagram('architecture', 1240, 868, 'sci-analytics / threat model / architecture, zones and trust boundaries');
  group(d, 40, 70, 500, 180, 'CLOSED ZONE: record-level data and secrets', { stroke: BRONZE, dashed: true, id: 'closed' });
  box(d, 'dumps', 60, 105, 146, 54, ['Raw dumps', 'in the vault'], closedBox);
  box(d, 'rawdb', 217, 105, 146, 54, ['Raw database'], closedBox);
  box(d, 'andb', 374, 105, 146, 54, ['Analytic database'], closedBox);
  box(d, 'inter', 60, 172, 225, 54, ['Intermediate files'], closedBox);
  box(d, 'secrets', 295, 172, 225, 54, ['Secrets', 'credentials, keys'], closedBox);

  group(d, 640, 70, 370, 180, 'ASSISTANT SESSION (Claude Code)', { id: 'session' });
  box(d, 'shell', 655, 112, 165, 82, ['Shell', 'optional sandbox'], { size: 13 });
  box(d, 'tools', 830, 112, 165, 82, ['File tools', 'Read, Edit, Write,', 'Glob, Grep'], { size: 13 });

  box(d, 'provider', 1050, 112, 150, 82, ['Model provider', 'outside party'], { size: 13, fill: NAVY, stroke: SAND });
  edge(d, [[1010, 153], [1050, 153]], { src: 'session', dst: 'provider' });
  text(d, 1125, 214, 'receives everything');
  text(d, 1125, 229, 'the session reads');

  edge(d, [[640, 160], [540, 160]], { src: 'session', dst: 'closed', color: BRONZE, dashed: true });
  text(d, 590, 146, 'B1  denied', { color: BRONZE, bold: true });
  text(d, 590, 180, 'rules, hook,');
  text(d, 590, 195, 'sandbox');

  box(d, 'sentinel', 400, 320, 200, 70, ['Sentinel', 'static check of step code'], { size: 13 });
  box(d, 'code', 690, 320, 220, 70, ['Analysis step code', 'written by the assistant'], { size: 13 });
  box(d, 'guard', 1030, 320, 170, 90, ['Safeguard files', 'config, settings, hook,', 'engine package, build', 'and start-up files'], { size: 12, fill: NAVY });
  box(d, 'process', 40, 470, 280, 70, ['Step process (runner)', 'as the user, outside the sandbox'], { size: 13 });
  box(d, 'gate', 420, 470, 230, 70, ['Gate', 'checks, masking, manifest'], { size: 13 });
  box(d, 'results', 800, 470, 220, 70, ['Results directory', 'written through the gate'], { size: 13 });
  box(d, 'synthetic', 1050, 470, 150, 70, ['Synthetic data', 'tests and demo'], { size: 13, dashed: true });

  edge(d, [[690, 355], [600, 355]], { src: 'code', dst: 'sentinel' });
  text(d, 645, 346, 'checked');
  edge(d, [[800, 250], [800, 320]], { src: 'session', dst: 'code' });
  text(d, 810, 281, 'writes code,', { anchor: 'start' });
  text(d, 810, 296, 'starts steps', { anchor: 'start' });
  edge(d, [[990, 250], [990, 290], [1115, 290], [1115, 320]], { src: 'session', dst: 'guard', dashed: true });
  text(d, 1100, 268, 'B3  ask rule:', { color: BRONZE, bold: true });
  text(d, 1100, 283, 'Edit and Write only');
  edge(d, [[760, 390], [760, 430], [180, 430], [180, 470]], { src: 'code', dst: 'process' });
  text(d, 470, 421, 'the runner executes the code');
  edge(d, [[100, 250], [100, 470]], { src: 'closed', dst: 'process' });
  text(d, 89, 362, 'records', { anchor: 'end' });
  edge(d, [[140, 470], [140, 290], [660, 290], [660, 250]], { src: 'process', dst: 'session', color: BRONZE, dashed: true });
  text(d, 400, 281, 'exception text and output of a step', { color: BRONZE });
  text(d, 400, 307, 'with run_step: exception types and places only');
  edge(d, [[320, 505], [420, 505]], { src: 'process', dst: 'gate' });
  text(d, 370, 496, 'aggregates');
  edge(d, [[650, 505], [800, 505]], { src: 'gate', dst: 'results' });
  text(d, 725, 496, 'B2  intended writer', { color: BRONZE, bold: true });
  edge(d, [[950, 470], [950, 194]], { src: 'results', dst: 'tools' });
  text(d, 961, 440, 'results', { anchor: 'start' });
  edge(d, [[180, 540], [180, 580], [910, 580], [910, 540]], { src: 'process', dst: 'results', color: BRONZE, dashed: true });
  text(d, 545, 571, 'a write past the gate is not stopped at run time', { color: BRONZE });

  group(d, 40, 640, 1160, 125, 'USER: trusted, decides', { stroke: SAND, font: SAND });
  box(d, 'u1', 60, 675, 265, 70, ['Opens and closes the vault', 'and the database'], { bold1: false, size: 13 });
  box(d, 'u2', 345, 675, 265, 70, ['B3  Writes the rules, runs the', 'probe; for the assistant both are', 'denied by command text'], { bold1: false, size: 13 });
  box(d, 'u3', 630, 675, 265, 70, ['Reviews step code before it runs', 'on records (not enforced)'], { bold1: false, size: 13 });
  box(d, 'u4', 915, 675, 265, 70, ['B4  Decides what leaves:', 'commit, send, publish'], { bold1: false, size: 13 });

  edge(d, [[40, 790], [1200, 790]], { color: PETROL, arrow: false });
  text(d, 40, 812, 'Arrows show the direction of data. Solid teal: allowed flow. Dashed bronze: closed zone, denied access, or a path that nothing stops.',
    { anchor: 'start', color: SANDMU });
  text(d, 40, 830, 'Dashed teal: asks for consent, or synthetic data. B1 to B4: trust boundaries.',
    { anchor: 'start', color: SANDMU });
  text(d, 40, 848, "The assistant's file tools may not edit results and sandboxed commands may not write there; the runner and other processes can (THREAT_MODEL.md, section 6).",
    { anchor: 'start', color: SANDMU });
  return d;
}

// =============================== (b) data flow ===============================
function dataFlow() {
  const d = diagram('data-flow', 1240, 678, 'sci-analytics / threat model / data flow from raw data to a published aggregate');
  group(d, 10, 130, 690, 190, 'RECORD-LEVEL: closed to the assistant', { stroke: BRONZE, dashed: true, id: 'records' });
  group(d, 885, 130, 345, 125, 'AGGREGATES: open to the assistant');
  const stages = [
    ['s0', ['Raw dumps', 'in the vault'], closedBox],
    ['s1', ['Raw database', 'dumps loaded 1:1'], closedBox],
    ['s2', ['Analytic database'], closedBox],
    ['s3', ['Analysis step', 'runner process'], closedBox],
    ['s4', ['Gate', 'B2'], { fill: TEAL, stroke: TEAL, font: NAVY, size: 13 }],
    ['s5', ['Results directory'], { size: 12 }],
    ['s6', ['Report or article', 'published aggregate'], { size: 12 }],
  ];
  stages.forEach(([id, lines, o], i) => box(d, id, 20 + 175 * i, 170, 150, 70, lines, o));
  for (let i = 0; i < 6; i++) edge(d, [[170 + 175 * i, 205], [195 + 175 * i, 205]], { src: `s${i}`, dst: `s${i + 1}` });
  box(d, 'inter', 370, 262, 150, 46, ['Intermediate files'], closedBox);
  edge(d, [[570, 240], [570, 285], [520, 285]], { src: 's3', dst: 'inter' });

  text(d, 270, 96, 'User: opens the vault, starts the database');
  text(d, 270, 113, 'Runner: loading steps', { color: SANDMU });
  text(d, 545, 96, 'Assistant: writes and starts the step');
  text(d, 545, 113, 'Runner: executes it', { color: SANDMU });
  edge(d, [[675, 170], [675, 91], [652, 91]], { src: 's3', color: BRONZE, dashed: true });
  text(d, 687, 79, 'exception text and', { anchor: 'start', color: BRONZE });
  text(d, 687, 96, 'output of a step', { anchor: 'start', color: BRONZE });
  text(d, 687, 113, 'with run_step: types and places only', { anchor: 'start', color: SANDMU });
  text(d, 970, 96, 'Assistant: reads results');
  text(d, 970, 113, 'and drafts text', { color: SANDMU });
  text(d, 1145, 96, 'User: publishes');

  box(d, 'r1', 20, 390, 380, 160, [
    'Assistant access is denied here',
    'Permission rules: closed paths, file types, programs',
    'Hook: shell command names a closed program or path',
    'Sandbox: listed paths and record file types unreadable',
    'Denial probe: tests rules and hook in new sessions',
  ], noteBox);
  box(d, 'r2', 420, 390, 270, 160, [
    'Before a step runs on records',
    'Sentinel flags names on its list: print,',
    'logging, file writes, subprocess,',
    'its own gate, a Gate subclass,',
    'setting an attribute named like a',
    'Gate member or gate module name',
    'User reviews the code',
    'The engine forces neither',
  ], noteBox);
  box(d, 'r3', 710, 390, 250, 160, [
    'Gate refuses or masks',
    'Refuses: listed identifier names (also',
    'scan id_fields), repeated dimension',
    'combinations, too many dimensions or',
    'rows, full dates in labels, a write',
    'a link leads out',
    'Masks: counts from 1 to min_n - 1',
    'Labels of masked rows stay,',
    'unless named in mask_labels',
  ], noteBox);
  box(d, 'r4', 980, 390, 240, 160, [
    'Outside the engine',
    'User and data owner decide what',
    'is published',
    'Pre-send scan: not in this',
    'repository',
  ], noteBox);
  const link = (x, y, src, dst) => edge(d, [[x, y], [x, 390]], { src, dst, color: BRONZE, dashed: true, arrow: false });
  link(210, 320, 'records', 'r1');
  link(650, 240, 's3', 'r2');
  link(795, 240, 's4', 'r3');
  link(1145, 240, 's6', 'r4');

  edge(d, [[40, 600], [1200, 600]], { color: PETROL, arrow: false });
  text(d, 40, 624, 'Solid teal: data flow. Dashed bronze: record-level zone, places where a layer can deny or refuse, and a path past the gate.',
    { anchor: 'start', color: SANDMU });
  text(d, 40, 642, 'The gate is the intended writer of the results directory.',
    { anchor: 'start', color: SANDMU });
  text(d, 40, 660, "The assistant's file tools and sandboxed commands may not write there; the runner and other processes can (THREAT_MODEL.md, section 6).",
    { anchor: 'start', color: SANDMU });
  return d;
}

// =============================== (c) one denied action ===============================
function deniedAction() {
  const d = diagram('denied-action', 1240, 586, 'sci-analytics / threat model / one denied action: hook, rules, sandbox');
  box(d, 't0', 30, 90, 180, 84, ['Tool call', 'shell command that names', 'a closed program or path'], { size: 12 });
  box(d, 't1', 280, 90, 230, 84, ['1  PreToolUse hook', 'reads the deployment config,', 'matches closed programs, paths'], { size: 12 });
  box(d, 't2', 590, 90, 230, 84, ['2  Permission rules', 'deny, then ask, then allow'], { size: 12 });
  box(d, 't3', 900, 90, 300, 84, ['3  Command runs in the sandbox', 'optional, OS level; the runner is excluded'], { size: 12, fill: TEAL, font: NAVY });
  edge(d, [[210, 132], [280, 132]], { src: 't0', dst: 't1' });
  edge(d, [[510, 132], [590, 132]], { src: 't1', dst: 't2' });
  text(d, 550, 122, 'no decision');
  edge(d, [[820, 132], [900, 132]], { src: 't2', dst: 't3' });
  text(d, 860, 122, 'allowed');

  box(d, 'note', 30, 270, 200, 140, ['File tools', 'Only step 2 applies:', 'the hook checks shell calls,', 'the sandbox shell commands'],
    { fill: NAVY, stroke: TEAL, dashed: true, align: 'left', size: 12 });
  box(d, 'o1', 250, 270, 220, 140, ['Denied by the hook', 'Reason names the rule, never', 'the command. Unreadable input or', 'config: a denial. Another caught', 'error: exit code 2, which blocks.', 'Any other failure blocks only', 'with onFailure: block', '(v2.1.295 or later)'], noteBox);
  box(d, 'o2', 490, 270, 200, 140, ['Denied by a deny rule', 'Holds whatever the hook', 'returned, unless a mod', 'approves (section 6)'], noteBox);
  box(d, 'o2b', 705, 270, 190, 140, ['Ask rule', 'The user approves or', 'refuses: not a denial.', 'Prompts in every mode'], { ...noteBox, stroke: TEAL });
  box(d, 'o3', 915, 270, 290, 140, ['Reads of listed paths fail', 'The command still runs. Paths on the', 'sandbox list are unreadable, whatever', 'the command text: also record file', 'types. Sandboxed commands may not', 'write to the results directory', 'or to .venv in the workspace'], noteBox);
  const down = (x, src, dst, color) => edge(d, [[x, 174], [x, 270]], { src, dst, color, dashed: true });
  down(395, 't1', 'o1', BRONZE);
  text(d, 405, 228, 'rule matches or no local config', { anchor: 'start', color: BRONZE });
  down(640, 't2', 'o2', BRONZE);
  text(d, 630, 228, 'deny', { anchor: 'end', color: BRONZE });
  down(780, 't2', 'o2b', TEAL);
  text(d, 790, 228, 'ask', { anchor: 'start', color: TEAL });
  down(1050, 't3', 'o3', BRONZE);
  text(d, 1060, 228, 'path on the list', { anchor: 'start', color: BRONZE });

  box(d, 'end', 250, 450, 955, 56, ['The assistant receives the denial or the failed read',
    'Its instructions say: report to the user, do not work around it. That part is an instruction, not an enforcement.'], { size: 12 });
  const fin = (x, src) => edge(d, [[x, 410], [x, 450]], { src, dst: 'end', color: BRONZE, dashed: true });
  fin(360, 'o1');
  fin(590, 'o2');
  fin(1060, 'o3');

  edge(d, [[40, 528], [1200, 528]], { color: PETROL, arrow: false });
  text(d, 40, 550, 'Per the Claude Code documentation: PreToolUse hooks run before the permission prompt; deny and ask rules are evaluated whatever a hook returns.',
    { anchor: 'start', color: SANDMU });
  text(d, 40, 568, 'The hook, the rules and the sandbox list come from one deployment config: a path missing there is missing from all three.',
    { anchor: 'start', color: SANDMU });
  return d;
}

const out = process.argv[2];
if (!out) { console.error('usage: node build.mjs <out_dir>'); process.exit(2); }
fs.mkdirSync(out, { recursive: true });
let failed = false;
for (const d of [architecture(), dataFlow(), deniedAction()]) {
  const problems = check(d);
  for (const p of problems) console.log(`${d.name}: ${p}`);
  failed ||= problems.length > 0;
  for (const [ext, body] of [['drawio', drawio(d)], ['svg', svg(d)]]) {
    if (!/^[\x00-\x7F]*$/.test(body)) { console.log(`${d.name}.${ext}: non-ASCII character`); failed = true; }
    fs.writeFileSync(path.join(out, `${d.name}.${ext}`), body);
  }
  console.log(`${d.name}: ${d.boxes.length} boxes, ${d.edges.length} edges, ${d.texts.length} texts, ${problems.length} problems`);
}
process.exit(failed ? 1 : 0);
