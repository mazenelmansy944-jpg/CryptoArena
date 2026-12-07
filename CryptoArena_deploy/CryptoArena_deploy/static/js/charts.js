// Minimal SVG charts (no external libraries — works offline during the demo).

const esc = (s) => String(s).replace(/[&<>]/g, (c) => `&#${c.charCodeAt(0)};`);

// Grouped vertical bars. series = [{name, color, values: []}]
export function bars({ labels, series, height = 210, max, decimals = 1 }) {
  const W = 760, H = height, left = 34, bottom = 22, top = 10;
  const plotW = W - left - 6, plotH = H - top - bottom;
  const peak = max || Math.max(1e-9, ...series.flatMap((s) => s.values));
  const slot = plotW / labels.length;
  const barW = Math.max(2, (slot * 0.78) / series.length);
  let svg = `<svg class="chart" viewBox="0 0 ${W} ${H}" role="img">`;
  for (let i = 0; i <= 4; i++) {
    const y = top + plotH - (plotH * i) / 4;
    svg += `<line class="gridl" x1="${left}" x2="${W}" y1="${y}" y2="${y}"/>`;
    svg += `<text x="${left - 5}" y="${y + 3}" text-anchor="end">${((peak * i) / 4).toFixed(decimals)}</text>`;
  }
  labels.forEach((lab, i) => {
    const x0 = left + i * slot + slot * 0.11;
    series.forEach((s, j) => {
      const v = s.values[i] || 0;
      const h = (v / peak) * plotH;
      svg += `<rect x="${x0 + j * barW}" y="${top + plotH - h}" width="${barW - 1}" height="${h}" rx="2" fill="${s.color}"><title>${esc(lab)} · ${esc(s.name)}: ${v}</title></rect>`;
    });
    svg += `<text x="${left + i * slot + slot / 2}" y="${H - 6}" text-anchor="middle">${esc(lab)}</text>`;
  });
  return svg + "</svg>";
}

// Horizontal bars, one per row: rows = [{label, value, color}]
export function hbars(rows, { unit = "", decimals = 1, log = false } = {}) {
  const W = 760, rowH = 26, left = 160, H = rows.length * rowH + 6;
  const f = (v) => (log ? Math.log10(Math.max(v, 0) + 1) : v);
  const peak = Math.max(1e-9, ...rows.map((r) => f(r.value)));
  let svg = `<svg class="chart" viewBox="0 0 ${W} ${H}">`;
  rows.forEach((r, i) => {
    const y = i * rowH + 4;
    const w = (f(r.value) / peak) * (W - left - 110);
    svg += `<text x="${left - 8}" y="${y + 15}" text-anchor="end" style="font-size:11.5px">${esc(r.label)}</text>`;
    svg += `<rect x="${left}" y="${y + 3}" width="${Math.max(w, 2)}" height="16" rx="4" fill="${r.color || "var(--blue)"}"/>`;
    svg += `<text x="${left + Math.max(w, 2) + 6}" y="${y + 15}" style="font-size:11.5px;fill:var(--muted)">${esc(r.text ?? Number(r.value).toLocaleString("en-US", { maximumFractionDigits: decimals }) + unit)}</text>`;
  });
  return svg + "</svg>";
}

// Circular score gauge
export function gauge(score, color) {
  const r = 78, c = 2 * Math.PI * r, off = c * (1 - score / 100);
  return `<svg viewBox="0 0 180 180"><circle cx="90" cy="90" r="${r}" fill="none" stroke="var(--line)" stroke-width="14"/>
    <circle cx="90" cy="90" r="${r}" fill="none" stroke="${color}" stroke-width="14" stroke-linecap="round"
    stroke-dasharray="${c}" stroke-dashoffset="${c}" style="transition:stroke-dashoffset 1.2s cubic-bezier(.2,.8,.2,1)" data-off="${off}"/></svg>`;
}
