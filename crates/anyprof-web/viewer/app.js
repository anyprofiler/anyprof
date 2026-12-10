"use strict";

// Profile text and local source lines are written strictly via textContent or
// canvas fillText. Nothing from the profile or source file is parsed as HTML.

const ROW = 21;
const TRACK = 26;
const GUTTER = 128;
const FLAME_ROW = 18;
const FLAME_LEVELS = 512;

const FLAME_LIGHT = {
  node: [[238, 188, 104], [232, 174, 88], [242, 198, 122], [224, 164, 78]],
  browser: [[238, 188, 104], [232, 174, 88], [242, 198, 122], [224, 164, 78]],
  python: [[118, 202, 176], [102, 190, 164], [134, 210, 186], [92, 178, 152]],
  rust: [[232, 154, 122], [222, 138, 106], [240, 168, 138], [212, 128, 96]],
  go: [[120, 194, 228], [104, 182, 220], [138, 204, 234], [94, 170, 210]],
  java: [[178, 156, 226], [164, 140, 218], [190, 170, 232], [152, 128, 208]],
  kernel: [[234, 140, 132], [224, 124, 116], [240, 156, 148], [214, 114, 106]],
  native: [[144, 182, 224], [130, 170, 216], [158, 192, 230], [118, 158, 206]],
  meta: [[172, 184, 204], [162, 176, 198]],
};

const FLAME_DARK = {
  node: [[166, 116, 38], [152, 104, 32], [178, 126, 46], [140, 94, 28]],
  browser: [[166, 116, 38], [152, 104, 32], [178, 126, 46], [140, 94, 28]],
  python: [[38, 128, 106], [32, 116, 96], [46, 140, 116], [28, 104, 86]],
  rust: [[164, 84, 54], [150, 74, 46], [176, 94, 62], [138, 66, 40]],
  go: [[40, 118, 162], [34, 106, 148], [48, 130, 174], [30, 96, 136]],
  java: [[108, 82, 168], [96, 72, 156], [120, 92, 180], [88, 64, 144]],
  kernel: [[164, 68, 64], [150, 58, 54], [176, 78, 72], [138, 50, 48]],
  native: [[54, 102, 158], [46, 92, 146], [64, 114, 170], [40, 82, 134]],
  meta: [[68, 84, 112], [60, 76, 104]],
};

const CHROME_CAT_LIGHT = {
  Scripting: [[238, 188, 104], [232, 174, 88], [242, 198, 122], [224, 164, 78]],
  Rendering: [[184, 156, 228], [172, 142, 220], [196, 170, 234], [160, 130, 212]],
  Painting: [[120, 200, 152], [104, 188, 138], [136, 210, 166], [94, 176, 126]],
  Loading: [[122, 180, 232], [106, 168, 224], [138, 192, 238], [94, 156, 214]],
  GC: [[234, 146, 138], [224, 130, 122], [240, 160, 152], [214, 118, 110]],
  "User Timing": [[112, 200, 198], [96, 188, 186], [128, 210, 208], [86, 176, 174]],
  GPU: [[134, 186, 214], [120, 174, 204], [148, 196, 222], [108, 162, 194]],
  System: [[176, 186, 204], [164, 176, 196]],
};

const CHROME_CAT_DARK = {
  Scripting: [[166, 116, 38], [152, 104, 32], [178, 126, 46], [140, 94, 28]],
  Rendering: [[112, 84, 172], [98, 72, 160], [124, 96, 184], [88, 62, 148]],
  Painting: [[44, 128, 80], [36, 116, 70], [54, 140, 90], [30, 104, 62]],
  Loading: [[44, 106, 166], [36, 94, 154], [54, 118, 178], [30, 84, 142]],
  GC: [[164, 72, 66], [150, 62, 56], [176, 82, 76], [138, 54, 48]],
  "User Timing": [[36, 128, 126], [30, 116, 114], [46, 140, 138], [26, 104, 102]],
  GPU: [[48, 112, 148], [40, 100, 136], [58, 124, 160], [34, 90, 124]],
  System: [[72, 86, 112], [62, 76, 102]],
};

const TRACK_HEADER_H = 20;
const TRACK_GAP_H = 6;

const state = {
  session: null,
  tree: null,
  byId: new Map(),
  byParent: new Map(),
  expanded: new Set(),
  collapsedPaths: new Set(),
  manualExpandedPaths: new Set(),
  flat: [],
  selectedNode: null,
  selectedFrame: null,
  zoomNode: null,
  pane: "tree",
  previousPane: "tree",
  invert: false,
  hideSystem: false,
  query: "",
  sortKey: "weight",
  sortDir: -1,
  userSorted: false,
  tracks: null,
  view: null,
  selection: null,
  generation: 0,
  sourceGen: 0,
  flameChartGen: 0,
  timeline: null,
  flameChart: null,
  flameChartRects: [],
  flameChartDrag: null,
  selectedSpanKey: null,
  flameHeight: null,
  multiRuntime: false,
  brushTimer: null,
};

const SVG_NS = "http://www.w3.org/2000/svg";

const $ = (id) => document.getElementById(id);

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text != null) node.textContent = text;
  return node;
}

function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function focusIcon(isFocused) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 12 12");
  const path = document.createElementNS(SVG_NS, "path");
  path.setAttribute(
    "d",
    isFocused
      ? "M3.2 2.2L6 5l2.8-2.8 1 1L7 6l2.8 2.8-1 1L6 7 3.2 9.8l-1-1L5 6 2.2 3.2l1-1z"
      : "M2.2 5.3h5.7L5.6 3l1-1 4 4-4 4-1-1 2.3-2.3H2.2V5.3z"
  );
  svg.appendChild(path);
  return svg;
}

function catIcon(frame) {
  const rt = frame.runtime || "native";
  let cls = "cat-user";
  let pathD = "M7 3a2.1 2.1 0 1 1 0 4.2A2.1 2.1 0 0 1 7 3zm-3.8 8.3c0-1.9 1.7-3.1 3.8-3.1s3.8 1.2 3.8 3.1v.5H3.2v-.5z";
  let title = rt;
  const gearD = "M6.1 2h1.8l.3 1.4.9.4 1.2-.8 1.3 1.3-.8 1.2.4.9L12.6 6.7v1.8l-1.4.3-.4.9.8 1.2-1.3 1.3-1.2-.8-.9.4-.3 1.4H6.1l-.3-1.4-.9-.4-1.2.8-1.3-1.3.8-1.2-.4-.9-1.4-.3V6.7l1.4-.3.4-.9-.8-1.2L3.7 3l1.2.8.9-.4.3-1.4zM7 5.2a2.4 2.4 0 1 0 0 4.8 2.4 2.4 0 0 0 0-4.8z";
  if (state.session && state.session.format === "chrome-trace" && frame.module) {
    const cat = frame.module;
    title = cat;
    if (cat === "Scripting") {
      cls = "cat-js";
    } else if (cat === "Rendering") {
      cls = "cat-java";
    } else if (cat === "Painting" || cat === "User Timing") {
      cls = "cat-python";
    } else if (cat === "Loading" || cat === "GPU") {
      cls = "cat-go";
    } else if (cat === "GC") {
      cls = "cat-kernel";
      pathD = gearD;
    } else if (cat === "System") {
      cls = "cat-system";
      pathD = gearD;
    }
  } else if (rt === "kernel") {
    cls = "cat-kernel";
    pathD = "M2 4.4L7 2l5 2.4v1H2v-1zm1.1 1.9h1.4v4H3.1v-4zm3.2 0h1.4v4H6.3v-4zm3.2 0h1.4v4H9.5v-4zM2 11.1h10v1.2H2v-1.2z";
    title = "kernel";
  } else if (frame.system || frame.name === "(idle)" || frame.name === "(program)") {
    cls = "cat-system";
    pathD = gearD;
    title = frame.system ? (rt + " (system library)") : "runtime";
  } else if (rt === "python") {
    cls = "cat-python";
  } else if (rt === "rust") {
    cls = "cat-rust";
  } else if (rt === "go") {
    cls = "cat-go";
  } else if (rt === "java") {
    cls = "cat-java";
  } else if (rt === "node" || rt === "browser") {
    cls = "cat-js";
  }
  const badge = el("span", "cat-icon " + cls);
  badge.title = title;
  badge.setAttribute("aria-hidden", "true");
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 14 14");
  const path = document.createElementNS(SVG_NS, "path");
  path.setAttribute("d", pathD);
  svg.appendChild(path);
  badge.appendChild(svg);
  return badge;
}

function isDark() {
  const mode = document.documentElement.dataset.theme || "system";
  if (mode === "dark") return true;
  if (mode === "light") return false;
  return !!(window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
}

function formatNs(ns) {
  const value = Number(ns);
  if (!Number.isFinite(value)) return "0 ns";
  const sign = value < 0 ? "-" : "";
  const abs = Math.abs(value);
  if (abs >= 1e9) return sign + (abs / 1e9).toFixed(2) + " s";
  if (abs >= 1e6) return sign + (abs / 1e6).toFixed(2) + " ms";
  if (abs >= 1e3) return sign + (abs / 1e3).toFixed(1) + " µs";
  return sign + Math.round(abs) + " ns";
}

function timeScale(start, end) {
  const span = Math.max(1, Number(end) - Number(start));
  const step = span / 4;
  const units = [
    { size: 1e9, suffix: "s" },
    { size: 1e6, suffix: "ms" },
    { size: 1e3, suffix: "µs" },
    { size: 1, suffix: "ns" },
  ];
  for (const unit of units) {
    if (step >= unit.size) return unit;
  }
  return units[units.length - 1];
}

function formatTick(ns, unit) {
  const scaled = Number(ns) / unit.size;
  const rounded = Math.round(scaled * 1000) / 1000;
  let text;
  if (Math.abs(rounded - Math.round(rounded)) < 1e-6) text = String(Math.round(rounded));
  else if (Math.abs(rounded * 10 - Math.round(rounded * 10)) < 1e-4) text = rounded.toFixed(1);
  else text = rounded.toFixed(2);
  if (text === "-0") text = "0";
  return text + " " + unit.suffix;
}

function formatRange(start, end) {
  const unit = timeScale(start, end);
  return formatTick(start, unit) + " – " + formatTick(end, unit);
}

function formatCount(value) {
  return Number(value).toLocaleString("en-US");
}

function formatBytes(value) {
  const abs = Math.abs(Number(value));
  if (abs >= 1e9) return (value / 1e9).toFixed(2) + " GB";
  if (abs >= 1e6) return (value / 1e6).toFixed(2) + " MB";
  if (abs >= 1e3) return (value / 1e3).toFixed(1) + " KB";
  return value + " B";
}

function isDiff() {
  return Boolean(state.session && state.session.mode === "diff");
}

function formatWeight(value) {
  const kind = state.session ? state.session.weightKind : "count";
  if (kind === "sampled-time" || kind === "cpu-time" || kind === "duration") {
    if (!Number(value)) return "0";
    return formatNs(value);
  }
  if (kind === "bytes") return formatBytes(value);
  return formatCount(value);
}

function formatSignedWeight(delta) {
  const num = Number(delta) || 0;
  if (num === 0) return "0";
  const sign = num > 0 ? "+" : "-";
  return sign + formatWeight(Math.abs(num));
}

function formatSignedPercent(delta, baseline) {
  const num = Number(delta) || 0;
  const base = Number(baseline) || 0;
  if (num === 0) return "0%";
  if (base <= 0) return num > 0 ? "new" : "-100%";
  const pct = (num / base) * 100;
  return (pct > 0 ? "+" : "") + pct.toFixed(1) + "%";
}

function formatPercent(value, total) {
  if (!total) return "0%";
  return ((Number(value) / Number(total)) * 100).toFixed(1) + "%";
}

function weightLabel() {
  switch (state.session.weightKind) {
    case "sampled-time":
      return "sampled time";
    case "cpu-time":
      return "CPU time";
    case "duration":
      return "time";
    case "bytes":
      return "bytes";
    case "other":
      return state.session.unit || "weight";
    default:
      return "samples";
  }
}

function frameOf(id) {
  return state.session.frames[id] || { name: "unknown", system: false };
}

function shortFile(raw) {
  if (!raw) return "";
  if (raw.startsWith("node:") || raw.startsWith("wasm:") || raw.startsWith("<")) return raw;
  const normalized = raw.replace(/^file:\/\/(localhost)?/, "").replace(/\\/g, "/");
  const parts = normalized.split("/").filter(Boolean);
  return parts.length ? parts[parts.length - 1] : raw;
}

function formatLocationShort(frame) {
  if (frame.file) {
    let loc = shortFile(frame.file);
    if (frame.line) loc += ":" + frame.line;
    return loc;
  }
  if (frame.module) return shortFile(frame.module);
  return "";
}

function formatLocationFull(frame) {
  if (frame.file) {
    let loc = frame.file.replace(/^file:\/\/(localhost)?/, "");
    if (frame.line) loc += ":" + frame.line;
    if (frame.column) loc += ":" + frame.column;
    return loc;
  }
  if (frame.module) return frame.module;
  return "";
}

function highlight(text, query) {
  const frag = document.createDocumentFragment();
  if (!query) {
    frag.append(text);
    return frag;
  }
  const lower = text.toLowerCase();
  const needle = query.toLowerCase();
  let index = 0;
  while (index < text.length) {
    const at = lower.indexOf(needle, index);
    if (at < 0) {
      frag.append(text.slice(index));
      break;
    }
    if (at > index) frag.append(text.slice(index, at));
    const mark = document.createElement("mark");
    mark.textContent = text.slice(at, at + needle.length);
    frag.append(mark);
    index = at + needle.length;
  }
  return frag;
}

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  try {
    localStorage.setItem("anyprof-theme", theme);
  } catch (_) {
    /* private mode */
  }
  for (const button of document.querySelectorAll(".theme button")) {
    button.setAttribute("aria-pressed", button.dataset.theme === theme ? "true" : "false");
  }
  if (state.pane === "flame") drawFlame();
  if (state.pane === "flamechart") {
    updateFlameChartLegend();
    drawFlameChart();
  }
  if (state.session && state.session.timeline) drawTimeline();
}

function initTheme() {
  let theme = "system";
  try {
    theme = localStorage.getItem("anyprof-theme") || "system";
  } catch (_) {
    theme = "system";
  }
  if (theme !== "light" && theme !== "dark" && theme !== "system") theme = "system";
  applyTheme(theme);
  for (const button of document.querySelectorAll(".theme button")) {
    button.addEventListener("click", () => applyTheme(button.dataset.theme));
  }
  const media = window.matchMedia("(prefers-color-scheme: dark)");
  if (media.addEventListener) {
    media.addEventListener("change", () => {
      if (document.documentElement.dataset.theme === "system") {
        if (state.pane === "flame") drawFlame();
        if (state.pane === "flamechart") {
          updateFlameChartLegend();
          drawFlameChart();
        }
        if (state.session && state.session.timeline) drawTimeline();
      }
    });
  }
}

function showError(message) {
  const overview = $("overview");
  clear(overview);
  const box = el("div", "notice");
  box.dataset.testid = "timeline-status";
  box.append(el("strong", null, "Could not read this profile"));
  const copy = el("div", "copy");
  copy.append(el("p", "error", message));
  box.append(copy);
  overview.append(box);
  const pane = $("pane");
  clear(pane);
  pane.append(el("div", "error", message));
  document.documentElement.dataset.ready = "error";
  document.documentElement.dataset.timeline = "0";
}

function renderMeta() {
  const session = state.session;
  $("file-name").textContent = session.name || "profile";
  document.title = (session.name || "profile") + (isDiff() ? " — anyprof diff" : " — anyprof");
  const parts = [];
  parts.push(session.format);
  if (isDiff() && session.before && session.after) {
    parts.push(
      formatCount(session.before.samples) + " → " + formatCount(session.after.samples) + " samples"
    );
  } else {
    parts.push(formatCount(session.samples) + " samples");
  }
  parts.push(weightLabel());
  if (session.wallNs != null) parts.push("wall " + formatNs(session.wallNs));
  if (session.periodNs != null) parts.push("period " + formatNs(session.periodNs));
  if (session.cpuNs != null && session.wallNs) {
    const pct = (Number(session.cpuNs) / Number(session.wallNs)) * 100;
    parts.push("CPU time " + formatNs(session.cpuNs) + " (" + pct.toFixed(0) + "% of wall)");
  }
  $("meta").textContent = parts.join("  ·  ");
  const hide = $("hide-system");
  hide.disabled = !session.hasSystemFrames;
  hide.title = session.hasSystemFrames
    ? "Hide kernel frames and frames mapped from a system library"
    : "No frame is classified as a kernel frame or a system library";
}

function renderDiffOverview() {
  const overview = $("overview");
  clear(overview);
  const session = state.session;
  const baseTotal = state.tree ? Number(state.tree.baselineTotal || 0) : Number(session.before.total || 0);
  const compTotal = state.tree ? Number(state.tree.comparisonTotal || 0) : Number(session.after.total || 0);
  const deltaTotal = state.tree
    ? Number(state.tree.deltaTotal || 0)
    : compTotal - baseTotal;

  const box = el("div", "diff-overview");
  box.dataset.testid = "diff-overview";

  const summary = el("div", "diff-summary");
  const basePill = el("span", "diff-pill");
  basePill.dataset.testid = "diff-baseline-pill";
  basePill.append(
    el("span", "diff-pill-label", "Baseline (" + session.before.name + ")"),
    el("strong", "num", formatWeight(baseTotal))
  );

  const afterPill = el("span", "diff-pill");
  afterPill.dataset.testid = "diff-after-pill";
  afterPill.append(
    el("span", "diff-pill-label", "After (" + session.after.name + ")"),
    el("strong", "num", formatWeight(compTotal))
  );

  const deltaPill = el("span", "diff-pill");
  deltaPill.dataset.testid = "diff-delta-pill";
  const deltaCls = deltaTotal > 0 ? "num delta-pos" : deltaTotal < 0 ? "num delta-neg" : "num";
  deltaPill.append(
    el("span", "diff-pill-label", "Net Δ"),
    el(
      "strong",
      deltaCls,
      formatSignedWeight(deltaTotal) + " (" + formatSignedPercent(deltaTotal, baseTotal) + ")"
    )
  );

  summary.append(basePill, el("span", "diff-arrow", "→"), afterPill, deltaPill);
  if (session.notes && session.notes.length) {
    summary.append(el("span", "muted", session.notes.join(" · ")));
  }

  const legend = el("div", "diff-legend");
  legend.append(
    el("span", "delta-neg", "Faster (−Δ)"),
    el("span", "diff-scale"),
    el("span", "delta-pos", "Slower (+Δ)")
  );

  box.append(summary, legend);
  overview.append(box);
  document.documentElement.dataset.timeline = "0";
  renderTrackFilter();
}

function renderOverview() {
  if (isDiff()) {
    renderDiffOverview();
    return;
  }
  const overview = $("overview");
  clear(overview);
  const session = state.session;
  if (!session.timeline) {
    const box = el("div", "notice");
    box.dataset.testid = "timeline-status";
    box.append(el("strong", null, "No timeline"));
    const copy = el("div", "copy");
    copy.append(el("p", null, session.timelineDisabled || "This profile has no timeline."));
    if (session.notes && session.notes.length) {
      const list = el("ul", "notes");
      for (const note of session.notes) list.append(el("li", null, note));
      copy.append(list);
    }
    box.append(copy);
    overview.append(box);
    document.documentElement.dataset.timeline = "0";
    renderTrackFilter();
    return;
  }
  document.documentElement.dataset.timeline = "1";
  const wrap = el("div", "timeline-wrap");
  wrap.dataset.testid = "timeline-status";
  const head = el("div", "timeline-head");
  head.append(el("strong", null, "Sample activity"));
  const kinds = new Set(session.threads.map((thread) => thread.kind));
  const profileTracks = kinds.size === 1 && kinds.has("profile");
  const hint = el("span", "hint");
  hint.textContent = profileTracks
    ? "Not CPU utilization. Profiles, not thread ids."
    : "Not CPU utilization.";
  head.append(hint);
  const help = el("button", "mini", "Details");
  help.type = "button";
  help.id = "timeline-help";
  help.dataset.testid = "timeline-help";
  help.setAttribute("aria-expanded", "false");
  help.setAttribute("aria-controls", "timeline-help-panel");
  head.append(help);
  const range = el("span", "range");
  range.id = "range-label";
  head.append(range);
  const zoom = el("button", "mini", "Zoom");
  zoom.id = "zoom-range";
  zoom.dataset.testid = "zoom-range";
  zoom.hidden = true;
  zoom.type = "button";
  zoom.addEventListener("click", () => {
    if (!state.selection) return;
    state.view = { start: state.selection.start, end: state.selection.end };
    state.selection = null;
    refreshTimeline();
    refreshTree();
  });
  const reset = el("button", "mini", "Reset");
  reset.id = "reset-range";
  reset.dataset.testid = "reset-range";
  reset.hidden = true;
  reset.type = "button";
  reset.addEventListener("click", () => {
    state.view = { start: session.timeline.start, end: session.timeline.end };
    state.selection = null;
    refreshTimeline();
    refreshTree();
  });
  head.append(zoom);
  head.append(reset);
  wrap.append(head);
  const panel = el("div", "help-panel");
  panel.id = "timeline-help-panel";
  panel.dataset.testid = "timeline-help-panel";
  panel.hidden = true;
  const paragraphs = [
    "Each mark is sample weight in a time bucket. Spacing and darkness follow that weight. This is not a CPU percent.",
  ];
  if (profileTracks) paragraphs.push("Thread ids were not recorded.");
  if (session.notes) {
    for (const note of session.notes) paragraphs.push(note);
  }
  for (const text of paragraphs) panel.append(el("p", null, text));
  help.addEventListener("click", () => {
    panel.hidden = !panel.hidden;
    help.setAttribute("aria-expanded", panel.hidden ? "false" : "true");
  });
  wrap.append(panel);
  const ruler = el("div", "ruler");
  ruler.id = "ruler";
  wrap.append(ruler);
  const rows = el("div");
  rows.id = "timeline-rows";
  wrap.append(rows);
  const tip = el("div", "tip");
  tip.id = "timeline-tip";
  tip.hidden = true;
  wrap.append(tip);
  overview.append(wrap);
  renderTrackFilter();
}

function renderTrackFilter() {
  const host = $("tracks");
  clear(host);
  const threads = state.session.threads;
  if (threads.length < 2) return;
  const kinds = new Set(threads.map((thread) => thread.kind));
  const caption = kinds.size === 1 && kinds.has("thread")
    ? "Threads"
    : kinds.size === 1 && kinds.has("profile")
      ? "Profiles"
      : "Tracks";
  host.append(el("span", "muted", caption));
  if (!state.tracks) state.tracks = new Set(threads.map((thread) => thread.id));
  const group = el("div", "segment");
  group.setAttribute("role", "group");
  group.setAttribute("aria-label", caption);
  for (const thread of threads) {
    const button = el("button", null, thread.name);
    button.type = "button";
    button.title = thread.name;
    button.setAttribute("aria-pressed", state.tracks.has(thread.id) ? "true" : "false");
    button.addEventListener("click", () => {
      if (state.tracks.has(thread.id) && state.tracks.size > 1) state.tracks.delete(thread.id);
      else if (state.tracks.has(thread.id)) {
        for (const t of threads) state.tracks.add(t.id);
      } else {
        state.tracks.add(thread.id);
      }
      for (const [idx, btn] of [...group.querySelectorAll("button")].entries()) {
        btn.setAttribute("aria-pressed", state.tracks.has(threads[idx].id) ? "true" : "false");
      }
      refreshTree();
    });
    group.append(button);
  }
  host.append(group);
}

function currentBounds() {
  if (!state.session.timeline) return null;
  return state.selection || state.view;
}

async function refreshTimeline() {
  if (!state.session.timeline) return;
  const view = state.view;
  const width = Math.max(1, ($("timeline-rows") || document.body).clientWidth || 600);
  const plot = Math.max(1, width - GUTTER);
  const buckets = Math.max(16, Math.min(220, Math.floor(plot / 5)));
  const params = new URLSearchParams();
  params.set("start", String(view.start));
  params.set("end", String(view.end));
  params.set("buckets", String(buckets));
  const response = await fetch("timeline?" + params.toString());
  const body = await response.json();
  if (!response.ok) {
    state.timeline = null;
    return;
  }
  state.timeline = body;
  drawTimeline();
  updateRangeControls();
}

function cssColor(name, fallback) {
  const value = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  return value || fallback;
}

function drawTimeline() {
  const host = $("timeline-rows");
  const data = state.timeline;
  if (!host || !data) return;
  const threads = state.session.threads;
  let canvas = $("timeline");
  if (!canvas) {
    clear(host);
    canvas = document.createElement("canvas");
    canvas.id = "timeline";
    canvas.dataset.testid = "timeline";
    canvas.style.display = "block";
    canvas.style.width = "100%";
    host.append(canvas);
    bindTimelineDrag(canvas);
  }
  const width = Math.max(1, host.clientWidth);
  const gutter = GUTTER;
  const plotWidth = Math.max(1, width - gutter);
  const height = Math.max(1, threads.length) * TRACK;
  const ratio = window.devicePixelRatio || 1;
  canvas.width = Math.floor(width * ratio);
  canvas.height = Math.floor(height * ratio);
  canvas.style.height = height + "px";
  const ctx = canvas.getContext("2d");
  ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
  const mark = cssColor("--mark", "#4c8fd6");
  const progColor = isDark() ? "#6e7888" : "#8e98a8";
  const track = cssColor("--track", "#f3f6fa");
  const line = cssColor("--line", "#d2d2d7");
  const ink = cssColor("--muted", "#5c5c63");
  const rows = data.rows || [];
  const programRows = data.programRows || [];
  const span = Math.max(1, Number(data.end) - Number(data.start));
  let max = 1;
  let maxBuckets = 0;
  for (let r = 0; r < rows.length; r += 1) {
    const row = rows[r] || [];
    const prow = programRows[r] || [];
    if (row.length > maxBuckets) maxBuckets = row.length;
    for (let b = 0; b < row.length; b += 1) {
      const totalVal = Number(row[b] || 0) + Number(prow[b] || 0);
      if (totalVal > max) max = totalVal;
    }
  }
  const bucketSpan = maxBuckets > 0 ? span / maxBuckets : 1;
  const scaleMax = (state.session && state.session.weightKind === "sampled-time")
    ? Math.max(max, bucketSpan)
    : max;
  ctx.font = "11px -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif";
  threads.forEach((thread, index) => {
    const y = index * TRACK;
    ctx.fillStyle = track;
    ctx.fillRect(gutter, y, plotWidth, TRACK - 1);
    ctx.fillStyle = ink;
    ctx.save();
    ctx.beginPath();
    ctx.rect(0, y, gutter - 6, TRACK);
    ctx.clip();
    ctx.fillText(thread.name, 8, y + 17);
    ctx.restore();
  });
  paintSelection(ctx, data, gutter, plotWidth, height, span, false);
  threads.forEach((_, index) => {
    const y = index * TRACK;
    const row = rows[index] || [];
    const prow = programRows[index] || [];
    const bucketWidth = plotWidth / Math.max(1, row.length);
    // Keep each mark narrower than its slot so a uniform series stays a crisp comb.
    const markWidth = Math.min(3, Math.max(1, bucketWidth * 0.46));
    const maxBar = TRACK - 6;
    row.forEach((rawActive, bucket) => {
      const activeVal = Number(rawActive || 0);
      const progVal = Number(prow[bucket] || 0);
      const totalVal = activeVal + progVal;
      if (totalVal <= 0) return;
      const totalShare = Math.max(0, Math.min(1, totalVal / scaleMax));
      const activeShare = Math.max(0, Math.min(1, activeVal / scaleMax));
      const totalBar = Math.max(1, Math.round(maxBar * totalShare));
      const activeBar = activeVal > 0 ? Math.min(totalBar, Math.max(1, Math.round(maxBar * activeShare))) : 0;
      const progBar = Math.max(0, totalBar - activeBar);
      const x = gutter + bucket * bucketWidth + (bucketWidth - markWidth) / 2;
      if (progBar > 0) {
        ctx.save();
        ctx.globalAlpha = 0.72;
        ctx.fillStyle = progColor;
        ctx.fillRect(x, y + TRACK - 3 - totalBar, markWidth, progBar);
        ctx.restore();
      }
      if (activeBar > 0) {
        ctx.save();
        ctx.globalAlpha = 0.56 + 0.44 * activeShare;
        ctx.fillStyle = mark;
        ctx.fillRect(x, y + TRACK - 3 - activeBar, markWidth, activeBar);
        ctx.restore();
      }
    });
    ctx.strokeStyle = line;
    ctx.beginPath();
    ctx.moveTo(gutter, y + TRACK - 0.5);
    ctx.lineTo(width, y + TRACK - 0.5);
    ctx.stroke();
  });
  ctx.strokeStyle = line;
  ctx.beginPath();
  ctx.moveTo(gutter - 0.5, 0);
  ctx.lineTo(gutter - 0.5, height);
  ctx.stroke();
  paintSelection(ctx, data, gutter, plotWidth, height, span, true);
  paintRuler(data, gutter, plotWidth);
}

function paintSelection(ctx, data, gutter, plotWidth, height, span, edges) {
  if (!state.selection || span <= 0) return;
  const x0 = gutter + ((state.selection.start - data.start) / span) * plotWidth;
  const x1 = gutter + ((state.selection.end - data.start) / span) * plotWidth;
  const left = Math.max(gutter, Math.min(x0, x1));
  const right = Math.min(gutter + plotWidth, Math.max(x0, x1));
  const wide = Math.max(1, right - left);
  const dark = isDark();
  ctx.save();
  ctx.beginPath();
  ctx.rect(gutter, 0, plotWidth, height);
  ctx.clip();
  if (!edges) {
    ctx.fillStyle = dark ? "rgba(0, 0, 0, 0.34)" : "rgba(15, 23, 42, 0.08)";
    if (left > gutter) ctx.fillRect(gutter, 0, left - gutter, height);
    if (right < gutter + plotWidth) ctx.fillRect(right, 0, gutter + plotWidth - right, height);
    ctx.fillStyle = dark ? "rgba(10, 132, 255, 0.14)" : "rgba(10, 95, 212, 0.09)";
    ctx.fillRect(left, 0, wide, height);
  } else {
    const accent = cssColor("--select", dark ? "#0a84ff" : "#0a5fd4");
    const rx = Math.max(left + 1, right);
    ctx.strokeStyle = accent;
    ctx.lineWidth = 1.25;
    ctx.beginPath();
    ctx.moveTo(left + 0.5, 0);
    ctx.lineTo(left + 0.5, height);
    ctx.moveTo(rx - 0.5, 0);
    ctx.lineTo(rx - 0.5, height);
    ctx.moveTo(left, 0.5);
    ctx.lineTo(rx, 0.5);
    ctx.moveTo(left, height - 0.5);
    ctx.lineTo(rx, height - 0.5);
    ctx.stroke();
    if (height >= 16) {
      const handleH = Math.min(14, height - 6);
      const handleY = Math.round((height - handleH) / 2);
      ctx.fillStyle = accent;
      ctx.fillRect(left - 2, handleY, 4, handleH);
      ctx.fillRect(rx - 2, handleY, 4, handleH);
    }
  }
  ctx.restore();
}

function paintRuler(data, gutter, width) {
  const ruler = $("ruler");
  if (!ruler) return;
  clear(ruler);
  ruler.style.marginLeft = gutter + "px";
  const start = Number(data.start);
  const end = Number(data.end);
  const span = Math.max(1, end - start);
  if (state.selection && span > 0) {
    const x0 = Math.max(0, Math.min(width, ((state.selection.start - start) / span) * width));
    const x1 = Math.max(0, Math.min(width, ((state.selection.end - start) / span) * width));
    const left = Math.min(x0, x1);
    const right = Math.max(x0, x1);
    const brush = el("div", "ruler-brush");
    brush.style.left = left + "px";
    brush.style.width = Math.max(1, right - left) + "px";
    ruler.append(brush);
  }
  const ticks = 4;
  const unit = timeScale(start, end);
  for (let index = 0; index <= ticks; index += 1) {
    const tick = el("span", "ruler-tick", formatTick(start + (span * index) / ticks, unit));
    tick.style.left = (width * index) / ticks + "px";
    if (index === 0) tick.style.transform = "translateX(0)";
    else if (index === ticks) tick.style.transform = "translateX(-100%)";
    ruler.append(tick);
  }
  if (!ruler.dataset.bound) {
    ruler.dataset.bound = "1";
    bindRulerDrag(ruler);
  }
}

function scheduleBrushRefresh() {
  if (state.brushTimer != null) return;
  state.brushTimer = setTimeout(() => {
    state.brushTimer = null;
    refreshTree();
  }, 70);
}

function flushBrushRefresh() {
  if (state.brushTimer != null) {
    clearTimeout(state.brushTimer);
    state.brushTimer = null;
  }
  refreshTree();
}

function clearTimeFilter() {
  const full = state.session && state.session.timeline;
  if (!full) return;
  state.selection = null;
  state.view = { start: full.start, end: full.end };
  refreshTimeline();
  refreshTree();
}

function bindRulerDrag(ruler) {
  let origin = null;
  let dragged = false;
  let dragging = false;
  const tickAt = (event) => {
    const data = state.timeline;
    if (!data) return 0;
    const rect = ruler.getBoundingClientRect();
    const plot = Math.max(1, rect.width);
    const ratio = Math.min(1, Math.max(0, (event.clientX - rect.left) / plot));
    const span = Math.max(1, Number(data.end) - Number(data.start));
    return Math.round(Number(data.start) + ratio * span);
  };
  ruler.addEventListener("pointerdown", (event) => {
    if (event.button != null && event.button !== 0) return;
    origin = tickAt(event);
    dragged = false;
    dragging = true;
    try {
      ruler.setPointerCapture(event.pointerId);
    } catch (_) {
      /* capture is optional */
    }
  });
  ruler.addEventListener("pointermove", (event) => {
    if (!dragging || !state.timeline) return;
    const next = tickAt(event);
    if (next !== origin) dragged = true;
    const start = Math.min(origin, next);
    const end = Math.max(origin, next);
    if (end > start) {
      state.selection = { start, end };
      drawTimeline();
      updateRangeControls();
      scheduleBrushRefresh();
    }
  });
  const finish = () => {
    if (!dragging) return;
    dragging = false;
    origin = null;
    if (!dragged) state.selection = null;
    drawTimeline();
    updateRangeControls();
    flushBrushRefresh();
  };
  ruler.addEventListener("pointerup", finish);
  ruler.addEventListener("pointercancel", finish);
}

function bindTimelineDrag(canvas) {
  let mode = null;
  let origin = 0;
  let initialSel = null;
  let dragged = false;
  let dragging = false;

  const plotMetrics = () => {
    const rect = canvas.getBoundingClientRect();
    const plot = Math.max(1, rect.width - GUTTER);
    return { rect, plot };
  };

  const tickAt = (event) => {
    const data = state.timeline;
    if (!data) return 0;
    const { rect, plot } = plotMetrics();
    const ratio = Math.min(1, Math.max(0, (event.clientX - rect.left - GUTTER) / plot));
    const span = Math.max(1, Number(data.end) - Number(data.start));
    return Math.round(Number(data.start) + ratio * span);
  };

  const hitMode = (event) => {
    const data = state.timeline;
    if (!data || !state.selection) return "create";
    const span = Math.max(1, Number(data.end) - Number(data.start));
    const { rect, plot } = plotMetrics();
    const x = event.clientX - rect.left - GUTTER;
    const left = ((state.selection.start - data.start) / span) * plot;
    const right = ((state.selection.end - data.start) / span) * plot;
    if (right - left >= 8) {
      if (Math.abs(x - left) <= 6) return "resize-start";
      if (Math.abs(x - right) <= 6) return "resize-end";
      if (x > left + 6 && x < right - 6) return "move";
    }
    return "create";
  };

  const updateCursor = (m, active) => {
    if (m === "resize-start" || m === "resize-end") canvas.style.cursor = "ew-resize";
    else if (m === "move") canvas.style.cursor = active ? "grabbing" : "grab";
    else canvas.style.cursor = "crosshair";
  };

  canvas.addEventListener("pointerdown", (event) => {
    if (event.button != null && event.button !== 0) return;
    mode = hitMode(event);
    origin = tickAt(event);
    initialSel = state.selection ? { start: state.selection.start, end: state.selection.end } : null;
    dragged = false;
    dragging = true;
    updateCursor(mode, true);
    const tip = $("timeline-tip");
    if (tip) tip.hidden = true;
    try {
      canvas.setPointerCapture(event.pointerId);
    } catch (_) {
      /* capture is optional */
    }
  });

  canvas.addEventListener("pointermove", (event) => {
    const data = state.timeline;
    if (!data) return;
    const tip = $("timeline-tip");
    if (dragging) {
      const next = tickAt(event);
      if (next !== origin) dragged = true;
      const dStart = Number(data.start);
      const dEnd = Number(data.end);
      if (mode === "move" && initialSel) {
        const width = initialSel.end - initialSel.start;
        let start = initialSel.start + (next - origin);
        start = Math.max(dStart, Math.min(dEnd - width, start));
        state.selection = { start: Math.round(start), end: Math.round(start + width) };
      } else if (mode === "resize-start" && initialSel) {
        const a = Math.max(dStart, Math.min(dEnd, next));
        const start = Math.min(a, initialSel.end);
        const end = Math.max(a, initialSel.end);
        if (end > start) state.selection = { start, end };
      } else if (mode === "resize-end" && initialSel) {
        const b = Math.max(dStart, Math.min(dEnd, next));
        const start = Math.min(initialSel.start, b);
        const end = Math.max(initialSel.start, b);
        if (end > start) state.selection = { start, end };
      } else {
        const start = Math.min(origin, next);
        const end = Math.max(origin, next);
        if (end > start) state.selection = { start, end };
      }
      drawTimeline();
      updateRangeControls();
      if (tip && state.selection) {
        tip.hidden = false;
        tip.textContent = formatRange(state.selection.start, state.selection.end)
          + "  ·  " + formatNs(state.selection.end - state.selection.start);
        tip.style.left = Math.min(event.clientX + 12, window.innerWidth - 360) + "px";
        tip.style.top = event.clientY + 14 + "px";
      }
      if (dragged && state.selection) scheduleBrushRefresh();
      return;
    }

    updateCursor(hitMode(event), false);
    if (!tip) return;
    const rect = canvas.getBoundingClientRect();
    const x = event.clientX - rect.left - GUTTER;
    const y = event.clientY - rect.top;
    const plot = Math.max(1, rect.width - GUTTER);
    const rowIdx = Math.floor(y / TRACK);
    const row = (data.rows || [])[rowIdx];
    if (x < 0 || x > plot || !row || !row.length) {
      tip.hidden = true;
      return;
    }
    const bucket = Math.min(row.length - 1, Math.max(0, Math.floor((x / plot) * row.length)));
    const span = Math.max(1, Number(data.end) - Number(data.start));
    const bStart = Math.round(Number(data.start) + (span * bucket) / row.length);
    const bEnd = Math.round(Number(data.start) + (span * (bucket + 1)) / row.length);
    const thread = state.session.threads[rowIdx];
    const activeW = Number(row[bucket] || 0);
    const progRow = (data.programRows || [])[rowIdx] || [];
    const progW = Number(progRow[bucket] || 0);
    const weightSummary = progW > 0
      ? formatWeight(activeW + progW) + " (" + formatWeight(activeW) + " stack + " + formatWeight(progW) + " program)"
      : formatWeight(activeW);
    tip.hidden = false;
    tip.textContent = (thread ? thread.name + "  ·  " : "") + formatRange(bStart, bEnd) + "  ·  " + weightSummary;
    tip.style.left = Math.min(event.clientX + 12, window.innerWidth - 420) + "px";
    tip.style.top = event.clientY + 14 + "px";
  });

  canvas.addEventListener("pointerleave", () => {
    const tip = $("timeline-tip");
    if (tip) tip.hidden = true;
    if (!dragging) canvas.style.cursor = "crosshair";
  });

  const finish = (event) => {
    if (!dragging) return;
    dragging = false;
    if (!dragged) state.selection = null;
    const tip = $("timeline-tip");
    if (tip) tip.hidden = true;
    updateCursor(event ? hitMode(event) : "create", false);
    mode = null;
    origin = 0;
    initialSel = null;
    drawTimeline();
    updateRangeControls();
    flushBrushRefresh();
  };
  canvas.addEventListener("pointerup", finish);
  canvas.addEventListener("pointercancel", finish);
  canvas.addEventListener("dblclick", () => {
    const full = state.session && state.session.timeline;
    if (!full) return;
    if (state.selection) {
      state.view = { start: state.selection.start, end: state.selection.end };
      state.selection = null;
      refreshTimeline();
      refreshTree();
    } else if (state.view.start !== full.start || state.view.end !== full.end) {
      clearTimeFilter();
    }
  });
}

function updateRangeControls() {
  const zoom = $("zoom-range");
  const reset = $("reset-range");
  const label = $("range-label");
  const badge = $("time-filter");
  const full = state.session && state.session.timeline;
  if (!full) {
    if (badge) badge.hidden = true;
    return;
  }
  const zoomed = state.view.start !== full.start || state.view.end !== full.end;
  if (zoom) zoom.hidden = !state.selection;
  if (reset) reset.hidden = !(zoomed || state.selection);
  const shown = state.selection || state.view;
  if (label) {
    label.textContent = formatRange(shown.start, shown.end);
  }
  if (badge) {
    const active = Boolean(state.selection || zoomed);
    badge.hidden = !active;
    clear(badge);
    if (active) {
      const spanNs = Math.max(0, Number(shown.end) - Number(shown.start));
      badge.append(el("span", null, formatRange(shown.start, shown.end) + " (" + formatNs(spanNs) + ")"));
      const clearBtn = el("button", "time-filter-clear", "×");
      clearBtn.type = "button";
      clearBtn.dataset.testid = "clear-time-filter";
      clearBtn.title = "Clear time window filter (Esc)";
      clearBtn.setAttribute("aria-label", "Clear time window filter");
      clearBtn.addEventListener("click", clearTimeFilter);
      badge.append(clearBtn);
    }
  }
}

function treeParams() {
  const params = new URLSearchParams();
  if (state.invert) params.set("invert", "1");
  if (state.hideSystem) params.set("hideSystem", "1");
  const bounds = currentBounds();
  if (bounds) {
    params.set("start", String(bounds.start));
    params.set("end", String(bounds.end));
  }
  if (state.tracks && state.session.threads.length > 1) {
    params.set("threads", [...state.tracks].join(","));
  }
  return params;
}

function nodeFramePath(nodeId) {
  if (nodeId == null || !state.byId.has(nodeId)) return null;
  const parts = [];
  const seen = new Set();
  let cur = state.byId.get(nodeId);
  while (cur && !seen.has(cur.id)) {
    seen.add(cur.id);
    parts.push(cur.frame);
    cur = cur.parent != null ? state.byId.get(cur.parent) : null;
  }
  parts.reverse();
  return parts.join("/");
}

function buildPathIndex() {
  const pathById = new Map();
  const nodeByPath = new Map();
  for (const node of state.tree.nodes) {
    const prefix = node.parent != null ? pathById.get(node.parent) : null;
    const path = prefix != null ? prefix + "/" + node.frame : String(node.frame);
    pathById.set(node.id, path);
    if (!nodeByPath.has(path)) nodeByPath.set(path, node);
  }
  return nodeByPath;
}

function setNodeExpanded(nodeId, open) {
  const p = nodeFramePath(nodeId);
  if (open) {
    state.expanded.add(nodeId);
    if (p) {
      state.collapsedPaths.delete(p);
      state.manualExpandedPaths.add(p);
    }
  } else {
    state.expanded.delete(nodeId);
    if (p) {
      state.manualExpandedPaths.delete(p);
      state.collapsedPaths.add(p);
    }
  }
}

async function refreshTree() {
  const prevSelectedPath = nodeFramePath(state.selectedNode);
  const prevSelectedFrame = state.selectedFrame;
  const prevZoomPath = nodeFramePath(state.zoomNode);

  const generation = ++state.generation;
  const response = await fetch("tree?" + treeParams().toString());
  const body = await response.json();
  if (generation !== state.generation) return;
  if (!response.ok) {
    showError(body.error || "Could not build the call tree");
    return;
  }
  state.tree = body;
  indexTree();
  const nodeByPath = buildPathIndex();

  if (prevZoomPath && nodeByPath.has(prevZoomPath)) {
    state.zoomNode = nodeByPath.get(prevZoomPath).id;
  } else {
    state.zoomNode = null;
  }

  state.expanded.clear();
  expandDefaults();
  for (const p of state.manualExpandedPaths) {
    const mapped = nodeByPath.get(p);
    if (mapped && (state.byParent.get(mapped.id) || []).length) {
      state.expanded.add(mapped.id);
    }
  }
  for (const p of state.collapsedPaths) {
    const mapped = nodeByPath.get(p);
    if (mapped) state.expanded.delete(mapped.id);
  }

  if (prevSelectedPath && nodeByPath.has(prevSelectedPath)) {
    const mapped = nodeByPath.get(prevSelectedPath);
    state.selectedNode = mapped.id;
    state.selectedFrame = mapped.frame;
  } else if (prevSelectedFrame != null) {
    let best = null;
    for (const node of state.tree.nodes) {
      if (node.frame === prevSelectedFrame && (!best || node.weight > best.weight)) {
        best = node;
      }
    }
    if (best) {
      state.selectedNode = best.id;
      state.selectedFrame = best.frame;
    } else {
      state.selectedNode = null;
      state.selectedFrame = null;
    }
  } else {
    state.selectedNode = null;
    state.selectedFrame = null;
  }

  if (state.selectedFrame == null) {
    const roots = kidsOf("root");
    if (roots[0]) {
      state.selectedNode = roots[0].id;
      state.selectedFrame = roots[0].frame;
    }
  }

  if (isDiff()) renderDiffOverview();
  updateRangeControls();
  if (state.pane === "flamechart") {
    renderFlameChart(true);
    renderInspector();
    await refreshFlameChart();
  } else {
    renderPane();
    renderInspector();
  }
  document.documentElement.dataset.ready = "1";
}

function indexTree() {
  state.byId = new Map();
  state.byParent = new Map();
  for (const node of state.tree.nodes) {
    state.byId.set(node.id, node);
    const key = node.parent == null ? "root" : node.parent;
    if (!state.byParent.has(key)) state.byParent.set(key, []);
    state.byParent.get(key).push(node);
  }
}

function expandDefaults() {
  const nodes = state.tree.nodes;
  if (nodes.length <= 400) {
    for (const node of nodes) {
      if ((state.byParent.get(node.id) || []).length) state.expanded.add(node.id);
    }
    return;
  }
  for (const node of nodes) {
    if (node.depth < 2 && (state.byParent.get(node.id) || []).length) state.expanded.add(node.id);
  }
}

function compareMetricRows(a, b) {
  const dir = state.sortDir;
  if (state.sortKey === "name") {
    const an = frameOf(a.frame).name;
    const bn = frameOf(b.frame).name;
    return an < bn ? -dir : an > bn ? dir : 0;
  }
  if (state.sortKey === "loc") {
    const al = formatLocationShort(frameOf(a.frame));
    const bl = formatLocationShort(frameOf(b.frame));
    return al < bl ? -dir : al > bl ? dir : Number(b.weight || 0) - Number(a.weight || 0);
  }
  if (state.sortKey === "baseline") {
    return (Number(a.baseline || 0) - Number(b.baseline || 0)) * dir
      || Math.abs(Number(b.delta || 0)) - Math.abs(Number(a.delta || 0));
  }
  if (state.sortKey === "comparison") {
    return (Number(a.comparison || 0) - Number(b.comparison || 0)) * dir
      || Math.abs(Number(b.delta || 0)) - Math.abs(Number(a.delta || 0));
  }
  if (state.sortKey === "delta") {
    return (Number(a.delta || 0) - Number(b.delta || 0)) * dir
      || Math.abs(Number(b.deltaSelf || 0)) - Math.abs(Number(a.deltaSelf || 0))
      || Number(b.comparison || 0) - Number(a.comparison || 0);
  }
  if (state.sortKey === "deltaSelf") {
    return (Number(a.deltaSelf || 0) - Number(b.deltaSelf || 0)) * dir
      || Math.abs(Number(b.delta || 0)) - Math.abs(Number(a.delta || 0));
  }
  if (state.sortKey === "self") return (a.self - b.self) * dir || b.weight - a.weight;
  return (a.weight - b.weight) * dir || (b.self - a.self);
}

function compareNodes(a, b) {
  return compareMetricRows(a, b) || (a.id - b.id);
}

function kidsOf(key) {
  const list = (state.byParent.get(key) || []).slice();
  list.sort(compareNodes);
  return list;
}

function frameMatches(frameId) {
  if (!state.query) return true;
  const needle = state.query.toLowerCase();
  const frame = frameOf(frameId);
  if (frame.name.toLowerCase().includes(needle)) return true;
  if (frame.file && frame.file.toLowerCase().includes(needle)) return true;
  if (frame.module && frame.module.toLowerCase().includes(needle)) return true;
  return false;
}

function flatten() {
  const show = state.query ? matchingIds() : null;
  const out = [];
  if (state.zoomNode != null && state.byId.has(state.zoomNode)) {
    const chain = zoomAncestors(state.zoomNode);
    for (let i = 0; i < chain.length - 1; i += 1) {
      out.push(chain[i]);
    }
    const zoomRoot = chain[chain.length - 1];
    const pending = [zoomRoot];
    while (pending.length) {
      const node = pending.pop();
      if (show && !show.has(node.id) && node.id !== zoomRoot.id) continue;
      out.push(node);
      if (!(state.query || state.expanded.has(node.id) || node.id === zoomRoot.id)) continue;
      const kids = kidsOf(node.id);
      for (let index = kids.length - 1; index >= 0; index -= 1) pending.push(kids[index]);
    }
    state.flat = out;
    return out;
  }
  const pending = [];
  const roots = kidsOf("root");
  for (let index = roots.length - 1; index >= 0; index -= 1) pending.push(roots[index]);
  while (pending.length) {
    const node = pending.pop();
    if (show && !show.has(node.id)) continue;
    out.push(node);
    if (!(state.query || state.expanded.has(node.id))) continue;
    const kids = kidsOf(node.id);
    for (let index = kids.length - 1; index >= 0; index -= 1) pending.push(kids[index]);
  }
  state.flat = out;
  return out;
}

function matchingIds() {
  const show = new Set();
  const pending = [];
  for (const root of state.byParent.get("root") || []) pending.push({ node: root, seen: false });
  while (pending.length) {
    const item = pending.pop();
    const kids = state.byParent.get(item.node.id) || [];
    if (!item.seen) {
      pending.push({ node: item.node, seen: true });
      for (let index = kids.length - 1; index >= 0; index -= 1) {
        pending.push({ node: kids[index], seen: false });
      }
      continue;
    }
    let hit = frameMatches(item.node.frame);
    for (const kid of kids) if (show.has(kid.id)) hit = true;
    if (hit) show.add(item.node.id);
  }
  return show;
}

function renderPane() {
  if (state.pane === "flame") renderFlame();
  else if (state.pane === "flamechart") renderFlameChart();
  else if (state.pane === "functions") renderFunctions();
  else if (state.pane === "source") renderSource();
  else renderTree();
}

function openSourceForFrame(frameId, nodeId) {
  if (frameId == null) return;
  state.selectedFrame = frameId;
  if (nodeId != null) state.selectedNode = nodeId;
  if (state.pane !== "source") state.previousPane = state.pane;
  setPane("source");
  renderInspector();
}

function renderTree(host, focusId) {
  const pane = host || $("pane");
  const previous = pane.querySelector(".scroll");
  let scrollTop = previous ? previous.scrollTop : 0;
  clear(pane);
  const initialFlat = flatten();
  if (!state.tree.nodes.length || !initialFlat.length) {
    pane.append(el("div", "empty", state.query ? "No functions match." : "No samples in this range."));
    return;
  }
  const table = el("div", "table");
  if (!host && state.zoomNode != null && state.byId.has(state.zoomNode)) {
    const focusBar = el("div", "flame-bar");
    focusBar.dataset.testid = "tree-focus-bar";
    renderFlameZoomBar(focusBar);
    table.append(focusBar);
  }
  if (!host && !isDiff() && !state.invert && state.sortKey === "self") {
    const hintBar = el("div", "flame-bar");
    hintBar.dataset.testid = "self-sort-hint";
    const copy = el("div", "flame-crumbs");
    copy.append(
      el(
        "span",
        "muted",
        "Top-down Call Tree sorts siblings inside each expanded branch — deep leaf hotspots stay nested."
      )
    );
    const toFn = el("button", "mini", "Functions (Bottom-up)");
    toFn.type = "button";
    toFn.addEventListener("click", () => setPane("functions"));
    const toInv = el("button", "mini", "Invert Call Tree");
    toInv.type = "button";
    toInv.addEventListener("click", () => $("invert").click());
    hintBar.append(copy, toFn, toInv);
    table.append(hintBar);
  }
  table.append(columnHeader());
  const scroll = el("div", "scroll");
  scroll.dataset.testid = "tree-scroll";
  const top = el("div");
  const rows = el("div");
  rows.dataset.testid = "tree-rows";
  const bottom = el("div");
  scroll.append(top, rows, bottom);
  table.append(scroll);
  pane.append(table);
  const viewH = scroll.clientHeight || 240;
  if (focusId != null) {
    const idx = initialFlat.findIndex((item) => item.id === focusId);
    if (idx >= 0) {
      const targetTop = idx * ROW;
      if (targetTop < scrollTop || targetTop + ROW > scrollTop + viewH) {
        scrollTop = Math.max(0, targetTop - Math.floor(viewH / 3));
      }
    }
  }
  const maxTop = Math.max(0, initialFlat.length * ROW - viewH);
  scrollTop = Math.min(scrollTop, maxTop);
  const paint = (overrideTop) => {
    const flat = flatten();
    const height = scroll.clientHeight || 400;
    const effectiveTop = typeof overrideTop === "number" ? overrideTop : scroll.scrollTop;
    const start = Math.max(0, Math.floor(effectiveTop / ROW) - 4);
    const count = Math.ceil(height / ROW) + 12;
    const slice = flat.slice(start, start + count);
    top.style.height = start * ROW + "px";
    bottom.style.height = Math.max(0, flat.length - (start + slice.length)) * ROW + "px";
    clear(rows);
    for (const node of slice) rows.append(treeRow(node));
  };
  scroll.addEventListener("scroll", () => paint());
  paint(scrollTop);
  scroll.scrollTop = scrollTop;
}

function headerLabel(key, text) {
  if (state.sortKey !== key) return text;
  return text + (state.sortDir < 0 ? " ⌄" : " ⌃");
}

function makeSortHead(key, labelText, testId, extraClass) {
  const btn = el(
    "button",
    (extraClass ? extraClass + " " : "") + (state.sortKey === key ? "active-sort" : ""),
    headerLabel(key, labelText)
  );
  btn.type = "button";
  if (testId) btn.dataset.testid = testId;
  btn.addEventListener("click", () => setSort(key));
  return btn;
}

function columnHeader() {
  const symWrap = el("div", "sym-head-wrap");
  const name = makeSortHead("name", "Symbol Names", "col-symbol", "name-head");
  const loc = makeSortHead("loc", "Library", "col-location", "loc-head");
  loc.title = "Sort by library or source location";
  symWrap.append(name, loc);

  if (isDiff()) {
    const header = el("div", "cols diff-cols");
    header.append(
      makeSortHead("baseline", "Baseline", "col-baseline", "weight-head"),
      makeSortHead("comparison", "After", "col-after", "weight-head"),
      makeSortHead("delta", "Δ Weight", "col-delta", "weight-head"),
      makeSortHead("deltaSelf", "Δ Self", "col-delta-self", "self-head"),
      symWrap
    );
    return header;
  }

  const header = el("div", "cols");
  header.append(
    makeSortHead("weight", "Weight", "col-weight", "weight-head"),
    makeSortHead("self", "Self Weight", "col-self", "self-head"),
    symWrap
  );
  return header;
}

function setSort(key) {
  state.userSorted = true;
  if (state.sortKey === key) state.sortDir *= -1;
  else {
    state.sortKey = key;
    state.sortDir = (key === "name" || key === "loc") ? 1 : -1;
  }
  if (state.pane === "flamechart") renderFlameChart(true);
  else renderPane();
}

function diffRefTotal() {
  if (!state.tree) return 1;
  return Math.max(
    1,
    Number(state.tree.baselineTotal || 0),
    Number(state.tree.comparisonTotal || 0),
    Number(state.tree.spanTotal || 0)
  );
}

function diffPlainCell(value, total) {
  const cell = el("div", "diff-num-cell");
  const numVal = Number(value) || 0;
  const share = total > 0 ? Math.min(100, Math.max(0, (numVal / total) * 100)) : 0;
  if (share >= 0.5) {
    const bar = el("span", "cell-bar cell-bar-weight");
    bar.style.width = share.toFixed(1) + "%";
    cell.append(bar);
  }
  cell.append(el("span", "num" + (numVal === 0 ? " muted" : ""), formatWeight(numVal)));
  return cell;
}

function diffDeltaCell(delta, baseline, refTotal) {
  const cell = el("div", "diff-num-cell");
  const num = Number(delta) || 0;
  const share = refTotal > 0 ? Math.min(100, Math.max(0, (Math.abs(num) / refTotal) * 100)) : 0;
  if (share >= 0.5 && num !== 0) {
    const bar = el("span", "cell-bar " + (num > 0 ? "cell-bar-reg" : "cell-bar-imp"));
    bar.style.width = share.toFixed(1) + "%";
    cell.append(bar);
  }
  const cls = num > 0 ? "num delta-pos" : num < 0 ? "num delta-neg" : "num muted";
  const span = el("span", cls, formatSignedWeight(num));
  if (num !== 0) {
    cell.title = formatSignedWeight(num) + " (" + formatSignedPercent(num, baseline) + ")";
  }
  cell.append(span);
  return cell;
}

function diffDeltaSelfCell(deltaSelf, refTotal, frame) {
  const cell = el("div", "diff-self-cell");
  const num = Number(deltaSelf) || 0;
  const share = refTotal > 0 ? Math.min(100, Math.max(0, (Math.abs(num) / refTotal) * 100)) : 0;
  if (share >= 0.5 && num !== 0) {
    const bar = el("span", "cell-bar " + (num > 0 ? "cell-bar-reg" : "cell-bar-imp"));
    bar.style.width = share.toFixed(1) + "%";
    cell.append(bar);
  }
  const cls = num > 0 ? "num delta-pos" : num < 0 ? "num delta-neg" : "num muted";
  cell.append(el("span", cls, formatSignedWeight(num)), catIcon(frame));
  return cell;
}

function weightCell(value, total) {
  const cell = el("div", "weight-cell");
  const share = total > 0 ? Math.min(100, Math.max(0, (Number(value) / Number(total)) * 100)) : 0;
  if (share >= 0.5) {
    const bar = el("span", "cell-bar cell-bar-weight");
    bar.style.width = share.toFixed(1) + "%";
    cell.append(bar);
  }
  cell.append(
    el("span", "num w-val", formatWeight(value)),
    el("span", "num w-pct", formatPercent(value, total))
  );
  return cell;
}

function selfCell(value, total, frame) {
  const cell = el("div", "self-cell");
  const numVal = Number(value) || 0;
  const share = total > 0 ? Math.min(100, Math.max(0, (numVal / Number(total)) * 100)) : 0;
  if (share >= 0.5) {
    const bar = el("span", "cell-bar cell-bar-self");
    bar.style.width = share.toFixed(1) + "%";
    cell.append(bar);
  }
  if (numVal > 0 && total > 0) {
    cell.title = "Self weight: " + formatWeight(numVal) + " (" + formatPercent(numVal, total) + ")";
  }
  cell.append(
    el("span", "num self-val" + (numVal === 0 ? " is-zero" : ""), formatWeight(numVal)),
    catIcon(frame)
  );
  return cell;
}

function inlineLocation(frame, frameId, nodeId) {
  const short = formatLocationShort(frame);
  if (!short) return null;
  const full = formatLocationFull(frame);
  const span = el("span", "sym-loc" + (frame.file ? " loc-link" : ""));
  span.append(highlight(short, state.query));
  span.title = frame.file ? full + " (click to view source)" : full;
  if (frame.file) {
    span.addEventListener("click", (event) => {
      event.stopPropagation();
      openSourceForFrame(frameId, nodeId);
    });
  }
  return span;
}

function treeRow(node) {
  const diffMode = isDiff();
  const row = el("div", diffMode ? "row diff-row" : "row");
  row.dataset.testid = "tree-row";
  row.dataset.node = String(node.id);
  row.setAttribute("role", "treeitem");
  row.setAttribute("aria-selected", node.id === state.selectedNode ? "true" : "false");
  const children = state.byParent.get(node.id) || [];
  const name = el("div", "name-cell");
  name.style.paddingLeft = 8 + node.depth * 14 + "px";
  if (children.length) {
    const twist = el("button", "twist" + (state.expanded.has(node.id) || state.query ? " open" : ""));
    twist.type = "button";
    twist.setAttribute("aria-label", state.expanded.has(node.id) ? "Collapse" : "Expand");
    twist.addEventListener("click", (event) => {
      event.stopPropagation();
      setNodeExpanded(node.id, !state.expanded.has(node.id));
      if (state.pane === "flame" || state.pane === "flamechart") {
        const host = document.querySelector(".flame-tree");
        if (host) renderTree(host);
      } else {
        renderTree();
      }
    });
    name.append(twist);
  } else {
    name.append(el("span", "twist-gap"));
  }
  const frame = frameOf(node.frame);
  const label = el("span", "label");
  label.append(highlight(frame.name, state.query));
  name.append(label);
  const loc = inlineLocation(frame, node.frame, node.id);
  if (loc) name.append(loc);
  if (state.multiRuntime && frame.runtime && frame.runtime !== "native" && frame.runtime !== "kernel") {
    name.append(el("span", "rt-badge", frame.runtime));
  }
  const isFocused = state.zoomNode === node.id;
  if (children.length || isFocused) {
    const focusBtn = el("button", "focus-btn" + (isFocused ? " is-focused" : ""));
    focusBtn.type = "button";
    focusBtn.dataset.testid = "focus-subtree";
    focusBtn.title = isFocused ? "Clear subtree focus (Esc)" : "Focus on subtree";
    focusBtn.setAttribute("aria-label", focusBtn.title);
    focusBtn.append(focusIcon(isFocused));
    focusBtn.addEventListener("click", (event) => {
      event.stopPropagation();
      state.zoomNode = isFocused ? null : node.id;
      if (state.zoomNode != null) setNodeExpanded(node.id, true);
      state.selectedNode = node.id;
      state.selectedFrame = node.frame;
      renderInspector();
      updateFlameView();
    });
    name.append(focusBtn);
  }
  if (diffMode) {
    const ref = diffRefTotal();
    row.append(
      diffPlainCell(node.baseline, ref),
      diffPlainCell(node.comparison, ref),
      diffDeltaCell(node.delta, node.baseline, ref),
      diffDeltaSelfCell(node.deltaSelf, ref, frame),
      name
    );
  } else {
    row.append(
      weightCell(node.weight, state.tree.total),
      selfCell(node.self, state.tree.total, frame),
      name
    );
  }
  row.addEventListener("click", () => selectNode(node));
  row.addEventListener("dblclick", () => {
    if (frame.file) openSourceForFrame(node.frame, node.id);
  });
  return row;
}

function selectNode(node) {
  state.selectedNode = node.id;
  state.selectedFrame = node.frame;
  state.selectedSpanKey = null;
  for (const row of document.querySelectorAll(".row, .fn-row, .inspector li")) {
    const selected = row.dataset.node === String(node.id) || (!row.dataset.node && row.dataset.frame === String(node.frame));
    row.setAttribute("aria-selected", selected ? "true" : "false");
  }
  renderInspector();
  if (state.pane === "flame") drawFlame();
  if (state.pane === "flamechart") drawFlameChart();
}

function focusNodeInTree(node) {
  state.selectedNode = node.id;
  state.selectedFrame = node.frame;
  let cur = node.parent != null ? state.byId.get(node.parent) : null;
  const seen = new Set();
  while (cur && !seen.has(cur.id)) {
    seen.add(cur.id);
    setNodeExpanded(cur.id, true);
    cur = cur.parent != null ? state.byId.get(cur.parent) : null;
  }
  const treeHost = document.querySelector(".flame-tree");
  if (treeHost) {
    renderTree(treeHost, node.id);
  }
  renderInspector();
}

function renderFunctions() {
  const pane = $("pane");
  clear(pane);
  const diffMode = isDiff();
  const rows = state.tree.functions.slice();
  const filtered = state.query
    ? rows.filter((row) => frameMatches(row.frame))
    : rows;
  filtered.sort(compareMetricRows);
  if (!filtered.length) {
    pane.append(el("div", "empty", "No functions match."));
    return;
  }
  const table = el("div", "table");
  table.append(columnHeader());
  const scroll = el("div", "scroll");
  const top = el("div");
  const body = el("div");
  body.dataset.testid = "function-rows";
  const bottom = el("div");
  scroll.append(top, body, bottom);
  table.append(scroll);
  pane.append(table);
  const ref = diffMode ? diffRefTotal() : state.tree.total;
  const paint = () => {
    const height = scroll.clientHeight || 400;
    const start = Math.max(0, Math.floor(scroll.scrollTop / ROW) - 4);
    const count = Math.ceil(height / ROW) + 12;
    const slice = filtered.slice(start, start + count);
    top.style.height = start * ROW + "px";
    bottom.style.height = Math.max(0, filtered.length - (start + slice.length)) * ROW + "px";
    clear(body);
    for (const row of slice) {
      const frame = frameOf(row.frame);
      const line = el("div", diffMode ? "fn-row row diff-row" : "fn-row row");
      line.dataset.testid = "function-row";
      line.dataset.frame = String(row.frame);
      line.setAttribute("aria-selected", row.frame === state.selectedFrame ? "true" : "false");
      const name = el("div", "name-cell");
      name.style.paddingLeft = "10px";
      const label = el("span", "label");
      label.append(highlight(frame.name, state.query));
      name.append(label);
      const loc = inlineLocation(frame, row.frame, null);
      if (loc) name.append(loc);
      if (state.multiRuntime && frame.runtime && frame.runtime !== "native" && frame.runtime !== "kernel") {
        name.append(el("span", "rt-badge", frame.runtime));
      }
      if (diffMode) {
        line.append(
          diffPlainCell(row.baseline, ref),
          diffPlainCell(row.comparison, ref),
          diffDeltaCell(row.delta, row.baseline, ref),
          diffDeltaSelfCell(row.deltaSelf, ref, frame),
          name
        );
      } else {
        line.append(
          weightCell(row.weight, ref),
          selfCell(row.self, ref, frame),
          name
        );
      }
      line.addEventListener("click", () => {
        state.selectedFrame = row.frame;
        let best = null;
        for (const item of state.tree.nodes) {
          if (item.frame === row.frame && (!best || item.weight > best.weight)) best = item;
        }
        state.selectedNode = best ? best.id : null;
        renderFunctions();
        renderInspector();
      });
      line.addEventListener("dblclick", () => {
        if (frame.file) openSourceForFrame(row.frame, null);
      });
      body.append(line);
    }
  };
  scroll.addEventListener("scroll", paint);
  paint();
}

async function renderSource() {
  const pane = $("pane");
  clear(pane);
  const wrap = el("div", "source-pane");
  wrap.dataset.testid = "source-view";
  pane.append(wrap);

  if (state.selectedFrame == null) {
    wrap.append(el("div", "empty", "Select a function in Call Tree, Flame Graph, or Functions to inspect its source."));
    return;
  }

  const head = el("div", "source-head");
  head.dataset.testid = "source-header";
  const titleWrap = el("div", "source-title-wrap");
  const frame = frameOf(state.selectedFrame);
  const short = formatLocationShort(frame) || frame.name;
  const full = formatLocationFull(frame);
  titleWrap.append(el("div", "source-title", frame.name + (short ? "  ·  " + short : "")));
  if (full) titleWrap.append(el("div", "source-path", full));
  head.append(titleWrap);

  const back = el("button", "mini", "← Back");
  back.type = "button";
  back.dataset.testid = "source-back";
  back.addEventListener("click", () => setPane(state.previousPane || "tree"));
  head.append(back);
  wrap.append(head);

  const gen = ++state.sourceGen;
  const params = treeParams();
  params.set("frame", String(state.selectedFrame));
  let body;
  try {
    const resp = await fetch("source?" + params.toString());
    body = await resp.json();
    if (gen !== state.sourceGen || state.pane !== "source") return;
    if (!resp.ok) {
      wrap.append(el("div", "error", body.error || "Could not load source."));
      return;
    }
  } catch (err) {
    if (gen !== state.sourceGen) return;
    wrap.append(el("div", "error", String(err && err.message ? err.message : err)));
    return;
  }

  const diffSource = body.mode === "diff" || isDiff();

  if (!body.available) {
    const card = el("div", "source-unavailable");
    card.dataset.testid = "source-unavailable";
    card.append(el("h3", null, full || frame.name));
    card.append(el("p", null, body.reason || "Source file is not available on local disk."));
    if (body.hotLines && body.hotLines.length) {
      const hotWrap = el("div", "source-hot-list");
      hotWrap.append(el("p", null, "Recorded sample weights by line in this file:"));
      for (const item of body.hotLines) {
        const summaryText = diffSource
          ? ("Line " + item.line + "  ·  Baseline " + formatWeight(item.baseline)
            + " → After " + formatWeight(item.comparison)
            + "  ·  Δ Self " + formatSignedWeight(item.deltaSelf))
          : ("Line " + item.line + "  ·  Weight " + formatWeight(item.weight) + "  ·  Self " + formatWeight(item.self));
        hotWrap.append(el("div", "source-path", summaryText));
      }
      card.append(hotWrap);
    }
    wrap.append(card);
    return;
  }

  const cols = el("div", diffSource ? "source-cols diff-source-cols" : "source-cols");
  if (diffSource) {
    cols.append(
      el("span", null, "Line"),
      el("span", null, "Baseline"),
      el("span", null, "After"),
      el("span", null, "Δ Self"),
      el("span", null, "Source")
    );
  } else {
    cols.append(
      el("span", null, "Line"),
      el("span", null, "Weight"),
      el("span", null, "Self"),
      el("span", null, "Source")
    );
  }
  wrap.append(cols);

  const scroll = el("div", "source-scroll");
  scroll.dataset.testid = "source-rows";
  let targetEl = null;
  const total = diffSource ? diffRefTotal() : (state.tree ? state.tree.total : 0);

  for (const item of body.lines || []) {
    const classes = [diffSource ? "source-row diff-source-row" : "source-row"];
    if (diffSource) {
      if (Number(item.deltaSelf) > 0) classes.push("source-reg");
      else if (Number(item.deltaSelf) < 0) classes.push("source-imp");
      else if (item.baseline > 0 || item.comparison > 0) classes.push("source-hot");
    } else if (item.weight > 0 || item.self > 0) {
      classes.push("source-hot");
    }
    if (body.line && item.line === body.line) classes.push("source-target");
    const row = el("div", classes.join(" "));
    row.dataset.testid = "source-line";
    row.dataset.line = String(item.line);

    const ln = el("span", "source-ln", String(item.line));
    const code = el("span", "source-code");
    code.append(highlight(item.text, state.query));

    if (diffSource) {
      const bCell = el("span", "source-metric");
      if (item.baseline > 0) bCell.append(document.createTextNode(formatWeight(item.baseline)));
      const aCell = el("span", "source-metric");
      if (item.comparison > 0) aCell.append(document.createTextNode(formatWeight(item.comparison)));
      const dCell = el("span", "source-metric");
      const ds = Number(item.deltaSelf || 0);
      if (ds !== 0) {
        const pct = total > 0 ? Math.min(100, (Math.abs(ds) / total) * 100) : 0;
        if (pct >= 0.5) {
          const bar = el("span", "cell-bar " + (ds > 0 ? "cell-bar-reg" : "cell-bar-imp"));
          bar.style.width = pct.toFixed(1) + "%";
          dCell.append(bar);
        }
        dCell.append(el("span", ds > 0 ? "delta-pos" : "delta-neg", formatSignedWeight(ds)));
      }
      row.append(ln, bCell, aCell, dCell, code);
    } else {
      const wCell = el("span", "source-metric");
      if (item.weight > 0) {
        const pct = total > 0 ? Math.min(100, (item.weight / total) * 100) : 0;
        if (pct >= 0.5) {
          const bar = el("span", "cell-bar cell-bar-weight");
          bar.style.width = pct.toFixed(1) + "%";
          wCell.append(bar);
        }
        wCell.append(document.createTextNode(formatWeight(item.weight)));
      }
      const sCell = el("span", "source-metric");
      if (item.self > 0) {
        const pct = total > 0 ? Math.min(100, (item.self / total) * 100) : 0;
        if (pct >= 0.5) {
          const bar = el("span", "cell-bar cell-bar-self");
          bar.style.width = pct.toFixed(1) + "%";
          sCell.append(bar);
        }
        sCell.append(document.createTextNode(formatWeight(item.self)));
      }
      row.append(ln, wCell, sCell, code);
    }
    scroll.append(row);
    if (body.line && item.line === body.line) targetEl = row;
  }
  wrap.append(scroll);
  if (targetEl) {
    requestAnimationFrame(() => {
      targetEl.scrollIntoView({ block: "center" });
    });
  }
}

function zoomAncestors(nodeId) {
  const chain = [];
  const seen = new Set();
  let cur = state.byId.get(nodeId);
  while (cur && !seen.has(cur.id)) {
    seen.add(cur.id);
    chain.push(cur);
    cur = cur.parent != null ? state.byId.get(cur.parent) : null;
  }
  chain.reverse();
  return chain;
}

function renderFlameZoomBar(bar) {
  clear(bar);
  const crumbs = el("div", "flame-crumbs");
  if (state.zoomNode == null || !state.byId.has(state.zoomNode)) {
    const hint = isDiff()
      ? "Differential Flame Graph (width = union span, red = +Δ slower, blue = −Δ faster)  ·  Click any bar to zoom"
      : "Click any bar to zoom into its subtree  ·  Esc resets";
    crumbs.append(el("span", "muted", hint));
    bar.append(crumbs);
    return;
  }
  const allBtn = el("button", "flame-crumb", "All");
  allBtn.type = "button";
  allBtn.addEventListener("click", () => {
    state.zoomNode = null;
    updateFlameView();
  });
  crumbs.append(allBtn);

  const chain = zoomAncestors(state.zoomNode);
  for (let i = 0; i < chain.length; i += 1) {
    const node = chain[i];
    const last = i === chain.length - 1;
    crumbs.append(el("span", "flame-sep", "›"));
    const suffix = last
      ? (isDiff()
        ? " (" + formatSignedWeight(node.delta) + ")"
        : " (" + formatPercent(node.weight, state.tree.total) + ")")
      : "";
    const label = frameOf(node.frame).name + suffix;
    const btn = el("button", "flame-crumb" + (last ? " active" : ""), label);
    btn.type = "button";
    btn.addEventListener("click", () => {
      state.zoomNode = last ? null : node.id;
      focusNodeInTree(node);
      updateFlameView();
    });
    crumbs.append(btn);
  }
  bar.append(crumbs);

  const reset = el("button", "mini", "Reset zoom");
  reset.type = "button";
  reset.dataset.testid = "flame-reset";
  reset.addEventListener("click", () => {
    state.zoomNode = null;
    updateFlameView();
  });
  bar.append(reset);
}

function updateFlameView() {
  if (state.pane === "tree") {
    renderTree();
    return;
  }
  if (state.pane === "flamechart") {
    drawFlameChart();
    const treeHost = document.querySelector(".flame-tree");
    if (treeHost) renderTree(treeHost, state.selectedNode);
    return;
  }
  const bar = $("flame-zoom-bar");
  if (bar) renderFlameZoomBar(bar);
  drawFlame();
  const treeHost = document.querySelector(".flame-tree");
  if (treeHost) renderTree(treeHost, state.selectedNode);
}

function renderFlame() {
  const pane = $("pane");
  clear(pane);
  if (!state.tree.nodes.length) {
    pane.append(el("div", "empty", "No samples in this range."));
    return;
  }
  if (state.query && matchingIds().size === 0) {
    pane.append(el("div", "empty", "No functions match."));
    return;
  }
  const column = el("div", "flame-column");
  const zoomBar = el("div", "flame-bar");
  zoomBar.id = "flame-zoom-bar";
  zoomBar.dataset.testid = "flame-zoom-bar";
  renderFlameZoomBar(zoomBar);

  const band = el("div", "flame-band");
  band.id = "flame-band";
  if (state.flameHeight != null) {
    band.style.height = state.flameHeight + "px";
    band.style.maxHeight = state.flameHeight + "px";
  }
  const host = el("div", "flame-host");
  const canvas = document.createElement("canvas");
  canvas.id = "flame";
  canvas.dataset.testid = "flame";
  host.append(canvas);
  const tip = el("div", "tip");
  tip.hidden = true;
  host.append(tip);
  band.append(host);

  const levels = state.tree.nodes.reduce((max, node) => Math.max(max, node.depth), 0) + 1;
  if (levels > FLAME_LEVELS) {
    band.append(el(
      "p",
      "flame-note",
      "The flame graph shows the first " + FLAME_LEVELS + " of " + levels + " levels. The call tree lists every frame, and weights are unchanged."
    ));
  }

  const splitter = el("div", "splitter splitter-y");
  splitter.id = "split-flame";
  splitter.dataset.testid = "split-flame";
  splitter.setAttribute("role", "separator");
  splitter.setAttribute("aria-orientation", "horizontal");
  splitter.setAttribute("aria-label", "Resize flame graph");
  bindFlameSplitter(splitter, band);

  const tree = el("div", "flame-tree");
  column.append(zoomBar, band, splitter, tree);
  pane.append(column);
  drawFlame();
  renderTree(tree);
}

function bindFlameSplitter(splitter, band) {
  splitter.addEventListener("pointerdown", (event) => {
    if (event.button !== 0) return;
    event.preventDefault();
    const startY = event.clientY;
    const startH = band.getBoundingClientRect().height;
    const move = (ev) => {
      const paneH = ($("pane") || document.body).getBoundingClientRect().height || 500;
      const next = Math.max(96, Math.min(paneH - 110, startH + (ev.clientY - startY)));
      state.flameHeight = next;
      band.style.height = next + "px";
      band.style.maxHeight = next + "px";
      if (state.pane === "flamechart") drawFlameChart();
      else drawFlame();
    };
    const stop = () => {
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerup", stop);
    };
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", stop);
  });
}

function flameChartLegendItems(dark) {
  const pal = dark ? CHROME_CAT_DARK : CHROME_CAT_LIGHT;
  return [
    { label: "Scripting", rgb: pal.Scripting[0] },
    { label: "Rendering", rgb: pal.Rendering[0] },
    { label: "Painting", rgb: pal.Painting[0] },
    { label: "Loading", rgb: pal.Loading[0] },
    { label: "GC", rgb: pal.GC[0] },
    { label: "System", rgb: pal.System[0] },
  ];
}

function updateFlameChartLegend() {
  const legend = $("flamechart-legend");
  if (!legend) return;
  clear(legend);
  if (!state.session || state.session.format !== "chrome-trace") return;
  const dark = isDark();
  for (const item of flameChartLegendItems(dark)) {
    const wrap = el("span", "cat-legend-item");
    const dot = el("span", "cat-dot");
    dot.style.background = "rgb(" + item.rgb[0] + "," + item.rgb[1] + "," + item.rgb[2] + ")";
    wrap.append(dot, el("span", null, item.label));
    legend.append(wrap);
  }
}

function renderFlameChartBar(bar) {
  clear(bar);
  const full = state.session && state.session.timeline;
  const zoomed = Boolean(
    full && (state.selection || (state.view && (state.view.start !== full.start || state.view.end !== full.end)))
  );
  const hint = el(
    "span",
    "muted",
    "Chronological Flame Chart  ·  Drag to zoom range  ·  Ctrl/Alt+Wheel zooms  ·  Click to inspect"
  );
  bar.append(hint);
  if (state.flameChart && state.flameChart.truncated) {
    bar.append(el("span", "rt-badge", "Zoom in for finer spans"));
  }
  const legend = el("div", "cat-legend");
  legend.id = "flamechart-legend";
  bar.append(legend);
  updateFlameChartLegend();
  if (zoomed) {
    const reset = el("button", "mini", "Reset zoom");
    reset.type = "button";
    reset.dataset.testid = "flamechart-reset";
    reset.addEventListener("click", clearTimeFilter);
    bar.append(reset);
  }
}

function renderFlameChart(skipFetch) {
  const pane = $("pane");
  if (!state.session || !state.session.timeline || isDiff()) {
    clear(pane);
    pane.append(el("div", "empty", "Flame Chart requires a profile with sample timestamps."));
    return;
  }
  const existingCanvas = $("flamechart");
  if (skipFetch && existingCanvas && state.flameChart) {
    const bar = $("flamechart-bar");
    if (bar) renderFlameChartBar(bar);
    drawFlameChart();
    const treeHost = document.querySelector(".flame-tree");
    if (treeHost) renderTree(treeHost, state.selectedNode);
    return;
  }

  clear(pane);
  const column = el("div", "flame-column");

  const bar = el("div", "flame-bar");
  bar.id = "flamechart-bar";
  bar.dataset.testid = "flamechart-bar";
  renderFlameChartBar(bar);

  const ruler = el("div", "flamechart-ruler");
  ruler.id = "flamechart-ruler";
  ruler.dataset.testid = "flamechart-ruler";

  const band = el("div", "flame-band");
  band.id = "flame-band";
  if (state.flameHeight != null) {
    band.style.height = state.flameHeight + "px";
    band.style.maxHeight = state.flameHeight + "px";
  }
  const host = el("div", "flame-host");
  const canvas = document.createElement("canvas");
  canvas.id = "flamechart";
  canvas.dataset.testid = "flamechart";
  host.append(canvas);
  const tip = el("div", "tip");
  tip.id = "flamechart-tip";
  tip.hidden = true;
  host.append(tip);
  band.append(host);

  const splitter = el("div", "splitter splitter-y");
  splitter.id = "split-flame";
  splitter.dataset.testid = "split-flame";
  splitter.setAttribute("role", "separator");
  splitter.setAttribute("aria-orientation", "horizontal");
  splitter.setAttribute("aria-label", "Resize flame chart");
  bindFlameSplitter(splitter, band);

  const tree = el("div", "flame-tree");
  column.append(bar, ruler, band, splitter, tree);
  pane.append(column);

  bindFlameChartInteractions(canvas, host);
  if (state.tree) renderTree(tree, state.selectedNode);
  if (!skipFetch) refreshFlameChart();
  else drawFlameChart();
}

async function refreshFlameChart() {
  if (!state.session || !state.session.timeline || isDiff()) return;
  const bounds = currentBounds();
  if (!bounds) return;
  const gen = ++state.flameChartGen;
  const host = $("flame-band") || $("pane") || document.body;
  const plotWidth = Math.max(1, host.clientWidth || 800);
  const spanNs = Math.max(1, Number(bounds.end) - Number(bounds.start));
  const minDur = Math.max(0, Math.floor(spanNs / Math.max(1, plotWidth * 2)));
  const params = new URLSearchParams();
  params.set("start", String(bounds.start));
  params.set("end", String(bounds.end));
  params.set("minDur", String(minDur));
  params.set("maxSpans", "20000");
  if (state.hideSystem) params.set("hideSystem", "1");
  if (state.tracks && state.session.threads.length > 1) {
    params.set("threads", [...state.tracks].join(","));
  }
  let body;
  try {
    const response = await fetch("flamechart?" + params.toString());
    body = await response.json();
    if (gen !== state.flameChartGen || state.pane !== "flamechart") return;
    if (!response.ok) {
      state.flameChart = null;
      return;
    }
  } catch (_) {
    if (gen !== state.flameChartGen) return;
    return;
  }
  state.flameChart = body;
  const bar = $("flamechart-bar");
  if (bar) renderFlameChartBar(bar);
  drawFlameChart();
}

function paintFlameChartRuler(data, width) {
  const ruler = $("flamechart-ruler");
  if (!ruler) return;
  clear(ruler);
  const start = Number(data.start);
  const end = Number(data.end);
  const span = Math.max(1, end - start);
  const ticks = Math.max(4, Math.min(8, Math.floor(width / 130)));
  const unit = timeScale(start, end);
  for (let i = 0; i <= ticks; i += 1) {
    const tick = el("span", "ruler-tick", formatTick(start + (span * i) / ticks, unit));
    tick.style.left = (width * i) / ticks + "px";
    if (i === 0) tick.style.transform = "translateX(2px)";
    else if (i === ticks) tick.style.transform = "translateX(calc(-100% - 2px))";
    ruler.append(tick);
  }
}

function drawFlameChart() {
  const canvas = $("flamechart");
  const data = state.flameChart;
  if (!canvas || !data) return;
  const host = canvas.parentElement;
  const width = Math.max(1, host.clientWidth);
  paintFlameChartRuler(data, width);

  const tracks = data.tracks || [];
  const spans = data.spans || [];
  const start = Number(data.start);
  const end = Number(data.end);
  const span = Math.max(1, end - start);
  const dark = isDark();
  const rowH = FLAME_ROW;
  const showTrackHeaders = tracks.length > 1 || (state.session && state.session.format === "chrome-trace");
  const headerH = showTrackHeaders ? TRACK_HEADER_H : 0;

  const trackLayout = new Map();
  let yCursor = 0;
  for (let i = 0; i < tracks.length; i += 1) {
    const tr = tracks[i];
    const levels = Math.min(FLAME_LEVELS, Math.max(1, Number(tr.levels || 1)));
    trackLayout.set(tr.thread, { y: yCursor, levels, headerH });
    yCursor += headerH + levels * rowH + TRACK_GAP_H;
  }
  const height = Math.max(rowH * 3, yCursor);
  const ratio = window.devicePixelRatio || 1;
  canvas.width = Math.floor(width * ratio);
  canvas.height = Math.floor(height * ratio);
  canvas.style.width = width + "px";
  canvas.style.height = height + "px";

  const ctx = canvas.getContext("2d");
  ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
  ctx.clearRect(0, 0, width, height);

  const barBg = cssColor("--bar", dark ? "#232326" : "#f5f5f7");
  const lineColor = cssColor("--line", dark ? "#3c3c41" : "#d2d2d7");
  const textColor = dark ? "#f5f5f7" : "#18181b";
  const mutedColor = cssColor("--muted", dark ? "#b8b8bf" : "#5c5c63");
  const selectBg = cssColor("--select", dark ? "#0a84ff" : "#0a5fd4");

  if (!tracks.length || !spans.length) {
    ctx.fillStyle = mutedColor;
    ctx.font = "12px -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif";
    ctx.fillText("No active spans in this time range.", 12, 24);
    state.flameChartRects = [];
    return;
  }

  // Subtle vertical grid lines aligned with ruler ticks.
  const ticks = Math.max(4, Math.min(8, Math.floor(width / 130)));
  ctx.strokeStyle = dark ? "rgba(255,255,255,0.05)" : "rgba(0,0,0,0.05)";
  ctx.lineWidth = 1;
  ctx.beginPath();
  for (let i = 1; i < ticks; i += 1) {
    const gx = Math.round((width * i) / ticks) + 0.5;
    ctx.moveTo(gx, 0);
    ctx.lineTo(gx, height);
  }
  ctx.stroke();

  if (showTrackHeaders) {
    for (const tr of tracks) {
      const info = trackLayout.get(tr.thread);
      if (!info) continue;
      const threadMeta = (state.session.threads || [])[tr.thread];
      const label = threadMeta ? threadMeta.name : ("Thread " + tr.thread);
      ctx.fillStyle = barBg;
      ctx.fillRect(0, info.y, width, info.headerH);
      ctx.strokeStyle = lineColor;
      ctx.beginPath();
      ctx.moveTo(0, info.y + info.headerH - 0.5);
      ctx.lineTo(width, info.y + info.headerH - 0.5);
      if (info.y > 0) {
        ctx.moveTo(0, info.y + 0.5);
        ctx.lineTo(width, info.y + 0.5);
      }
      ctx.stroke();
      ctx.fillStyle = textColor;
      ctx.font = "600 11px -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif";
      ctx.fillText(label, 8, info.y + 14);
    }
  }

  const rects = [];
  ctx.font = "11px -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif";
  for (let i = 0; i < spans.length; i += 1) {
    const sp = spans[i];
    const thread = sp[0];
    const depth = sp[1];
    if (depth >= FLAME_LEVELS) continue;
    const frameId = sp[2];
    const s = Number(sp[3]);
    const e = Number(sp[4]);
    const selfW = Number(sp[5] || 0);
    const info = trackLayout.get(thread);
    if (!info) continue;

    const x0 = ((s - start) / span) * width;
    const x1 = ((e - start) / span) * width;
    const pixel = x1 - x0;
    if (pixel < 0.4) continue;
    const y = info.y + info.headerH + depth * rowH;
    const barH = Math.max(8, rowH - 1);
    const frame = frameOf(frameId);
    const color = flameColor(frame, dark);
    const key = thread + ":" + depth + ":" + s + ":" + e;
    const isExactSpan = state.selectedSpanKey != null && state.selectedSpanKey === key;
    const isSelectedFrame = state.selectedSpanKey == null && state.selectedFrame === frameId;
    const matched = state.query ? frameMatches(frameId) : true;

    const rect = {
      thread,
      depth,
      frame: frameId,
      start: s,
      end: e,
      self: selfW,
      key,
      x: x0,
      y,
      w: Math.max(1, pixel),
      h: barH,
    };
    rects.push(rect);

    ctx.save();
    if (state.query && !matched) ctx.globalAlpha = 0.28;
    const barX = x0 + 0.5;
    const barY = y + 0.5;
    const barW = Math.max(0.75, pixel - 1);
    ctx.fillStyle = isExactSpan
      ? selectBg
      : "rgb(" + color[0] + "," + color[1] + "," + color[2] + ")";
    ctx.fillRect(barX, barY, barW, barH);

    if ((isSelectedFrame || (state.query && matched)) && barW >= 2) {
      ctx.strokeStyle = isSelectedFrame ? selectBg : (dark ? "#ffd15c" : "#18181b");
      ctx.lineWidth = isSelectedFrame ? 1.5 : 1;
      ctx.strokeRect(barX + 0.5, barY + 0.5, Math.max(0, barW - 1), Math.max(0, barH - 1));
    }

    if (pixel > 28) {
      ctx.fillStyle = isExactSpan ? "#ffffff" : textColor;
      ctx.beginPath();
      ctx.rect(x0 + 2, y, Math.max(0, pixel - 4), barH);
      ctx.clip();
      let caption = frame.name;
      if (pixel > 110) caption += " (" + formatNs(e - s) + ")";
      ctx.fillText(caption, x0 + 4, y + Math.min(barH - 4, 13));
    }
    ctx.restore();
  }
  state.flameChartRects = rects;

  // Live horizontal drag zoom overlay.
  if (state.flameChartDrag) {
    const dx0 = ((state.flameChartDrag.start - start) / span) * width;
    const dx1 = ((state.flameChartDrag.end - start) / span) * width;
    const left = Math.max(0, Math.min(dx0, dx1));
    const right = Math.min(width, Math.max(dx0, dx1));
    ctx.save();
    ctx.fillStyle = dark ? "rgba(10, 132, 255, 0.22)" : "rgba(10, 95, 212, 0.14)";
    ctx.fillRect(left, 0, Math.max(1, right - left), height);
    ctx.strokeStyle = selectBg;
    ctx.lineWidth = 1.25;
    ctx.beginPath();
    ctx.moveTo(left + 0.5, 0);
    ctx.lineTo(left + 0.5, height);
    ctx.moveTo(right - 0.5, 0);
    ctx.lineTo(right - 0.5, height);
    ctx.stroke();
    ctx.restore();
  }
}

function hitFlameChart(event) {
  const canvas = $("flamechart");
  if (!canvas) return null;
  const rect = canvas.getBoundingClientRect();
  const x = event.clientX - rect.left;
  const y = event.clientY - rect.top;
  const list = state.flameChartRects || [];
  for (let i = list.length - 1; i >= 0; i -= 1) {
    const item = list[i];
    if (x >= item.x && x < item.x + item.w && y >= item.y && y < item.y + item.h) {
      return item;
    }
  }
  return null;
}

function bindFlameChartInteractions(canvas, host) {
  let dragging = false;
  let moved = false;
  let downX = 0;
  let originTick = 0;

  const tickAt = (event) => {
    const data = state.flameChart;
    if (!data) return 0;
    const rect = canvas.getBoundingClientRect();
    const ratio = Math.min(1, Math.max(0, (event.clientX - rect.left) / Math.max(1, rect.width)));
    const span = Math.max(1, Number(data.end) - Number(data.start));
    return Math.round(Number(data.start) + ratio * span);
  };

  canvas.addEventListener("pointerdown", (event) => {
    if (event.button != null && event.button !== 0) return;
    if (!state.flameChart) return;
    dragging = true;
    moved = false;
    downX = event.clientX;
    originTick = tickAt(event);
    state.flameChartDrag = null;
    try {
      canvas.setPointerCapture(event.pointerId);
    } catch (_) {
      /* optional */
    }
  });

  canvas.addEventListener("pointermove", (event) => {
    const tip = host.querySelector(".tip");
    if (dragging) {
      if (Math.abs(event.clientX - downX) >= 4) moved = true;
      if (moved) {
        const nextTick = tickAt(event);
        const s = Math.min(originTick, nextTick);
        const e = Math.max(originTick, nextTick);
        if (e > s) {
          state.flameChartDrag = { start: s, end: e };
          drawFlameChart();
          if (tip) {
            tip.hidden = false;
            tip.textContent = formatRange(s, e) + "  ·  " + formatNs(e - s);
            tip.style.left = Math.min(event.clientX + 12, window.innerWidth - 360) + "px";
            tip.style.top = event.clientY + 14 + "px";
          }
        }
      }
      return;
    }

    const hit = hitFlameChart(event);
    if (!hit) {
      if (tip) tip.hidden = true;
      return;
    }
    const frame = frameOf(hit.frame);
    const loc = formatLocationShort(frame);
    const dur = hit.end - hit.start;
    const parts = [frame.name];
    if (loc) parts.push(loc);
    parts.push(formatNs(dur));
    if (hit.self > 0 && hit.self < dur) parts.push("self " + formatNs(hit.self));
    parts.push("@ " + formatNs(hit.start));
    if (tip) {
      tip.hidden = false;
      tip.textContent = parts.join("  ·  ");
      tip.style.left = Math.min(event.clientX + 12, window.innerWidth - 480) + "px";
      tip.style.top = event.clientY + 14 + "px";
    }
  });

  canvas.addEventListener("pointerleave", () => {
    const tip = host.querySelector(".tip");
    if (tip && !dragging) tip.hidden = true;
  });

  const finish = (event) => {
    if (!dragging) return;
    dragging = false;
    const tip = host.querySelector(".tip");
    if (tip) tip.hidden = true;
    const drag = state.flameChartDrag;
    state.flameChartDrag = null;
    if (moved && drag && drag.end > drag.start) {
      state.view = { start: drag.start, end: drag.end };
      state.selection = null;
      refreshTimeline();
      refreshTree();
      return;
    }
    if (!moved && event) {
      const hit = hitFlameChart(event);
      if (hit) {
        state.selectedFrame = hit.frame;
        state.selectedSpanKey = hit.key;
        let best = null;
        if (state.tree && state.tree.nodes) {
          for (const node of state.tree.nodes) {
            if (node.frame === hit.frame && (!best || node.weight > best.weight)) best = node;
          }
        }
        if (best) {
          focusNodeInTree(best);
        } else {
          state.selectedNode = null;
          renderInspector();
        }
        drawFlameChart();
      }
    } else {
      drawFlameChart();
    }
  };

  canvas.addEventListener("pointerup", finish);
  canvas.addEventListener("pointercancel", () => {
    dragging = false;
    moved = false;
    state.flameChartDrag = null;
    drawFlameChart();
  });

  canvas.addEventListener("dblclick", (event) => {
    const hit = hitFlameChart(event);
    if (!hit || !state.session || !state.session.timeline) return;
    const frame = frameOf(hit.frame);
    if (frame.file) {
      openSourceForFrame(hit.frame, state.selectedNode);
      return;
    }
    const full = state.session.timeline;
    const dur = Math.max(1, hit.end - hit.start);
    const pad = Math.round(dur * 0.08);
    const s = Math.max(full.start, hit.start - pad);
    const e = Math.min(full.end, hit.end + pad);
    if (e > s) {
      state.view = { start: s, end: e };
      state.selection = null;
      refreshTimeline();
      refreshTree();
    }
  });

  canvas.addEventListener("wheel", (event) => {
    if (!state.session || !state.session.timeline || !state.flameChart) return;
    const full = state.session.timeline;
    const fullSpan = Math.max(1, full.end - full.start);
    const bounds = currentBounds();
    if (!bounds) return;
    const curSpan = Math.max(1, bounds.end - bounds.start);

    if (event.ctrlKey || event.metaKey || event.altKey) {
      event.preventDefault();
      const rect = canvas.getBoundingClientRect();
      const anchor = Math.min(1, Math.max(0, (event.clientX - rect.left) / Math.max(1, rect.width)));
      const factor = Math.exp(event.deltaY * 0.0025);
      const nextSpan = Math.max(1_000, Math.min(fullSpan, Math.round(curSpan * factor)));
      const center = bounds.start + anchor * curSpan;
      let nextStart = Math.round(center - anchor * nextSpan);
      nextStart = Math.max(full.start, Math.min(full.end - nextSpan, nextStart));
      state.view = { start: nextStart, end: nextStart + nextSpan };
      state.selection = null;
      refreshTimeline();
      scheduleBrushRefresh();
    } else if (event.shiftKey || Math.abs(event.deltaX) > Math.abs(event.deltaY)) {
      if (curSpan >= fullSpan) return;
      event.preventDefault();
      const delta = event.deltaX || event.deltaY;
      const shift = Math.round((delta / Math.max(1, canvas.clientWidth)) * curSpan);
      let nextStart = bounds.start + shift;
      nextStart = Math.max(full.start, Math.min(full.end - curSpan, nextStart));
      if (nextStart !== bounds.start) {
        state.view = { start: nextStart, end: nextStart + curSpan };
        state.selection = null;
        refreshTimeline();
        scheduleBrushRefresh();
      }
    }
  }, { passive: false });
}

function flameMetric(node) {
  return isDiff() ? Number(node.span || 0) : Number(node.weight || 0);
}

function flameLayout(rowH, pixelWidth) {
  const rects = [];
  const minimum = 0.5 / Math.max(1, pixelWidth);
  const show = state.query ? matchingIds() : null;
  let maxLevel = 0;

  if (state.zoomNode != null && state.byId.has(state.zoomNode)) {
    const chain = zoomAncestors(state.zoomNode);
    const zoomRoot = chain[chain.length - 1];
    for (let i = 0; i < chain.length - 1 && i < FLAME_LEVELS; i += 1) {
      rects.push({
        node: chain[i],
        x: 0,
        y: i * rowH,
        width: 1,
        height: Math.max(8, rowH - 1),
        isContext: true,
      });
      if (i > maxLevel) maxLevel = i;
    }
    const startLevel = Math.min(FLAME_LEVELS - 1, chain.length - 1);
    const pending = [{
      node: zoomRoot,
      x: 0,
      y: startLevel * rowH,
      width: 1,
      level: startLevel,
    }];
    while (pending.length) {
      const item = pending.pop();
      if (item.level >= FLAME_LEVELS) continue;
      if (item.level > maxLevel) maxLevel = item.level;
      rects.push({
        node: item.node,
        x: item.x,
        y: item.y,
        width: item.width,
        height: Math.max(8, rowH - 1),
        isContext: false,
      });
      const kids = kidsOf(item.node.id).filter((kid) => !show || show.has(kid.id));
      const parentMetric = flameMetric(item.node);
      let childCursor = item.x;
      const next = [];
      for (const kid of kids) {
        const childWidth = parentMetric ? (item.width * flameMetric(kid)) / parentMetric : 0;
        if (childWidth >= minimum) {
          next.push({
            node: kid,
            x: childCursor,
            y: item.y + rowH,
            width: childWidth,
            level: item.level + 1,
          });
        }
        childCursor += childWidth;
      }
      for (let index = next.length - 1; index >= 0; index -= 1) pending.push(next[index]);
    }
    return { rects, levels: maxLevel + 1 };
  }

  const roots = kidsOf("root").filter((node) => !show || show.has(node.id));
  const total = roots.reduce((sum, node) => sum + flameMetric(node), 0) || 1;
  const pending = [];
  let cursor = 0;
  for (const root of roots) {
    const width = flameMetric(root) / total;
    pending.push({ node: root, x: cursor, y: 0, width, level: 0 });
    cursor += width;
  }
  while (pending.length) {
    const item = pending.pop();
    if (item.level >= FLAME_LEVELS) continue;
    if (item.level > maxLevel) maxLevel = item.level;
    rects.push({
      node: item.node,
      x: item.x,
      y: item.y,
      width: item.width,
      height: Math.max(8, rowH - 1),
      isContext: false,
    });
    const kids = kidsOf(item.node.id).filter((kid) => !show || show.has(kid.id));
    const parentMetric = flameMetric(item.node);
    let childCursor = item.x;
    const next = [];
    for (const kid of kids) {
      const childWidth = parentMetric ? (item.width * flameMetric(kid)) / parentMetric : 0;
      if (childWidth >= minimum) {
        next.push({
          node: kid,
          x: childCursor,
          y: item.y + rowH,
          width: childWidth,
          level: item.level + 1,
        });
      }
      childCursor += childWidth;
    }
    for (let index = next.length - 1; index >= 0; index -= 1) pending.push(next[index]);
  }
  return { rects, levels: maxLevel + 1 };
}

function flameColor(frame, dark) {
  if (state.session && state.session.format === "chrome-trace") {
    const catTable = dark ? CHROME_CAT_DARK : CHROME_CAT_LIGHT;
    if (frame.module && catTable[frame.module]) {
      const bucket = catTable[frame.module];
      return bucket[hash(frame.name) % bucket.length];
    }
    if (frame.name === "(idle)" || frame.name === "(program)") {
      return catTable.System[0];
    }
    if (frame.runtime === "browser" || frame.runtime === "node") {
      return catTable.Scripting[hash(frame.name) % catTable.Scripting.length];
    }
  }
  const table = dark ? FLAME_DARK : FLAME_LIGHT;
  const isMeta = frame.name === "(idle)" || frame.name === "(program)";
  const bucket = isMeta
    ? table.meta
    : (table[frame.runtime] || table.native);
  return bucket[hash(frame.name) % bucket.length];
}

function lerpRgb(a, b, t) {
  return [
    Math.round(a[0] + (b[0] - a[0]) * t),
    Math.round(a[1] + (b[1] - a[1]) * t),
    Math.round(a[2] + (b[2] - a[2]) * t),
  ];
}

function diffFlameColor(node, dark) {
  const delta = Number(node.delta || 0);
  if (delta === 0) {
    return dark ? [68, 78, 94] : [206, 214, 226];
  }
  const denom = Math.max(
    1,
    Number(node.baseline || 0),
    Number(node.comparison || 0),
    Number(node.span || 1)
  );
  const ratio = Math.min(1, Math.abs(delta) / denom);
  const t = Math.min(1, 0.3 + 0.7 * Math.pow(ratio, 0.65));
  if (delta > 0) {
    return dark
      ? lerpRgb([116, 56, 58], [206, 52, 48], t)
      : lerpRgb([248, 204, 200], [236, 86, 78], t);
  }
  return dark
    ? lerpRgb([46, 78, 122], [38, 108, 216], t)
    : lerpRgb([198, 222, 250], [76, 142, 238], t);
}

function drawFlame() {
  const canvas = $("flame");
  if (!canvas) return;
  const host = canvas.parentElement;
  const width = Math.max(1, host.clientWidth);
  const rowH = FLAME_ROW;
  const { rects, levels } = flameLayout(rowH, width);
  const height = Math.max(rowH, levels * rowH);
  const ratio = window.devicePixelRatio || 1;
  const dark = isDark();
  const diffMode = isDiff();
  canvas.width = Math.floor(width * ratio);
  canvas.height = Math.floor(height * ratio);
  canvas.style.width = width + "px";
  canvas.style.height = height + "px";
  const ctx = canvas.getContext("2d");
  ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
  ctx.clearRect(0, 0, width, height);
  const selectBg = cssColor("--select", dark ? "#0a84ff" : "#0a5fd4");
  const textColor = dark ? "#f5f5f7" : "#18181b";

  for (const rect of rects) {
    const pixel = rect.width * width;
    if (pixel < 0.5) continue;
    const frame = frameOf(rect.node.frame);
    const color = diffMode ? diffFlameColor(rect.node, dark) : flameColor(frame, dark);
    const selected = rect.node.id === state.selectedNode || (state.selectedNode == null && rect.node.frame === state.selectedFrame);
    const matched = state.query ? frameMatches(rect.node.frame) : true;
    const barH = Math.max(8, rect.height - 1);

    ctx.save();
    if (rect.isContext) ctx.globalAlpha = 0.58;
    else if (state.query && !matched) ctx.globalAlpha = 0.42;

    ctx.fillStyle = (selected && !diffMode)
      ? selectBg
      : "rgb(" + color[0] + "," + color[1] + "," + color[2] + ")";
    const barX = rect.x * width + 0.5;
    const barY = rect.y + 0.5;
    const barW = Math.max(0, pixel - 1);
    ctx.fillRect(barX, barY, barW, barH);
    if (selected && diffMode && barW >= 2) {
      ctx.strokeStyle = dark ? "#ffffff" : "#18181b";
      ctx.lineWidth = 1.25;
      ctx.strokeRect(barX + 0.5, barY + 0.5, Math.max(0, barW - 1), Math.max(0, barH - 1));
    }

    if (pixel > 32) {
      ctx.fillStyle = (selected && !diffMode) ? "#ffffff" : textColor;
      ctx.font = "11px -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif";
      ctx.beginPath();
      ctx.rect(rect.x * width + 2, rect.y, Math.max(0, pixel - 4), barH);
      ctx.clip();
      const loc = formatLocationShort(frame);
      let caption = frame.name;
      if (diffMode && pixel > 120 && rect.node.delta) {
        caption += " (" + formatSignedWeight(rect.node.delta) + ")";
      } else if (!diffMode && pixel > 150 && loc) {
        caption += " (" + loc + ")";
      }
      ctx.fillText(caption, rect.x * width + 4, rect.y + Math.min(barH - 4, 13));
    }
    ctx.restore();
  }

  const tip = host.querySelector(".tip");
  canvas.onmousemove = (event) => {
    const hit = hitFlame(rects, event, width);
    if (!hit) {
      tip.hidden = true;
      return;
    }
    const frame = frameOf(hit.node.frame);
    const loc = formatLocationShort(frame);
    const parts = [frame.name];
    if (loc) parts.push(loc);
    if (diffMode) {
      parts.push(
        "Baseline " + formatWeight(hit.node.baseline) + " → After " + formatWeight(hit.node.comparison)
      );
      parts.push(
        "Δ " + formatSignedWeight(hit.node.delta) + " (" + formatSignedPercent(hit.node.delta, hit.node.baseline) + ")"
      );
      if (hit.node.deltaSelf) parts.push("Δ Self " + formatSignedWeight(hit.node.deltaSelf));
    } else {
      parts.push(formatWeight(hit.node.weight) + " (" + formatPercent(hit.node.weight, state.tree.total) + ")");
      if (hit.node.self > 0) parts.push("self " + formatWeight(hit.node.self));
    }
    tip.hidden = false;
    tip.textContent = parts.join("  ·  ");
    tip.style.left = Math.min(event.clientX + 12, window.innerWidth - 480) + "px";
    tip.style.top = event.clientY + 14 + "px";
  };
  canvas.onmouseleave = () => {
    tip.hidden = true;
  };
  canvas.onclick = (event) => {
    const hit = hitFlame(rects, event, width);
    if (!hit) return;
    if (state.zoomNode === hit.node.id) {
      state.zoomNode = null;
    } else {
      state.zoomNode = hit.node.id;
    }
    focusNodeInTree(hit.node);
    updateFlameView();
  };
  canvas.ondblclick = (event) => {
    const hit = hitFlame(rects, event, width);
    if (!hit) return;
    const frame = frameOf(hit.node.frame);
    if (frame.file) openSourceForFrame(hit.node.frame, hit.node.id);
  };
}

function hitFlame(rects, event, width) {
  const rect = event.currentTarget.getBoundingClientRect();
  const x = (event.clientX - rect.left) / width;
  const y = event.clientY - rect.top;
  for (let index = rects.length - 1; index >= 0; index -= 1) {
    const item = rects[index];
    if (x >= item.x && x < item.x + item.width && y >= item.y && y < item.y + item.height) return item;
  }
  return null;
}

function hash(text) {
  let value = 0;
  for (let index = 0; index < text.length; index += 1) value = (value * 33 + text.charCodeAt(index)) >>> 0;
  return value;
}

function pathThroughSelection() {
  if (state.selectedNode == null || !state.tree) return null;
  const selected = state.byId.get(state.selectedNode);
  if (!selected) return null;
  const diffMode = isDiff();
  const seen = new Set();
  const up = [];
  let cursor = selected;
  while (cursor && !seen.has(cursor.id)) {
    seen.add(cursor.id);
    up.push(cursor);
    if (cursor.parent == null) break;
    cursor = state.byId.get(cursor.parent);
  }
  up.reverse();
  const down = [];
  cursor = selected;
  while (cursor) {
    const kids = (state.byParent.get(cursor.id) || []).slice();
    if (!kids.length) break;
    if (diffMode) {
      kids.sort(
        (left, right) =>
          Math.abs(Number(right.delta || 0)) - Math.abs(Number(left.delta || 0))
          || Number(right.span || 0) - Number(left.span || 0)
          || left.id - right.id
      );
    } else {
      kids.sort((left, right) => Number(right.weight) - Number(left.weight) || left.id - right.id);
    }
    const next = kids[0];
    if (!next || seen.has(next.id)) break;
    seen.add(next.id);
    down.push(next);
    cursor = next;
  }
  return up.concat(down);
}

function renderInspector() {
  const heavy = $("heaviest");
  clear(heavy);
  const diffMode = isDiff();
  const through = pathThroughSelection();
  const label = $("heaviest-label");
  const scope = $("heaviest-scope");
  const items = through
    ? through.map((node) => ({
        frameId: node.frame,
        nodeId: node.id,
        weight: node.weight,
        delta: node.delta,
        baseline: node.baseline,
      }))
    : state.tree
      ? state.tree.heaviest.map((frameId) => {
          const row = (state.tree.functions || []).find((f) => f.frame === frameId);
          return {
            frameId,
            nodeId: null,
            weight: row ? row.weight : 0,
            delta: row ? row.delta : 0,
            baseline: row ? row.baseline : 0,
          };
        })
      : [];
  if (label) label.textContent = diffMode ? "Strongest Delta Path" : "Heaviest Stack Trace";
  if (scope) {
    scope.textContent = through
      ? "Through the selected function"
      : "Heaviest stack in this view";
  }
  if (!items.length) {
    heavy.append(el("li", "muted", "No stack"));
  } else {
    for (const entry of items) {
      const frame = frameOf(entry.frameId);
      const item = el("li", "heavy-row");
      item.dataset.frame = String(entry.frameId);
      if (entry.nodeId != null) item.dataset.node = String(entry.nodeId);
      const fullLoc = formatLocationFull(frame);
      const shortLoc = formatLocationShort(frame);

      let weightEl;
      if (diffMode) {
        const d = Number(entry.delta || 0);
        const cls = d > 0 ? "heavy-weight delta-pos" : d < 0 ? "heavy-weight delta-neg" : "heavy-weight";
        weightEl = el("span", cls, formatSignedWeight(d));
        item.title = frame.name
          + (fullLoc ? " — " + fullLoc : "")
          + " (" + formatSignedWeight(d) + ")";
      } else {
        const pct = state.tree && state.tree.total > 0
          ? formatPercent(entry.weight, state.tree.total)
          : "";
        weightEl = el("span", "heavy-weight", formatWeight(entry.weight));
        item.title = frame.name
          + (fullLoc ? " — " + fullLoc : "")
          + (pct ? " (" + pct + ")" : "");
      }

      const bodyEl = el("div", "heavy-body");
      bodyEl.append(el("div", "heavy-fn", frame.name));
      if (shortLoc) {
        const locEl = el("div", "heavy-loc" + (frame.file ? " loc-link" : ""), shortLoc);
        if (frame.file) {
          locEl.addEventListener("click", (event) => {
            event.stopPropagation();
            openSourceForFrame(entry.frameId, entry.nodeId);
          });
        }
        bodyEl.append(locEl);
      }
      item.append(catIcon(frame), weightEl, bodyEl);

      const isSelected = entry.nodeId != null
        ? entry.nodeId === state.selectedNode
        : entry.frameId === state.selectedFrame;
      item.setAttribute("aria-selected", isSelected ? "true" : "false");
      item.addEventListener("click", () => {
        state.selectedFrame = entry.frameId;
        state.selectedSpanKey = null;
        if (entry.nodeId != null) {
          state.selectedNode = entry.nodeId;
        } else {
          const node = state.tree.nodes.find((candidate) => candidate.frame === entry.frameId);
          state.selectedNode = node ? node.id : null;
        }
        if (state.pane === "flamechart") renderFlameChart(true);
        else renderPane();
        renderInspector();
      });
      heavy.append(item);
    }
  }

  const detail = $("detail");
  const srcBtn = $("open-source-btn");
  clear(detail);
  if (state.selectedFrame == null) {
    if (srcBtn) srcBtn.hidden = true;
    detail.append(el("p", "muted", "Select a function."));
    return;
  }
  const frame = frameOf(state.selectedFrame);
  if (srcBtn) {
    srcBtn.hidden = !frame.file;
    srcBtn.onclick = () => openSourceForFrame(state.selectedFrame, state.selectedNode);
  }
  const row = (state.tree.functions || []).find((item) => item.frame === state.selectedFrame);
  const node = state.byId.get(state.selectedNode);
  addDetail(detail, "Name", frame.name);
  addDetail(detail, "Runtime", frame.runtime || "native");
  if (frame.file) {
    const short = formatLocationShort(frame);
    const full = formatLocationFull(frame);
    detail.append(el("dt", null, "Source"));
    const dd = el("dd");
    const link = el("span", "source-dd-short", short);
    link.title = "Click to open Source view";
    link.addEventListener("click", () => openSourceForFrame(state.selectedFrame, state.selectedNode));
    dd.append(link);
    if (full && full !== short) {
      dd.append(el("span", "source-dd-full", full));
    }
    detail.append(dd);
  }
  if (frame.module) {
    const modLabel = state.session && state.session.format === "chrome-trace" ? "Category" : "Module";
    addDetail(detail, modLabel, frame.module);
  }
  if (frame.address) addDetail(detail, "Address", frame.address);
  addDetail(detail, "System library", frame.system ? "yes" : "no");
  const preferFunctionTotals = state.pane === "functions" || state.pane === "source";
  if (diffMode) {
    const src = (preferFunctionTotals ? (row || node) : (node || row)) || {};
    const base = Number(src.baseline || 0);
    const comp = Number(src.comparison || 0);
    const d = Number(src.delta || 0);
    const ds = Number(src.deltaSelf || 0);
    addDetail(detail, "Baseline", formatWeight(base));
    addDetail(detail, "After", formatWeight(comp));
    addDetail(detail, "Δ Weight", formatSignedWeight(d) + " (" + formatSignedPercent(d, base) + ")");
    addDetail(detail, "Δ Self", formatSignedWeight(ds));
  } else {
    const src = preferFunctionTotals ? (row || node) : (node || row);
    const weight = src ? src.weight : 0;
    const self = src ? src.self : 0;
    addDetail(detail, "Weight", formatWeight(weight) + " (" + formatPercent(weight, state.tree.total) + ")");
    addDetail(detail, "Self Weight", formatWeight(self) + " (" + formatPercent(self, state.tree.total) + ")");
  }
}

function addDetail(detail, name, value) {
  detail.append(el("dt", null, name));
  const cell = el("dd", null, value);
  cell.title = value;
  detail.append(cell);
}

function setPane(name) {
  if (state.pane !== name && state.pane !== "source") {
    state.previousPane = state.pane;
  }
  state.pane = name;
  if (!isDiff() && !state.userSorted && name !== "source") {
    state.sortKey = name === "functions" ? "self" : "weight";
    state.sortDir = -1;
  }
  for (const button of document.querySelectorAll(".tabs button")) {
    button.setAttribute("aria-selected", button.dataset.pane === name ? "true" : "false");
  }
  renderPane();
  if (state.tree) renderInspector();
}

function onKey(event) {
  const typing = event.target && (event.target.id === "search" || event.target.tagName === "INPUT");
  if (event.key === "/" && !typing) {
    event.preventDefault();
    $("search").focus();
    return;
  }
  if (event.key === "Escape") {
    if (state.query) {
      state.query = "";
      $("search").value = "";
      if (state.pane === "flamechart") renderFlameChart(true);
      else renderPane();
    } else if ((state.pane === "flame" || state.pane === "tree") && state.zoomNode != null) {
      state.zoomNode = null;
      updateFlameView();
    } else if (state.pane === "source") {
      setPane(state.previousPane || "tree");
    } else if (
      state.selection ||
      (state.view &&
        state.session &&
        state.session.timeline &&
        (state.view.start !== state.session.timeline.start || state.view.end !== state.session.timeline.end))
    ) {
      clearTimeFilter();
    }
    return;
  }
  if (typing) return;
  if (event.key === "i" && !event.metaKey && !event.ctrlKey) {
    event.preventDefault();
    $("invert").click();
    return;
  }
  if (event.key === "Enter" && state.selectedFrame != null) {
    const frame = frameOf(state.selectedFrame);
    if (frame.file) {
      event.preventDefault();
      openSourceForFrame(state.selectedFrame, state.selectedNode);
      return;
    }
  }
  if (state.pane !== "tree" && state.pane !== "flame" && state.pane !== "flamechart") return;
  const flat = state.flat;
  const index = flat.findIndex((node) => node.id === state.selectedNode);
  if (event.key === "ArrowDown" || event.key === "ArrowUp") {
    event.preventDefault();
    const next = event.key === "ArrowDown"
      ? Math.min(flat.length - 1, index + 1)
      : Math.max(0, index < 0 ? 0 : index - 1);
    if (flat[next]) {
      selectNode(flat[next]);
      const row = document.querySelector('.row[data-node="' + flat[next].id + '"]');
      if (row) row.scrollIntoView({ block: "nearest" });
      else if (state.pane === "flame" || state.pane === "flamechart") {
        const host = document.querySelector(".flame-tree");
        if (host) renderTree(host);
      } else {
        renderTree();
      }
    }
  } else if (event.key === "ArrowRight" && index >= 0) {
    event.preventDefault();
    const node = flat[index];
    if ((state.byParent.get(node.id) || []).length && !state.expanded.has(node.id)) {
      setNodeExpanded(node.id, true);
      if (state.pane === "flame" || state.pane === "flamechart") {
        const host = document.querySelector(".flame-tree");
        if (host) renderTree(host);
      } else {
        renderTree();
      }
    }
  } else if (event.key === "ArrowLeft" && index >= 0) {
    event.preventDefault();
    const node = flat[index];
    if (state.expanded.has(node.id)) {
      setNodeExpanded(node.id, false);
      if (state.pane === "flame" || state.pane === "flamechart") {
        const host = document.querySelector(".flame-tree");
        if (host) renderTree(host);
      } else {
        renderTree();
      }
    } else if (node.parent != null) {
      const parent = state.byId.get(node.parent);
      if (parent) selectNode(parent);
    }
  }
}

function bindSplitter(splitter, axis) {
  if (!splitter) return;
  splitter.addEventListener("pointerdown", (event) => {
    if (event.button !== 0) return;
    event.preventDefault();
    const overview = $("overview");
    const inspector = document.querySelector(".inspector");
    const start = axis === "y" ? event.clientY : event.clientX;
    const startSize = axis === "y"
      ? overview.getBoundingClientRect().height
      : inspector.getBoundingClientRect().width;
    const move = (ev) => {
      const delta = (axis === "y" ? ev.clientY : ev.clientX) - start;
      if (axis === "y") {
        const next = Math.max(32, Math.min(window.innerHeight * 0.55, startSize + delta));
        overview.style.flex = "0 0 " + next + "px";
        overview.style.height = next + "px";
        overview.style.maxHeight = next + "px";
      } else {
        const next = Math.max(215, Math.min(window.innerWidth * 0.5, startSize - delta));
        inspector.style.width = next + "px";
      }
      if (state.pane === "flame") drawFlame();
      if (state.pane === "flamechart") drawFlameChart();
      if (state.session && state.session.timeline) drawTimeline();
    };
    const stop = () => {
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerup", stop);
    };
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", stop);
  });
}

async function main() {
  initTheme();
  document.addEventListener("keydown", onKey);
  for (const button of document.querySelectorAll(".tabs button")) {
    button.addEventListener("click", () => setPane(button.dataset.pane));
  }
  $("search").addEventListener("input", () => {
    state.query = $("search").value.trim();
    if (state.pane === "flamechart") renderFlameChart(true);
    else renderPane();
  });
  $("invert").addEventListener("click", () => {
    state.invert = !state.invert;
    $("invert").setAttribute("aria-pressed", state.invert ? "true" : "false");
    state.expanded.clear();
    state.collapsedPaths.clear();
    state.manualExpandedPaths.clear();
    state.zoomNode = null;
    refreshTree();
  });
  $("hide-system").addEventListener("click", () => {
    if ($("hide-system").disabled) return;
    state.hideSystem = !state.hideSystem;
    $("hide-system").setAttribute("aria-pressed", state.hideSystem ? "true" : "false");
    state.expanded.clear();
    state.collapsedPaths.clear();
    state.manualExpandedPaths.clear();
    state.zoomNode = null;
    refreshTree();
  });
  window.addEventListener("resize", () => {
    if (state.pane === "flame") drawFlame();
    if (state.pane === "flamechart") drawFlameChart();
    if (state.session && state.session.timeline) drawTimeline();
  });
  bindSplitter($("split-overview"), "y");
  bindSplitter($("split-inspector"), "x");
  let session;
  try {
    const response = await fetch("session");
    session = await response.json();
    if (!response.ok) {
      showError(session.error || "Could not read this profile");
      return;
    }
  } catch (err) {
    showError(String(err && err.message ? err.message : err));
    return;
  }
  state.session = session;
  const fcTab = $("tab-flamechart");
  if (fcTab) {
    fcTab.hidden = !(session.timeline && !isDiff());
  }
  if (isDiff()) {
    state.sortKey = "delta";
    state.sortDir = -1;
    state.pane = "flame";
    state.previousPane = "flame";
    for (const button of document.querySelectorAll(".tabs button")) {
      button.setAttribute("aria-selected", button.dataset.pane === "flame" ? "true" : "false");
    }
    const heavyBy = document.querySelector(".heavy-by");
    if (heavyBy) heavyBy.textContent = "by |Δ Weight|";
  } else if (session.format === "chrome-trace" && session.timeline) {
    state.pane = "flamechart";
    state.previousPane = "flamechart";
    for (const button of document.querySelectorAll(".tabs button")) {
      button.setAttribute("aria-selected", button.dataset.pane === "flamechart" ? "true" : "false");
    }
  }
  const userRuntimes = new Set();
  for (const frame of session.frames || []) {
    const rt = frame.runtime || "native";
    if (rt !== "kernel") userRuntimes.add(rt);
  }
  state.multiRuntime = userRuntimes.size > 1;
  if (session.timeline) {
    state.view = { start: session.timeline.start, end: session.timeline.end };
  }
  renderMeta();
  renderOverview();
  if (session.timeline) await refreshTimeline();
  await refreshTree();
}

main();
