/* Nimbus report viewer (report.html). Hand-written, no framework, no build step, no network.
 * It reads only the embedded `nimbus-data` JSON block. Every dynamic string reaches the page through textContent /
 * createElement (Markdown included); nothing is ever parsed as markup and nothing is ever run. */
"use strict";
(function () {
  var NEVER_APPLIED = "Nothing was applied, planned or verified against AWS.";
  var SHOWN = "Shown, never run by Nimbus";
  var TABS = [
    ["findings", "Findings"], ["patch", "Patch"], ["guides", "Guides"], ["pr", "PR"],
    ["next", "Next"], ["verify", "Verify"], ["catalog", "Catalog"]
  ];
  /* The shared colour contract (docs/architecture.md); the TUI uses the same mapping. */
  var STATUS = { PROPOSED: "green", NO_CHANGE: "grey", REFUSED: "red" };
  var IMPACT = { ADDITIVE: "green", IN_PLACE: "blue", MIGRATION: "violet" };
  var DISRUPTION = {
    NONE: { label: "NONE", tone: "green", rank: 1 },
    MAINTENANCE_WINDOW: { label: "MAINTENANCE", tone: "amber", rank: 2 },
    CLIENT_IMPACT: { label: "CLIENT", tone: "orange", rank: 3 }
  };
  var SEVERITIES = ["critical", "high", "medium", "low", "informational"];
  var SEVERITY_TONE = { critical: "red", high: "red", medium: "orange", low: "blue", informational: "grey" };
  var TIER_ORDER = ["nimbus.patch", "tiers/safe.patch", "tiers/maintenance.patch", "tiers/all.patch"];
  var NONE_VALUE = "-";

  var S = {
    report: {}, files: {}, hints: {}, rules: [], titles: {}, reportPath: "report.json",
    rows: [], sections: {}, tab: "findings",
    filters: { status: "", impact: "", disruption: "", severity: "", check: "" }, query: "",
    sort: { key: "order", dir: 1 }, patchName: null, guide: null,
    planPath: "plan.json", rescanPath: "rescan.ocsf.json", shortcuts: true
  };
  var ui = {};

  /* ---------- DOM helpers ---------- */
  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) { node.className = cls; }
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    return node;
  }
  function attrs(node, map) {
    Object.keys(map).forEach(function (key) {
      var value = map[key];
      if (/^on/i.test(key) || key === "style" || value === false || value === null || value === undefined) { return; }
      node.setAttribute(key, value === true ? "" : String(value));
    });
    return node;
  }
  function add(parent) {
    for (var i = 1; i < arguments.length; i++) {
      var child = arguments[i];
      if (child !== null && child !== undefined && child !== false) { parent.appendChild(child); }
    }
    return parent;
  }
  function clear(node) { while (node.firstChild) { node.removeChild(node.firstChild); } return node; }
  function badge(text, tone) { return el("span", "badge " + (tone || "grey"), text); }
  function button(text, cls, handler, extra) {
    var b = attrs(el("button", cls === null ? null : "btn " + (cls || ""), text), Object.assign({ type: "button" }, extra || {}));
    if (handler) { b.addEventListener("click", handler); }
    return b;
  }
  function str(value) { return typeof value === "string" ? value : ""; }
  function list(value) { return Array.isArray(value) ? value : []; }
  function isTyping(target) {
    return target && (target.tagName === "INPUT" || target.tagName === "SELECT" || target.tagName === "TEXTAREA");
  }
  function splitLines(text) {
    var lines = text.split("\n");
    if (lines.length && lines[lines.length - 1] === "") { lines.pop(); }
    return lines;
  }
  function store(key, value) {
    try {
      if (value === undefined) { return localStorage.getItem(key); }
      localStorage.setItem(key, value);
    } catch (e) { /* storage is unavailable for some file:// pages */ }
    return null;
  }
  function shellQuote(text) {
    return /^[A-Za-z0-9_\/.:=@%+,-]+$/.test(text) ? text : "'" + text.replace(/'/g, "'\\''") + "'";
  }

  var toastTimer = null;
  function toast(message) {
    var node = document.getElementById("toast");
    node.textContent = message;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { node.textContent = ""; }, 3200);
  }

  /* Clipboard API first. Where it is unavailable or refused (often on file://), the exact text goes into an
   * off-screen, focused and selected textarea: execCommand("copy") copies it, or the user presses Ctrl+C. */
  function copyText(text, what) {
    var copiedMessage = "Copied " + what + ". Nothing was run.";
    function fallback() {
      var opener = document.activeElement;
      var area = attrs(el("textarea", "copy-buffer"), { readonly: true, "aria-label": "Text of " + what + " to copy" });
      area.value = text;
      document.body.appendChild(area);
      function done() {
        if (area.parentNode) { area.parentNode.removeChild(area); }
        if (opener && document.contains(opener)) { opener.focus(); }
      }
      area.focus();
      area.select();
      var copied = false;
      try { copied = document.execCommand("copy"); } catch (e) { copied = false; }
      if (copied) { done(); toast(copiedMessage); return; }
      area.addEventListener("copy", function () { toast(copiedMessage); setTimeout(done, 0); });
      area.addEventListener("keydown", function (event) { if (event.key === "Escape") { event.stopPropagation(); done(); } });
      area.addEventListener("blur", function () { setTimeout(done, 0); });
      toast("The clipboard is unavailable here: the text is selected, press Ctrl+C (\u2318C) to copy it.");
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () { toast(copiedMessage); }, fallback);
    } else { fallback(); }
  }
  function copyButton(text, what) {
    return button("Copy", "small", function () { copyText(text, what); }, { "aria-label": "Copy " + what });
  }
  function download(name, text) {
    var url = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
    var link = attrs(el("a"), { href: url, download: name });
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  /* ---------- Theme and shortcut preferences ---------- */
  var THEMES = ["auto", "light", "dark"];
  var THEME_LABEL = { auto: "\u25D0 Auto", light: "\u2600 Light", dark: "\u263E Dark" };
  var darkQuery = window.matchMedia("(prefers-color-scheme: dark)");
  function storedTheme() { var v = store("nimbus-theme"); return THEMES.indexOf(v) >= 0 ? v : "auto"; }
  function applyTheme(theme) {
    var resolved = theme === "auto" ? (darkQuery.matches ? "dark" : "light") : theme;
    document.documentElement.setAttribute("data-theme", resolved);
    var b = document.getElementById("theme-toggle");
    b.textContent = THEME_LABEL[theme];
    b.setAttribute("aria-label", "Theme: " + theme + ". Activate to change.");
  }
  function cycleTheme() {
    var next = THEMES[(THEMES.indexOf(storedTheme()) + 1) % THEMES.length];
    store("nimbus-theme", next);
    applyTheme(next);
  }

  /* ---------- Patch parsing ---------- */
  var HUNK = /^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@/;
  /* Split a unified diff into per-file sections (hunk-count aware): [{path, lines, add, del}] */
  function patchSections(patch) {
    var lines = splitLines(patch), out = [], n = 0;
    while (n + 1 < lines.length) {
      if (!(lines[n].indexOf("--- ") === 0 && lines[n + 1].indexOf("+++ b/") === 0)) { n++; continue; }
      var section = { path: lines[n + 1].slice(6), lines: [], add: 0, del: 0 };
      var start = n;
      n += 2;
      var match;
      while (n < lines.length && (match = HUNK.exec(lines[n]))) {
        var oldCount = match[1] === undefined ? 1 : parseInt(match[1], 10);
        var newCount = match[2] === undefined ? 1 : parseInt(match[2], 10);
        n++;
        while (n < lines.length && (oldCount > 0 || newCount > 0 || lines[n].charAt(0) === "\\")) {
          var marker = lines[n].charAt(0);
          if (marker === " " || marker === "") { oldCount--; newCount--; }
          else if (marker === "-") { oldCount--; section.del++; }
          else if (marker === "+") { newCount--; section.add++; }
          n++;
        }
      }
      section.lines = lines.slice(start, n);
      out.push(section);
    }
    return out;
  }
  function diffLines(lines) {
    var pre = el("pre", "diff mono");
    lines.forEach(function (line) {
      var cls = "ctx", text = line;
      if (line.indexOf("+++ ") === 0 || line.indexOf("--- ") === 0 || line.charAt(0) === "\\") { cls = "meta"; }
      else if (line.indexOf("@@") === 0) { cls = "hunk"; }
      else if (line.charAt(0) === "+") { cls = "add"; text = line.slice(1); }
      else if (line.charAt(0) === "-") { cls = "del"; text = line.slice(1); }
      else if (line.charAt(0) === " ") { text = line.slice(1); }
      pre.appendChild(el("span", "ln " + cls, text === "" ? "\u200B" : text));
    });
    return pre;
  }
  function fileBlock(section, open, id) {
    var details = attrs(el("details", "file-block"), { id: id || null });
    if (open) { details.open = true; }
    var summary = el("summary");
    add(summary, el("span", "name", section.path), el("span", "stat-add", "+" + section.add),
      el("span", "stat-del", "\u2212" + section.del));
    return add(details, summary, diffLines(section.lines));
  }
  function resultDiff(result) {
    var remediation = result.remediation;
    if (!remediation || remediation.impact === "MIGRATION") { return []; }
    var paths = list(result.artifacts).filter(function (a) { return /\.tf$/.test(a); });
    var updates = list(remediation.expected_plan).some(function (p) { return list(p.actions).indexOf("update") >= 0; });
    if (result.target && updates) { paths.unshift(str(result.target.source_file)); }
    var seen = {}, found = [];
    paths.forEach(function (p) {
      if (!seen[p] && S.sections[p]) { seen[p] = true; found.push(S.sections[p]); }
    });
    return found;
  }

  /* ---------- Safe Markdown: headings, paragraphs, lists, tables, fenced and inline code, bold ---------- */
  var INLINE = /`([^`]+)`|\*\*([^*]+)\*\*|\\([\\`*_{}\[\]()#+\-.!|<>@~])/;
  function inline(parent, text) {
    var pattern = new RegExp(INLINE.source, "g"), last = 0, match;  /* per call: the bold branch recurses */
    while ((match = pattern.exec(text)) !== null) {
      if (match.index > last) { parent.appendChild(document.createTextNode(text.slice(last, match.index))); }
      if (match[1] !== undefined) { parent.appendChild(el("code", null, match[1])); }
      else if (match[2] !== undefined) { inline(parent.appendChild(el("strong")), match[2]); }
      else { parent.appendChild(document.createTextNode(match[3])); }
      last = pattern.lastIndex;
    }
    if (last < text.length) { parent.appendChild(document.createTextNode(text.slice(last))); }
    return parent;
  }
  function cells(line) {
    var parts = line.trim().replace(/^\|/, "").replace(/(^|[^\\])\|$/, "$1").split(/(?<!\\)\|/);
    return parts.map(function (cell) { return cell.trim(); });
  }
  function codeBlock(text, lang, caption) {
    var wrap = el("div", "code");
    var pre = el("pre", "mono");
    pre.appendChild(el("code", null, text));
    add(wrap, add(el("div", "code-head"), caption && /^(sh|bash|shell|console)?$/.test(lang) ? el("span", "caption", caption) : null,
      copyButton(text, "the " + (lang || "code") + " block")), pre);
    return wrap;
  }
  var LIST_ITEM = /^\s*([-*+]|\d+[.)])\s+(.*)$/;
  var FENCE = /^\s*```\s*([A-Za-z0-9_+-]*)\s*$/;
  var HEADING = /^(#{1,6})\s+(.*?)\s*#*\s*$/;
  function isTableStart(lines, i) {
    return /^\s*\|/.test(lines[i]) && i + 1 < lines.length && /^\s*\|?\s*:?-{3,}/.test(lines[i + 1]);
  }
  function markdown(text, caption) {
    var lines = splitLines(text), out = el("div", "md"), i = 0;
    while (i < lines.length) {
      var line = lines[i], match;
      if (/^\s*$/.test(line)) { i++; continue; }
      if ((match = FENCE.exec(line))) {
        var code = [];
        for (i++; i < lines.length && !/^\s*```\s*$/.test(lines[i]); i++) { code.push(lines[i]); }
        i++;
        out.appendChild(codeBlock(code.join("\n"), match[1], caption));
      } else if ((match = HEADING.exec(line))) {
        out.appendChild(inline(el("h" + Math.min(6, match[1].length + 1)), match[2]));
        i++;
      } else if (isTableStart(lines, i)) {
        var table = el("table"), head = el("tr"), body = el("tbody");
        cells(line).forEach(function (c) { head.appendChild(inline(attrs(el("th"), { scope: "col" }), c)); });
        for (i += 2; i < lines.length && /^\s*\|/.test(lines[i]); i++) {
          var tr = el("tr");
          cells(lines[i]).forEach(function (c) { tr.appendChild(inline(el("td"), c)); });
          body.appendChild(tr);
        }
        out.appendChild(add(el("div", "table-wrap"), add(table, add(el("thead"), head), body)));
      } else if ((match = LIST_ITEM.exec(line))) {
        var ordered = /\d/.test(match[1]), listNode = el(ordered ? "ol" : "ul"), item = null;
        while (i < lines.length && !/^\s*$/.test(lines[i]) && !FENCE.test(lines[i])) {
          var entry = LIST_ITEM.exec(lines[i]);
          if (entry) {
            var body2 = entry[2].replace(/^\[ \]\s+/, "\u2610 ").replace(/^\[[xX]\]\s+/, "\u2611 ");
            item = inline(el("li"), body2);
            listNode.appendChild(item);
          } else if (item) {
            inline(item, " " + lines[i].trim());
          }
          i++;
        }
        out.appendChild(listNode);
      } else {
        var para = [line.trim()];  /* the first line always advances, so the loop cannot stall */
        i++;
        while (i < lines.length && !/^\s*$/.test(lines[i]) && !FENCE.test(lines[i]) && !HEADING.test(lines[i]) &&
               !LIST_ITEM.test(lines[i]) && !isTableStart(lines, i)) {
          para.push(lines[i].trim());
          i++;
        }
        out.appendChild(inline(el("p"), para.join(" ")));
      }
    }
    return out;
  }

  /* ---------- Rows and filters ---------- */
  function buildRows(report) {
    return list(report.results).map(function (result, index) {
      var finding = result && typeof result.finding === "object" && result.finding ? result.finding : {};
      var target = result.target || {}, rem = result.remediation || null;
      var severity = str(finding.severity).toLowerCase();
      var title = S.titles[str(result.rule_id)] || "";
      return {
        index: index, result: result, finding: finding, rem: rem,
        status: str(result.status), impact: rem ? str(rem.impact) : NONE_VALUE,
        disruption: rem && rem.disruption ? str(rem.disruption) : NONE_VALUE,
        severity: severity || NONE_VALUE, check: str(finding.check_id),
        hay: [finding.check_id, finding.resource_name, finding.resource_uid, result.rule_id, title,
              target.terraform_address, result.reason_code].map(str).join("\n").toLowerCase()
      };
    });
  }
  function counts(rows) {
    var c = { none: 0, maint: 0, client: 0, guide: 0, refused: 0, nochange: 0 };
    rows.forEach(function (row) {
      if (row.status === "REFUSED") { c.refused++; }
      else if (row.status === "NO_CHANGE") { c.nochange++; }
      else if (row.status === "PROPOSED" && row.rem) {
        if (row.impact === "MIGRATION") { c.guide++; }
        else if (row.disruption === "NONE") { c.none++; }
        else if (row.disruption === "MAINTENANCE_WINDOW") { c.maint++; }
        else if (row.disruption === "CLIENT_IMPACT") { c.client++; }
      }
    });
    return c;
  }
  var FILTERS = [
    { key: "status", label: "Status", order: ["PROPOSED", "NO_CHANGE", "REFUSED"] },
    { key: "impact", label: "Impact", order: ["ADDITIVE", "IN_PLACE", "MIGRATION", NONE_VALUE] },
    { key: "disruption", label: "Disruption", order: ["NONE", "MAINTENANCE_WINDOW", "CLIENT_IMPACT", NONE_VALUE] },
    { key: "severity", label: "Severity", order: SEVERITIES.concat([NONE_VALUE]) },
    { key: "check", label: "Check", order: null }
  ];
  function optionLabel(key, value) {
    if (value === NONE_VALUE) { return key === "severity" ? "no severity" : "no remediation"; }
    if (key === "disruption" && DISRUPTION[value]) { return DISRUPTION[value].label; }
    return value;
  }
  function matches(row, skip) {
    for (var i = 0; i < FILTERS.length; i++) {
      var key = FILTERS[i].key, want = S.filters[key];
      if (key !== skip && want && row[key] !== want) { return false; }
    }
    var q = S.query.trim().toLowerCase();
    return q === "" || row.hay.indexOf(q) >= 0;
  }
  function filterValues(filter) {
    var seen = {};
    S.rows.forEach(function (row) { seen[row[filter.key]] = true; });
    var values = Object.keys(seen).filter(function (v) { return v !== ""; });
    if (filter.order) {
      return filter.order.filter(function (v) { return seen[v]; })
        .concat(values.filter(function (v) { return filter.order.indexOf(v) < 0; }).sort());
    }
    return values.sort();
  }
  function visibleRows() {
    var rows = S.rows.filter(function (row) { return matches(row, null); });
    var key = S.sort.key, dir = S.sort.dir;
    if (key === "order") { return rows; }
    function value(row) {
      if (key === "severity") { var s = SEVERITIES.indexOf(row.severity); return s < 0 ? 99 : s; }
      if (key === "disruption") { return row.impact === "MIGRATION" ? 4 : (DISRUPTION[row.disruption] || { rank: 0 }).rank; }
      return row[key];
    }
    return rows.slice().sort(function (a, b) {
      var x = value(a), y = value(b);
      return (x < y ? -1 : x > y ? 1 : 0) * dir || a.index - b.index;
    });
  }
  function filtersActive() {
    return S.query !== "" || Object.keys(S.filters).some(function (k) { return S.filters[k] !== ""; });
  }

  /* ---------- Header: banner, cards, rollout ---------- */
  function banner(report) {
    var status = str(report.status);
    var box = attrs(el("section", "banner " + status), { "aria-label": "Result" });
    var h = el("h2", null, status || "Report");
    add(h, badge(str(report.reason_code), STATUS[status] || "grey"));
    add(box, h, el("p", null, str(report.message)), el("p", "never", NEVER_APPLIED));
    if (report.validation) {
      add(box, el("p", "note", "Validation: " + str(report.validation.syntax) + " \u2014 " + str(report.validation.details)));
    }
    var caveats = list(report.caveats);
    if (caveats.length) {
      var ul = el("ul", "caveats");
      caveats.forEach(function (c) { add(ul, el("li", null, str(c))); });
      add(box, ul);
    }
    return box;
  }
  function cards(summary) {
    var wrap = el("ul", "cards");
    [["findings_total", "Findings", ""], ["eligible", "Eligible", ""], ["proposed", "Drop-in", "green"],
     ["migration", "Guides", "violet"], ["no_change", "No change", "grey"], ["refused", "Refused", "red"],
     ["skipped_unsupported", "Unsupported", "orange"]].forEach(function (c) {
      var n = typeof summary[c[0]] === "number" ? summary[c[0]] : 0;
      add(wrap, add(el("li", "card " + c[2]), el("div", "n", n), el("div", "l", c[1])));
    });
    return wrap;
  }
  function rollout() {
    var c = counts(S.rows);
    var segs = [["green", "NONE", c.none], ["amber", "MAINTENANCE", c.maint], ["orange", "CLIENT", c.client],
      ["violet", "guides", c.guide], ["red", "refused", c.refused], ["grey", "no change", c.nochange]];
    var box = attrs(el("section", "rollout"), { "aria-labelledby": "rollout-title" });
    add(box, attrs(el("h2", null, "Rollout by disruption"), { id: "rollout-title" }));
    var bar = attrs(el("div", "bar"), { role: "img", "aria-label": segs.map(function (s) { return s[2] + " " + s[1]; }).join(", ") });
    var legend = el("ul", "legend");
    segs.forEach(function (s) {
      if (s[2] > 0) {
        var part = attrs(el("span", "fill-" + s[0]), { title: s[1] + ": " + s[2] });
        part.style.flexGrow = String(s[2]);
        part.style.flexBasis = "0";
        bar.appendChild(part);
      }
      add(legend, add(el("li"), el("span", "swatch fill-" + s[0]), document.createTextNode(s[1] + " " + s[2])));
    });
    add(box, bar, legend, el("p", "tiers", "Cumulative drop-in fixes: safe " + c.none + " \u00B7 maintenance " +
      (c.none + c.maint) + " \u00B7 all " + (c.none + c.maint + c.client) + "."));
    return box;
  }
  function riskBadge(row) {
    if (row.impact === "MIGRATION") { return badge("GUIDE", "violet"); }
    var d = DISRUPTION[row.disruption];
    return d ? badge(d.label, d.tone) : el("span", "note", "-");
  }

  /* ---------- Main render and tabs ---------- */
  function render() {
    var main = clear(document.getElementById("main"));
    add(main, banner(S.report), cards(S.report.summary || {}), rollout());
    var tablist = attrs(el("div", "tablist"), { role: "tablist", "aria-label": "Report views" });
    TABS.forEach(function (tab, i) {
      var b = attrs(el("button", null, tab[1]), {
        type: "button", role: "tab", id: "tab-" + tab[0], "aria-controls": "panel",
        "aria-selected": S.tab === tab[0] ? "true" : "false", tabindex: S.tab === tab[0] ? "0" : "-1"
      });
      add(b, attrs(el("kbd", null, String(i + 1)), { "aria-hidden": "true" }));
      b.addEventListener("click", function () { selectTab(tab[0], false); });
      b.addEventListener("keydown", function (event) {
        var idx = TABS.findIndex(function (t) { return t[0] === S.tab; }), next = -1;
        if (event.key === "ArrowRight") { next = (idx + 1) % TABS.length; }
        else if (event.key === "ArrowLeft") { next = (idx + TABS.length - 1) % TABS.length; }
        else if (event.key === "Home") { next = 0; }
        else if (event.key === "End") { next = TABS.length - 1; }
        if (next >= 0) { event.preventDefault(); selectTab(TABS[next][0], true); }
      });
      tablist.appendChild(b);
    });
    ui.panel = attrs(el("div", "panel"), { id: "panel", role: "tabpanel", "aria-labelledby": "tab-" + S.tab, tabindex: "0" });
    add(main, tablist, ui.panel);
    renderPanel();
  }
  function selectTab(id, focus) {
    S.tab = id;
    TABS.forEach(function (t) {
      var b = document.getElementById("tab-" + t[0]);
      b.setAttribute("aria-selected", t[0] === id ? "true" : "false");
      b.tabIndex = t[0] === id ? 0 : -1;
      if (focus && t[0] === id) { b.focus(); }
    });
    ui.panel.setAttribute("aria-labelledby", "tab-" + id);
    renderPanel();
  }
  function renderPanel() {
    var panel = clear(ui.panel);
    ui.search = null; ui.tbody = null;
    ({ findings: panelFindings, patch: panelPatch, guides: panelGuides, pr: panelPr, next: panelNext,
       verify: panelVerify, catalog: panelCatalog })[S.tab](panel);
  }

  /* ---------- Findings ---------- */
  function panelFindings(panel) {
    var bar = el("div", "toolbar");
    var search = attrs(el("input"), { type: "search", placeholder: "Resource, check, title, address\u2026", autocomplete: "off" });
    search.value = S.query;
    search.addEventListener("input", function () { S.query = search.value; refreshFindings(); });
    ui.search = search;
    add(bar, add(el("label", null, "Search"), search));
    ui.selects = {};
    FILTERS.forEach(function (filter) {
      var sel = el("select");
      sel.addEventListener("change", function () { S.filters[filter.key] = sel.value; refreshFindings(); });
      ui.selects[filter.key] = sel;
      add(bar, add(el("label", null, filter.label), sel));
    });
    ui.clear = button("Clear filters", "small", function () {
      S.query = ""; search.value = "";
      Object.keys(S.filters).forEach(function (k) { S.filters[k] = ""; });
      refreshFindings();
      search.focus();
    });
    ui.count = attrs(el("span", "count"), { role: "status", "aria-live": "polite" });
    add(bar, ui.clear, ui.count);

    var table = el("table"), head = el("tr");
    ui.heads = {};
    [["check", "Check"], [null, "Resource"], [null, "Rule"], ["severity", "Severity"], ["status", "Status"],
     ["impact", "Impact"], ["disruption", "Disruption"]].forEach(function (col) {
      var th = attrs(el("th"), { scope: "col" });
      if (col[0]) {
        var b = button(col[1], null, function () {
          if (S.sort.key === col[0]) { S.sort.dir = -S.sort.dir; } else { S.sort = { key: col[0], dir: 1 }; }
          refreshFindings();
        });
        ui.heads[col[0]] = { th: th, button: b, label: col[1] };
        add(th, b);
      } else { th.textContent = col[1]; }
      head.appendChild(th);
    });
    ui.tbody = el("tbody");
    add(panel, bar, add(el("div", "table-wrap"), add(table, add(el("thead"), head), ui.tbody)));
    refreshFindings();
  }
  function refreshFilters() {
    FILTERS.forEach(function (filter) {
      var sel = ui.selects[filter.key];
      clear(sel);
      var base = S.rows.filter(function (row) { return matches(row, filter.key); });
      add(sel, attrs(el("option", null, "All (" + base.length + ")"), { value: "" }));
      filterValues(filter).forEach(function (value) {
        var n = base.filter(function (row) { return row[filter.key] === value; }).length;
        add(sel, attrs(el("option", null, optionLabel(filter.key, value) + " (" + n + ")"), { value: value }));
      });
      sel.value = S.filters[filter.key];
    });
  }
  function refreshFindings() {
    var rows = visibleRows();
    ui.visible = rows;
    refreshFilters();
    ui.clear.disabled = !filtersActive();
    Object.keys(ui.heads).forEach(function (key) {
      var h = ui.heads[key], on = S.sort.key === key;
      h.button.textContent = h.label + (on ? (S.sort.dir > 0 ? " \u25B2" : " \u25BC") : "");
      h.th.setAttribute("aria-sort", on ? (S.sort.dir > 0 ? "ascending" : "descending") : "none");
    });
    var body = clear(ui.tbody);
    rows.forEach(function (row, pos) {
      var f = row.finding, r = row.result;
      var open = button(row.check || "(no check id)", null, function () { openDetail(row.index, open); },
        { "class": "row-open", "data-index": row.index, "aria-haspopup": "dialog" });
      open.addEventListener("keydown", function (event) {
        var to = event.key === "ArrowDown" ? pos + 1 : event.key === "ArrowUp" ? pos - 1 :
          event.key === "Home" ? 0 : event.key === "End" ? rows.length - 1 : null;
        if (to === null) { return; }
        event.preventDefault();
        focusRow(Math.max(0, Math.min(rows.length - 1, to)));
      });
      add(body, add(el("tr"), add(el("td"), open), el("td", "mono", str(f.resource_name)),
        el("td", "mono", str(r.rule_id) || "-"),
        add(el("td"), row.severity === NONE_VALUE ? el("span", "note", "-") : badge(row.severity, SEVERITY_TONE[row.severity] || "grey")),
        add(el("td"), badge(row.status || "-", STATUS[row.status] || "grey")),
        add(el("td"), row.rem ? badge(row.impact, IMPACT[row.impact] || "grey") : el("span", "note", "-")),
        add(el("td"), riskBadge(row))));
    });
    if (!rows.length) {
      add(body, add(el("tr"), attrs(el("td", "note", "No findings match the current filters."), { colspan: "7" })));
    }
    ui.count.textContent = rows.length + " of " + S.rows.length + " findings";
  }
  function focusRow(pos) {
    if (!ui.tbody || !ui.visible || !ui.visible.length) { return; }
    var b = ui.tbody.querySelector('button[data-index="' + ui.visible[pos].index + '"]');
    if (b) { b.focus(); b.scrollIntoView({ block: "nearest" }); }
  }
  function moveFocus(step) {
    if (S.tab !== "findings" || !ui.visible || !ui.visible.length) { return; }
    var current = document.activeElement && document.activeElement.getAttribute("data-index");
    var pos = ui.visible.findIndex(function (r) { return String(r.index) === current; });
    focusRow(pos < 0 ? (step > 0 ? 0 : ui.visible.length - 1) : Math.max(0, Math.min(ui.visible.length - 1, pos + step)));
  }

  /* ---------- Finding detail (modal dialog with focus trap and focus return) ---------- */
  function dl(pairs) {
    var node = el("dl");
    pairs.forEach(function (p) {
      if (p[1] === null || p[1] === undefined || p[1] === "") { return; }
      add(node, el("dt", null, p[0]), el("dd", null, String(p[1])));
    });
    return node;
  }
  function detailBody(row, holder, headingTag) {
    var r = row.result, f = row.finding, t = r.target || {}, rem = row.rem;
    var badges = el("div", "badges");
    add(badges, badge(row.status || "-", STATUS[row.status] || "grey"));
    if (rem) {
      add(badges, badge(row.impact, IMPACT[row.impact] || "grey"));
      if (DISRUPTION[row.disruption]) { add(badges, badge(DISRUPTION[row.disruption].label, DISRUPTION[row.disruption].tone)); }
    }
    if (row.severity !== NONE_VALUE) { add(badges, badge(row.severity, SEVERITY_TONE[row.severity] || "grey")); }
    add(holder, el("p", "mono", str(f.resource_name)), badges, el(headingTag, null, "Message"), el("p", null, str(r.message)));
    var hint = S.hints[str(r.reason_code)];
    if (typeof hint === "string" && r.status !== "PROPOSED") { add(holder, el(headingTag, null, "What to do"), el("p", "todo", hint)); }
    add(holder, el(headingTag, null, "Target"), dl([
      ["Rule", str(r.rule_id) + (S.titles[str(r.rule_id)] ? " \u2014 " + S.titles[str(r.rule_id)] : "")],
      ["Reason", str(r.reason_code)], ["Address", str(t.terraform_address)], ["Source file", str(t.source_file)],
      ["Module path", str(t.module_path)], ["Matched by", str(t.match_basis)], ["Resource UID", str(f.resource_uid)],
      ["Region", str(f.region)], ["Finding UID", str(f.finding_uid)]
    ]));
    if (rem) {
      add(holder, el(headingTag, null, "Impact"), dl([
        ["Impact", row.impact], ["Disruption", DISRUPTION[row.disruption] ? DISRUPTION[row.disruption].label : ""],
        ["Redeploy required", String(!!rem.redeploy_required)], ["Remote overwrite", String(!!rem.remote_overwrite)]
      ]));
      var notes = list(rem.notes);
      if (notes.length) {
        var ul = el("ul");
        notes.forEach(function (n) { add(ul, el("li", null, str(n))); });
        add(holder, el(headingTag, null, "Notes"), ul);
      }
      var plan = list(rem.expected_plan);
      if (plan.length) {
        var pl = el("ul");
        plan.forEach(function (p) { add(pl, el("li", "mono", str(p && p.address) + ": " + list(p && p.actions).map(str).join(", "))); });
        add(holder, el(headingTag, null, "Expected plan"), pl);
      }
    }
    var diffs = resultDiff(r);
    if (diffs.length) {
      add(holder, el(headingTag, null, "Diff"));
      diffs.forEach(function (s) { add(holder, fileBlock(s, true)); });
    }
    return holder;
  }
  var detailOpener = null, detailIndex = -1;
  function openDetail(index, opener) {
    var row = S.rows[index], dialog = document.getElementById("detail");
    if (!row) { return; }
    if (!dialog.open) { detailOpener = opener || document.activeElement; }
    detailIndex = index;
    clear(dialog);
    var head = el("div", "dialog-head");
    var pos = ui.visible ? ui.visible.findIndex(function (r) { return r.index === index; }) : -1;
    var prev = button("\u2190 Previous", "small", function () { openDetail(ui.visible[pos - 1].index); });
    var next = button("Next \u2192", "small", function () { openDetail(ui.visible[pos + 1].index); });
    prev.disabled = pos <= 0;
    next.disabled = pos < 0 || pos >= ui.visible.length - 1;
    var close = button("Close", "small primary", function () { dialog.close(); }, { "aria-label": "Close details (Esc)" });
    add(head, attrs(el("h2", null, row.check || "Finding"), { id: "detail-title" }), prev, next, close);
    add(dialog, head);
    detailBody(row, dialog, "h3");
    var guides = list(row.result.artifacts).filter(function (a) { return /^migrations\/[^/]+\.md$/.test(a) && typeof S.files[a] === "string"; });
    guides.forEach(function (name) {
      add(dialog, el("h3", null, "Migration guide"), button("Open " + name + " in Guides", "small", function () {
        S.guide = name;
        dialog.close();
        selectTab("guides", true);
      }));
    });
    if (!dialog.open) { dialog.showModal(); }
    close.focus();
    dialog.scrollTop = 0;
  }
  function focusables(root) {
    return Array.prototype.filter.call(
      root.querySelectorAll('button, [href], input, select, textarea, summary, [tabindex]:not([tabindex="-1"])'),
      function (node) { return !node.disabled && node.getClientRects().length > 0; });
  }
  function trapFocus(dialog) {
    dialog.addEventListener("keydown", function (event) {
      if (event.key !== "Tab") { return; }
      var items = focusables(dialog);
      if (!items.length) { event.preventDefault(); return; }
      var first = items[0], last = items[items.length - 1];
      if (event.shiftKey && (document.activeElement === first || !dialog.contains(document.activeElement))) {
        event.preventDefault(); last.focus();
      } else if (!event.shiftKey && (document.activeElement === last || !dialog.contains(document.activeElement))) {
        event.preventDefault(); first.focus();
      }
    });
  }
  function returnFocus() {
    var target = detailOpener;
    if (!target || !document.contains(target) || target.getAttribute("data-index") !== String(detailIndex)) {
      target = ui.tbody && ui.tbody.querySelector('button[data-index="' + detailIndex + '"]') || target;
    }
    if (target && document.contains(target)) { target.focus(); }
    detailOpener = null;
  }

  /* ---------- Patch ---------- */
  function patchNames() {
    var names = Object.keys(S.files).filter(function (n) { return n === "nimbus.patch" || /^tiers\/[A-Za-z0-9._-]+\.patch$/.test(n); });
    return names.sort(function (a, b) {
      var x = TIER_ORDER.indexOf(a), y = TIER_ORDER.indexOf(b);
      return (x < 0 ? 9 : x) - (y < 0 ? 9 : y) || (a < b ? -1 : 1);
    });
  }
  function fixCount(name) {
    var c = counts(S.rows);
    if (name === "tiers/safe.patch") { return c.none; }
    if (name === "tiers/maintenance.patch") { return c.none + c.maint; }
    if (name === "tiers/all.patch") { return c.none + c.maint + c.client; }
    if (name === "nimbus.patch") {
      return S.rows.filter(function (r) { return list(r.result.artifacts).indexOf("nimbus.patch") >= 0 && r.rem && r.impact !== "MIGRATION"; }).length;
    }
    return null;
  }
  function panelPatch(panel) {
    var names = patchNames();
    if (!names.length) { add(panel, el("p", "note", "This run produced no patch.")); return; }
    if (names.indexOf(S.patchName) < 0) { S.patchName = names[0]; }
    var holder = el("div");
    function show() {
      clear(holder);
      var text = S.files[S.patchName], sections = patchSections(text);
      add(holder, add(el("div", "actions"), copyButton(text, S.patchName),
        button("Download", "small", function () { download(S.patchName.replace(/\//g, "-"), text); }),
        el("span", "note", sections.length + " file" + (sections.length === 1 ? "" : "s") +
          " \u00B7 apply it yourself with `git apply`; Nimbus never applies it.")));
      if (!sections.length) { add(holder, el("pre", "mono", text || "(empty patch)")); return; }
      var jump = attrs(el("ul", "jump"), { "aria-label": "Files in this patch" });
      sections.forEach(function (s, i) {
        add(jump, add(el("li"), button(s.path + "  +" + s.add + " \u2212" + s.del, null, function () {
          var block = document.getElementById("file-" + i);
          block.open = true;
          block.scrollIntoView({ block: "start" });
          block.querySelector("summary").focus();
        })));
      });
      add(holder, jump);
      sections.forEach(function (s, i) { add(holder, fileBlock(s, true, "file-" + i)); });
    }
    var seg = attrs(el("div", "segmented"), { role: "group", "aria-label": "Patch (tiers: safe, maintenance, all)" });
    names.forEach(function (name) {
      var n = fixCount(name);
      var b = button(name + (n === null ? "" : " (" + n + " fixes)"), null, function () {
        S.patchName = name;
        Array.prototype.forEach.call(seg.children, function (c) { c.setAttribute("aria-pressed", c === b ? "true" : "false"); });
        show();
      }, { "aria-pressed": name === S.patchName ? "true" : "false" });
      seg.appendChild(b);
    });
    add(panel, seg, holder);
    show();
  }

  /* ---------- Guides, PR, Next (safe Markdown) ---------- */
  function guideNames() {
    return Object.keys(S.files).filter(function (n) { return /^migrations\/[^/]+\.md$/.test(n); }).sort();
  }
  function panelGuides(panel) {
    var names = guideNames();
    if (!names.length) { add(panel, el("p", "note", "This run produced no migration guide.")); return; }
    if (names.indexOf(S.guide) < 0) { S.guide = names[0]; }
    var nav = attrs(el("ul", "guide-list"), { "aria-label": "Migration guides" });
    var view = el("div");
    function show() {
      clear(view);
      var text = S.files[S.guide];
      var related = S.rows.filter(function (row) { return list(row.result.artifacts).indexOf(S.guide) >= 0; });
      var actions = el("div", "actions");
      add(actions, copyButton(text, S.guide), el("span", "note", "A guide replaces a patch where no drop-in fix exists; follow it by hand."));
      related.forEach(function (row) {
        add(actions, button("Finding: " + row.check + " \u00B7 " + str(row.finding.resource_name), "small", function (event) {
          openDetail(row.index, event.currentTarget);
        }, { "aria-haspopup": "dialog" }));
      });
      add(view, actions, markdown(text, null));
    }
    names.forEach(function (name) {
      var b = button(name.replace(/^migrations\//, ""), null, function () {
        S.guide = name;
        Array.prototype.forEach.call(nav.querySelectorAll("button"), function (c) { c.setAttribute("aria-pressed", c === b ? "true" : "false"); });
        show();
      }, { "aria-pressed": name === S.guide ? "true" : "false" });
      add(nav, add(el("li"), b));
    });
    add(panel, add(el("div", "split"), nav, view));
    show();
  }
  function markdownPanel(panel, name, missing, note, caption) {
    var text = typeof S.files[name] === "string" ? S.files[name] : null;
    if (text === null) { add(panel, el("p", "note", missing)); return; }
    add(panel, add(el("div", "actions"), copyButton(text, name), el("span", "note", note)), markdown(text, caption));
  }
  function panelPr(panel) {
    markdownPanel(panel, "pr.md", "This run produced no pull request description.",
      "pr.md: paste it into your own pull request. Nimbus never opens one.", null);
  }
  function panelNext(panel) {
    markdownPanel(panel, "NEXT_STEPS.md", "This run produced no NEXT_STEPS.md.",
      "NEXT_STEPS.md: every command is for you to run; Nimbus runs none of them.", SHOWN);
  }

  /* ---------- Verify (print-only commands) ---------- */
  function panelVerify(panel) {
    add(panel, el("p", "scope", "Both checks compare files you produce; neither is a cloud verification. " +
      "Paths are relative to the directory you run the commands from."));
    var grid = el("div", "verify-grid");
    function box(title, intro, field, current, onInput, build) {
      var section = el("section", "verify-box");
      var input = attrs(el("input"), { type: "text", spellcheck: "false", autocomplete: "off" });
      input.value = current;
      var holder = el("div");
      function update() { clear(holder); add(holder, codeBlock(build(), "sh", SHOWN)); }
      input.addEventListener("input", function () { onInput(input.value); update(); });
      add(section, el("h2", null, title), el("p", "note", intro), add(el("label", null, field), input), holder);
      update();
      return section;
    }
    var report = shellQuote(S.reportPath);
    add(grid,
      box("Check a Terraform plan", "After applying the patch: terraform plan -out=tfplan, then terraform show -json tfplan > plan.json.",
        "Plan JSON", S.planPath, function (v) { S.planPath = v; },
        function () { return "nimbus verify-plan --report " + report + " --plan " + shellQuote(S.planPath || "plan.json"); }),
      box("Confirm with a rescan", "After applying and deploying: rescan with Prowler and compare the new findings.",
        "Rescan findings", S.rescanPath, function (v) { S.rescanPath = v; },
        function () { return "nimbus confirm --report " + report + " --rescan " + shellQuote(S.rescanPath || "rescan.ocsf.json"); }));
    add(panel, grid);
  }

  /* ---------- Catalog ---------- */
  function panelCatalog(panel) {
    var search = attrs(el("input"), { type: "search", placeholder: "Rule, title or check\u2026", autocomplete: "off" });
    ui.search = search;
    var count = attrs(el("span", "count"), { role: "status", "aria-live": "polite" });
    var body = el("tbody"), head = el("tr");
    ["Rule", "Title", "Prowler checks"].forEach(function (h) { add(head, attrs(el("th", null, h), { scope: "col" })); });
    add(panel, add(el("div", "toolbar"), add(el("label", null, "Search the catalog"), search), count),
      add(el("div", "table-wrap"), add(el("table"), add(el("thead"), head), body)));
    var checkTotal = S.rules.reduce(function (a, r) { return a + list(r.check_ids).length; }, 0);
    function refresh() {
      var q = search.value.trim().toLowerCase(), shown = 0;
      clear(body);
      S.rules.forEach(function (rule) {
        var checks = list(rule.check_ids).map(str);
        if (q && (str(rule.rule_id) + " " + str(rule.title) + " " + checks.join(" ")).toLowerCase().indexOf(q) < 0) { return; }
        shown++;
        var cell = el("td", "mono");
        checks.forEach(function (c, i) { if (i) { cell.appendChild(el("br")); } cell.appendChild(document.createTextNode(c)); });
        add(body, add(el("tr"), el("td", "mono", str(rule.rule_id)), el("td", null, str(rule.title)), cell));
      });
      count.textContent = shown + " of " + S.rules.length + " rules \u00B7 " + checkTotal + " checks";
    }
    search.addEventListener("input", refresh);
    refresh();
  }

  /* ---------- Print view: every finding expanded ---------- */
  function buildPrint() {
    document.documentElement.setAttribute("data-theme", "light");  /* paper is light whatever the screen theme */
    var holder = clear(document.getElementById("print"));
    add(holder, el("h2", null, "Findings (" + S.rows.length + ")"));
    S.rows.forEach(function (row) {
      add(holder, detailBody(row, add(el("section", "detail"), el("h2", null, row.check || "Finding")), "h3"));
    });
  }

  /* ---------- Help, shortcuts and keyboard ---------- */
  function buildHelp() {
    var dialog = clear(document.getElementById("help"));
    var keys = [["1 \u2013 7", "Switch tab"], ["/", "Search"], ["j / k", "Next / previous finding"],
      ["\u2191 / \u2193", "Move between findings in the table"], ["Enter", "Open finding details"],
      ["Esc", "Close details or this help"], ["t", "Cycle theme"], ["?", "Show this help"]];
    var toggle = attrs(el("input"), { type: "checkbox", id: "shortcuts-toggle" });
    toggle.checked = S.shortcuts;
    toggle.addEventListener("change", function () {
      S.shortcuts = toggle.checked;
      store("nimbus-shortcuts", S.shortcuts ? "on" : "off");
      toast(S.shortcuts ? "Single-key shortcuts are on." : "Single-key shortcuts are off.");
    });
    var keyList = el("dl");
    keys.forEach(function (k) { add(keyList, add(el("dt"), el("kbd", null, k[0])), el("dd", null, k[1])); });
    add(dialog, attrs(el("h2", null, "Keyboard shortcuts"), { id: "help-title" }),
      add(el("p", "switch"), toggle, attrs(el("label", null, "Single-key shortcuts (1\u20137, /, j, k, t, ?)"), { "for": "shortcuts-toggle" })),
      keyList, el("p", "note", "Arrow keys, Enter and Esc always work. The choice is kept in this browser."),
      button("Close", "primary", function () { dialog.close(); }));
  }
  function openHelp() {
    var dialog = document.getElementById("help");
    if (!dialog.open) { dialog.showModal(); document.getElementById("shortcuts-toggle").focus(); }
  }
  function onKey(event) {
    if (event.ctrlKey || event.metaKey || event.altKey) { return; }
    if (document.getElementById("help").open || document.getElementById("detail").open) { return; }
    if (isTyping(event.target)) {
      if (event.key === "Escape" && event.target.type === "search") { event.target.blur(); }
      return;
    }
    if (!S.shortcuts) { return; }
    var key = event.key;
    if (key === "?") { event.preventDefault(); openHelp(); }
    else if (key === "t") { cycleTheme(); }
    else if (key >= "1" && key <= String(TABS.length)) { selectTab(TABS[parseInt(key, 10) - 1][0], true); }
    else if (key === "/") {
      event.preventDefault();
      if (S.tab !== "findings" && S.tab !== "catalog") { selectTab("findings", false); }
      if (ui.search) { ui.search.focus(); ui.search.select(); }
    }
    else if (key === "j" || key === "k") {
      if (S.tab !== "findings") { selectTab("findings", false); }
      moveFocus(key === "j" ? 1 : -1);
    }
  }

  /* ---------- Start ---------- */
  function start() {
    S.shortcuts = store("nimbus-shortcuts") !== "off";
    applyTheme(storedTheme());
    darkQuery.addEventListener("change", function () { applyTheme(storedTheme()); });
    var logo = document.querySelector(".logo");
    var icon = document.querySelector('link[rel="icon"]');
    if (logo && icon) { icon.setAttribute("href", logo.getAttribute("src")); }
    document.getElementById("theme-toggle").addEventListener("click", cycleTheme);
    document.getElementById("help-open").addEventListener("click", openHelp);
    document.addEventListener("keydown", onKey);
    var detail = document.getElementById("detail"), help = document.getElementById("help");
    trapFocus(detail);
    trapFocus(help);
    detail.addEventListener("close", returnFocus);
    help.addEventListener("close", function () { document.getElementById("help-open").focus(); });
    buildHelp();

    var data = null, embedded = document.getElementById("nimbus-data");
    try { data = embedded ? JSON.parse(embedded.textContent) : null; } catch (e) { data = null; }
    if (!data || typeof data !== "object" || !data.report || typeof data.report !== "object") {
      add(clear(document.getElementById("main")), el("p", "note", "The embedded report data could not be read."));
      return;
    }
    S.report = data.report;
    S.files = data.files && typeof data.files === "object" ? data.files : {};
    S.hints = data.hints && typeof data.hints === "object" ? data.hints : {};
    S.rules = list(data.rules);
    S.rules.forEach(function (rule) { S.titles[str(rule.rule_id)] = str(rule.title); });
    if (str(data.report_path)) { S.reportPath = data.report_path; }
    document.getElementById("version").textContent = str(data.version) ? "v" + data.version : "";
    document.getElementById("meta").textContent = "report \u00B7 " + (str(S.report.status) || "unknown");
    S.rows = buildRows(S.report);
    patchSections(str(S.files["nimbus.patch"])).forEach(function (s) { S.sections[s.path] = s; });
    render();
    window.addEventListener("beforeprint", buildPrint);
    window.addEventListener("afterprint", function () { clear(document.getElementById("print")); applyTheme(storedTheme()); });
  }

  if (document.readyState === "loading") { document.addEventListener("DOMContentLoaded", start); } else { start(); }
})();
