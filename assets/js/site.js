(function () {
  "use strict";

  // ---- record index (rendered into every page by the layout)
  var index = [];
  try { index = JSON.parse(document.getElementById("record-index").textContent); } catch (e) {}
  var byPath = {};
  index.forEach(function (r) { byPath[norm(r.url)] = r; });

  function norm(p) {
    return decodeURIComponent(p).replace(/\.html$/, "").replace(/\/+$/, "").toLowerCase();
  }

  // ---- theme toggle
  var root = document.documentElement;
  var toggle = document.querySelector(".theme-toggle");
  if (toggle) {
    toggle.addEventListener("click", function () {
      var dark = root.dataset.theme
        ? root.dataset.theme === "dark"
        : window.matchMedia("(prefers-color-scheme: dark)").matches;
      root.dataset.theme = dark ? "light" : "dark";
      try { localStorage.setItem("bc-theme", root.dataset.theme); } catch (e) {}
    });
  }

  // ---- hex dump: hovering a byte lights up its pair
  var hex = document.querySelector(".hexdump");
  if (hex) {
    var lit = [];
    hex.addEventListener("mouseover", function (e) {
      var b = e.target.getAttribute && e.target.getAttribute("data-b");
      lit.forEach(function (n) { n.classList.remove("hot"); });
      lit = [];
      if (b === null) return;
      lit = Array.prototype.slice.call(hex.querySelectorAll('[data-b="' + b + '"]'));
      lit.forEach(function (n) { n.classList.add("hot"); });
    });
    hex.addEventListener("mouseleave", function () {
      lit.forEach(function (n) { n.classList.remove("hot"); });
      lit = [];
    });
  }

  // ---- timeline grep + source filter
  var grep = document.getElementById("grep");
  var rows = Array.prototype.slice.call(document.querySelectorAll(".tl-row"));
  var count = document.getElementById("tl-count");
  var activeSrc = null;

  function applyFilter() {
    var q = grep ? grep.value.trim().toLowerCase() : "";
    var terms = q.split(/\s+/).filter(Boolean);
    var shown = 0;
    rows.forEach(function (row) {
      var hay = row.getAttribute("data-q") || "";
      var okSrc = !activeSrc || row.getAttribute("data-src") === activeSrc;
      var okQ = terms.every(function (t) { return hay.indexOf(t) !== -1; });
      row.hidden = !(okSrc && okQ);
      row.classList.remove("kbd");
      if (!row.hidden) shown++;
    });
    if (count) {
      count.textContent = (q || activeSrc)
        ? shown + " of " + rows.length + " records match"
        : rows.length + " records";
    }
  }

  if (rows.length) {
    applyFilter();
    if (grep) grep.addEventListener("input", applyFilter);
    document.querySelectorAll(".src-filter button").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var src = btn.getAttribute("data-src");
        activeSrc = activeSrc === src ? null : src;
        document.querySelectorAll(".src-filter button").forEach(function (b) {
          b.setAttribute("aria-pressed", String(b.getAttribute("data-src") === activeSrc));
        });
        applyFilter();
      });
    });
  }

  // keyboard: "/" focuses grep, Esc clears, Enter opens the first match, j/k move
  var cursor = -1;
  function visibleRows() { return rows.filter(function (r) { return !r.hidden; }); }
  document.addEventListener("keydown", function (e) {
    var tag = (e.target.tagName || "").toLowerCase();
    var typing = tag === "input" || tag === "textarea";
    if (e.key === "/" && !typing && grep) {
      e.preventDefault(); grep.focus(); grep.select(); return;
    }
    if (e.key === "Escape" && grep && document.activeElement === grep) {
      grep.value = ""; applyFilter(); grep.blur(); return;
    }
    if (e.key === "Enter" && grep && document.activeElement === grep) {
      var v = visibleRows();
      var target = v[cursor >= 0 ? cursor : 0];
      if (target) { e.preventDefault(); window.location = target.querySelector("a").href; }
      return;
    }
    if (!rows.length || (typing && e.target !== grep)) return;
    if (e.key === "j" || e.key === "k" || ((e.key === "ArrowDown" || e.key === "ArrowUp") && e.target === grep)) {
      var vis = visibleRows();
      if (!vis.length) return;
      e.preventDefault();
      var down = e.key === "j" || e.key === "ArrowDown";
      cursor = Math.max(0, Math.min(vis.length - 1, cursor + (down ? 1 : -1)));
      rows.forEach(function (r) { r.classList.remove("kbd"); });
      vis[cursor].classList.add("kbd");
      vis[cursor].scrollIntoView({ block: "nearest" });
      if (e.target !== grep && (e.key === "j" || e.key === "k")) vis[cursor].querySelector("a").focus({ preventScroll: true });
    }
  });

  // ---- link previews for links between posts
  var peek = document.createElement("div");
  peek.className = "peek";
  peek.setAttribute("role", "tooltip");
  document.body.appendChild(peek);
  var hideTimer = null;

  function recordFor(a) {
    if (!a.href || a.origin !== window.location.origin) return null;
    return byPath[norm(a.pathname)] || null;
  }

  function show(a, r) {
    clearTimeout(hideTimer);
    peek.innerHTML = "";
    var meta = document.createElement("div");
    meta.className = "peek-meta";
    [r.record, r.date, r.source, r.kind].forEach(function (t) {
      var s = document.createElement("span"); s.textContent = t; meta.appendChild(s);
    });
    var title = document.createElement("p"); title.className = "peek-title"; title.textContent = r.title;
    var sum = document.createElement("p"); sum.className = "peek-sum"; sum.textContent = r.summary || "";
    peek.appendChild(meta); peek.appendChild(title); peek.appendChild(sum);

    var rect = a.getBoundingClientRect();
    var top = rect.bottom + window.scrollY + 8;
    var left = Math.min(rect.left + window.scrollX, window.scrollX + document.documentElement.clientWidth - peek.offsetWidth - 16);
    peek.style.top = top + "px";
    peek.style.left = Math.max(window.scrollX + 16, left) + "px";
    peek.classList.add("on");
  }
  function hide() { hideTimer = setTimeout(function () { peek.classList.remove("on"); }, 80); }

  var canHover = window.matchMedia("(hover: hover)").matches;
  document.querySelectorAll(".prose a, .xrefs a").forEach(function (a) {
    var r = recordFor(a);
    if (!r) return;
    if (a.closest(".prose")) a.classList.add("xlink");
    if (!canHover) return;
    a.addEventListener("mouseenter", function () { show(a, r); });
    a.addEventListener("mouseleave", hide);
    a.addEventListener("focus", function () { show(a, r); });
    a.addEventListener("blur", hide);
  });
})();
