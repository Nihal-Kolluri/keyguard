(function () {
  "use strict";

  const SEVERITY_COLOR = {
    High: "#ff7aa2",
    Medium: "#f5c26b",
    Low: "#5eead4",
  };

  const RING_CIRCUMFERENCE = 81.7;

  const ui = {
    filter: "All",
    query: "",
    selectedId: null,
    swapToggle: false,
    pollTimer: null,
    state: {
      status: "scanning",
      progress: 0,
      error: null,
      target: "",
      history: false,
      files_scanned: 0,
      files_skipped: 0,
      commits_scanned: 0,
      findings: [],
    },
  };

  const els = {
    targetPath: document.getElementById("targetPath"),
    statusText: document.getElementById("statusText"),
    scanBtn: document.getElementById("scanBtn"),
    progressFill: document.getElementById("progressFill"),
    errorBanner: document.getElementById("errorBanner"),
    errorMessage: document.getElementById("errorMessage"),
    headline: document.getElementById("headline"),
    subheadline: document.getElementById("subheadline"),
    statOpen: document.getElementById("statOpen"),
    statHigh: document.getElementById("statHigh"),
    statMedium: document.getElementById("statMedium"),
    statLow: document.getElementById("statLow"),
    barOpen: document.getElementById("barOpen"),
    barHigh: document.getElementById("barHigh"),
    barMedium: document.getElementById("barMedium"),
    barLow: document.getElementById("barLow"),
    filterGroup: document.getElementById("filterGroup"),
    searchInput: document.getElementById("searchInput"),
    findingsBody: document.getElementById("findingsBody"),
    emptyState: document.getElementById("emptyState"),
    emptyIcon: document.getElementById("emptyIcon"),
    emptyTitle: document.getElementById("emptyTitle"),
    emptyDetail: document.getElementById("emptyDetail"),
    fixPanel: document.getElementById("fixPanel"),
    fixTitle: document.getElementById("fixTitle"),
    fixLocation: document.getElementById("fixLocation"),
    fixMask: document.getElementById("fixMask"),
    doneText: document.getElementById("doneText"),
    progressRing: document.getElementById("progressRing"),
    stepsList: document.getElementById("stepsList"),
    dismissBtn: document.getElementById("dismissBtn"),
  };

  function getCsrfToken() {
    const meta = document.querySelector('meta[name="keyguard-csrf"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  function prefersReducedMotion() {
    return window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  }

  async function apiGet(url) {
    const resp = await fetch(url, {
      method: "GET",
      credentials: "same-origin",
      cache: "no-store",
    });
    if (!resp.ok) {
      throw new Error("Request failed (" + resp.status + ")");
    }
    return resp.json();
  }

  async function apiPost(url, body) {
    const resp = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-KeyGuard-CSRF": getCsrfToken(),
      },
      body: JSON.stringify(body || {}),
    });
    const data = await resp.json().catch(function () {
      return {};
    });
    if (!resp.ok) {
      throw new Error(data.error || "Request failed (" + resp.status + ")");
    }
    return data;
  }

  function stopPolling() {
    if (ui.pollTimer !== null) {
      clearTimeout(ui.pollTimer);
      ui.pollTimer = null;
    }
  }

  function schedulePoll() {
    stopPolling();
    if (ui.state.status === "scanning") {
      ui.pollTimer = setTimeout(refreshState, 150);
    }
  }

  async function refreshState() {
    try {
      const next = await apiGet("/api/state");
      ui.state = next;
      render();
      schedulePoll();
    } catch (err) {
      ui.state.status = "error";
      ui.state.error = err instanceof Error ? err.message : String(err);
      render();
    }
  }

  async function triggerScan() {
    if (ui.state.status === "scanning") return;
    stopPolling();
    ui.state.status = "scanning";
    ui.state.progress = 0;
    ui.state.error = null;
    render();
    try {
      const next = await apiPost("/api/scan", {});
      ui.state = next;
      render();
      schedulePoll();
    } catch (err) {
      ui.state.status = "error";
      ui.state.error = err instanceof Error ? err.message : String(err);
      render();
    }
  }

  async function toggleDismiss(finding) {
    try {
      const next = await apiPost("/api/dismiss", {
        id: finding.id,
        dismissed: !finding.dismissed,
      });
      ui.state = next;
      render();
    } catch (err) {
      ui.state.error = err instanceof Error ? err.message : String(err);
      els.errorBanner.hidden = false;
      els.errorMessage.textContent = ui.state.error;
    }
  }

  async function toggleStep(finding, stepIndex, isDone) {
    try {
      const next = await apiPost("/api/steps", {
        id: finding.id,
        step_index: stepIndex,
        done: !isDone,
      });
      ui.state = next;
      render();
    } catch (err) {
      ui.state.error = err instanceof Error ? err.message : String(err);
      els.errorBanner.hidden = false;
      els.errorMessage.textContent = ui.state.error;
    }
  }

  function createCheckSvg() {
    const svgNS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("width", "12");
    svg.setAttribute("height", "12");
    svg.setAttribute("viewBox", "0 0 12 12");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "#ffffff");
    svg.setAttribute("stroke-width", "2");

    const path = document.createElementNS(svgNS, "path");
    path.setAttribute("class", "draw");
    path.setAttribute("d", "M2 6l3 3 5-6");
    svg.appendChild(path);
    return svg;
  }

  function render() {
    const st = ui.state;
    const allFindings = Array.isArray(st.findings) ? st.findings : [];
    const active = allFindings.filter(function (f) {
      return !f.dismissed;
    });
    const dismissedPool = allFindings.filter(function (f) {
      return f.dismissed;
    });

    const isScanning = st.status === "scanning";
    const isError = st.status === "error";

    const modeLabel = st.history ? "working tree + git history" : "local scan";
    els.targetPath.textContent = st.target ? st.target + " \u00b7 " + modeLabel : "KeyGuard";

    if (isScanning) {
      els.statusText.textContent = "Scanning files, " + (st.progress || 0) + "%";
      els.scanBtn.textContent = "Scanning\u2026";
      els.scanBtn.disabled = true;
    } else if (isError) {
      els.statusText.textContent = "Scan error";
      els.scanBtn.textContent = "Scan again";
      els.scanBtn.disabled = false;
    } else {
      els.statusText.textContent = "Scan complete";
      els.scanBtn.textContent = "Scan again";
      els.scanBtn.disabled = false;
    }

    els.progressFill.style.width = (st.progress || 0) + "%";

    if (isError && st.error) {
      els.errorBanner.hidden = false;
      els.errorMessage.textContent = st.error;
    } else {
      els.errorBanner.hidden = true;
      els.errorMessage.textContent = "";
    }

    if (isScanning) {
      els.headline.textContent = "Scanning your project";
    } else if (isError) {
      els.headline.textContent = "Scan could not complete";
    } else if (active.length === 0) {
      els.headline.textContent = "No exposed secrets found";
    } else {
      els.headline.textContent =
        active.length + (active.length === 1 ? " secret needs" : " secrets need") + " attention";
    }

    const scopeSummary =
      st.files_scanned > 0
        ? st.files_scanned +
          " file" +
          (st.files_scanned === 1 ? "" : "s") +
          (st.history ? ", " + st.commits_scanned + " commits" : "") +
          " checked. Secrets stay masked."
        : "Runs on your machine. Secrets stay masked.";
    els.subheadline.textContent = isScanning
      ? "Runs on your machine. Secrets stay masked."
      : scopeSummary;

    function sevCount(level) {
      return active.filter(function (f) {
        return f.severity === level;
      }).length;
    }

    const totalBase = allFindings.length || 1;
    const activeBase = active.length || 1;
    const highCount = sevCount("High");
    const medCount = sevCount("Medium");
    const lowCount = sevCount("Low");

    els.statOpen.textContent = String(active.length);
    els.statHigh.textContent = String(highCount);
    els.statMedium.textContent = String(medCount);
    els.statLow.textContent = String(lowCount);

    els.barOpen.style.width = (active.length / totalBase) * 100 + "%";
    els.barHigh.style.width = (highCount / activeBase) * 100 + "%";
    els.barMedium.style.width = (medCount / activeBase) * 100 + "%";
    els.barLow.style.width = (lowCount / activeBase) * 100 + "%";

    const filterBtns = els.filterGroup.querySelectorAll(".filter-btn");
    filterBtns.forEach(function (btn) {
      const f = btn.getAttribute("data-filter");
      btn.setAttribute("aria-pressed", f === ui.filter ? "true" : "false");
    });

    const pool = ui.filter === "Dismissed" ? dismissedPool : active;
    const q = ui.query.trim().toLowerCase();
    const shown = pool.filter(function (d) {
      const sevOk = ui.filter === "All" || ui.filter === "Dismissed" || d.severity === ui.filter;
      const textOk = !q || (d.type + " " + d.location).toLowerCase().includes(q);
      return sevOk && textOk;
    });

    let selected = shown.find(function (d) {
      return d.id === ui.selectedId;
    });
    if (!selected) {
      selected = shown[0] || null;
      if (selected) {
        ui.selectedId = selected.id;
      }
    }

    els.findingsBody.textContent = "";
    shown.forEach(function (d, index) {
      const tr = document.createElement("tr");
      tr.className = "rise" + (selected && selected.id === d.id ? " is-selected" : "");
      if (!prefersReducedMotion()) {
        tr.style.animationDelay = Math.min(index * 0.05, 0.4) + "s";
      }

      const sevTd = document.createElement("td");
      sevTd.className = "sev-cell";
      sevTd.style.color = SEVERITY_COLOR[d.severity] || "#e8ecf4";

      const dot = document.createElement("span");
      dot.className = "sev-dot" + (d.severity === "High" ? " ping" : "");
      dot.setAttribute("aria-hidden", "true");
      dot.style.background = SEVERITY_COLOR[d.severity] || "#e8ecf4";

      sevTd.appendChild(dot);
      sevTd.appendChild(document.createTextNode(d.severity));

      const typeTd = document.createElement("td");
      const pickBtn = document.createElement("button");
      pickBtn.type = "button";
      pickBtn.className = "row-pick-btn";
      pickBtn.setAttribute("aria-pressed", selected && selected.id === d.id ? "true" : "false");
      pickBtn.textContent = d.type;
      pickBtn.addEventListener("click", function () {
        if (ui.selectedId !== d.id) {
          ui.selectedId = d.id;
          ui.swapToggle = !ui.swapToggle;
          render();
        }
      });
      typeTd.appendChild(pickBtn);

      const locTd = document.createElement("td");
      locTd.className = "mono loc-cell";
      locTd.textContent = d.location;

      tr.appendChild(sevTd);
      tr.appendChild(typeTd);
      tr.appendChild(locTd);
      els.findingsBody.appendChild(tr);
    });

    if (shown.length === 0) {
      els.emptyState.hidden = false;
      if (isScanning) {
        els.emptyIcon.textContent = "";
        els.emptyTitle.textContent = "Scanning project files\u2026";
        els.emptyDetail.textContent = "Findings will appear here as soon as the scan completes.";
      } else if (isError) {
        els.emptyIcon.textContent = "!";
        els.emptyIcon.style.color = "#ff7aa2";
        els.emptyTitle.textContent = "Scan failed";
        els.emptyDetail.textContent = "Fix the path or repository error above and click Scan again.";
      } else if (ui.filter === "Dismissed" && !q) {
        els.emptyIcon.textContent = "";
        els.emptyTitle.textContent = "Nothing dismissed yet.";
        els.emptyDetail.textContent = "False positives you dismiss are saved here so future scans respect them.";
      } else if (active.length === 0 && !q && ui.filter === "All") {
        els.emptyIcon.textContent = "\u2713";
        els.emptyIcon.style.color = "#5eead4";
        els.emptyTitle.textContent = "No secrets detected";
        els.emptyDetail.textContent =
          "Checked " +
          st.files_scanned +
          " file" +
          (st.files_scanned === 1 ? "" : "s") +
          (st.files_skipped ? " (" + st.files_skipped + " skipped)" : "") +
          ".";
      } else {
        els.emptyIcon.textContent = "";
        els.emptyTitle.textContent = "No findings match.";
        els.emptyDetail.textContent = "Try clearing your search or switching severity filters.";
      }
    } else {
      els.emptyState.hidden = true;
    }

    if (!selected) {
      els.fixPanel.hidden = true;
      return;
    }

    els.fixPanel.hidden = false;
    els.fixPanel.classList.remove("swapA", "swapB");
    if (!prefersReducedMotion()) {
      void els.fixPanel.offsetWidth;
      els.fixPanel.classList.add(ui.swapToggle ? "swapA" : "swapB");
    }

    els.fixTitle.textContent = selected.type;
    els.fixLocation.textContent = selected.location;
    els.fixMask.textContent = selected.masked_value;

    const steps = Array.isArray(selected.steps) ? selected.steps : [];
    const checked = new Set(Array.isArray(selected.checked_steps) ? selected.checked_steps : []);
    const doneCount = steps.filter(function (_s, i) {
      return checked.has(i);
    }).length;

    els.doneText.textContent = doneCount + " of " + steps.length + " done";
    const offset = RING_CIRCUMFERENCE * (1 - doneCount / (steps.length || 1));
    els.progressRing.style.strokeDashoffset = String(offset);

    els.stepsList.textContent = "";
    steps.forEach(function (stepText, idx) {
      const isDone = checked.has(idx);
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "step-btn";
      btn.setAttribute("aria-pressed", isDone ? "true" : "false");

      const box = document.createElement("span");
      box.className = "step-box";
      box.setAttribute("aria-hidden", "true");
      if (isDone) {
        box.appendChild(createCheckSvg());
      }

      const label = document.createElement("span");
      label.textContent = stepText;

      btn.appendChild(box);
      btn.appendChild(label);
      btn.addEventListener("click", function () {
        toggleStep(selected, idx, isDone);
      });
      els.stepsList.appendChild(btn);
    });

    els.dismissBtn.textContent = selected.dismissed
      ? "Restore finding"
      : "Mark as false positive";
    els.dismissBtn.onclick = function () {
      toggleDismiss(selected);
    };
  }

  els.scanBtn.addEventListener("click", triggerScan);

  els.filterGroup.addEventListener("click", function (event) {
    const btn = event.target.closest(".filter-btn");
    if (!btn) return;
    const nextFilter = btn.getAttribute("data-filter");
    if (nextFilter && nextFilter !== ui.filter) {
      ui.filter = nextFilter;
      render();
    }
  });

  els.searchInput.addEventListener("input", function (event) {
    ui.query = event.target.value;
    render();
  });

  render();
  refreshState();
})();
