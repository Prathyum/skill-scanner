/* Skill Scanner Web UI controller (zero inline HTML injection; textContent only) */

(() => {
  "use strict";

  const THEME_STORAGE_KEY = "skill-scanner-theme";
  const SESSION_STORAGE_KEY = "skill-scanner-session-v1";
  const BASE_PATH = window.location.pathname.startsWith("/skill-scanner") ? "/skill-scanner" : "";
  const API_BASE = `${BASE_PATH}/api`;
  const SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
  const FINDINGS_PAGE_SIZE = 50;
  const VOLATILE_GIT_PREFIXES = [".git/objects/", ".git/logs/", ".git/refs/", ".git/info/"];
  const VOLATILE_GIT_FILES = new Set([
    ".git/index",
    ".git/packed-refs",
    ".git/FETCH_HEAD",
    ".git/ORIG_HEAD",
    ".git/HEAD",
    ".git/COMMIT_EDITMSG",
  ]);
  const VOLATILE_DIRS = new Set(["node_modules", ".venv", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"]);
  const VOLATILE_FILES = new Set([".DS_Store"]);

  const state = {
    health: {
      scanner_version: "0.1.0",
      max_upload_bytes: 4 * 1024 * 1024,
      max_upload_files: 500,
      vercel: false,
    },
    activeSourceTab: "url",
    stagedUpload: null, // { entries: [{ file, relPath }], totalBytes: number, skippedCount: number, label: string }
    browserSkippedCount: 0,
    lastInput: null,    // { mode: "url"|"demo"|"upload", url?: string, demoId?: string, strict: boolean, uploadEntries?: [], browserSkippedCount?: number }
    lastScan: null,     // { report, summary, exports? }
    lastPreview: null,  // { previewDigest, expectedSha, candidateIds, skillName, allowWarn, multiSkillMode }
    exportCache: {},    // { [cacheKey]: { markdown?: string, sarif?: string } }
    activeSeverity: "ALL",
    activeSubTab: "files",
    findingsQuery: "",
    findingsScope: null, // null or { label: string, mode: "subpath"|"repo", subpath?: string }
    findingsLimit: FINDINGS_PAGE_SIZE,
    selectedSkills: new Set(),
    filesQuery: "",
    scanning: false,
    scanRequestSeq: 0,
    activeScanAbortController: null,
  };

  const els = {
    themeToggle: document.getElementById("theme-toggle"),
    healthPill: document.getElementById("health-pill"),
    intakeCard: document.getElementById("intake-card"),
    tabUrl: document.getElementById("tab-url"),
    tabUpload: document.getElementById("tab-upload"),
    panelUrl: document.getElementById("panel-url"),
    panelUpload: document.getElementById("panel-upload"),
    urlForm: document.getElementById("url-scan-form"),
    urlInput: document.getElementById("url-input"),
    urlStrict: document.getElementById("url-strict-checkbox"),
    urlScanBtn: document.getElementById("url-scan-btn"),
    dropzone: document.getElementById("upload-dropzone"),
    pickFolderBtn: document.getElementById("pick-folder-btn"),
    pickFilesBtn: document.getElementById("pick-files-btn"),
    folderInput: document.getElementById("folder-input"),
    fileInput: document.getElementById("file-input"),
    uploadLimitNote: document.getElementById("upload-limit-note"),
    stagedBar: document.getElementById("staged-upload-bar"),
    stagedLabel: document.getElementById("staged-label"),
    stagedSizeText: document.getElementById("staged-size-text"),
    uploadQuotaFill: document.getElementById("upload-quota-fill"),
    stagedSkippedNote: document.getElementById("staged-skipped-note"),
    uploadStrict: document.getElementById("upload-strict-checkbox"),
    clearUploadBtn: document.getElementById("clear-upload-btn"),
    uploadScanBtn: document.getElementById("upload-scan-btn"),
    intakeError: document.getElementById("intake-error"),
    intakeErrorTitle: document.getElementById("intake-error-title"),
    intakeErrorBody: document.getElementById("intake-error-body"),
    intakeErrorActions: document.getElementById("intake-error-actions"),
    intakeErrorEditBtn: document.getElementById("intake-error-edit-btn"),
    scanStatusAnnouncer: document.getElementById("scan-status-announcer"),
    dossier: document.getElementById("report-dossier"),
    verdictSheet: document.getElementById("verdict-sheet"),
    verdictStamp: document.getElementById("report-verdict-stamp"),
    exitBadge: document.getElementById("report-exit-badge"),
    strictBadge: document.getElementById("report-strict-badge"),
    verdictReason: document.getElementById("verdict-reason"),
    reportTitle: document.getElementById("report-title"),
    reportPurpose: document.getElementById("report-purpose"),
    verdictScopeNote: document.getElementById("verdict-scope-note"),
    scoreValue: document.getElementById("report-score-value"),
    riskGauge: document.getElementById("risk-gauge"),
    gaugeNeedle: document.getElementById("gauge-needle"),
    metaSource: document.getElementById("meta-source"),
    metaSha: document.getElementById("meta-sha"),
    copyShaBtn: document.getElementById("copy-sha-btn"),
    metaFiles: document.getElementById("meta-files"),
    metaTimestamp: document.getElementById("meta-timestamp"),
    metaLatency: document.getElementById("meta-latency"),
    metaVersion: document.getElementById("meta-version"),
    coverageNote: document.getElementById("coverage-note"),
    exportMenu: document.getElementById("export-menu"),
    exportMenuTrigger: document.getElementById("export-menu-trigger"),
    exportDropdownList: document.getElementById("export-dropdown-list"),
    exportPrintBtn: document.getElementById("export-print-btn"),
    exportHtmlBtn: document.getElementById("export-html-btn"),
    exportMdBtn: document.getElementById("export-md-btn"),
    copyMdBtn: document.getElementById("copy-md-btn"),
    exportSarifBtn: document.getElementById("export-sarif-btn"),
    exportJsonBtn: document.getElementById("export-json-btn"),
    clearReportBtn: document.getElementById("clear-report-btn"),
    jumpSanitizeBtn: document.getElementById("jump-sanitize-btn"),
    cleanCard: document.getElementById("clean-card"),
    reuploadRecoveryBar: document.getElementById("reupload-recovery-bar"),
    reuploadRecoverBtn: document.getElementById("reupload-recover-btn"),
    multiSkillBlock: document.getElementById("multi-skill-block"),
    singleSkillBlock: document.getElementById("single-skill-block"),
    singleSkillBadge: document.getElementById("single-skill-badge"),
    skillsSummaryLabel: document.getElementById("skills-summary-label"),
    skillsSelectCleanBtn: document.getElementById("skills-select-clean-btn"),
    skillsSelectAllBtn: document.getElementById("skills-select-all-btn"),
    skillsRepoBar: document.getElementById("skills-repo-bar"),
    skillsRepoNote: document.getElementById("skills-repo-note"),
    filterRepoFindingsBtn: document.getElementById("filter-repo-findings-btn"),
    skillsGrid: document.getElementById("skills-grid"),
    telemetryTotal: document.getElementById("telemetry-total-findings"),
    severityBars: document.getElementById("severity-bars"),
    categoryPills: document.getElementById("category-pills"),
    surfaceBar: document.getElementById("surface-bar"),
    surfacePills: document.getElementById("surface-pills"),
    capMismatchCount: document.getElementById("cap-mismatch-count"),
    capDiffTbody: document.getElementById("capability-diff-tbody"),
    findingsSection: document.getElementById("findings-section"),
    findingsCountLabel: document.getElementById("findings-count-label"),
    findingsControls: document.getElementById("findings-controls"),
    severityFilterBar: document.getElementById("severity-filter-bar"),
    findingsSearch: document.getElementById("findings-search"),
    findingsToggleAllBtn: document.getElementById("findings-toggle-all-btn"),
    findingsScopeBar: document.getElementById("findings-scope-bar"),
    findingsScopeLabel: document.getElementById("findings-scope-label"),
    findingsScopeClearBtn: document.getElementById("findings-scope-clear-btn"),
    findingsContainer: document.getElementById("findings-container"),
    subtabFiles: document.getElementById("subtab-files"),
    subtabBrief: document.getElementById("subtab-brief"),
    subpanelFiles: document.getElementById("subpanel-files"),
    subpanelBrief: document.getElementById("subpanel-brief"),
    filesTabCount: document.getElementById("files-tab-count"),
    filesSearch: document.getElementById("files-search"),
    filesTbody: document.getElementById("files-tbody"),
    sanitizeSkillSelect: document.getElementById("sanitize-skill-select"),
    sanitizeAllowWarn: document.getElementById("sanitize-allow-warn"),
    sanitizePreviewBtn: document.getElementById("sanitize-preview-btn"),
    sanitizeDownloadBtn: document.getElementById("sanitize-download-btn"),
    sanitizeAlert: document.getElementById("sanitize-alert"),
    sanitizeAlertTitle: document.getElementById("sanitize-alert-title"),
    sanitizeAlertBody: document.getElementById("sanitize-alert-body"),
    sanitizeAlertActions: document.getElementById("sanitize-alert-actions"),
    sanitizeRescanBtn: document.getElementById("sanitize-rescan-btn"),
    sanitizeResult: document.getElementById("sanitize-result"),
    briefQuestions: document.getElementById("brief-questions"),
    briefExcerpts: document.getElementById("brief-excerpts"),
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function clearChildren(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function formatBytes(bytes) {
    if (!Number.isFinite(bytes) || bytes < 1024) {
      return `${bytes || 0} B`;
    }
    const kb = bytes / 1024;
    if (kb < 1024) {
      return `${kb.toFixed(1)} KB`;
    }
    return `${(kb / 1024).toFixed(2)} MB`;
  }

  function formatUtcTimestamp(isoStr) {
    if (!isoStr) {
      return "—";
    }
    const parsed = new Date(isoStr);
    if (Number.isNaN(parsed.getTime())) {
      return String(isoStr);
    }
    try {
      const formatted = new Intl.DateTimeFormat("en-US", {
        timeZone: "UTC",
        month: "short",
        day: "numeric",
        year: "numeric",
        hour: "2-digit",
        minute: "2-digit",
        hour12: false,
      }).format(parsed);
      return `${formatted} UTC`;
    } catch {
      return String(isoStr);
    }
  }

  function formatShortSha(sha) {
    const raw = String(sha || "");
    if (raw.length <= 24) {
      return raw;
    }
    return `${raw.slice(0, 12)}…${raw.slice(-8)}`;
  }

  function formatStatusLabel(status) {
    const lower = String(status || "").toLowerCase();
    if (!lower) {
      return "";
    }
    return lower.charAt(0).toUpperCase() + lower.slice(1);
  }

  function safeFilenameSlug(text) {
    const cleaned = String(text || "skill-scan").replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^[.-]+|[.-]+$/g, "");
    return cleaned || "skill-scan";
  }

  function safeSlug(text) {
    return safeFilenameSlug(text);
  }

  function computeInputKey(rawValue) {
    const input = String(rawValue || "").trim();
    const seeds = [0x811c9dc5, 0x9e3779b1, 0x85ebca6b, 0xc2b2ae35];
    const primes = [0x01000193, 0x010001a9, 0x010001b5, 0x010001c1];
    const parts = [];
    for (let s = 0; s < seeds.length; s += 1) {
      let h = seeds[s] >>> 0;
      for (let i = 0; i < input.length; i += 1) {
        h ^= input.charCodeAt(i);
        h = Math.imul(h, primes[s]) >>> 0;
      }
      parts.push(h.toString(16).padStart(8, "0"));
    }
    return parts.join("");
  }

  function buildUrlInputDescriptor(rawUrl, strict) {
    const fetchUrl = String(rawUrl || "").trim();
    const redacted = redactUrlForStorage(fetchUrl);
    const displayUrl = redacted || fetchUrl;
    const hasUnpersistedQuery = Boolean(fetchUrl && redacted && redacted !== fetchUrl);
    return {
      mode: "url",
      fetchUrl,
      displayUrl,
      url: displayUrl,
      hasUnpersistedQuery,
      inputKey: computeInputKey(fetchUrl),
      strict: Boolean(strict),
    };
  }

  function redactUrlForStorage(rawUrl) {
    const trimmed = String(rawUrl || "").trim();
    if (!trimmed) {
      return null;
    }
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        return null;
      }
      parsed.username = "";
      parsed.password = "";
      parsed.search = "";
      parsed.hash = "";
      return parsed.toString();
    } catch {
      return null;
    }
  }

  function escapeHtml(text) {
    return String(text ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function triggerDownload(filename, content, mimeType) {
    const blob = content instanceof Blob ? content : new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function copyWithFeedback(button, text, doneLabel) {
    const original = button.textContent;
    try {
      await navigator.clipboard.writeText(text);
      button.textContent = doneLabel;
    } catch {
      button.textContent = "Copy failed";
    }
    setTimeout(() => {
      button.textContent = original;
    }, 1400);
  }

  function closeExportMenu(restoreFocus) {
    if (!els.exportMenu) {
      return;
    }
    els.exportMenu.open = false;
    if (els.exportMenuTrigger) {
      els.exportMenuTrigger.setAttribute("aria-expanded", "false");
      if (restoreFocus) {
        els.exportMenuTrigger.focus();
      }
    }
  }

  function applyTheme(theme) {
    const normalized = theme === "dark" ? "dark" : "light";
    const nextLabel = normalized === "dark" ? "Switch to light theme" : "Switch to dark theme";
    document.documentElement.setAttribute("data-theme", normalized);
    els.themeToggle.textContent = normalized === "dark" ? "☀️" : "🌙";
    els.themeToggle.setAttribute("aria-label", nextLabel);
    els.themeToggle.setAttribute("title", nextLabel);
    els.themeToggle.setAttribute("aria-pressed", normalized === "dark" ? "true" : "false");
    try {
      localStorage.setItem(THEME_STORAGE_KEY, normalized);
    } catch {
      // Ignore storage errors in private contexts
    }
  }

  function initTheme() {
    let saved = null;
    try {
      saved = localStorage.getItem(THEME_STORAGE_KEY);
    } catch {
      saved = null;
    }
    if (saved === "light" || saved === "dark") {
      applyTheme(saved);
      return;
    }
    const prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
    applyTheme(prefersDark ? "dark" : "light");
  }

  function switchSourceTab(mode) {
    state.activeSourceTab = mode;
    const isUrl = mode === "url";
    els.tabUrl.classList.toggle("is-active", isUrl);
    els.tabUpload.classList.toggle("is-active", !isUrl);
    els.tabUrl.setAttribute("aria-selected", String(isUrl));
    els.tabUpload.setAttribute("aria-selected", String(!isUrl));
    els.tabUrl.setAttribute("tabindex", isUrl ? "0" : "-1");
    els.tabUpload.setAttribute("tabindex", !isUrl ? "0" : "-1");
    els.panelUrl.classList.toggle("is-hidden", !isUrl);
    els.panelUpload.classList.toggle("is-hidden", isUrl);
    hideError(els.intakeError);
  }

  function switchSubTab(activeKey) {
    const normalized = activeKey === "brief" ? "brief" : "files";
    state.activeSubTab = normalized;
    const map = [
      ["files", els.subtabFiles, els.subpanelFiles],
      ["brief", els.subtabBrief, els.subpanelBrief],
    ];
    for (const [key, btn, panel] of map) {
      const selected = key === normalized;
      btn.classList.toggle("is-active", selected);
      btn.setAttribute("aria-selected", String(selected));
      btn.setAttribute("tabindex", selected ? "0" : "-1");
      panel.classList.toggle("is-hidden", !selected);
    }
    saveSessionState();
  }

  function wireTablistKeyboard(tabs, activateFn) {
    for (let i = 0; i < tabs.length; i += 1) {
      const tab = tabs[i];
      if (!tab) {
        continue;
      }
      tab.addEventListener("keydown", (evt) => {
        let nextIndex = -1;
        if (evt.key === "ArrowRight") {
          nextIndex = (i + 1) % tabs.length;
        } else if (evt.key === "ArrowLeft") {
          nextIndex = (i - 1 + tabs.length) % tabs.length;
        } else if (evt.key === "Home") {
          nextIndex = 0;
        } else if (evt.key === "End") {
          nextIndex = tabs.length - 1;
        } else {
          return;
        }
        evt.preventDefault();
        const target = tabs[nextIndex];
        if (target) {
          activateFn(target);
          target.focus();
        }
      });
    }
  }

  function minimizeScanForSession(scan) {
    if (!scan || !scan.report) {
      return null;
    }
    const reportCopy = { ...scan.report };
    if (Array.isArray(reportCopy.findings) && reportCopy.findings.length > 0) {
      reportCopy.findings = reportCopy.findings.map((f) => ({
        rule_id: f.rule_id,
        category: f.category,
        severity: f.severity,
        weight: f.weight,
        file: f.file,
        line: f.line ?? null,
        column: f.column ?? null,
        message: "Details omitted from browser storage. Re-scan to view.",
        snippet: "",
        remediation: "",
      }));
      reportCopy.findings_minimized = true;
    }
    if (reportCopy.review_brief && typeof reportCopy.review_brief === "object") {
      const hadExcerpts = Array.isArray(reportCopy.review_brief.sanitized_excerpts) && reportCopy.review_brief.sanitized_excerpts.length > 0;
      const briefCopy = { ...reportCopy.review_brief };
      delete briefCopy.sanitized_excerpts;
      if (hadExcerpts) {
        briefCopy.excerpts_omitted = true;
      }
      reportCopy.review_brief = briefCopy;
    }
    return {
      report: reportCopy,
      summary: scan.summary || {},
      exports_available: scan.exports_available,
    };
  }

  function saveSessionScan(payload) {
    try {
      sessionStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify(payload));
    } catch {
      // Handle QuotaExceededError or storage restrictions safely by dropping bulky snippets or clearing stale cache
      try {
        if (payload && payload.lastScan && payload.lastScan.report && Array.isArray(payload.lastScan.report.findings)) {
          const compactFindings = payload.lastScan.report.findings.map((f) => ({
            ...f,
            snippet: f.snippet ? `${String(f.snippet).slice(0, 120)}…` : "",
          }));
          const compactPayload = {
            ...payload,
            lastScan: {
              ...payload.lastScan,
              report: {
                ...payload.lastScan.report,
                findings: compactFindings,
              },
            },
          };
          sessionStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify(compactPayload));
          return;
        }
      } catch {
        // Fall through to removal
      }
      try {
        sessionStorage.removeItem(SESSION_STORAGE_KEY);
      } catch {
        // Ignore storage restrictions
      }
    }
  }

  function saveSessionState() {
    if (!state.lastScan || !state.lastInput) {
      return;
    }
    let inputCopy;
    if (state.lastInput.mode === "url") {
      const displayUrl =
        state.lastInput.displayUrl ||
        (state.lastInput.url ? redactUrlForStorage(state.lastInput.url) : null) ||
        null;
      const hasUnpersistedQuery = Boolean(
        state.lastInput.hasUnpersistedQuery ||
        (state.lastInput.fetchUrl && displayUrl && state.lastInput.fetchUrl !== displayUrl)
      );
      inputCopy = {
        mode: "url",
        url: hasUnpersistedQuery ? null : displayUrl,
        displayUrl,
        hasUnpersistedQuery,
        inputKey: state.lastInput.inputKey || (displayUrl ? computeInputKey(displayUrl) : null),
        demoId: null,
        strict: Boolean(state.lastInput.strict),
      };
    } else {
      inputCopy = {
        mode: state.lastInput.mode,
        url: null,
        displayUrl: null,
        hasUnpersistedQuery: false,
        inputKey: null,
        demoId: state.lastInput.demoId || null,
        strict: Boolean(state.lastInput.strict),
      };
    }
    const minimizedScan = minimizeScanForSession(state.lastScan);
    if (!minimizedScan) {
      return;
    }
    const payload = {
      lastScan: minimizedScan,
      lastInput: inputCopy,
      activeSeverity: state.activeSeverity,
      activeSubTab: state.activeSubTab,
      selectedSkills: Array.from(state.selectedSkills),
      findingsScope: state.findingsScope,
      browserSkippedCount: Number(state.browserSkippedCount || 0),
    };
    saveSessionScan(payload);
  }

  function cleanUrlParams() {
    if (!window.history || typeof window.history.replaceState !== "function") {
      return;
    }
    try {
      const urlObj = new URL(window.location.href);
      if (!urlObj.searchParams.has("url") && !urlObj.searchParams.has("strict")) {
        return;
      }
      urlObj.searchParams.delete("url");
      urlObj.searchParams.delete("strict");
      window.history.replaceState(null, "", urlObj.toString());
    } catch {
      // Ignore history API issues
    }
  }

  function restoreSessionOrUrl() {
    const params = new URLSearchParams(window.location.search);
    const paramUrl = (params.get("url") || "").trim();
    const paramStrict = params.get("strict") === "1" || params.get("strict") === "true";
    if (paramUrl || params.has("strict")) {
      cleanUrlParams();
    }

    let cached = null;
    try {
      const raw = sessionStorage.getItem(SESSION_STORAGE_KEY);
      if (raw) {
        cached = JSON.parse(raw);
      }
    } catch {
      cached = null;
    }

    let cachedUrlDirty = false;
    if (cached && cached.lastInput && cached.lastInput.mode === "url") {
      const rawCachedUrl = cached.lastInput.displayUrl || cached.lastInput.url || "";
      const redactedCachedUrl = rawCachedUrl ? redactUrlForStorage(rawCachedUrl) : null;
      if (rawCachedUrl && redactedCachedUrl && redactedCachedUrl !== rawCachedUrl) {
        cached.lastInput.displayUrl = redactedCachedUrl;
        cached.lastInput.url = null;
        cached.lastInput.hasUnpersistedQuery = true;
        cached.lastInput.inputKey = cached.lastInput.inputKey || computeInputKey(rawCachedUrl);
        cachedUrlDirty = true;
      } else if (redactedCachedUrl) {
        cached.lastInput.displayUrl = cached.lastInput.displayUrl || redactedCachedUrl;
        if (cached.lastInput.hasUnpersistedQuery) {
          if (cached.lastInput.url !== null) {
            cached.lastInput.url = null;
            cachedUrlDirty = true;
          }
        } else {
          cached.lastInput.url = redactedCachedUrl;
        }
        if (!cached.lastInput.inputKey) {
          cached.lastInput.inputKey = computeInputKey(redactedCachedUrl);
          cachedUrlDirty = true;
        }
      }
    }

    const paramInput = paramUrl ? buildUrlInputDescriptor(paramUrl, paramStrict) : null;
    const canRestoreCache = Boolean(
      cached &&
      cached.lastScan &&
      cached.lastInput &&
      (
        !paramInput ||
        (cached.lastInput.mode === "url" &&
          cached.lastInput.inputKey &&
          cached.lastInput.inputKey === paramInput.inputKey &&
          Boolean(cached.lastInput.strict) === paramStrict)
      )
    );

    if (canRestoreCache) {
      state.lastScan = cached.lastScan;
      if (cached.lastInput.mode === "url") {
        const displayUrl = cached.lastInput.displayUrl || cached.lastInput.url || "";
        const hasUnpersistedQuery = Boolean(cached.lastInput.hasUnpersistedQuery);
        state.lastInput = {
          ...cached.lastInput,
          displayUrl,
          url: hasUnpersistedQuery ? null : displayUrl,
          fetchUrl: paramInput
            ? paramInput.fetchUrl
            : (hasUnpersistedQuery ? null : displayUrl || null),
        };
        if (displayUrl) {
          els.urlInput.value = displayUrl;
          els.urlStrict.checked = Boolean(cached.lastInput.strict);
        }
      } else {
        state.lastInput = cached.lastInput;
      }
      state.lastPreview = null;
      state.exportCache = {};
      state.browserSkippedCount = Number(cached.browserSkippedCount || 0);
      state.activeSeverity = cached.activeSeverity || "ALL";
      state.activeSubTab = cached.activeSubTab === "brief" ? "brief" : "files";
      state.findingsScope = cached.findingsScope || null;
      state.findingsLimit = FINDINGS_PAGE_SIZE;
      state.selectedSkills = new Set(Array.isArray(cached.selectedSkills) ? cached.selectedSkills : []);
      if (cachedUrlDirty) {
        saveSessionState();
      }
      renderDossier(cached.lastScan, Boolean(cached.lastInput.strict), true);
      switchSubTab(state.activeSubTab);
      return;
    }

    if (paramInput) {
      switchSourceTab("url");
      els.urlInput.value = paramInput.displayUrl || paramInput.fetchUrl;
      els.urlStrict.checked = paramStrict;
      executeScanRequest(
        `${API_BASE}/scan/url`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url: paramInput.fetchUrl, strict: paramStrict }),
        },
        paramInput
      );
    }
  }

  function setScanning(active) {
    state.scanning = active;
    els.intakeCard.classList.toggle("is-scanning", active);
    els.urlScanBtn.disabled = active;
    els.urlScanBtn.textContent = active ? "Scanning…" : "Scan skill";
    els.uploadScanBtn.textContent = active ? "Scanning…" : "Scan skill";
    if (active) {
      els.uploadScanBtn.disabled = true;
    } else if (state.stagedUpload) {
      const isOver =
        state.stagedUpload.totalBytes > state.health.max_upload_bytes ||
        state.stagedUpload.entries.length > state.health.max_upload_files;
      els.uploadScanBtn.disabled = isOver;
    } else {
      els.uploadScanBtn.disabled = false;
    }
    for (const btn of document.querySelectorAll(".demo-btn")) {
      btn.disabled = active;
    }
  }

  function showError(banner, titleEl, bodyEl, title, message) {
    titleEl.textContent = title;
    bodyEl.textContent = message;
    if (banner === els.sanitizeAlert && els.sanitizeAlertActions) {
      els.sanitizeAlertActions.classList.add("is-hidden");
    }
    if (banner === els.intakeError) {
      const onUrlTab = state.activeSourceTab === "url";
      if (els.urlInput) {
        if (onUrlTab) {
          els.urlInput.setAttribute("aria-describedby", "intake-error-body");
        } else {
          els.urlInput.removeAttribute("aria-describedby");
        }
      }
      if (els.intakeErrorActions) {
        els.intakeErrorActions.classList.toggle("is-hidden", !onUrlTab);
      }
    }
    banner.classList.remove("is-hidden");
    if (banner === els.intakeError && typeof banner.scrollIntoView === "function") {
      banner.scrollIntoView({ block: "nearest", behavior: "smooth" });
    }
  }

  function hideError(banner) {
    if (banner === els.sanitizeAlert && els.sanitizeAlertActions) {
      els.sanitizeAlertActions.classList.add("is-hidden");
    }
    if (banner === els.intakeError) {
      if (els.urlInput) {
        els.urlInput.removeAttribute("aria-describedby");
      }
      if (els.intakeErrorActions) {
        els.intakeErrorActions.classList.add("is-hidden");
      }
    }
    banner.classList.add("is-hidden");
  }

  function shouldSkipClientPath(relPath) {
    const clean = relPath.replace(/\\/g, "/").replace(/^\/+/, "");
    if (!clean) {
      return true;
    }
    const parts = clean.split("/");
    const fileName = parts[parts.length - 1];
    if (VOLATILE_FILES.has(fileName)) {
      return true;
    }
    // Check directories after optional wrapper root so nested node_modules/.venv/__pycache__ skip safely
    for (const part of parts.slice(0, -1)) {
      if (VOLATILE_DIRS.has(part)) {
        return true;
      }
    }
    // Strip .git/objects, .git/logs, .git/refs, .git/info and volatile git index files while keeping .git/hooks and .git/config
    const gitIdx = parts.indexOf(".git");
    if (gitIdx !== -1) {
      const subGit = parts.slice(gitIdx).join("/");
      if (VOLATILE_GIT_FILES.has(subGit)) {
        return true;
      }
      if (VOLATILE_GIT_PREFIXES.some((prefix) => subGit.startsWith(prefix))) {
        return true;
      }
      if (subGit.startsWith(".git/hooks/") && subGit.endsWith(".sample")) {
        return true;
      }
    }
    return false;
  }

  function normalizeClientRelPath(file, explicitRelPath) {
    const raw = explicitRelPath || file.webkitRelativePath || file.name || "file";
    return raw.replace(/\\/g, "/").replace(/^\/+/, "");
  }

  function stageClientFiles(rawEntries) {
    hideError(els.intakeError);
    const maxBytes = state.health.max_upload_bytes;
    const maxFiles = state.health.max_upload_files;
    const kept = [];
    let skipped = 0;
    let totalBytes = 0;

    for (const item of rawEntries) {
      const relPath = normalizeClientRelPath(item.file, item.relPath);
      if (shouldSkipClientPath(relPath)) {
        skipped += 1;
        continue;
      }
      kept.push({ file: item.file, relPath });
      totalBytes += item.file.size || 0;
    }

    if (kept.length === 0) {
      state.stagedUpload = null;
      els.stagedBar.classList.add("is-hidden");
      showError(
        els.intakeError,
        els.intakeErrorTitle,
        els.intakeErrorBody,
        "No scannable files found",
        "All selected entries were cache or object files. Choose a folder containing SKILL.md, scripts, or an archive."
      );
      return;
    }

    const firstSegment = kept[0].relPath.includes("/") ? kept[0].relPath.split("/")[0] : "";
    const label = kept.length === 1
      ? kept[0].relPath
      : (firstSegment ? `${firstSegment}/ (${kept.length} files)` : `${kept.length} files`);

    state.stagedUpload = { entries: kept, totalBytes, skippedCount: skipped, label };
    renderStagedUpload();

    if (kept.length > maxFiles) {
      showError(
        els.intakeError,
        els.intakeErrorTitle,
        els.intakeErrorBody,
        "Too many files selected",
        `Selected ${kept.length} files, above the ${maxFiles} file limit.`
      );
    } else if (totalBytes > maxBytes) {
      showError(
        els.intakeError,
        els.intakeErrorTitle,
        els.intakeErrorBody,
        "Upload exceeds limit",
        `Total staged size is ${formatBytes(totalBytes)}, exceeding the active ${formatBytes(maxBytes)} limit.`
      );
    }
  }

  function renderStagedUpload() {
    const staged = state.stagedUpload;
    if (!staged) {
      els.stagedBar.classList.add("is-hidden");
      return;
    }
    const maxBytes = state.health.max_upload_bytes;
    const maxFiles = state.health.max_upload_files;
    const pct = Math.min(100, Math.round((staged.totalBytes / maxBytes) * 100));
    const isOver = staged.totalBytes > maxBytes || staged.entries.length > maxFiles;
    const isWarn = !isOver && pct >= 75;

    els.stagedLabel.textContent = staged.label;
    els.stagedSizeText.textContent = `${formatBytes(staged.totalBytes)} / ${formatBytes(maxBytes)}`;
    els.uploadQuotaFill.style.width = `${pct}%`;
    els.uploadQuotaFill.classList.toggle("is-over", isOver);
    els.uploadQuotaFill.classList.toggle("is-warn", isWarn);
    els.uploadScanBtn.disabled = isOver || state.scanning;
    els.stagedSkippedNote.textContent = staged.skippedCount > 0
      ? `Skipped ${staged.skippedCount} cache or git object files.`
      : "Ready to scan.";
    els.stagedBar.classList.remove("is-hidden");
  }

  async function collectDroppedFiles(dataTransfer) {
    const items = Array.from(dataTransfer.items || []);
    const canReadEntries = items.some((item) => typeof item.webkitGetAsEntry === "function");
    if (!canReadEntries) {
      return Array.from(dataTransfer.files || []).map((file) => ({
        file,
        relPath: file.webkitRelativePath || file.name,
      }));
    }

    const collected = [];

    async function readEntry(entry, prefix) {
      if (!entry) {
        return;
      }
      if (entry.isFile) {
        const file = await new Promise((resolve, reject) => entry.file(resolve, reject));
        collected.push({ file, relPath: `${prefix}${entry.name}` });
        return;
      }
      if (entry.isDirectory) {
        const nextPrefix = `${prefix}${entry.name}/`;
        if (VOLATILE_DIRS.has(entry.name)) {
          return;
        }
        const reader = entry.createReader();
        while (true) {
          const batch = await new Promise((resolve, reject) => reader.readEntries(resolve, reject));
          if (!batch || batch.length === 0) {
            break;
          }
          for (const child of batch) {
            await readEntry(child, nextPrefix);
          }
        }
      }
    }

    for (const item of items) {
      const entry = item.webkitGetAsEntry ? item.webkitGetAsEntry() : null;
      if (entry) {
        await readEntry(entry, "");
      } else {
        const file = item.getAsFile ? item.getAsFile() : null;
        if (file) {
          collected.push({ file, relPath: file.name });
        }
      }
    }
    return collected;
  }

  function buildUploadFormData(entries, extraFields) {
    const fd = new FormData();
    for (const item of entries) {
      fd.append("files", item.file, item.file.name);
      fd.append("paths", item.relPath);
    }
    for (const [key, val] of Object.entries(extraFields || {})) {
      if (Array.isArray(val)) {
        for (const item of val) {
          if (item !== undefined && item !== null) {
            fd.append(key, String(item));
          }
        }
      } else if (val !== undefined && val !== null) {
        fd.append(key, String(val));
      }
    }
    return fd;
  }

  function formatAvailableSkills(items) {
    if (!Array.isArray(items) || items.length === 0) {
      return "";
    }
    return items
      .map((item) => {
        if (typeof item === "string") {
          return item;
        }
        if (item && typeof item === "object") {
          const name = item.slug || item.declared_name || item.id || "skill";
          return item.subpath && item.subpath !== "." ? `${name} (${item.subpath})` : name;
        }
        return String(item);
      })
      .join(", ");
  }

  async function parseApiError(response) {
    let message = `Request failed (${response.status}).`;
    let title = `Error ${response.status}`;
    let code = null;
    let data = null;
    try {
      data = await response.json();
      if (data && typeof data.code === "string") {
        code = data.code;
      }
      if (data && typeof data.error === "string") {
        message = data.error;
      }
      if (code === "rate_limit_exceeded") {
        title = "Rate limit reached";
      } else if (code === "payload_too_large") {
        title = "Payload too large";
      } else if (code === "validation_error") {
        title = "Invalid target";
      } else if (code === "unsafe_skill") {
        title = "Sanitization refused";
      } else if (code === "content_changed") {
        title = "Source content changed";
        message = "Source content changed since this scan. Run a fresh scan before previewing or downloading.";
      } else if (code === "preview_mismatch") {
        title = "Preview out of date";
        message = "Options or content changed since the last preview. Run Preview again or download with your current selection.";
      } else if (code === "multiple_skills") {
        title = "Multiple skills found";
        const availableText = formatAvailableSkills(data && data.available_skills);
        if (availableText && !message.includes(availableText)) {
          message = `${message} Available: ${availableText}.`;
        }
      }
    } catch {
      // Keep default HTTP message
    }
    return { title, message, code, data };
  }

  function announceScanComplete(report) {
    if (!els.scanStatusAnnouncer || !report) {
      return;
    }
    const verdict = String(report.verdict || "PASS");
    const score = Number(report.score || 0);
    const count = (report.findings || []).length;
    const text = `Scan complete: ${verdict}, risk score ${score} out of 100, ${count} findings.`;
    els.scanStatusAnnouncer.textContent = "";
    window.requestAnimationFrame(() => {
      els.scanStatusAnnouncer.textContent = text;
    });
  }

  function clearReport() {
    state.scanRequestSeq += 1;
    if (state.activeScanAbortController) {
      try {
        state.activeScanAbortController.abort();
      } catch {
        // Ignore abort cleanup issues
      }
      state.activeScanAbortController = null;
    }
    setScanning(false);
    closeExportMenu();
    state.lastScan = null;
    state.lastInput = null;
    state.lastPreview = null;
    state.exportCache = {};
    state.activeSeverity = "ALL";
    state.findingsQuery = "";
    state.findingsScope = null;
    state.findingsLimit = FINDINGS_PAGE_SIZE;
    state.selectedSkills = new Set();
    state.filesQuery = "";
    state.browserSkippedCount = 0;
    state.stagedUpload = null;

    els.findingsSearch.value = "";
    els.filesSearch.value = "";
    els.urlInput.value = "";
    els.urlStrict.checked = false;
    els.uploadStrict.checked = false;
    els.folderInput.value = "";
    els.fileInput.value = "";

    els.stagedBar.classList.add("is-hidden");
    els.dossier.classList.add("is-hidden");
    els.reuploadRecoveryBar.classList.add("is-hidden");
    els.sanitizeResult.classList.add("is-hidden");
    clearChildren(els.sanitizeResult);
    hideError(els.intakeError);
    hideError(els.sanitizeAlert);
    if (els.scanStatusAnnouncer) {
      els.scanStatusAnnouncer.textContent = "";
    }

    try {
      sessionStorage.removeItem(SESSION_STORAGE_KEY);
    } catch {
      // Ignore storage restrictions
    }

    if (state.activeSourceTab === "upload") {
      els.dropzone.focus();
    } else {
      els.urlInput.focus();
    }
  }

  async function executeScanRequest(url, fetchOptions, inputDescriptor) {
    const reqSeq = state.scanRequestSeq + 1;
    state.scanRequestSeq = reqSeq;
    if (state.activeScanAbortController) {
      try {
        state.activeScanAbortController.abort();
      } catch {
        // Ignore prior abort cleanup
      }
    }
    const controller = typeof AbortController === "function" ? new AbortController() : null;
    state.activeScanAbortController = controller;
    const requestOptions = controller
      ? { ...(fetchOptions || {}), signal: controller.signal }
      : fetchOptions;

    hideError(els.intakeError);
    hideError(els.sanitizeAlert);
    closeExportMenu();
    setScanning(true);
    try {
      const resp = await fetch(url, requestOptions);
      if (reqSeq !== state.scanRequestSeq) {
        return;
      }
      if (!resp.ok) {
        const err = await parseApiError(resp);
        if (reqSeq !== state.scanRequestSeq) {
          return;
        }
        showError(els.intakeError, els.intakeErrorTitle, els.intakeErrorBody, err.title, err.message);
        return;
      }
      const data = await resp.json();
      if (reqSeq !== state.scanRequestSeq) {
        return;
      }
      state.lastInput = inputDescriptor;
      state.lastScan = data;
      state.lastPreview = null;
      state.exportCache = {};
      state.browserSkippedCount = Number(inputDescriptor.browserSkippedCount || 0);
      state.activeSeverity = "ALL";
      state.findingsQuery = "";
      state.findingsScope = null;
      state.findingsLimit = FINDINGS_PAGE_SIZE;
      state.filesQuery = "";
      els.findingsSearch.value = "";
      els.filesSearch.value = "";
      renderDossier(data, inputDescriptor.strict);
      cleanUrlParams();
      saveSessionState();
      announceScanComplete(data.report);
      els.dossier.scrollIntoView({ behavior: "smooth", block: "start" });
      els.reportTitle.focus({ preventScroll: true });
    } catch (err) {
      if (reqSeq !== state.scanRequestSeq || (err && err.name === "AbortError")) {
        return;
      }
      showError(
        els.intakeError,
        els.intakeErrorTitle,
        els.intakeErrorBody,
        "Network error",
        err && err.message ? err.message : "Unable to reach the scanner backend."
      );
    } finally {
      if (state.activeScanAbortController === controller) {
        state.activeScanAbortController = null;
      }
      if (reqSeq === state.scanRequestSeq) {
        setScanning(false);
      }
    }
  }

  function fileMatchesSubpath(filePath, subpath) {
    if (!subpath || subpath === ".") {
      return true;
    }
    return filePath === subpath || filePath.startsWith(`${subpath}/`);
  }

  function deriveRepoBundleName(source) {
    const raw = String(source || "").trim();
    if (raw.includes("github.com/")) {
      const parts = raw.split("github.com/")[1].split("/").filter(Boolean);
      if (parts.length >= 2) {
        return parts[1];
      }
    }
    if (raw.startsWith("upload:")) {
      const afterPrefix = raw.replace(/^upload:\s*/, "").trim();
      if (/^\d+\s+files?$/i.test(afterPrefix)) {
        return "";
      }
      let tail = afterPrefix.split(/[ (/]/)[0] || "";
      for (const suffix of [".tar.gz", ".tgz", ".zip"]) {
        if (tail.toLowerCase().endsWith(suffix)) {
          tail = tail.slice(0, -suffix.length);
          break;
        }
      }
      return tail;
    }
    if (raw.startsWith("demo:")) {
      return raw.replace(/^demo:\s*/, "").trim();
    }
    return "";
  }

  function deriveRepoDisplayName(source) {
    return deriveRepoBundleName(source) || "Skill bundle";
  }

  function getReportExportSlug(report, summary) {
    const detectedSkills = (summary && summary.detected_skills) || [];
    if (detectedSkills.length > 1) {
      return safeFilenameSlug(deriveRepoBundleName(report && report.source) || "skill-scan");
    }
    if (detectedSkills.length === 1) {
      const single = detectedSkills[0];
      const singleName =
        (single && single.slug) ||
        (report && report.review_brief && report.review_brief.skill_name) ||
        (report && report.declared_capabilities && report.declared_capabilities.name) ||
        deriveRepoBundleName(report && report.source);
      return safeFilenameSlug(singleName || "skill-scan");
    }
    const fallbackName =
      (report && report.review_brief && report.review_brief.skill_name) ||
      (report && report.declared_capabilities && report.declared_capabilities.name) ||
      deriveRepoBundleName(report && report.source);
    return safeFilenameSlug(fallbackName || "skill-scan");
  }

  function formatNameList(names) {
    if (names.length === 0) {
      return "";
    }
    if (names.length <= 3) {
      return names.join(", ");
    }
    return `${names.slice(0, 3).join(", ")} +${names.length - 3} more`;
  }

  function renderVerdictSheet(report, summary, isStrict) {
    const verdict = String(report.verdict || "PASS");
    const verdictSlug = verdict.toLowerCase();
    const score = Number(report.score || 0);
    const detectedSkills = (summary && summary.detected_skills) || [];
    const repoLevelCount = Number((summary && summary.repo_level_finding_count) || 0);
    const hasCritical = (report.findings || []).some((f) => f.severity === "CRITICAL");

    els.verdictSheet.className = `verdict-sheet is-${verdictSlug}`;
    els.verdictStamp.textContent = `FINAL VERDICT: ${verdict}`;
    els.verdictStamp.className = `verdict-stamp is-${verdictSlug}`;
    els.exitBadge.textContent = `Exit ${report.exit_code}`;
    els.strictBadge.classList.toggle("is-hidden", !isStrict);

    let reasonText = "";
    if (verdict === "BLOCK") {
      if (score < 70) {
        if (hasCritical) {
          reasonText = "Blocked by a CRITICAL finding, even though the score is under 70.";
        } else if (isStrict) {
          reasonText = "Blocked because Strict mode treats warning-band scores (20–69) as BLOCK.";
        } else {
          reasonText = "Blocked by a CRITICAL finding, even though the score is under 70.";
        }
      } else {
        reasonText = "Blocked because the weighted risk score reached 70 or higher.";
      }
    } else if (verdict === "WARN") {
      reasonText = score < 20
        ? "Flagged for review because a HIGH or MEDIUM finding needs a look (score under 20)."
        : "Flagged for review because the weighted risk score is in the 20–69 warning band.";
    }
    if (els.verdictReason) {
      els.verdictReason.textContent = reasonText;
      els.verdictReason.classList.toggle("is-hidden", !reasonText);
    }

    if (detectedSkills.length > 1) {
      const bundleName = deriveRepoDisplayName(report.source);
      const zeroFindingSkills = detectedSkills.filter((s) => Number(s.finding_count || 0) === 0);
      const flaggedSkills = detectedSkills.filter((s) => Number(s.finding_count || 0) > 0);
      els.reportTitle.textContent = `${bundleName} (${detectedSkills.length} skills)`;

      const parts = [];
      parts.push(`${zeroFindingSkills.length} clean skill${zeroFindingSkills.length === 1 ? "" : "s"}`);
      if (flaggedSkills.length > 0) {
        const flaggedNames = formatNameList(flaggedSkills.map((s) => s.slug));
        parts.push(`${flaggedSkills.length} skill${flaggedSkills.length === 1 ? "" : "s"} with findings (${flaggedNames})`);
      }
      if (repoLevelCount > 0) {
        parts.push(`${repoLevelCount} repo-level finding${repoLevelCount === 1 ? "" : "s"} outside skill folders`);
      }
      els.reportPurpose.textContent = `${parts.join(", ")}. Select skills below to clean and export.`;
    } else {
      const skillName = report.declared_capabilities && report.declared_capabilities.name;
      els.reportTitle.textContent = skillName ? `${skillName} scan report` : "Scan report";
      els.reportPurpose.textContent = (report.review_brief && report.review_brief.declared_summary) || "No description in SKILL.md.";
    }
    els.verdictScopeNote.classList.toggle("is-hidden", verdict !== "PASS");

    els.scoreValue.textContent = String(score);
    els.gaugeNeedle.style.left = `${Math.max(0, Math.min(100, score))}%`;
    els.riskGauge.setAttribute("aria-label", `Weighted risk score ${score} out of 100 (${verdict})`);
  }

  function renderDossier(payload, isStrict, preserveSelection) {
    const report = payload.report;
    const summary = payload.summary;
    const detectedSkills = summary.detected_skills || [];
    const repoLevelCount = Number(summary.repo_level_finding_count || 0);

    els.dossier.classList.remove("is-hidden");
    renderVerdictSheet(report, summary, isStrict);

    els.metaSource.textContent = report.source;
    els.metaSource.title = report.resolved_source || report.source || "";
    els.metaSha.textContent = formatShortSha(report.bundle_sha256);
    els.metaSha.title = report.bundle_sha256 || "";

    const serverTruncated = Number(report.truncated_files || 0);
    const browserSkipped = Number(state.browserSkippedCount || 0);
    const skipParts = [];
    if (browserSkipped > 0) {
      skipParts.push(`${browserSkipped} filtered locally`);
    }
    if (serverTruncated > 0) {
      skipParts.push(`${serverTruncated} capped on server`);
    }
    els.metaFiles.textContent = skipParts.length > 0
      ? `${report.file_count} files (${skipParts.join(", ")})`
      : `${report.file_count} files`;

    if (browserSkipped > 0 || serverTruncated > 0) {
      const noteParts = [];
      if (browserSkipped > 0) {
        noteParts.push(`${browserSkipped} cache or git object file${browserSkipped === 1 ? "" : "s"} filtered in browser before upload`);
      }
      if (serverTruncated > 0) {
        noteParts.push(`${serverTruncated} file${serverTruncated === 1 ? "" : "s"} skipped by server inspection cap`);
      }
      els.coverageNote.textContent = `Inspection coverage: ${noteParts.join("; ")}.`;
      els.coverageNote.classList.remove("is-hidden");
    } else {
      els.coverageNote.textContent = "";
      els.coverageNote.classList.add("is-hidden");
    }

    els.metaTimestamp.textContent = formatUtcTimestamp(report.scanned_at);
    els.metaTimestamp.title = report.scanned_at || "";
    els.metaLatency.textContent = `${summary.duration_ms} ms`;
    els.metaVersion.textContent = `v${report.scanner_version}`;

    if (!preserveSelection) {
      initMultiSkillSelection(detectedSkills);
    }
    renderSkillsSection(detectedSkills, repoLevelCount);
    renderTelemetry(report, summary);
    renderCapabilityDiff(report.capability_diff || []);
    renderSeverityFilterBar(report, summary.severity_counts || {});
    renderFindingsList();
    renderFilesTable();
    renderReviewBrief(report.review_brief || {});
    configureSanitizePanel(detectedSkills);
  }

  function getSkillId(skill) {
    if (!skill) {
      return "";
    }
    const rawId = skill.id && skill.id !== "." ? skill.id : "";
    return rawId || skill.slug || "";
  }

  function isRestoredUploadWithoutFiles() {
    const report = state.lastScan && state.lastScan.report;
    const input = state.lastInput;
    const isUpload = Boolean(
      (input && input.mode === "upload") ||
      (report && String(report.source || "").startsWith("upload:"))
    );
    if (!isUpload) {
      return false;
    }
    return !(input && Array.isArray(input.uploadEntries) && input.uploadEntries.length > 0);
  }

  function initMultiSkillSelection(detectedSkills) {
    state.selectedSkills = new Set();
    if (!detectedSkills || detectedSkills.length <= 1) {
      return;
    }
    const zeroFinding = detectedSkills.filter((s) => Number(s.finding_count || 0) === 0);
    const defaults = zeroFinding.length > 0
      ? zeroFinding
      : detectedSkills.filter((s) => (s.status || "clean") === "clean");
    for (const s of defaults) {
      state.selectedSkills.add(getSkillId(s));
    }
  }

  function isRestoredUrlWithoutFetchUrl() {
    const input = state.lastInput;
    if (!input || input.mode !== "url") {
      return false;
    }
    return Boolean(input.hasUnpersistedQuery && !input.fetchUrl);
  }

  function syncSelectionUi(detectedSkills) {
    const selectedCount = state.selectedSkills.size;
    const needsReupload = isRestoredUploadWithoutFiles();
    const needsUrlReentry = isRestoredUrlWithoutFetchUrl();
    const needsRecovery = needsReupload || needsUrlReentry;
    const hasSkills = Boolean(detectedSkills && detectedSkills.length > 0);

    els.reuploadRecoveryBar.classList.toggle("is-hidden", !needsRecovery || !hasSkills);
    if (needsRecovery && hasSkills) {
      const recoveryText = els.reuploadRecoveryBar.querySelector(".reupload-recovery-text");
      if (recoveryText) {
        recoveryText.textContent = needsUrlReentry
          ? "URL query parameters aren't saved across page refreshes. Re-enter the full URL above to build a clean .zip."
          : "Local files aren't saved across page refreshes. Re-upload your folder or archive to build a clean .zip.";
      }
      if (els.reuploadRecoverBtn) {
        els.reuploadRecoverBtn.textContent = needsUrlReentry ? "Re-enter URL" : "Re-upload files";
      }
    }

    if (!hasSkills) {
      els.sanitizePreviewBtn.disabled = true;
      els.sanitizeDownloadBtn.disabled = true;
      els.jumpSanitizeBtn.textContent = "Clean to .zip";
      return;
    }
    if (detectedSkills.length > 1) {
      els.jumpSanitizeBtn.textContent = selectedCount > 0
        ? `Clean ${selectedCount} skill${selectedCount === 1 ? "" : "s"} to .zip`
        : "Clean to .zip";
      els.sanitizePreviewBtn.disabled = needsRecovery || selectedCount === 0;
      els.sanitizeDownloadBtn.disabled = needsRecovery || selectedCount === 0;
      els.sanitizePreviewBtn.textContent = "Preview .zip";
      els.sanitizeDownloadBtn.textContent = selectedCount > 0
        ? `Download ${selectedCount} (.zip)`
        : "Download selected (.zip)";

      const multiOpt = els.sanitizeSkillSelect.querySelector('option[value="__selected__"]');
      if (multiOpt) {
        multiOpt.textContent = `Selected skills (${selectedCount} of ${detectedSkills.length})`;
      }
    } else {
      els.jumpSanitizeBtn.textContent = "Clean to .zip";
      els.sanitizePreviewBtn.disabled = needsRecovery;
      els.sanitizeDownloadBtn.disabled = needsRecovery;
      els.sanitizePreviewBtn.textContent = "Preview changes";
      els.sanitizeDownloadBtn.textContent = "Download clean .zip";
    }
  }

  function renderSkillsSection(detectedSkills, repoLevelCount) {
    clearChildren(els.skillsGrid);
    if (!detectedSkills || detectedSkills.length === 0) {
      els.cleanCard.classList.add("is-hidden");
      els.multiSkillBlock.classList.add("is-hidden");
      els.singleSkillBlock.classList.add("is-hidden");
      els.reuploadRecoveryBar.classList.add("is-hidden");
      return;
    }

    els.cleanCard.classList.remove("is-hidden");
    if (detectedSkills.length === 1) {
      els.multiSkillBlock.classList.add("is-hidden");
      els.singleSkillBlock.classList.remove("is-hidden");
      els.singleSkillBadge.textContent = detectedSkills[0].slug || "SKILL.md";
      syncSelectionUi(detectedSkills);
      return;
    }

    els.singleSkillBlock.classList.add("is-hidden");
    els.multiSkillBlock.classList.remove("is-hidden");
    const cleanCount = detectedSkills.filter((s) => Number(s.finding_count || 0) === 0).length;
    const flaggedCount = detectedSkills.length - cleanCount;
    els.skillsSummaryLabel.textContent = flaggedCount > 0
      ? `${cleanCount} clean · ${flaggedCount} with findings`
      : `${cleanCount} clean`;

    if (repoLevelCount > 0) {
      els.skillsRepoBar.classList.remove("is-hidden");
      els.skillsRepoNote.textContent = `${repoLevelCount} repo-level finding${repoLevelCount === 1 ? "" : "s"} (hooks, configs, tests), stripped automatically when cleaning.`;
      els.filterRepoFindingsBtn.textContent = `View repo-level findings (${repoLevelCount})`;
    } else {
      els.skillsRepoBar.classList.add("is-hidden");
    }

    const slugCounts = new Map();
    for (const skill of detectedSkills) {
      const slug = skill.slug || "";
      slugCounts.set(slug, (slugCounts.get(slug) || 0) + 1);
    }

    for (const skill of detectedSkills) {
      const count = Number(skill.finding_count || 0);
      const skillId = getSkillId(skill);
      const hasDupSlug = (slugCounts.get(skill.slug || "") || 0) > 1;
      const isSelected = state.selectedSkills.has(skillId);
      const card = el("div", `skill-item${isSelected ? " is-selected" : ""}`);

      const label = el("label", "skill-item-check");
      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.checked = isSelected;
      const ariaName = skill.subpath && skill.subpath !== "." ? `${skill.slug} (${skill.subpath})` : skill.slug;
      checkbox.setAttribute("aria-label", `Include ${ariaName}`);
      checkbox.addEventListener("change", () => {
        if (checkbox.checked) {
          state.selectedSkills.add(skillId);
        } else {
          state.selectedSkills.delete(skillId);
        }
        card.classList.toggle("is-selected", checkbox.checked);
        syncSelectionUi(detectedSkills);
        syncPreviewStaleState();
        saveSessionState();
      });
      label.appendChild(checkbox);
      const textWrap = el("span", "skill-item-text");
      const slugSpan = el("span", "skill-slug", skill.slug);
      slugSpan.title = skill.subpath || skill.slug;
      textWrap.appendChild(slugSpan);
      if (hasDupSlug && skill.subpath && skill.subpath !== ".") {
        textWrap.appendChild(el("span", "skill-subpath mono-text", skill.subpath));
      }
      label.appendChild(textWrap);
      card.appendChild(label);

      if (count === 0) {
        card.appendChild(el("span", "skill-badge is-clean", "Clean"));
      } else {
        const badgeClass = skill.status === "block"
          ? "is-block"
          : (skill.status === "warn" ? "is-warn" : "is-low");
        const prefix = skill.status === "block"
          ? "Block"
          : (skill.status === "warn" ? "Warn" : "Low");
        const badgeBtn = el("button", `skill-badge ${badgeClass} skill-badge-btn`, `${prefix} (${count})`);
        badgeBtn.type = "button";
        badgeBtn.title = `Filter findings in ${skill.subpath}`;
        badgeBtn.addEventListener("click", () => {
          state.findingsScope = {
            mode: "subpath",
            subpath: skill.subpath,
            label: skill.subpath,
          };
          state.findingsLimit = FINDINGS_PAGE_SIZE;
          renderFindingsList();
          saveSessionState();
          els.findingsSection.scrollIntoView({ behavior: "smooth", block: "start" });
        });
        card.appendChild(badgeBtn);
      }

      els.skillsGrid.appendChild(card);
    }

    syncSelectionUi(detectedSkills);
  }

  function renderTelemetry(report, summary) {
    const findings = report.findings || [];
    const sevCounts = summary.severity_counts || {};
    const catCounts = summary.category_counts || {};
    const surfCounts = summary.surface_counts || {};
    const totalFindings = findings.length;

    els.telemetryTotal.textContent = `${totalFindings} finding${totalFindings === 1 ? "" : "s"}`;

    clearChildren(els.severityBars);
    const maxCount = Math.max(1, ...SEVERITY_ORDER.map((sev) => Number(sevCounts[sev] || 0)));
    for (const sev of SEVERITY_ORDER) {
      const count = Number(sevCounts[sev] || 0);
      const row = el("button", "sev-row sev-row-btn");
      row.type = "button";
      row.setAttribute("aria-label", `Filter findings by ${sev} (${count})`);
      row.title = `Show ${sev} findings (${count})`;
      row.appendChild(el("span", "sev-name", sev));
      const track = el("div", "sev-track");
      const fill = el("div", `sev-fill sev-${sev}`);
      fill.style.width = count > 0 ? `${Math.max(6, Math.round((count / maxCount) * 100))}%` : "0%";
      track.appendChild(fill);
      row.appendChild(track);
      row.appendChild(el("span", "sev-num", String(count)));
      row.addEventListener("click", () => {
        state.activeSeverity = sev;
        state.findingsLimit = FINDINGS_PAGE_SIZE;
        for (const sibling of els.severityFilterBar.querySelectorAll(".filter-pill")) {
          sibling.classList.toggle("is-active", sibling.dataset.sev === sev);
        }
        renderFindingsList();
        saveSessionState();
        els.findingsSection.scrollIntoView({ behavior: "smooth", block: "start" });
      });
      els.severityBars.appendChild(row);
    }

    clearChildren(els.categoryPills);
    const catEntries = Object.entries(catCounts).sort((a, b) => b[1] - a[1]);
    if (catEntries.length === 0) {
      els.categoryPills.appendChild(el("span", "tag-pill", "None triggered"));
    } else {
      for (const [cat, count] of catEntries) {
        els.categoryPills.appendChild(el("span", "tag-pill", `${cat}: ${count}`));
      }
    }

    clearChildren(els.surfaceBar);
    clearChildren(els.surfacePills);
    const surfEntries = Object.entries(surfCounts).sort((a, b) => b[1] - a[1]);
    const totalFiles = surfEntries.reduce((acc, pair) => acc + Number(pair[1] || 0), 0) || 1;
    for (const [surf, count] of surfEntries) {
      const seg = el("div", `surface-segment surface-${surf}`);
      seg.style.width = `${(Number(count) / totalFiles) * 100}%`;
      seg.title = `${surf}: ${count}`;
      els.surfaceBar.appendChild(seg);
      els.surfacePills.appendChild(el("span", "tag-pill", `${surf}: ${count}`));
    }
  }

  function renderCapabilityDiff(rows) {
    clearChildren(els.capDiffTbody);
    let mismatches = 0;
    for (const row of rows) {
      if (row.status === "mismatch") {
        mismatches += 1;
      }
      const tr = el("tr");
      const dimTd = el("td", "", row.dimension);
      dimTd.setAttribute("data-label", "Check");
      tr.appendChild(dimTd);
      const declTd = el("td", "mono-text cap-val", row.declared);
      declTd.setAttribute("data-label", "Claimed");
      tr.appendChild(declTd);
      const obsTd = el("td", "mono-text cap-val", row.observed);
      obsTd.setAttribute("data-label", "Observed");
      tr.appendChild(obsTd);
      const statusTd = el("td");
      statusTd.setAttribute("data-label", "Result");
      statusTd.appendChild(el("span", `status-badge status-${row.status}`, formatStatusLabel(row.status)));
      tr.appendChild(statusTd);
      els.capDiffTbody.appendChild(tr);
    }
    els.capMismatchCount.textContent = `${mismatches} mismatch${mismatches === 1 ? "" : "es"}`;
  }

  function renderSeverityFilterBar(report, sevCounts) {
    clearChildren(els.severityFilterBar);
    const total = (report.findings || []).length;
    const buttons = [{ key: "ALL", label: `All (${total})` }];
    for (const sev of SEVERITY_ORDER) {
      buttons.push({ key: sev, label: `${sev} (${Number(sevCounts[sev] || 0)})` });
    }
    for (const item of buttons) {
      const btn = el("button", `filter-pill${state.activeSeverity === item.key ? " is-active" : ""}`, item.label);
      btn.type = "button";
      btn.dataset.sev = item.key;
      btn.addEventListener("click", () => {
        state.activeSeverity = item.key;
        state.findingsLimit = FINDINGS_PAGE_SIZE;
        for (const sibling of els.severityFilterBar.querySelectorAll(".filter-pill")) {
          sibling.classList.remove("is-active");
        }
        btn.classList.add("is-active");
        renderFindingsList();
        saveSessionState();
      });
      els.severityFilterBar.appendChild(btn);
    }
  }

  function syncFindingsToggleAllBtn() {
    const cards = Array.from(els.findingsContainer.querySelectorAll("details.finding-card"));
    if (cards.length === 0) {
      els.findingsToggleAllBtn.classList.add("is-hidden");
      return;
    }
    els.findingsToggleAllBtn.classList.remove("is-hidden");
    const anyOpen = cards.some((card) => card.open);
    els.findingsToggleAllBtn.textContent = anyOpen ? "Collapse all" : "Expand all";
  }

  function renderFindingsList() {
    clearChildren(els.findingsContainer);
    const report = state.lastScan ? state.lastScan.report : null;
    const summary = state.lastScan ? state.lastScan.summary : null;
    if (!report) {
      return;
    }
    const allFindings = report.findings || [];
    const detectedSkills = (summary && summary.detected_skills) || [];
    const query = state.findingsQuery.trim().toLowerCase();

    els.findingsControls.classList.toggle("is-hidden", allFindings.length === 0);

    if (state.findingsScope) {
      els.findingsScopeBar.classList.remove("is-hidden");
      els.findingsScopeLabel.textContent = `Showing findings for: ${state.findingsScope.label}`;
    } else {
      els.findingsScopeBar.classList.add("is-hidden");
    }

    const filtered = allFindings.filter((f) => {
      if (state.findingsScope) {
        if (state.findingsScope.mode === "subpath" && !fileMatchesSubpath(f.file, state.findingsScope.subpath)) {
          return false;
        }
        if (state.findingsScope.mode === "repo") {
          const insideAnySkill = detectedSkills.some((s) => fileMatchesSubpath(f.file, s.subpath));
          if (insideAnySkill) {
            return false;
          }
        }
      }
      if (state.activeSeverity !== "ALL" && f.severity !== state.activeSeverity) {
        return false;
      }
      if (!query) {
        return true;
      }
      const haystack = `${f.rule_id} ${f.category} ${f.file} ${f.message} ${f.snippet} ${f.remediation}`.toLowerCase();
      return haystack.includes(query);
    });

    const sorted = [...filtered].sort((a, b) => {
      const sevDiff = SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity);
      if (sevDiff !== 0) {
        return sevDiff;
      }
      const weightDiff = Number(b.weight || 0) - Number(a.weight || 0);
      if (weightDiff !== 0) {
        return weightDiff;
      }
      const fileDiff = String(a.file || "").localeCompare(String(b.file || ""));
      if (fileDiff !== 0) {
        return fileDiff;
      }
      return Number(a.line || 0) - Number(b.line || 0);
    });

    const totalMatching = sorted.length;
    const limit = Math.max(FINDINGS_PAGE_SIZE, Number(state.findingsLimit || FINDINGS_PAGE_SIZE));
    const visibleFindings = sorted.slice(0, limit);
    const remaining = totalMatching - visibleFindings.length;

    if (allFindings.length === 0) {
      els.findingsCountLabel.textContent = "0 findings";
    } else if (remaining > 0) {
      els.findingsCountLabel.textContent = totalMatching === allFindings.length
        ? `${visibleFindings.length} of ${allFindings.length} shown`
        : `Showing ${visibleFindings.length} of ${totalMatching} matching (${allFindings.length} total)`;
    } else {
      els.findingsCountLabel.textContent = `${totalMatching} of ${allFindings.length} shown`;
    }

    if (allFindings.length === 0) {
      const cleanCard = el("div", "clean-state-card");
      cleanCard.appendChild(el("strong", "", "No issues found"));
      cleanCard.appendChild(
        el("p", "", `Statically scanned ${report.file_count} file${report.file_count === 1 ? "" : "s"} without executing code. No prompt injection, hidden scripts, secret leaks, or hook tampering turned up.`)
      );
      els.findingsContainer.appendChild(cleanCard);
      syncFindingsToggleAllBtn();
      return;
    }

    if (totalMatching === 0) {
      const emptyCard = el("div", "clean-state-card");
      emptyCard.appendChild(el("strong", "", "No matching findings"));
      emptyCard.appendChild(el("p", "", "Clear the search box or pick All to see every finding."));
      els.findingsContainer.appendChild(emptyCard);
      syncFindingsToggleAllBtn();
      return;
    }

    if (allFindings.length > 0 && report.findings_minimized) {
      const minBanner = el("div", "findings-minimized-banner");
      minBanner.setAttribute("role", "status");
      minBanner.appendChild(
        el(
          "span",
          "",
          "Finding details aren't saved across page refreshes. Run a fresh scan to view full messages and code snippets."
        )
      );
      if (!isRestoredUploadWithoutFiles() && !isRestoredUrlWithoutFetchUrl()) {
        const rescanBtn = el("button", "btn btn-secondary btn-compact", "Run fresh scan");
        rescanBtn.type = "button";
        rescanBtn.addEventListener("click", rescanCurrentTarget);
        minBanner.appendChild(rescanBtn);
      }
      els.findingsContainer.appendChild(minBanner);
    }

    const defaultExpandAll = visibleFindings.length <= 3;
    for (const f of visibleFindings) {
      const card = el("details", `finding-card sev-${f.severity}`);
      card.open = defaultExpandAll || f.severity === "CRITICAL" || f.severity === "HIGH";

      const summaryRow = el("summary", "finding-summary");
      const chevron = el("span", "finding-chevron", "▸");
      chevron.setAttribute("aria-hidden", "true");
      summaryRow.appendChild(chevron);
      summaryRow.appendChild(el("span", `sev-pill sev-${f.severity}`, f.severity));
      summaryRow.appendChild(el("span", "finding-rule", f.rule_id));
      const loc = f.line ? `${f.file}:${f.line}` : f.file;
      summaryRow.appendChild(el("span", "finding-location", loc));
      summaryRow.appendChild(el("span", "finding-summary-msg", f.message));
      summaryRow.appendChild(el("span", "finding-weight", `+${f.weight} pts`));
      card.appendChild(summaryRow);

      const body = el("div", "finding-body");
      const meta = el("div", "finding-meta");
      meta.appendChild(el("span", "tag-pill", f.category));
      body.appendChild(meta);
      body.appendChild(el("p", "finding-msg", f.message));
      if (f.snippet) {
        body.appendChild(el("pre", "finding-snippet", f.snippet));
      }
      if (f.remediation) {
        const remLine = el("p", "finding-remediation");
        remLine.appendChild(el("strong", "finding-fix-label", "Fix: "));
        remLine.appendChild(document.createTextNode(String(f.remediation)));
        body.appendChild(remLine);
      }

      card.appendChild(body);
      card.addEventListener("toggle", syncFindingsToggleAllBtn);
      els.findingsContainer.appendChild(card);
    }

    if (remaining > 0) {
      const moreWrap = el("div", "findings-more-bar");
      const moreBtn = el("button", "btn btn-secondary", `Show more findings (remaining ${remaining})`);
      moreBtn.type = "button";
      moreBtn.addEventListener("click", () => {
        state.findingsLimit = limit + FINDINGS_PAGE_SIZE;
        renderFindingsList();
      });
      moreWrap.appendChild(moreBtn);
      els.findingsContainer.appendChild(moreWrap);
    }
    syncFindingsToggleAllBtn();
  }

  function renderFilesTable() {
    clearChildren(els.filesTbody);
    const summary = state.lastScan ? state.lastScan.summary : null;
    if (!summary) {
      return;
    }
    const files = summary.files || [];
    const perFileFindings = summary.file_finding_counts || {};
    const q = state.filesQuery.trim().toLowerCase();

    els.filesTabCount.textContent = String(files.length);

    const visible = files.filter((entry) => {
      if (!q) {
        return true;
      }
      return `${entry.rel_path} ${entry.surface_type}`.toLowerCase().includes(q);
    });

    if (visible.length === 0) {
      const tr = el("tr");
      const td = el("td", "", "No scanned files match that filter.");
      td.colSpan = 5;
      tr.appendChild(td);
      els.filesTbody.appendChild(tr);
      return;
    }

    for (const entry of visible) {
      const tr = el("tr");
      tr.appendChild(el("td", "mono-text break-word", entry.rel_path));
      tr.appendChild(el("td", "mono-text", entry.surface_type));
      tr.appendChild(el("td", "mono-text", formatBytes(Number(entry.size_bytes || 0))));

      const flagCell = el("td");
      const count = Number(perFileFindings[entry.rel_path] || 0);
      if (count > 0) {
        flagCell.appendChild(el("span", "status-badge status-mismatch", `${count} finding${count === 1 ? "" : "s"}`));
      } else if (entry.is_binary) {
        flagCell.appendChild(el("span", "tag-pill", "binary"));
      } else {
        flagCell.appendChild(el("span", "status-badge status-match", "Clean"));
      }
      tr.appendChild(flagCell);
      tr.appendChild(el("td", "mono-text", String(entry.sha256 || "").slice(0, 14)));
      els.filesTbody.appendChild(tr);
    }
  }

  function renderReviewBrief(brief) {
    clearChildren(els.briefQuestions);
    clearChildren(els.briefExcerpts);

    const questions = brief.audit_questions || [];
    if (questions.length === 0) {
      els.briefQuestions.appendChild(el("li", "", "No extra review questions for this scan."));
    } else {
      for (const q of questions) {
        els.briefQuestions.appendChild(el("li", "", q));
      }
    }

    const excerpts = brief.sanitized_excerpts || [];
    if (excerpts.length === 0) {
      const msg = brief.excerpts_omitted
        ? "Text excerpts aren't persisted across page refreshes. Run a fresh scan to view them."
        : "No SKILL.md or text excerpts found.";
      els.briefExcerpts.appendChild(el("p", "muted-label", msg));
    } else {
      for (const item of excerpts) {
        const card = el("div", "excerpt-card");
        const header = el("header");
        header.appendChild(el("span", "", item.file || "SKILL.md"));
        if (item.notice) {
          header.appendChild(el("span", "excerpt-notice", item.notice));
        }
        card.appendChild(header);
        card.appendChild(el("pre", "", item.text || item.excerpt || "(empty snippet)"));
        els.briefExcerpts.appendChild(card);
      }
    }
  }

  function configureSanitizePanel(detectedSkills) {
    clearChildren(els.sanitizeSkillSelect);
    hideError(els.sanitizeAlert);
    state.lastPreview = null;
    els.sanitizeResult.classList.add("is-hidden");
    clearChildren(els.sanitizeResult);

    if (!detectedSkills || detectedSkills.length === 0) {
      const opt = el("option", "", "No SKILL.md detected in target");
      opt.value = "";
      els.sanitizeSkillSelect.appendChild(opt);
      els.sanitizeSkillSelect.disabled = true;
      els.sanitizePreviewBtn.disabled = true;
      els.sanitizeDownloadBtn.disabled = true;
      els.jumpSanitizeBtn.classList.add("is-hidden");
      return;
    }

    if (detectedSkills.length > 1) {
      const multiOpt = el("option", "", `Selected skills (${state.selectedSkills.size} of ${detectedSkills.length})`);
      multiOpt.value = "__selected__";
      els.sanitizeSkillSelect.appendChild(multiOpt);
    }

    for (const skill of detectedSkills) {
      const skillId = getSkillId(skill);
      const label = skill.subpath && skill.subpath !== "." ? `${skill.slug} (${skill.subpath})` : skill.slug;
      const opt = el("option", "", label);
      opt.value = skillId;
      els.sanitizeSkillSelect.appendChild(opt);
    }
    els.sanitizeSkillSelect.disabled = false;
    els.sanitizePreviewBtn.disabled = false;
    els.sanitizeDownloadBtn.disabled = false;
    els.jumpSanitizeBtn.classList.remove("is-hidden");
    syncSelectionUi(detectedSkills);
  }

  function getCurrentSanitizeOptions(overrideSkillNames) {
    const selectVal = els.sanitizeSkillSelect.value || "";
    const allowWarn = Boolean(els.sanitizeAllowWarn.checked);
    const expectedSha = (state.lastScan && state.lastScan.report && state.lastScan.report.bundle_sha256) || null;
    if (Array.isArray(overrideSkillNames)) {
      return {
        expectedSha,
        candidateIds: [...overrideSkillNames].map(String).sort(),
        skillName: null,
        allowWarn,
        multiSkillMode: true,
      };
    }
    const isSelectedMode = selectVal === "__selected__";
    const candidateIds = isSelectedMode
      ? Array.from(state.selectedSkills).map(String).sort()
      : (selectVal ? [selectVal] : []);
    return {
      expectedSha,
      candidateIds,
      skillName: isSelectedMode ? null : (selectVal || null),
      allowWarn,
      multiSkillMode: isSelectedMode,
    };
  }

  function arraysEqual(a, b) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) {
      return false;
    }
    for (let i = 0; i < a.length; i += 1) {
      if (a[i] !== b[i]) {
        return false;
      }
    }
    return true;
  }

  function isPreviewStale() {
    if (!state.lastPreview) {
      return false;
    }
    const current = getCurrentSanitizeOptions();
    return (
      current.expectedSha !== state.lastPreview.expectedSha ||
      current.allowWarn !== state.lastPreview.allowWarn ||
      current.multiSkillMode !== state.lastPreview.multiSkillMode ||
      current.skillName !== state.lastPreview.skillName ||
      !arraysEqual(current.candidateIds, state.lastPreview.candidateIds)
    );
  }

  function syncPreviewStaleState() {
    if (!els.sanitizeResult || els.sanitizeResult.classList.contains("is-hidden")) {
      return;
    }
    const previewDownloadBtn = document.getElementById("preview-download-btn");
    if (!previewDownloadBtn || !state.lastPreview) {
      return;
    }
    const stale = isPreviewStale();
    let banner = document.getElementById("preview-stale-banner");
    if (stale) {
      if (!banner) {
        banner = el(
          "div",
          "preview-stale-banner",
          "Preview is out of date. Your selection or warning setting changed. Run Preview again to update this .zip."
        );
        banner.id = "preview-stale-banner";
        banner.setAttribute("role", "status");
        els.sanitizeResult.insertBefore(banner, els.sanitizeResult.firstChild);
      }
      previewDownloadBtn.disabled = true;
    } else {
      if (banner) {
        banner.remove();
      }
      const needsRecovery = isRestoredUploadWithoutFiles() || isRestoredUrlWithoutFetchUrl();
      const detectedSkills = (state.lastScan && state.lastScan.summary && state.lastScan.summary.detected_skills) || [];
      previewDownloadBtn.disabled = needsRecovery || detectedSkills.length === 0;
    }
  }

  async function runSanitizeRequest(dryRun, overrideSkillNames, previewOptions) {
    const input = state.lastInput;
    if (!input) {
      return;
    }
    hideError(els.sanitizeAlert);
    if (input.mode === "upload" && (!input.uploadEntries || input.uploadEntries.length === 0)) {
      showError(
        els.sanitizeAlert,
        els.sanitizeAlertTitle,
        els.sanitizeAlertBody,
        "Re-upload required",
        "Re-upload the folder or archive to build a clean .zip after a page refresh."
      );
      return;
    }
    const activeFetchUrl =
      input.mode === "url"
        ? (input.fetchUrl || (input.hasUnpersistedQuery ? null : (input.url || input.displayUrl)))
        : null;
    if (input.mode === "url" && !activeFetchUrl) {
      showError(
        els.sanitizeAlert,
        els.sanitizeAlertTitle,
        els.sanitizeAlertBody,
        "Full URL required",
        "Re-enter the full URL (including query parameters) above to build a clean .zip after a page refresh."
      );
      return;
    }
    const selectVal = els.sanitizeSkillSelect.value || null;
    let skillNames = overrideSkillNames || null;
    let skillName = (previewOptions && previewOptions.skillName !== undefined)
      ? previewOptions.skillName
      : (selectVal === "__selected__" ? null : selectVal);
    if (skillNames) {
      skillName = null;
    } else if (selectVal === "__selected__" && !(previewOptions && previewOptions.skillName)) {
      skillNames = Array.from(state.selectedSkills);
    }
    if (skillNames && skillNames.length === 0) {
      showError(
        els.sanitizeAlert,
        els.sanitizeAlertTitle,
        els.sanitizeAlertBody,
        "No skills selected",
        "Check at least one skill in Skills in this repo before previewing or downloading."
      );
      return;
    }

    const allowWarn = (previewOptions && previewOptions.allowWarn !== undefined)
      ? Boolean(previewOptions.allowWarn)
      : Boolean(els.sanitizeAllowWarn.checked);
    const expectedSha = state.lastScan && state.lastScan.report && state.lastScan.report.bundle_sha256;
    const expectedPreviewDigest = (!dryRun && previewOptions && previewOptions.previewDigest)
      ? String(previewOptions.previewDigest)
      : null;
    const requestedOpts = dryRun ? getCurrentSanitizeOptions(overrideSkillNames) : null;

    els.sanitizePreviewBtn.disabled = true;
    els.sanitizeDownloadBtn.disabled = true;
    const previewDownloadBtn = els.sanitizeResult.querySelector("button");
    if (previewDownloadBtn) {
      previewDownloadBtn.disabled = true;
    }
    const activeBtn = dryRun ? els.sanitizePreviewBtn : els.sanitizeDownloadBtn;
    const origBtnText = activeBtn.textContent;
    activeBtn.textContent = dryRun ? "Previewing…" : "Building .zip…";

    try {
      let resp;
      if (input.mode === "url") {
        resp = await fetch(`${API_BASE}/sanitize/url`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            url: activeFetchUrl,
            skill_name: skillName,
            skill_names: skillNames,
            allow_warn: allowWarn,
            dry_run: dryRun,
            expected_bundle_sha256: expectedSha || undefined,
            expected_preview_digest: expectedPreviewDigest || undefined,
          }),
        });
      } else if (input.mode === "demo") {
        resp = await fetch(`${API_BASE}/sanitize/demo/${encodeURIComponent(input.demoId)}`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            skill_name: skillName,
            skill_names: skillNames,
            allow_warn: allowWarn,
            dry_run: dryRun,
            expected_bundle_sha256: expectedSha || undefined,
            expected_preview_digest: expectedPreviewDigest || undefined,
          }),
        });
      } else {
        const fd = buildUploadFormData(input.uploadEntries, {
          skill_name: skillName || undefined,
          skill_names: skillNames || undefined,
          allow_warn: allowWarn,
          dry_run: dryRun,
          expected_bundle_sha256: expectedSha || undefined,
          expected_preview_digest: expectedPreviewDigest || undefined,
        });
        resp = await fetch(`${API_BASE}/sanitize/upload`, {
          method: "POST",
          body: fd,
        });
      }

      if (!resp.ok) {
        const err = await parseApiError(resp);
        showError(els.sanitizeAlert, els.sanitizeAlertTitle, els.sanitizeAlertBody, err.title, err.message);
        if (err.code === "content_changed" && els.sanitizeAlertActions) {
          els.sanitizeAlertActions.classList.remove("is-hidden");
        }
        return;
      }

      if (dryRun) {
        const manifest = await resp.json();
        state.lastPreview = {
          previewDigest: manifest.preview_digest || null,
          expectedSha: (requestedOpts && requestedOpts.expectedSha) || manifest.bundle_sha256 || null,
          candidateIds: requestedOpts ? requestedOpts.candidateIds : [],
          skillName: requestedOpts ? requestedOpts.skillName : null,
          allowWarn: requestedOpts ? requestedOpts.allowWarn : allowWarn,
          multiSkillMode: requestedOpts ? requestedOpts.multiSkillMode : Boolean(manifest.multi_skill_mode),
        };
        renderSanitizePreview(manifest);
      } else {
        const blob = await resp.blob();
        const headerSkill = resp.headers.get("X-Skill-Scanner-Skill") || skillName || "skills";
        const postVerdict = resp.headers.get("X-Skill-Scanner-Verdict") || "PASS";
        const postScore = resp.headers.get("X-Skill-Scanner-Score") || "0";
        const keptCount = resp.headers.get("X-Skill-Scanner-Kept-Count") || "0";
        const strippedCount = resp.headers.get("X-Skill-Scanner-Stripped-Count") || "0";
        state.lastPreview = null;
        triggerDownload(`${safeFilenameSlug(headerSkill)}-sanitized.zip`, blob, "application/zip");
        renderDownloadedBanner(headerSkill, postVerdict, postScore, keptCount, strippedCount);
      }
    } catch (err) {
      showError(
        els.sanitizeAlert,
        els.sanitizeAlertTitle,
        els.sanitizeAlertBody,
        "Sanitize request failed",
        err && err.message ? err.message : "Network error while sanitizing bundle."
      );
    } finally {
      activeBtn.textContent = origBtnText;
      const detectedSkills = (state.lastScan && state.lastScan.summary && state.lastScan.summary.detected_skills) || [];
      syncSelectionUi(detectedSkills);
      syncPreviewStaleState();
    }
  }

  function renderDownloadedBanner(skillSlug, verdict, score, keptCount, strippedCount) {
    clearChildren(els.sanitizeResult);
    const strip = el("div", "sanitize-summary-strip");
    strip.appendChild(el("span", `verdict-stamp is-${String(verdict).toLowerCase()}`, `ZIP READY: ${verdict}`));
    strip.appendChild(el("span", "tag-pill", `score ${score}/100`));
    strip.appendChild(el("span", "tag-pill", `kept ${keptCount} file${keptCount === "1" ? "" : "s"}`));
    strip.appendChild(el("span", "tag-pill", `stripped ${strippedCount} item${strippedCount === "1" ? "" : "s"}`));
    els.sanitizeResult.appendChild(strip);
    els.sanitizeResult.appendChild(
      el("p", "muted-label", `Saved ${safeSlug(skillSlug)}-sanitized.zip after re-scanning the cleaned files.`)
    );
    els.sanitizeResult.classList.remove("is-hidden");
  }

  function buildPreviewGroup(titleText, countText, items, openByDefault) {
    const group = el("details", "preview-group");
    group.open = Boolean(openByDefault);
    const summaryRow = el("summary");
    summaryRow.appendChild(el("span", "preview-group-title", titleText));
    summaryRow.appendChild(el("span", "preview-group-count", countText));
    group.appendChild(summaryRow);

    const list = el("ul", "preview-group-list");
    for (const itemText of items) {
      list.appendChild(el("li", "mono-text break-word", itemText));
    }
    group.appendChild(list);
    return group;
  }

  function renderSanitizePreview(manifest) {
    clearChildren(els.sanitizeResult);
    const postVerdict = String(manifest.post_scan_verdict || "PASS");
    const preReport = state.lastScan && state.lastScan.report;
    const keptFiles = manifest.kept_files || [];
    const strippedItems = manifest.stripped_items || [];
    const included = manifest.included_skills || [];
    const includedIds = included.map((item) => (typeof item === "string" ? item : getSkillId(item))).filter(Boolean);
    const skipped = manifest.skipped_skills || [];

    const headerBar = el("div", "preview-header-bar");
    const headerMeta = el("div", "preview-header-meta");
    headerMeta.appendChild(el("span", `verdict-stamp is-${postVerdict.toLowerCase()}`, `POST-SCAN: ${postVerdict}`));
    if (preReport) {
      headerMeta.appendChild(
        el("span", "tag-pill", `${preReport.verdict} ${preReport.score}/100 -> ${postVerdict} ${manifest.post_scan_score}/100`)
      );
    } else {
      headerMeta.appendChild(el("span", "tag-pill", `score ${manifest.post_scan_score}/100`));
    }
    if (manifest.multi_skill_mode) {
      headerMeta.appendChild(el("span", "tag-pill", `${included.length} included · ${skipped.length} excluded · ${keptFiles.length} files`));
    } else {
      headerMeta.appendChild(el("span", "tag-pill", `${manifest.skill_name} · ${keptFiles.length} kept · ${manifest.stripped_count} removed`));
    }
    headerBar.appendChild(headerMeta);

    const directDownloadBtn = el("button", "btn btn-primary btn-compact", "Download previewed .zip");
    directDownloadBtn.id = "preview-download-btn";
    directDownloadBtn.type = "button";
    directDownloadBtn.addEventListener("click", () => {
      if (!state.lastPreview || isPreviewStale()) {
        syncPreviewStaleState();
        return;
      }
      const previewSnap = state.lastPreview;
      runSanitizeRequest(
        false,
        previewSnap.multiSkillMode ? previewSnap.candidateIds : undefined,
        {
          previewDigest: previewSnap.previewDigest,
          skillName: previewSnap.skillName,
          allowWarn: previewSnap.allowWarn,
        }
      );
    });
    headerBar.appendChild(directDownloadBtn);
    els.sanitizeResult.appendChild(headerBar);

    const cols = el("div", "sanitize-columns");

    const keptBox = el("div", "sanitize-box");
    const keptTitle = manifest.multi_skill_mode
      ? `Kept (${keptFiles.length} files across ${included.length} skills)`
      : `Kept (${keptFiles.length} files)`;
    keptBox.appendChild(el("h4", "", keptTitle));

    const keptScroll = el("div", "preview-scroll-box");
    if (keptFiles.length === 0) {
      keptScroll.appendChild(el("p", "muted-label", "No kept files in this preview."));
    } else if (manifest.multi_skill_mode) {
      const groupedKept = new Map();
      for (const path of keptFiles) {
        const groupKey = String(path).includes("/") ? String(path).split("/")[0] : "(root)";
        if (!groupedKept.has(groupKey)) {
          groupedKept.set(groupKey, []);
        }
        groupedKept.get(groupKey).push(path);
      }
      const expandKeptGroups = groupedKept.size <= 3;
      for (const [groupName, paths] of groupedKept.entries()) {
        keptScroll.appendChild(
          buildPreviewGroup(
            groupName,
            `${paths.length} file${paths.length === 1 ? "" : "s"}`,
            paths,
            expandKeptGroups
          )
        );
      }
    } else {
      const keptList = el("ul", "plain-list");
      for (const path of keptFiles) {
        keptList.appendChild(el("li", "mono-text break-word", path));
      }
      keptScroll.appendChild(keptList);
    }
    keptBox.appendChild(keptScroll);

    const cleanChanges = manifest.sanitized_files || [];
    if (cleanChanges.length > 0) {
      keptBox.appendChild(el("h4", "", `Cleaned in Markdown (${cleanChanges.length})`));
      const changeList = el("ul", "plain-list");
      for (const item of cleanChanges) {
        changeList.appendChild(el("li", "mono-text break-word", `${item.path}: ${(item.actions || []).join(", ")}`));
      }
      keptBox.appendChild(changeList);
    }

    const strippedBox = el("div", "sanitize-box");
    if (manifest.multi_skill_mode) {
      strippedBox.appendChild(el("h4", "", `Excluded skills (${skipped.length})`));
      if (skipped.length === 0) {
        strippedBox.appendChild(el("p", "muted-label", "All selected skills passed cleanup."));
      } else {
        const skipList = el("ul", "plain-list");
        for (const item of skipped) {
          const skipLabel = item.skill_name || item.slug || item.id || "skill";
          skipList.appendChild(el("li", "break-word", `${skipLabel}: ${item.reason}`));
        }
        strippedBox.appendChild(skipList);
      }
    }

    strippedBox.appendChild(el("h4", "", `Removed items (${strippedItems.length})`));
    const strippedScroll = el("div", "preview-scroll-box");
    if (strippedItems.length === 0) {
      strippedScroll.appendChild(el("p", "muted-label", "No hooks, binaries, or extra files needed removal."));
    } else {
      const groupedRemoved = new Map();
      for (const item of strippedItems) {
        const reasonKey = item.reason || "Removed";
        if (!groupedRemoved.has(reasonKey)) {
          groupedRemoved.set(reasonKey, []);
        }
        groupedRemoved.get(reasonKey).push(item.path);
      }
      const expandRemovedGroups = groupedRemoved.size <= 3;
      for (const [reason, paths] of groupedRemoved.entries()) {
        strippedScroll.appendChild(
          buildPreviewGroup(
            reason,
            `${paths.length} item${paths.length === 1 ? "" : "s"}`,
            paths,
            expandRemovedGroups
          )
        );
      }
    }
    strippedBox.appendChild(strippedScroll);

    cols.appendChild(keptBox);
    cols.appendChild(strippedBox);
    els.sanitizeResult.appendChild(cols);
    els.sanitizeResult.classList.remove("is-hidden");
    syncPreviewStaleState();
  }

  function buildStandaloneHtmlReport(payload) {
    const report = payload.report;
    const summary = payload.summary;
    const findings = report.findings || [];
    const capDiff = report.capability_diff || [];
    const verdict = escapeHtml(report.verdict);
    const verdictClass = String(report.verdict || "pass").toLowerCase();
    const exportSlug = getReportExportSlug(report, summary);
    const detectedSkills = (summary && summary.detected_skills) || [];
    const headerTitle = detectedSkills.length > 1
      ? `${exportSlug} (${detectedSkills.length} skills)`
      : `${exportSlug} scan report`;
    const title = escapeHtml(headerTitle);

    const capRowsHtml = capDiff
      .map(
        (row) =>
          `<tr><td>${escapeHtml(row.dimension)}</td><td><code>${escapeHtml(row.declared)}</code></td><td><code>${escapeHtml(row.observed)}</code></td><td><span class="pill ${escapeHtml(row.status)}">${escapeHtml(formatStatusLabel(row.status))}</span></td></tr>`
      )
      .join("");

    const findingsHtml = findings.length === 0
      ? `<div class="clean">No issues found across ${escapeHtml(report.file_count)} scanned files.</div>`
      : findings
          .map((f) => {
            const loc = f.line ? `${f.file}:${f.line}` : f.file;
            const snip = f.snippet ? `<pre>${escapeHtml(f.snippet)}</pre>` : "";
            const sevClass = escapeHtml(String(f.severity || "INFO").toLowerCase());
            return `<article class="finding sev-${sevClass}">
              <div class="fmeta">
                <span class="sev sev-${sevClass}">${escapeHtml(f.severity)}</span>
                <code>${escapeHtml(f.rule_id)}</code>
                <span class="cat">${escapeHtml(f.category)}</span>
                <span class="loc">${escapeHtml(loc)}</span>
                <span class="pts">+${escapeHtml(f.weight)} risk pts</span>
              </div>
              <p class="msg">${escapeHtml(f.message)}</p>
              ${snip}
              <p class="rem"><strong>Fix:</strong> ${escapeHtml(f.remediation)}</p>
            </article>`;
          })
          .join("");

    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>${escapeHtml(exportSlug)} | Skill Scanner Report | ${verdict} (${escapeHtml(report.score)}/100)</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif; background: #ffffff; color: #0f172a; margin: 0; padding: 2.5rem 1.25rem; line-height: 1.5; }
  .wrap { max-width: 880px; margin: 0 auto; }
  .masthead { border: 1px solid #cbd5e1; border-left: 4px solid #cbd5e1; border-radius: 8px; padding: 1.5rem; margin-bottom: 1.5rem; }
  .masthead.pass { border-left-color: #0e6b47; }
  .masthead.warn { border-left-color: #9a4d00; }
  .masthead.block { border-left-color: #b91c1c; }
  h1 { margin: 0.65rem 0 0.35rem; font-size: 1.5rem; font-weight: 650; letter-spacing: -0.02em; }
  h2 { margin: 1.75rem 0 0.75rem; font-size: 1rem; font-weight: 650; border-bottom: 1px solid #e2e8f0; padding-bottom: 0.4rem; }
  .stamp { display: inline-block; font-family: ui-monospace, monospace; font-size: 0.82rem; font-weight: 700; padding: 0.22rem 0.6rem; border-radius: 4px; border: 1px solid currentColor; }
  .stamp.pass { color: #0e6b47; background: #ecfdf5; border-color: #a7f3d0; }
  .stamp.warn { color: #9a4d00; background: #fffbeb; border-color: #fde68a; }
  .stamp.block { color: #b91c1c; background: #fef2f2; border-color: #fecaca; }
  .score { font-family: ui-monospace, monospace; font-size: 0.9rem; color: #475569; margin-left: 0.5rem; }
  .grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 0.75rem 1.25rem; margin-top: 1.15rem; padding-top: 1rem; border-top: 1px solid #e2e8f0; font-size: 0.84rem; }
  .cell { overflow-wrap: anywhere; }
  .cell-label { display: block; font-size: 0.75rem; color: #64748b; margin-bottom: 0.1rem; }
  code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  table { width: 100%; border-collapse: collapse; font-size: 0.84rem; }
  th, td { text-align: left; padding: 0.55rem 0.65rem; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
  th { background: #f6f7f9; color: #475569; font-size: 0.75rem; font-weight: 600; }
  .pill { font-family: ui-monospace, monospace; font-size: 0.74rem; font-weight: 600; padding: 0.14rem 0.42rem; border-radius: 4px; }
  .pill.match { color: #0e6b47; background: #ecfdf5; }
  .pill.confirm { color: #9a4d00; background: #fffbeb; }
  .pill.mismatch { color: #b91c1c; background: #fef2f2; }
  .finding { border: 1px solid #e2e8f0; border-left: 3px solid #94a3b8; border-radius: 6px; padding: 1rem 1.1rem; margin-bottom: 0.85rem; }
  .finding.sev-critical, .finding.sev-high { border-left-color: #b91c1c; }
  .finding.sev-medium { border-left-color: #9a4d00; }
  .finding.sev-low { border-left-color: #1d4ed8; }
  .fmeta { display: flex; align-items: center; gap: 0.5rem; flex-wrap: wrap; font-size: 0.8rem; margin-bottom: 0.5rem; }
  .sev { font-family: ui-monospace, monospace; font-size: 0.72rem; font-weight: 700; padding: 0.14rem 0.42rem; border-radius: 4px; }
  .sev.sev-critical, .sev.sev-high { color: #b91c1c; background: #fef2f2; }
  .sev.sev-medium { color: #9a4d00; background: #fffbeb; }
  .sev.sev-low { color: #1d4ed8; background: #eff6ff; }
  .sev.sev-info { color: #475569; background: #f6f7f9; }
  .cat { font-family: ui-monospace, monospace; font-size: 0.74rem; color: #475569; background: #f6f7f9; border: 1px solid #e2e8f0; padding: 0.12rem 0.42rem; border-radius: 4px; }
  .loc { font-family: ui-monospace, monospace; color: #1d4ed8; }
  .pts { margin-left: auto; color: #64748b; font-family: ui-monospace, monospace; font-size: 0.75rem; }
  .msg { margin: 0 0 0.55rem; font-weight: 500; font-size: 0.92rem; max-width: 72ch; }
  pre { background: #f6f7f9; border: 1px solid #e2e8f0; padding: 0.65rem 0.85rem; border-radius: 4px; white-space: pre-wrap; overflow-wrap: anywhere; font-size: 0.8rem; margin: 0 0 0.55rem; }
  .rem { color: #475569; font-size: 0.85rem; margin: 0; max-width: 72ch; }
  .rem strong { color: #0f172a; }
  .clean { background: #ecfdf5; border: 1px solid #a7f3d0; color: #0e6b47; padding: 0.9rem 1.05rem; border-radius: 6px; font-weight: 600; font-size: 0.9rem; }
</style>
</head>
<body>
  <div class="wrap">
    <div class="masthead ${escapeHtml(verdictClass)}">
      <div>
        <span class="stamp ${escapeHtml(verdictClass)}">${verdict}</span>
        <span class="score">Risk ${escapeHtml(report.score)}/100 · Exit ${escapeHtml(report.exit_code)}</span>
      </div>
      <h1>${title}</h1>
      <div class="grid">
        <div class="cell"><span class="cell-label">Source</span><code>${escapeHtml(report.source)}</code></div>
        <div class="cell"><span class="cell-label">Bundle SHA-256</span><code>${escapeHtml(report.bundle_sha256)}</code></div>
        <div class="cell"><span class="cell-label">Scanned (UTC)</span><code>${escapeHtml(formatUtcTimestamp(report.scanned_at))}</code></div>
        <div class="cell"><span class="cell-label">Files / Latency</span><code>${escapeHtml(report.file_count)} files / ${escapeHtml(summary.duration_ms)} ms</code></div>
      </div>
    </div>
    <h2>Findings (${escapeHtml(findings.length)})</h2>
    ${findingsHtml}
    <h2>What it claims vs. what it does</h2>
    <table>
      <thead><tr><th>Check</th><th>Claimed</th><th>Observed</th><th>Result</th></tr></thead>
      <tbody>${capRowsHtml}</tbody>
    </table>
  </div>
</body>
</html>\n`;
  }

  function getExportCacheKey() {
    const report = state.lastScan && state.lastScan.report;
    const sha = (report && report.bundle_sha256) || "scan";
    const strictFlag = Boolean(state.lastInput && state.lastInput.strict);
    return `${sha}:${strictFlag}`;
  }

  function getCachedExportText(format) {
    if (!state.lastScan) {
      return null;
    }
    const inlineExports = state.lastScan.exports;
    if (inlineExports && inlineExports[format] !== undefined && inlineExports[format] !== null) {
      if (format === "sarif" && typeof inlineExports.sarif === "object") {
        return `${JSON.stringify(inlineExports.sarif, null, 2)}\n`;
      }
      return String(inlineExports[format]);
    }
    const cacheKey = getExportCacheKey();
    const cached = state.exportCache[cacheKey];
    if (cached && typeof cached[format] === "string") {
      return cached[format];
    }
    return null;
  }

  async function fetchExport(format, triggerBtn) {
    const existing = getCachedExportText(format);
    if (existing !== null) {
      return existing;
    }
    if (!state.lastScan || !state.lastScan.report) {
      return null;
    }

    const origText = triggerBtn ? triggerBtn.textContent : "";
    if (triggerBtn) {
      triggerBtn.disabled = true;
      triggerBtn.textContent = "Exporting…";
    }
    try {
      const resp = await fetch(`${API_BASE}/export`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          report: state.lastScan.report,
          format,
        }),
      });
      if (!resp.ok) {
        const err = await parseApiError(resp);
        showError(els.intakeError, els.intakeErrorTitle, els.intakeErrorBody, err.title, err.message);
        return null;
      }
      const data = await resp.json();
      const text = format === "sarif" && data && data.sarif
        ? `${JSON.stringify(data.sarif, null, 2)}\n`
        : String((data && data.content) || "");
      const cacheKey = getExportCacheKey();
      if (!state.exportCache[cacheKey]) {
        state.exportCache[cacheKey] = {};
      }
      state.exportCache[cacheKey][format] = text;
      return text;
    } catch (err) {
      showError(
        els.intakeError,
        els.intakeErrorTitle,
        els.intakeErrorBody,
        "Export failed",
        err && err.message ? err.message : "Unable to export scan report."
      );
      return null;
    } finally {
      if (triggerBtn) {
        triggerBtn.disabled = false;
        triggerBtn.textContent = origText;
      }
    }
  }

  function rescanCurrentTarget() {
    const input = state.lastInput;
    if (!input) {
      return;
    }
    if (input.mode === "url") {
      const targetUrl = input.fetchUrl || (input.hasUnpersistedQuery ? null : (input.url || input.displayUrl));
      if (!targetUrl) {
        switchSourceTab("url");
        els.intakeCard.scrollIntoView({ behavior: "smooth", block: "start" });
        els.urlInput.focus({ preventScroll: true });
        els.urlInput.select();
        return;
      }
      const desc = buildUrlInputDescriptor(targetUrl, Boolean(input.strict));
      executeScanRequest(
        `${API_BASE}/scan/url`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url: desc.fetchUrl, strict: desc.strict }),
        },
        desc
      );
      return;
    }
    if (input.mode === "demo" && input.demoId) {
      const strictFlag = Boolean(input.strict);
      executeScanRequest(
        `${API_BASE}/scan/demo/${encodeURIComponent(input.demoId)}?strict=${strictFlag}`,
        { method: "POST" },
        { mode: "demo", demoId: input.demoId, strict: strictFlag }
      );
      return;
    }
    if (input.mode === "upload" && Array.isArray(input.uploadEntries) && input.uploadEntries.length > 0) {
      const strictFlag = Boolean(input.strict);
      const fd = buildUploadFormData(input.uploadEntries, { strict: strictFlag });
      executeScanRequest(
        `${API_BASE}/scan/upload`,
        { method: "POST", body: fd },
        {
          mode: "upload",
          uploadEntries: input.uploadEntries,
          strict: strictFlag,
          browserSkippedCount: Number(input.browserSkippedCount || 0),
        }
      );
      return;
    }
    switchSourceTab("upload");
    els.intakeCard.scrollIntoView({ behavior: "smooth", block: "start" });
    els.dropzone.focus({ preventScroll: true });
  }

  async function loadHealth() {
    try {
      const resp = await fetch(`${API_BASE}/health`);
      if (!resp.ok) {
        return;
      }
      const data = await resp.json();
      state.health = { ...state.health, ...data };
      const limitLabel = formatBytes(state.health.max_upload_bytes);
      clearChildren(els.healthPill);
      els.healthPill.appendChild(document.createTextNode(`v${state.health.scanner_version}`));
      els.healthPill.appendChild(el("span", "health-limit-suffix", ` · max ${limitLabel}`));
      els.uploadLimitNote.textContent = `Skips node_modules and .venv; keeps .git/hooks and .git/config. Max ${limitLabel}.`;
    } catch {
      els.healthPill.textContent = "Engine offline";
    }
  }

  function wireEvents() {
    els.themeToggle.addEventListener("click", () => {
      const current = document.documentElement.getAttribute("data-theme");
      applyTheme(current === "dark" ? "light" : "dark");
    });

    document.addEventListener("click", (evt) => {
      if (els.exportMenu && els.exportMenu.open && !els.exportMenu.contains(evt.target)) {
        closeExportMenu();
      }
    });

    document.addEventListener("keydown", (evt) => {
      if (evt.key === "Escape" && els.exportMenu && els.exportMenu.open) {
        const insideMenu = els.exportMenu.contains(document.activeElement);
        closeExportMenu(insideMenu);
        return;
      }
      if (
        evt.key === "/" &&
        !evt.metaKey &&
        !evt.ctrlKey &&
        !evt.altKey &&
        els.urlInput &&
        !["INPUT", "TEXTAREA", "SELECT"].includes((document.activeElement && document.activeElement.tagName) || "")
      ) {
        evt.preventDefault();
        switchSourceTab("url");
        els.urlInput.focus();
        els.urlInput.select();
      }
    });

    if (els.exportMenu && els.exportMenuTrigger) {
      const syncExportExpanded = () => {
        els.exportMenuTrigger.setAttribute("aria-expanded", els.exportMenu.open ? "true" : "false");
      };
      els.exportMenu.addEventListener("toggle", syncExportExpanded);
      els.exportMenuTrigger.addEventListener("click", () => {
        setTimeout(syncExportExpanded, 0);
      });
      els.exportMenuTrigger.addEventListener("keydown", (evt) => {
        if (evt.key === "ArrowDown") {
          evt.preventDefault();
          if (!els.exportMenu.open) {
            els.exportMenu.open = true;
            els.exportMenuTrigger.setAttribute("aria-expanded", "true");
          }
          const firstBtn = els.exportDropdownList && els.exportDropdownList.querySelector("button.dropdown-item");
          if (firstBtn) {
            firstBtn.focus();
          }
        }
      });
    }

    if (els.intakeErrorEditBtn) {
      els.intakeErrorEditBtn.addEventListener("click", () => {
        if (els.urlInput) {
          els.urlInput.focus();
        }
      });
    }

    els.tabUrl.addEventListener("click", () => switchSourceTab("url"));
    els.tabUpload.addEventListener("click", () => switchSourceTab("upload"));
    wireTablistKeyboard([els.tabUrl, els.tabUpload], (tabEl) => {
      switchSourceTab(tabEl === els.tabUpload ? "upload" : "url");
    });

    els.subtabFiles.addEventListener("click", () => switchSubTab("files"));
    els.subtabBrief.addEventListener("click", () => switchSubTab("brief"));
    wireTablistKeyboard([els.subtabFiles, els.subtabBrief], (tabEl) => {
      switchSubTab(tabEl === els.subtabBrief ? "brief" : "files");
    });

    els.findingsToggleAllBtn.addEventListener("click", () => {
      const cards = Array.from(els.findingsContainer.querySelectorAll("details.finding-card"));
      if (cards.length === 0) {
        return;
      }
      const anyOpen = cards.some((card) => card.open);
      const nextOpen = !anyOpen;
      for (const card of cards) {
        card.open = nextOpen;
      }
      syncFindingsToggleAllBtn();
    });

    els.urlForm.addEventListener("submit", (evt) => {
      evt.preventDefault();
      const url = els.urlInput.value.trim();
      if (!url) {
        showError(
          els.intakeError,
          els.intakeErrorTitle,
          els.intakeErrorBody,
          "Invalid URL",
          "Enter an HTTPS GitHub repo, skill folder, or archive URL (for example, https://github.com/owner/repo)."
        );
        return;
      }
      const strict = Boolean(els.urlStrict.checked);
      const urlDescriptor = buildUrlInputDescriptor(url, strict);
      executeScanRequest(
        `${API_BASE}/scan/url`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url: urlDescriptor.fetchUrl, strict }),
        },
        urlDescriptor
      );
    });

    for (const chip of document.querySelectorAll("[data-sample-url]")) {
      chip.addEventListener("click", () => {
        els.urlInput.value = chip.getAttribute("data-sample-url") || "";
        els.urlInput.focus();
      });
    }

    for (const sampleBtn of document.querySelectorAll("[data-sample-scan-url]")) {
      sampleBtn.addEventListener("click", () => {
        const sampleUrl = sampleBtn.getAttribute("data-sample-scan-url") || "";
        if (!sampleUrl) {
          return;
        }
        switchSourceTab("url");
        els.urlInput.value = sampleUrl;
        const strict = Boolean(els.urlStrict.checked);
        const sampleDescriptor = buildUrlInputDescriptor(sampleUrl, strict);
        executeScanRequest(
          `${API_BASE}/scan/url`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url: sampleDescriptor.fetchUrl, strict }),
          },
          sampleDescriptor
        );
      });
    }

    els.pickFolderBtn.addEventListener("click", () => els.folderInput.click());
    els.pickFilesBtn.addEventListener("click", () => els.fileInput.click());

    els.folderInput.addEventListener("change", () => {
      const files = Array.from(els.folderInput.files || []);
      els.folderInput.value = "";
      if (files.length > 0) {
        stageClientFiles(files.map((file) => ({ file, relPath: file.webkitRelativePath || file.name })));
      }
    });

    els.fileInput.addEventListener("change", () => {
      const files = Array.from(els.fileInput.files || []);
      els.fileInput.value = "";
      if (files.length > 0) {
        stageClientFiles(files.map((file) => ({ file, relPath: file.webkitRelativePath || file.name })));
      }
    });

    els.dropzone.addEventListener("dragover", (evt) => {
      evt.preventDefault();
      els.dropzone.classList.add("is-dragover");
    });

    els.dropzone.addEventListener("dragleave", () => {
      els.dropzone.classList.remove("is-dragover");
    });

    els.dropzone.addEventListener("drop", async (evt) => {
      evt.preventDefault();
      els.dropzone.classList.remove("is-dragover");
      const entries = await collectDroppedFiles(evt.dataTransfer);
      if (entries.length > 0) {
        stageClientFiles(entries);
      }
    });

    els.clearUploadBtn.addEventListener("click", () => {
      state.stagedUpload = null;
      els.stagedBar.classList.add("is-hidden");
      hideError(els.intakeError);
    });

    els.uploadScanBtn.addEventListener("click", () => {
      if (!state.stagedUpload) {
        return;
      }
      const strict = Boolean(els.uploadStrict.checked);
      const entries = state.stagedUpload.entries;
      const browserSkippedCount = Number(state.stagedUpload.skippedCount || 0);
      const fd = buildUploadFormData(entries, { strict });
      executeScanRequest(
        `${API_BASE}/scan/upload`,
        { method: "POST", body: fd },
        { mode: "upload", uploadEntries: entries, strict, browserSkippedCount }
      );
    });

    els.findingsSearch.addEventListener("input", () => {
      state.findingsQuery = els.findingsSearch.value;
      state.findingsLimit = FINDINGS_PAGE_SIZE;
      renderFindingsList();
    });

    els.filesSearch.addEventListener("input", () => {
      state.filesQuery = els.filesSearch.value;
      renderFilesTable();
    });

    els.copyShaBtn.addEventListener("click", () => {
      if (state.lastScan) {
        copyWithFeedback(els.copyShaBtn, state.lastScan.report.bundle_sha256, "Copied");
      }
    });

    els.exportPrintBtn.addEventListener("click", () => {
      closeExportMenu();
      window.print();
    });

    els.exportHtmlBtn.addEventListener("click", () => {
      const restore = els.exportMenu && els.exportMenu.contains(document.activeElement);
      closeExportMenu(restore);
      if (!state.lastScan) {
        return;
      }
      const name = getReportExportSlug(state.lastScan.report, state.lastScan.summary);
      triggerDownload(`${name}-scan-report.html`, buildStandaloneHtmlReport(state.lastScan), "text/html;charset=utf-8");
    });

    els.exportMdBtn.addEventListener("click", async () => {
      const restore = els.exportMenu && els.exportMenu.contains(document.activeElement);
      closeExportMenu(restore);
      if (!state.lastScan) {
        return;
      }
      const name = getReportExportSlug(state.lastScan.report, state.lastScan.summary);
      const content = await fetchExport("markdown", els.exportMdBtn);
      if (content !== null) {
        triggerDownload(`${name}-scan-report.md`, content, "text/markdown;charset=utf-8");
      }
    });

    els.copyMdBtn.addEventListener("click", async () => {
      if (!state.lastScan) {
        return;
      }
      const cached = getCachedExportText("markdown");
      if (cached !== null) {
        copyWithFeedback(els.copyMdBtn, cached, "Copied");
        return;
      }
      const fetched = await fetchExport("markdown", els.copyMdBtn);
      if (fetched !== null) {
        copyWithFeedback(els.copyMdBtn, fetched, "Copied");
      }
    });

    els.exportSarifBtn.addEventListener("click", async () => {
      const restore = els.exportMenu && els.exportMenu.contains(document.activeElement);
      closeExportMenu(restore);
      if (!state.lastScan) {
        return;
      }
      const name = getReportExportSlug(state.lastScan.report, state.lastScan.summary);
      const content = await fetchExport("sarif", els.exportSarifBtn);
      if (content !== null) {
        triggerDownload(`${name}-scan-report.sarif.json`, content, "application/sarif+json;charset=utf-8");
      }
    });

    els.exportJsonBtn.addEventListener("click", () => {
      const restore = els.exportMenu && els.exportMenu.contains(document.activeElement);
      closeExportMenu(restore);
      if (!state.lastScan) {
        return;
      }
      const name = getReportExportSlug(state.lastScan.report, state.lastScan.summary);
      triggerDownload(
        `${name}-scan-report.json`,
        `${JSON.stringify(state.lastScan.report, null, 2)}\n`,
        "application/json;charset=utf-8"
      );
    });

    els.clearReportBtn.addEventListener("click", clearReport);

    els.jumpSanitizeBtn.addEventListener("click", () => {
      els.cleanCard.scrollIntoView({ behavior: "smooth", block: "start" });
    });

    els.reuploadRecoverBtn.addEventListener("click", () => {
      if (isRestoredUrlWithoutFetchUrl()) {
        switchSourceTab("url");
        els.intakeCard.scrollIntoView({ behavior: "smooth", block: "start" });
        els.urlInput.focus({ preventScroll: true });
        els.urlInput.select();
        return;
      }
      switchSourceTab("upload");
      els.intakeCard.scrollIntoView({ behavior: "smooth", block: "start" });
      els.dropzone.focus({ preventScroll: true });
    });

    els.sanitizeRescanBtn.addEventListener("click", rescanCurrentTarget);

    els.skillsSelectCleanBtn.addEventListener("click", () => {
      const skills = (state.lastScan && state.lastScan.summary && state.lastScan.summary.detected_skills) || [];
      initMultiSkillSelection(skills);
      renderSkillsSection(skills, Number((state.lastScan && state.lastScan.summary && state.lastScan.summary.repo_level_finding_count) || 0));
      syncPreviewStaleState();
      saveSessionState();
    });

    els.skillsSelectAllBtn.addEventListener("click", () => {
      const skills = (state.lastScan && state.lastScan.summary && state.lastScan.summary.detected_skills) || [];
      state.selectedSkills = new Set(skills.map((s) => getSkillId(s)));
      renderSkillsSection(skills, Number((state.lastScan && state.lastScan.summary && state.lastScan.summary.repo_level_finding_count) || 0));
      syncPreviewStaleState();
      saveSessionState();
    });

    els.sanitizeSkillSelect.addEventListener("change", () => {
      const skills = (state.lastScan && state.lastScan.summary && state.lastScan.summary.detected_skills) || [];
      syncSelectionUi(skills);
      syncPreviewStaleState();
    });

    els.sanitizeAllowWarn.addEventListener("change", () => {
      syncPreviewStaleState();
    });

    els.filterRepoFindingsBtn.addEventListener("click", () => {
      state.findingsScope = { mode: "repo", label: "repo-level files outside skill folders" };
      state.findingsLimit = FINDINGS_PAGE_SIZE;
      renderFindingsList();
      saveSessionState();
      els.findingsSection.scrollIntoView({ behavior: "smooth", block: "start" });
    });

    els.findingsScopeClearBtn.addEventListener("click", () => {
      state.findingsScope = null;
      state.findingsLimit = FINDINGS_PAGE_SIZE;
      renderFindingsList();
      saveSessionState();
    });

    els.sanitizePreviewBtn.addEventListener("click", () => runSanitizeRequest(true));
    els.sanitizeDownloadBtn.addEventListener("click", () => {
      const matchingDigest = state.lastPreview && !isPreviewStale() ? state.lastPreview.previewDigest : null;
      if (state.lastPreview && isPreviewStale()) {
        state.lastPreview = null;
      }
      runSanitizeRequest(false, undefined, matchingDigest ? { previewDigest: matchingDigest } : undefined);
    });
  }

  const brandLink = document.querySelector(".brand-wrap");
  if (brandLink) {
    brandLink.setAttribute("href", BASE_PATH || "/");
    brandLink.addEventListener("click", () => {
      try {
        sessionStorage.removeItem(SESSION_STORAGE_KEY);
      } catch {
        // Ignore storage errors
      }
    });
  }

  initTheme();
  wireEvents();
  loadHealth();
  restoreSessionOrUrl();
})();
