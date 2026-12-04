/* Skill Scanner Web UI controller (zero inline HTML injection; textContent only) */

(() => {
  "use strict";

  const THEME_STORAGE_KEY = "skill-scanner-theme";
  const SESSION_STORAGE_KEY = "skill-scanner-session-v1";
  const BASE_PATH = window.location.pathname.startsWith("/skill-scanner") ? "/skill-scanner" : "";
  const API_BASE = `${BASE_PATH}/api`;
  const SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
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
    lastInput: null,    // { mode: "url"|"demo"|"upload", url?: string, demoId?: string, strict: boolean, uploadEntries?: [] }
    lastScan: null,     // { report, summary, exports }
    activeSeverity: "ALL",
    activeSubTab: "files",
    findingsQuery: "",
    findingsScope: null, // null or { label: string, mode: "subpath"|"repo", subpath?: string }
    selectedSkills: new Set(),
    filesQuery: "",
    scanning: false,
    catalog: null,
    dirQuery: "",
    dirCategory: "ALL",
    dirVerdict: "ALL",
    dirSort: "featured",
    dirShowAll: false,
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
    dossier: document.getElementById("report-dossier"),
    verdictSheet: document.getElementById("verdict-sheet"),
    verdictStamp: document.getElementById("report-verdict-stamp"),
    exitBadge: document.getElementById("report-exit-badge"),
    strictBadge: document.getElementById("report-strict-badge"),
    reportTitle: document.getElementById("report-title"),
    reportPurpose: document.getElementById("report-purpose"),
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
    exportMenu: document.getElementById("export-menu"),
    exportPrintBtn: document.getElementById("export-print-btn"),
    exportHtmlBtn: document.getElementById("export-html-btn"),
    exportMdBtn: document.getElementById("export-md-btn"),
    copyMdBtn: document.getElementById("copy-md-btn"),
    exportSarifBtn: document.getElementById("export-sarif-btn"),
    exportJsonBtn: document.getElementById("export-json-btn"),
    jumpSanitizeBtn: document.getElementById("jump-sanitize-btn"),
    cleanCard: document.getElementById("clean-card"),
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
    sanitizeResult: document.getElementById("sanitize-result"),
    briefQuestions: document.getElementById("brief-questions"),
    briefExcerpts: document.getElementById("brief-excerpts"),
    metricCatalogCount: document.getElementById("metric-catalog-count"),
    directorySummaryCount: document.getElementById("directory-summary-count"),
    directorySearch: document.getElementById("directory-search"),
    directoryVerdicts: document.getElementById("directory-verdicts"),
    directorySort: document.getElementById("directory-sort"),
    directoryCategories: document.getElementById("directory-categories"),
    directoryGrid: document.getElementById("directory-grid"),
    directoryToggleAllBtn: document.getElementById("directory-toggle-all-btn"),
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

  function safeSlug(text) {
    const cleaned = String(text || "skill-scan").replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^[.-]+|[.-]+$/g, "");
    return cleaned || "skill-scan";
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

  function closeExportMenu() {
    if (els.exportMenu) {
      els.exportMenu.open = false;
    }
  }

  function applyTheme(theme) {
    const normalized = theme === "dark" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", normalized);
    els.themeToggle.textContent = normalized === "dark" ? "Light theme" : "Dark theme";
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
      panel.classList.toggle("is-hidden", !selected);
    }
    saveSessionState();
  }

  function saveSessionState() {
    if (!state.lastScan || !state.lastInput) {
      return;
    }
    const inputCopy = {
      mode: state.lastInput.mode,
      url: state.lastInput.url || null,
      demoId: state.lastInput.demoId || null,
      strict: Boolean(state.lastInput.strict),
    };
    const payload = {
      lastScan: state.lastScan,
      lastInput: inputCopy,
      activeSeverity: state.activeSeverity,
      activeSubTab: state.activeSubTab,
      selectedSkills: Array.from(state.selectedSkills),
      findingsScope: state.findingsScope,
    };
    try {
      sessionStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify(payload));
    } catch {
      // Ignore quota or storage restrictions
    }
  }

  function updateUrlForScan(inputDescriptor) {
    if (!window.history || typeof window.history.replaceState !== "function") {
      return;
    }
    try {
      const urlObj = new URL(window.location.href);
      if (inputDescriptor && inputDescriptor.mode === "url" && inputDescriptor.url) {
        urlObj.searchParams.set("url", inputDescriptor.url);
        if (inputDescriptor.strict) {
          urlObj.searchParams.set("strict", "1");
        } else {
          urlObj.searchParams.delete("strict");
        }
      } else {
        urlObj.searchParams.delete("url");
        urlObj.searchParams.delete("strict");
      }
      window.history.replaceState(null, "", urlObj.toString());
    } catch {
      // Ignore history API issues
    }
  }

  function restoreSessionOrUrl() {
    const params = new URLSearchParams(window.location.search);
    const paramUrl = (params.get("url") || "").trim();
    const paramStrict = params.get("strict") === "1" || params.get("strict") === "true";

    let cached = null;
    try {
      const raw = sessionStorage.getItem(SESSION_STORAGE_KEY);
      if (raw) {
        cached = JSON.parse(raw);
      }
    } catch {
      cached = null;
    }

    const canRestoreCache = Boolean(
      cached &&
      cached.lastScan &&
      cached.lastInput &&
      (
        !paramUrl ||
        (cached.lastInput.mode === "url" &&
          cached.lastInput.url === paramUrl &&
          Boolean(cached.lastInput.strict) === paramStrict)
      )
    );

    if (canRestoreCache) {
      state.lastScan = cached.lastScan;
      state.lastInput = cached.lastInput;
      state.activeSeverity = cached.activeSeverity || "ALL";
      state.activeSubTab = cached.activeSubTab === "brief" ? "brief" : "files";
      state.findingsScope = cached.findingsScope || null;
      state.selectedSkills = new Set(Array.isArray(cached.selectedSkills) ? cached.selectedSkills : []);
      if (cached.lastInput.mode === "url" && cached.lastInput.url) {
        els.urlInput.value = cached.lastInput.url;
        els.urlStrict.checked = Boolean(cached.lastInput.strict);
      }
      renderDossier(cached.lastScan, Boolean(cached.lastInput.strict), true);
      switchSubTab(state.activeSubTab);
      return;
    }

    if (paramUrl) {
      switchSourceTab("url");
      els.urlInput.value = paramUrl;
      els.urlStrict.checked = paramStrict;
      executeScanRequest(
        `${API_BASE}/scan/url`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url: paramUrl, strict: paramStrict }),
        },
        { mode: "url", url: paramUrl, strict: paramStrict }
      );
    }
  }

  function setScanning(active) {
    state.scanning = active;
    els.intakeCard.classList.toggle("is-scanning", active);
    els.urlScanBtn.disabled = active;
    els.urlScanBtn.textContent = active ? "Scanning…" : "Scan";
    els.uploadScanBtn.textContent = active ? "Scanning…" : "Scan";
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
    banner.classList.remove("is-hidden");
  }

  function hideError(banner) {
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

  async function parseApiError(response) {
    let message = `Request failed (${response.status}).`;
    let title = `Error ${response.status}`;
    try {
      const data = await response.json();
      if (data && typeof data.error === "string") {
        message = data.error;
      }
      if (data && data.code === "rate_limit_exceeded") {
        title = "Rate limit reached";
      } else if (data && data.code === "payload_too_large") {
        title = "Payload too large";
      } else if (data && data.code === "validation_error") {
        title = "Invalid target";
      } else if (data && data.code === "unsafe_skill") {
        title = "Sanitization refused";
      }
    } catch {
      // Keep default HTTP message
    }
    return { title, message };
  }

  async function executeScanRequest(url, fetchOptions, inputDescriptor) {
    hideError(els.intakeError);
    hideError(els.sanitizeAlert);
    closeExportMenu();
    setScanning(true);
    try {
      const resp = await fetch(url, fetchOptions);
      if (!resp.ok) {
        const err = await parseApiError(resp);
        showError(els.intakeError, els.intakeErrorTitle, els.intakeErrorBody, err.title, err.message);
        return;
      }
      const data = await resp.json();
      state.lastInput = inputDescriptor;
      state.lastScan = data;
      state.activeSeverity = "ALL";
      state.findingsQuery = "";
      state.findingsScope = null;
      state.filesQuery = "";
      els.findingsSearch.value = "";
      els.filesSearch.value = "";
      renderDossier(data, inputDescriptor.strict);
      updateUrlForScan(inputDescriptor);
      saveSessionState();
      els.dossier.scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (err) {
      showError(
        els.intakeError,
        els.intakeErrorTitle,
        els.intakeErrorBody,
        "Network error",
        err && err.message ? err.message : "Unable to reach the scanner backend."
      );
    } finally {
      setScanning(false);
    }
  }

  function fileMatchesSubpath(filePath, subpath) {
    if (!subpath || subpath === ".") {
      return true;
    }
    return filePath === subpath || filePath.startsWith(`${subpath}/`);
  }

  function deriveRepoDisplayName(source) {
    const raw = String(source || "").trim();
    if (raw.includes("github.com/")) {
      const parts = raw.split("github.com/")[1].split("/").filter(Boolean);
      if (parts.length >= 2) {
        return parts[1];
      }
    }
    if (raw.startsWith("upload:")) {
      return raw.replace(/^upload:\s*/, "").split(/[ (/]/)[0] || "Bundle";
    }
    return "Skill bundle";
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

  function renderDossier(payload, isStrict, preserveSelection) {
    const report = payload.report;
    const summary = payload.summary;
    const verdict = String(report.verdict || "PASS");
    const verdictSlug = verdict.toLowerCase();
    const detectedSkills = summary.detected_skills || [];
    const repoLevelCount = Number(summary.repo_level_finding_count || 0);

    els.dossier.classList.remove("is-hidden");

    els.verdictSheet.className = `verdict-sheet is-${verdictSlug}`;
    els.verdictStamp.textContent = verdict;
    els.verdictStamp.className = `verdict-stamp is-${verdictSlug}`;
    els.exitBadge.textContent = `Exit ${report.exit_code}`;
    els.strictBadge.classList.toggle("is-hidden", !isStrict);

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
      els.reportPurpose.textContent = `${parts.join(", ")}. You can clean and download just the skills you select below.`;
    } else {
      const skillName = report.declared_capabilities && report.declared_capabilities.name;
      els.reportTitle.textContent = skillName ? `${skillName} scan report` : "Scan report";
      els.reportPurpose.textContent = (report.review_brief && report.review_brief.declared_summary) || "No description in SKILL.md.";
    }

    const score = Number(report.score || 0);
    els.scoreValue.textContent = String(score);
    els.gaugeNeedle.style.left = `${Math.max(0, Math.min(100, score))}%`;
    els.riskGauge.setAttribute("aria-label", `Risk score ${score} out of 100 (${verdict})`);

    els.metaSource.textContent = report.source;
    els.metaSha.textContent = formatShortSha(report.bundle_sha256);
    els.metaSha.title = report.bundle_sha256 || "";
    els.metaFiles.textContent = report.truncated_files
      ? `${report.file_count} files (${report.truncated_files} skipped)`
      : `${report.file_count} files`;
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
      state.selectedSkills.add(s.slug);
    }
  }

  function syncSelectionUi(detectedSkills) {
    const selectedCount = state.selectedSkills.size;
    if (!detectedSkills || detectedSkills.length === 0) {
      els.sanitizePreviewBtn.disabled = true;
      els.sanitizeDownloadBtn.disabled = true;
      els.jumpSanitizeBtn.textContent = "Clean to .zip";
      return;
    }
    if (detectedSkills.length > 1) {
      els.jumpSanitizeBtn.textContent = selectedCount > 0
        ? `Clean ${selectedCount} skill${selectedCount === 1 ? "" : "s"} to .zip`
        : "Clean to .zip";
      els.sanitizePreviewBtn.disabled = selectedCount === 0;
      els.sanitizeDownloadBtn.disabled = selectedCount === 0;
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
      els.sanitizePreviewBtn.disabled = false;
      els.sanitizeDownloadBtn.disabled = false;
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
      els.skillsRepoNote.textContent = `${repoLevelCount} finding${repoLevelCount === 1 ? "" : "s"} are in repo hooks, configs, or tests outside skill folders and are removed automatically when cleaning.`;
      els.filterRepoFindingsBtn.textContent = `View repo-level findings (${repoLevelCount})`;
    } else {
      els.skillsRepoBar.classList.add("is-hidden");
    }

    for (const skill of detectedSkills) {
      const count = Number(skill.finding_count || 0);
      const isSelected = state.selectedSkills.has(skill.slug);
      const card = el("div", `skill-item${isSelected ? " is-selected" : ""}`);

      const label = el("label", "skill-item-check");
      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.checked = isSelected;
      checkbox.setAttribute("aria-label", `Include ${skill.slug}`);
      checkbox.addEventListener("change", () => {
        if (checkbox.checked) {
          state.selectedSkills.add(skill.slug);
        } else {
          state.selectedSkills.delete(skill.slug);
        }
        card.classList.toggle("is-selected", checkbox.checked);
        syncSelectionUi(detectedSkills);
        saveSessionState();
      });
      label.appendChild(checkbox);
      const slugSpan = el("span", "skill-slug", skill.slug);
      slugSpan.title = skill.subpath || skill.slug;
      label.appendChild(slugSpan);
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
      tr.appendChild(el("td", "", row.dimension));
      tr.appendChild(el("td", "mono-text cap-val", row.declared));
      tr.appendChild(el("td", "mono-text cap-val", row.observed));
      const statusTd = el("td");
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

    els.findingsCountLabel.textContent = allFindings.length === 0
      ? "0 findings"
      : `${sorted.length} of ${allFindings.length} shown`;

    if (allFindings.length === 0) {
      const cleanCard = el("div", "clean-state-card");
      cleanCard.appendChild(el("strong", "", "No issues found"));
      cleanCard.appendChild(
        el("p", "", `Scanned ${report.file_count} file${report.file_count === 1 ? "" : "s"} in memory. No prompt injection, hidden scripts, secret leaks, or hook tampering turned up.`)
      );
      els.findingsContainer.appendChild(cleanCard);
      syncFindingsToggleAllBtn();
      return;
    }

    if (sorted.length === 0) {
      const emptyCard = el("div", "clean-state-card");
      emptyCard.appendChild(el("strong", "", "No matching findings"));
      emptyCard.appendChild(el("p", "", "Clear the search box or pick All to see every finding."));
      els.findingsContainer.appendChild(emptyCard);
      syncFindingsToggleAllBtn();
      return;
    }

    const defaultExpandAll = sorted.length <= 3;
    for (const f of sorted) {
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
      const remLine = el("p", "finding-remediation");
      remLine.appendChild(el("strong", "finding-fix-label", "Fix: "));
      remLine.appendChild(document.createTextNode(String(f.remediation || "")));
      body.appendChild(remLine);

      card.appendChild(body);
      card.addEventListener("toggle", syncFindingsToggleAllBtn);
      els.findingsContainer.appendChild(card);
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
      els.briefExcerpts.appendChild(el("p", "muted-label", "No SKILL.md or text excerpts found."));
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
      const label = skill.subpath && skill.subpath !== "." ? `${skill.slug} (${skill.subpath})` : skill.slug;
      const opt = el("option", "", label);
      opt.value = skill.slug;
      els.sanitizeSkillSelect.appendChild(opt);
    }
    els.sanitizeSkillSelect.disabled = false;
    els.sanitizePreviewBtn.disabled = false;
    els.sanitizeDownloadBtn.disabled = false;
    els.jumpSanitizeBtn.classList.remove("is-hidden");
    syncSelectionUi(detectedSkills);
  }

  async function runSanitizeRequest(dryRun, overrideSkillNames) {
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
    const selectVal = els.sanitizeSkillSelect.value || null;
    let skillName = selectVal;
    let skillNames = overrideSkillNames || null;
    if (!skillNames && selectVal === "__selected__") {
      skillNames = Array.from(state.selectedSkills);
      skillName = null;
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

    const allowWarn = Boolean(els.sanitizeAllowWarn.checked);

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
            url: input.url,
            skill_name: skillName,
            skill_names: skillNames,
            allow_warn: allowWarn,
            dry_run: dryRun,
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
          }),
        });
      } else {
        const fd = buildUploadFormData(input.uploadEntries, {
          skill_name: skillName || "",
          skill_names: skillNames || undefined,
          allow_warn: allowWarn,
          dry_run: dryRun,
        });
        resp = await fetch(`${API_BASE}/sanitize/upload`, {
          method: "POST",
          body: fd,
        });
      }

      if (!resp.ok) {
        const err = await parseApiError(resp);
        showError(els.sanitizeAlert, els.sanitizeAlertTitle, els.sanitizeAlertBody, err.title, err.message);
        return;
      }

      if (dryRun) {
        const manifest = await resp.json();
        renderSanitizePreview(manifest);
      } else {
        const blob = await resp.blob();
        const headerSkill = resp.headers.get("X-Skill-Scanner-Skill") || skillName || "skills";
        const postVerdict = resp.headers.get("X-Skill-Scanner-Verdict") || "PASS";
        const postScore = resp.headers.get("X-Skill-Scanner-Score") || "0";
        const keptCount = resp.headers.get("X-Skill-Scanner-Kept-Count") || "0";
        const strippedCount = resp.headers.get("X-Skill-Scanner-Stripped-Count") || "0";
        triggerDownload(`${safeSlug(headerSkill)}-sanitized.zip`, blob, "application/zip");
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
      const hasSkills = detectedSkills.length > 0;
      els.sanitizePreviewBtn.disabled = !hasSkills;
      els.sanitizeDownloadBtn.disabled = !hasSkills;
      if (previewDownloadBtn && previewDownloadBtn.isConnected) {
        previewDownloadBtn.disabled = !hasSkills;
      }
      syncSelectionUi(detectedSkills);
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

    const directDownloadBtn = el("button", "btn btn-primary btn-compact", "Download verified .zip");
    directDownloadBtn.type = "button";
    directDownloadBtn.addEventListener("click", () => {
      runSanitizeRequest(false, manifest.multi_skill_mode ? included : undefined);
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
          skipList.appendChild(el("li", "break-word", `${item.skill_name}: ${item.reason}`));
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
  }

  function buildStandaloneHtmlReport(payload) {
    const report = payload.report;
    const summary = payload.summary;
    const findings = report.findings || [];
    const capDiff = report.capability_diff || [];
    const verdict = escapeHtml(report.verdict);
    const verdictClass = String(report.verdict || "pass").toLowerCase();
    const skillName = report.declared_capabilities && report.declared_capabilities.name;
    const title = escapeHtml(skillName ? `${skillName} scan report` : "Skill Scanner report");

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
<title>Skill Scanner Report | ${verdict} (${escapeHtml(report.score)}/100)</title>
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

  async function loadHealth() {
    try {
      const resp = await fetch(`${API_BASE}/health`);
      if (!resp.ok) {
        return;
      }
      const data = await resp.json();
      state.health = { ...state.health, ...data };
      const limitLabel = formatBytes(state.health.max_upload_bytes);
      els.healthPill.textContent = `v${state.health.scanner_version} · max ${limitLabel}`;
      els.uploadLimitNote.textContent = `Your browser skips .git/objects, node_modules, .venv, and __pycache__, while keeping .git/hooks and .git/config. Upload limit: ${limitLabel}.`;
    } catch {
      els.healthPill.textContent = "Engine offline";
    }
  }

  function renderDirectoryControls() {
    const catalog = state.catalog;
    if (!catalog) {
      return;
    }
    clearChildren(els.directoryCategories);
    clearChildren(els.directoryVerdicts);

    const catCounts = catalog.category_counts || {};
    const total = Number(catalog.total_skills || (catalog.skills || []).length);
    const categories = [{ key: "ALL", label: `All (${total})` }];
    for (const cat of catalog.categories || []) {
      categories.push({ key: cat, label: `${cat} (${Number(catCounts[cat] || 0)})` });
    }
    for (const item of categories) {
      const btn = el("button", `filter-pill${state.dirCategory === item.key ? " is-active" : ""}`, item.label);
      btn.type = "button";
      btn.addEventListener("click", () => {
        state.dirCategory = item.key;
        state.dirShowAll = false;
        for (const sibling of els.directoryCategories.querySelectorAll(".filter-pill")) {
          sibling.classList.remove("is-active");
        }
        btn.classList.add("is-active");
        renderDirectory();
      });
      els.directoryCategories.appendChild(btn);
    }

    const vc = catalog.verdict_counts || {};
    const verdicts = [
      { key: "ALL", label: "All" },
      { key: "PASS", label: `PASS (${Number(vc.PASS || 0)})` },
      { key: "WARN", label: `WARN (${Number(vc.WARN || 0)})` },
      { key: "BLOCK", label: `BLOCK (${Number(vc.BLOCK || 0)})` },
    ];
    for (const item of verdicts) {
      const btn = el("button", `filter-pill${state.dirVerdict === item.key ? " is-active" : ""}`, item.label);
      btn.type = "button";
      btn.addEventListener("click", () => {
        state.dirVerdict = item.key;
        state.dirShowAll = false;
        for (const sibling of els.directoryVerdicts.querySelectorAll(".filter-pill")) {
          sibling.classList.remove("is-active");
        }
        btn.classList.add("is-active");
        renderDirectory();
      });
      els.directoryVerdicts.appendChild(btn);
    }
  }

  function renderDirectory() {
    clearChildren(els.directoryGrid);
    const catalog = state.catalog;
    if (!catalog || !Array.isArray(catalog.skills)) {
      return;
    }

    const allSkills = catalog.skills;
    const query = state.dirQuery.trim().toLowerCase();

    const filtered = allSkills.filter((skill) => {
      if (state.dirCategory !== "ALL" && skill.category !== state.dirCategory) {
        return false;
      }
      if (state.dirVerdict !== "ALL" && skill.verdict !== state.dirVerdict) {
        return false;
      }
      if (!query) {
        return true;
      }
      const haystack = `${skill.name} ${skill.slug} ${skill.repo} ${skill.category} ${skill.description}`.toLowerCase();
      return haystack.includes(query);
    });

    const sorted = [...filtered];
    if (state.dirSort === "safest") {
      sorted.sort((a, b) => (a.score - b.score) || (a.finding_count - b.finding_count) || a.name.localeCompare(b.name));
    } else if (state.dirSort === "riskiest") {
      sorted.sort((a, b) => (b.score - a.score) || (b.finding_count - a.finding_count) || a.name.localeCompare(b.name));
    } else if (state.dirSort === "az") {
      sorted.sort((a, b) => a.name.localeCompare(b.name));
    }

    const limit = 18;
    const needsToggle = sorted.length > limit;
    const visible = state.dirShowAll || !needsToggle ? sorted : sorted.slice(0, limit);

    els.directorySummaryCount.textContent = `${sorted.length} of ${allSkills.length} skills`;

    if (needsToggle) {
      els.directoryToggleAllBtn.classList.remove("is-hidden");
      els.directoryToggleAllBtn.textContent = state.dirShowAll
        ? `Show top ${limit}`
        : `Show all ${sorted.length} skills`;
    } else {
      els.directoryToggleAllBtn.classList.add("is-hidden");
    }

    if (visible.length === 0) {
      const empty = el("div", "directory-empty", "No curated skills match the current search or filter.");
      els.directoryGrid.appendChild(empty);
      return;
    }

    for (const skill of visible) {
      const card = el("article", "catalog-card");

      const top = el("div", "catalog-card-top");
      const titles = el("div", "catalog-card-titles");
      titles.appendChild(el("h3", "catalog-card-title", skill.name));
      titles.appendChild(el("span", "catalog-card-repo", skill.repo));
      top.appendChild(titles);

      const vSlug = String(skill.verdict || "PASS").toLowerCase();
      const vBadge = el("span", `catalog-verdict is-${vSlug}`, `${skill.verdict} · ${skill.score}`);
      vBadge.title = `Pre-scan score ${skill.score}/100 (${skill.finding_count} findings, ${skill.file_count} files)`;
      top.appendChild(vBadge);
      card.appendChild(top);

      card.appendChild(el("p", "catalog-card-desc", skill.description));

      const foot = el("div", "catalog-card-foot");
      foot.appendChild(el("span", "catalog-cat-tag", skill.category));

      const actions = el("div", "catalog-actions");
      if (String(skill.url || "").startsWith("https://github.com/")) {
        const ghLink = el("a", "btn btn-quiet btn-compact", "GitHub");
        ghLink.href = skill.url;
        ghLink.target = "_blank";
        ghLink.rel = "noopener noreferrer";
        actions.appendChild(ghLink);
      }

      const scanBtn = el("button", "btn btn-secondary btn-compact", "Scan live");
      scanBtn.type = "button";
      scanBtn.addEventListener("click", () => {
        const targetUrl = String(skill.url || "").trim();
        if (!targetUrl) {
          return;
        }
        switchSourceTab("url");
        els.urlInput.value = targetUrl;
        const strict = Boolean(els.urlStrict.checked);
        executeScanRequest(
          `${API_BASE}/scan/url`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url: targetUrl, strict }),
          },
          { mode: "url", url: targetUrl, strict }
        );
      });
      actions.appendChild(scanBtn);

      foot.appendChild(actions);
      card.appendChild(foot);
      els.directoryGrid.appendChild(card);
    }
  }

  async function loadCatalog() {
    try {
      const resp = await fetch(`${BASE_PATH}/catalog.json`);
      if (!resp.ok) {
        els.directorySummaryCount.textContent = "Catalog unavailable";
        return;
      }
      const data = await resp.json();
      state.catalog = data;
      if (els.metricCatalogCount && data.total_skills) {
        els.metricCatalogCount.textContent = `${data.total_skills} curated skills`;
      }
      renderDirectoryControls();
      renderDirectory();
    } catch {
      els.directorySummaryCount.textContent = "Catalog unavailable";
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
        closeExportMenu();
      }
      if (
        evt.key === "/" &&
        !evt.metaKey &&
        !evt.ctrlKey &&
        !evt.altKey &&
        els.directorySearch &&
        !["INPUT", "TEXTAREA", "SELECT"].includes((document.activeElement && document.activeElement.tagName) || "")
      ) {
        evt.preventDefault();
        els.directorySearch.focus();
        els.directorySearch.select();
      }
    });

    els.tabUrl.addEventListener("click", () => switchSourceTab("url"));
    els.tabUpload.addEventListener("click", () => switchSourceTab("upload"));

    els.subtabFiles.addEventListener("click", () => switchSubTab("files"));
    els.subtabBrief.addEventListener("click", () => switchSubTab("brief"));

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
      const strict = Boolean(els.urlStrict.checked);
      executeScanRequest(
        `${API_BASE}/scan/url`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url, strict }),
        },
        { mode: "url", url, strict }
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
        executeScanRequest(
          `${API_BASE}/scan/url`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url: sampleUrl, strict }),
          },
          { mode: "url", url: sampleUrl, strict }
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
      const fd = buildUploadFormData(entries, { strict });
      executeScanRequest(
        `${API_BASE}/scan/upload`,
        { method: "POST", body: fd },
        { mode: "upload", uploadEntries: entries, strict }
      );
    });

    els.findingsSearch.addEventListener("input", () => {
      state.findingsQuery = els.findingsSearch.value;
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
      closeExportMenu();
      if (!state.lastScan) {
        return;
      }
      const name = safeSlug(state.lastScan.report.declared_capabilities?.name || "skill-scan");
      triggerDownload(`${name}-scan-report.html`, buildStandaloneHtmlReport(state.lastScan), "text/html;charset=utf-8");
    });

    els.exportMdBtn.addEventListener("click", () => {
      closeExportMenu();
      if (!state.lastScan) {
        return;
      }
      const name = safeSlug(state.lastScan.report.declared_capabilities?.name || "skill-scan");
      triggerDownload(`${name}-scan-report.md`, state.lastScan.exports.markdown, "text/markdown;charset=utf-8");
    });

    els.copyMdBtn.addEventListener("click", () => {
      if (state.lastScan) {
        copyWithFeedback(els.copyMdBtn, state.lastScan.exports.markdown, "Copied");
      }
    });

    els.exportSarifBtn.addEventListener("click", () => {
      closeExportMenu();
      if (!state.lastScan) {
        return;
      }
      const name = safeSlug(state.lastScan.report.declared_capabilities?.name || "skill-scan");
      triggerDownload(
        `${name}-scan-report.sarif.json`,
        `${JSON.stringify(state.lastScan.exports.sarif, null, 2)}\n`,
        "application/sarif+json;charset=utf-8"
      );
    });

    els.exportJsonBtn.addEventListener("click", () => {
      closeExportMenu();
      if (!state.lastScan) {
        return;
      }
      const name = safeSlug(state.lastScan.report.declared_capabilities?.name || "skill-scan");
      triggerDownload(
        `${name}-scan-report.json`,
        `${JSON.stringify(state.lastScan.report, null, 2)}\n`,
        "application/json;charset=utf-8"
      );
    });

    els.jumpSanitizeBtn.addEventListener("click", () => {
      els.cleanCard.scrollIntoView({ behavior: "smooth", block: "start" });
    });

    els.skillsSelectCleanBtn.addEventListener("click", () => {
      const skills = (state.lastScan && state.lastScan.summary && state.lastScan.summary.detected_skills) || [];
      initMultiSkillSelection(skills);
      renderSkillsSection(skills, Number((state.lastScan && state.lastScan.summary && state.lastScan.summary.repo_level_finding_count) || 0));
      saveSessionState();
    });

    els.skillsSelectAllBtn.addEventListener("click", () => {
      const skills = (state.lastScan && state.lastScan.summary && state.lastScan.summary.detected_skills) || [];
      state.selectedSkills = new Set(skills.map((s) => s.slug));
      renderSkillsSection(skills, Number((state.lastScan && state.lastScan.summary && state.lastScan.summary.repo_level_finding_count) || 0));
      saveSessionState();
    });

    els.filterRepoFindingsBtn.addEventListener("click", () => {
      state.findingsScope = { mode: "repo", label: "repo-level files outside skill folders" };
      renderFindingsList();
      saveSessionState();
      els.findingsSection.scrollIntoView({ behavior: "smooth", block: "start" });
    });

    els.findingsScopeClearBtn.addEventListener("click", () => {
      state.findingsScope = null;
      renderFindingsList();
      saveSessionState();
    });

    els.sanitizePreviewBtn.addEventListener("click", () => runSanitizeRequest(true));
    els.sanitizeDownloadBtn.addEventListener("click", () => runSanitizeRequest(false));

    if (els.directorySearch) {
      els.directorySearch.addEventListener("input", () => {
        state.dirQuery = els.directorySearch.value;
        state.dirShowAll = false;
        renderDirectory();
      });
    }

    if (els.directorySort) {
      els.directorySort.addEventListener("change", () => {
        state.dirSort = els.directorySort.value || "featured";
        renderDirectory();
      });
    }

    if (els.directoryToggleAllBtn) {
      els.directoryToggleAllBtn.addEventListener("click", () => {
        state.dirShowAll = !state.dirShowAll;
        renderDirectory();
      });
    }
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
  loadCatalog();
  restoreSessionOrUrl();
})();
