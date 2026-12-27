// AI API Key Scanner — Security Dashboard with Per-Repo Scan History

let currentPage = 0;
const pageSize = 50;
let platformChart = null;
let statusChart = null;
let allFindings = [];
let revealedKeys = {};
let scanRuns = [];
let selectedRunId = "all";
let lang = "vi";
let wasScanRunning = false;
let scanPollTimer = null;
let toastTimer = null;

const I18N = {
    vi: {
        title: "Kết quả quét",
        all: "Tất cả",
        allScans: "Tất cả kết quả",
        allScansSub: "Toàn bộ lịch sử quét",
        scanHistory: "Lịch sử quét",
        noHistory: "Chưa có lịch sử quét.",
        open: "Chưa xử lý",
        notified: "Đã thông báo",
        rotated: "Đã đổi key",
        false_positive: "Báo nhầm",
        platforms: "Nền tảng",
        dispositionChart: "Trạng thái xử lý",
        disposition: "Trạng thái",
        platform: "Nền tảng",
        fingerprint: "ID",
        preview: "API Key",
        location: "Vị trí file",
        searchLabel: "Tìm kiếm",
        search: "Tìm theo key, đường dẫn file, nền tảng…",
        loading: "Đang tải…",
        empty: "Không có kết quả nào trong mục này.",
        loadError: "Không thể tải danh sách kết quả.",
        idle: "Sẵn sàng",
        scanning: "Đang quét…",
        prev: "Trước",
        next: "Sau",
        updating: "Đang lưu…",
        updated: "Đã lưu trạng thái.",
        saveError: "Không thể lưu trạng thái.",
        findingsCount: "Phát hiện",
        modeLocal: "Thư mục trên máy",
        modeRepo: "GitHub Repo",
        modeOrg: "GitHub Org",
        placeholderLocal: "Dán đường dẫn thư mục hoặc bấm Chọn thư mục…",
        placeholderRepo: "owner/repo hoặc https://github.com/owner/repo",
        placeholderOrg: "ten-organization",
        ghTokenPlaceholder: "GitHub Token (tùy chọn)",
        browse: "Chọn thư mục…",
        noGitHistory: "Bỏ qua lịch sử Git",
        startScan: "Bắt đầu quét",
        stopScan: "Dừng",
        toggleLogs: "Hiện nhật ký",
        hideLogs: "Ẩn nhật ký",
        needToken: "Vui lòng nhập Dashboard Token ở góc trên bên phải trước.",
        needTarget: "Vui lòng chọn thư mục hoặc nhập link/tên repo cần quét.",
        scanStarted: "Đang chạy quét…",
        scanFinished: "Quét hoàn tất! Đã chuyển sang kết quả mới nhất.",
        scanFailed: "Quét kết thúc với mã lỗi",
        scanStopped: "Đã gửi lệnh dừng quét.",
        browsing: "Đang mở hộp thoại chọn thư mục…",
        revealFull: "Hiện đầy đủ key",
        copy: "Chép",
        copied: "Đã sao chép!",
        confirmDeleteRun: "Xóa lần quét này và toàn bộ kết quả của nó?",
        deletedRun: "Đã xóa khỏi lịch sử.",
        scopeRepo: "GitHub Repo",
        scopeOrg: "GitHub Org",
        scopeLocal: "Thư mục local",
        scopeAll: "Tất cả lịch sử",
    },
    en: {
        title: "Findings",
        all: "All",
        allScans: "All Scans",
        allScansSub: "Combined scan history",
        scanHistory: "Scan History",
        noHistory: "No scan history yet.",
        open: "Open",
        notified: "Notified",
        rotated: "Rotated",
        false_positive: "False positive",
        platforms: "Platforms",
        dispositionChart: "Disposition",
        disposition: "Disposition",
        platform: "Platform",
        fingerprint: "ID",
        preview: "API Key",
        location: "File Location",
        searchLabel: "Search",
        search: "Search key, file path, platform…",
        loading: "Loading…",
        empty: "No findings in this scan.",
        loadError: "Could not load findings.",
        idle: "Idle",
        scanning: "Scanning…",
        prev: "Previous",
        next: "Next",
        updating: "Saving…",
        updated: "Disposition saved.",
        saveError: "Could not save disposition.",
        findingsCount: "Findings",
        modeLocal: "Local Folder",
        modeRepo: "GitHub Repo",
        modeOrg: "GitHub Org",
        placeholderLocal: "C:\\path\\to\\your-project",
        placeholderRepo: "owner/repo or https://github.com/owner/repo",
        placeholderOrg: "organization-name",
        ghTokenPlaceholder: "GitHub Token (optional)",
        browse: "Browse…",
        noGitHistory: "Skip Git history",
        startScan: "Start Scan",
        stopScan: "Stop",
        toggleLogs: "Show logs",
        hideLogs: "Hide logs",
        needToken: "Enter Dashboard Token in the top-right box first.",
        needTarget: "Please enter or browse a target to scan.",
        scanStarted: "Scanning…",
        scanFinished: "Scan completed! Showing latest results.",
        scanFailed: "Scan exited with code",
        scanStopped: "Stop requested.",
        browsing: "Opening folder picker…",
        revealFull: "Show full keys",
        copy: "Copy",
        copied: "Copied to clipboard!",
        confirmDeleteRun: "Delete this scan run and all its findings?",
        deletedRun: "Run removed from history.",
        scopeRepo: "GitHub Repo",
        scopeOrg: "GitHub Org",
        scopeLocal: "Local Folder",
        scopeAll: "All History",
    },
    zh: {
        title: "发现记录",
        all: "全部",
        allScans: "全部扫描",
        allScansSub: "合并历史记录",
        scanHistory: "扫描历史",
        noHistory: "暂无扫描历史。",
        open: "待处置",
        notified: "已通知",
        rotated: "已轮换",
        false_positive: "误报",
        platforms: "平台",
        dispositionChart: "处置状态",
        disposition: "处置",
        platform: "平台",
        fingerprint: "指纹",
        preview: "预览",
        location: "文件位置",
        searchLabel: "搜索",
        search: "搜索 Key、路径或平台…",
        loading: "加载中…",
        empty: "本次扫描没有发现记录。",
        loadError: "加载失败。",
        idle: "空闲",
        scanning: "扫描中…",
        prev: "上一页",
        next: "下一页",
        updating: "正在保存…",
        updated: "已更新状态。",
        saveError: "保存失败。",
        findingsCount: "发现",
        modeLocal: "本地文件夹",
        modeRepo: "GitHub 仓库",
        modeOrg: "GitHub 组织",
        placeholderLocal: "C:\\path\\to\\your-project",
        placeholderRepo: "owner/repo 或 GitHub 链接",
        placeholderOrg: "organization-name",
        ghTokenPlaceholder: "GitHub Token（可选）",
        browse: "选择文件夹…",
        noGitHistory: "跳过 Git 历史",
        startScan: "开始扫描",
        stopScan: "停止",
        toggleLogs: "显示日志",
        hideLogs: "隐藏日志",
        needToken: "请先在右上角填入 Dashboard Token。",
        needTarget: "请输入或选择要扫描的目标。",
        scanStarted: "正在扫描…",
        scanFinished: "扫描完成！已切换到最新结果。",
        scanFailed: "扫描异常退出，退出码",
        scanStopped: "已请求停止扫描。",
        browsing: "正在打开文件夹选择框…",
        revealFull: "显示完整 Key",
        copy: "复制",
        copied: "已复制到剪贴板！",
        confirmDeleteRun: "确定删除本次扫描记录及其发现吗？",
        deletedRun: "已删除记录。",
        scopeRepo: "GitHub 仓库",
        scopeOrg: "GitHub 组织",
        scopeLocal: "本地目录",
        scopeAll: "全部历史",
    },
};

const DISPOSITIONS = ["open", "notified", "rotated", "false_positive"];

document.addEventListener("DOMContentLoaded", () => {
    lang = preferredLang();
    selectedRunId = sessionStorage.getItem("selectedRunId") || "all";
    setupEventListeners();
    applyLanguage();
    initCharts();
    updateScanModeUI();
    loadRuns().then(() => {
        loadStats();
        loadFindings();
    });
    pollScanStatus();

    setInterval(loadStats, 8000);
    setInterval(loadRuns, 15000);
});

function t(key) {
    return (I18N[lang] && I18N[lang][key]) || I18N.en[key] || key;
}

function preferredLang() {
    const query = new URLSearchParams(window.location.search).get("lang");
    if (query === "vi" || query === "en" || query === "zh") {
        return query;
    }
    const saved = localStorage.getItem("dashboardLang");
    if (saved === "vi" || saved === "en" || saved === "zh") {
        return saved;
    }
    return "vi";
}

function showToast(text) {
    const el = document.getElementById("toast");
    el.textContent = text;
    el.classList.remove("hidden");
    if (toastTimer) {
        clearTimeout(toastTimer);
    }
    toastTimer = setTimeout(() => el.classList.add("hidden"), 2000);
}

function applyLanguage() {
    document.documentElement.lang = lang === "zh" ? "zh-CN" : lang;
    document.title = `AI API Key Scanner · ${t("title")}`;
    document.querySelectorAll("[data-i18n]").forEach((node) => {
        node.textContent = t(node.getAttribute("data-i18n"));
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach((node) => {
        node.placeholder = t(node.getAttribute("data-i18n-placeholder"));
    });
    document.querySelectorAll("[data-set-lang]").forEach((button) => {
        button.setAttribute("aria-pressed", button.getAttribute("data-set-lang") === lang ? "true" : "false");
    });
    updateScanModeUI();
    updateActiveHeader();
    rebuildDispositionFilter();
    if (platformChart) {
        platformChart.data.datasets[0].label = t("findingsCount");
        platformChart.update();
    }
    if (statusChart) {
        statusChart.data.labels = DISPOSITIONS.map((name) => t(name));
        statusChart.update();
    }
    renderCurrentPage();
}

function rebuildDispositionFilter() {
    const select = document.getElementById("filter-disposition");
    const selected = select.value;
    select.innerHTML = `<option value="">${escapeHtml(t("all"))}</option>` +
        DISPOSITIONS.map((name) => `<option value="${name}">${escapeHtml(t(name))}</option>`).join("");
    select.value = selected;
}

function setupEventListeners() {
    document.getElementById("filter-disposition").addEventListener("change", () => {
        currentPage = 0;
        renderCurrentPage();
    });

    document.getElementById("filter-platform").addEventListener("change", () => {
        currentPage = 0;
        renderCurrentPage();
    });

    document.getElementById("search-input").addEventListener("input", debounce(() => {
        currentPage = 0;
        renderCurrentPage();
    }, 250));

    document.getElementById("prev-btn").addEventListener("click", () => {
        if (currentPage > 0) {
            currentPage--;
            renderCurrentPage();
        }
    });

    document.getElementById("next-btn").addEventListener("click", () => {
        currentPage++;
        renderCurrentPage();
    });

    document.querySelectorAll("[data-set-lang]").forEach((button) => {
        button.addEventListener("click", () => {
            lang = button.getAttribute("data-set-lang");
            localStorage.setItem("dashboardLang", lang);
            applyLanguage();
            loadStats();
        });
    });

    const tokenInput = document.getElementById("dashboard-token");
    tokenInput.value = sessionStorage.getItem("dashboardToken") || "";
    const revealToggle = document.getElementById("reveal-full-toggle");
    const savedReveal = sessionStorage.getItem("dashboardRevealFull");
    if (savedReveal === "1" || (savedReveal === null && tokenInput.value)) {
        revealToggle.checked = true;
    }

    tokenInput.addEventListener("change", () => {
        const val = tokenInput.value.trim();
        sessionStorage.setItem("dashboardToken", val);
        if (val && revealToggle.checked) {
            loadRevealedKeys();
        }
    });

    revealToggle.addEventListener("change", () => {
        sessionStorage.setItem("dashboardRevealFull", revealToggle.checked ? "1" : "0");
        if (revealToggle.checked) {
            loadRevealedKeys();
        } else {
            renderCurrentPage();
        }
    });

    document.getElementById("findings-tbody").addEventListener("change", (event) => {
        const select = event.target;
        if (!select.classList.contains("disposition-select")) {
            return;
        }
        setDisposition(select.dataset.fingerprint, select.value, select);
    });

    document.getElementById("findings-tbody").addEventListener("click", (event) => {
        const btn = event.target.closest(".copy-btn");
        if (!btn) {
            return;
        }
        const value = btn.dataset.copy || "";
        if (!value) {
            return;
        }
        navigator.clipboard.writeText(value).then(() => {
            showToast(t("copied"));
        }).catch(() => {});
    });

    document.getElementById("run-all-btn").addEventListener("click", () => selectRun("all"));
    document.getElementById("refresh-runs-btn").addEventListener("click", () => loadRuns());

    document.getElementById("run-list").addEventListener("click", (event) => {
        const delBtn = event.target.closest(".run-delete-btn");
        if (delBtn) {
            event.stopPropagation();
            deleteRun(delBtn.dataset.runId);
            return;
        }
        const item = event.target.closest(".run-item");
        if (item && item.dataset.runId) {
            selectRun(item.dataset.runId);
        }
    });

    document.getElementById("scan-mode").addEventListener("change", updateScanModeUI);
    document.getElementById("scan-browse-btn").addEventListener("click", browseLocalFolder);
    document.getElementById("scan-start-btn").addEventListener("click", startWebScan);
    document.getElementById("scan-stop-btn").addEventListener("click", stopWebScan);
    document.getElementById("scan-toggle-logs").addEventListener("click", () => {
        const logsEl = document.getElementById("scan-logs");
        const btn = document.getElementById("scan-toggle-logs");
        const isHidden = logsEl.classList.toggle("hidden");
        btn.textContent = isHidden ? t("toggleLogs") : t("hideLogs");
    });
}

function getDashboardToken() {
    const tokenInput = document.getElementById("dashboard-token");
    const token = (tokenInput.value || "").trim();
    if (token) {
        sessionStorage.setItem("dashboardToken", token);
    }
    return token;
}

function runQueryParam() {
    if (!selectedRunId || selectedRunId === "all") {
        return "";
    }
    return `run_id=${encodeURIComponent(selectedRunId)}`;
}

/* ===== Scan History Sidebar ===== */

async function loadRuns() {
    try {
        const res = await fetch("/api/runs");
        const data = await res.json();
        scanRuns = Array.isArray(data.runs) ? data.runs : [];
        document.getElementById("run-all-count").textContent = data.total_all || 0;

        if (selectedRunId !== "all" && !scanRuns.some((r) => r.id === selectedRunId)) {
            selectedRunId = "all";
            sessionStorage.setItem("selectedRunId", "all");
        }
        renderRuns();
        updateActiveHeader();
    } catch (err) {
        console.error("Failed to load runs:", err);
    }
}

function formatRunTime(iso) {
    if (!iso) {
        return "";
    }
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) {
        return iso.slice(0, 16).replace("T", " ");
    }
    const hh = String(d.getHours()).padStart(2, "0");
    const mm = String(d.getMinutes()).padStart(2, "0");
    const dd = String(d.getDate()).padStart(2, "0");
    const mo = String(d.getMonth() + 1).padStart(2, "0");
    return `${hh}:${mm} · ${dd}/${mo}`;
}

function runKindIcon(kind) {
    if (kind === "local") {
        return `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>`;
    }
    return `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M15 22v-4a4.8 4.8 0 0 0-1-3.5c3 0 6-2 6-5.5.08-1.25-.27-2.48-1-3.5.28-1.15.28-2.35 0-3.5 0 0-1 0-3 1.5-2.64-.5-5.36-.5-8 0C6 2 5 2 5 2c-.3 1.15-.3 2.35 0 3.5A5.403 5.403 0 0 0 4 9c0 3.5 3 5.5 6 5.5-.39.49-.68 1.05-.85 1.65-.17.6-.22 1.23-.15 1.85v4"/><path d="M9 18c-4.51 2-5-2-7-2"/></svg>`;
}

function renderRuns() {
    const allBtn = document.getElementById("run-all-btn");
    allBtn.classList.toggle("active", selectedRunId === "all");

    const listEl = document.getElementById("run-list");
    if (!scanRuns.length) {
        listEl.innerHTML = `<div class="run-empty">${escapeHtml(t("noHistory"))}</div>`;
        return;
    }

    listEl.innerHTML = scanRuns.map((run) => {
        const active = run.id === selectedRunId ? " active" : "";
        const badgeCls = run.total_keys > 0 ? "run-badge has-keys" : "run-badge";
        return `
        <div class="run-item${active}" role="button" tabindex="0" data-run-id="${escapeHtml(run.id)}" title="${escapeHtml(run.label)}">
            <span class="run-icon">${runKindIcon(run.kind)}</span>
            <span class="run-info">
                <span class="run-title">${escapeHtml(run.label)}</span>
                <span class="run-meta">${escapeHtml(formatRunTime(run.started_at))}</span>
            </span>
            <span class="run-right">
                <span class="${badgeCls}">${run.total_keys}</span>
                <button type="button" class="run-delete-btn" data-run-id="${escapeHtml(run.id)}" title="Delete">&times;</button>
            </span>
        </div>`;
    }).join("");
}

function selectRun(runId) {
    selectedRunId = runId || "all";
    sessionStorage.setItem("selectedRunId", selectedRunId);
    currentPage = 0;
    renderRuns();
    updateActiveHeader();
    loadStats();
    loadFindings();
}

function updateActiveHeader() {
    const titleEl = document.getElementById("active-run-title");
    const pillEl = document.getElementById("active-scope-pill");
    const timeEl = document.getElementById("active-scope-time");
    if (!titleEl) {
        return;
    }
    if (selectedRunId === "all") {
        pillEl.textContent = t("scopeAll");
        timeEl.textContent = "";
        titleEl.textContent = t("title");
        return;
    }
    const run = scanRuns.find((r) => r.id === selectedRunId);
    if (!run) {
        pillEl.textContent = t("scopeAll");
        timeEl.textContent = "";
        titleEl.textContent = t("title");
        return;
    }
    const scopeKey = run.kind === "local" ? "scopeLocal" : (run.kind === "org" ? "scopeOrg" : "scopeRepo");
    pillEl.textContent = t(scopeKey);
    timeEl.textContent = formatRunTime(run.started_at);
    titleEl.textContent = run.label;
}

async function deleteRun(runId) {
    const token = getDashboardToken();
    if (!token) {
        showToast(t("needToken"));
        document.getElementById("dashboard-token").focus();
        return;
    }
    if (!window.confirm(t("confirmDeleteRun"))) {
        return;
    }
    try {
        const res = await fetch(`/api/runs/${encodeURIComponent(runId)}`, {
            method: "DELETE",
            headers: { "X-API-Token": token },
        });
        if (!res.ok) {
            const data = await res.json().catch(() => ({}));
            showToast(data.error || t("saveError"));
            return;
        }
        if (selectedRunId === runId) {
            selectedRunId = "all";
            sessionStorage.setItem("selectedRunId", "all");
        }
        showToast(t("deletedRun"));
        await loadRuns();
        loadStats();
        loadFindings();
    } catch (err) {
        console.error(err);
    }
}

/* ===== Scan Runner ===== */

function updateScanModeUI() {
    const modeEl = document.getElementById("scan-mode");
    if (!modeEl) {
        return;
    }
    const mode = modeEl.value;
    const targetInput = document.getElementById("scan-target");
    const browseBtn = document.getElementById("scan-browse-btn");
    const ghGroup = document.getElementById("scan-gh-token-group");
    const noHistoryGroup = document.getElementById("scan-no-history-group");

    if (mode === "local") {
        targetInput.placeholder = t("placeholderLocal");
        browseBtn.classList.remove("hidden");
        noHistoryGroup.classList.remove("hidden");
        ghGroup.classList.add("hidden");
    } else if (mode === "repo") {
        targetInput.placeholder = t("placeholderRepo");
        browseBtn.classList.add("hidden");
        noHistoryGroup.classList.remove("hidden");
        ghGroup.classList.remove("hidden");
    } else {
        targetInput.placeholder = t("placeholderOrg");
        browseBtn.classList.add("hidden");
        noHistoryGroup.classList.add("hidden");
        ghGroup.classList.remove("hidden");
    }
}

async function browseLocalFolder() {
    const msg = document.getElementById("scan-message");
    const token = getDashboardToken();
    if (!token) {
        msg.textContent = t("needToken");
        document.getElementById("dashboard-token").focus();
        return;
    }
    const btn = document.getElementById("scan-browse-btn");
    btn.disabled = true;
    msg.textContent = t("browsing");
    try {
        const res = await fetch("/api/scan/browse", {
            method: "POST",
            headers: { "X-API-Token": token },
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
            msg.textContent = data.error || "Browse failed";
            return;
        }
        if (data.path) {
            document.getElementById("scan-target").value = data.path;
        }
        msg.textContent = "";
    } catch (err) {
        msg.textContent = String(err);
    } finally {
        btn.disabled = false;
    }
}

async function startWebScan() {
    const msg = document.getElementById("scan-message");
    const token = getDashboardToken();
    if (!token) {
        msg.textContent = t("needToken");
        document.getElementById("dashboard-token").focus();
        return;
    }
    const mode = document.getElementById("scan-mode").value;
    const target = (document.getElementById("scan-target").value || "").trim();
    if (!target) {
        msg.textContent = t("needTarget");
        document.getElementById("scan-target").focus();
        return;
    }
    const noGitHistory = document.getElementById("scan-no-history").checked;
    const githubToken = (document.getElementById("scan-gh-token").value || "").trim();

    msg.textContent = t("scanStarted");
    document.getElementById("scan-logs").classList.remove("hidden");
    document.getElementById("scan-toggle-logs").classList.remove("hidden");
    document.getElementById("scan-toggle-logs").textContent = t("hideLogs");

    try {
        const res = await fetch("/api/scan/start", {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "X-API-Token": token,
            },
            body: JSON.stringify({
                mode,
                target,
                no_git_history: noGitHistory,
                github_token: githubToken,
            }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
            msg.textContent = data.error || "Failed to start scan";
            return;
        }
        wasScanRunning = true;
        scheduleScanPoll(500);
    } catch (err) {
        msg.textContent = String(err);
    }
}

async function stopWebScan() {
    const msg = document.getElementById("scan-message");
    const token = getDashboardToken();
    if (!token) {
        msg.textContent = t("needToken");
        return;
    }
    try {
        const res = await fetch("/api/scan/stop", {
            method: "POST",
            headers: { "X-API-Token": token },
        });
        if (res.ok) {
            msg.textContent = t("scanStopped");
        }
    } catch (err) {
        console.error(err);
    }
}

function scheduleScanPoll(delayMs) {
    if (scanPollTimer) {
        clearTimeout(scanPollTimer);
    }
    scanPollTimer = setTimeout(pollScanStatus, delayMs);
}

async function pollScanStatus() {
    try {
        const res = await fetch("/api/scan/status");
        const data = await res.json();
        const startBtn = document.getElementById("scan-start-btn");
        const stopBtn = document.getElementById("scan-stop-btn");
        const logsEl = document.getElementById("scan-logs");
        const toggleBtn = document.getElementById("scan-toggle-logs");
        const msg = document.getElementById("scan-message");

        if (Array.isArray(data.logs) && data.logs.length > 0) {
            logsEl.textContent = data.logs.join("\n");
            logsEl.scrollTop = logsEl.scrollHeight;
            toggleBtn.classList.remove("hidden");
        }

        if (data.running) {
            startBtn.disabled = true;
            stopBtn.classList.remove("hidden");
            msg.textContent = `${t("scanStarted")} (${data.target})`;
            wasScanRunning = true;
            scheduleScanPoll(1500);
        } else {
            startBtn.disabled = false;
            stopBtn.classList.add("hidden");
            if (wasScanRunning) {
                wasScanRunning = false;
                if (data.exit_code === 0) {
                    msg.textContent = t("scanFinished");
                } else {
                    msg.textContent = `${t("scanFailed")}: ${data.exit_code}`;
                }
                await loadRuns();
                if (data.last_run_id) {
                    selectRun(data.last_run_id);
                } else {
                    loadStats();
                    loadFindings();
                }
            }
        }
    } catch (err) {
        console.error("Failed to poll scan status:", err);
    }
}

/* ===== Stats & Findings ===== */

async function loadStats() {
    try {
        const qs = runQueryParam();
        const response = await fetch(qs ? `/api/stats?${qs}` : "/api/stats");
        const stats = await response.json();
        const counts = stats.dispositions || {};

        document.getElementById("total-findings").textContent = stats.total_keys || 0;
        document.getElementById("open-findings").textContent = counts.open || 0;
        document.getElementById("notified-findings").textContent = counts.notified || 0;
        document.getElementById("rotated-findings").textContent = counts.rotated || 0;

        const statusText = document.getElementById("status-text");
        const dot = document.querySelector(".status-indicator");
        if (stats.is_running) {
            statusText.textContent = t("scanning");
            dot.style.background = "#10b981";
        } else {
            statusText.textContent = t("idle");
            dot.style.background = "#64748b";
        }

        updateCharts(stats);
    } catch (error) {
        console.error("Failed to load stats:", error);
    }
}

async function loadFindings() {
    try {
        const qs = runQueryParam();
        const response = await fetch(qs ? `/api/findings?${qs}` : "/api/findings");
        const data = await response.json();
        allFindings = Array.isArray(data.findings) ? data.findings : [];
        fillPlatforms(allFindings);
        const revealToggle = document.getElementById("reveal-full-toggle");
        if (revealToggle && revealToggle.checked && getDashboardToken()) {
            await loadRevealedKeys(false);
        }
        renderCurrentPage();
    } catch (error) {
        console.error("Failed to load findings:", error);
        document.getElementById("findings-tbody").innerHTML =
            `<tr><td colspan="5" class="loading">${escapeHtml(t("loadError"))}</td></tr>`;
    }
}

async function loadRevealedKeys(shouldRender = true) {
    const token = getDashboardToken();
    const message = document.getElementById("disposition-message");
    if (!token) {
        if (shouldRender) {
            message.textContent = t("needToken");
            document.getElementById("dashboard-token").focus();
        }
        return;
    }
    try {
        const qs = runQueryParam();
        const url = qs ? `/api/findings/reveal?limit=1000&${qs}` : "/api/findings/reveal?limit=1000";
        const res = await fetch(url, {
            headers: { "X-API-Token": token },
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
            if (shouldRender) {
                message.textContent = data.error || t("saveError");
            }
            return;
        }
        const map = {};
        (data.keys || []).forEach((item) => {
            if (item.key_hash && item.api_key) {
                map[item.key_hash] = item.api_key;
            }
        });
        revealedKeys = map;
        if (shouldRender) {
            message.textContent = "";
            renderCurrentPage();
        }
    } catch (err) {
        console.error("Failed to reveal keys:", err);
    }
}

function fillPlatforms(findings) {
    const select = document.getElementById("filter-platform");
    const selected = select.value;
    const names = [...new Set(findings.map((item) => item.platform).filter(Boolean))].sort();
    select.innerHTML = `<option value="">${escapeHtml(t("all"))}</option>`;
    names.forEach((platform) => {
        const option = document.createElement("option");
        option.value = platform;
        option.textContent = platform;
        select.appendChild(option);
    });
    if (names.includes(selected)) {
        select.value = selected;
    }
}

function filteredFindings() {
    const disposition = document.getElementById("filter-disposition").value;
    const platform = document.getElementById("filter-platform").value;
    const search = document.getElementById("search-input").value.trim().toLowerCase();

    return allFindings.filter((item) => {
        if (disposition && item.disposition !== disposition) {
            return false;
        }
        if (platform && item.platform !== platform) {
            return false;
        }
        if (!search) {
            return true;
        }
        const fullKey = revealedKeys[item.fingerprint] || "";
        const haystack = [
            item.fingerprint,
            item.preview,
            fullKey,
            item.location,
            item.repo,
            item.path,
            item.platform,
        ].join(" ").toLowerCase();
        return haystack.includes(search);
    });
}

function renderCurrentPage() {
    const rows = filteredFindings();
    const start = currentPage * pageSize;
    const page = rows.slice(start, start + pageSize);
    renderFindings(page);
    updatePagination(rows.length);
}

function platformClass(platform) {
    const clean = (platform || "").toLowerCase().replace(/[^a-z0-9_]/g, "");
    return clean ? `platform-badge platform-${clean}` : "platform-badge";
}

function renderFindings(findings) {
    const tbody = document.getElementById("findings-tbody");

    if (findings.length === 0) {
        tbody.innerHTML = `<tr><td colspan="5" class="loading">${escapeHtml(t("empty"))}</td></tr>`;
        return;
    }

    const showFull = Boolean(document.getElementById("reveal-full-toggle")?.checked);
    tbody.innerHTML = findings.map((item) => {
        const disposition = item.disposition || "open";
        const fp = item.fingerprint || "";
        const fullKey = revealedKeys[fp] || "";
        const keyText = (showFull && fullKey) ? fullKey : (item.preview || "");
        const copyVal = (showFull && fullKey) ? fullKey : (item.preview || "");
        return `
        <tr>
            <td><span class="${platformClass(item.platform)}">${escapeHtml(item.platform || "")}</span></td>
            <td>
                <div class="key-cell">
                    <code class="key-text">${escapeHtml(keyText)}</code>
                    <button type="button" class="copy-btn" data-copy="${escapeHtml(copyVal)}" title="${escapeHtml(t("copy"))}">${escapeHtml(t("copy"))}</button>
                </div>
            </td>
            <td>${locationCell(item)}</td>
            <td>${dispositionSelect(fp, disposition)}</td>
            <td>
                <div class="fp-cell">
                    <span class="fingerprint" title="${escapeHtml(fp)}">${escapeHtml(shortFingerprint(fp))}</span>
                    <button type="button" class="copy-btn" data-copy="${escapeHtml(fp)}" title="${escapeHtml(t("copy"))}">${escapeHtml(t("copy"))}</button>
                </div>
            </td>
        </tr>`;
    }).join("");
}

function shortFingerprint(value) {
    const text = value || "";
    if (text.length <= 12) {
        return text;
    }
    return `${text.slice(0, 6)}…${text.slice(-4)}`;
}

function dispositionSelect(fingerprint, current) {
    const options = DISPOSITIONS.map((value) => {
        const selected = value === current ? " selected" : "";
        return `<option value="${value}"${selected}>${escapeHtml(t(value))}</option>`;
    }).join("");
    return `<select class="disposition-select status-${escapeHtml(current)}" data-fingerprint="${escapeHtml(fingerprint || "")}" data-current="${escapeHtml(current)}">${options}</select>`;
}

async function setDisposition(fingerprint, disposition, select) {
    const message = document.getElementById("disposition-message");
    const token = getDashboardToken();
    if (!token) {
        select.value = select.dataset.current || "open";
        message.textContent = t("needToken");
        document.getElementById("dashboard-token").focus();
        return;
    }
    message.textContent = t("updating");
    try {
        const response = await fetch("/api/findings/disposition", {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "X-API-Token": token,
            },
            body: JSON.stringify({ fingerprint, disposition }),
        });
        const body = await response.json().catch(() => ({}));
        if (!response.ok) {
            select.value = select.dataset.current || "open";
            message.textContent = body.error || t("saveError");
            return;
        }
        select.dataset.current = disposition;
        select.className = `disposition-select status-${disposition}`;
        const row = allFindings.find((item) => item.fingerprint === fingerprint);
        if (row) {
            row.disposition = disposition;
        }
        message.textContent = t("updated");
        loadStats();
    } catch (error) {
        select.value = select.dataset.current || "open";
        message.textContent = t("saveError");
        console.error(error);
    }
}

function locationCell(item) {
    const value = item.location || "";
    if (!value) {
        return "-";
    }
    const place = readableLocation(item);
    const inner = `<span class="loc"><span class="loc-repo">${escapeHtml(place.repo)}</span>${place.path ? `<span class="loc-path">${escapeHtml(place.path)}</span>` : ""}</span>`;
    if (/^https?:\/\//i.test(value)) {
        return `<a href="${escapeHtml(value)}" target="_blank" rel="noopener" class="source-link" title="${escapeHtml(value)}">${inner}</a>`;
    }
    return `<span title="${escapeHtml(value)}">${inner}</span>`;
}

function readableLocation(item) {
    const repo = item.repo || "";
    const path = item.path || "";
    if (repo || path) {
        return { repo: repo || path, path: repo ? path : "" };
    }
    const raw = item.location || "-";
    if (raw.startsWith("local://")) {
        return { repo: raw.slice(8), path: "" };
    }
    return { repo: raw, path: "" };
}

function updatePagination(total) {
    const totalPages = Math.max(1, Math.ceil(total / pageSize));
    if (currentPage > totalPages - 1) {
        currentPage = totalPages - 1;
    }
    let label = `Page ${currentPage + 1} of ${totalPages} · ${total}`;
    if (lang === "vi") {
        label = `Trang ${currentPage + 1} / ${totalPages} · ${total} kết quả`;
    } else if (lang === "zh") {
        label = `第 ${currentPage + 1} / ${totalPages} 页 · ${total} 条`;
    }
    document.getElementById("page-info").textContent = label;
    document.getElementById("prev-btn").disabled = currentPage === 0;
    document.getElementById("next-btn").disabled = currentPage >= totalPages - 1;
}

function chartFont() {
    return { family: '"Inter", "Segoe UI", sans-serif', size: 12 };
}

function initCharts() {
    const platformCtx = document.getElementById("platformChart").getContext("2d");
    const statusCtx = document.getElementById("statusChart").getContext("2d");
    const common = {
        responsive: true,
        maintainAspectRatio: false,
        animation: false,
    };

    platformChart = new Chart(platformCtx, {
        type: "bar",
        data: {
            labels: [],
            datasets: [{
                label: t("findingsCount"),
                data: [],
                backgroundColor: "#4f46e5",
                borderRadius: 6,
                maxBarThickness: 28,
            }],
        },
        options: {
            ...common,
            plugins: {
                legend: { display: false },
                tooltip: { titleFont: chartFont(), bodyFont: chartFont() },
            },
            scales: {
                y: {
                    beginAtZero: true,
                    ticks: { precision: 0, stepSize: 1, color: "#64748b", font: chartFont() },
                    grid: { color: "#f1f5f9" },
                    border: { display: false },
                },
                x: {
                    ticks: { color: "#64748b", font: chartFont() },
                    grid: { display: false },
                    border: { display: false },
                },
            },
        },
    });

    statusChart = new Chart(statusCtx, {
        type: "doughnut",
        data: {
            labels: DISPOSITIONS.map((name) => t(name)),
            datasets: [{
                data: [0, 0, 0, 0],
                backgroundColor: ["#2563eb", "#f59e0b", "#10b981", "#94a3b8"],
                borderWidth: 2,
                borderColor: "#ffffff",
                hoverOffset: 0,
            }],
        },
        options: {
            ...common,
            cutout: "68%",
            plugins: {
                legend: {
                    position: "right",
                    labels: {
                        boxWidth: 10,
                        boxHeight: 10,
                        padding: 12,
                        color: "#0f172a",
                        font: chartFont(),
                    },
                },
            },
        },
    });
}

function updateCharts(stats) {
    if (platformChart && stats.top_platforms) {
        platformChart.data.labels = stats.top_platforms.map((item) => item.platform);
        platformChart.data.datasets[0].data = stats.top_platforms.map((item) => item.count);
        platformChart.data.datasets[0].label = t("findingsCount");
        platformChart.update();
    }

    if (statusChart) {
        const counts = stats.dispositions || {};
        statusChart.data.labels = DISPOSITIONS.map((name) => t(name));
        statusChart.data.datasets[0].data = DISPOSITIONS.map((name) => counts[name] || 0);
        statusChart.update();
    }
}

function escapeHtml(text) {
    const div = document.createElement("div");
    div.textContent = text == null ? "" : String(text);
    return div.innerHTML;
}

function debounce(func, wait) {
    let timeout;
    return function executedFunction(...args) {
        const later = () => {
            clearTimeout(timeout);
            func(...args);
        };
        clearTimeout(timeout);
        timeout = setTimeout(later, wait);
    };
}
