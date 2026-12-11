/**
 * PhishGuard AI — Frontend Application Controller
 */
document.addEventListener("DOMContentLoaded", () => {
    let currentMsgMode = "email";
    let charts = { verdicts: null, modes: null, trends: null };

    // Navigation
    const navButtons = document.querySelectorAll(".nav-btn");
    const pageSections = document.querySelectorAll(".page-section");
    const historyDock = document.getElementById("section-history");

    function navigateTo(sectionId) {
        navButtons.forEach(b => b.classList.toggle("active", b.dataset.section === sectionId));
        pageSections.forEach(s => s.classList.toggle("active", s.id === `section-${sectionId}`));
        // Keep Scan History visible below both Message Scanner and URL Scanner
        if (historyDock) {
            historyDock.classList.toggle("hidden", sectionId === "analytics");
        }
        if (sectionId === "analytics") {
            requestAnimationFrame(() => loadAnalytics());
        } else {
            loadScanHistory();
        }
    }

    navButtons.forEach(btn => {
        btn.addEventListener("click", () => navigateTo(btn.dataset.section));
    });

    // System Health
    const statusPill = document.getElementById("system-status-pill");
    const statusText = document.getElementById("system-status-text");

    async function checkSystemHealth() {
        try {
            const res = await fetch("/api/health");
            const data = await res.json();
            const dot = statusPill.querySelector(".status-dot");
            dot.classList.remove("pulsing");
            dot.classList.add("active");
            const dbLabel = data.components?.database_backend === "postgresql" ? "PostgreSQL" : "SQLite";
            const mlReady = data.components?.message_model_loaded && data.components?.url_model_loaded;
            statusText.textContent = `${mlReady ? "AI Ready" : "Heuristic"} • ${dbLabel}`;
        } catch {
            statusText.textContent = "Backend Offline";
        }
    }

    // Message Scanner
    const msgTabs = document.querySelectorAll("#section-message-scanner .tab-btn");
    const groupSubject = document.getElementById("group-subject");
    const inputSubject = document.getElementById("input-subject");
    const inputMessage = document.getElementById("input-message");
    const labelMessage = document.getElementById("label-message");
    const msgCharCount = document.getElementById("message-char-count");
    const btnScanMsg = document.getElementById("btn-scan-msg");
    const msgSpinner = document.getElementById("msg-spinner");

    function switchMsgMode(mode) {
        currentMsgMode = mode;
        msgTabs.forEach(t => t.classList.toggle("active", t.dataset.mode === mode));
        if (mode === "email") {
            groupSubject.classList.remove("hidden");
            labelMessage.textContent = "Email Body Content";
        } else if (mode === "sms") {
            groupSubject.classList.add("hidden");
            labelMessage.textContent = "SMS Message Content";
        } else {
            groupSubject.classList.add("hidden");
            labelMessage.textContent = "General Text Content";
        }
    }

    msgTabs.forEach(t => t.addEventListener("click", () => switchMsgMode(t.dataset.mode)));
    inputMessage.addEventListener("input", () => {
        const len = inputMessage.value.length;
        msgCharCount.textContent = `${len.toLocaleString()} character${len === 1 ? "" : "s"}`;
    });

    document.getElementById("btn-clear-msg").addEventListener("click", () => {
        inputSubject.value = "";
        inputMessage.value = "";
        msgCharCount.textContent = "0 characters";
        document.getElementById("msg-placeholder").classList.remove("hidden");
        document.getElementById("msg-result-content").classList.add("hidden");
        document.getElementById("msg-error-box").classList.add("hidden");
        document.getElementById("msg-report-badge").className = "badge badge-idle";
        document.getElementById("msg-report-badge").textContent = "Standby";
    });

    // Quick Message Samples
    document.getElementById("sample-bank-phish").addEventListener("click", () => {
        switchMsgMode("email");
        inputSubject.value = "URGENT: Unauthorized access detected on your PayPal Account";
        inputMessage.value = "Dear Customer, your account has been temporarily restricted. Confirm your identity and verify your password within 24 hours: http://paypal-security-update.xyz/verify";
        inputMessage.dispatchEvent(new Event("input"));
    });
    document.getElementById("sample-smish-parcel").addEventListener("click", () => {
        switchMsgMode("sms");
        inputMessage.value = "USPS: Package delivery on hold due to unpaid customs fee of $2.99. Confirm address within 12 hours: http://tinyurl.com/usps-address-confirm";
        inputMessage.dispatchEvent(new Event("input"));
    });
    document.getElementById("sample-otp-scam").addEventListener("click", () => {
        switchMsgMode("sms");
        inputMessage.value = "Bank Fraud Agent: To block the unauthorized $1,200 charge, reply immediately with the 6-digit OTP code sent to your phone.";
        inputMessage.dispatchEvent(new Event("input"));
    });
    document.getElementById("sample-safe-invite").addEventListener("click", () => {
        switchMsgMode("email");
        inputSubject.value = "Quarterly Architecture Review Notes";
        inputMessage.value = "Hi Team, attached are the summary notes from yesterday's architecture review. Please check the migration timeline before Thursday's sync.";
        inputMessage.dispatchEvent(new Event("input"));
    });

    document.getElementById("message-form").addEventListener("submit", async () => {
        const errBox = document.getElementById("msg-error-box");
        errBox.classList.add("hidden");
        const text = inputMessage.value.trim();
        if (!text) {
            errBox.textContent = "Please enter a message to analyze.";
            errBox.classList.remove("hidden");
            return;
        }
        btnScanMsg.disabled = true;
        msgSpinner.classList.remove("hidden");

        try {
            const res = await fetch("/api/analyze/message", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ mode: currentMsgMode, subject: inputSubject.value.trim(), text }),
            });
            const data = await res.json();
            if (!res.ok) {
                errBox.textContent = data.message || "Message analysis failed.";
                errBox.classList.remove("hidden");
                return;
            }
            renderThreatReport("msg", currentMsgMode.toUpperCase(), data);
            loadScanHistory();
            loadAnalytics();
        } catch {
            errBox.textContent = "Network error communicating with detection backend.";
            errBox.classList.remove("hidden");
        } finally {
            btnScanMsg.disabled = false;
            msgSpinner.classList.add("hidden");
        }
    });

    // URL Scanner
    const inputUrl = document.getElementById("input-url");
    const btnScanUrl = document.getElementById("btn-scan-url");
    const urlSpinner = document.getElementById("url-spinner");

    document.getElementById("btn-clear-url").addEventListener("click", () => {
        inputUrl.value = "";
        document.getElementById("url-placeholder").classList.remove("hidden");
        document.getElementById("url-result-content").classList.add("hidden");
        document.getElementById("url-error-box").classList.add("hidden");
        document.getElementById("url-report-badge").className = "badge badge-idle";
        document.getElementById("url-report-badge").textContent = "Standby";
    });

    document.getElementById("sample-phish-url").addEventListener("click", () => {
        inputUrl.value = "https://secure.account.paypal.com.verify-access.xyz/login?redirect=http://evil.top";
    });
    document.getElementById("sample-ip-url").addEventListener("click", () => {
        inputUrl.value = "http://192.168.1.100:8080/chase-online-login/verify.html";
    });
    document.getElementById("sample-safe-url").addEventListener("click", () => {
        inputUrl.value = "https://en.wikipedia.org/wiki/Phishing";
    });

    document.getElementById("url-form").addEventListener("submit", async () => {
        const errBox = document.getElementById("url-error-box");
        errBox.classList.add("hidden");
        const url = inputUrl.value.trim();
        if (!url) {
            errBox.textContent = "Please enter a URL to inspect.";
            errBox.classList.remove("hidden");
            return;
        }
        btnScanUrl.disabled = true;
        urlSpinner.classList.remove("hidden");

        try {
            const res = await fetch("/api/analyze/url", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ url }),
            });
            const data = await res.json();
            if (!res.ok) {
                errBox.textContent = data.message || "URL analysis failed.";
                errBox.classList.remove("hidden");
                return;
            }
            renderThreatReport("url", "URL", data);
            loadScanHistory();
            loadAnalytics();
        } catch {
            errBox.textContent = "Network error communicating with detection backend.";
            errBox.classList.remove("hidden");
        } finally {
            btnScanUrl.disabled = false;
            urlSpinner.classList.add("hidden");
        }
    });

    function renderThreatReport(prefix, modeLabel, data) {
        document.getElementById(`${prefix}-placeholder`).classList.add("hidden");
        const container = document.getElementById(`${prefix}-result-content`);
        container.classList.remove("hidden");

        const risk = (data.risk_level || "Low").toLowerCase();
        const verdict = data.verdict || "Safe";
        const riskScore = data.risk_score ?? 0;
        const confPct = data.confidence_percentage !== null && data.confidence_percentage !== undefined
            ? `${data.confidence_percentage}%`
            : "Heuristic Only";
        const bannerClass = verdict === "Likely Phishing" ? "verdict-phishing"
            : (verdict === "Suspicious" ? "verdict-suspicious" : "verdict-safe");
        const meterColor = risk === "high" ? "var(--danger-red)" : (risk === "medium" ? "var(--warning-amber)" : "var(--success-green)");

        const badge = document.getElementById(`${prefix}-report-badge`);
        badge.textContent = `${modeLabel} REPORT`;
        badge.className = `badge badge-${risk}`;

        const indicatorsHtml = (data.indicators || []).length === 0
            ? `<div class="indicator-item"><span class="indicator-det">No threat indicators triggered.</span></div>`
            : data.indicators.map(ind => `
                <div class="indicator-item ${escapeHtml((ind.severity || "low").toLowerCase())}">
                    <span class="indicator-cat">${escapeHtml(ind.category)}</span>
                    <span class="indicator-det">${escapeHtml(ind.detail)}</span>
                </div>
            `).join("");

        const savedNotice = data.saved_to_history
            ? `<span class="metric-sub" style="color: var(--success-green);">Saved to persistent history</span>`
            : `<span class="metric-sub">Analysis complete</span>`;

        container.innerHTML = `
            <div class="verdict-banner ${bannerClass}">
                <div>
                    <span class="verdict-title">${escapeHtml(verdict)}</span>
                    <span class="verdict-sub">${escapeHtml(data.verdict_detail || data.status || "")}</span>
                </div>
                <span class="risk-pill ${risk}">${escapeHtml(risk.toUpperCase())} RISK</span>
            </div>

            <div class="metrics-grid">
                <div class="metric-box">
                    <span class="metric-label">Overall Risk Score</span>
                    <span class="metric-value">${riskScore} / 100</span>
                    <div class="meter-bar-track">
                        <div class="meter-bar-fill" style="width:${riskScore}%; background:${meterColor};"></div>
                    </div>
                </div>
                <div class="metric-box">
                    <span class="metric-label">Model Confidence (Class Prob.)</span>
                    <span class="metric-value">${escapeHtml(confPct)}</span>
                    ${savedNotice}
                </div>
            </div>

            <div class="section-label">Explainable AI Summary</div>
            <div class="explanation-box">${escapeHtml(data.explanation || "")}</div>

            <div class="section-label">Detected Indicators</div>
            <div class="indicators-list">${indicatorsHtml}</div>

            <div class="section-label">Recommended Actions</div>
            <div class="recommendation-box">${escapeHtml(data.recommendation || "")}</div>
        `;
    }

    // Scan History & Filters
    const historyTbody = document.getElementById("history-tbody");
    const filterSearch = document.getElementById("filter-search");
    const filterMode = document.getElementById("filter-mode");
    const filterVerdict = document.getElementById("filter-verdict");
    const filterDateFrom = document.getElementById("filter-date-from");
    const filterDateTo = document.getElementById("filter-date-to");
    const filterSort = document.getElementById("filter-sort");

    function buildHistoryParams() {
        const params = new URLSearchParams();
        if (filterSearch.value.trim()) params.set("q", filterSearch.value.trim());
        if (filterMode.value !== "ALL") params.set("mode", filterMode.value);
        if (filterVerdict.value !== "all") params.set("verdict", filterVerdict.value);
        if (filterDateFrom.value) params.set("date_from", filterDateFrom.value);
        if (filterDateTo.value) params.set("date_to", filterDateTo.value);
        params.set("sort", filterSort.value);
        return params.toString();
    }

    async function loadScanHistory() {
        try {
            const res = await fetch(`/api/history?${buildHistoryParams()}`);
            if (!res.ok) return;
            const data = await res.json();
            const rows = data.history || [];
            if (rows.length === 0) {
                historyTbody.innerHTML = `<tr><td colspan="6" class="empty-table-cell">No matching scan records found.</td></tr>`;
                return;
            }

            historyTbody.innerHTML = rows.map(r => {
                const risk = (r.risk_level || "low").toLowerCase();
                return `
                    <tr>
                        <td class="font-mono">${escapeHtml(r.timestamp)}</td>
                        <td><span class="badge badge-cyan">${escapeHtml(r.mode)}</span></td>
                        <td title="${escapeHtml(r.target_preview)}">${escapeHtml(r.target_preview)}</td>
                        <td>${escapeHtml(r.verdict)}</td>
                        <td><span class="risk-pill ${risk}">${r.risk_score}/100 (${escapeHtml(r.risk_level)})</span></td>
                        <td>
                            <button type="button" class="btn btn-xs btn-outline" data-view="${escapeHtml(r.scan_uuid)}">Details</button>
                            <a class="btn btn-xs btn-outline" href="/api/history/${encodeURIComponent(r.scan_uuid)}/pdf" target="_blank">PDF</a>
                            <button type="button" class="btn btn-xs btn-outline-danger" data-del="${escapeHtml(r.scan_uuid)}">Delete</button>
                        </td>
                    </tr>
                `;
            }).join("");

            historyTbody.querySelectorAll("[data-view]").forEach(btn => {
                btn.addEventListener("click", () => openScanDetail(btn.dataset.view));
            });
            historyTbody.querySelectorAll("[data-del]").forEach(btn => {
                btn.addEventListener("click", async () => {
                    await fetch(`/api/history/${encodeURIComponent(btn.dataset.del)}`, { method: "DELETE" });
                    loadScanHistory();
                    loadAnalytics();
                });
            });
        } catch {
            historyTbody.innerHTML = `<tr><td colspan="6" class="empty-table-cell">Error loading scan history.</td></tr>`;
        }
    }

    [filterSearch, filterMode, filterVerdict, filterDateFrom, filterDateTo, filterSort].forEach(el => {
        el.addEventListener("change", loadScanHistory);
    });
    filterSearch.addEventListener("input", debounce(loadScanHistory, 300));
    document.getElementById("btn-refresh-history").addEventListener("click", loadScanHistory);
    document.getElementById("btn-export-csv").addEventListener("click", () => {
        window.location.href = `/api/history/export/csv?${buildHistoryParams()}`;
    });

    // Clear All Confirmation Modal
    const confirmModal = document.getElementById("confirm-modal");
    document.getElementById("btn-clear-history").addEventListener("click", () => {
        confirmModal.classList.remove("hidden");
    });
    document.getElementById("btn-close-confirm").addEventListener("click", () => confirmModal.classList.add("hidden"));
    document.getElementById("btn-cancel-clear").addEventListener("click", () => confirmModal.classList.add("hidden"));
    document.getElementById("btn-confirm-clear").addEventListener("click", async () => {
        await fetch("/api/history/clear", { method: "POST" });
        confirmModal.classList.add("hidden");
        loadScanHistory();
        loadAnalytics();
    });

    // Scan Detail Modal
    const detailModal = document.getElementById("detail-modal");
    const detailBody = document.getElementById("detail-modal-body");
    document.getElementById("btn-close-detail").addEventListener("click", () => detailModal.classList.add("hidden"));

    async function openScanDetail(uuid) {
        const res = await fetch(`/api/history/${encodeURIComponent(uuid)}`);
        if (!res.ok) return;
        const d = await res.json();
        const inds = (d.indicators || []).map(i =>
            `<li><strong>${escapeHtml(i.category)}</strong> (${escapeHtml(i.severity)}): ${escapeHtml(i.detail)}</li>`
        ).join("");
        detailBody.innerHTML = `
            <p class="font-mono" style="font-size:0.78rem;color:var(--text-muted);margin-bottom:0.75rem;">ID: ${escapeHtml(d.scan_uuid)} | ${escapeHtml(d.timestamp)}</p>
            <p style="margin-bottom:0.5rem;"><strong>Verdict:</strong> ${escapeHtml(d.verdict)} (Risk Score: ${d.risk_score}/100 - ${escapeHtml(d.risk_level)})</p>
            <p style="margin-bottom:0.75rem;"><strong>Explanation:</strong> ${escapeHtml(d.explanation)}</p>
            <p style="margin-bottom:0.35rem;"><strong>Submitted Content:</strong></p>
            <pre class="explanation-box font-mono" style="white-space:pre-wrap;word-break:break-word;">${escapeHtml(d.input_content || d.target_preview)}</pre>
            <p style="margin-bottom:0.35rem;"><strong>Indicators:</strong></p>
            <ul style="padding-left:1.2rem;margin-bottom:0.85rem;color:var(--text-secondary);font-size:0.85rem;">${inds || "<li>None</li>"}</ul>
            <a class="btn btn-sm btn-primary" href="/api/history/${encodeURIComponent(d.scan_uuid)}/pdf" target="_blank">Download PDF Report</a>
        `;
        detailModal.classList.remove("hidden");
    }

    // Analytics
    async function loadAnalytics() {
        try {
            const res = await fetch("/api/analytics");
            if (!res.ok) return;
            const data = await res.json();
            document.getElementById("an-total").textContent = data.total_scans;
            document.getElementById("an-msg-url").textContent = `${data.message_scans} / ${data.url_scans}`;
            const phishRate = data.total_scans > 0 ? Math.round((data.phishing_count / data.total_scans) * 100) : 0;
            document.getElementById("an-phish-rate").textContent = `${phishRate}%`;
            document.getElementById("an-avg-risk").textContent = data.average_risk_score;
            renderCharts(data);
        } catch { /* ignore */ }
    }

    function renderCharts(data) {
        if (typeof Chart === "undefined") return;
        const vd = data.verdict_distribution || {};
        const md = data.mode_distribution || {};
        const trends = data.daily_trends || [];

        if (charts.verdicts) charts.verdicts.destroy();
        charts.verdicts = new Chart(document.getElementById("chart-verdicts"), {
            type: "doughnut",
            data: {
                labels: ["Safe", "Suspicious", "Likely Phishing"],
                datasets: [{
                    data: [vd["Safe"] || 0, vd["Suspicious"] || 0, vd["Likely Phishing"] || 0],
                    backgroundColor: ["#10b981", "#f59e0b", "#ef4444"],
                    borderWidth: 0,
                }],
            },
            options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { labels: { color: "#cbd5e1" } } } },
        });

        if (charts.modes) charts.modes.destroy();
        charts.modes = new Chart(document.getElementById("chart-modes"), {
            type: "bar",
            data: {
                labels: ["EMAIL", "SMS", "TEXT", "URL"],
                datasets: [{
                    label: "Scans",
                    data: [md.EMAIL || 0, md.SMS || 0, md.TEXT || 0, md.URL || 0],
                    backgroundColor: ["#06b6d4", "#3b82f6", "#8b5cf6", "#14b8a6"],
                    borderRadius: 6,
                }],
            },
            options: {
                responsive: true, maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    x: { ticks: { color: "#94a3b8" }, grid: { display: false } },
                    y: { beginAtZero: true, ticks: { color: "#94a3b8", precision: 0 }, grid: { color: "rgba(148,163,184,0.1)" } },
                },
            },
        });

        if (charts.trends) charts.trends.destroy();
        charts.trends = new Chart(document.getElementById("chart-trends"), {
            type: "line",
            data: {
                labels: trends.map(t => t.date.slice(5)),
                datasets: [
                    { label: "Total Scans", data: trends.map(t => t.total), borderColor: "#06b6d4", backgroundColor: "rgba(6,182,212,0.15)", fill: true, tension: 0.3 },
                    { label: "Likely Phishing", data: trends.map(t => t.phishing), borderColor: "#ef4444", tension: 0.3 },
                ],
            },
            options: {
                responsive: true, maintainAspectRatio: false,
                plugins: { legend: { labels: { color: "#cbd5e1" } } },
                scales: {
                    x: { ticks: { color: "#94a3b8" }, grid: { display: false } },
                    y: { beginAtZero: true, ticks: { color: "#94a3b8", precision: 0 }, grid: { color: "rgba(148,163,184,0.1)" } },
                },
            },
        });
    }

    function escapeHtml(str) {
        if (str === null || str === undefined) return "";
        return String(str)
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#039;");
    }

    function debounce(fn, ms) {
        let t;
        return (...args) => { clearTimeout(t); t = setTimeout(() => fn(...args), ms); };
    }

    checkSystemHealth();
    loadScanHistory();
});
