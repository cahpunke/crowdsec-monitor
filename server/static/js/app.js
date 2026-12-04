/**
 * CrowdSec Central NOC - Dashboard Core JavaScript
 */

// Toast Notifications System
function showToast(message, type = "info") {
    const container = document.getElementById("toast-container");
    if (!container) return;

    const toast = document.createElement("div");
    let icon = "fa-circle-info text-cyan-400";
    let border = "border-cyan-500/30";
    let bg = "bg-cardbg";

    if (type === "success") {
        icon = "fa-circle-check text-emerald-400";
        border = "border-emerald-500/40";
    } else if (type === "error") {
        icon = "fa-triangle-exclamation text-rose-400";
        border = "border-rose-500/40";
    }

    toast.className = `flex items-center space-x-3 p-3.5 rounded-xl border ${border} ${bg} shadow-2xl text-xs text-white max-w-sm transition-all transform translate-y-2 opacity-0 duration-300`;
    toast.innerHTML = `
        <i class="fa-solid ${icon} text-base flex-shrink-0"></i>
        <div class="flex-1">${message}</div>
        <button onclick="this.parentElement.remove()" class="text-slate-500 hover:text-white ml-2">
            <i class="fa-solid fa-xmark"></i>
        </button>
    `;

    container.appendChild(toast);

    // Animate in
    setTimeout(() => {
        toast.classList.remove("translate-y-2", "opacity-0");
    }, 10);

    // Auto dismiss after 4 seconds
    setTimeout(() => {
        toast.classList.add("opacity-0", "translate-y-2");
        setTimeout(() => toast.remove(), 300);
    }, 4000);
}

// Modal Handlers: Add Host
async function openAddHostModal() {
    const modal = document.getElementById("addHostModal");
    if (!modal) return;
    modal.classList.remove("hidden");

    try {
        const res = await fetch("/api/v1/settings/");
        const data = await res.json();
        const codeElem = document.getElementById("installerCommandCode");
        if (codeElem) {
            codeElem.innerText = data.install_command;
        }
    } catch (e) {
        console.error("Error fetching installer command:", e);
    }
}

function closeAddHostModal() {
    const modal = document.getElementById("addHostModal");
    if (modal) modal.classList.add("hidden");
}

function copyInstallerCommand() {
    const codeElem = document.getElementById("installerCommandCode");
    if (!codeElem) return;

    navigator.clipboard.writeText(codeElem.innerText).then(() => {
        const btnText = document.getElementById("copyBtnText");
        if (btnText) {
            btnText.innerText = "Tersalin!";
            setTimeout(() => { btnText.innerText = "Salin"; }, 2000);
        }
        showToast("Perintah installer berhasil disalin!", "success");
    });
}

// Modal Handlers: Manual Ban
async function openManualBanModal() {
    const modal = document.getElementById("manualBanModal");
    if (!modal) return;
    modal.classList.remove("hidden");

    // Populate host select options
    const select = document.getElementById("banHostSelect");
    if (select) {
        try {
            const res = await fetch("/api/v1/hosts");
            const hosts = await res.json();
            select.innerHTML = '<option value="">Semua Host (Global Ban)</option>';
            hosts.forEach(h => {
                select.innerHTML += `<option value="${h.id}">${h.hostname} (${h.ip_address})</option>`;
            });
        } catch (e) {
            console.error("Error loading hosts for ban select:", e);
        }
    }
}

function closeManualBanModal() {
    const modal = document.getElementById("manualBanModal");
    if (modal) modal.classList.add("hidden");
}

async function submitManualBan(e) {
    e.preventDefault();
    const ip = document.getElementById("banIpInput").value.trim();
    const hostIdVal = document.getElementById("banHostSelect").value;
    const duration = document.getElementById("banDurationSelect").value;
    const reason = document.getElementById("banReasonInput").value.trim();

    const hostId = hostIdVal ? parseInt(hostIdVal) : null;

    try {
        const res = await fetch("/api/v1/decisions/ban", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({
                ip: ip,
                host_id: hostId,
                duration: duration,
                reason: reason
            })
        });
        const data = await res.json();
        closeManualBanModal();
        showToast(data.message, "success");
        if (typeof loadOverviewData === "function") loadOverviewData();
        if (typeof loadDecisionsTable === "function") loadDecisionsTable();
    } catch (e) {
        showToast("Gagal mengirim perintah manual ban", "error");
    }
}

// Universal IP Troubleshooter Modal
let currentTroubleshootIp = "";

function openTroubleshootModal(prefillIp = "") {
    const modal = document.getElementById("troubleshootModal");
    if (!modal) return;
    modal.classList.remove("hidden");
    const input = document.getElementById("tbIpInput");
    if (prefillIp) {
        input.value = prefillIp;
        runTroubleshootLookup();
    } else {
        input.focus();
    }
}

function closeTroubleshootModal() {
    const modal = document.getElementById("troubleshootModal");
    if (modal) modal.classList.add("hidden");
}

async function runTroubleshootLookup(e) {
    if (e) e.preventDefault();
    const ip = document.getElementById("tbIpInput").value.trim();
    if (!ip) return;
    currentTroubleshootIp = ip;

    const loading = document.getElementById("tbLoading");
    const resContainer = document.getElementById("tbResultContainer");
    loading.classList.remove("hidden");
    resContainer.classList.add("hidden");

    try {
        const res = await fetch("/api/v1/troubleshoot/lookup", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({ ip })
        });
        const data = await res.json();
        loading.classList.add("hidden");
        resContainer.classList.remove("hidden");

        if (data.status !== "ok") {
            alert(data.detail || "Gagal memeriksa IP");
            return;
        }

        // Guardrail Banner
        const gb = document.getElementById("tbGuardrailBanner");
        if (data.is_safe_subnet) {
            gb.className = "p-3.5 rounded-2xl bg-emerald-950/80 border border-emerald-800 text-xs text-emerald-300 flex items-center space-x-3";
            gb.innerHTML = `<i class="fa-solid fa-shield-halved text-emerald-400 text-base"></i><div><span class="font-bold">SUBNET AMAN KAMPUS:</span> IP ini berada di jaringan internal <code class="font-mono">${data.matched_safe_subnet}</code>. Sistem melarang auto-ban agar perkuliahan tidak terganggu.</div>`;
        } else {
            gb.className = "p-3.5 rounded-2xl bg-slate-900 border border-slate-800 text-xs text-slate-300 flex items-center space-x-3";
            gb.innerHTML = `<i class="fa-solid fa-globe text-cyan-400 text-base"></i><div><span class="font-bold">IP EKSTERNAL / PUBLIK:</span> Terbuka untuk proteksi CrowdSec dan firewall perimeter.</div>`;
        }

        // Recommendation
        document.getElementById("tbRecBanner").innerHTML = `<strong>Rekomendasi NOC:</strong> ${data.recommendation}`;

        // CrowdSec Bans
        document.getElementById("tbBansCount").innerText = `${data.active_bans_count} Active`;
        const bansList = document.getElementById("tbBansList");
        if (data.active_bans && data.active_bans.length > 0) {
            bansList.innerHTML = data.active_bans.map(b => `
                <div class="p-2 rounded-xl bg-rose-950/40 border border-rose-900/50 flex justify-between items-center text-rose-300">
                    <div>
                        <span class="font-bold text-white">${b.hostname}</span>
                        <div class="text-[10px] text-slate-400">${b.scenario} (${b.duration})</div>
                    </div>
                    <span class="font-mono text-[10px] bg-rose-950 text-rose-400 px-1.5 py-0.5 rounded border border-rose-800">BAN</span>
                </div>
            `).join("");
        } else {
            bansList.innerHTML = '<div class="text-slate-500 py-3 text-center">Tidak ada blokir CrowdSec di host mana pun.</div>';
        }

        // MikroTik & Wazuh
        const mtBadge = document.getElementById("tbMtBadge");
        if (data.mikrotik_blocked) {
            mtBadge.innerText = "MikroTik: BLOCKED";
            mtBadge.className = "text-rose-400 font-bold font-mono text-[10px]";
        } else {
            mtBadge.innerText = "MikroTik: CLEAN";
            mtBadge.className = "text-emerald-400 font-bold font-mono text-[10px]";
        }

        const mtWazuhList = document.getElementById("tbMtWazuhList");
        let extraHtml = "";
        if (data.mikrotik_blocked) {
            extraHtml += `<div class="p-2 rounded-xl bg-rose-950/40 border border-rose-900/50 text-[10px] text-rose-300">
                <strong>MikroTik Edge:</strong> Terdaftar di BLOCKED_ATTACKERS (${data.mikrotik_comment || 'Edge drop'})
            </div>`;
        }
        if (data.wazuh_alerts && data.wazuh_alerts.length > 0) {
            extraHtml += data.wazuh_alerts.map(w => `
                <div class="p-2 rounded-xl bg-purple-950/40 border border-purple-900/50 text-[10px] text-purple-300">
                    <span class="font-bold text-white">[${w.hostname}] Level ${w.level}:</span> ${w.description}
                </div>
            `).join("");
        }
        if (!extraHtml) {
            extraHtml = '<div class="text-slate-500 py-3 text-center">Tidak ada event mencurigakan di MikroTik / Wazuh.</div>';
        }
        mtWazuhList.innerHTML = extraHtml;

    } catch (err) {
        loading.classList.add("hidden");
        alert("Error saat diagnosa: " + err);
    }
}

async function executeSafeUnban() {
    if (!currentTroubleshootIp) return;
    if (!confirm(`Batalkan pemblokiran IP ${currentTroubleshootIp} di seluruh 18 host CrowdSec dan router MikroTik?`)) return;

    try {
        const res = await fetch("/api/v1/troubleshoot/safe-unban", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({ ip: currentTroubleshootIp })
        });
        const data = await res.json();
        if (data.status === "ok") {
            showToast(data.message, "success");
            runTroubleshootLookup();
        } else {
            showToast("Gagal unban: " + (data.detail || "Error"), "error");
        }
    } catch (e) {
        showToast("Error unban: " + e, "error");
    }
}

async function executeGlobalBanFromTb() {
    if (!currentTroubleshootIp) return;
    const reason = prompt("Masukkan alasan pemblokiran global (Semua Host + MikroTik):", "Global perimeter ban by NOC Troubleshooter");
    if (reason === null) return;

    try {
        const res = await fetch("/api/v1/troubleshoot/global-ban", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({ ip: currentTroubleshootIp, duration: "24h", reason: reason })
        });
        const data = await res.json();
        if (data.status === "ok") {
            showToast(data.message, "success");
            runTroubleshootLookup();
        } else {
            showToast("Gagal ban: " + (data.detail || "Error"), "error");
        }
    } catch (e) {
        showToast("Error ban: " + e, "error");
    }
}

// Close modals on clicking outside or ESC key
window.addEventListener("click", (e) => {
    const addHostModal = document.getElementById("addHostModal");
    const manualBanModal = document.getElementById("manualBanModal");
    const troubleshootModal = document.getElementById("troubleshootModal");
    if (e.target === addHostModal) closeAddHostModal();
    if (e.target === manualBanModal) closeManualBanModal();
    if (e.target === troubleshootModal) closeTroubleshootModal();
});

window.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
        closeAddHostModal();
        closeManualBanModal();
        closeTroubleshootModal();
        document.querySelectorAll(".dropdown-menu").forEach(m => m.classList.add("hidden"));
        document.querySelectorAll(".dropdown-trigger .fa-chevron-down").forEach(c => c.style.transform = "");
    }
});

// Navigation Dropdown Click/Touch Handler
function toggleNavDropdown(btn, e) {
    if (e) e.stopPropagation();
    const container = btn.closest(".dropdown-container");
    if (!container) return;
    const menu = container.querySelector(".dropdown-menu");
    if (!menu) return;
    const chevron = btn.querySelector(".fa-chevron-down");
    const isHidden = menu.classList.contains("hidden");

    // Close other dropdowns
    document.querySelectorAll(".dropdown-menu").forEach(m => {
        if (m !== menu) m.classList.add("hidden");
    });
    document.querySelectorAll(".dropdown-trigger .fa-chevron-down").forEach(c => {
        if (c !== chevron) c.style.transform = "";
    });

    if (isHidden) {
        menu.classList.remove("hidden");
        if (chevron) chevron.style.transform = "rotate(180deg)";
    } else {
        menu.classList.add("hidden");
        if (chevron) chevron.style.transform = "";
    }
}

document.addEventListener("click", (e) => {
    if (!e.target.closest(".dropdown-container")) {
        document.querySelectorAll(".dropdown-menu").forEach(m => m.classList.add("hidden"));
        document.querySelectorAll(".dropdown-trigger .fa-chevron-down").forEach(c => c.style.transform = "");
    }
});

/**
 * Universal Safe Fetch wrapper that inspects Content-Type and handles non-JSON / HTML / 401 cleanly.
 */
async function safeFetchJson(url, options = {}) {
    const opt = { ...options };
    opt.credentials = opt.credentials || "same-origin";

    if (opt.body) {
        if (typeof opt.body === "object" && !(opt.body instanceof FormData) && !(opt.body instanceof Blob)) {
            opt.body = JSON.stringify(opt.body);
        }
        opt.headers = {
            "Content-Type": "application/json",
            ...(opt.headers || {})
        };
    }

    let res;
    try {
        res = await fetch(url, opt);
    } catch (networkErr) {
        throw new Error(`Koneksi jaringan gagal: ${networkErr.message}`);
    }

    const contentType = res.headers.get("content-type") || "";
    let data = null;

    if (contentType.includes("application/json")) {
        try {
            data = await res.json();
        } catch (jsonErr) {
            throw new Error(`Respon JSON tidak valid dari server (${res.status})`);
        }
    } else {
        const text = await res.text();
        if (res.status === 401 || res.status === 403 || text.includes("/login") || text.includes("Autentikasi")) {
            throw new Error("Sesi login telah berakhir. Silakan muat ulang halaman untuk login kembali.");
        }
        if (!res.ok) {
            throw new Error(`Server error (${res.status}): ${text.substring(0, 100)}`);
        }
        throw new Error(`Respon server tidak dalam format JSON (${res.status})`);
    }

    if (!res.ok) {
        let errMsg = "";
        if (typeof data?.detail === "string") {
            errMsg = data.detail;
        } else if (Array.isArray(data?.detail)) {
            errMsg = data.detail.map(e => {
                if (typeof e === "string") return e;
                const loc = Array.isArray(e?.loc) ? e.loc.filter(x => x !== 'body').join('.') : (e?.loc || '');
                const m = e?.msg || JSON.stringify(e);
                return loc ? `${loc}: ${m}` : m;
            }).join(', ');
        } else if (typeof data?.detail === "object" && data?.detail !== null) {
            try { errMsg = JSON.stringify(data.detail); } catch(_) { errMsg = String(data.detail); }
        } else if (typeof data?.message === "string") {
            errMsg = data.message;
        } else if (typeof data?.error === "string") {
            errMsg = data.error;
        } else {
            errMsg = `HTTP Error ${res.status}`;
        }
        throw new Error(errMsg);
    }

    return data;
}

