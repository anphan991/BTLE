const MAX_POINTS = 60;
const widsAdvHistory = Array(MAX_POINTS).fill(0);
const widsAttHistory = Array(MAX_POINTS).fill(0);

let scannedDevices = [];
let selectedScanAddress = null;
let currentGattReport = null;
let currentGattSession = {};
let currentSessionSource = "empty";
let currentWidsSnapshot = null;
let pendingWrite = null;
let websocketToken = null;
let liveScanRunning = false;

const el = (id) => document.getElementById(id);

function explainButton(topic) {
  return `<button class="explain-btn" data-topic="${esc(topic)}" aria-label="Mở giải thích" title="Mở giải thích">?</button>`;
}

function esc(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function setBanner(id, msg, isError = false) {
  const box = el(id);
  if (!box) return;
  box.textContent = msg;
  box.className = isError ? "status-banner error" : "status-banner";
}

function setWorkflowStep(message) {
  const step = el("workflow-step");
  if (step) step.textContent = message;
}

function setBusy(button, busy, busyLabel = "Đang xử lý...") {
  if (!button) return;
  if (busy) {
    button.dataset.idleLabel = button.textContent;
    button.textContent = busyLabel;
    button.disabled = true;
    button.classList.add("is-loading");
  } else {
    button.textContent = button.dataset.idleLabel || button.textContent;
    button.disabled = false;
    button.classList.remove("is-loading");
  }
}

function formatErrorDetail(detail, fallback = "Đã xảy ra lỗi.") {
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    const messages = detail
      .map((item) => {
        if (typeof item === "string") return item;
        if (!item || typeof item !== "object") return String(item ?? "");
        const message = item.msg || item.message || item.detail;
        const location = Array.isArray(item.loc)
          ? item.loc.filter((part) => part !== "body").join(".")
          : "";
        return message ? (location ? `${location}: ${message}` : message) : JSON.stringify(item);
      })
      .filter(Boolean);
    return messages.join("; ") || fallback;
  }
  if (detail && typeof detail === "object") {
    return detail.message || detail.msg || detail.detail || JSON.stringify(detail);
  }
  return detail === undefined || detail === null ? fallback : String(detail);
}

function errorMessage(error, fallback = "Đã xảy ra lỗi.") {
  if (error instanceof Error && error.message) return error.message;
  return formatErrorDetail(error, fallback);
}

function switchTab(tabKey) {
  ["scanner", "gatt", "wids"].forEach((key) => {
    el(`tab-${key}`).classList.toggle("hidden", key !== tabKey);
    el(`nav-${key}`).classList.toggle("active", key === tabKey);
    el(`nav-${key}`).setAttribute("aria-selected", key === tabKey ? "true" : "false");
  });
}

async function apiPost(url, body = {}) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    try {
      const err = await res.json();
      if (err && err.detail !== undefined) msg = formatErrorDetail(err.detail, msg);
      else if (err && err.message !== undefined) msg = formatErrorDetail(err.message, msg);
    } catch (_) {}
    throw new Error(msg);
  }
  return await res.json();
}

function closeAllModals() {
  document.querySelectorAll(".modal-backdrop").forEach((m) => m.classList.add("hidden"));
  pendingWrite = null;
}

function openWriteConfirm(spec) {
  pendingWrite = { kind: "write", ...spec };
  el("write-confirm-title").textContent = "Xác nhận ghi GATT";
  el("btn-write-confirm").textContent = "Gửi payload";
  el("write-confirm-target").textContent =
    `${spec.label || "Characteristic"} (${spec.uuid}) - ${spec.encoding.toUpperCase()} - ${spec.data}`;
  el("chk-write-authorized").checked = false;
  el("btn-write-confirm").disabled = true;
  el("modal-write-confirm").classList.remove("hidden");
}

function openDosConfirm(spec) {
  pendingWrite = { kind: "dos", ...spec };
  el("write-confirm-title").textContent = "Xác nhận kiểm thử DoS / Flooding";
  el("btn-write-confirm").textContent = "Chạy kiểm thử DoS";
  el("write-confirm-target").textContent =
    `${spec.modeLabel} (${spec.address}) - Số lần: ${spec.cycles}${spec.uuid ? ` - UUID: ${spec.uuid}` : ""}`;
  el("chk-write-authorized").checked = false;
  el("btn-write-confirm").disabled = true;
  el("modal-write-confirm").classList.remove("hidden");
}

async function submitPendingWrite() {
  if (!pendingWrite || !el("chk-write-authorized").checked) return;
  const btn = el("btn-write-confirm");
  const isDos = pendingWrite.kind === "dos";
  setBusy(btn, true, isDos ? "Đang kiểm thử..." : "Đang gửi...");
  try {
    const target = currentGattSession?.address || currentGattReport?.address;
    if (!target) throw new Error("Chưa chọn target GATT để thực thi.");
    const scope = await apiPost("/api/gatt/scope/authorize", {
      address: target,
      mode: isDos ? pendingWrite.mode : "write",
    });
    if (isDos) {
      const { kind: _kind, modeLabel: _modeLabel, ...dosRequest } = pendingWrite;
      const res = await apiPost("/api/gatt/dos", {
        ...dosRequest,
        address: target,
        authorized: true,
        scope_token: scope.scope_token,
      });
      if (res.wids) renderWidsSnapshot(res.wids);
      if (res.gatt_session) {
        currentGattSession = res.gatt_session;
        renderGattTreeFiltered();
        renderNotifyStream(currentGattSession);
        updateHeaderStatus({ gatt_session: res.gatt_session });
        updateDosButtonState();
      }
      const alertCount = (res.ids_alerts || []).length;
      const summaryText =
        `[${res.label}] Thử ${res.attempts} lần (Thành công ${res.succeeded}, Lỗi ${res.failed}, Dropped=${res.dropped ? "YES" : "NO"}) ` +
        `| TB=${res.avg_ms}ms | ${res.posture} | IDS đã kích hoạt ${alertCount} cảnh báo ở Tab 3.`;
      const dosBox = el("dos-result-box");
      if (dosBox) dosBox.textContent = summaryText;
      setBanner("gatt-banner", summaryText, Boolean(res.dropped || res.failed > 0));
      closeAllModals();
      return;
    }
    const {
      kind: _kind,
      label: _displayLabel,
      readable,
      beforePreview: _beforePreview,
      beforeHex,
      ...writeRequest
    } = pendingWrite;
    const res = await apiPost("/api/gatt/write", {
      ...writeRequest,
      authorized: true,
      scope_token: scope.scope_token,
    });
    const isWarn = res.status === "ALLOWED_WRITE_OBSERVED";
    let verificationNote = "";
    if (readable) {
      try {
        const readback = await apiPost("/api/gatt/read", { uuid: writeRequest.uuid });
        const afterPreview = readback.decoded?.preview || readback.decoded?.utf8 || "";
        const afterHex = String(readback.decoded?.hex || "");
        const readbackValue = afterPreview
          ? `"${afterPreview}"`
          : afterHex
          ? `0x${afterHex}`
          : "không có dữ liệu";
        const changed =
          Boolean(beforeHex) &&
          Boolean(afterHex) &&
          beforeHex.toLowerCase() !== afterHex.toLowerCase();
        const comparison = beforeHex
          ? changed
            ? "Giá trị đọc lại đã thay đổi."
            : "Giá trị đọc lại chưa thay đổi; characteristic có thể là kênh lệnh."
          : "Chưa đủ giá trị cũ để đối chiếu trước và sau ghi.";
        verificationNote = ` Đọc lại: ${readbackValue}. ${comparison}`;

        const state = await fetch("/api/status").then((response) => response.json());
        currentGattReport = state.inspected || currentGattReport;
        currentGattSession = state.gatt_session || currentGattSession;
        renderGattReport(currentGattReport, currentGattSession);
      } catch (readError) {
        verificationNote = ` Không đọc lại được sau ghi: ${errorMessage(readError, "thiết bị không trả dữ liệu")}.`;
      }
    } else {
      verificationNote = " Không tự đọc lại vì characteristic không có quyền read.";
    }
    const securityNote =
      res.status === "ALLOWED_WRITE_OBSERVED"
        ? " Chưa xác minh được trạng thái pairing, encryption và MITM của liên kết."
        : "";
    setBanner(
      "gatt-banner",
      `Đã thử ghi ${res.label} (${res.payload_len}B = 0x${res.payload_hex}): ${res.status}.${securityNote}${verificationNote}`,
      isWarn
    );
    if (res.gatt_session) {
      currentGattSession = res.gatt_session;
      updateHeaderStatus({ gatt_session: res.gatt_session });
      updateDosButtonState();
    }
    if (res.security_grade && currentGattReport) {
      currentGattReport.security_grade = res.security_grade;
      renderGattReport(currentGattReport, currentGattSession);
    }
    closeAllModals();
  } catch (err) {
    setBanner("gatt-banner", errorMessage(err, "Không thể ghi dữ liệu vào characteristic."), true);
  } finally {
    setBusy(btn, false, isDos ? "Chạy kiểm thử DoS" : "Gửi payload");
  }
}

async function openExplainModal(topic) {
  try {
    const res = await fetch(`/api/explain/${encodeURIComponent(topic)}`).then((r) => r.json());
    el("explain-title").textContent = res.title || "Giải thích thông số";
    el("explain-body").innerHTML = `
      <div class="explain-section">
        <strong>Ý nghĩa thông số</strong>
        <p>${esc(res.summary)}</p>
      </div>
      <div class="explain-section explain-section-security">
        <strong>Liên quan đến an toàn mạng</strong>
        <p>${esc(res.security_note)}</p>
      </div>
    `;
    el("modal-explain").classList.remove("hidden");
  } catch (err) {
    setBanner("scan-banner", err.message, true);
  }
}

async function runHexInspect(hexStr) {
  const box = el("hex-result-box");
  if (!hexStr || !hexStr.trim()) {
    box.className = "scroll-box tall empty-state";
    box.textContent = "Vui lòng nhập chuỗi Hex hợp lệ.";
    return;
  }
  try {
    const res = await apiPost("/api/hex/inspect", { hex: hexStr });
    const scalars = Object.entries(res.scalars || {})
      .map(([k, v]) => `<div><strong>${esc(k)}:</strong> <span class="mono">${esc(v)}</span></div>`)
      .join("");
    const checksums = Object.entries(res.checksums || {})
      .map(([k, v]) => `<div><strong>${esc(k)}:</strong> <span class="mono">${esc(v)}</span></div>`)
      .join("");
    const byteRows = (res.bytes || [])
      .map(
        (b) => `
        <tr>
          <td class="mono">${esc(b.offset)}</td>
          <td class="mono">${esc(b.hex)}</td>
          <td class="mono">${esc(b.bits)}</td>
          <td class="mono">${esc(b.uint8)}</td>
          <td class="mono">${esc(b.int8)}</td>
          <td class="mono">${esc(b.ascii)}</td>
        </tr>`
      )
      .join("");

    box.className = "scroll-box tall";
    box.innerHTML = `
      <div class="dissect-card">
        <div><strong>Độ dài:</strong> ${esc(res.length)} bytes - <strong>ASCII:</strong> <span class="mono">${esc(res.ascii)}</span></div>
        <div class="mono" style="margin-top:4px;">Hex: ${esc(res.hex)}</div>
      </div>
      <div class="dissect-card">
        <strong>Giải mã số và Timestamp (Little hoặc Big Endian)</strong>
        <div class="kv-grid" style="margin-top:6px;">${scalars || "<div>Cần >= 2 bytes để giải mã Int16/32/Float32.</div>"}</div>
      </div>
      <div class="dissect-card">
        <strong>Checksum và biểu diễn khác</strong>
        <div class="kv-grid" style="margin-top:6px;">
          ${checksums}
          <div><strong>Base64:</strong> <span class="mono">${esc(res.base64)}</span></div>
          <div><strong>UTF-16LE:</strong> <span class="mono">${esc(res.utf16le || "-")}</span></div>
        </div>
      </div>
      <div class="dissect-card">
        <strong>Phân tích Byte và Bit (8-bit)</strong>
        <table class="section-table">
          <thead><tr><th>Vị trí</th><th>Hex</th><th>Nhị phân</th><th>UInt8</th><th>Int8</th><th>ASCII</th></tr></thead>
          <tbody>${byteRows}</tbody>
        </table>
      </div>
    `;
  } catch (err) {
    box.className = "scroll-box tall empty-state";
    box.textContent = err.message;
  }
}

function openHexModal(initialHex = "") {
  el("modal-hex").classList.remove("hidden");
  if (initialHex) {
    el("hex-input-box").value = initialHex;
    runHexInspect(initialHex);
  }
}

async function openBondedModal() {
  el("modal-bonded").classList.remove("hidden");
  el("bonded-summary").className = "status-banner";
  el("bonded-summary").textContent = "Đang truy vấn danh sách thiết bị đã ghép đôi trên Windows...";
  const listBox = el("bonded-list-box");
  listBox.innerHTML = "";
  try {
    const res = await fetch("/api/windows/bonded").then((r) => r.json());
    if (res.available === false) {
      el("bonded-summary").className = "status-banner warning-box";
      el("bonded-summary").textContent = res.message || "Tính năng này chỉ hỗ trợ trên Windows có WinRT.";
      listBox.textContent = "Môi trường hiện tại không có dữ liệu thiết bị đã ghép đôi.";
      return;
    }
    el("bonded-summary").textContent =
      `Tìm thấy ${res.count} thiết bị đã ghép đôi trên Windows (${res.ble_count} BLE, ${res.classic_count} Classic hoặc Dual-Mode, ${res.active_in_air_count} đang phát sóng).`;
    if (!res.devices || res.devices.length === 0) {
      listBox.className = "scroll-box tall empty-state";
      listBox.textContent = "Windows hiện chưa lưu thiết bị Bluetooth nào đã ghép đôi.";
      return;
    }
    listBox.className = "scroll-box tall";
    listBox.innerHTML = res.devices
      .map((d) => {
        const riskCls =
          d.risk_level === "HIGH" ? "sev-HIGH" : d.risk_level === "MEDIUM" ? "sev-MEDIUM" : "sev-SECURE";
        return `
          <div class="finding-card">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
              <strong>${esc(d.name)} <span class="pill pill-neutral">${esc(d.protocol)}</span></strong>
              <span>
                ${d.seen_in_air_now ? `<span class="pill pill-safe">Đang phát sóng (${esc(d.air_rssi)} dBm)</span>` : '<span class="pill pill-muted">Ngoại tuyến</span>'}
                <span class="sev ${riskCls}">${esc(d.risk_level)}</span>
              </span>
            </div>
            <div class="mono" style="margin-top:4px;">MAC: ${esc(d.address)} - Mức bảo vệ Windows: ${esc(d.protection_level)}</div>
          </div>
        `;
      })
      .join("");
  } catch (err) {
    el("bonded-summary").textContent = `Lỗi truy vấn: ${err.message}`;
  }
}

function updateHeaderStatus(payload) {
  if (payload.hardware) {
    const hwBadge = el("badge-hw");
    hwBadge.textContent = "BLUETOOTH LAPTOP (BLEAK)";
    hwBadge.className = "pill pill-safe";
  }

  if (payload.gatt_session) {
    const g = payload.gatt_session;
    const gBadge = el("badge-gatt");
    if (g.connected) {
      gBadge.textContent = `GATT: ĐANG KẾT NỐI (${g.name || g.address})`;
      gBadge.className = "pill pill-safe";
      el("btn-gatt-disconnect").disabled = false;
      el("btn-gatt-pair").disabled = false;
    } else {
      gBadge.textContent = "GATT: CHƯA KẾT NỐI";
      gBadge.className = "pill pill-muted";
      el("btn-gatt-disconnect").disabled = true;
      el("btn-gatt-pair").disabled = true;
    }
  }

  if (payload.wids) {
    const w = payload.wids;
    const wBadge = el("badge-wids");
    if (w.running) {
      wBadge.textContent = `BLE ADV: ĐANG CHẠY (${Number(w.adv_pps || 0).toFixed(1)} gói/s)`;
      wBadge.className = "pill pill-amber";
    } else if (w.replay_mode) {
      wBadge.textContent = "BLE ADV: PHÁT LẠI";
      wBadge.className = "pill pill-neutral";
    } else {
      wBadge.textContent = "BLE ADV: TẮT";
      wBadge.className = "pill pill-muted";
    }
  }
  const sourceLabels = {
    empty: "TRỐNG",
    live: "THIẾT BỊ THẬT",
    import: "JSON",
    demo: "DEMO",
  };
  if (payload.session_source && el("badge-source")) {
    currentSessionSource = payload.session_source;
    el("badge-source").textContent = `NGUỒN: ${sourceLabels[payload.session_source] || payload.session_source.toUpperCase()}`;
    setWorkflowStep(
      payload.session_source === "empty"
        ? "Bước 1 - Chọn nguồn dữ liệu và mục tiêu"
        : payload.gatt_session?.connected || payload.inspected?.address
        ? "Bước 3 - Đọc kết quả và xuất báo cáo"
        : "Bước 2 - Chọn thiết bị để kiểm tra"
    );
  }
  if (payload.session && el("badge-session")) {
    const sessionId = String(payload.session.session_id || "");
    el("badge-session").textContent = sessionId
      ? `SESSION: ${sessionId.slice(0, 8)}`
      : "SESSION: -";
    el("badge-session").title = payload.session.audit_log_file || "";
  }
}

function drawChart(canvasId, seriesList, minY = 0, fixedMaxY = null) {
  const canvas = el(canvasId);
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  const w = canvas.width;
  const h = canvas.height;
  ctx.clearRect(0, 0, w, h);

  const allValues = seriesList.flatMap((s) => s.data);
  const maxVal = fixedMaxY !== null ? fixedMaxY : Math.max(10, ...allValues);
  const span = Math.max(1, maxVal - minY);

  ctx.strokeStyle = "#1e293b";
  ctx.lineWidth = 1;
  for (let i = 1; i <= 4; i++) {
    const y = (h / 5) * i;
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(w, y);
    ctx.stroke();
  }

  seriesList.forEach(({ data, color }) => {
    if (!data || data.length === 0) return;
    ctx.strokeStyle = color;
    ctx.lineWidth = 2.2;
    ctx.beginPath();
    const denom = Math.max(1, data.length - 1);
    data.forEach((val, idx) => {
      const x = (idx / denom) * (w - 20) + 10;
      const clamped = Math.max(minY, Math.min(maxVal, val));
      const y = h - 14 - ((clamped - minY) / span) * (h - 28);
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.stroke();
  });
}

function filterScannedDevices() {
  const query = (el("scan-search").value || "").trim().toLowerCase();
  const mode = el("scan-filter").value;

  return scannedDevices.filter((d) => {
    if (mode === "named" && d.name === "<Unnamed BLE Device>") return false;
    if (mode === "connectable" && d.raw_adv?.is_connectable !== true) return false;
    if (
      mode === "connectable_near" &&
      (d.raw_adv?.is_connectable !== true || Number(d.rssi) < -68)
    )
      return false;
    if (mode === "tracker" && !d.ecosystem?.is_tracker) return false;
    if (mode === "high_privacy" && (d.privacy?.score || 0) < 65) return false;

    if (!query) return true;
    const hay = [
      d.name,
      d.address,
      d.vendor,
      ...(d.service_uuids || []),
      ...(d.ecosystem?.frames || []),
    ]
      .join(" ")
      .toLowerCase();
    return hay.includes(query);
  });
}

function applyScanState(scan) {
  if (!scan) return;
  liveScanRunning = Boolean(scan.running);
  const startBtn = el("btn-scan");
  const stopBtn = el("btn-scan-stop");
  if (startBtn) {
    startBtn.disabled = liveScanRunning;
    startBtn.textContent = liveScanRunning ? "Đang quét liên tục..." : "Bắt đầu quét BLE";
    startBtn.classList.toggle("is-loading", liveScanRunning);
  }
  if (stopBtn) stopBtn.disabled = !liveScanRunning;
  if (el("scan-mode")) el("scan-mode").disabled = liveScanRunning;
}

function renderScannedList() {
  const list = filterScannedDevices();
  el("scan-count").textContent = list.length;
  const box = el("scan-device-list");
  if (list.length === 0) {
    box.className = "scroll-box tall empty-state";
    box.textContent =
      scannedDevices.length === 0
        ? "Chưa có dữ liệu quét nào."
        : "Không có thiết bị nào khớp bộ lọc hiện tại.";
    return;
  }

  box.className = "scroll-box tall";
  box.innerHTML = list
    .map((d) => {
      const selectedCls = d.address === selectedScanAddress ? " selected" : "";
      const addrType = d.address_info?.address_type || "Unknown";
      const ecoCat = d.ecosystem?.category || "Generic BLE";
      const isConnectable = d.raw_adv?.is_connectable;
      const connPill =
        isConnectable === true
          ? '<span class="pill pill-safe">KẾT NỐI ĐƯỢC</span>'
          : isConnectable === false
          ? '<span class="pill pill-muted">CHỈ PHÁT BEACON</span>'
          : '<span class="pill pill-neutral">CHƯA RÕ</span>';
      const signalPill =
        Number(d.rssi) < -70 && isConnectable === true
          ? '<span class="pill pill-amber" title="Tín hiệu yếu/xa có thể bị timeout khi nối GATT">TÍN HIỆU YẾU</span>'
          : "";
      const trackerPill = d.ecosystem?.is_tracker
        ? '<span class="sev sev-HIGH">TRACKER</span>'
        : "";
      const privLevel = d.privacy?.level || "LOW";
      const privCls =
        privLevel === "HIGH" ? "sev-HIGH" : privLevel === "MEDIUM" ? "sev-MEDIUM" : "sev-LOW";
      const btnText = isConnectable === false ? "Chỉ phát Beacon" : "GATT audit";
      const btnDisabled = isConnectable === false ? "disabled" : "";

      return `
        <div class="device-card${selectedCls}" data-addr="${esc(d.address)}">
          <div style="min-width:0;flex:1;">
            <div>
              <strong>${esc(d.name)}</strong>
              <span class="pill pill-muted">${esc(d.vendor)}</span>
              ${connPill}
              ${signalPill}
              ${trackerPill}
            </div>
            <div class="mono" style="margin-top:3px;">
              ${esc(d.address)} - ${esc(addrType)} - RSSI ${esc(d.rssi)} dBm (~${esc(d.proximity?.estimated_distance_m)}m)
            </div>
            <div class="tag-row">
              <span class="pill pill-neutral">${esc(ecoCat)}</span>
              <span class="sev ${privCls}">Riêng tư ${esc(d.privacy?.score)}/100</span>
              ${(d.ecosystem?.frames || []).slice(0, 2).map((f) => `<span class="pill pill-amber">${esc(f)}</span>`).join("")}
            </div>
          </div>
          <div class="action-bar">
            <button class="btn btn-xs btn-warning btn-quick-inspect" data-addr="${esc(d.address)}" ${btnDisabled}>${btnText}</button>
          </div>
        </div>
      `;
    })
    .join("");

  box.querySelectorAll(".device-card").forEach((card) => {
    card.onclick = (evt) => {
      if (evt.target.closest(".btn-quick-inspect")) return;
      selectDissectDevice(card.getAttribute("data-addr"));
    };
  });

  box.querySelectorAll(".btn-quick-inspect").forEach((btn) => {
    btn.onclick = () => inspectDevice(btn.getAttribute("data-addr"));
  });
}

function addrExplainTopic(addrType) {
  const low = String(addrType || "").toLowerCase();
  if (low.includes("non-resolvable")) return "nrpa";
  if (low.includes("resolvable")) return "rpa";
  if (low.includes("static")) return "random_static";
  if (low.includes("public")) return "public_mac";
  return "rpa";
}

function selectDissectDevice(address) {
  selectedScanAddress = address;
  renderScannedList();
  const dev = scannedDevices.find((d) => d.address === address);
  const pane = el("dissect-pane");
  if (!dev) {
    el("btn-dissect-inspect").disabled = true;
    el("btn-dissect-whitelist").disabled = true;
    return;
  }

  const isConnectable = dev.raw_adv?.is_connectable;
  el("btn-dissect-inspect").disabled = isConnectable === false;
  el("btn-dissect-inspect").textContent =
    isConnectable === false ? "Chỉ phát Beacon" : "GATT audit";
  el("btn-dissect-whitelist").disabled = false;
  el("btn-dissect-inspect").onclick = () => inspectDevice(dev.address);
  el("btn-dissect-whitelist").onclick = () => addWhitelistEntry(dev.address, dev.name, dev.vendor);

  const flagsList = dev.raw_adv?.flags_decoded || [];
  const rawSections = dev.raw_adv?.raw_sections || [];
  const svcData = dev.service_data || [];
  const frames = dev.ecosystem?.frames || [];
  const privReasons = dev.privacy?.reasons || [];
  const addrTopic = addrExplainTopic(dev.address_info?.address_type);

  const mfgHexClean = dev.manufacturer_hex
    ? dev.manufacturer_hex
        .split("|")
        .map((part) => {
          const idx = part.indexOf(":");
          if (idx === -1) return esc(part);
          const prefix = part.slice(0, idx + 1);
          const hexVal = part.slice(idx + 1).trim();
          return `${esc(prefix)}<span class="hex-link" data-hex="${esc(hexVal)}" title="Bấm để giải mã Struct/Bitfield Hex">${esc(hexVal)}</span>`;
        })
        .join(" | ")
    : "";

  pane.className = "scroll-box tall";
  pane.innerHTML = `
    <div class="dissect-card">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
        <strong style="font-size:14px;">${esc(dev.name)}</strong>
        <span class="sev ${dev.privacy?.level === "HIGH" ? "sev-HIGH" : dev.privacy?.level === "MEDIUM" ? "sev-MEDIUM" : "sev-LOW"}">
          Phơi nhiễm Riêng tư: ${esc(dev.privacy?.score)}/100 (${esc(dev.privacy?.level)})
        </span>
      </div>
      <div class="mono" style="margin-top:4px;">MAC: ${esc(dev.address)} - Nhà sản xuất: ${esc(dev.vendor)} (${esc((dev.company_ids || []).join(", ") || "Không rõ")})</div>
    </div>

    <div class="dissect-card">
      <strong>1. Địa chỉ MAC và xoay RPA ${explainButton(addrTopic)}</strong>
      <div class="kv-grid" style="margin-top:6px;">
        <div><strong>Loại địa chỉ:</strong> ${esc(dev.address_info?.address_type)}</div>
        <div><strong>2 bit MSB:</strong> ${esc(dev.address_info?.msb_hint)}</div>
        <div><strong>Xoay vòng MAC:</strong> ${dev.address_info?.rotates ? "Có (Ẩn danh)" : "Không (Định danh tĩnh)"}</div>
        <div><strong>Kiểu gói ADV:</strong> ${esc(dev.raw_adv?.adv_type)}</div>
      </div>
      <div style="margin-top:5px;color:#9ca3af;">${esc(dev.address_info?.privacy_note)}</div>
    </div>

    <div class="dissect-card">
      <strong>2. RSSI, TX Power và khoảng cách ước lượng ${explainButton("tx_power")}</strong>
      <div class="kv-grid" style="margin-top:6px;">
        <div><strong>RSSI:</strong> ${esc(dev.rssi)} dBm</div>
        <div><strong>TX Power:</strong> ${dev.tx_power !== null && dev.tx_power !== undefined ? esc(dev.tx_power) + " dBm" : "Không công bố"}</div>
        <div><strong>Suy hao (Path Loss):</strong> ${dev.proximity?.path_loss_db !== null && dev.proximity?.path_loss_db !== undefined ? esc(dev.proximity.path_loss_db) + " dB" : "Chưa có"}</div>
        <div><strong>Khoảng cách ước lượng:</strong> ~${esc(dev.proximity?.estimated_distance_m)}m (${esc(dev.proximity?.proximity_zone)})</div>
      </div>
    </div>

    <div class="dissect-card">
      <strong>3. GAP Flags và dấu hiệu hệ sinh thái ${explainButton("flags")}</strong>
      <div style="margin-top:6px;"><strong>Flags (${esc(dev.raw_adv?.flags_hex || "N/A")}):</strong> ${flagsList.length ? esc(flagsList.join(" | ")) : "Không đính kèm"}</div>
      <div style="margin-top:5px;"><strong>Phân loại thiết bị:</strong> ${esc(dev.ecosystem?.category)}</div>
      <div style="margin-top:5px;"><strong>Khung giao thức giải mã:</strong> ${frames.length ? esc(frames.join("; ")) : "Không có"}</div>
      <div style="margin-top:5px;"><strong>Service UUIDs:</strong> <span class="mono">${dev.service_uuids?.length ? esc(dev.service_uuids.join(", ")) : "Không có"}</span></div>
      ${mfgHexClean ? `<div style="margin-top:5px;"><strong>Manufacturer Hex (bấm để phân tích Bit):</strong> <span class="mono">${mfgHexClean}</span></div>` : ""}
      ${svcData.length ? `<div style="margin-top:5px;"><strong>Service Data:</strong> <span class="mono">${svcData.map((s) => `${esc(s.label)}=<span class="hex-link" data-hex="${esc(s.hex)}">0x${esc(s.hex)}</span>`).join(" | ")}</span></div>` : ""}
    </div>

    <div class="dissect-card">
      <strong>4. Lý do Chấm điểm Phơi nhiễm Riêng tư</strong>
      <ul style="margin:6px 0 0;padding-left:18px;">
        ${privReasons.map((r) => `<li>${esc(r)}</li>`).join("") || "<li>Mức phơi nhiễm tối thiểu.</li>"}
      </ul>
    </div>

    <div class="dissect-card">
      <strong>5. Các Section AD Thô từ WinRT (${rawSections.length} section, ${esc(dev.raw_adv?.raw_payload_bytes || 0)}B)</strong>
      ${
        rawSections.length
          ? `<table class="section-table">
              <thead><tr><th>Nguồn</th><th>Mã</th><th>Tên AD Type</th><th>Dài</th><th>Hex (bấm soi)</th></tr></thead>
              <tbody>
                ${rawSections
                  .map(
                    (s) => `
                    <tr>
                      <td>${esc(s.source)}</td>
                      <td class="mono">${esc(s.type_hex)}</td>
                      <td>${esc(s.type_name)}</td>
                      <td>${esc(s.length)}</td>
                      <td class="mono"><span class="hex-link" data-hex="${esc(s.hex)}">${esc(s.hex)}</span></td>
                    </tr>`
                  )
                  .join("")}
              </tbody>
            </table>`
          : `<div style="margin-top:5px;color:#9ca3af;">Không có raw AD sections trên adapter/gói này.</div>`
      }
    </div>
  `;
}

function renderGattReport(report, sessionState) {
  currentGattReport = report || {};
  currentGattSession = sessionState || {};
  const tree = currentGattReport.gatt_tree || [];
  const findings = currentGattReport.findings || [];
  const summary = currentGattReport.summary || {};
  const grade = currentGattReport.security_grade || {};
  if (currentGattReport.address) setWorkflowStep("Bước 3 - Đọc kết quả và xuất báo cáo");

  el("gatt-target-label").textContent = currentGattReport.address
    ? `${currentGattReport.name} (${currentGattReport.address})`
    : "Chưa chọn thiết bị";
  el("btn-save-snapshot").disabled = !currentGattReport.address;
  if (el("btn-gatt-refresh")) {
    el("btn-gatt-refresh").disabled =
      !currentGattReport.address || currentSessionSource !== "live";
  }

  const gradeEl = el("gatt-kpi-grade");
  if (grade.grade) {
    gradeEl.textContent = `${grade.grade} (${grade.score})`;
    gradeEl.className = `kpi-val ${
      grade.grade === "A" || grade.grade === "B"
        ? "cyan"
        : grade.grade === "C"
        ? "amber"
        : "red"
    }`;
  } else {
    gradeEl.textContent = "-";
    gradeEl.className = "kpi-val";
  }

  el("gatt-kpi-svc").textContent = summary.services ?? tree.length;
  el("gatt-kpi-char").textContent = summary.characteristics ?? 0;
  el("gatt-kpi-reads").textContent = summary.readable_allowed ?? 0;
  el("gatt-kpi-mtu").textContent = currentGattReport.mtu_size ?? "-";
  el("findings-count").textContent = findings.length;

  populateDosCharacteristics(tree, Boolean(currentGattSession?.connected));
  renderGattTreeFiltered();
  renderGattFindings(findings);
  renderNotifyStream(currentGattSession);
}

function updateDosButtonState() {
  const runBtn = el("btn-run-dos");
  const dosBox = el("dos-result-box");
  const mode = el("dos-mode")?.value || "connection_flood";
  const charUuid = el("dos-char-uuid")?.value || "";
  const isConnected = Boolean(currentGattSession?.connected);
  const targetAddr = currentGattSession?.address || currentGattReport?.address || "";
  const hasLiveTarget = Boolean(targetAddr) && currentSessionSource === "live";

  if (runBtn) {
    if (!hasLiveTarget) {
      runBtn.disabled = true;
    } else if (mode === "connection_flood") {
      runBtn.disabled = false;
    } else {
      runBtn.disabled = !charUuid;
    }
  }
  if (!dosBox) return;
  const txt = dosBox.textContent || "";
  const isPlaceholder =
    txt.includes("Kết nối thiết bị ở Tab 2") ||
    txt.includes("Chế độ Demo") ||
    txt.includes("Thiết bị đã lập cây GATT xong") ||
    txt.includes("Thiết bị đang giữ kết nối GATT");
  if (!isPlaceholder) return;

  if (currentSessionSource === "demo" && !isConnected) {
    dosBox.textContent =
      "Chế độ Demo không kết nối Bluetooth thật nên nút DoS ở đây đang khóa. Hãy mở Tab 3 -> Mô phỏng Packet Injection -> chọn kịch bản Tấn công DoS để xem hoặc chạy mô phỏng.";
  } else if (hasLiveTarget && !isConnected) {
    dosBox.textContent =
      "Sẵn sàng chạy lại cả Connection Request Flooding, Write Burst và Read Burst (nếu phiên trước vừa ngắt, công cụ tự kết nối lại khi bạn bấm chạy).";
  } else if (hasLiveTarget && isConnected) {
    dosBox.textContent =
      "Thiết bị đang giữ kết nối GATT. Chọn chế độ Connection Request Flooding, Write Burst hoặc Read Burst rồi bấm Chạy kiểm thử DoS.";
  }
}

function populateDosCharacteristics(tree, _isConnected) {
  const sel = el("dos-char-uuid");
  const mode = el("dos-mode")?.value || "connection_flood";
  if (sel) {
    const prevValue = sel.value;
    const options = [];
    (tree || []).forEach((svc) => {
      (svc.characteristics || []).forEach((ch) => {
        const props = ch.properties || [];
        if (mode === "read_flood" && !props.includes("read")) return;
        if (
          mode === "write_flood" &&
          !props.includes("write") &&
          !props.includes("write-without-response")
        ) {
          return;
        }
        const propsText = props.join(", ");
        const statusHint =
          mode === "read_flood" && ch.read_status === "ALLOWED" ? " [ALLOWED]" : "";
        options.push(
          `<option value="${esc(ch.uuid)}">${esc(ch.label)} (${esc(propsText || "none")})${esc(statusHint)}</option>`
        );
      });
    });
    if (mode === "connection_flood") {
      sel.innerHTML = "<option value=''>Không cần UUID (Connection Flooding)</option>";
    } else if (options.length) {
      sel.innerHTML = options.join("");
      if (prevValue && Array.from(sel.options).some((opt) => opt.value === prevValue)) {
        sel.value = prevValue;
      }
    } else {
      const emptyMsg =
        mode === "write_flood"
          ? "Không có Characteristic có quyền Write"
          : "Không có Characteristic có quyền Read";
      sel.innerHTML = `<option value=''>${emptyMsg}</option>`;
    }
  }
  updateDosButtonState();
}

function renderGattTreeFiltered() {
  const box = el("gatt-tree-box");
  const tree = currentGattReport?.gatt_tree || [];
  const q = (el("gatt-search").value || "").trim().toLowerCase();
  const propFilter = (el("gatt-prop-filter")?.value || "all").toLowerCase();
  const isConnected = Boolean(currentGattSession?.connected);
  const subSet = new Set(
    (currentGattSession?.subscriptions || []).map((s) => String(s.uuid).toLowerCase())
  );

  if (tree.length === 0) {
    box.className = "scroll-box tall empty-state";
    box.textContent = "Chưa có cây GATT nào được liệt kê.";
    return;
  }

  const filteredServices = tree
    .map((svc) => {
      const svcMatch = `${svc.label} ${svc.uuid}`.toLowerCase().includes(q);
      const chars = (svc.characteristics || []).filter((ch) => {
        const props = ch.properties || [];
        const status = String(ch.read_status || "");
        if (propFilter === "allowed" && status !== "ALLOWED") return false;
        if (
          propFilter === "writable" &&
          !props.includes("write") &&
          !props.includes("write-without-response")
        )
          return false;
        if (
          propFilter === "notifiable" &&
          !props.includes("notify") &&
          !props.includes("indicate")
        )
          return false;
        if (propFilter === "protected" && !status.startsWith("PROTECTED")) return false;

        if (!q || svcMatch) return true;
        const hay = `${ch.label} ${ch.uuid} ${props.join(" ")} ${ch.preview || ""}`.toLowerCase();
        return hay.includes(q);
      });
      return { ...svc, characteristics: chars };
    })
    .filter((svc) => svc.characteristics.length > 0);

  if (filteredServices.length === 0) {
    box.className = "scroll-box tall empty-state";
    box.textContent = "Không có Service/Characteristic nào khớp bộ lọc.";
    return;
  }

  box.className = "scroll-box tall";
  box.innerHTML = filteredServices
    .map(
      (svc) => `
      <details class="service-card" open>
        <summary>
          <span>${esc(svc.label)} <span class="mono">(${esc(svc.uuid)})</span></span>
          <span class="pill pill-muted">${svc.characteristics.length} char(s)</span>
        </summary>
        ${svc.characteristics
          .map((ch) => {
            const props = ch.properties || [];
            const canLiveTarget =
              isConnected ||
              (currentSessionSource === "live" && Boolean(currentGattReport?.address));
            const canRead = canLiveTarget && props.includes("read");
            const canWrite =
              canLiveTarget &&
              (props.includes("write") || props.includes("write-without-response"));
            const canNotify = isConnected && (props.includes("notify") || props.includes("indicate"));
            const isSubbed = subSet.has(String(ch.uuid).toLowerCase());
            const statusCls =
              ch.read_status === "ALLOWED"
                ? "pill-amber"
                : String(ch.read_status).startsWith("PROTECTED")
                ? "pill-safe"
                : "pill-muted";
            const explainStatus = String(ch.read_status).startsWith("PROTECTED")
              ? explainButton("att_0x05")
              : "";

            const intsText =
              ch.decoded?.ints && Object.keys(ch.decoded.ints).length
                ? ` | ints=${JSON.stringify(ch.decoded.ints)}`
                : "";
            const rawHexVal = ch.decoded?.hex || "";
            const hexHtml =
              rawHexVal && rawHexVal !== "<empty>"
                ? `<span class="hex-link" data-hex="${esc(rawHexVal)}" title="Bấm giải mã Hex">${esc(rawHexVal)}</span>`
                : esc(rawHexVal);

            const descText = (ch.descriptors || [])
              .map((d) => `${d.label}${d.preview ? `(${d.preview})` : ""}`)
              .join(", ");

            const writeBox = canWrite
              ? `
                <div class="action-bar" style="margin-top:6px;">
                  <input type="text" class="input-sm write-val-input" placeholder="Dữ liệu thử (VD: OPEN hoặc 01 ff)" style="width:180px;" />
                  <select class="input-sm write-enc-select">
                    <option value="utf8">UTF-8</option>
                    <option value="hex">Hex</option>
                  </select>
                  <button class="btn btn-xs btn-warning btn-char-write" data-uuid="${esc(ch.uuid)}" data-resp="${props.includes("write") ? "1" : "0"}">Thử ghi</button>
                </div>
              `
              : "";

            return `
              <div class="char-row">
                <div style="min-width:0;flex:1;">
                  <div>
                    <strong>${esc(ch.label)}</strong>
                    <span class="mono">[${esc(ch.handle)}]</span>
                    <span class="pill ${statusCls}">${esc(ch.read_status)}</span>${explainStatus}
                  </div>
                  <div class="mono" style="margin-top:2px;">${esc(ch.uuid)} - Quyền: ${esc(props.join(", "))}</div>
                  ${
                    ch.preview
                      ? `<div class="mono" style="margin-top:3px;color:#fcd34d;">Giá trị: "${esc(ch.preview)}" | hex=${hexHtml}${esc(intsText)}</div>`
                      : ""
                  }
                  ${descText ? `<div class="mono" style="margin-top:2px;color:#9ca3af;">Descriptor: ${esc(descText)} ${explainButton("cccd_0x2902")}</div>` : ""}
                  ${writeBox}
                </div>
                <div class="action-bar">
                  ${canRead ? `<button class="btn btn-xs btn-secondary btn-char-read" data-uuid="${esc(ch.uuid)}">Đọc lại</button>` : ""}
                  ${canRead ? `<button class="btn btn-xs btn-secondary btn-char-ratelimit" data-uuid="${esc(ch.uuid)}" title="Gửi 15 lệnh đọc liên tiếp để đo giới hạn tần suất">Đo giới hạn (15 lần)</button>` : ""}
                  ${
                    canNotify
                      ? `<button class="btn btn-xs ${isSubbed ? "btn-danger" : "btn-primary"} btn-char-notify" data-uuid="${esc(ch.uuid)}" data-sub="${isSubbed ? "1" : "0"}">${isSubbed ? "Hủy Notify" : "Notify"}</button>`
                      : ""
                  }
                </div>
              </div>
            `;
          })
          .join("")}
      </details>
    `
    )
    .join("");

  box.querySelectorAll(".btn-char-read").forEach((btn) => {
    btn.onclick = async () => {
      const uuid = btn.getAttribute("data-uuid");
      try {
        const res = await apiPost("/api/gatt/read", { uuid });
        setBanner("gatt-banner", `Đọc ${res.label}: "${res.decoded.preview}" (${res.decoded.hex})`);
        const st = await fetch("/api/status").then((r) => r.json());
        renderGattReport(st.inspected, st.gatt_session);
      } catch (err) {
        setBanner("gatt-banner", err.message, true);
      }
    };
  });

  box.querySelectorAll(".btn-char-ratelimit").forEach((btn) => {
    btn.onclick = async () => {
      const uuid = btn.getAttribute("data-uuid");
      btn.disabled = true;
      setBanner("gatt-banner", `Đang gửi 15 lệnh đọc liên tiếp tới ${uuid} để kiểm tra Rate-Limit...`);
      try {
        const res = await apiPost("/api/gatt/rate-limit", { uuid, count: 15 });
        if (res.wids) renderWidsSnapshot(res.wids);
        const idsCount = (res.ids_alerts || []).length;
        setBanner(
          "gatt-banner",
          `Rate-Limit [${res.label}]: Thành công ${res.succeeded}/${res.attempts} | TB=${res.avg_ms}ms (Min=${res.min_ms}ms, Max=${res.max_ms}ms) -> ${res.posture}${idsCount ? ` | IDS +${idsCount} cảnh báo` : ""}`,
          res.dropped || res.failed > 0
        );
      } catch (err) {
        setBanner("gatt-banner", err.message, true);
      } finally {
        btn.disabled = false;
      }
    };
  });

  box.querySelectorAll(".btn-char-write").forEach((btn) => {
    btn.onclick = () => {
      const uuid = btn.getAttribute("data-uuid");
      const withResp = btn.getAttribute("data-resp") === "1";
      const row = btn.closest(".char-row");
      const characteristic = currentGattReport?.gatt_tree
        ?.flatMap((service) => service.characteristics || [])
        .find((item) => String(item.uuid).toLowerCase() === String(uuid).toLowerCase());
      const data = row.querySelector(".write-val-input").value;
      const encoding = row.querySelector(".write-enc-select").value;
      if (!data.trim()) {
        setBanner("gatt-banner", "Nhập payload trước khi thử ghi.", true);
        return;
      }
      openWriteConfirm({
          uuid,
          data,
          encoding,
          response: withResp,
          label: row.querySelector("strong")?.textContent || "Characteristic",
          readable: row.querySelector(".btn-char-read") !== null,
          beforePreview: characteristic?.preview || "",
          beforeHex: characteristic?.decoded?.hex || "",
        });
    };
  });

  box.querySelectorAll(".btn-char-notify").forEach((btn) => {
    btn.onclick = async () => {
      const uuid = btn.getAttribute("data-uuid");
      const subbed = btn.getAttribute("data-sub") === "1";
      try {
        const session = await apiPost(subbed ? "/api/gatt/unsubscribe" : "/api/gatt/subscribe", { uuid });
        currentGattSession = session;
        renderGattTreeFiltered();
        renderNotifyStream(session);
        setBanner("gatt-banner", `${subbed ? "Đã hủy đăng ký Notify trên" : "Đang theo dõi Notify liên tục trên"} ${uuid}`);
      } catch (err) {
        setBanner("gatt-banner", err.message, true);
      }
    };
  });
}

function renderGattFindings(findings) {
  const box = el("gatt-findings-box");
  const filterMode = el("findings-filter")?.value || "all";
  const allFindings = findings || [];
  const filtered = allFindings.filter((f) => {
    const fid = String(f.finding_id || "");
    if (filterMode === "default_settings") return fid === "REAL-GATT-DEFAULT-SETTINGS";
    if (filterMode === "read_write") {
      return [
        "REAL-GATT-SENSITIVE-READ",
        "REAL-GATT-WRITABLE-SURFACE",
        "REAL-GATT-WRITE-WITHOUT-RESPONSE",
        "REAL-GATT-UNAUTHENTICATED-NOTIFY",
        "REAL-GATT-CUSTOM-READABLE",
      ].includes(fid);
    }
    if (filterMode === "ota_hid") {
      return ["REAL-GATT-OTA-SURFACE", "REAL-GATT-HID-SURFACE"].includes(fid);
    }
    return true;
  });
  el("findings-count").textContent = `${filtered.length}/${allFindings.length}`;
  if (filtered.length === 0) {
    box.className = "scroll-box empty-state";
    box.textContent = allFindings.length
      ? "Không có phát hiện nào khớp bộ lọc đã chọn."
      : currentGattReport?.address
      ? "Không phát hiện lỗ hổng đọc/ghi trái phép."
      : "Chưa có kết quả kiểm toán.";
    return;
  }
  box.className = "scroll-box";
  box.innerHTML = filtered
    .map((f) => {
      const vr = f.vendor_remediation;
      const defBadge =
        f.finding_id === "REAL-GATT-DEFAULT-SETTINGS"
          ? ' <span class="pill pill-amber">CẤU HÌNH MẶC ĐỊNH</span>'
          : "";
      return `
      <div class="finding-card">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;">
          <strong>[${esc(f.finding_id)}] ${esc(f.title)}${defBadge}</strong>
          <span>
            <span class="sev sev-${esc(f.severity)}">${esc(f.severity)}</span>
            <span class="confidence confidence-${esc(f.confidence || "MEDIUM")}">Tin cậy ${esc(f.confidence || "MEDIUM")}</span>
          </span>
        </div>
        <div class="mono" style="margin:3px 0;">${esc(f.characteristic_uuid)}</div>
        <div>${esc(f.evidence)}</div>
        <div class="meta-line">Xác minh: ${esc(f.verification || "-")} - Loại bằng chứng: ${esc(f.evidence_type || "-")}</div>
        ${
          vr
            ? `<div style="margin-top:4px;color:#86efac;"><strong>Gợi ý vá (${esc(vr.platform)}):</strong> ${esc(vr.advice_vi)}<br><span class="mono">${esc(vr.snippet)}</span></div>`
            : `<div style="margin-top:3px;color:#9ca3af;"><strong>Khuyến nghị:</strong> ${esc(f.remediation)}</div>`
        }
      </div>
    `;
    })
    .join("");
}

function renderSnapshotDropdowns(snapshots) {
  const list = snapshots || [];
  const opts = list
    .map(
      (s) =>
        `<option value="${esc(s.snapshot_id)}">${esc(s.label)} [${esc(s.grade)}:${esc(s.score)}]</option>`
    )
    .join("");
  el("diff-before-select").innerHTML = opts || "<option value=''>Chưa có bản chụp</option>";
  el("diff-after-select").innerHTML = opts || "<option value=''>Chưa có bản chụp</option>";
  if (list.length >= 2) {
    el("diff-before-select").selectedIndex = 1;
    el("diff-after-select").selectedIndex = 0;
  }
}

function renderDiffResult(diff) {
  const box = el("gatt-diff-box");
  const deltaSign = diff.score_delta > 0 ? `+${diff.score_delta}` : `${diff.score_delta}`;
  const changed = (diff.changes || []).filter((c) => c.change_type !== "UNCHANGED");
  const rows = changed.length ? changed : diff.changes || [];

  box.className = "scroll-box short";
  box.innerHTML = `
    <div class="finding-card">
      <strong>Trước (${esc(diff.before_grade?.grade)}:${esc(diff.before_grade?.score)}) → Sau (${esc(diff.after_grade?.grade)}:${esc(diff.after_grade?.score)}) - Chênh lệch: ${esc(deltaSign)} điểm</strong>
      <div class="mono" style="margin-top:3px;">Đã cải thiện=${esc(diff.summary_counts?.hardened)} | Yếu đi=${esc(diff.summary_counts?.weakened)} | Không đổi=${esc(diff.summary_counts?.unchanged)}</div>
    </div>
    ${rows
      .slice(0, 20)
      .map(
        (c) => `
        <div class="char-row">
          <div>
            <strong>${esc(c.label)}</strong> <span class="pill pill-neutral">${esc(c.change_type)}</span>
            <div class="mono">${esc(c.before_status)} → ${esc(c.after_status)}</div>
          </div>
        </div>`
      )
      .join("")}
  `;
}

function renderNotifyStream(session) {
  renderGattEvents(session);
  const subs = session?.subscriptions || [];
  const events = session?.notify_events || [];
  el("sub-count").textContent = subs.length;

  const box = el("gatt-notify-box");
  if (events.length === 0) {
    box.className = "scroll-box short empty-state";
    box.textContent = subs.length
      ? `Đang theo dõi ${subs.length} đặc tính... chờ dữ liệu gửi về.`
      : 'Bấm nút “Notify” ở cây GATT bên trái để theo dõi dữ liệu thay đổi liên tục.';
    return;
  }

  box.className = "scroll-box short";
  box.innerHTML = events
    .map((ev) => {
      const ts = new Date(ev.timestamp * 1000).toLocaleTimeString();
      return `
        <div class="finding-card">
          <div style="display:flex;justify-content:space-between;">
            <strong>${esc(ev.label)}</strong>
            <span class="mono">${esc(ts)} (${esc(ev.length)}B)</span>
          </div>
          <div class="mono" style="margin-top:3px;color:#7dd3fc;">
            Giá trị: "${esc(ev.preview)}" | Hex: <span class="hex-link" data-hex="${esc(ev.hex)}">${esc(ev.hex)}</span>
          </div>
        </div>
      `;
    })
    .join("");
}

function renderGattEvents(session) {
  const events = session?.gatt_events || [];
  const countEl = el("gatt-event-count");
  const box = el("gatt-event-box");
  if (!box) return;
  if (countEl) countEl.textContent = events.length;
  if (events.length === 0) {
    box.className = "scroll-box short empty-state";
    box.textContent = session?.connected
      ? "Chưa có sự kiện GATT nào trong phiên hiện tại."
      : "Kết nối GATT để bắt đầu ghi sự kiện.";
    return;
  }

  box.className = "scroll-box short";
  box.innerHTML = events
    .slice(0, 30)
    .map((event) => {
      const ts = event.timestamp ? new Date(event.timestamp * 1000).toLocaleTimeString() : "-";
      const payload = event.payload_len !== null && event.payload_len !== undefined
        ? ` - payload ${esc(event.payload_len)}B`
        : "";
      const hash = event.payload_sha256 ? ` - SHA-256 ${esc(String(event.payload_sha256).slice(0, 12))}...` : "";
      return `
        <div class="finding-card">
          <div style="display:flex;justify-content:space-between;gap:6px;">
            <strong>${esc(event.event_type || "sự kiện")}</strong>
            <span class="pill pill-neutral">${esc(event.status || "OBSERVED")}</span>
          </div>
          <div class="mono" style="margin-top:3px;">${esc(ts)} - ${esc(event.address || "-")} - ${esc(event.uuid || "-")}${payload}${hash}</div>
        </div>
      `;
    })
    .join("");
}

function filterRadarDevices(devices) {
  const q = (el("radar-search")?.value || "").trim().toLowerCase();
  const mode = el("radar-filter")?.value || "all";

  return (devices || []).filter((d) => {
    if (mode === "tracker" && !d.is_tracker) return false;
    if (mode === "near" && Number(d.rssi) < -65) return false;
    if (mode === "named" && d.name === "<Unnamed BLE Device>") return false;
    if (mode === "whitelisted" && !d.whitelisted) return false;
    if (mode === "risk" && !d.has_hid && !d.has_ota) return false;
    if (!q) return true;
    const hay = `${d.name} ${d.address} ${d.vendor} ${(d.frames || []).join(" ")}`.toLowerCase();
    return hay.includes(q);
  });
}

function packetSourceLabel(source) {
  return {
    live: "Adapter",
    simulation: "Mô phỏng",
    replay: "Phát lại",
  }[source] || String(source || "Không rõ");
}

function severityLabel(value) {
  return {
    CRITICAL: "Nghiêm trọng",
    HIGH: "Cao",
    MEDIUM: "Trung bình",
    LOW: "Thấp",
  }[value] || String(value || "Không rõ");
}

function triageLabel(value) {
  return {
    NEW: "Mới",
    REVIEWED: "Đã xem",
    SUPPRESSED: "Đã ẩn",
    TRUSTED: "Tin cậy",
  }[value] || String(value || "Không rõ");
}

function renderPacketTimeline(snap) {
  const list = el("wids-packet-list");
  if (!list) return;
  const filter = el("wids-packet-source-filter")?.value || "all";
  const packets = (snap.packet_history || []).filter((packet) => filter === "all" || packet.source === filter);
  const count = el("wids-packet-visible-count");
  if (count) count.textContent = `${packets.length}/${(snap.packet_history || []).length} gói`;

  const quality = snap.capture_quality || {};
  const total = el("wids-quality-total");
  const raw = el("wids-quality-raw");
  const dropped = el("wids-quality-dropped");
  if (total) total.textContent = `Gói: ${quality.total_packets ?? 0}`;
  if (raw) raw.textContent = `Raw AD: ${quality.raw_sections_coverage_pct ?? 0}%`;
  if (dropped) dropped.textContent = `Bỏ qua: ${quality.capture_dropped_count ?? 0}`;

  if (packets.length === 0) {
    list.className = "packet-list empty-state";
    list.textContent = filter === "all"
      ? "Chưa có gói trong bộ nhớ WIDS."
      : "Không có gói phù hợp với bộ lọc nguồn.";
    return;
  }

  list.className = "packet-list";
  list.innerHTML = packets.map((packet) => {
    const ts = new Date(packet.timestamp * 1000).toLocaleTimeString();
    const rawLabel = packet.raw_sections_available
      ? `Raw AD ${packet.raw_section_count}`
      : "Thiếu Raw AD";
    const alertLabel = packet.alert_rule_ids?.length
      ? `${packet.alert_rule_ids.length} cảnh báo`
      : "Không có cảnh báo";
    return `
      <button class="packet-row btn-packet-detail" data-packet-id="${esc(packet.packet_id)}">
        <span class="packet-row-main">
          <strong>#${esc(packet.packet_id)} ${esc(packet.name || "<Unnamed BLE Device>")}</strong>
          <span class="mono">${esc(packet.address || "-")} - RSSI ${esc(packet.rssi)} dBm - ${esc(ts)}</span>
        </span>
        <span class="packet-row-meta">
          <span class="pill pill-neutral">${esc(packetSourceLabel(packet.source))}</span>
          <span class="pill ${packet.raw_sections_available ? "pill-safe" : "pill-warn"}">${esc(rawLabel)}</span>
          <span class="pill ${packet.alert_rule_ids?.length ? "pill-warn" : "pill-muted"}">${esc(alertLabel)}</span>
        </span>
      </button>`;
  }).join("");

  list.querySelectorAll(".btn-packet-detail").forEach((button) => {
    button.onclick = () => openPacketDetail(button.getAttribute("data-packet-id"));
  });
}

async function openPacketDetail(packetId) {
  const modal = el("modal-packet-detail");
  const summary = el("packet-detail-summary");
  const box = el("packet-detail-box");
  if (!modal || !summary || !box) return;
  modal.classList.remove("hidden");
  summary.textContent = `Đang tải gói #${packetId}...`;
  box.className = "scroll-box tall empty-state";
  box.textContent = "Đang phân tích gói...";
  try {
    const response = await fetch(`/api/wids/packets/${encodeURIComponent(packetId)}`);
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.detail || "Không thể tải chi tiết gói.");
    const packet = payload.packet;
    const dissected = packet.dissected || {};
    const rawAdv = dissected.raw_adv || {};
    const sections = rawAdv.raw_sections || [];
    summary.textContent = `Gói #${packet.packet_id} | Nguồn: ${packetSourceLabel(packet.source)} | ${new Date(packet.timestamp * 1000).toLocaleString()} | Cảnh báo: ${(packet.alert_rule_ids || []).length}`;
    box.className = "scroll-box tall packet-detail-box";
    box.innerHTML = `
      <div class="packet-detail-grid">
        <div><span>Địa chỉ</span><strong class="mono">${esc(dissected.address || "-")}</strong></div>
        <div><span>Tên</span><strong>${esc(dissected.name || "-")}</strong></div>
        <div><span>RSSI</span><strong>${esc(dissected.rssi)} dBm</strong></div>
        <div><span>Nhà sản xuất</span><strong>${esc(dissected.vendor || "-")}</strong></div>
        <div><span>Loại Advertisement</span><strong>${esc(rawAdv.adv_type || "KHÔNG RÕ")}</strong></div>
        <div><span>Số section thô</span><strong>${esc(sections.length)}</strong></div>
      </div>
      <h3 class="detail-heading">Các section AD thô</h3>
      <div class="section-table-wrap">
        <table class="section-table">
          <thead><tr><th>Nguồn</th><th>Loại</th><th>Dài</th><th>Hex</th></tr></thead>
          <tbody>${sections.length ? sections.map((section) => `
            <tr><td>${esc(section.source)}</td><td>${esc(section.type_name || section.type_hex)}</td><td>${esc(section.length)}</td><td class="mono">${esc(section.hex)}</td></tr>
          `).join("") : "<tr><td colspan='4'>Gói này không có section AD thô.</td></tr>"}</tbody>
        </table>
      </div>
      <details class="packet-json-details">
        <summary>JSON đã phân tích</summary>
        <pre class="mono-pre">${esc(JSON.stringify(dissected, null, 2))}</pre>
      </details>`;
  } catch (err) {
    summary.textContent = err.message;
    box.className = "scroll-box tall empty-state";
    box.textContent = "Không thể tải packet detail.";
  }
}

async function updateAlertTriage(alertId, status) {
  try {
    const result = await apiPost(`/api/wids/alerts/${encodeURIComponent(alertId)}/triage`, { status });
    renderWidsSnapshot(result.wids, { skipHistory: true });
    setBanner("wids-banner", `Cảnh báo ${alertId} đã chuyển sang trạng thái ${triageLabel(status)}.`);
  } catch (err) {
    setBanner("wids-banner", err.message, true);
  }
}

function renderWidsSnapshot(snap, options = {}) {
  if (!snap) return;
  currentWidsSnapshot = snap;

  el("wids-kpi-pps").textContent = Number(snap.adv_pps || 0).toFixed(1);
  el("wids-kpi-macs").textContent = snap.unique_macs_window ?? 0;
  el("wids-kpi-seen").textContent = snap.total_devices_seen ?? 0;
  el("wids-kpi-alerts").textContent = snap.alert_count ?? 0;
  if (el("wids-kpi-alerts-badge")) {
    el("wids-kpi-alerts-badge").textContent = snap.alert_count ?? 0;
  }

  const statsEl = el("wids-alert-stats");
  if (statsEl) {
    const byTriage = snap.alert_stats?.by_triage || {};
    statsEl.textContent = `Mới ${byTriage.NEW ?? 0} / Đã xem ${byTriage.REVIEWED ?? 0} / Ẩn ${byTriage.SUPPRESSED ?? 0}`;
  }

  el("btn-wids-start").classList.toggle("active", Boolean(snap.running));
  el("btn-wids-stop").classList.toggle("active", !snap.running);

  if (snap.calibration) {
    const cal = snap.calibration;
    const pill = el("wids-threshold-pill");
    if (pill) {
      pill.textContent = cal.calibrated
        ? `Đã chuẩn hóa: Flood > ${cal.flood_threshold}/3s (Nền ${cal.baseline_pps} pps)`
        : `Ngưỡng Flood > ${cal.flood_threshold}/3s`;
      pill.className = cal.calibrated ? "pill pill-safe" : "pill pill-neutral";
    }
  }

  if (snap.recording) {
    const rec = snap.recording;
    const rPill = el("recording-pill");
    const rBtn = el("btn-record-toggle");
    const integrityPill = el("capture-integrity-pill");
    if (rec.recording) {
      rPill.textContent = `Đang ghi ${rec.file} (${rec.packet_count ?? rec.recorded_events} gói)`;
      rPill.className = "pill pill-warn";
      rBtn.textContent = "Dừng ghi phiên";
      rBtn.className = "btn btn-sm btn-danger";
    } else {
      rPill.textContent = rec.file
        ? `Đã dừng ${rec.file} (${rec.packet_count ?? rec.recorded_events} gói)`
        : "Trạng thái: chưa ghi";
      rPill.className = "pill pill-muted";
      rBtn.textContent = "Bắt đầu ghi";
      rBtn.className = "btn btn-sm btn-secondary";
    }
    if (integrityPill) {
      const status = rec.integrity_status || "NONE";
      integrityPill.textContent = `Toàn vẹn: ${status}`;
      integrityPill.className = status === "CHAINED" ? "pill pill-safe" : "pill pill-neutral";
    }
  }

  renderPacketTimeline(snap);

  if (!options.skipHistory) {
    widsAdvHistory.push(Number(snap.adv_pps || 0));
    if (widsAdvHistory.length > MAX_POINTS) widsAdvHistory.shift();
    widsAttHistory.push(Number(snap.att_pps || 0));
    if (widsAttHistory.length > MAX_POINTS) widsAttHistory.shift();
    drawChart("wids-pps-chart", [
      { data: widsAdvHistory, color: "#b78752" },
      { data: widsAttHistory, color: "#38bdf8" },
    ], 0, null);

    el("watch-label").textContent = snap.watched_address || "Chưa chọn MAC";
    const rssiPoints = (snap.watched_rssi_history || []).map((p) => p.rssi);
    drawChart("wids-rssi-chart", [{ data: rssiPoints, color: "#9da49a" }], -100, -25);
  }

  // Radar table with search/filter + Jitter + Dwell Time
  const radarBox = el("wids-radar-list");
  const devs = filterRadarDevices(snap.devices || []);
  if (devs.length === 0) {
    radarBox.className = "scroll-box empty-state";
    radarBox.textContent = snap.running
      ? "Đang lắng nghe Advertisement BLE (hoặc không khớp bộ lọc)..."
      : 'Bấm “Bắt đầu giám sát” để theo dõi thiết bị phát Advertisement quanh khu vực.';
  } else {
    radarBox.className = "scroll-box";
    radarBox.innerHTML = devs
      .map((d) => {
        const wlBadge = d.whitelisted
          ? '<span class="sev sev-SECURE">TIN CẬY</span>'
          : d.is_tracker
          ? '<span class="sev sev-HIGH">TRACKER</span>'
          : "";
        const hidBadge = d.has_hid ? '<span class="sev sev-HIGH">HID</span>' : "";
        const otaBadge = d.has_ota ? '<span class="sev sev-MEDIUM">OTA</span>' : "";
        const intervalText = d.avg_interval_ms
          ? `Chu kỳ ~${d.avg_interval_ms}ms (Jitter ${d.jitter_ms}ms: ${d.stability})`
          : d.stability || "";
        return `
          <div class="char-row">
            <div style="min-width:0;flex:1;">
              <div>
                <strong>${esc(d.name)}</strong> ${wlBadge}${hidBadge}${otaBadge}
                <span class="pill pill-muted">${esc(d.vendor)}</span>
              </div>
              <div class="mono">${esc(d.address)} - ${esc(d.address_type)} - RSSI ${esc(d.rssi)} dBm (${esc(d.proximity_zone)}) - ${esc(d.adv_count)} gói</div>
              <div class="mono" style="color:#9ca3af;">Thời gian hiện diện: ${esc(d.dwell_seconds)}s (${esc(d.sessions_count)} lần)${intervalText ? ` - ${esc(intervalText)}` : ""}</div>
            </div>
            <div class="action-bar">
              <button class="btn btn-xs btn-secondary btn-watch-mac" data-addr="${esc(d.address)}">Theo dõi RSSI</button>
              <button class="btn btn-xs btn-success btn-wl-add" data-addr="${esc(d.address)}" data-name="${esc(d.name)}" data-vendor="${esc(d.vendor)}">+ Tin cậy</button>
            </div>
          </div>
        `;
      })
      .join("");

    radarBox.querySelectorAll(".btn-watch-mac").forEach((b) => {
      b.onclick = () => watchDeviceRssi(b.getAttribute("data-addr"));
    });
    radarBox.querySelectorAll(".btn-wl-add").forEach((b) => {
      b.onclick = () =>
        addWhitelistEntry(
          b.getAttribute("data-addr"),
          b.getAttribute("data-name"),
          b.getAttribute("data-vendor")
        );
    });
  }

  // Alerts with quick Whitelist and RSSI Watch actions.
  const alertsBox = el("wids-alerts-list");
  const alerts = snap.alerts || [];
  const alertFilter = el("wids-alert-filter")?.value || "all";
  const visibleAlerts = alertFilter === "all"
    ? alerts
    : alerts.filter((alert) => alert.severity === alertFilter);
  const visibleCount = el("wids-alert-visible-count");
  if (visibleCount) visibleCount.textContent = `${visibleAlerts.length}/${alerts.length} cảnh báo`;
  if (visibleAlerts.length === 0) {
    alertsBox.className = "scroll-box empty-state";
    alertsBox.textContent = alerts.length === 0
      ? "Chưa có cảnh báo bất thường nào."
      : "Không có cảnh báo phù hợp với bộ lọc.";
  } else {
    alertsBox.className = "scroll-box";
    alertsBox.innerHTML = visibleAlerts
      .map((a) => {
        const ts = new Date(a.timestamp * 1000).toLocaleTimeString();
        const mac = a.details?.address || "";
        const devName = a.details?.name || "";
        const devVendor = a.details?.vendor || "";
        const packetId = a.details?.packet_id;
        const triageStatus = a.triage_status || "NEW";
        const packetButton = packetId
          ? `<button class="btn btn-xs btn-primary btn-alert-packet" data-packet-id="${esc(packetId)}">Xem bằng chứng gói</button>`
          : "";
        const quickBtns = mac
          ? `
            <div class="action-bar" style="margin-top:5px;">
              <button class="btn btn-xs btn-secondary btn-alert-watch" data-addr="${esc(mac)}">Theo dõi RSSI</button>
              <button class="btn btn-xs btn-success btn-alert-wl" data-addr="${esc(mac)}" data-name="${esc(devName)}" data-vendor="${esc(devVendor)}">+ Tin cậy</button>
              ${packetButton}
              <label class="field-stack field-stack-inline alert-triage-field">
                <span>Trạng thái</span>
                <select class="input-sm alert-triage-select" data-alert-id="${esc(a.alert_id)}">
                  ${["NEW", "REVIEWED", "SUPPRESSED", "TRUSTED"].map((status) => `<option value="${status}" ${status === triageStatus ? "selected" : ""}>${triageLabel(status)}</option>`).join("")}
                </select>
              </label>
            </div>`
          : `<div class="action-bar" style="margin-top:5px;">${packetButton}<label class="field-stack field-stack-inline alert-triage-field"><span>Trạng thái</span><select class="input-sm alert-triage-select" data-alert-id="${esc(a.alert_id)}">${["NEW", "REVIEWED", "SUPPRESSED", "TRUSTED"].map((status) => `<option value="${status}" ${status === triageStatus ? "selected" : ""}>${triageLabel(status)}</option>`).join("")}</select></label></div>`;
        return `
          <div class="alert-card ${esc(a.severity)}">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;">
              <strong>${esc(a.rule_id)}</strong>
              <span><span class="sev sev-${esc(a.severity)}">${esc(severityLabel(a.severity))}</span> <span class="pill pill-neutral">${esc(triageLabel(triageStatus))}</span> <span class="mono">${esc(ts)}</span></span>
            </div>
            <div style="margin-top:3px;">${esc(a.message)}</div>
            ${quickBtns}
          </div>
        `;
      })
      .join("");

    alertsBox.querySelectorAll(".btn-alert-watch").forEach((b) => {
      b.onclick = () => watchDeviceRssi(b.getAttribute("data-addr"));
    });
    alertsBox.querySelectorAll(".btn-alert-wl").forEach((b) => {
      b.onclick = () =>
        addWhitelistEntry(
          b.getAttribute("data-addr"),
          b.getAttribute("data-name"),
          b.getAttribute("data-vendor")
        );
    });
    alertsBox.querySelectorAll(".btn-alert-packet").forEach((b) => {
      b.onclick = () => openPacketDetail(b.getAttribute("data-packet-id"));
    });
    alertsBox.querySelectorAll(".alert-triage-select").forEach((select) => {
      select.onchange = () => updateAlertTriage(select.getAttribute("data-alert-id"), select.value);
    });
  }

  // Smart RPA Privacy correlation groups
  const groups = snap.privacy_groups || [];
  el("privacy-group-count").textContent = groups.length;
  const grpBox = el("wids-privacy-groups");
  if (groups.length === 0) {
    grpBox.className = "scroll-box short empty-state";
    grpBox.textContent = "Chưa ghi nhận nhóm MAC xoay vòng chung dấu vân tay.";
  } else {
    grpBox.className = "scroll-box short";
    grpBox.innerHTML = groups
      .map((g) => {
        const isSameDev = g.correlation_type === "LIKELY_SAME_PHYSICAL_DEVICE";
        const badgeCls = isSameDev ? "pill-warn" : "pill-muted";
        return `
        <div class="finding-card">
          <div>
            <strong>${esc(g.vendor)}</strong> - ${esc(g.mac_count)} MAC liên kết
            <span class="pill ${badgeCls}">${esc(g.correlation_label)}</span>
          </div>
          <div class="mono" style="margin-top:3px;">MACs: ${esc(g.macs.join(", "))}</div>
          <div style="color:#9ca3af;">Tên: ${esc(g.names.join(", "))}</div>
        </div>
      `;
      })
      .join("");
  }

  // Asset Presence Timeline
  const pres = snap.presence_events || [];
  const presBox = el("wids-presence-box");
  if (pres.length === 0) {
    presBox.className = "scroll-box short empty-state";
    presBox.textContent = "Chưa ghi nhận sự kiện xuất hiện/quay lại.";
  } else {
    presBox.className = "scroll-box short";
    presBox.innerHTML = pres
      .slice(0, 25)
      .map((ev) => {
        const ts = new Date(ev.timestamp * 1000).toLocaleTimeString();
        const evLabel = ev.event === "REAPPEARED" ? `Quay lại (vắng ${ev.gap_s}s)` : "Mới xuất hiện";
        return `
          <div class="char-row">
            <div>
              <strong>${esc(ev.name)}</strong> <span class="pill pill-neutral">${esc(evLabel)}</span>
              <div class="mono">${esc(ev.address)} (${esc(ev.vendor)}) - ${esc(ev.rssi)} dBm</div>
            </div>
            <span class="mono">${esc(ts)}</span>
          </div>`;
      })
      .join("");
  }

  // Whitelist
  const wl = snap.whitelist || { enforce_baseline: false, entries: [] };
  el("chk-baseline-enforce").checked = Boolean(wl.enforce_baseline);
  el("whitelist-count").textContent = (wl.entries || []).length;
  const wlBox = el("wids-whitelist-box");
  if (!wl.entries || wl.entries.length === 0) {
    wlBox.className = "scroll-box short empty-state";
    wlBox.textContent = "Chưa có MAC nào trong danh sách tin cậy.";
  } else {
    wlBox.className = "scroll-box short";
    wlBox.innerHTML = wl.entries
      .map(
        (entry) => `
        <div class="char-row">
          <div>
            <strong>${esc(entry.label)}</strong>
            <div class="mono">${esc(entry.address)}${entry.expected_vendor ? ` - Nhà sản xuất: ${esc(entry.expected_vendor)}` : ""}</div>
          </div>
          <button class="btn btn-xs btn-danger btn-wl-rm" data-addr="${esc(entry.address)}">Xóa</button>
        </div>
      `
      )
      .join("");
    wlBox.querySelectorAll(".btn-wl-rm").forEach((b) => {
      b.onclick = () => removeWhitelistEntry(b.getAttribute("data-addr"));
    });
  }
}

function renderReplaySessionsDropdown(sessions) {
  const sel = el("replay-session-select");
  const download = el("btn-download-capture");
  const verify = el("btn-verify-capture");
  if (!sessions || sessions.length === 0) {
    sel.innerHTML = "<option value=''>Chưa có phiên ghi .jsonl</option>";
    if (download) download.disabled = true;
    if (verify) verify.disabled = true;
    updateCaptureSelectionSummary();
    return;
  }
  if (download) download.disabled = false;
  if (verify) verify.disabled = false;
  sel.innerHTML = sessions
    .map(
      (s) =>
        `<option value="${esc(s.filename)}">${esc(s.filename)} (${Math.round(s.size_bytes / 1024)} KB, ${esc(s.integrity_status || "UNKNOWN")})</option>`
    )
    .join("");
  updateCaptureSelectionSummary();
}

function updateCaptureSelectionSummary() {
  const sel = el("replay-session-select");
  const pill = el("capture-selection-pill");
  if (!sel || !pill || !sel.value) {
    if (pill) pill.textContent = "Phát lại: chưa chọn file";
    return;
  }
  const selected = sel.options[sel.selectedIndex];
  pill.textContent = `Phát lại: ${selected?.textContent || sel.value}`;
}

async function inspectDevice(address, options = {}) {
  switchTab("gatt");
  if (
    (currentSessionSource === "demo" || currentSessionSource === "import") &&
    currentGattReport?.address &&
    currentGattReport.address.toUpperCase() === String(address || "").toUpperCase()
  ) {
    renderGattReport(currentGattReport, currentGattSession);
    const label = currentSessionSource === "demo" ? "Demo" : "JSON";
    setBanner(
      "gatt-banner",
      `Đang hiển thị kết quả GATT mẫu (${label}) cho ${currentGattReport.name} (${currentGattReport.address}) - không kết nối Bluetooth thật.`
    );
    return;
  }
  setWorkflowStep("Bước 2 - Đang kết nối và lập cây GATT");
  let elapsed = 0;
  setBanner("gatt-banner", `Đang kết nối tới ${address} và liệt kê GATT (0 giây)...`);
  const timer = setInterval(() => {
    elapsed += 1;
    setBanner("gatt-banner", `Đang kết nối tới ${address} và liệt kê GATT (${elapsed} giây)...`);
  }, 1000);
  document.querySelectorAll(".btn-quick-inspect, #btn-dissect-inspect, #btn-gatt-refresh").forEach((b) => {
    b.disabled = true;
  });
  try {
    const readChars = el("chk-read-chars").checked;
    const keepConnected = el("chk-keep-conn").checked;
    const uncached = Boolean(options.forceUncached || el("chk-uncached-services")?.checked);
    const data = await apiPost("/api/gatt/inspect", {
      address,
      read_chars: readChars,
      keep_connected: keepConnected,
      uncached,
    });
    clearInterval(timer);
    renderGattReport(data, data.gatt_session);
    if (currentSessionSource === "demo" || currentSessionSource === "import") {
      const label = currentSessionSource === "demo" ? "Demo" : "JSON";
      setBanner(
        "gatt-banner",
        `Đang hiển thị kết quả GATT mẫu (${label}) cho ${data.name} (${data.address}) - không kết nối Bluetooth thật.`
      );
    } else {
      setBanner(
        "gatt-banner",
        `Đã kiểm tra ${data.name} (${data.address}): ${data.summary.services} dịch vụ, ${data.summary.characteristics} đặc tính, Xếp hạng ${data.security_grade?.grade} (${data.security_grade?.score}/100).`
      );
    }
  } catch (err) {
    clearInterval(timer);
    setBanner("gatt-banner", err.message, true);
  } finally {
    clearInterval(timer);
    renderScannedList();
    if (selectedScanAddress) selectDissectDevice(selectedScanAddress);
    if (el("btn-gatt-refresh")) {
      el("btn-gatt-refresh").disabled =
        !(currentGattReport?.address || currentGattSession?.address) ||
        currentSessionSource !== "live";
    }
  }
}

async function watchDeviceRssi(address) {
  const snap = await apiPost("/api/wids/watch", { address });
  renderWidsSnapshot(snap);
}

async function addWhitelistEntry(address, label = "", expectedVendor = "") {
  try {
    await apiPost("/api/wids/whitelist/add", {
      address,
      label,
      expected_vendor: expectedVendor,
    });
    const st = await fetch("/api/status").then((r) => r.json());
    renderWidsSnapshot(st.wids);
    setBanner("wids-banner", `Đã thêm ${address} (${label || "thiết bị"}) vào danh sách tin cậy.`);
  } catch (err) {
    setBanner("wids-banner", err.message, true);
  }
}

async function removeWhitelistEntry(address) {
  try {
    await apiPost("/api/wids/whitelist/remove", { address });
    const st = await fetch("/api/status").then((r) => r.json());
    renderWidsSnapshot(st.wids);
  } catch (err) {
    setBanner("wids-banner", err.message, true);
  }
}

async function init() {
  el("nav-scanner").onclick = () => switchTab("scanner");
  el("nav-gatt").onclick = () => switchTab("gatt");
  el("nav-wids").onclick = () => switchTab("wids");

  el("scan-search").oninput = renderScannedList;
  el("scan-filter").onchange = renderScannedList;
  el("gatt-search").oninput = renderGattTreeFiltered;
  el("gatt-prop-filter").onchange = renderGattTreeFiltered;
  if (el("findings-filter")) {
    el("findings-filter").onchange = () => renderGattFindings(currentGattReport?.findings || []);
  }
  if (el("dos-mode")) {
    const syncDosFields = () => {
      const mode = el("dos-mode").value;
      if (el("dos-char-uuid")) el("dos-char-uuid").disabled = mode === "connection_flood";
      if (el("dos-payload")) el("dos-payload").disabled = mode !== "write_flood";
      populateDosCharacteristics(
        currentGattReport?.gatt_tree || [],
        Boolean(currentGattSession?.connected)
      );
    };
    el("dos-mode").onchange = syncDosFields;
    if (el("dos-char-uuid")) el("dos-char-uuid").onchange = updateDosButtonState;
    syncDosFields();
  }
  if (el("btn-run-dos")) {
    el("btn-run-dos").onclick = () => {
      const target = currentGattSession?.address || currentGattReport?.address;
      const mode = el("dos-mode")?.value || "connection_flood";
      if (!target || currentSessionSource !== "live") {
        setBanner("gatt-banner", "Cần quét và chọn một thiết bị BLE thật trước khi chạy kiểm thử DoS.", true);
        return;
      }
      const uuid = mode === "connection_flood" ? null : (el("dos-char-uuid")?.value || null);
      if (mode !== "connection_flood" && !uuid) {
        setBanner("gatt-banner", "Chọn một Characteristic UUID hỗ trợ đúng quyền trước khi chạy Write/Read Burst.", true);
        return;
      }
      const cycles = Number(el("dos-cycles")?.value || 8);
      const data = (el("dos-payload")?.value || "01").trim() || "01";
      const modeLabel = el("dos-mode")?.options[el("dos-mode").selectedIndex]?.textContent || mode;
      openDosConfirm({
        mode,
        modeLabel,
        address: target,
        uuid,
        cycles,
        interval_ms: 0,
        data,
        encoding: "hex",
        response: false,
      });
    };
  }
  el("radar-search").oninput = () => renderWidsSnapshot(currentWidsSnapshot);
  el("radar-filter").onchange = () => renderWidsSnapshot(currentWidsSnapshot);

  // Global delegation for Hex Inspector links, Explainer `?` buttons, and Modals
  document.addEventListener("click", (evt) => {
    const hexEl = evt.target.closest(".hex-link");
    if (hexEl) {
      openHexModal(hexEl.getAttribute("data-hex"));
      return;
    }
    const expEl = evt.target.closest(".explain-btn");
    if (expEl) {
      openExplainModal(expEl.getAttribute("data-topic"));
      return;
    }
    if (evt.target.closest(".btn-close-modal") || evt.target.classList.contains("modal-backdrop")) {
      closeAllModals();
      return;
    }
    const catBtn = evt.target.closest(".catalog-nav-btn");
    if (catBtn) {
      const targetId = catBtn.getAttribute("data-catalog-target");
      const parentNav = catBtn.closest(".catalog-nav");
      const parentContainer = parentNav?.parentElement;
      if (targetId && parentNav && parentContainer) {
        parentNav.querySelectorAll(".catalog-nav-btn").forEach((b) => {
          const isActive = b === catBtn;
          b.classList.toggle("active", isActive);
          b.setAttribute("aria-selected", isActive ? "true" : "false");
        });
        parentContainer.querySelectorAll(":scope > .catalog-content").forEach((panel) => {
          panel.classList.toggle("active", panel.id === targetId);
        });
      }
      return;
    }
  });
  document.addEventListener("keydown", (evt) => {
    if (evt.key === "Escape") closeAllModals();
  });

  if (el("btn-new-session")) {
    el("btn-new-session").onclick = async () => {
      const btn = el("btn-new-session");
      setBusy(btn, true, "Đang tạo...");
      try {
        const res = await apiPost("/api/session/reset");
        const st = res.status;
        currentSessionSource = st.session_source || "empty";
        scannedDevices = [];
        selectedScanAddress = null;
        pendingWrite = null;
        widsAdvHistory.fill(0);
        widsAttHistory.fill(0);

        selectDissectDevice(null);
        const dissectPane = el("dissect-pane");
        if (dissectPane) {
          dissectPane.className = "scroll-box tall empty-state";
          dissectPane.textContent =
            "Chọn một thiết bị bên trái để xem chi tiết loại địa chỉ MAC (RPA/NRPA/Static), GAP Flags, Vendor ID, khoảng cách TX Power, Raw AD Sections và điểm phơi nhiễm quyền riêng tư.";
        }
        renderGattReport({}, st.gatt_session);
        const diffBox = el("gatt-diff-box");
        if (diffBox) {
          diffBox.className = "scroll-box short empty-state";
          diffBox.textContent =
            "Lưu 2 bản chụp (trước và sau khi sửa bảo mật) để xem bảng đối chiếu thay đổi quyền truy cập.";
        }
        const dosBox = el("dos-result-box");
        if (dosBox) {
          dosBox.textContent =
            "Kết nối thiết bị ở Tab 2 rồi chạy kiểm thử chịu tải; kết quả và cảnh báo IDS sẽ cập nhật đồng bộ.";
        }
        renderSnapshotDropdowns(st.snapshots);
        renderReplaySessionsDropdown(st.recorded_sessions);
        applyScanState(st.scan || { running: false });
        renderWidsSnapshot(st.wids);
        updateHeaderStatus(st);
        const sid = String(st.session?.session_id || "").slice(0, 8);
        setBanner("scan-banner", `Đã tạo phiên mới (${sid}). Sẵn sàng quét thiết bị BLE hoặc Nạp Demo.`);
        setBanner("gatt-banner", "Phiên mới đã sẵn sàng. Chọn thiết bị kết nối được ở Tab 1 rồi bấm 'GATT audit'.");
        setBanner("wids-banner", "Đã đặt lại giám sát BLE cho phiên mới.");
      } catch (err) {
        setBanner("scan-banner", `Lỗi tạo phiên mới: ${err.message}`, true);
      } finally {
        setBusy(btn, false, "Phiên mới");
      }
    };
  }
  el("btn-open-hex").onclick = () => openHexModal("");
  el("btn-run-hex").onclick = () => runHexInspect(el("hex-input-box").value);
  el("btn-windows-bonded").onclick = openBondedModal;
  el("chk-write-authorized").onchange = (evt) => {
    el("btn-write-confirm").disabled = !evt.target.checked;
  };
  el("btn-write-confirm").onclick = submitPendingWrite;
  el("btn-write-cancel").onclick = closeAllModals;

  el("btn-import-json").onclick = () => el("file-import-json").click();
  el("btn-load-demo").onclick = async () => {
    const btn = el("btn-load-demo");
    setBusy(btn, true, "Đang nạp...");
    setBanner("scan-banner", "Đang nạp Demo: dữ liệu quét, kết quả GATT và WIDS giả lập...");
    try {
      if (liveScanRunning) await apiPost("/api/scan/stop");
      const res = await apiPost("/api/demo/load");
      const st = res.status;
      currentSessionSource = st.session_source || "demo";
      scannedDevices = st.devices || [];
      renderScannedList();
      applyScanState(st.scan || { running: false });
      if (scannedDevices.length > 0) selectDissectDevice(scannedDevices[0].address);
      if (st.inspected && st.inspected.address) {
        renderGattReport(st.inspected, st.gatt_session);
      }
      renderWidsSnapshot(st.wids);
      updateHeaderStatus(st);
      setBanner(
        "scan-banner",
        "Đã nạp Demo (mẫu giả lập). Bấm 'GATT audit' trên Lab Sensor hoặc mở Tab 2 và Tab 3 để xem kết quả mẫu."
      );
    } catch (err) {
      setBanner("scan-banner", `Lỗi nạp Demo: ${err.message}`, true);
    } finally {
      setBusy(btn, false, "Nạp Demo");
    }
  };
  el("file-import-json").onchange = async (evt) => {
    const file = evt.target.files?.[0];
    if (!file) return;
    try {
      const parsed = JSON.parse(await file.text());
      if (liveScanRunning) await apiPost("/api/scan/stop");
      const res = await apiPost("/api/import/json", { payload: parsed });
      const st = res.status;
      currentSessionSource = st.session_source || "import";
      scannedDevices = st.devices || [];
      renderScannedList();
      applyScanState(st.scan || { running: false });
      if (scannedDevices.length > 0) selectDissectDevice(scannedDevices[0].address);
      if (st.inspected && st.inspected.address) {
        renderGattReport(st.inspected, st.gatt_session);
      }
      updateHeaderStatus(st);
      setBanner("scan-banner", `Đã nạp JSON (${res.imported.join(", ")}).`);
    } catch (err) {
      setBanner("scan-banner", `Lỗi nạp JSON: ${err.message}`, true);
    } finally {
      evt.target.value = "";
    }
  };

  el("btn-scan").onclick = async () => {
    const scanningMode = el("scan-mode").value || "active";
    const modeLabel = scanningMode === "active" ? "chủ động" : "thụ động";
    setWorkflowStep("Bước 1 - Đang quét Advertisement BLE liên tục");
    setBanner("scan-banner", `Đang khởi động quét BLE liên tục (${modeLabel})...`);
    try {
      const previousSource = currentSessionSource;
      const res = await apiPost("/api/scan/start", { scanning_mode: scanningMode });
      currentSessionSource = "live";
      if (previousSource === "demo" || previousSource === "import") {
        if (!currentGattSession?.connected) {
          renderGattReport({}, { connected: false });
          setBanner("gatt-banner", "Đã chuyển sang quét thiết bị thật. Chọn thiết bị ở Tab 1 để kiểm toán GATT.");
        }
        widsAdvHistory.fill(0);
        widsAttHistory.fill(0);
      }
      applyScanState(res.scan || { running: true, scanning_mode: scanningMode });
      scannedDevices = res.devices || [];
      renderScannedList();
      if (scannedDevices.length > 0) {
        selectDissectDevice(scannedDevices[0].address);
      }
      setBanner(
        "scan-banner",
        `Đang quét BLE liên tục (${modeLabel}). Thiết bị sẽ tự cập nhật theo thời gian thực, bấm "Dừng quét" để kết thúc.`
      );
    } catch (err) {
      applyScanState({ running: false });
      setBanner("scan-banner", err.message, true);
    }
  };

  if (el("btn-scan-stop")) {
    el("btn-scan-stop").onclick = async () => {
      const btn = el("btn-scan-stop");
      btn.disabled = true;
      try {
        const res = await apiPost("/api/scan/stop");
        applyScanState(res.scan || { running: false });
        scannedDevices = res.devices || [];
        renderScannedList();
        const connCount = res.connectable_count ?? scannedDevices.filter((d) => d.raw_adv?.is_connectable === true).length;
        setBanner(
          "scan-banner",
          `Đã dừng quét BLE liên tục. Phát hiện ${res.count} thiết bị (${connCount} thiết bị kết nối GATT được).`
        );
      } catch (err) {
        btn.disabled = false;
        setBanner("scan-banner", err.message, true);
      }
    };
  }

  if (el("btn-gatt-refresh")) {
    el("btn-gatt-refresh").onclick = async () => {
      const target = currentGattReport?.address || currentGattSession?.address;
      if (!target || currentSessionSource !== "live") {
        setBanner("gatt-banner", "Cần quét và chọn một thiết bị BLE thật trước khi làm mới GATT.", true);
        return;
      }
      await inspectDevice(target, { forceUncached: true });
    };
  }

  el("btn-gatt-pair").onclick = async () => {
    const btn = el("btn-gatt-pair");
    btn.disabled = true;
    setBanner("gatt-banner", "Đang thử ghép đôi (OS Pairing) và đối chiếu quyền GATT trước/sau ghép đôi...");
    try {
      const res = await apiPost("/api/gatt/pair");
      renderGattReport(res.report, res.gatt_session);
      if (res.diff) renderDiffResult(res.diff);
      setBanner("gatt-banner", `${res.pairing_status}: ${res.pairing_note}`, !res.pairing_ok);
    } catch (err) {
      setBanner("gatt-banner", err.message, true);
    } finally {
      btn.disabled = false;
    }
  };

  el("btn-save-snapshot").onclick = async () => {
    try {
      const label = prompt("Nhập nhãn cho bản chụp (VD: Truoc_Va hoặc Sau_Va):", "") ?? "";
      const res = await apiPost("/api/gatt/snapshot/save", { label });
      renderSnapshotDropdowns(res.snapshots);
      setBanner("gatt-banner", `Đã lưu bản chụp '${res.saved.label}' (Hạng ${res.saved.grade} - ${res.saved.score} điểm).`);
    } catch (err) {
      setBanner("gatt-banner", err.message, true);
    }
  };

  el("btn-run-diff").onclick = async () => {
    const beforeId = el("diff-before-select").value;
    const afterId = el("diff-after-select").value;
    if (!beforeId || !afterId) return;
    try {
      const diff = await apiPost("/api/gatt/diff", { before_id: beforeId, after_id: afterId });
      renderDiffResult(diff);
    } catch (err) {
      setBanner("gatt-banner", err.message, true);
    }
  };

  el("btn-gatt-disconnect").onclick = async () => {
    try {
      const session = await apiPost("/api/gatt/disconnect");
      currentGattSession = session;
      renderGattTreeFiltered();
      setBanner("gatt-banner", "Đã ngắt kết nối với thiết bị BLE.");
    } catch (err) {
      setBanner("gatt-banner", err.message, true);
    }
  };

  el("btn-clear-notify").onclick = async () => {
    const session = await apiPost("/api/gatt/notifications/clear");
    currentGattSession = session;
    renderNotifyStream(session);
  };

  el("btn-wids-start").onclick = async () => {
    try {
      const snap = await apiPost("/api/wids/start");
      renderWidsSnapshot(snap);
    setBanner("wids-banner", "Đang giám sát Advertisement BLE liên tục.");
    } catch (err) {
      setBanner("wids-banner", err.message, true);
    }
  };

  el("btn-wids-stop").onclick = async () => {
    const snap = await apiPost("/api/wids/stop");
    renderWidsSnapshot(snap);
      setBanner("wids-banner", "Đã tạm dừng giám sát Advertisement BLE.");
  };

  el("btn-wids-reset").onclick = async () => {
    const snap = await apiPost("/api/wids/reset");
    widsAdvHistory.fill(0);
    widsAttHistory.fill(0);
    renderWidsSnapshot(snap);
      setBanner("wids-banner", "Đã xóa bộ đếm và danh sách cảnh báo BLE.");
  };

  el("btn-wids-calibrate").onclick = async () => {
    const btn = el("btn-wids-calibrate");
    btn.disabled = true;
    setBanner("wids-banner", "Đang đo lưu lượng Advertisement BLE nền trong 8 giây...");
    try {
      const res = await apiPost("/api/wids/calibrate", { duration: 8.0 });
      renderWidsSnapshot(res.wids);
      setBanner(
        "wids-banner",
        `Đã chuẩn hóa nền (${res.calibration.baseline_pps} gói/s). Ngưỡng Flood mới: ${res.calibration.flood_threshold} gói/3s.`
      );
    } catch (err) {
      setBanner("wids-banner", err.message, true);
    } finally {
      btn.disabled = false;
    }
  };

  const simScenario = el("sim-injection-scenario");
  const simCount = el("sim-injection-count");
  if (simScenario && simCount) {
    const simPresets = {
      flood: { count: 100, interval: 0, name: "Lab Flood Beacon", rssi: -48 },
      ota: { count: 6, interval: 1000, name: "Lab OTA Sensor", rssi: -48 },
      tracker: { count: 10, interval: 1000, name: "Lab Tracker Simulator", rssi: -54 },
      hid: { count: 1, interval: 100, name: "Lab Keyboard Simulator", rssi: -48 },
      custom: { count: 1, interval: 100, name: "Lab Injection Beacon", rssi: -48 },
    };
    simScenario.onchange = () => {
      const preset = simPresets[simScenario.value] || simPresets.custom;
      simCount.value = String(preset.count);
      el("sim-injection-interval").value = String(preset.interval);
      el("sim-injection-name").value = preset.name;
      el("sim-injection-rssi").value = String(preset.rssi);
    };
  }

  el("btn-simulate-injection").onclick = async () => {
    const btn = el("btn-simulate-injection");
    setBusy(btn, true, "Đang mô phỏng...");
    try {
      const res = await apiPost("/api/wids/injection/simulate", {
        scenario: el("sim-injection-scenario").value,
        address: el("sim-injection-address").value,
        name: el("sim-injection-name").value,
        vendor: "Lab Simulator",
        rssi: Number(el("sim-injection-rssi").value),
        count: Number(el("sim-injection-count").value),
        interval_ms: Number(el("sim-injection-interval").value),
        payload_hex: el("sim-injection-payload").value,
      });
      renderWidsSnapshot(res.wids);
      const simResult = el("sim-injection-result");
      if (simResult) {
        simResult.textContent = `Lần chạy gần nhất: ${res.packets_generated} gói | Kịch bản: ${res.scenario} | Cảnh báo: ${res.alerts.length} | RF: đã chặn`;
      }
      setBanner(
        "wids-banner",
        `Đã mô phỏng ${res.packets_generated} gói theo kịch bản ${res.scenario}. Không truyền RF. Cảnh báo mới: ${res.alerts.length}.`
      );
    } catch (err) {
      setBanner("wids-banner", err.message, true);
    } finally {
      setBusy(btn, false);
    }
  };

  el("btn-record-toggle").onclick = async () => {
    const isRec = Boolean(currentWidsSnapshot?.recording?.recording);
    try {
      const res = await apiPost(isRec ? "/api/wids/record/stop" : "/api/wids/record/start", { label: "lab" });
      renderReplaySessionsDropdown(res.sessions);
      const st = await fetch("/api/status").then((r) => r.json());
      renderWidsSnapshot(st.wids);
      setBanner(
        "wids-banner",
        isRec
          ? `Đã lưu phiên ghi ${res.recording.file || ""} (${res.recording.packet_count ?? res.recording.recorded_events} gói).`
          : `Đang ghi Advertisement BLE vào ${res.recording.file}...`
      );
    } catch (err) {
      setBanner("wids-banner", err.message, true);
    }
  };

  el("btn-replay-session").onclick = async () => {
    const filename = el("replay-session-select").value;
    if (!filename) return;
    try {
      const res = await apiPost("/api/wids/replay", { filename });
      widsAdvHistory.fill(0);
      widsAttHistory.fill(0);
      renderWidsSnapshot(res.snapshot);
      setBanner("wids-banner", `Đã phát lại dữ liệu từ ${res.filename} (${res.events_loaded} sự kiện).`);
    } catch (err) {
      setBanner("wids-banner", err.message, true);
    }
  };

  el("btn-download-capture").onclick = () => {
    const filename = el("replay-session-select").value;
    if (!filename) {
      setBanner("wids-banner", "Chưa có phiên ghi để tải.", true);
      return;
    }
    window.location.href = `/api/wids/sessions/${encodeURIComponent(filename)}`;
  };

  el("btn-verify-capture").onclick = async () => {
    const filename = el("replay-session-select").value;
    const box = el("capture-verify-result");
    if (!filename) {
      setBanner("wids-banner", "Chưa chọn phiên ghi để xác minh.", true);
      return;
    }
    const btn = el("btn-verify-capture");
    setBusy(btn, true, "Đang xác minh...");
    try {
      const response = await fetch(`/api/wids/sessions/${encodeURIComponent(filename)}/verify`);
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Không thể xác minh file capture.");
      const trusted = data.integrity_status === "VERIFIED" || data.integrity_status === "EMPTY";
      const firstError = (data.errors || [])[0];
      box.textContent =
        `${data.integrity_status}: ${data.packet_count} gói, ${data.unique_addresses} MAC, ` +
        `${data.verified_packets} gói đã xác minh.` +
        (firstError ? ` Lỗi dòng ${firstError.line}: ${firstError.error}` : "");
      box.className = trusted ? "sim-result" : "sim-result is-error";
      setBanner(
        "wids-banner",
        trusted
          ? `File ${filename} toàn vẹn (${data.integrity_status}).`
          : `File ${filename} KHÔNG toàn vẹn (${data.integrity_status}): ${firstError?.error || "xem chi tiết"}.`,
        !trusted
      );
    } catch (err) {
      if (box) {
        box.textContent = err.message;
        box.className = "sim-result is-error";
      }
      setBanner("wids-banner", err.message, true);
    } finally {
      setBusy(btn, false);
    }
  };

  el("replay-session-select").onchange = updateCaptureSelectionSummary;
  el("wids-alert-filter").onchange = () => renderWidsSnapshot(currentWidsSnapshot, { skipHistory: true });
  el("wids-packet-source-filter").onchange = () => renderWidsSnapshot(currentWidsSnapshot, { skipHistory: true });

  el("chk-baseline-enforce").onchange = async (evt) => {
    await apiPost("/api/wids/baseline", { enforce_baseline: evt.target.checked });
    const st = await fetch("/api/status").then((r) => r.json());
    renderWidsSnapshot(st.wids);
  };

  const initial = await fetch("/api/status").then((r) => r.json());
  websocketToken = initial.websocket_token || null;
  updateHeaderStatus(initial);
  applyScanState(initial.scan || { running: false });
  scannedDevices = initial.devices || [];
  renderScannedList();
  renderSnapshotDropdowns(initial.snapshots);
  renderReplaySessionsDropdown(initial.recorded_sessions);
  if (initial.inspected && initial.inspected.address) {
    renderGattReport(initial.inspected, initial.gatt_session);
  }
  renderWidsSnapshot(initial.wids);

  const wsProto = window.location.protocol === "https:" ? "wss" : "ws";
  let wsRetryDelay = 1000;

  const connectLiveSocket = () => {
    const ws = new WebSocket(
      `${wsProto}://${window.location.host}/ws/live?token=${encodeURIComponent(websocketToken || "")}`
    );
    ws.onopen = () => {
      wsRetryDelay = 1000;
    };
    ws.onmessage = (evt) => {
      const msg = JSON.parse(evt.data);
      updateHeaderStatus(msg);
      if (msg.scan) {
        const wasRunning = liveScanRunning;
        applyScanState(msg.scan);
        if (msg.scan.running && msg.session_source === "live" && Array.isArray(msg.devices)) {
          scannedDevices = msg.devices;
          renderScannedList();
          setBanner(
            "scan-banner",
            `Đang quét BLE liên tục (${msg.scan.scanning_mode === "active" ? "chủ động" : "thụ động"}). Đã phát hiện ${msg.scan.device_count} thiết bị.`
          );
        } else if (wasRunning && !msg.scan.running && Array.isArray(msg.devices)) {
          scannedDevices = msg.devices;
          renderScannedList();
        }
      }
      if (msg.gatt_session) {
        const wasConn = Boolean(currentGattSession?.connected);
        const nowConn = Boolean(msg.gatt_session.connected);
        currentGattSession = msg.gatt_session;
        renderNotifyStream(msg.gatt_session);
        if (wasConn !== nowConn) {
          renderGattTreeFiltered();
          updateDosButtonState();
        }
      }
      if (msg.wids) {
        renderWidsSnapshot(msg.wids);
      }
    };
    ws.onclose = async () => {
      const delay = wsRetryDelay;
      wsRetryDelay = Math.min(wsRetryDelay * 2, 15000);
      try {
        const status = await fetch("/api/status").then((res) => res.json());
        if (status.websocket_token) websocketToken = status.websocket_token;
      } catch (_) {}
      setTimeout(connectLiveSocket, delay);
    };
    ws.onerror = () => {
      try {
        ws.close();
      } catch (_) {}
    };
  };

  connectLiveSocket();
}

init().catch((err) => setBanner("scan-banner", `Lỗi khởi tạo: ${err.message}`, true));
