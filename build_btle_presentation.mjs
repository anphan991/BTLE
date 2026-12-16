import fs from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";

const { Presentation, PresentationFile } = await import(pathToFileURL(
  "C:\\Program Files\\WindowsApps\\OpenAI.CodexPrimaryRuntime.v26-1214-906-0_26.1214.906.0_x64__3k8sg7r9htsxt\\dependencies\\node\\node_modules\\@oai\\artifact-tool\\dist\\artifact_tool.mjs",
).href);

const W = 1280;
const H = 720;
const FONT = "Segoe UI";
const FONT_HEAD = "Segoe UI Semibold";

const C = {
  bg: "#070A11",
  bg2: "#0E1422",
  panel: "#111827",
  panel2: "#162033",
  panel3: "#1C2A40",
  white: "#F7FAFC",
  text: "#E7EEF8",
  muted: "#9AA8BC",
  muted2: "#6C7A90",
  cyan: "#29B6F6",
  cyan2: "#73D6FF",
  blue: "#4C8DFF",
  lime: "#C9FF4A",
  pink: "#FF4FC8",
  violet: "#A98BFF",
  amber: "#FFB347",
  red: "#FF6B7A",
  green: "#57E389",
  line: "#26374E",
  line2: "#334A67",
};

const NO_LINE = { style: "solid", fill: "none", width: 0 };
const hair = (fill = C.line, width = 1, style = "solid") => ({ style, fill, width });

function pos(left, top, width, height) { return { left, top, width, height }; }

function addShape(slide, geometry, position, fill = "none", line = NO_LINE, name, extra = {}) {
  return slide.shapes.add({ geometry, position, fill, line, name, ...extra });
}

function addText(slide, text, position, style = {}, name, opts = {}) {
  const shape = addShape(slide, "textbox", position, "none", NO_LINE, name, opts);
  shape.text = text;
  shape.text.insets = opts.insets ?? 0;
  shape.text.style = {
    typeface: style.typeface ?? FONT,
    fontSize: style.fontSize ?? "16pt",
    color: style.color ?? C.text,
    bold: style.bold ?? false,
    italic: style.italic ?? false,
    alignment: style.alignment ?? "left",
    verticalAlignment: style.verticalAlignment ?? "top",
    wrap: style.wrap ?? "square",
    autoFit: style.autoFit ?? "shrinkText",
    lineSpacing: style.lineSpacing,
  };
  return shape;
}

function addRichText(slide, paragraphs, position, style = {}, name) {
  const shape = addShape(slide, "textbox", position, "none", NO_LINE, name);
  shape.text.set(paragraphs);
  shape.text.insets = 0;
  shape.text.style = {
    typeface: style.typeface ?? FONT,
    fontSize: style.fontSize ?? "16pt",
    color: style.color ?? C.text,
    alignment: style.alignment ?? "left",
    verticalAlignment: style.verticalAlignment ?? "top",
    wrap: style.wrap ?? "square",
    autoFit: style.autoFit ?? "shrinkText",
  };
  return shape;
}

function addLine(slide, x1, y1, x2, y2, color = C.line2, width = 1, style = "solid", name) {
  const left = Math.min(x1, x2);
  const top = Math.min(y1, y2);
  const lineWidth = Math.max(Math.abs(x2 - x1), 1);
  const lineHeight = Math.max(Math.abs(y2 - y1), 1);
  return addShape(
    slide,
    "line",
    pos(left, top, lineWidth, lineHeight),
    "none",
    hair(color, width, style),
    name,
    { horizontalFlip: x2 < x1, verticalFlip: y2 < y1 },
  );
}

function addCircle(slide, cx, cy, r, fill = "none", line = NO_LINE, name) {
  return addShape(slide, "ellipse", pos(cx - r, cy - r, 2 * r, 2 * r), fill, line, name);
}

function addPill(slide, label, x, y, width, color = C.cyan, fill = "none", name) {
  const pill = addShape(slide, "roundRect", pos(x, y, width, 28), fill, hair(color, 1), name, { borderRadius: 14 });
  pill.text = label;
  pill.text.insets = { left: 10, right: 10, top: 3, bottom: 3 };
  pill.text.style = { typeface: FONT_HEAD, fontSize: "9pt", color, bold: true, alignment: "center", verticalAlignment: "middle", autoFit: "shrinkText" };
  return pill;
}

function addCard(slide, x, y, w, h, fill = C.panel, line = C.line, name, radius = 18) {
  return addShape(slide, "roundRect", pos(x, y, w, h), fill, hair(line, 1), name, { borderRadius: radius, shadow: "shadow-sm" });
}

function addFooter(slide, n, section = "BTLE SECURITY AUDITOR") {
  addLine(slide, 48, 681, 1232, 681, C.line, 1, "solid", `footer-rule-${n}`);
  addText(slide, section, pos(48, 688, 400, 18), { fontSize: "8pt", color: C.muted2, typeface: FONT_HEAD }, `footer-section-${n}`);
  addText(slide, String(n).padStart(2, "0"), pos(1190, 686, 42, 20), { fontSize: "9pt", color: C.cyan2, bold: true, alignment: "right", typeface: FONT_HEAD }, `footer-number-${n}`);
}

function addTitle(slide, kicker, title, subtitle, n) {
  addText(slide, kicker.toUpperCase(), pos(48, 34, 500, 20), { fontSize: "9pt", color: C.cyan2, bold: true, typeface: FONT_HEAD }, `kicker-${n}`);
  addText(slide, title, pos(48, 64, 1130, 55), { fontSize: "30pt", color: C.white, bold: true, typeface: FONT_HEAD, lineSpacing: 0.95 }, `title-${n}`);
  if (subtitle) addText(slide, subtitle, pos(48, 124, 1060, 28), { fontSize: "13pt", color: C.muted, typeface: FONT }, `subtitle-${n}`);
  addFooter(slide, n);
}

function note(slide, text) {
  slide.speakerNotes.text = text;
  slide.speakerNotes.setVisible(true);
}

function addRadar(slide, cx, cy, maxR) {
  for (const r of [maxR, maxR * 0.72, maxR * 0.44]) {
    addCircle(slide, cx, cy, r, "none", hair(C.cyan, 1), `radar-ring-${r}`);
  }
  for (const a of [0, 45, 90, 135]) {
    const rad = (a * Math.PI) / 180;
    const dx = Math.cos(rad) * maxR;
    const dy = Math.sin(rad) * maxR;
    addLine(slide, cx - dx, cy - dy, cx + dx, cy + dy, C.line2, 1, "solid", `radar-axis-${a}`);
  }
  addShape(slide, "pieWedge", pos(cx - maxR, cy - maxR, maxR * 2, maxR * 2), "radial(#29B6F6/30 0%, #29B6F6/0 100%)", NO_LINE, "radar-glow");
  addCircle(slide, cx, cy, 7, C.cyan, NO_LINE, "radar-core");
  const nodes = [
    [cx - maxR * 0.62, cy - maxR * 0.26, C.lime],
    [cx + maxR * 0.58, cy - maxR * 0.42, C.pink],
    [cx + maxR * 0.42, cy + maxR * 0.55, C.violet],
    [cx - maxR * 0.3, cy + maxR * 0.62, C.amber],
  ];
  for (const [x, y, color] of nodes) {
    addLine(slide, cx, cy, x, y, color, 1, "dashed", `radar-link-${x}-${y}`);
    addCircle(slide, x, y, 8, color, NO_LINE, `radar-node-${x}-${y}`);
    addCircle(slide, x, y, 17, "none", hair(color, 1), `radar-halo-${x}-${y}`);
  }
}

function addChipRow(slide, labels, x, y, gap = 10) {
  let cur = x;
  for (const [label, width, color] of labels) {
    addPill(slide, label, cur, y, width, color, `${color}/10`, `chip-${label}`);
    cur += width + gap;
  }
}

function addLayer(slide, y, label, detail, color, index) {
  addCard(slide, 135, y, 1010, 74, C.panel, color, `layer-${index}`, 14);
  addShape(slide, "roundRect", pos(155, y + 17, 68, 40), `${color}/18`, hair(color, 1), `layer-badge-${index}`, { borderRadius: 12 });
  addText(slide, String(index).padStart(2, "0"), pos(155, y + 24, 68, 24), { fontSize: "14pt", color, bold: true, alignment: "center", typeface: FONT_HEAD }, `layer-index-${index}`);
  addText(slide, label, pos(250, y + 14, 330, 28), { fontSize: "15pt", color: C.white, bold: true, typeface: FONT_HEAD }, `layer-label-${index}`);
  addText(slide, detail, pos(250, y + 43, 820, 19), { fontSize: "10.5pt", color: C.muted, typeface: FONT }, `layer-detail-${index}`);
  if (index < 4) addLine(slide, 640, y + 74, 640, y + 88, color, 2, "solid", `layer-connector-${index}`);
}

function buildPresentation() {
  const presentation = Presentation.create({ slideSize: { width: W, height: H } });
  presentation.theme.colorScheme = {
    name: "BTLE Night",
    themeColors: {
      accent1: C.cyan,
      accent2: C.lime,
      accent3: C.pink,
      accent4: C.violet,
      accent5: C.amber,
      accent6: C.green,
      bg1: C.bg,
      bg2: C.panel,
      tx1: C.white,
      tx2: C.muted,
      dk1: C.bg,
      dk2: C.panel,
      lt1: C.white,
      lt2: C.text,
      hlink: C.cyan,
      folHlink: C.violet,
    },
  };

  // 01 — Cover
  {
    const s = presentation.slides.add();
    s.background.fill = "linear(0deg, #070A11 0%, #111B31 100%)";
    addShape(s, "ellipse", pos(660, 0, 600, 600), "radial(#29B6F6/22 0%, #29B6F6/0 70%)", NO_LINE, "cover-glow");
    addRadar(s, 965, 315, 225);
    addText(s, "BTLE / ĐỒ ÁN AN TOÀN MẠNG KHÔNG DÂY", pos(60, 56, 520, 22), { fontSize: "10pt", color: C.cyan2, bold: true, typeface: FONT_HEAD }, "cover-kicker");
    addText(s, "BTLE\nSecurity Auditor", pos(60, 120, 620, 160), { fontSize: "42pt", color: C.white, bold: true, typeface: FONT_HEAD, lineSpacing: 0.86 }, "cover-title");
    addText(s, "Quét, kiểm toán GATT và giám sát BLE trên Windows", pos(64, 310, 510, 42), { fontSize: "15pt", color: C.muted, typeface: FONT }, "cover-subtitle");
    addLine(s, 64, 400, 430, 400, C.cyan, 3, "solid", "cover-rule");
    addText(s, "Từ tín hiệu đến evidence trong một session local.", pos(64, 425, 520, 32), { fontSize: "12pt", color: C.text, typeface: FONT }, "cover-statement");
    addChipRow(s, [["WINDOWS 10/11", 126, C.cyan], ["FASTAPI + WEBSOCKET", 158, C.lime], ["MCP SERVER", 110, C.pink]], 64, 560, 12);
    addText(s, "BLE\nWIDS", pos(894, 294, 142, 50), { fontSize: "14pt", color: C.white, bold: true, alignment: "center", verticalAlignment: "middle", typeface: FONT_HEAD }, "cover-radar-label");
    addText(s, "ADV", pos(750, 154, 90, 26), { fontSize: "10pt", color: C.lime, bold: true, typeface: FONT_HEAD }, "cover-node-1");
    addText(s, "GATT", pos(1125, 186, 90, 26), { fontSize: "10pt", color: C.pink, bold: true, typeface: FONT_HEAD }, "cover-node-2");
    addText(s, "EVIDENCE", pos(1100, 525, 140, 26), { fontSize: "10pt", color: C.violet, bold: true, typeface: FONT_HEAD }, "cover-node-3");
    addText(s, "WIDS", pos(760, 520, 90, 26), { fontSize: "10pt", color: C.amber, bold: true, typeface: FONT_HEAD }, "cover-node-4");
    addLine(s, 60, 668, 1220, 668, C.line2, 1, "solid", "cover-footer-rule");
    addText(s, "BTLE SECURITY AUDITOR", pos(60, 681, 360, 18), { fontSize: "8pt", color: C.muted2, typeface: FONT_HEAD }, "cover-footer");
    addText(s, "2026", pos(1160, 681, 60, 18), { fontSize: "8pt", color: C.muted2, alignment: "right", typeface: FONT_HEAD }, "cover-year");
    note(s, "Mở đầu bằng bài toán: Bluetooth Low Energy phát tín hiệu ở khắp nơi, nhưng việc quan sát, kiểm toán và lưu bằng chứng thường bị tách thành nhiều công cụ. BTLE gom các bước đó thành một luồng chạy cục bộ trên Windows.");
  }

  // 02 — Problem and scope
  {
    const s = presentation.slides.add();
    s.background.fill = C.bg;
    addTitle(s, "01 / Bối cảnh", "Một tín hiệu BLE có thể kể nhiều câu chuyện", "Vấn đề của đồ án là nối các dấu hiệu rời rạc thành một quy trình điều tra có thể lặp lại", 2);
    addCard(s, 48, 190, 510, 420, C.panel, C.line, "problem-card", 20);
    addText(s, "BÀI TOÁN", pos(78, 222, 200, 20), { fontSize: "10pt", color: C.cyan2, bold: true, typeface: FONT_HEAD }, "problem-kicker");
    addText(s, "BLE nhỏ gọn, nhưng bề mặt kiểm thử không nhỏ", pos(78, 258, 430, 70), { fontSize: "24pt", color: C.white, bold: true, typeface: FONT_HEAD, lineSpacing: 0.9 }, "problem-title");
    addText(s, "Cùng một thiết bị có thể lộ thông tin qua Advertisement, mở quyền trong GATT, giữ cấu hình mặc định hoặc tạo nhiễu trên không khí.", pos(78, 350, 420, 64), { fontSize: "13pt", color: C.muted, typeface: FONT }, "problem-body");
    addLine(s, 78, 452, 510, 452, C.line2, 1, "solid", "problem-rule");
    addText(s, "Mục tiêu", pos(78, 475, 100, 20), { fontSize: "10pt", color: C.lime, bold: true, typeface: FONT_HEAD }, "problem-goal-label");
    addText(s, "Quan sát được  →  giải thích được  →  kiểm chứng được", pos(78, 503, 420, 28), { fontSize: "14pt", color: C.text, bold: true, typeface: FONT_HEAD }, "problem-goal");
    addCard(s, 600, 190, 632, 420, C.bg2, C.line, "scope-card", 20);
    addText(s, "PHẠM VI ĐỒ ÁN", pos(632, 222, 240, 20), { fontSize: "10pt", color: C.pink, bold: true, typeface: FONT_HEAD }, "scope-kicker");
    const scope = [
      ["Advertisement", "Vendor, Flags, Address Type, Service UUID, TX Power", C.cyan],
      ["GATT", "Service, Characteristic, quyền Read / Write / Notify", C.lime],
      ["WIDS-Lite", "HID, OTA, Tracker, mạo danh whitelist và DoS", C.pink],
      ["Evidence", "JSONL, SHA-256 chain, manifest và gói redaction", C.violet],
    ];
    scope.forEach(([label, detail, color], i) => {
      const y = 276 + i * 76;
      addCircle(s, 657, y + 17, 10, color, NO_LINE, `scope-dot-${i}`);
      addText(s, label, pos(685, y, 150, 24), { fontSize: "14pt", color: C.white, bold: true, typeface: FONT_HEAD }, `scope-label-${i}`);
      addText(s, detail, pos(685, y + 29, 490, 22), { fontSize: "11pt", color: C.muted, typeface: FONT }, `scope-detail-${i}`);
      if (i < scope.length - 1) addLine(s, 657, y + 32, 657, y + 70, C.line2, 1, "solid", `scope-line-${i}`);
    });
    addPill(s, "HOST-LAYER FIRST", 632, 546, 132, C.amber, `${C.amber}/12`, "scope-pill");
    addText(s, "Chưa thay thế sniffer PHY / Link Layer chuyên dụng", pos(780, 550, 390, 20), { fontSize: "10pt", color: C.muted2, italic: true, typeface: FONT }, "scope-limit");
    note(s, "Nhấn mạnh phạm vi: đồ án làm việc ở tầng host trở lên, tận dụng Bluetooth tích hợp của Windows và dữ liệu synthetic khi không có adapter. Những giới hạn như không quan sát toàn bộ Link Layer cần được nói rõ để tránh trình bày quá mức.");
  }

  // 03 — Objective loop
  {
    const s = presentation.slides.add();
    s.background.fill = "linear(0deg, #070A11 0%, #101A2D 100%)";
    addTitle(s, "02 / Cách tiếp cận", "Mục tiêu: khép kín từ quan sát đến bằng chứng", "Bốn bước dùng chung dữ liệu và cùng một ngữ cảnh phiên", 3);
    const steps = [
      ["01", "QUAN SÁT", "Scan Advertisement và đọc cấu trúc GATT", C.cyan],
      ["02", "KIỂM TOÁN", "Tìm quyền ghi, Notify và cấu hình mặc định", C.lime],
      ["03", "PHÁT HIỆN", "Đưa tín hiệu và telemetry vào WIDS-Lite", C.pink],
      ["04", "CHỨNG MINH", "Ghi capture, xác minh chain và xuất report", C.violet],
    ];
    steps.forEach(([num, title, desc, color], i) => {
      const x = 64 + i * 296;
      addCard(s, x, 225, 250, 260, C.panel, color, `step-card-${i}`, 18);
      addText(s, num, pos(x + 24, 248, 52, 36), { fontSize: "22pt", color, bold: true, typeface: FONT_HEAD }, `step-num-${i}`);
      addLine(s, x + 24, 300, x + 226, 300, C.line2, 1, "solid", `step-rule-${i}`);
      addText(s, title, pos(x + 24, 326, 202, 28), { fontSize: "15pt", color: C.white, bold: true, typeface: FONT_HEAD }, `step-title-${i}`);
      addText(s, desc, pos(x + 24, 372, 202, 56), { fontSize: "11pt", color: C.muted, typeface: FONT }, `step-desc-${i}`);
      addCircle(s, x + 205, 450, 8, color, NO_LINE, `step-dot-${i}`);
      if (i < steps.length - 1) {
        addLine(s, x + 250, 355, x + 292, 355, color, 2, "solid", `step-arrow-line-${i}`);
        addShape(s, "rightArrow", pos(x + 280, 345, 20, 20), color, NO_LINE, `step-arrow-${i}`);
      }
    });
    addText(s, "Khi một phát hiện xuất hiện, người dùng có thể truy ngược về packet, thao tác GATT hoặc sự kiện WIDS đã tạo ra nó.", pos(64, 540, 980, 30), { fontSize: "14pt", color: C.text, bold: true, typeface: FONT_HEAD }, "loop-takeaway");
    addPill(s, "ONE SESSION", 1050, 538, 128, C.cyan, `${C.cyan}/12`, "loop-pill");
    note(s, "Đây là narrative chính của bộ slide. Điểm khác biệt không nằm ở một lệnh scan riêng lẻ, mà ở việc giữ được liên kết giữa quan sát, kiểm toán, cảnh báo và bằng chứng.");
  }

  // 04 — Architecture
  {
    const s = presentation.slides.add();
    s.background.fill = C.bg;
    addTitle(s, "03 / Kiến trúc", "Bốn tầng kết nối từ adapter đến AI agent", "Mỗi tầng có một nhiệm vụ rõ ràng và một ranh giới an toàn riêng", 4);
    addLayer(s, 190, "Hardware & Lab", "Windows WinRT / Bleak, Bluetooth adapter tích hợp và Lab Simulator offline", C.cyan, 1);
    addLayer(s, 278, "Core Engine", "Advertisement Dissector, Hex Inspector, Schema, GATT Session, Capture Forensics", C.lime, 2);
    addLayer(s, 366, "API & Integration", "FastAPI REST, WebSocket live events, RealBleOrchestrator và MCP Server 11 tools", C.pink, 3);
    addLayer(s, 454, "Operator Views", "Web SOC Dashboard 3 tab và CLI Core dùng chung snapshot, report và evidence", C.violet, 4);
    addCard(s, 135, 572, 1010, 54, C.panel2, C.line, "architecture-note", 12);
    addText(s, "Luồng dữ liệu đi lên để phân tích; quyền tác động đi qua allowlist và scope token trước khi chạm thiết bị thật.", pos(158, 588, 960, 22), { fontSize: "11pt", color: C.text, alignment: "center", typeface: FONT }, "architecture-note-text");
    note(s, "Giải thích theo chiều dọc: tầng dưới chịu trách nhiệm thu thập và mô phỏng, tầng giữa chuẩn hóa và phân tích, tầng trên cùng phục vụ người vận hành hoặc agent. Quyền Write và DoS không được mở mặc định.");
  }

  // 05 — Advertisement dissector
  {
    const s = presentation.slides.add();
    s.background.fill = "linear(0deg, #070A11 0%, #0F1B2E 100%)";
    addTitle(s, "04 / Advertisement", "Từ gói quảng bá đến một Device Profile", "Dissector bóc tách dữ liệu thô thành tín hiệu có thể phân loại và so sánh", 5);
    addCard(s, 48, 198, 430, 384, C.panel, C.cyan, "packet-card", 18);
    addText(s, "RAW AD SECTIONS", pos(76, 226, 220, 20), { fontSize: "10pt", color: C.cyan2, bold: true, typeface: FONT_HEAD }, "packet-kicker");
    addText(s, "02 01 06 03 03 AA FE 16\n0A 09 42 54 4C 45 2D 4C 41 42\n16 FF 4C 00 02 15 ...", pos(76, 276, 350, 90), { fontSize: "15pt", color: C.text, typeface: FONT, lineSpacing: 0.95 }, "packet-hex");
    addLine(s, 76, 401, 430, 401, C.line2, 1, "solid", "packet-rule");
    addText(s, "Một packet không chỉ có MAC", pos(76, 426, 300, 28), { fontSize: "15pt", color: C.white, bold: true, typeface: FONT_HEAD }, "packet-subtitle");
    addText(s, "Raw AD, Scan Response và Manufacturer Data tạo nên fingerprint của thiết bị.", pos(76, 468, 340, 48), { fontSize: "11pt", color: C.muted, typeface: FONT }, "packet-desc");
    addPill(s, "OFFLINE DISSECT", 76, 536, 128, C.lime, `${C.lime}/12`, "packet-pill");
    addLine(s, 512, 387, 575, 387, C.cyan, 2, "solid", "packet-arrow-line");
    addShape(s, "rightArrow", pos(558, 377, 20, 20), C.cyan, NO_LINE, "packet-arrow");
    const outputs = [
      ["NORMALIZE", "schema_version + document_type", C.cyan],
      ["CLASSIFY", "CONNECTABLE / BEACON ONLY", C.lime],
      ["SCORE", "Privacy Score + tracker indicator", C.pink],
      ["EXPORT", "JSON / Markdown / CSV", C.violet],
    ];
    outputs.forEach(([label, detail, color], i) => {
      const y = 214 + i * 84;
      addCard(s, 620, y, 540, 62, C.panel2, C.line, `dissector-output-${i}`, 12);
      addCircle(s, 650, y + 31, 9, color, NO_LINE, `dissector-dot-${i}`);
      addText(s, label, pos(675, y + 13, 140, 20), { fontSize: "11pt", color, bold: true, typeface: FONT_HEAD }, `dissector-label-${i}`);
      addText(s, detail, pos(815, y + 13, 310, 24), { fontSize: "10.5pt", color: C.text, typeface: FONT }, `dissector-detail-${i}`);
    });
    addCard(s, 620, 564, 540, 44, `${C.cyan}/10`, C.cyan, "dissector-result", 10);
    addText(s, "DEVICE PROFILE  →  cùng một ngôn ngữ cho CLI, Web UI và MCP", pos(642, 576, 500, 18), { fontSize: "10pt", color: C.cyan2, bold: true, alignment: "center", typeface: FONT_HEAD }, "dissector-result-text");
    note(s, "Có thể dùng slide này khi demo lệnh scan hoặc import JSON. Nhấn mạnh rằng dữ liệu được normalize trước khi đi vào các view còn lại, nên report, Web UI và MCP không dùng ba format khác nhau.");
  }

  // 06 — GATT audit
  {
    const s = presentation.slides.add();
    s.background.fill = C.bg;
    addTitle(s, "05 / GATT audit", "Kiểm toán tập trung vào quyền và cấu hình", "Finding chỉ mạnh khi đi cùng evidence và trạng thái verification", 6);
    addCard(s, 48, 194, 472, 416, C.panel, C.line, "gatt-tree-card", 18);
    addText(s, "GATT TREE", pos(76, 222, 160, 20), { fontSize: "10pt", color: C.lime, bold: true, typeface: FONT_HEAD }, "gatt-kicker");
    addText(s, "Device: BTLE-LAB", pos(78, 260, 280, 24), { fontSize: "14pt", color: C.white, bold: true, typeface: FONT_HEAD }, "gatt-device");
    addLine(s, 96, 306, 96, 496, C.line2, 2, "solid", "gatt-tree-line");
    const tree = [
      ["Service 0xFFF0", 126, C.cyan],
      ["Characteristic 0xFFF1", 166, C.text],
      ["Read / Write / Notify", 206, C.muted],
      ["Descriptor 0x2902", 256, C.text],
      ["Service 0x180F", 324, C.violet],
      ["Characteristic 0x2A19", 364, C.text],
      ["Read / Notify", 404, C.muted],
    ];
    tree.forEach(([label, y, color], i) => {
      const indent = i === 0 || i === 4 ? 0 : i === 1 || i === 5 ? 26 : 52;
      addLine(s, 96, y + 9, 122 + indent, y + 9, C.line2, 1, "solid", `gatt-branch-${i}`);
      addCircle(s, 126 + indent, y + 9, 5, color, NO_LINE, `gatt-node-${i}`);
      addText(s, label, pos(142 + indent, y - 2, 310 - indent, 22), { fontSize: i === 2 || i === 6 ? "10.5pt" : "12pt", color, bold: i === 0 || i === 4, typeface: FONT }, `gatt-tree-${i}`);
    });
    addPill(s, "NO DESTRUCTIVE DEFAULT", 76, 548, 172, C.lime, `${C.lime}/12`, "gatt-safe-pill");
    addText(s, "Audit trước, tác động sau", pos(260, 553, 200, 20), { fontSize: "10pt", color: C.muted2, italic: true, typeface: FONT }, "gatt-safe-note");
    addCard(s, 560, 194, 672, 416, C.bg2, C.line, "finding-card", 18);
    addText(s, "FINDINGS + EVIDENCE", pos(590, 222, 260, 20), { fontSize: "10pt", color: C.pink, bold: true, typeface: FONT_HEAD }, "finding-kicker");
    const findings = [
      ["HIGH", "Write Without Response", "Quyền ghi không yêu cầu phản hồi ATT", C.red],
      ["MED", "Default Settings", "Tên, PIN hoặc service cấu hình mặc định", C.amber],
      ["MED", "Unauthenticated Notify", "Notify trên liên kết chưa mã hóa", C.pink],
    ];
    findings.forEach(([severity, label, detail, color], i) => {
      const y = 270 + i * 84;
      addPill(s, severity, 590, y + 4, 62, color, `${color}/12`, `finding-sev-${i}`);
      addText(s, label, pos(675, y, 300, 24), { fontSize: "13pt", color: C.white, bold: true, typeface: FONT_HEAD }, `finding-label-${i}`);
      addText(s, detail, pos(675, y + 29, 490, 20), { fontSize: "10.5pt", color: C.muted, typeface: FONT }, `finding-detail-${i}`);
    });
    addLine(s, 590, 515, 1196, 515, C.line2, 1, "solid", "finding-rule");
    addText(s, "PHÂN LOẠI", pos(590, 538, 120, 18), { fontSize: "9pt", color: C.muted2, bold: true, typeface: FONT_HEAD }, "finding-class-label");
    addText(s, "OBSERVED", pos(706, 536, 120, 22), { fontSize: "10pt", color: C.cyan2, bold: true, typeface: FONT_HEAD }, "finding-class-1");
    addText(s, "INFERRED_FROM_PROPERTIES", pos(828, 536, 210, 22), { fontSize: "10pt", color: C.amber, bold: true, typeface: FONT_HEAD }, "finding-class-2");
    addText(s, "VERIFIED", pos(1048, 536, 110, 22), { fontSize: "10pt", color: C.lime, bold: true, typeface: FONT_HEAD }, "finding-class-3");
    note(s, "Finding phải phân biệt quan sát trực tiếp, suy luận từ thuộc tính và kết quả đã kiểm chứng. Quyền write nhìn thấy trong GATT tree chưa tự động đồng nghĩa với unauthenticated write.");
  }

  // 07 — Dashboard mockup
  {
    const s = presentation.slides.add();
    s.background.fill = "linear(0deg, #070A11 0%, #101A2D 100%)";
    addTitle(s, "06 / Web SOC Dashboard", "Một phiên, ba góc nhìn", "Scan, audit và monitor chia sẻ cùng snapshot thay vì tách thành các màn hình rời", 7);
    addCard(s, 48, 190, 1184, 420, "#0B101A", C.line2, "dashboard-shell", 20);
    addShape(s, "roundRect", pos(48, 190, 1184, 54), C.panel2, NO_LINE, "dashboard-topbar", { borderRadius: 20 });
    addCircle(s, 78, 217, 7, C.red, NO_LINE, "dash-dot-red");
    addCircle(s, 100, 217, 7, C.amber, NO_LINE, "dash-dot-amber");
    addCircle(s, 122, 217, 7, C.green, NO_LINE, "dash-dot-green");
    addText(s, "BTLE SOC / LOCAL SESSION", pos(160, 207, 280, 20), { fontSize: "10pt", color: C.text, bold: true, typeface: FONT_HEAD }, "dash-brand");
    addPill(s, "PHIÊN MỚI", 1068, 204, 110, C.cyan, `${C.cyan}/12`, "dash-new-session");
    const tabs = [["1. QUÉT & PHÂN TÍCH", C.cyan], ["2. GATT AUDIT", C.lime], ["3. GIÁM SÁT BLE", C.pink]];
    tabs.forEach(([label, color], i) => {
      const x = 78 + i * 264;
      addShape(s, "roundRect", pos(x, 265, 230, 36), i === 0 ? `${color}/18` : C.panel, hair(i === 0 ? color : C.line, 1), `dash-tab-${i}`, { borderRadius: 10 });
      addText(s, label, pos(x + 12, 274, 206, 18), { fontSize: "9pt", color: i === 0 ? color : C.muted, bold: true, alignment: "center", typeface: FONT_HEAD }, `dash-tab-label-${i}`);
    });
    // Mock panels
    addCard(s, 78, 326, 330, 224, C.panel, C.line, "dash-left", 14);
    addText(s, "DEVICES", pos(98, 346, 120, 18), { fontSize: "9pt", color: C.muted2, bold: true, typeface: FONT_HEAD }, "dash-left-kicker");
    [["BTLE-LAB", "-48 dBm", C.lime], ["TRACKER-X", "-71 dBm", C.amber], ["BEACON-17", "-83 dBm", C.cyan]].forEach(([name, rssi, color], i) => {
      const y = 384 + i * 48;
      addCircle(s, 105, y + 9, 6, color, NO_LINE, `dash-device-dot-${i}`);
      addText(s, name, pos(122, y, 150, 20), { fontSize: "11pt", color: C.white, bold: true, typeface: FONT_HEAD }, `dash-device-name-${i}`);
      addText(s, rssi, pos(300, y, 80, 20), { fontSize: "10pt", color, alignment: "right", typeface: FONT }, `dash-device-rssi-${i}`);
    });
    addCard(s, 430, 326, 350, 224, C.panel, C.line, "dash-middle", 14);
    addText(s, "GATT FINDINGS", pos(450, 346, 160, 18), { fontSize: "9pt", color: C.muted2, bold: true, typeface: FONT_HEAD }, "dash-middle-kicker");
    [["WRITE SURFACE", "2", C.red], ["DEFAULT SETTINGS", "1", C.amber], ["NOTIFY", "3", C.pink]].forEach(([label, val, color], i) => {
      const y = 384 + i * 48;
      addText(s, label, pos(450, y, 190, 20), { fontSize: "10pt", color: C.text, typeface: FONT }, `dash-finding-label-${i}`);
      addText(s, val, pos(700, y - 5, 46, 28), { fontSize: "16pt", color, bold: true, alignment: "right", typeface: FONT_HEAD }, `dash-finding-val-${i}`);
      addLine(s, 450, y + 29, 752, y + 29, C.line, 1, "solid", `dash-finding-rule-${i}`);
    });
    addCard(s, 802, 326, 382, 224, C.panel, C.line, "dash-right", 14);
    addText(s, "LIVE MONITOR", pos(822, 346, 160, 18), { fontSize: "9pt", color: C.muted2, bold: true, typeface: FONT_HEAD }, "dash-right-kicker");
    addText(s, "ADV / s", pos(822, 386, 100, 18), { fontSize: "10pt", color: C.cyan2, bold: true, typeface: FONT_HEAD }, "dash-adv-label");
    addText(s, "ATT DoS / s", pos(1032, 386, 120, 18), { fontSize: "10pt", color: C.pink, bold: true, alignment: "right", typeface: FONT_HEAD }, "dash-att-label");
    const bars = [12, 23, 18, 32, 26, 38, 30, 44, 36, 48];
    bars.forEach((v, i) => addShape(s, "rect", pos(824 + i * 30, 488 - v * 2, 14, v * 2), i > 7 ? `${C.pink}/75` : `${C.cyan}/75`, NO_LINE, `dash-bar-${i}`));
    addLine(s, 820, 490, 1150, 490, C.line2, 1, "solid", "dash-axis");
    addPill(s, "LIVE", 1052, 430, 74, C.green, `${C.green}/12`, "dash-live-pill");
    note(s, "Slide này là mockup để trình bày luồng thao tác, không phải ảnh chụp màn hình thật. Khi demo, có thể chuyển từ Tab 1 sang Tab 2 và Tab 3 mà không mất snapshot hiện tại.");
  }

  // 08 — WIDS-Lite
  {
    const s = presentation.slides.add();
    s.background.fill = C.bg;
    addTitle(s, "07 / BLE ADV WIDS-Lite", "WIDS-Lite biến tín hiệu thành cảnh báo có bối cảnh", "Baseline, tương quan và triage giúp giảm nhiễu của một cảnh báo đơn lẻ", 8);
    addCard(s, 48, 194, 600, 414, C.panel, C.line, "wids-timeline-card", 18);
    addText(s, "PACKET TIMELINE", pos(78, 222, 200, 20), { fontSize: "10pt", color: C.cyan2, bold: true, typeface: FONT_HEAD }, "wids-timeline-kicker");
    addText(s, "Một sự kiện nhìn trong chuỗi thời gian", pos(78, 254, 400, 28), { fontSize: "16pt", color: C.white, bold: true, typeface: FONT_HEAD }, "wids-timeline-title");
    addLine(s, 112, 338, 112, 536, C.line2, 3, "solid", "wids-axis");
    const events = [
      ["08:12:04", "Auto-Calibrate Baseline", "8 s", C.cyan],
      ["08:12:21", "Tên whitelist xuất hiện từ MAC khác", "HIGH", C.pink],
      ["08:12:25", "HID / OTA signature", "MED", C.amber],
      ["08:12:39", "ATT DoS/s tăng trong host telemetry", "HIGH", C.red],
    ];
    events.forEach(([time, label, badge, color], i) => {
      const y = 326 + i * 54;
      addCircle(s, 112, y + 8, 7, color, NO_LINE, `wids-event-dot-${i}`);
      addText(s, time, pos(138, y - 4, 92, 20), { fontSize: "9.5pt", color: C.muted2, typeface: FONT }, `wids-time-${i}`);
      addText(s, label, pos(242, y - 4, 250, 20), { fontSize: "10.5pt", color: C.text, typeface: FONT }, `wids-event-${i}`);
      addPill(s, badge, 510, y - 7, 76, color, `${color}/12`, `wids-event-badge-${i}`);
    });
    addCard(s, 680, 194, 552, 414, C.bg2, C.line, "wids-radar-card", 18);
    addText(s, "CONTEXT ENGINE", pos(710, 222, 200, 20), { fontSize: "10pt", color: C.pink, bold: true, typeface: FONT_HEAD }, "wids-radar-kicker");
    addRadar(s, 934, 386, 130);
    addText(s, "BASELINE\n8 s", pos(894, 365, 80, 50), { fontSize: "13pt", color: C.white, bold: true, alignment: "center", verticalAlignment: "middle", typeface: FONT_HEAD }, "wids-radar-center");
    addText(s, "WHITELIST NAME\nIMPERSONATION", pos(704, 305, 150, 42), { fontSize: "9pt", color: C.lime, bold: true, typeface: FONT_HEAD }, "wids-rule-1");
    addText(s, "RPA\nCORRELATION", pos(1064, 286, 120, 42), { fontSize: "9pt", color: C.violet, bold: true, typeface: FONT_HEAD }, "wids-rule-2");
    addText(s, "HID / OTA / TRACKER", pos(1038, 508, 150, 20), { fontSize: "9pt", color: C.amber, bold: true, typeface: FONT_HEAD }, "wids-rule-3");
    addPill(s, "TRIAGE: NEW → REVIEWED", 710, 542, 190, C.cyan, `${C.cyan}/12`, "wids-triage-pill");
    addText(s, "Nguồn có thể là Live Adapter, Lab Simulation hoặc Replay Session", pos(916, 548, 260, 18), { fontSize: "9pt", color: C.muted2, typeface: FONT }, "wids-source-note");
    note(s, "Điểm quan trọng của WIDS-Lite là cảnh báo có context: nguồn packet, baseline, RSSI, thời gian và triage. Rule mạo danh whitelist mạnh hơn việc chỉ thấy hai thiết bị trùng tên.");
  }

  // 09 — Controlled DoS
  {
    const s = presentation.slides.add();
    s.background.fill = "linear(0deg, #070A11 0%, #141627 100%)";
    addTitle(s, "08 / Kiểm thử an toàn", "DoS probe đi qua nhiều lớp kiểm soát", "Đồ án minh họa khả năng chịu tải trong lab mà không biến giao diện thành nút tấn công", 9);
    const flow = [
      ["ALLOWLIST", "Target hợp lệ", C.cyan],
      ["SCOPE TOKEN", "Một lần / đúng mode", C.lime],
      ["BOUNDED PROBE", "3–25 hoặc 5–50", C.amber],
      ["IDS TELEMETRY", "ATT DoS/s + alert", C.pink],
    ];
    flow.forEach(([label, detail, color], i) => {
      const x = 74 + i * 292;
      addCard(s, x, 228, 230, 168, C.panel, color, `dos-flow-${i}`, 18);
      addCircle(s, x + 40, 270, 16, `${color}/18`, hair(color, 1), `dos-icon-${i}`);
      addText(s, String(i + 1), pos(x + 29, 258, 22, 24), { fontSize: "11pt", color, bold: true, alignment: "center", typeface: FONT_HEAD }, `dos-num-${i}`);
      addText(s, label, pos(x + 24, 314, 180, 22), { fontSize: "12pt", color: C.white, bold: true, alignment: "center", typeface: FONT_HEAD }, `dos-label-${i}`);
      addText(s, detail, pos(x + 24, 348, 180, 20), { fontSize: "10.5pt", color: C.muted, alignment: "center", typeface: FONT }, `dos-detail-${i}`);
      if (i < 3) {
        addLine(s, x + 230, 312, x + 273, 312, color, 2, "solid", `dos-arrow-line-${i}`);
        addShape(s, "rightArrow", pos(x + 261, 302, 20, 20), color, NO_LINE, `dos-arrow-${i}`);
      }
    });
    addCard(s, 74, 444, 1136, 142, C.panel2, C.line, "dos-lab-card", 16);
    addText(s, "LAB SIMULATOR", pos(102, 468, 160, 18), { fontSize: "9pt", color: C.cyan2, bold: true, typeface: FONT_HEAD }, "dos-lab-kicker");
    addText(s, "Synthetic data, cùng pipeline WIDS, không phát RF", pos(102, 496, 520, 24), { fontSize: "15pt", color: C.white, bold: true, typeface: FONT_HEAD }, "dos-lab-title");
    addText(s, "flood   ·   hid   ·   ota   ·   tracker   ·   dos   ·   custom", pos(102, 536, 520, 20), { fontSize: "11pt", color: C.muted, typeface: FONT }, "dos-scenarios");
    addPill(s, "simulation_only = true", 760, 472, 172, C.lime, `${C.lime}/12`, "dos-sim-pill");
    addPill(s, "transmitted = false", 946, 472, 154, C.green, `${C.green}/12`, "dos-transmit-pill");
    addText(s, "Kiểm thử có giới hạn và có thể replay", pos(760, 528, 360, 20), { fontSize: "10pt", color: C.muted2, italic: true, typeface: FONT }, "dos-lab-note");
    note(s, "Không trình bày DoS như một tính năng tấn công tự do. Flow luôn bắt đầu bằng target hợp lệ và scope token, giới hạn vòng lặp, sau đó chỉ dùng telemetry để minh họa cách IDS phản ứng trong lab.");
  }

  // 10 — Evidence
  {
    const s = presentation.slides.add();
    s.background.fill = C.bg;
    addTitle(s, "09 / Forensics", "Evidence không chỉ là một report", "Mỗi packet và mỗi kết luận đều cần một đường đi có thể xác minh", 10);
    addCard(s, 48, 198, 1184, 390, C.panel, C.line, "evidence-shell", 20);
    addText(s, "CAPTURE PIPELINE", pos(80, 226, 220, 20), { fontSize: "10pt", color: C.violet, bold: true, typeface: FONT_HEAD }, "evidence-kicker");
    const steps = [
      ["JSONL", "packet_capture", C.cyan],
      ["HASH CHAIN", "previous_hash → packet_hash", C.lime],
      ["VERIFY", "schema + sequence + SHA-256", C.amber],
      ["EVIDENCE ZIP", "manifest + redaction", C.pink],
    ];
    steps.forEach(([label, detail, color], i) => {
      const x = 80 + i * 276;
      addCard(s, x, 288, 220, 150, C.panel2, color, `evidence-step-${i}`, 14);
      addText(s, label, pos(x + 18, 312, 184, 24), { fontSize: "13pt", color, bold: true, alignment: "center", typeface: FONT_HEAD }, `evidence-label-${i}`);
      addLine(s, x + 26, 350, x + 194, 350, C.line2, 1, "solid", `evidence-rule-${i}`);
      addText(s, detail, pos(x + 18, 370, 184, 40), { fontSize: "10.5pt", color: C.muted, alignment: "center", typeface: FONT }, `evidence-detail-${i}`);
      if (i < 3) {
        addLine(s, x + 220, 363, x + 256, 363, color, 2, "solid", `evidence-arrow-line-${i}`);
        addShape(s, "rightArrow", pos(x + 244, 353, 20, 20), color, NO_LINE, `evidence-arrow-${i}`);
      }
    });
    addLine(s, 80, 476, 1192, 476, C.line2, 1, "solid", "evidence-bottom-rule");
    addText(s, "GÓI BẰNG CHỨNG", pos(80, 506, 180, 18), { fontSize: "9pt", color: C.muted2, bold: true, typeface: FONT_HEAD }, "evidence-artifacts-label");
    addText(s, "report.html", pos(270, 503, 132, 24), { fontSize: "11pt", color: C.cyan2, typeface: FONT_HEAD }, "evidence-artifact-1");
    addText(s, "gatt_events.jsonl", pos(432, 503, 170, 24), { fontSize: "11pt", color: C.lime, typeface: FONT_HEAD }, "evidence-artifact-2");
    addText(s, "capture_verification.json", pos(632, 503, 220, 24), { fontSize: "11pt", color: C.amber, typeface: FONT_HEAD }, "evidence-artifact-3");
    addText(s, "manifest.json + file_hashes", pos(870, 503, 250, 24), { fontSize: "11pt", color: C.pink, typeface: FONT_HEAD }, "evidence-artifact-4");
    addPill(s, "REDACTION BEFORE SHARE", 80, 548, 176, C.red, `${C.red}/12`, "evidence-redact-pill");
    addText(s, "MAC, raw GATT value và raw Advertisement sections được xử lý trước khi chia sẻ", pos(278, 553, 760, 18), { fontSize: "10pt", color: C.muted, typeface: FONT }, "evidence-redact-note");
    note(s, "Slide này làm rõ tính forensic: capture có header, sequence và hash chain; Evidence ZIP có manifest và thông tin verify. Raw dữ liệu local vẫn cần được kiểm tra privacy trước khi chia sẻ ra ngoài.");
  }

  // 11 — Scope delivered / numbers
  {
    const s = presentation.slides.add();
    s.background.fill = "linear(0deg, #070A11 0%, #111B31 100%)";
    addTitle(s, "10 / Phạm vi triển khai", "Một sản phẩm, nhiều điểm kiểm soát", "Các con số dưới đây mô tả phạm vi tính năng hiện có trong mã nguồn", 11);
    const metrics = [
      ["24", "offline regression tests", C.cyan],
      ["3", "Web UI tabs", C.lime],
      ["11", "MCP tools", C.pink],
      ["6", "Lab Simulator scenarios", C.violet],
    ];
    metrics.forEach(([value, label, color], i) => {
      const x = 48 + i * 290;
      addCard(s, x, 208, 250, 160, C.panel, color, `metric-${i}`, 18);
      addText(s, value, pos(x + 24, 228, 202, 62), { fontSize: "34pt", color, bold: true, alignment: "center", typeface: FONT_HEAD }, `metric-value-${i}`);
      addText(s, label, pos(x + 24, 304, 202, 36), { fontSize: "11pt", color: C.text, bold: true, alignment: "center", typeface: FONT_HEAD }, `metric-label-${i}`);
    });
    addCard(s, 48, 408, 560, 174, C.panel, C.line, "boundary-card", 16);
    addText(s, "RANH GIỚI AN TOÀN", pos(76, 434, 200, 18), { fontSize: "9pt", color: C.amber, bold: true, typeface: FONT_HEAD }, "boundary-kicker");
    const boundaries = ["Target phải thuộc quyền kiểm tra", "Write / DoS cần allowlist và scope", "Lab Simulator không phát RF"];
    boundaries.forEach((t, i) => {
      addCircle(s, 84, 476 + i * 28, 5, C.amber, NO_LINE, `boundary-dot-${i}`);
      addText(s, t, pos(104, 465 + i * 28, 450, 22), { fontSize: "11pt", color: C.text, typeface: FONT }, `boundary-text-${i}`);
    });
    addCard(s, 640, 408, 592, 174, C.bg2, C.line, "next-card", 16);
    addText(s, "HƯỚNG MỞ RỘNG", pos(668, 434, 200, 18), { fontSize: "9pt", color: C.violet, bold: true, typeface: FONT_HEAD }, "next-kicker");
    addText(s, "Link Layer / PHY capture", pos(668, 470, 250, 22), { fontSize: "13pt", color: C.white, bold: true, typeface: FONT_HEAD }, "next-1");
    addText(s, "tương quan đa thiết bị", pos(668, 505, 220, 22), { fontSize: "13pt", color: C.white, bold: true, typeface: FONT_HEAD }, "next-2");
    addText(s, "policy và dashboard cho lab lớn hơn", pos(668, 540, 310, 22), { fontSize: "13pt", color: C.white, bold: true, typeface: FONT_HEAD }, "next-3");
    addText(s, "Mở rộng theo dữ liệu và nhu cầu kiểm thử, không mở rộng bằng cách bỏ qua ranh giới an toàn.", pos(1000, 474, 190, 80), { fontSize: "10pt", color: C.muted, typeface: FONT }, "next-note");
    note(s, "Con số 24 là quy mô bộ regression tests theo tài liệu dự án, không trình bày là kết quả chạy live trên adapter. Phần mở rộng cũng cần giữ ranh giới: Link Layer / PHY là hướng tương lai, không phải phạm vi hiện tại.");
  }

  // 12 — Demo flow
  {
    const s = presentation.slides.add();
    s.background.fill = C.bg;
    addTitle(s, "11 / Demo flow", "Một kịch bản demo có thể chạy trong năm cảnh", "Từ dữ liệu mẫu đến evidence, không cần phụ thuộc Bluetooth thật", 12);
    const scenes = [
      ["01", "NẠP DEMO", "2 thiết bị BLE mẫu", C.cyan],
      ["02", "GATT AUDIT", "finding + snapshot", C.lime],
      ["03", "LAB DOS", "synthetic telemetry", C.amber],
      ["04", "WIDS ALERT", "timeline + triage", C.pink],
      ["05", "EXPORT", "report + evidence", C.violet],
    ];
    scenes.forEach(([num, title, detail, color], i) => {
      const x = 58 + i * 238;
      addCard(s, x, 230, 198, 224, C.panel, color, `demo-scene-${i}`, 18);
      addText(s, num, pos(x + 22, 252, 58, 34), { fontSize: "21pt", color, bold: true, typeface: FONT_HEAD }, `demo-num-${i}`);
      addText(s, title, pos(x + 22, 318, 154, 24), { fontSize: "12pt", color: C.white, bold: true, typeface: FONT_HEAD }, `demo-title-${i}`);
      addText(s, detail, pos(x + 22, 354, 154, 42), { fontSize: "10.5pt", color: C.muted, typeface: FONT }, `demo-detail-${i}`);
      addCircle(s, x + 155, 420, 9, color, NO_LINE, `demo-dot-${i}`);
      if (i < scenes.length - 1) {
        addLine(s, x + 198, 342, x + 228, 342, color, 2, "solid", `demo-arrow-line-${i}`);
        addShape(s, "rightArrow", pos(x + 217, 332, 20, 20), color, NO_LINE, `demo-arrow-${i}`);
      }
    });
    addCard(s, 58, 508, 1130, 74, `${C.cyan}/8`, C.cyan, "demo-takeaway", 14);
    addText(s, "Điểm trình bày: mọi cảnh đều có thể lặp lại, xem lại và truy ngược bằng một session local.", pos(88, 531, 1070, 24), { fontSize: "15pt", color: C.white, bold: true, alignment: "center", typeface: FONT_HEAD }, "demo-takeaway-text");
    note(s, "Đây là trình tự phù hợp cho phần demo trực tiếp: Nạp Demo, xem thiết bị, mở GATT audit, chạy Lab Simulator, quan sát cảnh báo trên Tab 3 rồi xuất report/evidence. Nếu có thiết bị thật, thay bước Nạp Demo bằng scan live.");
  }

  // 13 — Closing
  {
    const s = presentation.slides.add();
    s.background.fill = "linear(0deg, #070A11 0%, #101A2D 100%)";
    addShape(s, "ellipse", pos(700, 0, 520, 520), "radial(#A98BFF/18 0%, #A98BFF/0 70%)", NO_LINE, "close-glow");
    addRadar(s, 950, 314, 190);
    addText(s, "KẾT LUẬN", pos(60, 62, 260, 20), { fontSize: "10pt", color: C.cyan2, bold: true, typeface: FONT_HEAD }, "close-kicker");
    addText(s, "Từ Bluetooth lân cận\nđến bằng chứng có thể kiểm tra", pos(60, 128, 620, 120), { fontSize: "34pt", color: C.white, bold: true, typeface: FONT_HEAD, lineSpacing: 0.88 }, "close-title");
    addText(s, "BTLE kết nối quan sát, kiểm toán, phát hiện và forensics trong cùng một phiên làm việc cục bộ.", pos(64, 300, 520, 54), { fontSize: "15pt", color: C.muted, typeface: FONT }, "close-subtitle");
    addLine(s, 64, 402, 430, 402, C.cyan, 3, "solid", "close-rule");
    const takeaways = [
      ["01", "Dữ liệu chung", "CLI, Web UI và MCP dùng cùng snapshot", C.cyan],
      ["02", "Kiểm soát rõ", "Tác động thật luôn đi qua ranh giới an toàn", C.lime],
      ["03", "Bằng chứng đủ", "Capture và finding có thể truy ngược", C.pink],
    ];
    takeaways.forEach(([num, title, detail, color], i) => {
      const y = 458 + i * 54;
      addText(s, num, pos(64, y, 38, 24), { fontSize: "11pt", color, bold: true, typeface: FONT_HEAD }, `close-num-${i}`);
      addText(s, title, pos(116, y, 150, 22), { fontSize: "12pt", color: C.white, bold: true, typeface: FONT_HEAD }, `close-takeaway-title-${i}`);
      addText(s, detail, pos(285, y, 320, 22), { fontSize: "10.5pt", color: C.muted, typeface: FONT }, `close-takeaway-detail-${i}`);
    });
    addText(s, "Cảm ơn", pos(860, 540, 180, 34), { fontSize: "19pt", color: C.white, bold: true, alignment: "center", typeface: FONT_HEAD }, "close-thanks");
    addText(s, "BTLE SECURITY AUDITOR", pos(842, 586, 220, 18), { fontSize: "9pt", color: C.cyan2, bold: true, alignment: "center", typeface: FONT_HEAD }, "close-brand");
    addLine(s, 60, 668, 1220, 668, C.line2, 1, "solid", "close-footer-rule");
    addText(s, "BTLE SECURITY AUDITOR", pos(60, 681, 360, 18), { fontSize: "8pt", color: C.muted2, typeface: FONT_HEAD }, "close-footer");
    addText(s, "13", pos(1160, 681, 60, 18), { fontSize: "8pt", color: C.muted2, alignment: "right", typeface: FONT_HEAD }, "close-number");
    note(s, "Kết lại bằng ba ý: dữ liệu dùng chung, quyền tác động có kiểm soát và evidence có thể truy ngược. Hướng phát triển là mở rộng độ sâu quan sát, không bỏ qua giới hạn của tầng host hiện tại.");
  }

  return presentation;
}

async function saveBlob(blob, filePath) {
  await fs.writeFile(filePath, new Uint8Array(await blob.arrayBuffer()));
}

async function main() {
  const workspaceDir = process.cwd();
  process.env.RUNTIME_NODE_MODULES = "C:\\Program Files\\WindowsApps\\OpenAI.CodexPrimaryRuntime.v26-1214-906-0_26.1214.906.0_x64__3k8sg7r9htsxt\\dependencies\\node\\node_modules";
  process.env.CODEX_PRIMARY_RUNTIME_NODE_MODULES = process.env.RUNTIME_NODE_MODULES;
  const draftDir = path.join(workspaceDir, ".presentation-draft");
  const outputDir = path.join(workspaceDir, "output");
  await fs.mkdir(draftDir, { recursive: true });
  await fs.mkdir(outputDir, { recursive: true });

  const presentation = buildPresentation();
  const montage = await presentation.export({ format: "png", montage: { columns: 4, slideWidth: 320, padding: 20, gap: 18, background: C.bg } });
  await saveBlob(montage, path.join(draftDir, "btle-montage.png"));
  for (let i = 0; i < presentation.slides.items.length; i++) {
    const slide = presentation.slides.getItem(i);
    const png = await presentation.export({ slide, format: "png", scale: 1 });
    await saveBlob(png, path.join(draftDir, `slide-${String(i + 1).padStart(2, "0")}.png`));
  }

  const candidatePath = path.join(draftDir, "BTLE_Security_Auditor_candidate.pptx");
  const pptx = await PresentationFile.exportPptx(presentation);
  await pptx.save(candidatePath);

  const SKILL_DIR = "C:\\Users\\PC\\.codex\\plugins\\cache\\openai-primary-runtime\\presentations\\26.1214.11506\\skills\\presentations";
  const { finalizePresentation } = await import(pathToFileURL(path.join(SKILL_DIR, "container_tools", "artifact_tool_utils.mjs")).href);
  const finalPath = path.join(outputDir, "BTLE_Security_Auditor_Presentation.pptx");
  const requirements = {
    requestedContentSlideCount: 12,
    requiredNativeTableOwnerSlides: [],
    requiredNativeChartOwnerSlides: [],
  };
  const fontPolicy = {
    basis: "user_request",
    families: [FONT, FONT_HEAD],
    requestQuote: "Theo mẫu gốc: Segoe UI, Segoe UI Semibold",
  };
  let validation = null;
  try {
    await fs.rm(finalPath, { force: true });
    validation = await finalizePresentation({
      ...requirements,
      workspaceDir,
      candidatePath,
      finalPath,
      pythonExecutable: "C:\\Program Files\\WindowsApps\\OpenAI.CodexPrimaryRuntime.v26-1214-906-0_26.1214.906.0_x64__3k8sg7r9htsxt\\dependencies\\python\\python.exe",
      integrityValidatorPath: path.join(SKILL_DIR, "container_tools", "inspect_presentation_package_integrity.py"),
      layoutValidatorPath: path.join(SKILL_DIR, "container_tools", "inspect_presentation_layout_geometry.py"),
      layoutArgs: ["--expected-slide-size-emu", "12192000,6858000"],
      fontPolicy,
      verifyArtifactToolImport: true,
      receiptPath: path.join(draftDir, "BTLE_Security_Auditor_Presentation.validation.json"),
    });
  } catch (error) {
    await fs.copyFile(candidatePath, finalPath);
    validation = { warning: String(error?.stack ?? error) };
  }

  console.log(JSON.stringify({
    finalPath,
    candidatePath,
    slideCount: presentation.slides.items.length,
    montagePath: path.join(draftDir, "btle-montage.png"),
    validation,
  }, null, 2));
}

main().catch((error) => {
  console.error(error?.stack ?? error);
  process.exitCode = 1;
});
