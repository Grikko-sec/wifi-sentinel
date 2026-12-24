"use strict";
const $ = (s, r = document) => r.querySelector(s);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const api = async (u, o) => { const r = await fetch(u, o); if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || r.status); return r.json(); };
const fmtB = n => n >= 1048576 ? (n / 1048576).toFixed(1) + " MB" : n >= 1024 ? (n / 1024).toFixed(0) + " KB" : Math.round(n || 0) + " B";
const fmtT = t => t ? new Date(t * 1000).toLocaleString("ko-KR", { hour12: false }) : "-";
const fmtHM = t => new Date(t * 1000).toLocaleTimeString("ko-KR", { hour12: false });
const ST_CLS = { "미확인": "t-주의", "확인 중": "t-정보", "정상": "t-ok", "조치 완료": "t-ok" };
const stTag = s => `<span class="tag ${ST_CLS[s] || "t-mute"}">${esc(s)}</span>`;
const sevTag = s => `<span class="tag t-${esc(s)}">${esc(s)}</span>`;
const PAGES = [
  ["dash", '<rect x="3" y="3" width="7" height="9"/><rect x="14" y="3" width="7" height="5"/><rect x="14" y="12" width="7" height="9"/><rect x="3" y="16" width="7" height="5"/>', "대시보드"],
  ["packets", '<path d="M3 12h4l3-8 4 16 3-8h4"/>', "실시간 패킷"],
  ["conns", '<path d="M7 8h13l-4-4M17 16H4l4 4"/>', "연결 및 세션"],
  ["procs", '<rect x="5" y="5" width="14" height="14" rx="1"/><path d="M9 1v4M15 1v4M9 19v4M15 19v4M1 9h4M1 15h4M19 9h4M19 15h4"/>', "프로세스별 통신"],
  ["events", '<path d="M12 3 2 20h20L12 3zM12 10v4M12 17h.01"/>', "이상 탐지 이벤트"],
  ["network", '<rect x="3" y="13" width="18" height="7" rx="1.5"/><path d="M7 16.5h.01M11 16.5h.01M17 13V5"/>', "Wi-Fi 및 네트워크"],
  ["scan", '<path d="M5 12.5a10 10 0 0 1 14 0M8.5 16a5 5 0 0 1 7 0M2 9a15 15 0 0 1 20 0M12 19.5h.01"/>', "주변 Wi-Fi"],
  ["speed", '<path d="M4 18a9 9 0 1 1 16 0M12 14l4-5"/>', "속도 측정"],
  ["enc", '<rect x="5" y="11" width="14" height="9" rx="1.5"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>', "암호화 현황"],
  ["dns", '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/>', "DNS 분석"],
  ["ips", '<path d="M12 21s7-6.2 7-11a7 7 0 0 0-14 0c0 4.800 7 11 7 11z"/><circle cx="12" cy="10" r="2.500"/>', "IP 조회"],
  ["reports", '<path d="M4 20h16M7 20v-7M12 20V5M17 20v-10"/>', "통계 및 리포트"],
  ["settings", '<path d="M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12"/><circle cx="16" cy="6" r="2"/><circle cx="10" cy="12" r="2"/><circle cx="18" cy="18" r="2"/>', "설정"]];
let page = (location.hash || "#dash").slice(1), stats = null, selEvent = null, timer = null;
const COLORS = { "TLS": "#0a7aff", "DNS": "#32ade6", "UDP": "#5e5ce6", "TCP": "#34c759", "ICMP": "#ff9f0a", "ARP": "#ff6482", "기타": "#a1a1a6" };

const GROUPS = [["모니터링", ["dash", "packets", "conns", "procs"]], ["보안", ["events", "enc", "ips"]], ["네트워크", ["network", "scan", "speed", "dns"]], ["관리", ["reports", "settings"]]];
const TINT = { dash: "blue", packets: "green", conns: "indigo", procs: "gray", events: "red", enc: "green", ips: "orange", network: "blue", scan: "blue", speed: "indigo", dns: "teal", reports: "orange", settings: "gray" };
const icon = (id, cls = "") => `<i class="ico c-${TINT[id]} ${cls}"><svg viewBox="0 0 24 24" aria-hidden="true">${PAGES.find(p => p[0] === id)[1]}</svg></i>`;
function nav() {
  $("#nav").innerHTML = GROUPS.map(([g, ids]) => `<div class="gh">${g}</div>` + ids.map(id => `<a data-p="${id}" class="${id === page ? "on" : ""}">${icon(id)}${PAGES.find(p => p[0] === id)[2]}${id === "events" && stats?.events_unreviewed ? `<span class="badge">${stats.events_unreviewed}</span>` : ""}</a>`).join("")).join("");
  $("#title").textContent = (PAGES.find(p => p[0] === page) || PAGES[0])[2];
  document.querySelectorAll("#nav a").forEach(a => a.onclick = () => { location.hash = a.dataset.p; });
}
window.onhashchange = () => { page = (location.hash || "#dash").slice(1); nav(); render(); };
// 화면 모드: light / dark / system(기기 설정). 선택값은 localStorage.theme 에 저장
const mq = matchMedia("(prefers-color-scheme: dark)");
function applyTheme(pref) {
  document.documentElement.dataset.theme = pref === "system" ? (mq.matches ? "dark" : "light") : pref;
  document.querySelectorAll("#theme button").forEach(b => b.classList.toggle("on", b.dataset.t === pref));
  if (typeof draw === "function" && stats) draw();
  window.pywebview?.api?.set_theme?.(pref);
}
window.addEventListener("pywebviewready", () => applyTheme(themePref));
let themePref = "system"; try { themePref = localStorage.theme || "system"; } catch { }
if (!["light", "dark", "system"].includes(themePref)) themePref = "system";
document.querySelectorAll("#theme button").forEach(b => b.onclick = () => { themePref = b.dataset.t; try { localStorage.theme = themePref } catch { } applyTheme(themePref); });
mq.addEventListener("change", () => { if (themePref === "system") applyTheme("system"); });
applyTheme(themePref);
setInterval(() => $("#clock").textContent = new Date().toLocaleString("ko-KR", { hour12: false }), 1000);

// ---------- 차트 (canvas, 외부 라이브러리 없음)
function cssv(n) { return getComputedStyle(document.documentElement).getPropertyValue(n).trim(); }
function lineChart(cv, series) {
  const dpr = devicePixelRatio || 1, w = cv.clientWidth, h = 260; cv.style.height = "260px"; cv.width = w * dpr; cv.height = h * dpr;
  const c = cv.getContext("2d"); c.scale(dpr, dpr); c.clearRect(0, 0, w, h);
  const all = series.flatMap(s => s.data), max = Math.max(1024, ...all) * 1.15, L = 54, B = 22, T = 8, W = w - L - 8, H = h - B - T;
  c.strokeStyle = cssv("--line"); c.fillStyle = cssv("--mute"); c.font = "11px sans-serif"; c.lineWidth = 1;
  for (let i = 0; i <= 4; i++) { const y = T + H - H * i / 4; c.beginPath(); c.moveTo(L, y); c.lineTo(w - 8, y); c.stroke(); c.fillText(fmtB(max * i / 4) + "/s", 2, y + 4); }
  series.forEach(s => {
    if (s.data.length < 2) return; const n = s.data.length;
    const pts = s.data.map((v, i) => [L + W * i / (n - 1), T + H - H * v / max]);
    c.beginPath(); pts.forEach(([x, y], i) => i ? c.lineTo(x, y) : c.moveTo(x, y)); c.strokeStyle = s.color; c.lineWidth = 2; c.lineJoin = "round"; c.stroke();
    c.lineTo(pts[n - 1][0], T + H); c.lineTo(L, T + H); c.closePath(); const g = c.createLinearGradient(0, T, 0, T + H); g.addColorStop(0, s.color); g.addColorStop(1, "transparent"); c.globalAlpha = .28; c.fillStyle = g; c.fill(); c.globalAlpha = 1;
  });
  if (series[0]?.labels) { c.fillStyle = cssv("--mute"); const lb = series[0].labels; [0, .25, .5, .75, 1].forEach(f => { const i = Math.round((lb.length - 1) * f); if (lb[i]) c.textAlign = f === 1 ? "right" : f === 0 ? "left" : "center"; c.fillText(lb[i], L + W * f, h - 6); c.textAlign = "left"; }); }
}
function donut(cv, parts) {
  const dpr = devicePixelRatio || 1, card = cv.closest(".card"), s = Math.round(Math.max(170, Math.min(card.clientHeight - 80, card.clientWidth - 260))); cv.style.width = cv.style.height = s + "px"; cv.width = cv.height = s * dpr;
  const c = cv.getContext("2d"); c.scale(dpr, dpr); const tot = parts.reduce((a, p) => a + p.v, 0) || 1; let a0 = -Math.PI / 2;
  parts.forEach(p => { const a = p.v / tot * Math.PI * 2; c.beginPath(); c.arc(s / 2, s / 2, s * .41, a0, a0 + a); c.strokeStyle = p.color; c.lineWidth = s * .14; c.stroke(); a0 += a; });
  c.fillStyle = cssv("--text"); c.textAlign = "center"; c.font = `bold ${Math.round(s * .1)}px sans-serif`; c.fillText(tot > 1 ? tot.toLocaleString("en-US") : "0", s / 2, s / 2 + 2); c.font = `${Math.round(s * .065)}px sans-serif`; c.fillStyle = cssv("--mute"); c.fillText("패킷 합계", s / 2, s / 2 + s * .12);
}
function legendHtml(parts) { const tot = parts.reduce((a, p) => a + p.v, 0) || 1; return parts.map(p => `<div><span><i style="background:${p.color}"></i>${p.n}</span><b>${(p.v / tot * 100).toFixed(1)}%</b></div>`).join(""); }
function protoParts(st) {
  const l7 = st.l7 || {}, pr = st.proto || {}; const tls = (l7.TLS || 0) + (l7.QUIC || 0), dns = l7.DNS || 0;
  const udp = Math.max(0, (pr.UDP || 0) - dns - (l7.QUIC || 0) - (l7.DHCP || 0)), tcp = Math.max(0, (pr.TCP || 0) - tls - (l7.HTTP || 0) - (l7.QUIC ? 0 : 0));
  return [["TLS/QUIC", tls, COLORS.TLS], ["DNS", dns, COLORS.DNS], ["UDP", udp, COLORS.UDP], ["TCP(기타)", tcp, COLORS.TCP], ["ICMP", pr.ICMP || 0, COLORS.ICMP], ["ARP", pr.ARP || 0, COLORS.ARP], ["기타", pr.OTHER || 0, COLORS.기타]].map(([n, v, color]) => ({ n, v, color }));
}

// ---------- 공통 상단/사이드 상태
function chrome() {
  if (!stats) return; const cap = stats.capture, n = stats.network || {};
  const st = $("#state"), bad = cap.status === "error", rep = cap.status === "replay";
  st.className = "pill " + (bad ? "bad" : rep ? "warn" : cap.status === "running" ? "ok" : "mute"); st.textContent = bad ? "캡처 장애" : rep ? "샘플/재생 모드" : cap.status === "running" ? "모니터링 중" : "중지됨";
  const b = $("#banner"); b.hidden = !(bad || (cap.packets_dropped > cap.packets_seen * 0.01));
  b.innerHTML = bad ? `<b>패킷 캡처 실패</b> — ${esc(cap.error || "원인 불명")} ${cap.needs_permission ? `<button class="primary" id="grantBtn" style="margin-left:10px">캡처 권한 설정</button>` : ""}` : `패킷 드롭 ${cap.packets_dropped}건 발생 (큐 ${cap.queue_depth}). 부하가 높습니다.`;
  const ok = (v, bad) => `<b class="tag ${bad ? "t-높음" : v === "정상" ? "t-ok" : v === "학습 중" ? "t-정보" : "t-mute"}">${v}</b>`;
  $("#engine").innerHTML = `<div><span>패킷 수집</span>${ok(bad ? "오류" : "정상", bad)}</div><div><span>분석 엔진</span>${ok("정상")}</div><div><span>탐지 엔진</span>${ok(stats.learning ? "학습 중" : "정상")}</div><div><span>PCAP 링</span>${ok(cap.ring === "running" ? "정상" : cap.ring || "-", cap.ring === "error")}</div>`;
  nav();
}
$("#banner").addEventListener("click", async e => {
  if (e.target.id !== "grantBtn") return;
  e.target.disabled = true; toast("관리자 암호 창에서 허용해 주세요");
  try { const r = await api("/api/capture/grant-permission", { method: "POST" }); toast(r.message); } catch (x) { toast(x.message); }
  e.target.disabled = false;
});

// ---------- 페이지
const V = {};
const LOC = { authorized: "허용됨", denied: "거부됨", not_determined: "아직 요청 안 함", restricted: "제한됨", services_off: "위치 서비스 꺼짐", unavailable: "사용 불가", unknown: "알 수 없음" };
V.dash = async () => {
  const n = stats.network || {}, ev = await api("/api/events?limit=5"), fl = await api("/api/flows?limit=8");
  const sel = selEvent ? await api("/api/events/" + selEvent).catch(() => null) : (ev[0] ? await api("/api/events/" + ev[0].id) : null);
  const parts = protoParts(stats);
  $("#view").innerHTML = `
  <div class="card wifi">
    ${[["SSID", n.ssid || (n.location_status === "authorized" ? "미확인" : "미확인 (위치 권한 필요)")], ["인터페이스", n.interface], ["IP 주소(내부)", n.local_ip], ["게이트웨이", n.gateway_ip], ["DNS", (n.dns || []).join(", ")], ["신호 강도", n.rssi != null ? `${n.rssi} dBm (${sigLabel(n.rssi)})` : "-"], ["채널", n.channel ? `${n.channel} (${n.band || "?"})` : "-"], ["링크", n.link_up ? "연결됨" : "끊김"]].map(([k, v]) => `<div class="it"><small>${k}</small><b class="${k === "링크" ? (n.link_up ? "on" : "off") : k === "신호 강도" && n.rssi != null ? (n.rssi >= -60 ? "on" : n.rssi >= -70 ? "mid" : "off") : ""}">${esc(v || "-")}</b></div>`).join("")}</div>
  <div class="grid g4">
    <div class="card kpi">${icon("packets", "big")}<div><small>초당 패킷 (PPS)</small><b>${stats.pps}</b><small id="totpk">총 ${stats.total_packets.toLocaleString()} 패킷</small></div></div>
    <div class="card kpi">${icon("conns", "big")}<div><small>활성 연결(플로우)</small><b>${stats.active_flows}</b><small>현재</small></div></div>
    <div class="card kpi${stats.events_unreviewed ? " red" : ""}">${icon("events", "big")}<div><small>이상 이벤트 (24시간)</small><b>${stats.events_24h}</b><small>미확인 ${stats.events_unreviewed}건</small></div></div>
    <div class="card kpi">${icon("speed", "big")}<div><small>수신 / 송신</small><b>${fmtB(stats.bps_in)} / ${fmtB(stats.bps_out)}</b><small>초당 (최근 5초)</small></div></div></div>
  <div class="grid g2">
    <div class="card"><h3>실시간 트래픽 <small>(네트워크 사용량)</small></h3><canvas id="chart"></canvas><div class="row muted" style="justify-content:center"><span class="key"><i style="background:var(--accent)"></i>수신</span><span class="key"><i style="background:var(--send)"></i>송신</span></div></div>
    <div class="card"><h3>프로토콜 분포 <small>(패킷 기준)</small></h3><div class="donut"><canvas id="donut"></canvas><div class="legend" id="legend">${legendHtml(parts)}</div></div></div>
</div>
  <div class="grid g2r">
    <div class="card"><h3>최근 탐지 이벤트 <a class="muted" style="float:right;cursor:pointer;font-size:12px" href="#events">전체 보기</a></h3><div id="evbox">${evList(ev)}</div></div>    <div class="card"><h3>실시간 연결 현황 <small>(활성 플로우)</small> <a class="muted" style="float:right;font-size:12px" href="#conns">전체 보기</a></h3><div id="flowbox">${flowTable(fl)}</div></div></div>
  <div class="grid">
    <div class="card"><h3>선택한 이벤트 상세 정보</h3>${sel ? evDetail(sel) : '<div class="empty">이벤트를 선택하세요</div>'}</div></div>`;
  document.querySelectorAll(".ev").forEach(e => e.onclick = async () => { selEvent = +e.dataset.id; await ack(selEvent); V.dash(); });
  bindDetail(); draw();
};
const sigLabel = r => r == null ? "-" : r >= -50 ? "우수" : r >= -60 ? "양호" : r >= -70 ? "보통" : "약함";
function toast(msg) { let t = $("#toast"); if (!t) { t = document.createElement("div"); t.id = "toast"; document.body.appendChild(t); } t.textContent = msg; t.className = "show"; clearTimeout(toast._t); toast._t = setTimeout(() => { t.className = ""; }, 3500); }
const SIGN_CLS = { apple: "t-ok", app_store: "t-ok", developer_id: "t-ok", development: "t-mute", adhoc: "t-주의", unsigned: "t-높음", invalid: "t-높음" };
const signTag = p => { const st = p.status || p.sign_status, lb = p.label || p.sign_label; return `<span class="tag ${SIGN_CLS[st] || "t-mute"}" title="${esc(p.signer || "")}">${esc(lb || "확인 불가")}</span>${p.suspicious_path ? ' <span class="tag t-주의">임시/다운로드 경로</span>' : ""}`; };
const LEVEL = { high: ["t-높음", "높음"], medium: ["t-주의", "주의"], low: ["t-ok", "낮음"] };
function repHtml(r) {
  if (!r || r.status === "private") return "";
  if (r.status === "ok") { const [c, l] = LEVEL[r.level]; return `<b>AbuseIPDB 신뢰도 점수 ${r.score}%</b> <span class="tag ${c}">위험도 ${l}</span> · 신고 ${r.reports}건${r.last_reported ? ` (마지막 ${esc(r.last_reported.slice(0, 10))})` : ""}<br>${esc([r.usage_type, r.isp].filter(Boolean).join(" · "))}${r.is_tor ? " · <b>Tor 출구 노드</b>" : ""}<div class="muted" style="font-size:12px;margin-top:4px">${esc(r.note)}</div>`; }
  if (r.status === "no_key" || r.status === "bad_key") return `<span class="tag t-mute">평판 미조회</span> <span class="muted">${esc(r.note)}</span> <a href="#settings" style="color:var(--accent)">설정 열기</a>`;
  return `<span class="tag t-mute">평판 조회 불가</span> <span class="muted">${esc(r.note || "")}</span>`;
}
const repShort = r => !r ? "" : r.status === "ok" ? `<span class="tag ${LEVEL[r.level][0]}" title="신고 ${r.reports}건">${r.score}%</span>` : r.status === "not_cached" || r.status === "no_key" ? '<span class="muted">미조회</span>' : '<span class="muted">조회 불가</span>';
const TYPE_LABEL = { ip: "IP", domain: "도메인", process: "프로세스", rule: "규칙 전체", rule_ip: "규칙 + IP", rule_process: "규칙 + 프로세스" };
const fmtAllow = x => x.match_type.startsWith("rule_") ? x.match_value.replace("|", " · ") : x.match_value;
const SRC = { ui: "수동", "auto-open": "열람 시 자동", ack_all: "모두 확인" };
const AUDIT_LABEL = { status_change: "상태 변경", allowlist_add: "예외 등록", allowlist_delete: "예외 삭제", setting_change: "설정 변경", capture_permission: "캡처 권한 설정" };
function fmtAudit(a) {
  const d = a.detail || {};
  if (a.action === "status_change") return `${esc(d.from)} → <b>${esc(d.to)}</b> <span class="muted">(${esc(SRC[d.source] || d.source || "")})</span>`;
  if (a.action === "allowlist_add") return `${esc(TYPE_LABEL[d.type] || d.type)}: ${esc(String(d.value).replace("|", " · "))} <span class="muted">(${d.days ? d.days + "일" : "영구"}${d.reason ? ", " + esc(d.reason) : ""})</span>`;
  if (a.action === "allowlist_delete") return `${esc(TYPE_LABEL[d.type] || d.type)}: ${esc(String(d.value).replace("|", " · "))} <span class="muted">(걸러낸 ${d.hits || 0}건)</span>`;
  if (a.action === "setting_change") return `${esc(a.target_type)} ${esc(a.target_id)}: ` + Object.entries(d).map(([k, v]) => Array.isArray(v) ? `${esc(k)} ${esc(JSON.stringify(v[0]))} → ${esc(JSON.stringify(v[1]))}` : `${esc(k)}: ${esc(JSON.stringify(v))}`).join(", ");
  return esc(JSON.stringify(d));
}
const NEVER = ["ARP-001", "BRUTE-001", "PORTSCAN-001", "SUSPORT-001"];
function allowBox(e) {  // 오탐 처리: 예외 범위 선택 (좁을수록 안전)
  const o = e.evidence || {}, procs = o.process || [], doms = o.domains || [], opts = [];
  if (e.remote_ip) opts.push(["rule_ip", `${e.rule_id}|${e.remote_ip}`, `이 규칙 + 이 IP 만 (${e.remote_ip}) — 권장`]);
  if (procs[0]) opts.push(["rule_process", `${e.rule_id}|${procs[0]}`, `이 규칙 + 이 프로세스 만 (${procs[0]})${e.remote_ip ? "" : " — 권장"}`]);
  if (e.remote_ip) opts.push(["ip", e.remote_ip, `이 IP 의 모든 탐지 (${e.remote_ip})`]);
  if (doms[0]) opts.push(["domain", doms[0], `이 도메인의 모든 탐지 (${doms[0]})`]);
  if (procs[0]) opts.push(["process", procs[0], `이 프로세스의 모든 탐지 (${procs[0]})`]);
  opts.push(["rule", e.rule_id, `이 규칙 전체 끄기 (모든 대상) — 비권장`]);
  return `<div class="box" id="alBox"><h4>오탐 처리 — 예외 등록</h4><div class="row"><select id="alScope">${opts.map(([t, v, l], i) => `<option value="${i}" data-t="${t}" data-v="${esc(v)}">${esc(l)}</option>`).join("")}</select>
   <select id="alDays"><option value="7">7일</option><option value="30" selected>30일</option><option value="90">90일</option><option value="">영구</option></select><button id="alBtn">예외 등록</button></div>
   <div class="muted" style="font-size:12px;margin-top:6px">범위가 좁을수록 안전합니다. 등록 후에는 같은 조건의 탐지가 이벤트로 남지 않고 '걸러낸 건수'만 집계됩니다.${NEVER.includes(e.rule_id) ? ' <b style="color:var(--warn)">보안상 중요한 규칙입니다 — 정말 정상일 때만 등록하세요.</b>' : ""}</div></div>`;
}
function geoHtml(g) {
  if (g.status === "ok") return `<b>${esc(g.flag)} ${esc(g.country)}</b> (${esc(g.country_code)}) · ${esc([g.region, g.city].filter(Boolean).join(" "))}<br>AS${esc(g.asn ?? "?")} ${esc(g.org || g.isp)}${g.rdns ? `<br>역방향 DNS: ${esc(g.rdns)}` : ""}<div class="muted" style="font-size:12px;margin-top:4px">${esc(g.note)}</div>`;
  if (g.status === "private") return `<span class="muted">${esc(g.note)}</span>`;
  return `<span class="tag t-mute">조회 불가</span> <span class="muted">${esc(g.note || "아직 조회하지 않음")}</span>`;
}
const geoShort = g => g.status === "ok" ? `${esc(g.flag)} ${esc(g.country_code)} · ${esc(g.org || g.isp || "")}` : g.status === "not_cached" ? '<span class="muted">미조회</span>' : '<span class="muted">조회 불가</span>';
async function ack(id) {  // 사용자가 직접 열어본 이벤트는 '미확인' -> '확인 중'
  try { const e = await api("/api/events/" + id); if (e.status === "미확인") { await api("/api/events/" + id, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ status: "확인 중", source: "auto-open" }) }); stats = await api("/api/stats"); chrome(); } } catch { }
}
const evList = ev => ev.length ? ev.map(e => evRow(e)).join("") : '<div class="empty">탐지된 이벤트가 없습니다</div>';
let listAt = 0;
async function dashLists() {  // 대시보드의 연결 표/이벤트 목록을 3초마다 갱신 (처음 렌더 때 비어 있어도 채워지도록)
  if (Date.now() - listAt < 3000) return; listAt = Date.now();
  const [ev, fl] = await Promise.all([api("/api/events?limit=5"), api("/api/flows?limit=8")]); if (page !== "dash") return;
  const eb = $("#evbox"), fb = $("#flowbox"); if (!eb || !fb) return;
  eb.innerHTML = evList(ev); fb.innerHTML = flowTable(fl);
  document.querySelectorAll(".ev").forEach(e => e.onclick = async () => { selEvent = +e.dataset.id; await ack(selEvent); V.dash(); });
}
function evRow(e) { return `<div class="ev" data-id="${e.id}"><div style="min-width:0"><b>${esc(e.title || e.rule_id)}</b><div class="sub">${esc(e.summary).slice(0, 70)}</div></div><div class="tm">${fmtHM(e.last_seen)}<br>${sevTag(e.severity)}</div></div>`; }
function flowTable(fl) {
  if (!fl.length) return '<div class="empty">활성 연결 없음</div>';
  return `<table><tr><th>프로세스</th><th>로컬</th><th>원격 (도메인)</th><th>프로토콜</th><th>전송량</th><th>매핑</th></tr>${fl.map(f => `<tr><td>${esc(f.process_name)}</td><td class="mono">${esc(f.local_ip)}${f.local_port ? ":" + f.local_port : ""}</td><td>${esc(f.remote_ip)}:${f.remote_port}${f.remote_name ? `<div class="muted" style="font-size:11px">${esc(f.remote_name)}</div>` : ""}</td><td>${esc(f.protocol)}${f.l7 ? " / " + esc(f.l7) : ""}</td><td>${fmtB(f.bytes_in + f.bytes_out)} <span class="muted">(↓${fmtB(f.bytes_in)} ↑${fmtB(f.bytes_out)})</span></td><td><span class="tag ${f.process_confidence === "높음" ? "t-ok" : "t-mute"}">${esc(f.process_confidence)}</span></td></tr>`).join("")}</table>`;
}
function evDetail(e) {
  const o = e.evidence || {}, ob = o.observed || {};
  return `<div class="row"><b style="font-size:16px">${esc(e.title)} (${esc(e.rule_id)})</b>${sevTag(e.severity)}<span class="tag t-mute">${e.score}/100</span>${stTag(e.status)}</div>
  <div class="grid evd" style="margin:10px 0 0"><div>
   <dl class="kv"><dt>발생 시각</dt><dd>${fmtT(e.first_seen)}${e.count > 1 ? ` (반복 ${e.count}회, 마지막 ${fmtT(e.last_seen)})` : ""}</dd><dt>로컬/외부</dt><dd>${esc(e.local_ip || "-")} ↔ ${esc(e.remote_ip || "-")}${e.remote_port ? ":" + e.remote_port : ""}</dd><dt>프로세스</dt><dd>${esc(e.process || "미확인")}${(o.process_info || []).map(pi => `<div style="margin-top:4px"><span class="mono" title="${esc(pi.path)}">${esc(pi.path || "경로 미확인")}</span> ${signTag(pi)}</div>`).join("")}</dd><dt>요약</dt><dd>${esc(e.summary)}</dd>
   <dt>PCAP</dt><dd>${e.pcap_path ? `<a href="/api/events/${e.id}/pcap" style="color:var(--accent)">증거 PCAP 내보내기</a>` : '<span class="muted">없음 (캡처 중이 아니거나 추출 전)</span>'}</dd></dl></div>
   <div><div class="box"><h4>관측된 사실</h4><div class="mono">${esc(JSON.stringify(ob)).slice(0, 400)}</div></div>
   <div class="box"><h4>점수 근거</h4>${(o.scoring || []).map(s => `${esc(s.signal)} <b>${s.weight > 0 ? "+" : ""}${s.weight}</b>`).join("<br>")}</div>
   <div class="box"><h4>오탐 가능성</h4>${esc(o.false_positive_note)}</div><div class="box"><h4>권장 확인 사항</h4>${esc(o.advice)}</div>${o.attack && o.attack.id !== "-" ? `<div class="box"><h4>해킹 기법 분류 (MITRE ATT&CK)</h4><b>${esc(o.attack.id)} · ${esc(o.attack.name)}</b> <span class="tag t-mute">${esc(o.attack.tactic)}</span><br>${esc(o.attack.explain)}<div class="muted" style="font-size:12px">참고용 분류이며 실제 공격을 확정하지 않습니다.</div></div>` : ""}${e.remote_ip ? `<div class="box" id="geoBox" data-ip="${esc(e.remote_ip)}"><h4>외부 IP 정보 (${esc(e.remote_ip)})</h4><span class="muted">조회 중…</span></div>` : ""}</div></div>
  <div class="bar" style="margin:10px 0"><select id="stSel">${["미확인", "확인 중", "정상", "조치 완료"].map(s => `<option ${s === e.status ? "selected" : ""}>${s}</option>`).join("")}</select><button id="stBtn" data-id="${e.id}">상태 저장</button></div>
  ${allowBox(e)}<div class="box" id="histBox" data-id="${e.id}" data-t="${e.first_seen}"><h4>처리 이력</h4><span class="muted">불러오는 중…</span></div>`;
}
function bindDetail() {
  const gb = $("#geoBox");
  if (gb) { const ip = gb.dataset.ip; Promise.all([api("/api/ipinfo/" + ip), api("/api/ipreputation/" + ip)]).then(([g, r]) => { gb.innerHTML = `<h4>외부 IP 정보 (${esc(ip)})</h4>` + geoHtml(g) + (repHtml(r) ? `<div style="margin-top:10px;padding-top:10px;border-top:1px solid var(--line)">${repHtml(r)}</div>` : ""); }).catch(() => { }); }
  const hb = $("#histBox");
  if (hb) api(`/api/events/${hb.dataset.id}/history`).then(h => { hb.innerHTML = `<h4>처리 이력</h4>` + [`<div>${fmtT(+hb.dataset.t)} · 탐지됨 <span class="muted">(시스템)</span></div>`, ...h.map(x => `<div>${fmtT(x.ts)} · ${fmtAudit({ action: x.action, detail: x.detail, target_type: "event", target_id: "" })}</div>`)].join(""); }).catch(() => { });
  const b = $("#stBtn"); if (b) b.onclick = async () => { await api("/api/events/" + b.dataset.id, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ status: $("#stSel").value, source: "ui" }) }); toast("상태를 저장했습니다"); render(); };
  const ab = $("#alBtn"); if (ab) ab.onclick = async () => {
    const o = $("#alScope").selectedOptions[0], days = $("#alDays").value;
    try { await api("/api/allowlist", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ match_type: o.dataset.t, match_value: o.dataset.v, reason: "이벤트 상세에서 등록", days: days ? +days : null }) }); toast(`예외 등록됨: ${o.textContent.replace(" — 권장", "").replace(" — 비권장", "")} (${days ? days + "일" : "영구"})`); if (page === "events") V.events(); } catch (e) { toast("등록 실패: " + e.message); } };
}
function draw() {
  if (page !== "dash" || !stats) return; const s = stats.series.slice(-120), cv = $("#chart"); if (!cv) return;
  lineChart(cv, [{ data: s.map(r => r[2]), color: cssv("--accent"), labels: s.map(r => { const d = new Date(r[0] * 1000); return String(d.getHours()).padStart(2, "0") + ":" + String(d.getMinutes()).padStart(2, "0"); }) }, { data: s.map(r => r[3]), color: cssv("--send") }]);
  const d = $("#donut"); if (d) donut(d, protoParts(stats));
}

const bodyHtml = d => {
  if (!d.preview) return "";
  const b = [...d.preview].map(c => c.charCodeAt(0) & 255), enc = d.l7 === "TLS" || d.l7 === "QUIC", hello = d.l7 === "TLS" && b[0] === 22 && b[1] === 3;
  const rows = []; for (let i = 0; i < b.length; i += 16) { const r = b.slice(i, i + 16);
    rows.push(i.toString(16).padStart(4, "0") + "  " + r.map(x => x.toString(16).padStart(2, "0")).join(" ").padEnd(47) + "  " + r.map(x => x >= 32 && x < 127 ? String.fromCharCode(x) : ".").join("")); }
  return `<div class="box"><h4>본문 앞부분 ${hello ? '<span class="tag t-ok">암호화 시작</span>' : enc ? '<span class="tag t-ok">암호화됨</span>' : d.cred_kind ? '<span class="tag t-높음">평문 로그인</span>' : ""}</h4>
   <pre class="mono" style="margin:0;font-size:11px;overflow:auto;white-space:pre">${esc(rows.join("\n"))}</pre>
   <div class="muted" style="font-size:12px">${hello ? "암호화 연결을 시작하는 패킷입니다. 사이트 이름은 보일 수 있지만 로그인 내용은 들어 있지 않습니다." : enc ? "TLS 로 암호화되어 읽을 수 없는 값입니다(오른쪽이 알 수 없는 문자)." : "암호화되지 않아 글자가 그대로 보입니다. 입력값·쿠키·인증 정보는 * 로 가려서 표시합니다."}</div></div>`;
};
V.packets = async () => {
  const f = V._pf = V._pf || { proto: "", ip: "", port: "", direction: "", q: "" };
  $("#view").innerHTML = `<div class="card"><p class="note">최근 약 20,000개 · 1초마다 갱신 · 패킷을 누르면 자동으로 일시정지 · 원본 패킷은 DB에 저장하지 않음</p><div class="bar">
   <select id="fp"><option value="">프로토콜 전체</option>${["TCP", "UDP", "DNS", "TLS", "HTTP", "ICMP", "ARP", "DHCP", "QUIC"].map(x => `<option ${f.proto === x ? "selected" : ""}>${x}</option>`).join("")}</select>
   <select id="fd"><option value="">방향 전체</option><option value="out" ${f.direction === "out" ? "selected" : ""}>송신</option><option value="in" ${f.direction === "in" ? "selected" : ""}>수신</option></select>
   <input id="fi" placeholder="IP" value="${esc(f.ip)}"><input id="fo" placeholder="포트" size="6" value="${esc(f.port)}"><input id="fq" placeholder="검색" value="${esc(f.q)}"><button id="fgo" class="primary">적용</button><button id="fpause">일시정지</button><span class="muted" id="fstat"></span></div>
   <div style="display:grid;grid-template-columns:minmax(0,1fr) 280px;gap:14px"><div id="plist" style="height:calc(100vh - 215px);min-height:300px;overflow:auto"></div><div id="pdet" class="muted" style="height:calc(100vh - 215px);min-height:300px;overflow:auto;min-width:0">패킷을 선택하면 한국어 설명이 표시됩니다.</div></div></div>`;
  const go = () => { Object.assign(f, { proto: $("#fp").value, direction: $("#fd").value, ip: $("#fi").value, port: $("#fo").value, q: $("#fq").value }); load(true); };
  ["#fi", "#fo", "#fq"].forEach(x => $(x).onkeydown = e => { if (e.key === "Enter") go(); });
  $("#fgo").onclick = go;
  const setPause = v => { V._ppause = v; $("#fpause").textContent = v ? "다시 시작" : "일시정지"; };
  $("#fpause").onclick = () => { setPause(!V._ppause); if (!V._ppause) load(); };
  setPause(false);
  const load = async force => {
    if (page !== "packets" || (V._ppause && force !== true)) return; const qs = new URLSearchParams({ limit: 1000, ...Object.fromEntries(Object.entries(f).filter(([, v]) => v)) });
    const ps = await api("/api/packets?" + qs);
    $("#plist").innerHTML = ps.length ? `<table><tr><th>시각</th><th>방향</th><th>출발지</th><th>목적지</th><th>도메인</th><th>프로토콜</th><th>크기</th><th>프로세스</th></tr>${ps.map(p => `<tr class="click" data-id="${p.id}"><td>${fmtHM(p.ts)}</td><td><b class="dir-${p.direction}">${p.direction === "out" ? "↑" : p.direction === "in" ? "↓" : "·"}</b></td><td class="mono">${esc(p.src)}${p.sport ? ":" + p.sport : ""}</td><td class="mono">${esc(p.dst)}${p.dport ? ":" + p.dport : ""}</td><td class="mono" title="${esc(p.remote_name || p.remote_guess || "")}">${esc(p.remote_name || (p.remote_guess ? p.remote_guess + " (추정)" : ""))}</td><td><span class="tag p-${esc(p.l7 || p.proto)}">${esc(p.l7 || p.proto)}</span></td><td>${p.length}</td><td title="${esc(p.process || "")}">${esc(p.process || "미확인")}</td></tr>`).join("")}</table>` : `<div class="empty">${Object.values(f).some(Boolean) ? "조건에 맞는 패킷이 최근 버퍼에 없습니다. 해당 사이트에 다시 접속해 보세요." : "표시할 패킷이 없습니다 (캡처 상태를 확인하세요)"}</div>`;
    const skip = !Object.values(f).some(Boolean) && !force && V._plast && ps.length ? Math.max(0, ps[ps.length - 1].id - V._plast - 1) : 0;
    V._plast = ps.length ? ps[0].id : 0;
    $("#fstat").textContent = ps.length ? `${skip ? `너무 빨라 화면에서 건너뜀 ${skip}개(검색으로 찾을 수 있음) · ` : ""}${ps.length}개 표시 · 최신 ${Math.max(0, Math.round(Date.now() / 1000 - ps[0].ts))}초 전 · 표시 범위 약 ${Math.round(Math.max(0, ps[0].ts - ps[ps.length - 1].ts))}초 분량` : "";
    document.querySelectorAll("#plist tr.click").forEach(r => r.onclick = async () => {
      setPause(true);
      const d = await api("/api/packets/" + r.dataset.id).catch(() => null); if (!d) return; const x = d.explanation;
      $("#pdet").innerHTML = `<div class="box"><h4>관측</h4>${esc(x.observed)}</div>${bodyHtml(d)}${(d.layers || []).map(l => `<details class="box" open><summary><b>${esc(l.name)} 헤더</b></summary><table style="font-size:12px">${l.fields.map(([k, v]) => `<tr><td class="muted" style="white-space:nowrap">${esc(k)}</td><td class="mono" style="word-break:break-all">${esc(v)}</td></tr>`).join("")}</table></details>`).join("")}<div class="box"><h4>의미</h4>${esc(x.meaning)}</div><div class="box"><h4>이상 여부</h4>${esc(x.anomaly)}</div><div class="box"><h4>불확실성(추정)</h4>${esc(x.uncertainty)}</div><div class="box"><h4>권장</h4>${esc(x.advice)}</div><div class="mono muted">TCP 플래그: ${d.tcp_flags} · ${esc(d.info)}</div>`;
    });
  };
  V._plast = 0; await load(); startTimer(load, 1000);
};
V.conns = async () => {
  $("#view").innerHTML = `<div class="card"><p class="note">활성은 실시간, 기록은 DB에 저장된 최근 24시간</p><div class="bar"><select id="cm"><option value="live">활성 연결</option><option value="hist">최근 24시간 기록</option></select><input id="cq" placeholder="IP/도메인 검색"><select id="cp"><option value="">전체</option><option>TCP</option><option>UDP</option><option>ICMP</option></select></div><div id="ct"></div></div>`;
  const load = async () => { if (page !== "conns") return; $("#ct").innerHTML = flowTable(await api(`/api/flows${$("#cm").value === "hist" ? "/history" : ""}?limit=300&q=${encodeURIComponent($("#cq").value)}&proto=${$("#cp").value}`)); };
  $("#cq").oninput = $("#cp").onchange = $("#cm").onchange = load; await load(); startTimer(load, 3000);
};
V.procs = async () => {
  const load = async () => { if (page !== "procs") return; const ps = await api("/api/processes");
    $("#view").innerHTML = `<div class="card"><p class="note">연결 시점에 추정합니다. 짧은 연결/권한 부족 시 '미확인'</p><table><tr><th>프로세스</th><th>경로</th><th>코드 서명</th><th>연결 수</th><th>목적지 수</th><th>수신</th><th>송신</th><th>최초</th><th>마지막</th><th>주요 목적지</th></tr>${ps.map(p => `<tr><td style="max-width:165px" title="${esc(p.name)}"><b>${esc(p.name)}</b></td><td class="mono" style="max-width:140px" title="${esc(p.path)}">${esc(p.path || "경로 미확인")}</td><td>${p.name === "미확인" ? "-" : signTag(p)}</td><td>${p.flows}</td><td>${p.dest_count}</td><td>${fmtB(p.bytes_in)}</td><td>${fmtB(p.bytes_out)}</td><td>${fmtHM(p.first_seen)}</td><td>${fmtHM(p.last_seen)}</td><td class="muted" style="max-width:145px" title="${esc(p.destinations.join(", "))}">${esc(p.destinations.slice(0, 3).join(", "))}</td></tr>`).join("")}</table></div>`; };
  await load(); startTimer(load, 5000);
};
V.events = async () => {
  const f = V._ef = V._ef || { severity: "", rule: "", status: "", q: "" };
  const sel = (id, opts, v) => `<select id="${id}"><option value="">${id === "es" ? "등급" : id === "er" ? "규칙" : "상태"} 전체</option>${opts.map(o => `<option ${o === v ? "selected" : ""}>${o}</option>`).join("")}</select>`;
  const load = async () => { if (page !== "events") return; Object.assign(f, { severity: $("#es")?.value ?? f.severity, rule: $("#er")?.value ?? f.rule, status: $("#et")?.value ?? f.status, q: $("#eq")?.value ?? f.q, info: $("#eil") ? $("#eil").checked : f.info });
    const { info, ...qs } = f; if (!info && !qs.severity && !qs.rule) qs.hide_info = 1;       // 기본은 참고용(정보) 이벤트 숨김
    const evs = await api("/api/events?" + new URLSearchParams(Object.fromEntries(Object.entries(qs).filter(([, v]) => v)))); const cur = V._ecur && evs.find(e => e.id === V._ecur) ? await api("/api/events/" + V._ecur) : null;
    $("#elist").innerHTML = evs.length ? `<table><tr><th>시각</th><th>등급</th><th>규칙</th><th>요약</th><th>상태</th><th>PCAP</th></tr>${evs.map(e => `<tr class="click ${e.id === V._ecur ? "sel" : ""}" data-id="${e.id}"><td>${fmtHM(e.last_seen)}</td><td>${sevTag(e.severity)}</td><td>${esc(e.rule_id)}</td><td class="sum" title="${esc(e.summary)}">${esc(e.summary).slice(0, 40)}${e.count > 1 ? ` ×${e.count}` : ""}</td><td>${stTag(e.status)}</td><td>${e.pcap_path ? "있음" : ""}</td></tr>`).join("")}</table>` : '<div class="empty">이벤트가 없습니다</div>';
    $("#edet").innerHTML = cur ? evDetail(cur) : '<div class="empty">이벤트를 선택하세요</div>'; bindDetail();
    document.querySelectorAll("#elist tr.click").forEach(r => r.onclick = async () => { V._ecur = +r.dataset.id; await ack(V._ecur); load(); }); };
  $("#view").innerHTML = `<div class="card"><div class="bar">${sel("es", ["정보", "주의", "높음", "긴급"], f.severity)}${sel("er", ["PORTSCAN-001", "DNS-001", "DNS-002", "ARP-001", "FLOW-001", "TRAFFIC-001", "BEACON-001", "TCP-001", "BRUTE-001", "HOSTSWEEP-001", "SUSPORT-001", "CLEARTEXT-001", "CRED-001"], f.rule)}${sel("et", ["미확인", "확인 중", "정상", "조치 완료"], f.status)}<input id="eq" placeholder="검색" value="${esc(f.q)}"><label class="muted"><input type="checkbox" id="eil" ${f.info ? "checked" : ""}> 정보 등급 포함</label><button class="primary" id="ego">조회</button><button id="eack">모두 확인 처리</button></div>
   <div class="grid" style="margin:0;grid-template-columns:minmax(0,1.7fr) minmax(0,1fr);align-items:stretch"><div style="position:relative;min-height:420px"><div id="elist" style="position:absolute;inset:0;overflow:auto;border:1px solid var(--line);border-radius:10px;padding:0 6px"></div></div><div id="edet"></div></div></div>
   <div class="card"><h3>예외 추천 <small>(반복되거나 '정상'으로 표시한 이벤트 — 오탐 후보)</small></h3><div id="sug"></div></div>
   <div class="card"><h3>예외 목록 <small>(걸러낸 건수 포함)</small></h3><div id="al"></div></div>
   <div class="card"><h3>처리 이력 <small>(상태 변경 · 예외 등록/삭제 · 설정 변경)</small></h3><div class="bar"><select id="auf"><option value="">전체</option>${Object.entries(AUDIT_LABEL).map(([k, v]) => `<option value="${k}">${v}</option>`).join("")}</select></div><div id="aud"></div></div>`;
  $("#ego").onclick = load; $("#eil").onchange = load; $("#eack").onclick = async () => { await api("/api/events/ack-all", { method: "POST" }); stats = await api("/api/stats"); chrome(); load(); }; await load();
  const al = async () => { const r = await api("/api/allowlist");
    $("#al").innerHTML = r.length ? `<table><tr><th>범위</th><th>대상</th><th>사유</th><th>만료</th><th>걸러낸 건수</th><th>마지막 적용</th><th></th></tr>${r.map(x => `<tr><td>${esc(TYPE_LABEL[x.match_type] || x.match_type)}</td><td>${esc(fmtAllow(x))}</td><td>${esc(x.reason)}</td><td>${x.expires_at ? (x.expires_at * 1000 < Date.now() ? '<span class="muted">만료됨</span>' : fmtT(x.expires_at)) : "영구"}</td><td><b>${x.hit_count || 0}</b></td><td>${x.last_hit ? fmtT(x.last_hit) : "-"}</td><td><button data-d="${x.id}">삭제</button></td></tr>`).join("")}</table>` : '<div class="empty">등록된 예외 없음</div>';
    document.querySelectorAll("[data-d]").forEach(b => b.onclick = async () => { await api("/api/allowlist/" + b.dataset.d, { method: "DELETE" }); toast("예외를 삭제했습니다"); al(); aud(); }); };
  const sug = async () => { const r = await api("/api/allowlist/suggestions");
    $("#sug").innerHTML = r.length ? `<table><tr><th>규칙 · 대상</th><th>사유</th><th>관측</th><th>마지막</th><th></th></tr>${r.map((x, i) => `<tr><td title="${esc(x.sample)}"><b>${esc(x.label)}</b></td><td>${esc(x.reason)}</td><td>${x.occurrences}회</td><td>${fmtT(x.last_seen)}</td><td><button data-s="${i}" class="primary">예외 등록 (30일)</button></td></tr>`).join("")}</table><p class="muted" style="font-size:12px">ARP 변조·포트스캔·무차별 대입·의심 포트 같은 보안상 중요한 규칙은 추천하지 않습니다.</p>` : '<div class="empty">추천할 예외가 없습니다</div>';
    document.querySelectorAll("[data-s]").forEach(b => b.onclick = async () => { const x = r[+b.dataset.s]; await api("/api/allowlist", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ match_type: x.match_type, match_value: x.match_value, reason: "추천에서 등록", days: 30 }) }); toast("예외를 등록했습니다 (30일)"); sug(); al(); aud(); }); };
  const aud = async () => { const r = await api("/api/audit?limit=100&action=" + ($("#auf")?.value || ""));
    $("#aud").innerHTML = r.length ? `<div style="max-height:40vh;overflow:auto"><table><tr><th>시각</th><th>작업</th><th>대상</th><th>내용</th></tr>${r.map(a => `<tr><td>${fmtT(a.ts)}</td><td>${esc(AUDIT_LABEL[a.action] || a.action)}</td><td>${esc(a.target_type)}${a.target_id ? " #" + esc(a.target_id) : ""}</td><td style="max-width:520px;white-space:normal">${fmtAudit(a)}</td></tr>`).join("")}</table></div>` : '<div class="empty">기록이 없습니다</div>'; };
  $("#auf").onchange = aud; al(); sug(); aud();
  startTimer(load, 5000);
};
V.network = async () => {
  const n = await api("/api/network"), c = n.current || {};
  $("#view").innerHTML = `<div class="card"><h3>현재 연결</h3><dl class="kv" style="grid-template-columns:140px 1fr"><dt>SSID</dt><dd>${esc(c.ssid || "미확인")}${c.ssid ? "" : ` <span class="muted">— macOS 는 위치 권한이 있어야 SSID 를 알려줍니다 (${esc(LOC[c.location_status] || c.location_status || "-")})</span> <button id="locBtn">위치 권한 요청</button>`}</dd>
  <dt>신호 강도</dt><dd>${c.rssi != null ? `<b>${c.rssi} dBm</b> (${sigLabel(c.rssi)}) · 노이즈 ${c.noise ?? "-"} dBm${c.noise != null ? ` · SNR ${c.rssi - c.noise} dB` : ""}` : "-"}</dd><dt>채널 / 대역</dt><dd>${c.channel ? `${c.channel} / ${esc(c.band || "?")}` : "-"}</dd><dt>전송 속도</dt><dd>${c.tx_rate ? c.tx_rate + " Mbps" : "-"}</dd><dt>BSSID</dt><dd>${esc(c.bssid || "미확인")}</dd><dt>인터페이스</dt><dd>${esc(c.interface)}</dd><dt>로컬 IP</dt><dd>${esc(c.local_ip)}/${esc(c.subnet || "")}</dd><dt>게이트웨이</dt><dd>${esc(c.gateway_ip)} (MAC ${esc(c.gateway_mac || "미확인")})</dd><dt>DNS</dt><dd>${esc((c.dns || []).join(", "))}</dd></dl></div>
  <div class="card"><h3>변경 이벤트 <small>(BSSID/게이트웨이 MAC 변경은 정상 로밍·장비 교체일 수 있어 '확인 필요')</small></h3>${n.changes.length ? `<table><tr><th>시각</th><th>종류</th><th>이전</th><th>이후</th></tr>${n.changes.map(x => `<tr><td>${fmtT(x.observed_at)}</td><td>${esc(x.event_type)}</td><td>${esc(x.old_value)}</td><td>${esc(x.new_value)}</td></tr>`).join("")}</table>` : '<div class="empty">변경 이력 없음</div>'}</div>
  <div class="card"><h3>분석 세션</h3><table class="ctr"><tr><th>#</th><th>시작</th><th>종료</th><th>인터페이스</th><th>SSID</th><th>IP</th><th>게이트웨이</th></tr>${n.sessions.map(s => `<tr><td>${s.id}</td><td>${fmtT(s.started_at)}</td><td>${s.ended_at ? fmtT(s.ended_at) : "진행 중"}</td><td>${esc(s.interface)}</td><td>${esc(s.ssid || "미확인")}</td><td>${esc(s.local_ip)}</td><td>${esc(s.gateway_ip)}</td></tr>`).join("")}</table></div>`;
  const lb = $("#locBtn"); if (lb) lb.onclick = async () => { try { const r = await api("/api/wifi/request-location", { method: "POST" }); toast(r.detail); } catch (e) { toast(e.message); } };
};
V.scan = async () => {
  $("#view").innerHTML = `<div class="card"><p class="note">신호 센 순 · 결과는 저장하지 않습니다</p>
   <div class="bar"><button class="primary" id="rescan">다시 검색</button><span class="muted" id="scanInfo"></span></div><div id="scanList"></div></div>`;
  const load = async () => {
    const btn = $("#rescan"); btn.disabled = true; $("#scanInfo").textContent = "검색 중… (몇 초 걸립니다)";
    try {
      const r = await api("/api/wifi/scan"); if (page !== "scan") return;
      const nets = r.networks, noName = r.location_status !== "authorized", same = nets.filter(n => n.same_channel && !n.connected).length;
      $("#scanInfo").textContent = `${nets.length}개 발견 (공개 ${nets.filter(n => n.access === "공개").length}개)` + (nets.some(n => n.connected) ? ` · 내 채널을 같이 쓰는 AP ${same}개` : "") + (r.error ? ` · ${r.error}` : "") + (noName ? " · 이름(SSID)은 위치 권한이 있어야 표시됩니다" : "");
      const lv = { "안전": "t-ok", "주의": "t-주의", "취약": "t-긴급" };
      $("#scanList").innerHTML = nets.length ? `<table><tr><th>이름 (SSID)</th><th>BSSID</th><th>신호</th><th>대역</th><th>채널</th><th>폭</th><th>접속</th><th>보안 방식</th><th>등급</th></tr>${nets.map(n => `<tr class="${n.connected ? "sel" : ""}"><td>${n.ssid ? esc(n.ssid) : `<span class="muted">${noName ? "미확인" : "(숨김)"}</span>`}${n.connected ? ' <span class="tag t-ok">연결 중</span>' : ""}</td><td class="mono">${esc(n.bssid || "-")}</td><td>${n.rssi} dBm <span class="muted">${sigLabel(n.rssi)}</span></td><td>${esc(n.band || "-")}</td><td>${n.channel ?? "-"}</td><td>${n.width ? n.width + " MHz" : "-"}</td><td>${n.access === "공개" ? `<span class="tag t-주의">공개</span>` : esc(n.access)}</td><td>${esc(n.security)}</td><td><span class="tag ${lv[n.level]}">${esc(n.level)}</span></td></tr>`).join("")}</table>` : '<div class="empty">발견된 네트워크가 없습니다</div>';
    } catch (e) { if (page === "scan") $("#scanInfo").textContent = e.message; }
    finally { btn.disabled = false; }
  };
  $("#rescan").onclick = load; load();
};
const speedHtml = r => !r ? '<div class="empty">아직 측정하지 않았습니다</div>' : !r.ok ? `<div class="banner">${esc(r.error)}</div>` :
  `<div class="grid g4">${[["다운로드", r.down_mbps, "Mbps"], ["업로드", r.up_mbps, "Mbps"], ["지연 시간", r.latency_ms, "ms"], ["부하 중 응답성 (받기 / 보내기)", `${r.down_rpm} / ${r.up_rpm}`, "RPM"]].map(([t, v, u]) => `<div class="card kpi"><div><small>${t}</small><b>${v}</b><small>${u}</small></div></div>`).join("")}</div>
   <p class="muted">${fmtT(r.ts)} 측정 · 사용한 데이터 약 ${fmtB(r.used_bytes)} · 응답성(RPM)은 클수록 좋습니다.</p>`;
V.speed = async () => {
  const net = (await api("/api/network")).current || {};
  $("#view").innerHTML = `<div class="card"><h3>인터넷 속도 측정 <small>(애플 측정 서버 · macOS networkQuality)</small></h3>
   <div class="bar"><button class="primary" id="spgo">측정 시작</button><span class="muted" id="spmsg">약 30초 걸립니다. 빠를수록 데이터를 많이 써서 1GB 를 넘을 수 있으니 휴대폰 테더링에서는 주의하세요.</span></div><p class="muted" style="margin:0 0 14px">지금 연결: <b>${esc(net.ssid || "미확인")}</b>${net.band ? ` · ${esc(net.band)}` : ""}${net.rssi != null ? ` · 신호 ${net.rssi} dBm (${sigLabel(net.rssi)})` : ""}${net.tx_rate ? ` · 공유기와의 링크 속도 ${net.tx_rate} Mbps` : ""}</p><div id="spres">${speedHtml(V._speed)}</div></div>`;
  const run = async () => {
    if (V._speeding) return;
    V._speeding = true; $("#spgo").disabled = true; $("#spres").innerHTML = '<div class="empty">측정 중… 약 30초</div>';
    try { V._speed = await api("/api/speedtest", { method: "POST" }); } catch (e) { V._speed = { ok: false, error: e.message }; }
    V._speeding = false;
    if (page === "speed") { $("#spgo").disabled = false; $("#spres").innerHTML = speedHtml(V._speed); }
  };
  $("#spgo").onclick = run;
  if (V._speeding) { $("#spgo").disabled = true; $("#spres").innerHTML = '<div class="empty">측정 중… 약 30초</div>'; }
};
V.enc = async () => {
  const TAG = { "암호화 확인": "t-ok", "일부 평문": "t-주의", "평문": "t-높음", "평문 로그인": "t-높음", "판별 불가": "t-mute", "양호": "t-ok", "주의": "t-주의", "위험": "t-높음" };
  const HELP = { "암호화 확인": "관측된 연결이 모두 암호화됨", "일부 평문": "http 접속이 섞여 있음. 로그인 전에 주소가 https 인지 확인하세요", "평문": "내용이 그대로 보임. 여기서 로그인하지 마세요", "평문 로그인": "로그인 정보가 평문으로 나감. 비밀번호를 바꾸세요", "판별 불가": "알려진 형식이 아니라 암호화 여부를 확정할 수 없음" };
  const tag = v => `<span class="tag ${TAG[v] || "t-mute"}">${esc(v)}</span>`;
  $("#view").innerHTML = `<div class="card"><h3>사이트별 암호화 판정 <small>(최근 24시간 · 3초마다 자동 갱신 · 실제로 오간 데이터 형식으로 판단)</small></h3>
   <div class="bar" id="esum"></div>
   <div class="bar"><select id="ev"><option value="">판정 전체</option>${Object.keys(HELP).map(x => `<option>${x}</option>`).join("")}</select><input id="eq" placeholder="도메인/IP 검색"></div>
   <div id="echk"></div><div id="elst" style="max-height:56vh;overflow:auto"></div>
   <p class="muted" style="font-size:12px">이 판정은 전송 구간에 대한 것입니다. 서버가 비밀번호를 어떻게 보관하는지는 패킷으로 알 수 없습니다. "점검"을 누르면 그 사이트에 직접 접속해 인증서와 https 전환을 확인합니다.</p></div>
   <div class="card"><h3>평문 로그인 정보 전송 기록</h3><div id="elog"></div></div>`;
  let d = null;
  const draw = () => { if (!d) return; const q = $("#eq").value.trim().toLowerCase(), v = $("#ev").value;
    const rows = d.sites.filter(h => (!v || h.verdict === v) && (!q || h.host.toLowerCase().includes(q) || h.ip.includes(q)));
    $("#elst").innerHTML = rows.length ? `<table><tr><th>사이트</th><th>판정</th><th>확인</th><th>설명</th><th>근거 (연결 수)</th><th>마지막</th></tr>${rows.slice(0, 300).map(h => `<tr><td class="mono">${esc(h.host)}</td><td>${tag(h.verdict)}</td><td style="white-space:nowrap"><button data-pk="${esc(h.host)}">패킷</button> ${h.named ? `<button data-ck="${esc(h.host)}">점검</button>` : ""}</td><td style="white-space:normal;min-width:180px;max-width:none">${HELP[h.verdict]}</td><td>${Object.entries(h.protos).map(([k, n]) => `${esc(k)} ${n}`).join(" · ")}</td><td title="${fmtT(h.last_seen)}">${fmtHM(h.last_seen)}</td></tr>`).join("")}</table>` : '<div class="empty">해당하는 사이트가 없습니다.</div>'; };
  $("#elst").onclick = async e => { const b = e.target.closest("button"); if (!b) return;
    if (b.dataset.pk) { V._pf = { proto: "", ip: "", port: "", direction: "", q: b.dataset.pk }; location.hash = "packets"; return; }
    const host = b.dataset.ck; $("#echk").innerHTML = `<div class="box">${esc(host)} 점검 중…</div>`; let r;
    try { r = await api("/api/sitecheck", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ host }) }); } catch (x) { r = { host, grade: "확인 불가", items: [["오류", x.message, "bad"]] }; }
    if (page !== "enc") return; const I = { ok: ["t-ok", "정상"], warn: ["t-주의", "주의"], bad: ["t-높음", "위험"], info: ["t-mute", "참고"] };
    $("#echk").innerHTML = `<div class="box"><h4>${esc(r.host)} ${tag(r.grade)}</h4>${r.items.map(x => `<div><span class="tag ${I[x[2]][0]}">${I[x[2]][1]}</span> <b>${esc(x[0])}</b> ${esc(x[1])}</div>`).join("")}</div>`; };
  const load = async () => {
    if (page !== "enc") return; d = await api("/api/encryption?hours=24"); if (page !== "enc") return;
    const n = v => d.sites.filter(x => x.verdict === v).length;
    $("#esum").innerHTML = Object.keys(HELP).map(v => `${tag(v)} <b>${n(v)}곳</b>`).join(" &nbsp; ");
    $("#elog").innerHTML = d.logins.length ? `<table><tr><th>시각</th><th>접속 위치</th><th>종류</th><th>입력란</th><th>횟수</th></tr>${d.logins.map(l => `<tr><td>${fmtT(l.ts)}</td><td class="mono">${esc(l.where)}</td><td>${esc(l.kind)}</td><td class="mono">${esc((l.fields || []).join(", ") || "-")}</td><td>${l.count}</td></tr>`).join("")}</table>` : '<div class="empty">잡힌 기록이 없습니다. 위 목록에서 "평문"인 사이트는 기록이 없어도 로그인하면 안 됩니다.</div>';
    draw();
  };
  $("#eq").oninput = $("#ev").onchange = draw; await load(); startTimer(load, 3000);
};
V.ips = async () => {
  const draw = async () => { if (page !== "ips") return; const rows = await api("/api/remote-ips");
    $("#ipt").innerHTML = rows.length ? `<table class="hctr"><tr><th>외부 IP</th><th>도메인(관측)</th><th>국가 / 사업자</th><th>평판(AbuseIPDB)</th><th>프로세스</th><th>전송량</th><th></th></tr>${rows.map(r => `<tr><td class="mono">${esc(r.ip)}</td><td style="max-width:190px" title="${esc(r.name)}">${esc(r.name)}</td><td>${geoShort(r.geo)}</td><td>${repShort(r.rep)}</td><td style="max-width:150px" title="${esc(r.processes.join(", "))}">${esc(r.processes.join(", ") || "미확인")}</td><td>${fmtB(r.bytes)}</td><td><button data-ip="${esc(r.ip)}">조회</button></td></tr>`).join("")}</table>` : '<div class="empty">통신 중인 외부 IP 가 없습니다</div>';
    document.querySelectorAll("#ipt [data-ip]").forEach(b => b.onclick = () => look(b.dataset.ip)); V._ips = rows; };
  const look = async ip => { ip = ip.trim(); if (!ip) return; $("#ipr").innerHTML = '<span class="muted">조회 중…</span>';
    try { const g = await api("/api/ipinfo/" + encodeURIComponent(ip) + "?rdns=true"); const r = await api("/api/ipreputation/" + encodeURIComponent(ip)); $("#ipr").innerHTML = `<h3 class="mono">${esc(ip)}</h3>` + geoHtml(g) + (repHtml(r) ? `<div style="margin-top:12px;padding-top:12px;border-top:1px solid var(--line)">${repHtml(r)}</div>` : ""); } catch (e) { $("#ipr").innerHTML = `<span class="banner">${esc(e.message)}</span>`; } draw(); };
  $("#view").innerHTML = `<div class="card"><p class="note">어느 나라/사업자의 IP 인지</p><div class="bar"><input id="ipq" placeholder="예: 8.8.8.8" size="28"><button class="primary" id="ipgo">조회</button><button id="ipall">현재 통신 IP 전체 조회 (최대 20)</button></div>
   <div class="box" id="ipr"><span class="muted">IP 를 입력하세요.</span></div>
   <p class="muted" style="font-size:12px">조회하면 해당 IP 가 외부 서비스(위치: ipwho.is, 평판: AbuseIPDB — API 키 필요)로 전송됩니다. 결과는 캐시되며 호출 횟수가 제한됩니다. 국가/평판은 참고 정보이며 안전 여부를 보증하지 않습니다. 설정의 <span class="mono">enrichment</span> 로 끌 수 있습니다.</p></div>
   <div class="card"><h3>현재 통신 중인 외부 IP</h3><div id="ipt"></div></div>`;
  $("#ipgo").onclick = () => look($("#ipq").value); $("#ipq").onkeydown = e => { if (e.key === "Enter") look($("#ipq").value); };
  $("#ipall").onclick = async () => { const todo = (V._ips || []).filter(r => r.geo.status === "not_cached" || r.geo.status === "unavailable" || r.rep.status === "not_cached").slice(0, 20); for (const r of todo) { await api("/api/ipinfo/" + r.ip).catch(() => { }); await api("/api/ipreputation/" + r.ip).catch(() => { }); } draw(); };
  await draw(); startTimer(draw, 5000);
};
V.dns = async () => {
  const d = await api("/api/dns?hours=1");
  $("#view").innerHTML = `<div class="grid g2"><div class="card"><h3>상위 질의 도메인 <small>(최근 1시간)</small></h3><table class="hctr"><tr><th>도메인</th><th>횟수</th></tr>${d.top.map(r => `<tr><td>${esc(r.query_name)}</td><td>${r.n}</td></tr>`).join("") || '<tr><td colspan=2 class="empty">데이터 없음</td></tr>'}</table></div>
  <div class="card"><h3>최근 DNS 이력</h3><div style="max-height:60vh;overflow:auto"><table class="hctr"><tr><th>시각</th><th>도메인</th><th>유형</th><th>결과</th></tr>${d.recent.map(r => `<tr><td>${fmtHM(r.observed_at)}</td><td style="max-width:140px" title="${esc(r.query_name)}">${esc(r.query_name)}</td><td>${esc(r.query_type)}</td><td>${esc(r.response_code || "질의")}</td></tr>`).join("")}</table></div><p class="muted">암호화 DNS(DoH/DoT)를 쓰는 앱의 질의는 보이지 않습니다.</p></div></div>`;
};
V.reports = async () => {
  const h = V._rh || 24, r = await api("/api/reports/summary?hours=" + h);
  const tb = (rows, cols, cls = "") => rows.length ? `<table class="ctr ${cls}"><tr>${cols.map(c => `<th>${c[0]}</th>`).join("")}</tr>${rows.map(x => `<tr>${cols.map(c => `<td>${c[1](x)}</td>`).join("")}</tr>`).join("")}</table>` : '<div class="empty">데이터 없음</div>';
  $("#view").innerHTML = `<div class="bar"><select id="rh">${[1, 6, 24, 72, 168].map(x => `<option value="${x}" ${x === h ? "selected" : ""}>최근 ${x}시간</option>`).join("")}</select><a href="/api/reports/events.csv?hours=${h}"><button>이벤트 CSV</button></a><a href="/api/reports/flows.csv?hours=${h}"><button>플로우 CSV</button></a></div>
  <div class="grid g2" style="grid-template-columns:1fr 1fr"><div class="card"><h3>시간별 트래픽</h3>${tb(r.hourly, [["시간", x => fmtT(x.h)], ["패킷", x => x.packets], ["수신", x => fmtB(x.bytes_in)], ["송신", x => fmtB(x.bytes_out)], ["DNS", x => x.dns]])}</div>
  <div class="card"><h3>이벤트 요약</h3>${tb(r.events_by_severity, [["등급", x => sevTag(x.severity)], ["건수", x => x.n]], "fx")}${tb(r.events_by_rule, [["규칙", x => esc(x.rule_id)], ["건수", x => x.n]], "fx")}</div>
  <div class="card"><h3>상위 목적지</h3>${tb(r.top_destinations, [["IP", x => esc(x.remote_ip)], ["이름", x => esc(x.name || "")], ["전송량", x => fmtB(x.bytes)], ["플로우", x => x.flows]])}</div>
  <div class="card"><h3>상위 프로세스</h3>${tb(r.top_processes, [["프로세스", x => esc(x.name)], ["전송량", x => fmtB(x.bytes)], ["플로우", x => x.flows]])}</div>
  <div class="card"><h3>네트워크 변경</h3>${tb(r.network_changes, [["시각", x => fmtT(x.observed_at)], ["종류", x => esc(x.event_type)]])}</div>
  <div class="card"><h3>캡처 장애</h3>${tb(r.capture_issues, [["시각", x => fmtT(x.observed_at)], ["상태", x => esc(x.status)], ["오류", x => esc(x.error_message)]])}</div></div>`;
  $("#rh").onchange = e => { V._rh = +e.target.value; V.reports(); };
};
// 종료: 실수 방지를 위해 두 번 눌러야 동작 (3초 안에 한 번 더)
function armQuit(btn, idle) {
  let armed = false;
  return async () => {
    if (!armed) { armed = true; btn.textContent = "한 번 더 누르면 종료"; btn.classList.add("armed"); setTimeout(() => { armed = false; btn.textContent = idle; btn.classList.remove("armed"); }, 3000); return; }
    try { await api("/api/app/quit", { method: "POST" }); } catch (e) { return toast(e.message); }
    document.body.innerHTML = '<div style="margin:auto;text-align:center;color:var(--mute)"><h2 style="color:var(--text)">WiFi Sentinel 이 종료되었습니다</h2>감시가 중지되었습니다. 다시 사용하려면 앱을 실행하세요.</div>';
  };
}
// 탐지 규칙 설명: [규칙, 설명(현재 값으로 문장 생성), 조절 항목 [키, 이름, 단위, 화면 배율]]
const RULES = [
  ["로그인 정보 보호", [
    ["CRED-001", () => "비밀번호 같은 로그인 정보가 암호화 없이 나갈 때"],
    ["CLEARTEXT-001", () => "FTP·Telnet·POP3·IMAP처럼 암호화하지 않는 방식으로 접속할 때"],
    ["BRUTE-001", c => `누군가 이 Mac에 ${c.window_s}초 안에 ${c.attempts}번 이상 로그인 접속을 시도할 때`, [["attempts", "시도 횟수", "번"], ["window_s", "시간", "초"]]]]],
  ["침입 및 스캔", [
    ["PORTSCAN-001", c => `한 기기의 포트 ${c.ports}개 이상을 ${c.window_s}초 안에 두드릴 때`, [["ports", "포트 수", "개"], ["window_s", "시간", "초"]]],
    ["HOSTSWEEP-001", c => `${c.window_s}초 안에 기기 ${c.hosts}대 이상에 같은 포트로 접속할 때`, [["hosts", "기기 수", "대"], ["window_s", "시간", "초"]]],
    ["ARP-001", () => "같은 IP의 기기 주소(MAC)가 바뀔 때. 공유기 사칭 징후일 수 있음"],
    ["SUSPORT-001", () => "백도어·Tor 등에 자주 쓰이는 포트로 접속할 때"]]],
  ["평소와 다른 통신", [
    ["TRAFFIC-001", c => `한 곳과 1분에 ${c.min_mb_per_min}MB 이상, 평소의 ${c.factor}배 넘게 주고받을 때`, [["min_mb_per_min", "1분 통신량", "MB"], ["factor", "평소 대비", "배"]]],
    ["BEACON-001", c => `같은 곳에 일정한 간격으로 ${c.min_samples}번 이상 접속할 때`, [["min_samples", "반복 횟수", "번"], ["min_interval_s", "최소 간격", "초"], ["max_cv", "간격 오차", "%", 100]]],
    ["DNS-001", c => `1분에 DNS 질의가 ${c.min_per_min}건 이상, 평소의 ${c.factor}배를 넘을 때`, [["min_per_min", "1분 질의 수", "건"], ["factor", "평소 대비", "배"]]],
    ["DNS-002", c => `길거나 무작위 같은 도메인을 ${c.window_s}초 안에 ${c.count}번 이상 찾을 때`, [["count", "횟수", "번"], ["window_s", "시간", "초"], ["min_len", "이름 길이", "자"], ["min_entropy", "무작위 정도", ""]]],
    ["TCP-001", c => `1분에 ${c.min_packets}개 이상 오간 TCP 중 ${+(c.bad_ratio * 100).toFixed(1)}% 이상이 실패하거나 재전송될 때`, [["min_packets", "최소 패킷", "개"], ["bad_ratio", "실패 비율", "%", 100]]],
    ["FLOW-001", () => "지금까지 접속한 적 없는 외부 서버에 처음 접속할 때"]]]];
const li = (t, sub, ctl) => `<div class="li"><div class="lt">${t}${sub ? `<small>${sub}</small>` : ""}</div>${ctl}</div>`;
const sw = (attrs, on, label) => `<input type="checkbox" aria-label="${label}" ${attrs} ${on ? "checked" : ""}>`;
const sevSel = (attrs, v) => `<select ${attrs}>${["정보", "주의", "높음", "긴급"].map(x => `<option ${x === v ? "selected" : ""}>${x}</option>`).join("")}</select>`;
const onoff = v => `<span class="tag ${v ? "t-ok" : "t-mute"}">${v ? "켜짐" : "꺼짐"}</span>`;
const section = (t, body, note) => `<section class="set"><h3>${t}</h3><div class="card list">${body}</div>${note ? `<p class="note">${note}</p>` : ""}</section>`;
const secretRow = (name, label, st) => li(label, "", `<span class="tag ${st[name] ? "t-ok" : "t-mute"}">${st[name] ? "설정됨" : "미설정"}</span><input type="password" data-si="${name}" size="24" autocomplete="off" placeholder="${st[name] ? "바꾸려면 새 값 입력" : "값 입력"}"><button data-sv="${name}">저장</button>${st[name] ? `<button data-sd="${name}">삭제</button>` : ""}`);
const ruleRow = (s, [id, desc, fields]) => { const c = s.detectors[id]; if (!c) return "";
  return `<div class="li rule"><div class="lt">${esc(s.titles[id] || id)}<small>${desc(c)}</small></div>${fields ? `<button class="ghost more" data-more="${id}" aria-expanded="${V._ropen === id}">조절</button>` : ""}${sw(`data-r="${id}"`, c.enabled, esc(s.titles[id] || id) + " 사용")}
   ${fields ? `<div class="adj" ${V._ropen === id ? "" : "hidden"}>${fields.map(([k, n, u, m = 1]) => `<label>${n} <input type="number" min="0" step="any" data-rk="${id}" data-k="${k}" data-m="${m}" value="${+(c[k] * m).toFixed(2)}"> ${u}</label>`).join("")}<span class="muted">규칙 번호 ${id}</span></div>` : ""}</div>`; };
const TABS = {
  rules: ["탐지 규칙", s => `<p class="note">아래 상황이 보이면 이상 탐지 이벤트로 기록합니다. 바꾸면 바로 적용되고 저장됩니다.</p>` + RULES.map(([g, rs]) => section(g, rs.map(x => ruleRow(s, x)).join(""))).join("")],
  alerts: ["알림", (s, b) => { const t = s.telegram;
    return section("macOS 알림", b.supported ? li("이 Mac에 알림 표시", "", `<button id="bgt">테스트</button>${sw('data-bg="notify"', b.notify, "macOS 알림")}`) + li("알림 받을 최소 등급", "", sevSel('data-bg="notify_min"', b.notify_min)) : li("앱으로 실행할 때만 사용할 수 있습니다", "", ""))
      + section("Telegram 알림", li("Telegram으로 알림 받기", "", `<button id="tt">테스트 전송</button>${sw('data-t="enabled"', t.enabled, "Telegram 알림")}`) + li("알림 받을 최소 등급", "", sevSel('data-t="min_severity"', t.min_severity)) + li("조용한 시간", "이 시간에는 긴급만 보냄", `<input data-t="quiet_hours" size="12" placeholder="23:00-07:00" value="${esc(t.quiet_hours)}">`) + li("같은 알림 다시 보내지 않기", "", `<input type="number" min="0" step="any" data-t="dedupe_seconds" value="${+(t.dedupe_seconds / 60).toFixed(1)}"> 분`), "이 네 항목은 앱을 다시 켜면 처음 값으로 돌아갑니다.")
      + section("Telegram 연결 정보", secretRow("TELEGRAM_BOT_TOKEN", "봇 토큰", s.secrets) + secretRow("TELEGRAM_CHAT_ID", "Chat ID", s.secrets), "이 Mac의 보안 파일에만 저장하고 화면이나 로그에는 표시하지 않습니다."); }],
  lookup: ["외부 조회", s => section("IP 평판 (AbuseIPDB)", secretRow("ABUSEIPDB_API_KEY", "API 키", s.secrets) + li("오늘 조회", "", `${s.reputation_calls_today} / ${s.enrichment.abuseipdb_daily_limit}회`) + li("이벤트의 외부 IP 자동 조회", "", onoff(s.enrichment.reputation_auto)) + li("IP 위치 조회", "", onoff(s.enrichment.geoip)), "무료 키는 abuseipdb.com에서 받을 수 있습니다. 조회한 IP는 외부 서비스로 전송됩니다. 자동 조회와 위치 조회는 설정 파일(settings.yaml)에서 바꿉니다.")],
  app: ["앱", (s, b) => (b.supported ? section("실행", li("창을 닫아도 계속 감시", "메뉴바 아이콘에서 상태를 볼 수 있음", sw('data-bg="keep_running"', b.keep_running, "창을 닫아도 계속 감시")) + li("로그인할 때 자동 시작", b.login_supported ? "창 없이 메뉴바에서 시작" : "설치된 앱에서만 사용 가능", sw(`data-bg="login_item" ${b.login_supported ? "" : "disabled"}`, b.login_item, "로그인할 때 자동 시작"))) : section("실행", li("백그라운드 실행과 자동 시작은 앱으로 실행할 때만 사용할 수 있습니다", "", "")))
      + section("권한", li("위치 권한", "Wi-Fi 이름을 표시하는 데 필요", `<span class="tag ${s.location_status === "authorized" ? "t-ok" : "t-주의"}">${esc(LOC[s.location_status] || s.location_status)}</span>`))
      + (b.supported ? section("종료", li("앱 완전히 종료", "감시도 함께 멈춤", '<button id="bgq" class="quit-btn">앱 종료</button>')) : "")],
  store: ["저장 및 정보", s => section("보관 기간", [["연결·DNS 기록", s.retention.flows_days], ["이상 탐지 이벤트", s.retention.events_days], ["통계", s.retention.stats_days], ["네트워크 변경", s.retention.network_days], ["처리 이력", s.retention.audit_days], ["증거 패킷(PCAP)", s.pcap.evidence_retention_days]].map(([k, d]) => li(k, "", `${d}일`)).join(""), "기간이 지난 기록은 자동으로 지웁니다.")
      + section("패킷 저장", li("최근 패킷 임시 보관", "가득 차면 오래된 것부터 덮어씀", `${s.pcap.ring_file_size_kb / 1000}MB × ${s.pcap.ring_files}개`) + li("이벤트 증거로 남기는 구간", "", `이전 ${s.pcap.pre_seconds}초 · 이후 ${s.pcap.post_seconds}초`) + li("증거 최대 용량", "", `${s.pcap.evidence_max_mb}MB`))
      + section("동작 정보", li("감시 중인 인터페이스", "", esc(s.interface)) + li("앱 내부 주소", "이 Mac에서만 접속 가능", `<span class="mono">${esc(s.bind)}</span>`) + li("평소 상태 학습 기간", "이 기간에는 신규 외부 목적지를 기록하지 않음", `${s.baseline.learning_hours}시간`) + li("로그 파일", `<span class="mono">${esc(s.log_dir)}/sentinel.log</span>`, ""), "이 화면의 값은 설정 파일(settings.yaml)에서 바꾼 뒤 앱을 다시 시작하면 적용됩니다.")]};
V.settings = async () => {
  const s = await api("/api/settings"), bgs = await api("/api/background"), cur = V._stab = TABS[V._stab] ? V._stab : "rules";
  $("#view").innerHTML = `<div class="setwrap"><div class="tabs" role="tablist">${Object.entries(TABS).map(([k, [t]]) => `<button role="tab" data-tab="${k}" aria-selected="${k === cur}">${t}</button>`).join("")}</div>${TABS[cur][1](s, bgs)}</div>`;
  const put = (u, body) => api(u, { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const save = async (u, body) => { try { await put(u, body); toast("저장했습니다"); } catch (e) { toast("저장 실패: " + e.message); } };
  const num = i => { const v = i.value === "" ? NaN : Number(i.value); if (v >= 0) return v; toast("0 이상의 숫자를 입력하세요"); V.settings(); return null; };
  const all = (q, f) => document.querySelectorAll("#view " + q).forEach(f);
  all("[data-tab]", b => b.onclick = () => { V._stab = b.dataset.tab; V.settings(); });
  all("[data-more]", b => b.onclick = () => { V._ropen = V._ropen === b.dataset.more ? null : b.dataset.more; V.settings(); });
  all("[data-r]", i => i.onchange = () => save("/api/settings/detectors/" + i.dataset.r, { enabled: i.checked }));
  all("[data-rk]", i => i.onchange = async () => { const v = num(i); if (v === null) return; await save("/api/settings/detectors/" + i.dataset.rk, { [i.dataset.k]: +(v / i.dataset.m).toFixed(4) }); V.settings(); });
  all("[data-t]", i => i.onchange = () => { let v = i.type === "checkbox" ? i.checked : i.value; if (i.type === "number") { v = num(i); if (v === null) return; v = Math.round(v * 60); } save("/api/settings/telegram", { [i.dataset.t]: v }); });
  all("[data-bg]", i => i.onchange = async () => { await save("/api/background", { [i.dataset.bg]: i.type === "checkbox" ? i.checked : i.value }); V.settings(); });
  all("[data-sv]", b => b.onclick = async () => { const n = b.dataset.sv, v = $(`[data-si="${n}"]`).value; if (!v) return toast("값을 입력하세요"); await save("/api/settings/secret", { name: n, value: v }); V.settings(); });
  all("[data-sd]", b => b.onclick = async () => { await save("/api/settings/secret", { name: b.dataset.sd, value: "" }); V.settings(); });
  if ($("#tt")) $("#tt").onclick = async () => { const r = await api("/api/settings/telegram/test", { method: "POST" }); toast(r.detail); };
  if ($("#bgt")) $("#bgt").onclick = async () => { try { await api("/api/app/test-notification", { method: "POST" }); toast("테스트 알림을 보냈습니다 (보이지 않으면 시스템 설정 > 알림 에서 허용)"); } catch (e) { toast(e.message); } };
  const bq = $("#bgq"); if (bq) bq.onclick = armQuit(bq, "앱 종료");
};

function startTimer(fn, ms) { clearInterval(timer); timer = setInterval(() => { if (!document.hidden) fn().catch(() => { }); }, ms); }
async function render() { clearInterval(timer); if (!stats) stats = await api("/api/stats"); chrome(); try { await (V[page] || V.dash)(); } catch (e) { $("#view").innerHTML = `<div class="banner">${esc(e.message)}</div>`; } }
function connect() {
  const ws = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/ws");
  ws.onmessage = m => { const d = JSON.parse(m.data); if (d.type === "stats") { stats = d.stats; chrome(); if (page === "dash") { draw(); kpiRefresh(); dashLists().catch(() => { }); } } else if (d.type === "event" && page === "dash") V.dash(); };
  ws.onclose = () => setTimeout(connect, 2000);
}
function kpiRefresh() { const k = document.querySelectorAll(".kpi b"); if (k.length === 4) { k[0].textContent = stats.pps; k[1].textContent = stats.active_flows; k[2].textContent = stats.events_24h; k[3].textContent = `${fmtB(stats.bps_in)} / ${fmtB(stats.bps_out)}`; const t = $("#totpk"); if (t) t.textContent = `총 ${stats.total_packets.toLocaleString()} 패킷`; const l = $("#legend"); if (l) l.innerHTML = legendHtml(protoParts(stats)); } }
(async () => { try { const b = await api("/api/background"); if (!b.supported) return; const q = $("#quit"); q.hidden = false; q.onclick = armQuit(q, "앱 종료"); } catch { } })();
nav(); render(); connect();
