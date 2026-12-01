/**
 * 바름국어과학학원 — 상담 신청 서버 잠금 (Netlify Edge Function)
 *
 * 홈페이지 화면의 잠금은 버튼만 막기 때문에, 이 함수가 사이트로 들어오는 모든 POST 요청을
 * Netlify Forms 로 넘기기 전에 검사합니다. 통과하지 못한 요청은 403 으로 거절합니다.
 * ※ 이 함수가 실제 운영 환경에서 Netlify Forms 저장보다 먼저 실행되는지는 아직 검증되지 않았습니다.
 *    배포 후 홈페이지 #launch-check 의 ‘직접 제출 차단 점검’으로 확인하세요.
 *
 * Netlify 환경변수 CONSULT_STAGE 로 단계를 정합니다 (비밀값 없음).
 *   (설정 안 함) 또는 test : 공개 전. 정해진 가상 테스트 신청만 통과 (기본값)
 *   open                  : 정식 공개. 일반 신청만 통과, 테스트 신청은 거절
 *   closed                : 모든 상담 신청 거절
 *
 * 처리방침 버전을 바꿀 때는 index.html 의 POLICY_META 와 아래 ALLOWED_POLICY_VERSIONS 를
 * 반드시 함께 바꾸세요. 둘이 다르면 모든 신청이 거절됩니다.
 *
 * 로그에는 개인정보를 남기지 않고 거절 사유 코드만 남깁니다.
 */

const ALLOWED_POLICY_VERSIONS = ["2026-12-01 초안"];

const MAX_BODY_BYTES = 16 * 1024;   // 16KB: 상담 희망 내용 1,000자(한글)를 넉넉히 담는 크기

/* 숨은 감지 폼(index.html 의 <form name="consult">)과 같은 필드만 허용 */
const ALLOWED_FIELDS = new Set([
  "form-name", "subject", "mode", "name", "school", "grade", "course", "phone", "message",
  "agree", "transferAgree", "guardianAgree", "policyVersion", "requestId", "website",
]);
const REQUIRED_FIELDS = [...ALLOWED_FIELDS];   // 모든 필드가 정확히 한 번씩 와야 함 (message·website 는 빈 값 허용)

const SUBJECT_BASE = "[바름국어과학학원] 새 상담 신청 #";
const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

const SAMPLE = {
  name: "테스트학생",
  school: "테스트중학교",
  grade: "중학교 2학년",
  course: "국어+과학",
  phone: "010-0000-0000",
  message: "[테스트] 가상 정보로 보내는 접수 확인용 신청입니다.",
};
const GRADES = new Set([
  ...[1, 2, 3, 4, 5, 6].map((n) => `초등학교 ${n}학년`),
  ...[1, 2, 3].map((n) => `중학교 ${n}학년`),
  ...[1, 2, 3].map((n) => `고등학교 ${n}학년`),
]);
const COURSES = new Set(["국어", "과학", "국어+과학"]);

function deny(reason, status = 403) {
  console.log(JSON.stringify({ tag: "consult-gate", result: "blocked", reason }));
  return new Response(JSON.stringify({ ok: false, reason }), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
}

/* 본문을 크기 제한을 지키며 읽음 (Content-Length 가 없거나 거짓이어도 한도에서 멈춤) */
async function readLimited(request) {
  const declared = request.headers.get("content-length");
  if (declared !== null && (!/^\d+$/.test(declared) || Number(declared) > MAX_BODY_BYTES)) return null;
  if (!request.body) return new Uint8Array(0);
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_BODY_BYTES) { try { await reader.cancel(); } catch { /* 무시 */ } return null; }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { out.set(c, off); off += c.byteLength; }
  return out;
}

/* 필드 구조 검사: 허용 목록, 중복, 문자열 여부, 누락 */
function parseFields(form) {
  const seen = new Map();
  for (const [key, value] of form.entries()) {
    if (!ALLOWED_FIELDS.has(key)) return { error: "unknown-field" };
    if (seen.has(key)) return { error: "duplicate-field" };
    if (typeof value !== "string") return { error: "non-text-value" };
    seen.set(key, value);
  }
  for (const k of REQUIRED_FIELDS) if (!seen.has(k)) return { error: "missing-field" };
  return { fields: seen };
}

function checkCommon(get, expectedMode) {
  if (get("form-name") !== "consult") return "unknown-form";
  if (get("website") !== "") return "honeypot";
  if (get("mode") !== expectedMode) return "wrong-mode";
  if (!ALLOWED_POLICY_VERSIONS.includes(get("policyVersion"))) return "policy-version";
  if (get("agree") !== "동의함") return "no-agree";
  if (get("guardianAgree") !== "확인함") return "no-guardian";
  if (get("transferAgree") !== "동의함") return "no-transfer";
  const rid = get("requestId");
  if (!UUID_V4.test(rid)) return "bad-request-id";
  const prefix = expectedMode === "테스트" ? "[테스트] " : "";
  if (get("subject") !== prefix + SUBJECT_BASE + rid.replace(/-/g, "").slice(0, 8)) return "bad-subject";
  return "";
}

function checkTest(get) {
  const common = checkCommon(get, "테스트");
  if (common) return common;
  for (const [k, v] of Object.entries(SAMPLE)) if (get(k) !== v) return "test-requires-sample";
  return "";
}

function checkReal(get) {
  const common = checkCommon(get, "실제");
  if (common) return common;
  const name = get("name"), school = get("school"), phone = get("phone");
  if (!name.trim() || name.length > 30) return "bad-name";
  if (!school.trim() || school.length > 40) return "bad-school";
  if (!GRADES.has(get("grade"))) return "bad-grade";
  if (!COURSES.has(get("course"))) return "bad-course";
  if (!/^01[016789]-?\d{3,4}-?\d{4}$/.test(phone)) return "bad-phone";
  if (get("message").length > 1000) return "too-long";
  return "";
}

export default async (request, context) => {
  if (request.method !== "POST") return;   // 화면 요청(GET 등)은 그대로 통과
  try {
    const stage = String(Netlify.env.get("CONSULT_STAGE") || "test").trim().toLowerCase();

    // 홈페이지 신청서는 이 형식만 사용 (multipart/form-data = 파일 첨부 형식은 거절)
    const type = (request.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
    if (type !== "application/x-www-form-urlencoded") return deny("content-type");

    const raw = await readLimited(request);
    if (raw === null) return deny("too-large", 413);

    let form;
    try {
      form = new URLSearchParams(new TextDecoder("utf-8", { fatal: true }).decode(raw));
    } catch {
      return deny("unreadable");
    }
    const parsed = parseFields(form);
    if (parsed.error) return deny(parsed.error);
    const get = (k) => parsed.fields.get(k);

    let reason;
    if (stage === "test") reason = get("mode") === "테스트" ? checkTest(get) : "public-locked";
    else if (stage === "open") reason = get("mode") === "실제" ? checkReal(get) : "test-closed";
    else reason = "closed";
    if (reason) return deny(reason);

    console.log(JSON.stringify({ tag: "consult-gate", result: "passed", stage, mode: get("mode") }));
    // 공식 API: 본문을 읽은 뒤에는 읽지 않은 본문을 가진 새 Request 를 context.next 로 넘겨야 함
    return context.next(new Request(request, { body: raw }));
  } catch {
    return deny("gate-error");   // 예상하지 못한 오류도 통과시키지 않음
  }
};

export const config = {
  path: "/*",
  method: "POST",
  onError: "fail",   // 함수 자체가 실패하면 요청을 넘기지 않고 오류 페이지 (Netlify 기본값을 명시)
};
