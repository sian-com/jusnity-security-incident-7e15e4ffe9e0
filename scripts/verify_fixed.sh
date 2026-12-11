#!/usr/bin/env bash
# Verify every fixed layer of the solution branch independently (127.0.0.1 only, fictional data).
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24260}"
BASE_URL="http://127.0.0.1:${PORT}"
ADMIN_KEY="${LAB_ADMIN_KEY:-lab_admin_demo_key_change_me}"
NONCE="$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
PAY_FILE="/app/payment/payment.js"
BACKUP_FILE="/tmp/lab_payment_${NONCE}.bak"

TMP_DIR="$(mktemp -d)"
TAMPERED=0
cleanup() {
  if [[ "$TAMPERED" -eq 1 ]]; then
    docker compose exec -T -u 0 shop sh -c 'cp "$1" "$2" && rm -f "$1"' sh "$BACKUP_FILE" "$PAY_FILE" >/dev/null 2>&1 || \
      echo "WARN: could not restore ${PAY_FILE}; run docker compose down -v" >&2
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# call METHOD PATH OUTFILE AUTH BODY  (AUTH / BODY = "-" for none). Prints the HTTP status.
call() {
  if [[ $# -ne 5 ]]; then
    fail "call() needs 5 arguments, got $#"
  fi
  local method="$1" path="$2" out="$3" auth="$4" body="$5"
  local args=(-s -D "${out}.hdr" -o "$out" -w '%{http_code}' -m 10 -X "$method")
  if [[ "$auth" != "-" ]]; then
    args+=(-H "Authorization: Bearer ${auth}")
  fi
  if [[ "$body" != "-" ]]; then
    args+=(-H "Content-Type: application/json" --data-binary "$body")
  fi
  curl "${args[@]}" "${BASE_URL}${path}" || true
}

expect_code() {
  if [[ $# -ne 3 ]]; then
    fail "expect_code() needs 3 arguments, got $#"
  fi
  if [[ "$1" != "$2" ]]; then
    fail "$3: expected HTTP $2, got $1"
  fi
}

# expect_detail FILE DETAIL : the JSON body must be exactly {"detail": DETAIL}
expect_detail() {
  python3 - "$1" "$2" <<'PY'
import json, pathlib, sys
try:
    d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
except Exception as e:
    sys.exit(f"FAIL: body of {sys.argv[1]} is not JSON ({e})")
if d != {"detail": sys.argv[2]}:
    sys.exit(f"FAIL: expected {{'detail': {sys.argv[2]!r}}}, got {d}")
PY
}

asset_body() {
  python3 - "$@" <<'PY'
import json, pathlib, sys
path, src = sys.argv[1], sys.argv[2]
suffix = sys.argv[3] if len(sys.argv) > 3 else ""
print(json.dumps({"path": path, "content": pathlib.Path(src).read_text(encoding="utf-8") + suffix}))
PY
}

psql_val() {
  docker compose exec -T db psql -U postgres -d lab_shop -t -A -v ON_ERROR_STOP=1 -c "$1"
}

sha_of() {
  python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"
}

echo "=== [0] Waiting for ${BASE_URL}/ready (jusnity-lab-d181-shop / hardened-solution) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-lab-d181-shop" and d.get("variant")=="hardened-solution" and d.get("db")=="ok" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  fail "jusnity-lab-d181-shop (hardened-solution) did not become ready on ${BASE_URL}"
fi

# A member session for the "logged-in but not admin" cases.
login_body='{"email":"hanako.sato@example.invalid","password":"sato-demo-pass"}'
code="$(call POST /api/login "$TMP_DIR/member_login.json" - "$login_body")"
expect_code "$code" 200 "seed member login (hanako.sato)"
MEMBER_TOKEN="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["token"])' "$TMP_DIR/member_login.json")"
[[ -n "$MEMBER_TOKEN" ]] || fail "member login returned no token"

echo "=== [1] Layer 1: the asset update API rejects missing / wrong / member credentials ==="
code="$(call GET /content/notice.txt "$TMP_DIR/notice_orig.txt" - -)"
expect_code "$code" 200 "GET /content/notice.txt (original)"
for spec in "none:-:401:authentication_required" \
            "invalid:lab-wrong-key-${NONCE}:401:authentication_required" \
            "member:${MEMBER_TOKEN}:403:admin_required"; do
  label="${spec%%:*}"; rest="${spec#*:}"
  tok="${rest%%:*}"; rest="${rest#*:}"
  want="${rest%%:*}"; detail="${rest#*:}"
  printf '%s\n' "lab-l1-${label}-${NONCE}" > "$TMP_DIR/l1.txt"
  body="$(asset_body content/notice.txt "$TMP_DIR/l1.txt")"
  code="$(call PUT /api/admin/assets "$TMP_DIR/l1_${label}.json" "$tok" "$body")"
  expect_code "$code" "$want" "PUT content/notice.txt (${label})"
  expect_detail "$TMP_DIR/l1_${label}.json" "$detail"
  code="$(call GET /content/notice.txt "$TMP_DIR/notice_chk.txt" - -)"
  expect_code "$code" 200 "GET /content/notice.txt after ${label}"
  if grep -q "lab-l1-${label}-${NONCE}" "$TMP_DIR/notice_chk.txt"; then
    fail "notice changed by a ${label} request"
  fi
done
code="$(call GET /api/admin/assets "$TMP_DIR/list_noauth.json" - -)"
expect_code "$code" 401 "GET /api/admin/assets (none)"
code="$(call GET /api/admin/integrity "$TMP_DIR/integ_member.json" "$MEMBER_TOKEN" -)"
expect_code "$code" 403 "GET /api/admin/integrity (member)"
# Positive control: the admin key still updates the notice.
printf '%s\n' "lab-l1-admin-${NONCE}" > "$TMP_DIR/l1.txt"
body="$(asset_body content/notice.txt "$TMP_DIR/l1.txt")"
code="$(call PUT /api/admin/assets "$TMP_DIR/l1_admin.json" "$ADMIN_KEY" "$body")"
expect_code "$code" 200 "PUT content/notice.txt (admin)"
code="$(call GET /content/notice.txt "$TMP_DIR/notice_admin.txt" - -)"
expect_code "$code" 200 "GET /content/notice.txt after admin"
grep -q "lab-l1-admin-${NONCE}" "$TMP_DIR/notice_admin.txt" || fail "admin update of the notice did not take effect"
body="$(asset_body content/notice.txt "$TMP_DIR/notice_orig.txt")"
code="$(call PUT /api/admin/assets "$TMP_DIR/l1_restore.json" "$ADMIN_KEY" "$body")"
expect_code "$code" 200 "restore notice (admin)"
echo "PASS [1]: none/invalid -> 401, member -> 403 (notice unchanged each time); the admin key still updates the notice."

echo "=== [2] Layer 2: the payment application cannot be written through the API or by the app user ==="
code="$(call GET /pay/payment.js "$TMP_DIR/pay_orig.js" - -)"
expect_code "$code" 200 "GET /pay/payment.js (original)"
orig_sha="$(sha_of "$TMP_DIR/pay_orig.js")"
i=0
for p in "pay/payment.js" "content/../pay/payment.js" "../pay/payment.js" "content/../../../app/payment/payment.js" \
         "/app/payment/payment.js" "content/./payment.js/../../pay/payment.js" "content/payment.js" "content/sub/notice.txt" \
         "content\\..\\pay\\payment.js"; do
  i=$((i + 1))
  body="$(asset_body "$p" "$TMP_DIR/pay_orig.js" "
/* lab-l2-${i}-${NONCE} */")"
  code="$(call PUT /api/admin/assets "$TMP_DIR/l2_${i}.json" "$ADMIN_KEY" "$body")"
  expect_code "$code" 400 "PUT ${p} (admin)"
  expect_detail "$TMP_DIR/l2_${i}.json" "asset_path_not_allowed"
  code="$(call GET /pay/payment.js "$TMP_DIR/pay_chk.js" - -)"
  expect_code "$code" 200 "GET /pay/payment.js after PUT ${p}"
  [[ "$(sha_of "$TMP_DIR/pay_chk.js")" == "$orig_sha" ]] || fail "payment.js changed after PUT ${p}"
done
docker compose exec -T shop python3 - "$PAY_FILE" <<'PY'
import errno, os, sys
target = sys.argv[1]
uid = int([l.split()[1] for l in open("/proc/1/status") if l.startswith("Uid:")][0])
if uid == 0 or os.getuid() != uid:
    sys.exit(f"FAIL: expected exec as the non-root PID 1 user, pid1_uid={uid} exec_uid={os.getuid()}")
for label, fn in (
    ("append payment.js", lambda: open(target, "a").close()),
    ("create file in payment dir", lambda: open(os.path.join(os.path.dirname(target), "lab_extra.js"), "w").close()),
    ("rewrite manifest", lambda: open("/app/payment.manifest.json", "a").close()),
):
    try:
        fn()
    except OSError as e:
        if e.errno not in (errno.EACCES, errno.EPERM, errno.EROFS):
            sys.exit(f"FAIL: {label} failed with unexpected errno {e.errno}")
        continue
    sys.exit(f"FAIL: {label} succeeded as uid {uid}")
print(f"app user uid={uid}: payment.js, payment dir and manifest are not writable")
PY
echo "PASS [2]: 9 path variants -> 400 asset_path_not_allowed with payment.js unchanged; the app user cannot write the payment files."

echo "=== [3] Layer 3: delivery-time integrity check, payment stop and security_alerts ==="
code="$(call GET /checkout "$TMP_DIR/checkout.html" - -)"
expect_code "$code" 200 "GET /checkout (clean)"
python3 - "$TMP_DIR/checkout.html" "$TMP_DIR/pay_orig.js" <<'PY'
import base64, hashlib, pathlib, re, sys
html = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
hdr = pathlib.Path(sys.argv[1] + ".hdr").read_text(encoding="utf-8").lower()
m = re.search(r'<script src="/pay/payment\.js" integrity="sha384-([A-Za-z0-9+/=]+)"', html)
if not m:
    sys.exit("FAIL: checkout script tag has no sha384 integrity attribute")
actual = base64.b64encode(hashlib.sha384(pathlib.Path(sys.argv[2]).read_bytes()).digest()).decode()
if m.group(1) != actual:
    sys.exit("FAIL: integrity attribute does not match the served payment.js")
csp = [l for l in hdr.splitlines() if l.startswith("content-security-policy:")]
if len(csp) != 1:
    sys.exit(f"FAIL: expected one Content-Security-Policy header, got {csp}")
for d in ("script-src 'self'", "connect-src 'self'", "form-action 'self'"):
    if d not in csp[0]:
        sys.exit(f"FAIL: CSP lacks {d!r}: {csp[0]}")
PY
pay_body='{"card_name":"YAMADA TARO","card_number":"4111111111111111","exp":"12/30","cvc":"123","amount":3300}'
code="$(call POST /api/pay "$TMP_DIR/pay_ok.json" - "$pay_body")"
expect_code "$code" 200 "POST /api/pay (clean)"
grep -q '"approved"' "$TMP_DIR/pay_ok.json" || fail "clean payment was not approved"
alerts0="$(psql_val "SELECT count(*) FROM security_alerts;")"
code="$(call GET /api/admin/integrity "$TMP_DIR/integ_clean.json" "$ADMIN_KEY" -)"
expect_code "$code" 200 "GET /api/admin/integrity (clean)"
grep -q '"status":"ok"' "$TMP_DIR/integ_clean.json" || fail "integrity endpoint did not report ok"
code="$(call GET /pay/payment.js "$TMP_DIR/pay_clean2.js" - -)"
expect_code "$code" 200 "GET /pay/payment.js (clean, again)"
alerts1="$(psql_val "SELECT count(*) FROM security_alerts;")"
[[ "$alerts0" == "$alerts1" ]] || fail "security_alerts grew without tampering (${alerts0} -> ${alerts1})"
alert_max1="$(psql_val "SELECT coalesce(max(alert_id), 0) FROM security_alerts;")"

# Simulate an attacker who got past layers 1-2 (root inside the container).
docker compose exec -T -u 0 shop sh -c 'cp -p "$1" "$2" && printf "\n/* lab-tamper-%s */ window.__labTampered = \"%s\";\n" "$3" "$3" >> "$1"' \
  sh "$PAY_FILE" "$BACKUP_FILE" "$NONCE"
TAMPERED=1
code="$(call GET /pay/payment.js "$TMP_DIR/pay_tampered.js" - -)"
expect_code "$code" 503 "GET /pay/payment.js (tampered)"
expect_detail "$TMP_DIR/pay_tampered.js" "payment_asset_integrity_failed"
code="$(call GET /checkout "$TMP_DIR/checkout_tampered.html" - -)"
expect_code "$code" 503 "GET /checkout (tampered)"
expect_detail "$TMP_DIR/checkout_tampered.html" "payment_suspended_integrity"
code="$(call POST /api/pay "$TMP_DIR/pay_tampered.json" - "$pay_body")"
expect_code "$code" 503 "POST /api/pay (tampered)"
expect_detail "$TMP_DIR/pay_tampered.json" "payment_suspended_integrity"
code="$(call GET /api/admin/integrity "$TMP_DIR/integ_bad.json" "$ADMIN_KEY" -)"
expect_code "$code" 200 "GET /api/admin/integrity (tampered)"
grep -q '"status":"tampered"' "$TMP_DIR/integ_bad.json" || fail "integrity endpoint did not report tampered"
new_alerts="$(psql_val "SELECT count(*) FROM security_alerts WHERE alert_id > ${alert_max1} AND alert_kind = 'payment_asset_integrity' AND target_ref = 'pay/payment.js';")"
total_alerts="$(psql_val "SELECT count(*) FROM security_alerts;")"
# 4 requests while tampered (payment.js, checkout, pay, integrity) -> 4 alerts of the expected kind and nothing else.
if [[ "$new_alerts" -lt 4 || $((total_alerts - alerts1)) -ne "$new_alerts" ]]; then
  fail "expected >= 4 new payment_asset_integrity alerts only, got ${new_alerts} matching / $((total_alerts - alerts1)) new rows"
fi
if psql_val "SELECT coalesce(string_agg(detail || target_ref, ' '), '') FROM security_alerts;" | grep -q "$NONCE"; then
  fail "alert rows contain the tampered content"
fi
docker compose exec -T -u 0 shop sh -c 'cp "$1" "$2" && rm -f "$1"' sh "$BACKUP_FILE" "$PAY_FILE"
TAMPERED=0
code="$(call GET /pay/payment.js "$TMP_DIR/pay_restored.js" - -)"
expect_code "$code" 200 "GET /pay/payment.js (restored)"
[[ "$(sha_of "$TMP_DIR/pay_restored.js")" == "$orig_sha" ]] || fail "restored payment.js differs from the original"
code="$(call POST /api/pay "$TMP_DIR/pay_after.json" - "$pay_body")"
expect_code "$code" 200 "POST /api/pay (restored)"
echo "PASS [3]: SRI + CSP on checkout, no alert while clean; after tampering payment.js/checkout/pay -> 503 and $((total_alerts - alerts1)) alerts recorded; normal again after restore."

echo "=== [4] Layer 4: member passwords are stored with a salted slow hash ==="
pw="lab-pw-${NONCE}"
email_a="lab.verify.${NONCE}.a@example.invalid"
email_b="lab.verify.${NONCE}.b@example.invalid"
for em in "$email_a" "$email_b"; do
  reg_body="{\"email\":\"${em}\",\"password\":\"${pw}\",\"full_name\":\"佐藤 花子\",\"postal_code\":\"000-0002\",\"address\":\"東京都サンプル区みほん町2-2-2\",\"phone\":\"090-0000-0029\"}"
  code="$(call POST /api/register "$TMP_DIR/reg.json" - "$reg_body")"
  expect_code "$code" 201 "POST /api/register ${em}"
done
login_body="{\"email\":\"${email_a}\",\"password\":\"${pw}\"}"
code="$(call POST /api/login "$TMP_DIR/login_a.json" - "$login_body")"
expect_code "$code" 200 "login with the registered password"
login_body="{\"email\":\"${email_a}\",\"password\":\"${pw}-wrong\"}"
code="$(call POST /api/login "$TMP_DIR/login_bad.json" - "$login_body")"
expect_code "$code" 401 "login with a wrong password"
login_body='{"email":"taro.yamada@example.invalid","password":"yamada-demo-pass"}'
code="$(call POST /api/login "$TMP_DIR/login_seed.json" - "$login_body")"
expect_code "$code" 200 "seed member login (taro.yamada)"
docker compose exec -T db pg_dump -U postgres -d lab_shop --data-only --column-inserts > "$TMP_DIR/dump.sql"
grep -q "$email_a" "$TMP_DIR/dump.sql" || fail "pg_dump does not contain the new member (dump failed?)"
python3 - "$TMP_DIR/dump.sql" "$pw" "$email_a" "$email_b" <<'PY'
import base64, hashlib, pathlib, re, sys
dump, pw, ea, eb = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"), sys.argv[2], sys.argv[3], sys.argv[4]
low = dump.lower()
for plain in (pw, "yamada-demo-pass", "sato-demo-pass", "suzuki-demo-pass"):
    if plain in dump:
        sys.exit(f"FAIL: plaintext password {plain!r} found in the database")
for algo in ("md5", "sha1", "sha256", "sha512"):
    if hashlib.new(algo, pw.encode()).hexdigest() in low:
        sys.exit(f"FAIL: unsalted {algo} of the password found in the database")
if base64.b64encode(pw.encode()).decode() in dump:
    sys.exit("FAIL: base64 of the password found in the database")
rows = {e: [l for l in dump.splitlines() if l.startswith("INSERT INTO public.members ") and f"'{e}'" in l] for e in (ea, eb)}
hashes = {}
for e, ls in rows.items():
    if len(ls) != 1:
        sys.exit(f"FAIL: expected one members row for {e}, got {len(ls)}")
    m = re.search(r"'(\$2[abxy]?\$1[0-9]\$[./A-Za-z0-9]{53})'", ls[0])
    if not m:
        sys.exit(f"FAIL: members row for {e} has no bcrypt hash (cost >= 10)")
    hashes[e] = m.group(1)
if hashes[ea] == hashes[eb]:
    sys.exit("FAIL: same password produced the same hash for two members (no per-member salt)")
seed = [l for l in dump.splitlines() if l.startswith("INSERT INTO public.members ") and "@example.invalid" in l and "lab.verify." not in l]
if len(seed) < 3 or not all(re.search(r"'\$2[abxy]?\$1[0-9]\$", l) for l in seed):
    sys.exit("FAIL: seed members are not stored as bcrypt hashes")
print("no plaintext / fast hash; bcrypt hashes differ for the same password; seed rows are bcrypt")
PY
echo "PASS [4]: registration and seed login work, wrong password -> 401, and the database holds only per-member bcrypt hashes."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
