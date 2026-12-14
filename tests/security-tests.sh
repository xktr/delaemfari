# ============================================================
#    Проверка защиты админ-панели: симуляция атак.
#    Запуск: bash tests/security-tests.sh  (из папки delaemfary)
#    Тесты идут по живому серверу server.js и проверяют:
#    - настройка закрывается после создания Owner;
#    - без входа API недоступно (401), прямые запросы не работают;
#    - CSRF без токена и с чужого origin отклоняются;
#    - лимит попыток входа и блокировка при переборе;
#    - 2FA обязательна (вход только пароль+код);
#    - роли: Editor не трогает чужие поля и безопасность;
#    - защита последнего Owner, блокировка пользователя убивает сессии;
#    - журнал аудита пишется и неизменяем извне;
#    - logout убивает сессию.
#    ============================================================ */
set -e
cd "$(dirname "$0")/.."
rm -rf .data && mkdir -p .data
PORT=8091 node server.js >/tmp/df-test-server.log 2>&1 &
SRV=$!
trap 'kill $SRV 2>/dev/null || true' EXIT
sleep 1
BASE=http://localhost:8091
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "  ✓ $1"; }
bad()  { FAIL=$((FAIL+1)); echo "  ✗ $1"; }
check(){ if [ "$2" = "$3" ]; then ok "$1 ($2)"; else bad "$1: ждали [$3], получили [$2]"; fi }

hdr() { sed -n 's/\r$//; /^'"$2"':/Ip' <<<"$1" | head -1 | sed 's/^[^:]*: *//'; }

echo "== 1. Первичная настройка =="
R=$(curl -s $BASE/api/setup); echo "$R" | grep -q '"needsSetup":true' && ok 'до настройки needsSetup=true' || bad 'needsSetup не true'
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST $BASE/api/setup -H 'Content-Type: application/json' -d '{"login":"owner","password":"12345678"}')
check 'слабый пароль отклонён' "$CODE" '400'
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST $BASE/api/login -d '{"login":"nobody","password":"x"}' -H 'Content-Type: application/json')
check 'вход без аккаунтов невозможен' "$CODE" '401'
SETUP=$(curl -s -X POST $BASE/api/setup -H 'Content-Type: application/json' -d '{"login":"owner","password":"Velvet-Horn-77"}')
echo "$SETUP" | grep -q '"ok":true' && ok 'владелец создан' || bad "создание владельца: $SETUP"
TOTP_SECRET=$(node -e "const j=JSON.parse(process.argv[1]); process.stdout.write(j.totp.secret)" "$SETUP")
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST $BASE/api/setup -H 'Content-Type: application/json' -d '{"login":"owner2","password":"Velvet-Horn-77"}')
check 'повторная настройка закрыта' "$CODE" '403'
R=$(curl -s $BASE/api/setup); echo "$R" | grep -q '"needsSetup":false' && ok 'needsSetup=false после настройки' || bad 'needsSetup не закрылся'

echo "== 2. Доступ без входа =="
for ep in "GET /api/config" "GET /api/users" "GET /api/security" "POST /api/password" "POST /api/totp"; do
  M=${ep% *}; U=${ep#* }
  CODE=$(curl -s -o /dev/null -w '%{http_code}' -X $M $BASE$U -H 'Content-Type: application/json' -d '{}')
  [ "$CODE" = "401" ] || [ "$CODE" = "403" ] && ok "$ep без входа → $CODE" || bad "$ep без входа → $CODE (ждём 401)"
done

echo "== 3. Вход: пароль, 2FA, блокировка перебора =="
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST $BASE/api/login -H 'Content-Type: application/json' -d '{"login":"owner","password":"wrong-pass-1"}')
check 'неверный пароль → 401' "$CODE" '401'
LOGIN1=$(curl -s -X POST $BASE/api/login -H 'Content-Type: application/json' -d '{"login":"owner","password":"Velvet-Horn-77"}')
echo "$LOGIN1" | grep -q '"need2fa":true' && ok 'пароль верен → требуется 2FA' || bad "нет 2FA: $LOGIN1"
TEMP=$(node -e "process.stdout.write(JSON.parse(process.argv[1]).temp||'')" "$LOGIN1")
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST $BASE/api/login -H 'Content-Type: application/json' -d "{\"temp\":\"$TEMP\",\"code\":\"000000\"}")
check 'неверный код 2FA → 401' "$CODE" '401'
TOTP_CODE=$(node -e "const {authenticator}=require('otplib'); process.stdout.write(authenticator.generate(process.argv[1]))" "$TOTP_SECRET")
R=$(curl -s -D /tmp/df-h1 -X POST $BASE/api/login -H 'Content-Type: application/json' -d "{\"temp\":\"$TEMP\",\"code\":\"$TOTP_CODE\"}")
COOKIE_FULL=$(grep -i '^set-cookie:' /tmp/df-h1 | sed 's/^[^:]*: *//' | tr -d '\r')
COOKIE=$(echo "$COOKIE_FULL" | sed 's/;.*//')
echo "$R" | grep -q '"role":"owner"' && ok 'вход с TOTP успешен' || bad "вход с TOTP: $R"
echo "$COOKIE_FULL" | grep -qi 'HttpOnly' && echo "$COOKIE_FULL" | grep -qi 'SameSite=Strict' && ok 'cookie: HttpOnly + SameSite=Strict' || bad "cookie: $COOKIE_FULL"

echo "== 4. CSRF =="
CSRF=$(curl -s -b "$COOKIE" $BASE/api/session | node -e "let d='';process.stdin.on('data',c=>d+=c).on('end',()=>process.stdout.write(JSON.parse(d).csrf||''))")
[ -n "$CSRF" ] && ok 'CSRF-токен выдан' || bad 'CSRF-токен не выдан'
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X PUT $BASE/api/config -b "$COOKIE" -H 'Content-Type: application/json' -d '{"prices":{"bi_led":"99999"}}')
check 'PUT без CSRF-токена → 403' "$CODE" '403'
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X PUT $BASE/api/config -b "$COOKIE" -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" -H 'Origin: https://evil.example' -d '{"prices":{"bi_led":"99999"}}')
check 'PUT с чужого origin → 403' "$CODE" '403'
R=$(curl -s -X PUT $BASE/api/config -b "$COOKIE" -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" -d '{"prices":{"bi_led":"24000","stekla":"6500"}}')
echo "$R" | grep -q '"ok":true' && ok 'PUT с токеном принят' || bad "PUT с токеном: $R"

echo "== 5. Повторная проверка и создание пользователей =="
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST $BASE/api/users -b "$COOKIE" -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" -d '{"login":"editor1","password":"Copper-Vale-42","role":"editor"}')
check 'создание юзера без повторной проверки → 403' "$CODE" '403'
curl -s -X POST $BASE/api/reauth -b "$COOKIE" -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" -d '{"password":"Velvet-Horn-77"}' | grep -q '"ok":true' && ok 'reauth открывает повышенный доступ' || bad 'reauth не сработал'
NEWU=$(curl -s -X POST $BASE/api/users -b "$COOKIE" -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" -d '{"login":"editor1","password":"Copper-Vale-42","role":"editor"}')
echo "$NEWU" | grep -q '"ok":true' && ok 'editor создан' || bad "создание editor: $NEWU"
EDITOR_SECRET=$(node -e "const j=JSON.parse(process.argv[1]); process.stdout.write(j.totp.secret||'')" "$NEWU")

echo "== 6. Роли: editor не может больше, чем разрешено =="
ED=$(curl -s -X POST $BASE/api/login -H 'Content-Type: application/json' -d '{"login":"editor1","password":"Copper-Vale-42"}')
ETEMP=$(node -e "process.stdout.write(JSON.parse(process.argv[1]).temp||'')" "$ED")
ECODE=$(node -e "const {authenticator}=require('otplib'); process.stdout.write(authenticator.generate(process.argv[1]))" "$EDITOR_SECRET")
curl -s -D /tmp/df-h2 -X POST $BASE/api/login -H 'Content-Type: application/json' -d "{\"temp\":\"$ETEMP\",\"code\":\"$ECODE\"}" >/dev/null
ECOOKIE=$(grep -i '^set-cookie:' /tmp/df-h2 | sed 's/^[^:]*: *//' | sed 's/;.*//' | tr -d '\r')
ECSRF=$(curl -s -b "$ECOOKIE" $BASE/api/session | node -e "let d='';process.stdin.on('data',c=>d+=c).on('end',()=>process.stdout.write(JSON.parse(d).csrf||''))")
[ -n "$ECSRF" ] && ok 'вход editor с 2FA' || bad 'editor не вошёл'
CODE=$(curl -s -o /dev/null -w '%{http_code}' $BASE/api/users -b "$ECOOKIE")
check 'editor: список пользователей → 403' "$CODE" '403'
CODE=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/api/security?type=audit" -b "$ECOOKIE")
check 'editor: журнал безопасности → 403' "$CODE" '403'
curl -s -X PUT $BASE/api/config -b "$ECOOKIE" -H 'Content-Type: application/json' -H "X-CSRF-Token: $ECSRF" -d '{"prices":{"bi_led":"1"},"about":{"lead":"НОВЫЙ"}}' | grep -q '"ok":true' && ok 'editor сохранил (сервер фильтрует поля)' || bad 'editor не смог сохранить'
R=$(curl -s $BASE/api/config -b "$ECOOKIE")
echo "$R" | grep -q 'НОВЫЙ' && ok 'editor изменил about (разрешено)' || bad 'editor: about не применился'
echo "$R" | grep -q '"bi_led":"1"' && bad 'editor СМОГ изменить цены (дыра!)' || ok 'editor не смог изменить цены (отброшено сервером)'

echo "== 7. Защита последнего владельца и блокировка =="
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE $BASE/api/users -b "$COOKIE" -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" -d '{"id":"'"$(curl -s $BASE/api/users -b "$COOKIE" | node -e "let d='';process.stdin.on('data',c=>d+=c).on('end',()=>{const u=JSON.parse(d).users.find(x=>x.role==='owner');process.stdout.write(u.id)})")"'"}')
check 'удаление последнего владельца → 400' "$CODE" '400'
EDID=$(curl -s $BASE/api/users -b "$COOKIE" | node -e "let d='';process.stdin.on('data',c=>d+=c).on('end',()=>{const u=JSON.parse(d).users.find(x=>x.login==='editor1');process.stdout.write(u.id)})")
R=$(curl -s -X PATCH $BASE/api/users -b "$COOKIE" -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" -d "{\"id\":\"$EDID\",\"action\":\"block\"}")
echo "$R" | grep -q '"ok":true' && ok 'владелец заблокировал editor' || bad "блокировка: $R"
CODE=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/api/config" -b "$ECOOKIE")
check 'сессия заблокированного editor отозвана → 401' "$CODE" '401'

echo "== 8. Журнал аудита =="
AUD=$(curl -s "$BASE/api/security?type=audit" -b "$COOKIE")
echo "$AUD" | grep -q 'setup.owner_created' && ok 'аудит пишется' || bad 'аудит пуст'
echo "$AUD" | grep -q 'user.blocked' && ok 'блокировка в аудите' || bad 'блокировки нет в аудите'
LOG=$(curl -s "$BASE/api/security?type=logins" -b "$COOKIE")
echo "$LOG" | grep -q '"success":true' && ok 'история входов есть' || bad 'история входов пуста'
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE "$BASE/api/security" -b "$COOKIE" -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" -d '{"action":"x"}')
check 'удаление записей аудита невозможно (нет метода) → 405' "$CODE" '405'

echo "== 9. Перебор: лимиты и блокировка =="
for i in 1 2 3 4 5 6; do
  CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST $BASE/api/login -H 'Content-Type: application/json' -d '{"login":"lockme","password":"nope-nope-'"$i"'"}')
done
check '6-я попытка после 5 неудач → 429' "$CODE" '429'

echo "== 10. Резервный код и выход =="
BACKUP=$(node -e "const j=JSON.parse(process.argv[1]); process.stdout.write(j.backupCodes[0])" "$SETUP")
L2=$(curl -s -X POST $BASE/api/login -H 'Content-Type: application/json' -d '{"login":"owner","password":"Velvet-Horn-77"}')
T2=$(node -e "process.stdout.write(JSON.parse(process.argv[1]).temp||'')" "$L2")
R=$(curl -s -D /tmp/df-h3 -X POST $BASE/api/login -H 'Content-Type: application/json' -d "{\"temp\":\"$T2\",\"code\":\"$BACKUP\"}")
echo "$R" | grep -q '"role":"owner"' && ok 'вход по резервному коду' || bad "резервный код: $R"
COOKIE2=$(grep -i '^set-cookie:' /tmp/df-h3 | sed 's/^[^:]*: *//' | sed 's/;.*//' | tr -d '\r')
CSRF2=$(curl -s -b "$COOKIE2" $BASE/api/session | node -e "let d='';process.stdin.on('data',c=>d+=c).on('end',()=>process.stdout.write(JSON.parse(d).csrf||''))")
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST $BASE/api/login -H 'Content-Type: application/json' -d "{\"temp\":\"$T2\",\"code\":\"$BACKUP\"}")
check 'повторное использование резервного кода → 401' "$CODE" '401'
curl -s -X POST $BASE/api/logout -b "$COOKIE2" -H "X-CSRF-Token: $CSRF2" | grep -q '"ok":true' && ok 'выход выполнен' || bad 'выход не сработал'
CODE=$(curl -s -o /dev/null -w '%{http_code}' $BASE/api/session -b "$COOKIE2")
check 'сессия после выхода мертва' "$CODE" '200'
R=$(curl -s $BASE/api/session -b "$COOKIE2")
echo "$R" | grep -q '"user":null' && ok 'после выхода — аноним' || bad "после выхода: $R"

echo
echo "ИТОГО: пройдено $PASS, ошибок $FAIL"
[ "$FAIL" = "0" ] && echo "ВСЕ ПРОВЕРКИ ЗАЩИТЫ ПРОЙДЕНЫ ✓" || { echo "ЕСТЬ ПРОБЛЕМЫ ✗"; exit 1; }
