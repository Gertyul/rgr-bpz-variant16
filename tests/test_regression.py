"""Регресійні тести РГР (варіант 16: CSRF та керування сесіями).

Кожен тест відтворює атаку й перевіряє, що її усунено. На вихідному коді DVWA
(стенд 127.0.0.1:4281) тести мають ПАДАТИ, на виправленому (127.0.0.1:4280) проходити.

    pytest -v                                   # виправлена ціль
    $env:DVWA_URL="http://127.0.0.1:4281"; pytest -v   # вихідна ціль (очікуються падіння)
"""
import hashlib
import os
import re
import sys
import time
from email.utils import parsedate_to_datetime

import pytest
import requests

sys.path.insert(0, os.path.dirname(__file__))
import dvwa_client as dc  # noqa: E402

B = dc.BASE


# ---------------------------------------------------------------- допоміжне
def jar_get(cookies, path, **kw):
    """GET із явним заголовком Cookie (без автоматичного cookie jar) та оновленням словника."""
    hdr = {"Cookie": "; ".join(f"{k}={v}" for k, v in cookies.items())}
    hdr.update(kw.pop("headers", {}))
    r = requests.get(B + path, headers=hdr, allow_redirects=False, **kw)
    for c in r.cookies:
        cookies[c.name] = c.value
    return r


def jar_post(cookies, path, data):
    hdr = {"Cookie": "; ".join(f"{k}={v}" for k, v in cookies.items())}
    r = requests.post(B + path, headers=hdr, data=data, allow_redirects=False)
    for c in r.cookies:
        cookies[c.name] = c.value
    return r


def logged_in(cookies):
    r = jar_get(dict(cookies), "/index.php")
    return r.status_code == 200 and "Logout" in r.text


@pytest.fixture(scope="session", autouse=True)
def _ready():
    dc.wait_ready()
    dc.setup_db()
    dc.reset_admin_password()
    yield
    dc.reset_admin_password()


@pytest.fixture
def fresh_password():
    dc.reset_admin_password()
    yield
    dc.reset_admin_password()


# ------------------------------------------------- V1. CSRF при зміні пароля
@pytest.mark.parametrize("level,referer", [
    ("low", "http://localhost:8081/csrf.html"),
    # Обхід перевірки Referer рівня medium: ім'я сервера міститься в шляху сторінки зловмисника.
    ("medium", "http://localhost:8081/127.0.0.1/csrf.html"),
])
def test_v1_csrf_without_token_blocked(level, referer, fresh_password):
    s = dc.login()
    dc.set_level(s, level)
    url = B + "/vulnerabilities/csrf/?password_new=attack1&password_conf=attack1&Change=Change"
    s.get(url, headers={"Referer": referer})
    assert not dc.can_login("attack1"), f"[{level}] пароль змінено запитом без токена: CSRF не усунено"
    assert dc.can_login(dc.ADMIN_PASS)


@pytest.mark.parametrize("level", ["low", "medium"])
def test_v1_legit_change_with_token_works(level, fresh_password):
    """Легітимна зміна пароля через форму (з токеном) має працювати."""
    s = dc.login()
    dc.set_level(s, level)
    page = s.get(B + "/vulnerabilities/csrf/")
    token = dc.get_token(page.text)
    assert token, "форма не містить анти-CSRF токена"
    r = s.get(B + "/vulnerabilities/csrf/",
              params={"password_new": "newpass1", "password_conf": "newpass1",
                      "Change": "Change", "user_token": token},
              headers={"Referer": B + "/vulnerabilities/csrf/"})
    assert "Password Changed." in r.text
    assert dc.can_login("newpass1")


# ------------------------------------------------------ V2. Фіксація сесії
def test_v2_session_fixation_blocked():
    planted = {}
    jar_get(planted, "/login.php")                  # зловмисник отримує неавтентифікований id
    fixed = planted["PHPSESSID"]

    victim = dict(planted)                           # той самий id «підкинуто» жертві
    r = jar_get(victim, "/login.php")
    jar_post(victim, "/login.php", {"username": dc.ADMIN_USER, "password": dc.ADMIN_PASS,
                                    "Login": "Login", "user_token": dc.get_token(r.text)})
    # Перевіряємо, що вхід справді вдався, інакше тест нічого не доводить.
    assert logged_in(victim), "вхід жертви не вдався: перевірка некоректна"
    assert victim["PHPSESSID"] != fixed, "після входу PHPSESSID не змінився"
    assert not logged_in({"PHPSESSID": fixed, "security": planted.get("security", "")}), \
        "початковий (підкинутий) ідентифікатор дає доступ до сесії admin"


# ------------------------------------------- V3. Передбачувані dvwaSession
def _predictable(v: str) -> bool:
    if re.fullmatch(r"\d+", v):
        n = int(v)
        return n < 10_000_000 or abs(n - time.time()) < 86_400   # лічильник або мітка часу
    small_md5 = {hashlib.md5(str(i).encode()).hexdigest() for i in range(0, 10_000)}
    return v in small_md5                                           # md5 від лічильника


@pytest.mark.parametrize("level", ["low", "medium", "high"])
def test_v3_weak_session_id_unpredictable(level):
    s = dc.login()
    dc.set_level(s, level)
    vals = []
    for _ in range(4):
        r = s.post(B + "/vulnerabilities/weak_id/", data={})
        v = r.cookies.get("dvwaSession")
        assert v, "cookie dvwaSession не встановлено"
        vals.append(v)
    assert len(set(vals)) == len(vals), f"[{level}] значення повторюються: {vals}"
    bad = [v for v in vals if _predictable(v)]
    assert not bad, f"[{level}] передбачувані значення: {bad}"


# ---------------------------------------- V4. Прапорці сесійної cookie
def test_v4_session_cookie_has_security_flags():
    s = requests.Session()
    r = s.get(B + "/login.php")
    r = s.post(B + "/login.php", data={"username": dc.ADMIN_USER, "password": dc.ADMIN_PASS,
                                       "Login": "Login", "user_token": dc.get_token(r.text)},
               allow_redirects=False)
    sess = [h for h in r.raw.headers.getlist("Set-Cookie") if h.startswith("PHPSESSID=")]
    assert sess, "сервер не встановив PHPSESSID під час входу"
    last = sess[-1].lower()
    assert "httponly" in last, "немає прапорця HttpOnly"
    assert "samesite=" in last, "немає прапорця SameSite"


# --------------------------------- V5. Цілісність cookie рівня безпеки
def test_v5_tampered_security_cookie_rejected():
    s = dc.login()
    dc.set_level(s, "impossible")
    cookies = {c.name: c.value for c in s.cookies}
    cookies["security"] = "low"                     # підробка: непідписане значення
    r = jar_get(cookies, "/security.php")
    assert "<em>low</em>" not in r.text, "сервер прийняв підроблену cookie 'security'"


# ------------------------------------------- V6. Стійкість анти-CSRF токена
def test_v6_csrf_token_not_reproducible():
    """Пробуємо відтворити токен як md5(uniqid()) у межах секунди з заголовка Date."""
    r = requests.get(B + "/login.php")
    tok = dc.get_token(r.text)
    assert tok
    sec = int(parsedate_to_datetime(r.headers["Date"]).timestamp())
    found = None
    for cand in (sec, sec - 1):
        prefix = f"{cand:08x}".encode()
        for usec in range(1_000_000):
            if hashlib.md5(prefix + f"{usec:05x}".encode()).hexdigest() == tok:
                found = f"{cand:08x}{usec:05x}"
                break
        if found:
            break
    assert found is None, f"токен відтворено перебором uniqid(): {found}"