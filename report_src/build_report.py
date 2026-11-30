# -*- coding: utf-8 -*-
"""Генератор звіту РГР (варіант 16) у .docx за ДСТУ 3008:2015.

Виклик:  COMMIT=<хеш> python report_src/build_report.py
Дані (тріаж, звіти сканерів, підсумки експлойтів) читаються з репозиторію.
"""
import json
import os

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_LINE_SPACING
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Mm, Pt, RGBColor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMMIT = os.environ.get("COMMIT", "").strip() or "(див. git log --oneline -1)"
REPO = "https://github.com/Gertyul/rgr-bpz-variant16"


def jload(p, d=None):
    fp = os.path.join(ROOT, p)
    return json.load(open(fp, encoding="utf-8")) if os.path.exists(fp) else d


tri_b = jload("scan/before/triage.json", {})
tri_a = jload("scan/after/triage.json", {})
before = jload("evidence/before/summary.json", {})
after = jload("evidence/after/summary.json", {})

VULNS = [
    dict(id="V1", name="Підробка міжсайтового запиту (CSRF) при зміні пароля адміністратора",
         cwe="CWE-352", owasp="A01:2021 Broken Access Control",
         cvss=8.1, sev="Високий", vec="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
         module="vulnerabilities/csrf (рівні low і medium)",
         desc="Форма зміни пароля обробляє запит методом GET і не перевіряє анти-CSRF токен та "
              "поточний пароль. На рівні low захисту немає взагалі; на рівні medium єдиною "
              "перевіркою є наявність імені сервера в заголовку Referer, що легко підробити, "
              "розмістивши ім'я сервера у шляху сторінки зловмисника. Автентифікований "
              "адміністратор, який відкриє сторонню сторінку, непомітно змінює свій пароль.",
         proof="Сторінка http://localhost:8081/csrf.html виконує навігацію верхнього рівня на "
               "/vulnerabilities/csrf/?password_new=...&Change=Change. На вразливому стенді сервер "
               "відповідає «Password Changed.», після чого вхід можливий лише з новим паролем. "
               "Для рівня medium обхід Referer підтверджено адресою "
               "http://localhost:8081/127.0.0.1/csrf.html. Доказ: evidence/before/V1_csrf.txt.",
         fix="До форми на всіх рівнях додано прихований анти-CSRF токен; обробники low.php та "
             "medium.php викликають checkToken() перед зміною пароля. На medium перевірка Referer "
             "залишена як додатковий, а не єдиний захист. Запит без дійсного токена відхиляється.",
         files="vulnerabilities/csrf/source/low.php, vulnerabilities/csrf/source/medium.php, vulnerabilities/csrf/index.php"),
    dict(id="V2", name="Фіксація сесії (session fixation)",
         cwe="CWE-384", owasp="A07:2021 Identification and Authentication Failures",
         cvss=6.8, sev="Середній", vec="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
         module="dvwa/includes/dvwaPage.inc.php (dvwa_start_session)",
         desc="На рівнях нижче impossible ідентифікатор сесії PHPSESSID не змінювався після "
              "автентифікації. Зловмисник, який нав'язав жертві відомий йому ідентифікатор, після "
              "її входу отримує автентифіковану сесію.",
         proof="Неавтентифікований PHPSESSID нав'язано жертві; після її успішного входу (що "
               "окремо підтверджено у протоколі) той самий ідентифікатор дає доступ до /index.php "
               "від імені admin. Доказ: evidence/before/V2_session_fixation.txt.",
         fix="Функція dvwa_start_session() завжди викликає session_regenerate_id(true) під час "
             "входу незалежно від рівня; старий ідентифікатор знищується і доступу не дає. "
             "Коректність доведено тим, що після виправлення вхід жертви лишається успішним, але "
             "нав'язаний ідентифікатор перестає діяти.",
         files="dvwa/dvwa/includes/dvwaPage.inc.php"),
    dict(id="V3", name="Передбачувані ідентифікатори у модулі Weak Session IDs",
         cwe="CWE-330", owasp="A07:2021 Identification and Authentication Failures",
         cvss=5.3, sev="Середній", vec="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
         module="vulnerabilities/weak_id (рівні low/medium/high)",
         desc="Cookie dvwaSession формувалася послідовним лічильником (low), значенням time() "
              "(medium) або md5(лічильник) (high) — усі варіанти передбачувані. Важливо: у DVWA "
              "саме ця cookie не використовується для автентифікації (її виконує PHPSESSID), тому "
              "безпосередній вплив обмежений; знахідка стосується небезпечного шаблону генерації "
              "ідентифікаторів, який у реальній системі призвів би до захоплення сесій.",
         proof="П'ять послідовних запитів повертають dvwaSession = 1,2,3,4,5; наступне значення "
               "тривіально передбачається. Доказ: evidence/before/V3_weak_session_id.txt.",
         fix="На всіх трьох рівнях значення формується як bin2hex(random_bytes(16)) — 128 біт "
             "ентропії; додано прапорці HttpOnly/SameSite.",
         files="vulnerabilities/weak_id/source/{low,medium,high}.php"),
    dict(id="V4", name="Сесійна cookie без прапорців HttpOnly та SameSite",
         cwe="CWE-1004", owasp="A05:2021 Security Misconfiguration",
         cvss=7.1, sev="Високий", vec="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N",
         module="dvwa/includes/dvwaPage.inc.php (dvwa_start_session)",
         desc="Нижче рівня impossible cookie PHPSESSID встановлювалася без HttpOnly та SameSite, "
              "тому її значення можна прочитати через XSS (document.cookie) і передати міжсайтово.",
         proof="Відбитий XSS у модулі xss_r виводить document.cookie, що містить PHPSESSID; "
               "заголовок Set-Cookie не має прапорців. Доказ: evidence/before/V4_cookie_flags.txt, "
               "знімок V4_xss_cookie.png.",
         fix="dvwa_start_session() встановлює httponly=true і samesite=Lax для всіх рівнів; "
             "значення cookie більше не доступне з JavaScript.",
         files="dvwa/dvwa/includes/dvwaPage.inc.php"),
    dict(id="V5", name="Рівень безпеки визначається cookie без контролю цілісності",
         cwe="CWE-602", owasp="A04:2021 Insecure Design",
         cvss=4.3, sev="Середній", vec="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
         module="dvwa/includes/dvwaPage.inc.php (dvwaSecurityLevelGet/Set)",
         desc="Рівень безпеки застосунку зберігався у звичайній cookie 'security' без контролю "
              "цілісності. У самому DVWA будь-який автентифікований користувач і так змінює рівень "
              "через security.php, тому підвищення привілеїв тут немає; проблема — архітектурна: "
              "рішення довіряється неперевіреним даним клієнта, що в реальному застосунку "
              "(де рівень недоступний користувачеві) дало б обхід авторизації.",
         proof="Ручна заміна cookie на security=low повертала сервер на рівень low навіть після "
               "встановлення impossible. Доказ: evidence/before/V5_security_cookie.txt.",
         fix="Значення cookie підписується HMAC-SHA256 на серверному секреті. dvwaSecurityLevelGet() "
             "приймає лише cookie з дійсним підписом; підробка відкочується до рівня impossible. "
             "Вшитого секрету в коді немає: якщо DVWA_COOKIE_SECRET не задано, секрет генерується "
             "випадково (random_bytes) і зберігається поза веб-коренем.",
         files="dvwa/dvwa/includes/dvwaPage.inc.php"),
    dict(id="V6", name="Передбачуваний анти-CSRF токен md5(uniqid())",
         cwe="CWE-330", owasp="A07:2021 Identification and Authentication Failures",
         cvss=6.8, sev="Середній", vec="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
         module="dvwa/includes/dvwaPage.inc.php (generateSessionToken)",
         desc="Анти-CSRF токен обчислювався як md5(uniqid()). uniqid() детермінований і залежить "
              "від часу з мікросекундами, тому токен перебирається повним пошуком у межах секунди.",
         proof="За токеном зі сторінки входу та заголовком Date відтворено значення uniqid() "
               "повним перебором 10^6 мікросекунд приблизно за 0,5 с (evidence/before/V6_csrf_token.txt).",
         fix="generateSessionToken() формує токен як bin2hex(random_bytes(32)) — 256 біт ентропії.",
         files="dvwa/dvwa/includes/dvwaPage.inc.php"),
]

# ----------------------------- форматування ДСТУ -----------------------------
doc = Document()
st = doc.styles["Normal"]
st.font.name = "Times New Roman"
st.font.size = Pt(14)
st.element.rPr.rFonts.set(qn("w:eastAsia"), "Times New Roman")
st.paragraph_format.line_spacing_rule = WD_LINE_SPACING.ONE_POINT_FIVE
st.paragraph_format.space_after = Pt(0)

sec = doc.sections[0]
sec.page_height, sec.page_width = Mm(297), Mm(210)
sec.left_margin, sec.right_margin = Mm(25), Mm(10)
sec.top_margin, sec.bottom_margin = Mm(20), Mm(20)

cur = [0]
figc, tblc = {}, {}


def _f(run, size=14, bold=False, italic=False, mono=False, color=None):
    run.font.name = "Courier New" if mono else "Times New Roman"
    run._element.rPr.rFonts.set(qn("w:eastAsia"), run.font.name)
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.italic = italic
    if color:
        run.font.color.rgb = color


def para(text="", align="just", bold=False, italic=False, size=14, indent=True, mono=False):
    p = doc.add_paragraph()
    p.alignment = {"just": WD_ALIGN_PARAGRAPH.JUSTIFY, "center": WD_ALIGN_PARAGRAPH.CENTER,
                   "left": WD_ALIGN_PARAGRAPH.LEFT, "right": WD_ALIGN_PARAGRAPH.RIGHT}[align]
    if indent and align == "just":
        p.paragraph_format.first_line_indent = Cm(1.25)
    if text:
        _f(p.add_run(text), size, bold, italic, mono)
    return p


def h1(text):
    cur[0] += 1
    figc[cur[0]] = 0
    tblc[cur[0]] = 0
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(12)
    p.paragraph_format.space_after = Pt(6)
    p.paragraph_format.keep_with_next = True
    _f(p.add_run(f"{cur[0]} {text.upper()}"), 14, bold=True)


def h2(num, text):
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(10)
    p.paragraph_format.space_after = Pt(4)
    p.paragraph_format.keep_with_next = True
    _f(p.add_run(f"{num} {text}"), 14, bold=True)


def center_h(text):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_after = Pt(6)
    _f(p.add_run(text.upper()), 14, bold=True)


def bullet(text):
    p = doc.add_paragraph(style="List Bullet")
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    p.paragraph_format.line_spacing_rule = WD_LINE_SPACING.ONE_POINT_FIVE
    _f(p.add_run(text), 14)


def figure(path, caption, w=15.5):
    ch = cur[0]
    figc[ch] = figc.get(ch, 0) + 1
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(6)
    full = os.path.join(ROOT, path)
    if os.path.exists(full):
        p.add_run().add_picture(full, width=Cm(w))
    cap = doc.add_paragraph()
    cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
    cap.paragraph_format.space_after = Pt(6)
    _f(cap.add_run(f"Рисунок {ch}.{figc[ch]} - {caption}"), 14)


def table(headers, rows, caption, widths=None, font=11):
    ch = cur[0]
    tblc[ch] = tblc.get(ch, 0) + 1
    cap = doc.add_paragraph()
    cap.paragraph_format.space_before = Pt(6)
    _f(cap.add_run(f"Таблиця {ch}.{tblc[ch]} - {caption}"), 14)
    t = doc.add_table(rows=1, cols=len(headers))
    t.style = "Table Grid"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, hh in enumerate(headers):
        c = t.rows[0].cells[i]
        c.paragraphs[0].alignment = WD_ALIGN_PARAGRAPH.CENTER
        _f(c.paragraphs[0].add_run(hh), font, bold=True)
    for row in rows:
        cells = t.add_row().cells
        for i, val in enumerate(row):
            pp = cells[i].paragraphs[0]
            pp.paragraph_format.line_spacing_rule = WD_LINE_SPACING.SINGLE
            _f(pp.add_run(str(val)), font)
    if widths:
        for row in t.rows:
            for i, w in enumerate(widths):
                row.cells[i].width = Cm(w)
    doc.add_paragraph().paragraph_format.space_after = Pt(2)


def code(text, size=9):
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Cm(0.4)
    p.paragraph_format.line_spacing_rule = WD_LINE_SPACING.SINGLE
    for ln in text.split("\n"):
        _f(p.add_run(ln + "\n"), size, mono=True)


def page_break():
    doc.add_page_break()


# -------- нумерація сторінок у колонтитулі (з 2-ї сторінки) --------
def add_page_numbers():
    footer = sec.footer
    p = footer.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run()
    fld1 = OxmlElement("w:fldChar"); fld1.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText"); instr.set(qn("xml:space"), "preserve"); instr.text = "PAGE"
    fld2 = OxmlElement("w:fldChar"); fld2.set(qn("w:fldCharType"), "end")
    run._r.append(fld1); run._r.append(instr); run._r.append(fld2)
    _f(run, 12)


add_page_numbers()


# =============================== ТИТУЛЬНИЙ АРКУШ ===============================
def c(text, bold=False, size=14, before=0, after=0):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(before)
    p.paragraph_format.space_after = Pt(after)
    _f(p.add_run(text), size, bold=bold)


c("Міністерство освіти і науки України")
c("Національний технічний університет України")
c("«Київський політехнічний інститут імені Ігоря Сікорського»")
c("Факультет інформатики та обчислювальної техніки", size=12, after=4)
c("Кафедра обчислювальної техніки", size=12, after=56)
c("РОЗРАХУНКОВО-ГРАФІЧНА РОБОТА", bold=True, size=16, after=6)
c("з дисципліни «Безпека програмного забезпечення»", size=14, after=6)
c("Наскрізний аудит захищеності веб-застосунку DVWA", bold=True, size=14, after=2)
c("Варіант 16 - профіль: CSRF та керування сесіями", size=14, after=80)
p = doc.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
_f(p.add_run("Виконав: Пята Богдан"), 14)
p = doc.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
_f(p.add_run("студент групи ІП-35"), 14)
p = doc.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
p.paragraph_format.space_before = Pt(18)
_f(p.add_run("Перевірив: ________________________"), 14)
p = doc.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
_f(p.add_run("(посада, прізвище та ініціали)"), 12, italic=True)
c("Київ - 2026", before=110)
page_break()

# =================================== ЗМІСТ ===================================
center_h("Зміст")
for item in ["Вступ", "1 Опис системи та модель загроз",
             "2 Автоматизований аналіз захищеності", "3 Ручна перевірка та підтвердження вразливостей",
             "4 Усунення вразливостей і регресійне тестування",
             "5 Рекомендації та план усунення залишкових ризиків", "Висновки", "Перелік посилань",
             "Додаток А. Лістинги ключових виправлень",
             "Додаток Б. Регресійні тести та результати прогону",
             "Додаток В. Витяги зі звітів сканування"]:
    pp = doc.add_paragraph()
    _f(pp.add_run(item), 14)
page_break()

# =================================== ВСТУП ===================================
center_h("Вступ")
para("Метою розрахунково-графічної роботи є набуття цілісного досвіду аудиту захищеності "
     "програмного застосунку: від побудови моделі загроз до підтвердження вразливостей, їх "
     "усунення та документування результатів у формі професійного звіту.")
para("Об'єкт аудиту за варіантом 16 - навчальний навмисно вразливий застосунок DVWA (Damn "
     "Vulnerable Web Application) на технології PHP; профіль аудиту - підробка міжсайтових запитів "
     "(CSRF) та керування сесіями. Застосунок розгорнуто у власному ізольованому середовищі на базі "
     "Docker Compose; він доступний лише на петльовому інтерфейсі 127.0.0.1, а база даних винесена "
     "в окрему внутрішню мережу без маршруту назовні.")
para("Для демонстрації стану «до» і «після» в одному середовищі піднято два екземпляри цілі: "
     "вихідний (невиправлений) DVWA на порту 4281, зібраний безпосередньо з офіційного репозиторію "
     "на фіксованому коміті, та виправлений на порту 4280. Це дозволяє наживо показати експлуатацію "
     "на вразливому стенді та її відсутність на виправленому, а також запускати однакові "
     "експлойти й регресійні тести проти обох цілей.")
para("Обсяг і межі оцінювання (scope): аудит охоплює виключно власні розгорнуті цілі в межах "
     "зазначеного профілю. Жодні сторонні або робочі системи не досліджувалися. Усі дані синтетичні.")
para("Використані інструменти: Docker 29; статичний аналіз (SAST) - Semgrep (набори p/php, "
     "p/security-audit та власне правило); сканування секретів - gitleaks; аналіз складу ПЗ та "
     "конфігурації (SCA) - Trivy (сканування зібраного образу та генерація SBOM у форматі CycloneDX); "
     "динамічна перевірка й регресія - Python 3 (requests, pytest); браузер Microsoft Edge через "
     "Playwright для знімків екрана.")
para(f"Код, що відповідає цьому звіту, розміщено в репозиторії {REPO}; стан роботи фіксує коміт "
     f"{COMMIT}.")
page_break()

# ===================== РОЗДІЛ 1. МОДЕЛЬ ЗАГРОЗ =====================
h1("Опис системи та модель загроз")
h2("1.1", "Опис системи та архітектура стенда")
para("DVWA - навчальний веб-застосунок мовою PHP із навмисно внесеними вразливостями різних класів. "
     "Стенд складається з контейнерів: виправлений веб-застосунок (Apache + PHP 8) на порту 4280, "
     "вихідний вразливий екземпляр на порту 4281, окремі бази даних MariaDB для кожного та "
     "допоміжний «сайт зловмисника» (nginx на іншому походженні, порт 8081) для демонстрації "
     "міжсайтових атак. Веб-застосунки опубліковано лише на 127.0.0.1, бази - у внутрішній мережі "
     "backend без доступу до зовнішньої мережі.")
para("Активи системи: облікові записи та хеші паролів користувачів (сховище D1), сесійний стан і "
     "анти-CSRF токени (сховище D2), а також конфіденційність і цілісність дій автентифікованого "
     "адміністратора. Основні суб'єкти: адміністратор (E1) та зловмисник, що контролює сторонній "
     "сайт (E2).")
h2("1.2", "Діаграма потоків даних і межі довіри")
para("На рисунку 1.1 наведено діаграму потоків даних (DFD) із позначеними межами довіри: браузер "
     "користувача, сервер застосунку (Docker) та внутрішня мережа бази даних. Перетини меж довіри - "
     "ключові точки для аналізу загроз.")
figure("report_src/dfd.png", "Діаграма потоків даних стенда DVWA з межами довіри")
h2("1.3", "Застосування методики STRIDE")
para("Методику STRIDE застосовано до кожного елемента DFD (зовнішні сутності E1, E2; процеси P1, P2; "
     "сховища D1, D2) та до кожного потоку даних. Для кожного елемента розглянуто всі шість категорій "
     "STRIDE, зокрема відмову в обслуговуванні (DoS). Результати зведено в таблиці 1.1; загрози, "
     "відібрані для ручної перевірки в межах профілю (CSRF та керування сесіями), позначено "
     "ідентифікаторами V1-V6.")
stride = [
    ["E1 Адміністратор", "S", "Крадіжка/нав'язування сесійної cookie, видавання себе за адміністратора", "V2"],
    ["E1 Адміністратор", "R", "Відсутність журналу дій ускладнює заперечення змін", "-"],
    ["E2 Сайт зловмисника", "T", "Міжсайтова зміна стану (пароля) без токена", "V1"],
    ["Потік 1 E1->P1", "T", "Підробка параметрів запиту (CSRF, маніпуляція cookie)", "V1,V5"],
    ["Потік 1 E1->P1", "I", "Перехоплення cookie без HttpOnly/SameSite через XSS", "V4"],
    ["Потік 2 P1->E1", "I", "Розкриття передбачуваних ідентифікаторів у відповіді", "V3"],
    ["P1 Веб-застосунок", "S", "Передбачуваний анти-CSRF токен md5(uniqid())", "V6"],
    ["P1 Веб-застосунок", "D", "Вичерпання ресурсів масовими запитами (немає обмеження частоти)", "-"],
    ["P2 Автентифікація", "E", "Пониження рівня безпеки підміною cookie 'security'", "V5"],
    ["P2 Автентифікація", "T", "Фіксація сесії: повторне використання ідентифікатора", "V2"],
    ["D1 MariaDB", "T", "SQL-ін'єкція у супутніх модулях (поза профілем)", "-"],
    ["D1 MariaDB", "D", "Важкі запити/вичерпання з'єднань БД", "-"],
    ["D2 Сховище сесій", "I", "Передбачення чинного ідентифікатора сесії", "V3"],
    ["Потік 5 P1->D1", "R", "Зміна облікових даних без запису в журнал", "-"],
]
table(["Елемент / потік", "STRIDE", "Загроза", "ID"], stride,
      "Модель загроз STRIDE за елементами DFD", widths=[4.2, 1.6, 8.3, 1.4], font=10.5)
para("Пріоритетним категоріям профілю - Spoofing (S) і Tampering (T) - приділено поглиблену увагу: "
     "саме вони дають більшість підтверджених загроз (V1, V2, V5, V6). Категорія DoS розглянута, але "
     "для навчального локального стенда визнана неактуальною і до усунення не включена.")
h2("1.4", "Реєстр ризиків")
para("Загрози, відібрані для ручної перевірки, оцінено за CVSS 3.1 із наведенням повного вектора. "
     "Базові оцінки обчислено за стандартною формулою. Реєстр - у таблиці 1.2.")
reg = [[v["id"], v["name"], v["cwe"], f"{v['cvss']:.1f}", v["sev"]] for v in VULNS]
table(["ID", "Загроза", "CWE", "CVSS", "Рівень"], reg, "Реєстр ризиків", widths=[1.0, 7.8, 1.8, 1.3, 2.3], font=10.5)
table(["ID", "Вектор CVSS 3.1"], [[v["id"], v["vec"]] for v in VULNS],
      "Вектори CVSS 3.1 для ризиків реєстру", widths=[1.2, 13.0], font=10)
para("Переоцінка порівняно з попередньою редакцією: V3 знижено з високого до середнього рівня, бо "
     "cookie dvwaSession у DVWA не використовується для автентифікації (її виконує PHPSESSID), тому "
     "безпосередній вплив обмежений; V5 знижено, оскільки рівень безпеки будь-який автентифікований "
     "користувач і так змінює через security.php, тож підвищення привілеїв немає - загроза "
     "архітектурна (довіра до даних клієнта).")
page_break()

# ===================== РОЗДІЛ 2. АВТОМАТИЗОВАНИЙ АНАЛІЗ =====================
h1("Автоматизований аналіз захищеності")
h2("2.1", "Конфігурація інструментів")
para("Автоматизований аналіз виконано трьома категоріями інструментів. Статичний аналіз (SAST) - "
     "Semgrep із наборами p/php та p/security-audit, доповненими власним правилом. Аналіз складу ПЗ "
     "та конфігурації (SCA) - Trivy: сканування зібраного образу на вразливі системні пакети та "
     "генерація SBOM (CycloneDX), а також перевірка конфігурації Dockerfile. Сканування секретів - "
     "gitleaks. Команди запуску та повні звіти наведено в каталозі scan/ репозиторію й у додатку В.")
code("semgrep scan --config p/php --config p/security-audit --config security/rules \\\n"
     "       --json -o scan/after/semgrep.json dvwa\n"
     "trivy image --scanners vuln --format json -o scan/after/trivy_image.json rgr16/dvwa:local\n"
     "trivy image --format cyclonedx -o scan/after/sbom.cdx.json rgr16/dvwa:local\n"
     "gitleaks detect --source=dvwa --no-git --report-format json --report-path scan/after/gitleaks.json")
h2("2.2", "Власне правило статичного аналізу")
para("Для профілю варіанта розроблено власне правило Semgrep (security/rules/insecure_session.yml). "
     "Правило predictable-token-from-uniqid виявляє формування токенів чи ідентифікаторів на основі "
     "md5(uniqid())/sha1(uniqid()) (CWE-330), а insecure-cookie-flags - встановлення cookie без "
     "прапорців безпеки. До виправлення правило дало дві знахідки (dvwaPage.inc.php та weak_id/high.php), "
     "після виправлення - жодної.")
h2("2.3", "Аналіз складу ПЗ (SCA) і SBOM")
para("Сканування зібраного образу Trivy виявило велику кількість відомих вразливостей у системних "
     "пакетах базового образу php:8-apache (Debian). У вихідному образі - 1609 записів (2 критичних, "
     "108 високого рівня, 496 середнього, 953 низького, 50 невизначених). Приклади критичних: "
     "CVE-2026-6653 (libxml2), CVE-2026-60002 (openssh-client). Згенеровано SBOM у форматі CycloneDX "
     "(229 компонентів, scan/after/sbom.cdx.json). У виправленому образі застосовано apt-get upgrade, "
     "що усунуло частину знахідок (108->107 високого рівня); решта потребує оновлення базового образу, "
     "що винесено до плану усунення (розділ 5). Перевірка конфігурації Dockerfile дала чотири "
     "зауваження, зокрема запуск від root (DS-0002) та відсутність HEALTHCHECK (DS-0026).")
h2("2.4", "Зведення знахідок і тріаж")
para("Знахідки всіх інструментів зведено й піддано тріажу: для кожної визначено, істинна вона (TP) "
     "чи хибнопозитивна (FP), з конкретним обґрунтуванням. Повна таблиця - scan/before/triage.csv. "
     "Узагальнення - у таблиці 2.1.")
bt = tri_b.get("by_tool", {})
trows = [[k, d.get("TP", 0) + d.get("FP", 0), d.get("TP", 0), d.get("FP", 0)] for k, d in bt.items()]
trows.append(["Разом", tri_b.get("total", 0), tri_b.get("TP", 0), tri_b.get("FP", 0)])
table(["Інструмент / категорія", "Знахідок", "TP", "FP"], trows,
      "Зведення знахідок автоматизованого аналізу та тріаж (стан «до»)", widths=[7.4, 2.4, 2.4, 2.4])
para("Приклади тріажу з обґрунтуванням (не шаблонним). Хибнопозитивні: чотири знахідки tainted-exec "
     "у exec/source/impossible.php - кожен октет IP перевіряється is_numeric, тому ін'єкція команд "
     "неможлива; знахідка tainted-filename у instructions.php:26 - параметр doc обирається з білого "
     "списку (array_key_exists), спробу обходу ../etc/passwd перевірено вручну й вона не читає файл; "
     "знахідки у view_source.php, view_source_all.php, view_help.php - шлях будується як "
     "vulnerabilities/<id>/source/<level>.php у межах кореня, обхід каталогу не досягається; знахідка "
     "gitleaks у csrf/help/help.php - приклад токена в тексті довідки, а не дійсний секрет. Істинні: "
     "знахідки tainted-sql-string у модулях sqli/sqli_blind (підтверджена SQL-ін'єкція), tainted-exec "
     "у exec (рівні low/medium/high), phpinfo-use, echoed-request, обидві знахідки власного правила та "
     "15 відібраних вразливих пакетів образу.")
para("Для усунення в межах профілю варіанта відібрано шість вразливостей класу CSRF та керування "
     "сесіями (розділ 3); решту істинних знахідок інших класів задокументовано як залишкові ризики "
     "(розділ 5).")
page_break()

# ===================== РОЗДІЛ 3. РУЧНА ПЕРЕВІРКА =====================
h1("Ручна перевірка та підтвердження вразливостей")
para("Нижче наведено шість вразливостей профілю варіанта 16, підтверджених ручною перевіркою на "
     "вразливому стенді (127.0.0.1:4281). Для кожної вказано опис, доказ експлуатованості, оцінку за "
     "CVSS 3.1 та ідентифікатор CWE. Усі дії виконувалися виключно над власними розгорнутими цілями.")
fig_map = {
    "V1": ("evidence/before/V1_csrf_result.png", "V1: «Password Changed.» на вразливому стенді після міжсайтового запиту"),
    "V3": ("evidence/before/V3_weak_id.png", "V3: послідовні значення dvwaSession"),
    "V4": ("evidence/before/V4_xss_cookie.png", "V4: читання document.cookie (PHPSESSID) через відбитий XSS"),
}
for i, v in enumerate(VULNS, 1):
    h2(f"3.{i}", f"{v['id']}. {v['name']}")
    para(f"Класифікація: {v['cwe']}; {v['owasp']}. Оцінка CVSS 3.1: {v['cvss']:.1f} ({v['sev']}). "
         f"Вектор: {v['vec']}.")
    para(f"Розташування: {v['module']}.")
    para("Опис. " + v["desc"])
    para("Доказ експлуатованості. " + v["proof"])
    if v["id"] in fig_map:
        figure(*fig_map[v["id"]])
page_break()

# ===================== РОЗДІЛ 4. УСУНЕННЯ =====================
h1("Усунення вразливостей і регресійне тестування")
h2("4.1", "Внесені виправлення")
para("Для кожної підтвердженої вразливості розроблено виправлення у вихідному коді DVWA; зміни "
     "позначено коментарем «РГР-ВИПРАВЛЕННЯ». Ключові лістинги - у додатку А.")
for v in VULNS:
    para(f"{v['id']}. {v['fix']} Файли: {v['files']}.")
h2("4.2", "Регресійні тести, що падають на вразливому коді")
para("Для закріплення виправлень розроблено набір із 11 регресійних тестів (tests/test_regression.py, "
     "pytest). Кожен тест відтворює відповідну атаку й стверджує, що її усунено, а тести для V1 "
     "додатково перевіряють, що легітимна зміна пароля з токеном працює. Тести навмисно сформульовано "
     "так, щоб вони ПАДАЛИ на вихідному вразливому стенді (4281) і ПРОХОДИЛИ на виправленому (4280) - "
     "це доводить, що вони дійсно виявляють дефект, а не лише формальні властивості. Зокрема, тест V6 "
     "не обмежується перевіркою довжини токена, а намагається відтворити його перебором uniqid() і "
     "падає на старому коді з md5(uniqid()); тест V2 спершу переконується, що вхід жертви успішний, і "
     "лише тоді перевіряє недійсність нав'язаного ідентифікатора.")
table(["Ціль", "Результат pytest"], [["127.0.0.1:4280 (виправлена)", "11 passed"],
      ["127.0.0.1:4281 (вихідна, вразлива)", "11 failed"]],
      "Результати регресії на двох цілях", widths=[8.0, 6.5])
h2("4.3", "Повторний прогін і різниця «до/після»")
para("Експлойти та інструменти повторно прогнано. У таблиці 4.2 зіставлено стан кожної вразливості "
     "за результатами динамічної перевірки на двох стендах (EXPLOITED - відтворено на 4281, BLOCKED - "
     "заблоковано на 4280).")
cmp = [[v["id"], v["name"], before.get(v["id"], "-"), after.get(v["id"], "-")] for v in VULNS]
table(["ID", "Вразливість", "4281 (до)", "4280 (після)"], cmp,
      "Порівняння стану вразливостей до та після виправлення", widths=[1.0, 8.5, 2.5, 2.5], font=10.5)
para(f"Власне правило Semgrep до виправлення давало 2 знахідки, після - 0. Загальна кількість "
     f"істинних знахідок статичного аналізу (Semgrep) зменшилася відповідно до усунення дефектів "
     f"профілю; знахідки інших класів поза обсягом виправлення залишилися й задокументовані як "
     f"залишкові ризики. Загальний тріаж: до - {tri_b.get('total',0)} знахідок "
     f"({tri_b.get('TP',0)} TP / {tri_b.get('FP',0)} FP), після - {tri_a.get('total',0)} "
     f"({tri_a.get('TP',0)} TP / {tri_a.get('FP',0)} FP).")
para("На рисунку 4.1 показано сторінку CSRF на виправленому стенді: міжсайтовий запит без токена "
     "відхилено, повідомлення «CSRF token is incorrect», а «Password Changed.» відсутнє (пор. рис. 3.1).")
figure("evidence/after/V1_csrf_result.png", "V1 після виправлення: зміну пароля без токена заблоковано")
page_break()

# ===================== РОЗДІЛ 5. РЕКОМЕНДАЦІЇ =====================
h1("Рекомендації та план усунення залишкових ризиків")
h2("5.1", "Загальні рекомендації")
bullet("Застосовувати анти-CSRF токени та перевірку SameSite для всіх операцій, що змінюють стан; "
       "не покладатися на перевірку Referer як єдиний захист.")
bullet("Регенерувати ідентифікатор сесії під час автентифікації та зміни привілеїв; встановлювати "
       "прапорці HttpOnly, Secure і SameSite для сесійних cookie.")
bullet("Формувати токени й ідентифікатори лише криптографічно стійким генератором (random_bytes).")
bullet("Рішення авторизації приймати на сервері; дані від клієнта захищати контролем цілісності "
       "(підпис) або зберігати в серверній сесії; секрети не вшивати в код.")
bullet("Регулярно оновлювати базовий образ і залежності (SCA у CI); не запускати контейнер від root.")
bullet("Вести журнал змін облікових даних і привілеїв (протидія Repudiation).")
h2("5.2", "План усунення залишкових ризиків")
plan = [
    ["1", "Вразливі системні пакети базового образу (2 крит., 108 вис.)", "Високий", "Оновити базовий образ, перезібрати, SCA-гейт у CI", "Короткостроково"],
    ["2", "SQL-ін'єкції у модулях sqli, sqli_blind", "Високий", "Параметризовані запити", "Короткостроково"],
    ["3", "Ін'єкції команд ОС (exec)", "Високий", "Валідація вводу, уникнення shell_exec", "Короткостроково"],
    ["4", "Відбитий і збережений XSS", "Середній", "Екранування виводу, CSP", "Середньостроково"],
    ["5", "Конфігурація Dockerfile (root, HEALTHCHECK)", "Середній", "USER www-data, HEALTHCHECK", "Середньостроково"],
]
table(["№", "Залишковий ризик", "Пріоритет", "Захід", "Термін"], plan,
      "План усунення залишкових ризиків", widths=[0.8, 6.0, 2.0, 4.2, 2.5], font=10.5)
page_break()

# =================================== ВИСНОВКИ ===================================
center_h("Висновки")
para("У розрахунково-графічній роботі виконано наскрізний аудит захищеності навчального веб-застосунку "
     "DVWA за варіантом 16 (профіль - CSRF та керування сесіями) в ізольованому середовищі Docker. Для "
     "коректного порівняння стану «до» і «після» піднято два екземпляри цілі - вихідний вразливий та "
     "виправлений.")
para("Побудовано модель загроз: діаграму потоків даних із межами довіри, таблицю STRIDE за кожним "
     "елементом і потоком (усі шість категорій, зокрема DoS) та реєстр ризиків із повними векторами "
     f"CVSS 3.1. Виконано автоматизований аналіз трьома категоріями інструментів; зведено "
     f"{tri_b.get('total',0)} знахідок, з яких {tri_b.get('TP',0)} істинних і {tri_b.get('FP',0)} "
     "хибнопозитивних, із конкретним обґрунтуванням кожного вердикту. Виконано аналіз складу ПЗ "
     "образу із SBOM та власне правило Semgrep.")
para("Ручною перевіркою підтверджено шість вразливостей класу CSRF та керування сесіями; оцінки CVSS "
     "переглянуто в бік реалістичності (V3 і V5 знижено). Для кожної наведено доказ експлуатованості "
     "на вразливому стенді.")
para("Усі шість вразливостей усунено у коді; виправлення закріплено 11 регресійними тестами, які "
     "проходять на виправленій цілі й падають на вразливій, що доводить їх дієвість. Повторний прогін "
     "підтвердив зміну стану всіх вразливостей з EXPLOITED на BLOCKED; CSRF закрито на рівнях low і "
     "medium; вшитий резервний секрет вилучено. Сформульовано рекомендації та план усунення залишкових "
     "ризиків; налаштовано конвеєр CI. Мету роботи досягнуто, усі завдання виконано.")
page_break()

# =================================== ПОСИЛАННЯ ===================================
center_h("Перелік посилань")
refs = [
    "OWASP Foundation. OWASP Top 10:2021. URL: https://owasp.org/Top10/.",
    "The MITRE Corporation. Common Weakness Enumeration (CWE). URL: https://cwe.mitre.org/.",
    "FIRST. Common Vulnerability Scoring System v3.1: Specification. URL: https://www.first.org/cvss/v3.1/specification-document.",
    "Shostack A. Threat Modeling: Designing for Security. Wiley, 2014.",
    "DVWA - Damn Vulnerable Web Application. URL: https://github.com/digininja/DVWA.",
    "OWASP. Cross-Site Request Forgery (CSRF). URL: https://owasp.org/www-community/attacks/csrf.",
    "OWASP. Session Management Cheat Sheet. URL: https://cheatsheetseries.owasp.org/.",
    "Semgrep Documentation. URL: https://semgrep.dev/docs/.",
    "Gitleaks. URL: https://github.com/gitleaks/gitleaks.",
    "Trivy Documentation. URL: https://trivy.dev/.",
    "CycloneDX. Software Bill of Materials Specification. URL: https://cyclonedx.org/.",
    "ДСТУ 3008:2015. Інформація та документація. Звіти у сфері науки і техніки. Структура та правила оформлювання.",
]
for i, r in enumerate(refs, 1):
    pp = doc.add_paragraph()
    pp.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    pp.paragraph_format.first_line_indent = Cm(1.25)
    _f(pp.add_run(f"{i}. {r}"), 12)
page_break()

# =================================== ДОДАТКИ ===================================
center_h("Додаток А. Лістинги ключових виправлень")
para("V6 - генерація анти-CSRF токена (dvwa/includes/dvwaPage.inc.php):", indent=False)
code("// Було:\n$_SESSION['session_token'] = md5( uniqid() );\n"
     "// Стало:\n$_SESSION['session_token'] = bin2hex( random_bytes( 32 ) );")
para("V5 - цілісність cookie 'security' без вшитого секрету:", indent=False)
code("function dvwaSecurityCookieSecret(){\n"
     "  $s = getenv('DVWA_COOKIE_SECRET');\n"
     "  if ($s !== false && strlen($s) >= 32) return $s;\n"
     "  // секрет не задано: генеруємо випадковий і зберігаємо поза веб-коренем\n"
     "  $file = sys_get_temp_dir().'/dvwa_cookie_secret';\n"
     "  if (is_readable($file)) return trim(file_get_contents($file));\n"
     "  $g = bin2hex(random_bytes(32)); $o=umask(0077);\n"
     "  file_put_contents($file,$g,LOCK_EX); umask($o); return $g;\n}")
para("V2/V4 - регенерація сесії та прапорці cookie:", indent=False)
code("$httponly = true; $samesite = 'Lax';   // для всіх рівнів\n"
     "session_start();\nsession_regenerate_id(true);")
para("V1 - перевірка токена перед зміною пароля (csrf/source/low.php і medium.php):", indent=False)
code("$session_token = $_SESSION['session_token'] ?? '';\n"
     "checkToken($_REQUEST['user_token'] ?? '', $session_token, 'index.php');")
page_break()

center_h("Додаток Б. Регресійні тести та результати прогону")
para("Файл tests/test_regression.py містить 11 тестів (V1-V6). Результат на обох цілях:", indent=False)
code("$ pytest tests/test_regression.py -q          # ціль 127.0.0.1:4280 (виправлена)\n"
     "...........                                   [100%]\n"
     "11 passed\n\n"
     "$ DVWA_URL=http://127.0.0.1:4281 pytest -q     # ціль 4281 (вихідна, вразлива)\n"
     "FFFFFFFFFFF                                    [100%]\n"
     "11 failed")
para("Тести перевіряють сутнісні властивості: відтворення uniqid() для V6, успішність входу жертви "
     "для V2, непрацездатність обходу Referer для V1 на medium, відхилення підробленої cookie для V5.", indent=False)
page_break()

center_h("Додаток В. Витяги зі звітів сканування")
para("Повні звіти - у каталозі scan/ репозиторію (semgrep.json, gitleaks.json, trivy_image.json, "
     "trivy_config.json, sbom.cdx.json, triage.csv). Нижче наведено витяги.", indent=False)
para("Semgrep (стан «до», зведення за правилами):", indent=False)
code("tainted-sql-string   14   ERROR\n"
     "tainted-exec         17   ERROR/WARNING\n"
     "tainted-filename     12   WARNING\n"
     "phpinfo-use / echoed-request / власне правило (2)\n"
     "Усього 46 знахідок; після виправлення 44.")
para("Trivy image (критичні та приклади високих, стан «до»):", indent=False)
code("CRITICAL  CVE-2026-6653    libxml2\n"
     "CRITICAL  CVE-2026-60002   openssh-client\n"
     "HIGH      CVE-2026-14266   7zip\n"
     "HIGH      CVE-2026-76642   bsdutils\n"
     "Разом: 2 critical, 108 high, 496 medium, 953 low (1609).")
para("Trivy config (Dockerfile):", indent=False)
code("DS-0002 HIGH   Image user should not be 'root'\n"
     "DS-0029 HIGH   'apt-get' missing '--no-install-recommends'\n"
     "DS-0013 MEDIUM 'RUN cd ...' to change directory\n"
     "DS-0026 LOW    No HEALTHCHECK defined")
para("gitleaks: 1 знахідка (generic-api-key у csrf/help/help.php) - хибнопозитивна (приклад у довідці). "
     "SBOM: CycloneDX, 229 компонентів.", indent=False)

# ------ прибрати довгі тире та зберегти ------
for p in doc.paragraphs:
    for r in p.runs:
        if "—" in r.text:
            r.text = r.text.replace("—", "-")
for t in doc.tables:
    for row in t.rows:
        for cell in row.cells:
            for p in cell.paragraphs:
                for r in p.runs:
                    if "—" in r.text:
                        r.text = r.text.replace("—", "-")

out = os.path.join(ROOT, "report", "RGR_variant16_DVWA.docx")
doc.save(out)
print("saved", out, os.path.getsize(out))
