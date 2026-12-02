"""Uzbek/Russian texts for the most visible screens and the user's language choice.

Covered in Russian: language picker, /start welcome, main menu buttons and the security
alert (level, reasons, advice). Other screens are still Uzbek-only. A user without a
saved choice gets Russian when Telegram reports a Russian-language client.
"""
from __future__ import annotations

import logging
import sqlite3
from typing import Any

from common import TelegramTemporaryError

log = logging.getLogger("telegram_himoya")
LANGS = ("uz", "ru")
BUTTON_LANGUAGE = "🌐 Til / Язык"
PICK_UZ, PICK_RU = "lang:uz", "lang:ru"

# Uzbek main-menu label -> Russian label. Routing maps Russian labels back to Uzbek.
MENU_RU = {
    "🔎 Xabar tekshirish": "🔎 Проверить сообщение",
    "📊 Bot holati": "📊 Статус бота",
    "📝 O‘chirilgan xabarlar": "📝 Удалённые сообщения",
    "🛡 Xavfsizlik markazi": "🛡 Центр безопасности",
    "🗑 Avto o‘chirish": "🗑 Автоудаление",
    "⚠️ Chiquvchi ogohlantirish": "⚠️ Исходящие предупреждения",
    "🔐 Maslahatlar": "🔐 Советы",
    "🔑 Kanal / guruhga qaytish": "🔑 Вернуться в канал / группу",
    "🎬 Video qo‘llanma": "🎬 Видеоинструкция",
    "✖️ Menyuni yopish": "✖️ Закрыть меню",
}
RU_TO_UZ = {ru: uz for uz, ru in MENU_RU.items()}

TEXT = {
    "choose_section": {"uz": "Kerakli bo‘limni tanlang:", "ru": "Выберите раздел:"},
    "open_menu_hint": {"uz": "Kerakli bo‘limni ochish uchun quyidagi tugmani bosing.",
                       "ru": "Нажмите кнопку ниже, чтобы открыть меню."},
    "pick_language": {"uz": "🌐 Tilni tanlang / Выберите язык:", "ru": "🌐 Tilni tanlang / Выберите язык:"},
    "language_set": {"uz": "✅ Til: o‘zbekcha", "ru": "✅ Язык: русский. Часть разделов пока доступна только на узбекском."},
    "welcome": {"ru": (
        "🛡 <b>Добро пожаловать в Qalqon AI!</b>\n"
        "Я помогаю защищать ваши чаты и группы в Telegram.\n\n"
        "<b>Что я умею?</b>\n"
        "🔍 Предупреждаю о подозрительных ссылках и APK-файлах.\n"
        "🗑 По вашей настройке удаляю сообщения с APK и ссылками.\n"
        "⚠️ Пишу предупреждение, если с вашего аккаунта ушло подозрительное сообщение.\n"
        "📝 Показываю удалённые сообщения, если они были сохранены заранее.\n"
        "👥 Удаляю APK и ссылки в группах.\n"
        "🔑 Помогаю вернуть права администратора в канале или группе по заранее созданному коду или резервному ключу.\n\n"
        "<b>Как начать?</b>\n"
        "1️⃣ Для личных чатов подключите Qalqon AI в <b>Настройки → Telegram Business → Чат-боты</b> и выдайте нужные права.\n"
        "2️⃣ Для защиты группы добавьте бота в группу и сделайте администратором с правом удаления сообщений.\n"
        "3️⃣ Чтобы вернуться в канал или группу, подключите их заранее и надёжно сохраните резервный ключ.\n\n"
        "🔒 История необязательна: при включении текст сообщений и идентификаторы медиа хранятся 24 часа "
        "в зашифрованном виде (AES-256), ключ хранится только на сервере.\n\n"
        "ℹ️ Бот не является полноценным антивирусом; часть функций зависит от прав и ограничений Telegram.")},
    "alert_link_intro": {"uz": "Xabarda havola bor. Bot saytni ochmaydi va uning xavfsizligini tasdiqlamaydi.",
                         "ru": "В сообщении есть ссылка. Бот не открывает сайт и не подтверждает его безопасность."},
    "alert_intro": {"uz": "Yangi xabarda xavf belgisi aniqlandi.", "ru": "В новом сообщении найдены признаки угрозы."},
    "sender": {"uz": "👤 Yuboruvchi", "ru": "👤 Отправитель"},
    "file": {"uz": "📎 Fayl", "ru": "📎 Файл"},
    "domain": {"uz": "🔗 Domen", "ru": "🔗 Домен"},
    "domain_db": {"uz": "🛡 Domen bazasi", "ru": "🛡 База доменов"},
    "reason": {"uz": "Sabab", "ru": "Причина"},
    "no_reason": {"uz": "Havola bor. Hozir ishlayotgan tekshiruvlarda boshqa xavf belgisi topilmadi; bu xavfsizlik kafolati emas.",
                  "ru": "Есть ссылка. Другие признаки угрозы не найдены; это не гарантия безопасности."},
    "advice": {"uz": "Noma’lum APK’ni o‘rnatmang, havolada Telegram kodi yoki parolni kiritmang.",
               "ru": "Не устанавливайте неизвестные APK и не вводите код Telegram или пароль по ссылке."},
    "trust_invite": {
        "uz": "🛡 <b>Qalqon: ishonchli kontakt taklifi</b>\n\nBir foydalanuvchi sizni o‘zining ishonchli kontakti qilib tanladi. Agar roziylik bersangiz, uning Telegram akkauntiga xavf tahdidi (himoya to‘satdan o‘chishi yoki akkauntidan xavfli xabarlar ketishi) bo‘lsa, sizga xabar beramiz. Sizning ma’lumotlaringiz ko‘rsatilmaydi.",
        "ru": "🛡 <b>Qalqon: запрос доверенного контакта</b>\n\nОдин пользователь указал вас своим доверенным контактом. Если согласитесь, мы сообщим вам при угрозе его аккаунту (защита внезапно отключилась или с аккаунта идут опасные сообщения). Ваши данные не раскрываются.",
    },
    "trust_accept": {"uz": "Roziman", "ru": "Согласен"},
    "trust_decline": {"uz": "Rad etish", "ru": "Отклонить"},
    "trust_self": {"uz": "O‘zingizni ishonchli kontakt qila olmaysiz.", "ru": "Нельзя указать самого себя."},
    "pdf_code_title": {"uz": "Qalqon tiklash kodi", "ru": "Код восстановления Qalqon"},
    "pdf_key_title": {"uz": "Qalqon zaxira kaliti", "ru": "Резервный ключ Qalqon"},
    "pdf_for": {"uz": "Kanal/guruh:", "ru": "Канал/группа:"},
    "pdf_warn_code": {"uz": "Bu kod faqat shu akkaunt uchun. Hech kimga bermang.",
                      "ru": "Этот код только для этого аккаунта. Никому не сообщайте."},
    "pdf_warn_key": {"uz": "Bu kalitni bilgan odam boshqa akkauntdan admin bo'lishi mumkin. Hech kimga bermang.",
                     "ru": "Кто знает этот ключ, может стать админом с другого аккаунта. Никому не передавайте."},
    "pdf_save": {"uz": "Faylni Telegram'dan tashqarida xavfsiz saqlang.",
                 "ru": "Сохраните файл в надёжном месте вне Telegram."},
    "pdf_failed": {"uz": "PDF faylni yuborib bo'lmadi. Keyinroq qayta urining.",
                   "ru": "Не удалось отправить PDF. Попробуйте позже."},
    "tl_list": {"uz": "✅ <b>Ishonchli havolalar</b>\nBu saytlardagi havolalar ogohlantirilmaydi va avtomatik o‘chirilmaydi.\n\n{items}\n\nQo‘shish: <code>/ishonchli youtube.com</code>\nO‘chirish: <code>/ishonchli -youtube.com</code>",
                "ru": "✅ <b>Надёжные ссылки</b>\nСсылки на эти сайты не вызывают предупреждений и не удаляются автоматически.\n\n{items}\n\nДобавить: <code>/ishonchli youtube.com</code>\nУдалить: <code>/ishonchli -youtube.com</code>"},
    "tl_empty": {"uz": "Ro‘yxat bo‘sh.", "ru": "Список пуст."},
    "tl_added": {"uz": "✅ {domain} ishonchli ro‘yxatga qo‘shildi.", "ru": "✅ {domain} добавлен в надёжные."},
    "tl_removed": {"uz": "🗑 {domain} ro‘yxatdan olib tashlandi.", "ru": "🗑 {domain} удалён из списка."},
    "tl_btn": {"uz": "✅ {domain} — ishonchli", "ru": "✅ {domain} — надёжный"},
    "tl_err_invalid": {"uz": "Bu domen emas. Masalan: youtube.com", "ru": "Это не домен. Например: youtube.com"},
    "tl_err_empty": {"uz": "Domen yozing. Masalan: youtube.com", "ru": "Укажите домен. Например: youtube.com"},
    "tl_err_ip": {"uz": "IP-manzilni ishonchli qilib bo‘lmaydi.", "ru": "IP-адрес нельзя сделать надёжным."},
    "tl_err_shortener": {"uz": "Qisqartirilgan havola xizmatini ishonchli qilib bo‘lmaydi: u havola aslida qayerga olib borishini yashiradi.",
                         "ru": "Сервис коротких ссылок нельзя сделать надёжным: он скрывает, куда ведёт ссылка."},
    "tl_err_suffix": {"uz": "Bu umumiy domen zonasi, uni butunlay ishonchli qilib bo‘lmaydi. Aniq saytni yozing.",
                      "ru": "Это общая доменная зона, её нельзя сделать надёжной целиком. Укажите конкретный сайт."},
    "tl_err_limit": {"uz": "Ko‘pi bilan 50 ta domen qo‘shish mumkin.", "ru": "Можно добавить не более 50 доменов."},
    "stranger_title": {"uz": "👤 <b>Shubhali akkauntdan xabar</b>", "ru": "👤 <b>Сообщение с подозрительного аккаунта</b>"},
    "stranger_signs": {"uz": "Belgilar:", "ru": "Признаки:"},
    "stranger_new_account": {"uz": "Yangi ochilgan akkaunt — taxminan {days} kundan yosh",
                             "ru": "Новый аккаунт — примерно моложе {days} дней"},
    "stranger_impersonation": {"uz": "Ismi suhbatdoshingiz «{other}»ga o‘xshaydi, lekin bu boshqa akkaunt",
                               "ru": "Имя похоже на вашего собеседника «{other}», но это другой аккаунт"},
    "stranger_name_changed": {"uz": "Ismi yoki username’i yaqinda o‘zgargan (avval: {old})",
                              "ru": "Имя или username недавно изменены (раньше: {old})"},
    "stranger_first_contact": {"uz": "Siz bilan birinchi marta yozishmoqda", "ru": "Пишет вам впервые"},
    "stranger_advice": {
        "uz": "Pul, karta, kod yoki havola so‘rasa — javob bermang. Tanishingiz bo‘lsa, unga boshqa yo‘l bilan (qo‘ng‘iroq orqali) bog‘lanib tekshiring.",
        "ru": "Если просят деньги, карту, код или перейти по ссылке — не отвечайте. Если это знакомый, проверьте, связавшись с ним иначе (звонком).",
    },
    "stranger_off_btn": {"uz": "🔕 Bu ogohlantirishni o‘chirish", "ru": "🔕 Отключить эти предупреждения"},
    "stranger_off_done": {"uz": "Shubhali akkaunt ogohlantirishi o‘chirildi. Qalqon ilovasidagi sozlamalardan qayta yoqishingiz mumkin.",
                          "ru": "Предупреждения о подозрительных аккаунтах отключены. Включить снова можно в настройках приложения Qalqon."},
    "trust_share": {
        "uz": "{name} hali Qalqon botini ishga tushirmagan, shuning uchun unga to‘g‘ridan-to‘g‘ri so‘rov yubora olmadim.\n\nQuyidagi tugma bilan unga havolani yuboring. U havolani ochib «Start» bossa, tasdiq so‘rovi o‘ziga keladi:",
        "ru": "{name} ещё не запустил(а) бота Qalqon, поэтому запрос напрямую не отправить.\n\nОтправьте ему ссылку кнопкой ниже. Когда он откроет её и нажмёт «Start», запрос на подтверждение придёт ему:",
    },
    "trust_share_fwd": {
        "uz": "Men seni Qalqon’da ishonchli kontaktim qildim. Shu havolani ochib «Start» bos — akkauntimga xavf bo‘lsa, senga xabar boradi.",
        "ru": "Я указал(а) тебя доверенным контактом в Qalqon. Открой ссылку и нажми «Start» — при угрозе моему аккаунту тебе придёт уведомление.",
    },
    "trust_share_btn": {"uz": "Do‘stga yuborish", "ru": "Отправить другу"},
    "trust_shared_note": {"uz": "Do‘stingizga yuborish uchun havola tayyorladim 👇", "ru": "Я подготовил ссылку, чтобы отправить другу 👇"},
    "trust_link_stale": {"uz": "Bu taklif havolasi eskirgan yoki bekor qilingan. Egasidan qayta yuborishini so‘rang.",
                         "ru": "Эта ссылка-приглашение устарела или отменена. Попросите владельца отправить её снова."},
    "trust_sent": {"uz": "✅ Taklif yuborildi. Do‘stingiz tasdiqlagach, ishonchli kontakt bo‘ladi.",
                   "ru": "✅ Запрос отправлен. Как только друг подтвердит, он станет доверенным контактом."},
    "trust_pick_text": {"uz": "Pastdagi tugma orqali ishonchli kontaktni kontaktlaringizdan tanlang.",
                        "ru": "Кнопкой ниже выберите доверенный контакт из своих контактов."},
    "trust_pick_button": {"uz": "Kontaktlardan tanlash", "ru": "Выбрать из контактов"},
    "cancel_kb": {"uz": "Bekor qilish", "ru": "Отмена"},
    "trust_not_started": {
        "uz": "Bu odam avval Qalqon botini ishga tushirishi kerak (@Qalqonn_bot ni ochib /start bossin), shundan keyin qayta urinib ko‘ring.",
        "ru": "Этот человек должен сначала запустить бота Qalqon (@Qalqonn_bot, нажать /start), затем попробуйте снова.",
    },
    "why": {"uz": "Nega ogohlantirdi?", "ru": "Почему предупреждение?"},
    "tips": {"uz": "Xavfsizlik maslahati", "ru": "Совет по безопасности"},
}

LEVEL_RU = {"YUQORI XAVF": "ВЫСОКИЙ РИСК", "SHUBHALI": "ПОДОЗРИТЕЛЬНО", "HAVOLA ESLATMASI": "НАПОМИНАНИЕ О ССЫЛКЕ"}
REASON_RU = {
    "Havolada @ belgisi bor: haqiqiy domen undan keyin keladi": "В ссылке есть символ @: настоящий домен идёт после него",
    "Domen xalqaro/punycode yozuvidan foydalanadi": "Домен использует международную запись (punycode)",
    "Havola domen o‘rniga IP manzilga olib boradi": "Ссылка ведёт на IP-адрес вместо домена",
    "Qisqartirilgan havola asl manzilni yashirishi mumkin": "Сокращённая ссылка может скрывать настоящий адрес",
    "Domen Telegram nomiga o‘xshatib yozilgan bo‘lishi mumkin": "Домен может маскироваться под Telegram",
    "Phishing.Database bazasida ushbu domen fishing xavfi sifatida qayd etilgan": "Домен отмечен как фишинговый в базе Phishing.Database",
    "Android APK ilovasi yuborilgan; faylning xavfsizligi bu botda tekshirilmagan": "Отправлено Android-приложение (APK); его безопасность ботом не проверена",
    "Ishga tushiriladigan dastur fayli yuborilgan": "Отправлен исполняемый файл программы",
    "Xabarda kod, parol, pul yoki akkauntni shoshilinch tasdiqlashga undovchi ibora bor": "В сообщении просят код, пароль, деньги или срочно подтвердить аккаунт",
    "Ko‘rsatilgan havola domeni haqiqiy manzil domenidan farq qiladi": "Видимый домен ссылки отличается от настоящего адреса",
    "Havola manzilini to‘g‘ri aniqlab bo‘lmadi": "Не удалось определить адрес ссылки",
}


def t(key: str, lang: str) -> str:
    entry = TEXT[key]
    return entry.get(lang) or entry["uz"]


def level(value: str, lang: str) -> str:
    return LEVEL_RU.get(value, value) if lang == "ru" else value


def reason(value: str, lang: str) -> str:
    return REASON_RU.get(value, value) if lang == "ru" else value


def main_keyboard(base: dict[str, Any], lang: str) -> dict[str, Any]:
    rows = [[MENU_RU.get(label, label) if lang == "ru" else label for label in row] for row in base["keyboard"]]
    placeholder = "Выберите кнопку" if lang == "ru" else base.get("input_field_placeholder", "")
    return {**base, "keyboard": rows, "input_field_placeholder": placeholder}


def picker() -> dict[str, Any]:
    return {"inline_keyboard": [[{"text": "🇺🇿 O‘zbekcha", "callback_data": PICK_UZ},
                                 {"text": "🇷🇺 Русский", "callback_data": PICK_RU}]]}


class Languages:
    def __init__(self, db: sqlite3.Connection | None = None, durable: Any = None) -> None:
        self.db = db or sqlite3.connect(":memory:")
        self.durable = durable
        self.hints: dict[int, str] = {}
        self.db.execute("CREATE TABLE IF NOT EXISTS user_lang (user_id INTEGER PRIMARY KEY, lang TEXT NOT NULL)")
        self.db.commit()
        if durable is not None:
            rows = durable._execute([
                ("CREATE TABLE IF NOT EXISTS qalqon_user_lang (user_id BIGINT PRIMARY KEY, lang TEXT NOT NULL)", ()),
                ("SELECT user_id, lang FROM qalqon_user_lang", ()),
            ])
            for user_id, value in rows:
                self._local(int(user_id), value)

    def _local(self, user_id: int, value: str) -> None:
        self.db.execute("INSERT INTO user_lang(user_id,lang) VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET lang=excluded.lang", (user_id, value))
        self.db.commit()

    def hint(self, user_id: int, language_code: Any) -> None:
        if isinstance(language_code, str) and language_code:
            if len(self.hints) > 20000:
                self.hints.clear()
            self.hints[int(user_id)] = "ru" if language_code.lower().startswith(("ru", "be", "kk")) else "uz"

    def get(self, user_id: int) -> str:
        row = self.db.execute("SELECT lang FROM user_lang WHERE user_id=?", (int(user_id),)).fetchone()
        if row and row[0] in LANGS:
            return row[0]
        return self.hints.get(int(user_id), "uz")

    def set(self, user_id: int, value: str) -> None:
        if value not in LANGS:
            raise ValueError("unknown language")
        self._local(int(user_id), value)
        if self.durable is not None:
            try:
                self.durable._execute([("INSERT INTO qalqon_user_lang(user_id,lang) VALUES(%s,%s) ON CONFLICT(user_id) DO UPDATE SET lang=excluded.lang", (int(user_id), value))])
            except TelegramTemporaryError:
                log.warning("Til sozlamasi doimiy bazaga yozilmadi; lokal nusxa ishlatiladi")


# Channel/group recovery refusals (channel_recovery.RecoveryError texts) for the Mini App.
RECOVERY_RU = {
    "Kanal yoki guruh egasi almashgan. Oldingi tiklash ruxsati bekor qilindi.": "Владелец канала или группы сменился. Прежнее разрешение на восстановление отменено.",
    "Botga administrator qo‘shish va foydalanuvchi taklif qilish huquqlarini bering.": "Дайте боту права «Добавлять администраторов» и «Приглашать пользователей».",
    "Kanal yoki guruh egasini tasdiqlab bo‘lmadi yoki egasi o‘zgargan. Xavfsizlik uchun tiklash to‘xtatildi.": "Не удалось подтвердить владельца или он сменился. Восстановление остановлено ради безопасности.",
    "Botga administrator qo‘shish va taklif qilish huquqlarini bering.": "Дайте боту права «Добавлять администраторов» и «Приглашать пользователей».",
    "Kanal yoki guruhni @nomi, havolasi yoki raqamli ID’si bilan kiriting.": "Укажите канал или группу через @имя, ссылку или числовой ID.",
    "Bu oddiy guruh. Telegram bot orqali admin tayinlash superguruhda ishlaydi. Guruhni superguruhga o‘tkazgach, uni qayta tanlang.": "Это обычная группа. Назначать админов через бота можно только в супергруппе. Преобразуйте группу и выберите её снова.",
    "Kanal yoki superguruhni tanlang.": "Выберите канал или супергруппу.",
    "Kanal yoki guruhni faqat uning hozirgi egasi ulashi mumkin.": "Подключить канал или группу может только её нынешний владелец.",
    "Huquqlar turini tanlang.": "Выберите набор прав.",
    "Botga tanlangan boshqaruv huquqlarini ham bering.": "Дайте боту и выбранные права управления.",
    "Bu akkaunt uchun faol tiklash ruxsati topilmadi.": "Для этого аккаунта нет активного разрешения на восстановление.",
    "Urinishlar ko‘paydi. 15 daqiqadan so‘ng qayta urining.": "Слишком много попыток. Попробуйте через 15 минут.",
    "Tiklash kodi noto‘g‘ri.": "Неверный код восстановления.",
    "Bu suhbatda bloklangansiz. Hozirgi boshqaruvchi blokni olib tashlashi kerak.": "Вы заблокированы в этом чате. Блокировку должен снять текущий администратор.",
    "Avval kanal yoki guruhni egasi sifatida ulang.": "Сначала подключите канал или группу как владелец.",
    "Zaxira kalitni faqat kanal yoki guruhning hozirgi egasi yaratishi mumkin.": "Резервный ключ может создать только нынешний владелец.",
    "Bu zaxira kalitga o‘xshamaydi. Boshqa akkauntdan kirish uchun QALQON_ bilan boshlanadigan kalit kerak.": "Это не похоже на резервный ключ. Для входа с другого аккаунта нужен ключ, начинающийся с QALQON_.",
    "Juda ko‘p urinish. 15 daqiqadan keyin qayta urinib ko‘ring.": "Слишком много попыток. Попробуйте через 15 минут.",
    "Kalit noto‘g‘ri yoki ishlatilgan.": "Ключ неверный или уже использован.",
    "Kalit bilan boshqa tiklash jarayoni boshlangan. Keyinroq urining.": "С этим ключом уже идёт другое восстановление. Попробуйте позже.",
    "Akkaunt bloklangan. Amaldagi administrator blokni olib tashlashi kerak.": "Аккаунт заблокирован в чате. Блокировку должен снять текущий администратор.",
    "Botda tanlangan admin huquqlari qolmagan.": "У бота больше нет выбранных прав администратора.",
    "Kalit bekor qilingan. Qayta sozlash kerak.": "Ключ отменён. Нужно настроить заново.",
    "Telegram amalni bajarmadi. Bot kanal yoki guruhda admin ekanini va admin qo‘shish huquqini tekshiring.": "Telegram не выполнил действие. Проверьте, что бот — админ канала или группы с правом добавлять админов.",
}


def recovery_text(value: str, lang: str) -> str:
    return RECOVERY_RU.get(value, value) if lang == "ru" else value
