# Telegram Himoya boti

Telegram Business orqali akkaunt egasi tanlagan shaxsiy chatlardagi yangi xabarlarni kuzatadigan boshlang‘ich xavfsizlik boti.

## Nimalar ishlaydi

- Majburiy kanal obunasi: standart kanal `@qalqon_ai1`. Botni shu kanalga administrator qiling. `/start`, barcha shaxsiy menyu/callbacklar va APK yuklashdan oldin haqiqiy a’zolik tekshiriladi. **Obuna bo‘lish → Obunani tekshirish** tugmalari mavjud. Tekshiruv xatosi ruxsat bermaydi va “obuna yo‘q” holatidan alohida tushuntiriladi. Shaxsiy amallar va yuklashda holat har safar qayta tekshiriladi; Business avtomatik ishlashida 60 soniyalik a’zolik keshi bor. Obunasiz egaga Business kuzatuvi vaqtincha to‘xtaydi. Maxfiylik uchun tarixni o‘chirish/tozalash amallari doim ochiq qoladi. Guruh moderatsiyasi a’zolarni obunaga majburlamaydi.

- Business akkaunt ulanishini qabul qiladi va ulanish ma’lumotlarini saqlaydi.
- Ruxsat berilgan shaxsiy chatlardagi kiruvchi va egasi yuborgan xabarlarni tekshiradi.
- `.apk` va ayrim ishga tushiriladigan fayllarni nomi/MIME turi bo‘yicha belgilaydi. Avtomatik kuzatuvda fayllarni yuklab olmaydi.
- Havolalarni matndan va Telegram message entity’laridan topadi.
- Qisqartirilgan havola, IP-manzilli domen, punycode va Telegram nomiga o‘xshatilgan domenlarni mahalliy qoidalar bilan baholaydi.
- Kod/parol so‘rash yoki shoshiltirishga o‘xshash ayrim o‘zbekcha/ruscha iboralarni aniqlaydi.
- Xavf belgisi topilganda akkaunt egasining Telegram bot chatiga ogohlantirish yuboradi.
- Pastki menyudagi **🗑 Avto o‘chirish sozlamasi** orqali foydalanuvchi Business shaxsiy chatlaridagi zararli xabarlarni avtomatik o‘chirishni yoqishi yoki o‘chirishi mumkin; standart holati o‘chiq.
- Rejim yoqilganida APK/ishga tushiriladigan fayllar hamda barcha havolali kiruvchi xabarlar o‘chiriladi. Oddiy, qisqartirilgan va matn ichiga yashirilgan havolalar, shuningdek media izohidagi havolalar ham aniqlanadi. Faqat matnli ogohlantirish iboralari avtomatik o‘chirilmaydi. O‘chirilgan xabar haqida egasiga bot orqali xabar boradi.
- Pastki menyudagi **⚠️ Yuborilgan xabar ogohlantirishi** orqali egasi akkauntidan APK yoki aniq shubhali havola yuborilganda oluvchiga ogohlantirish yozishni yoqish/o‘chirish mumkin; standart holati o‘chiq.
- Pastki klaviaturadagi tugmalar orqali webhook holati, maslahatlar va bot yo‘riqnomasini ko‘rsatadi.
- **🛡 Xavfsizlik markazi** — Business ulanishi va himoya rejimlari holati, so‘nggi 7 kun hisoboti hamda chatlar bo‘yicha xavf hodisalarini ko‘rsatadi. Hisobotda xabar matni, fayl yoki to‘liq havola saqlanmaydi; faqat egaga tegishli chat yorlig‘i, hodisa turi, amal va xavf bahosi saqlanadi. Hisobot yozuvlari 30 kundan keyin o‘chiriladi.
- **📝 O‘chirilgan xabarlar** — foydalanuvchi alohida rozilik bilan yoqsa, Business shaxsiy chatlaridagi oxirgi 1000 tagacha kiruvchi xabarning matni va oddiy media identifikatorini 24 soatgacha eslab turadi. `deleted_business_messages` hodisasi kelsa, oldindan ko‘rilgan matnni faqat akkaunt egasiga ko‘rsatadi. Rejim standart holatda o‘chiq.
- Foydalanuvchi shubhali xabarni botga forward qilsa yoki havola, matn yoxud fayl yuborsa, mahalliy qoidalar va domen bazasi bilan tekshiradi. APK alohida rozilik bilan statik tahlil qilinadi; qo‘lda tekshirilgan xabarlar tarixga yozilmaydi.
- Guruhda APK, ishga tushiriladigan fayl, istalgan havola yoki belgilangan firibgarlik iborasi topilsa, xabarni o‘chiradi va guruhga kim hamda nima yuborganini yozadi.
- Tarix yoqilganda matn va media identifikatori saqlanadi; fayllar yuklab olinmaydi va tashqi skanerga yuborilmaydi.

Xavfsizlik markazi hisobotlari o‘chirilgan xabarlar tarixidan mustaqil: xavf aniqlanganda hodisa metama’lumoti qayd qilinadi, xabar matni yoki to‘liq havola esa hisobotga yozilmaydi. PostgreSQL ulangan bo‘lsa, hisobotlar bazada saqlanadi; u ulanmagan bo‘lsa, hisobotlar lokal server bazasida saqlanib, restartdan keyin yo‘qolishi mumkin.

## Qalqon ilovasi (Telegram Mini App)

Bot Render’da (webhook rejimida) ishlaganda chat pastidagi **Qalqon** menyu tugmasi, `/app` buyrug‘i va menyudagi **🛡 Ilovani ochish** tugmasi ilovani ochadi. Ilova o‘zbek va rus tillarida, Telegram mavzusiga qarab yorug‘ yoki qorong‘i ko‘rinishda ishlaydi.

- **Asosiy** — himoya holati, uch rejimni (avto o‘chirish, chiquvchi ogohlantirish, o‘chirilgan xabarlar) bir bosishda yoqish/o‘chirish, yetishmayotgan Telegram ruxsatlari, 7 kunlik statistika va so‘nggi hodisalar.
- **Tekshirish** — havola yoki matnni bot bilan bir xil qoidalar va fishing bazasi asosida baholaydi. Matn saqlanmaydi.
- **Tarix** — o‘chirilgan xabarlar chatlar bo‘yicha, qidiruv, rasm/stiker ko‘rinishi va tarixni tozalash.
- **Hisobot** — 7/30 kunlik grafik, xavf turlari, eng ko‘p xavf kelgan chatlar va tekshiruv manbalari holati.
- **Sozlamalar** — ruxsatlar holati, siz admin bo‘lgan guruhlardagi havola qoidasi (`/havola` bilan bir xil), haftalik hisobot, til.
- **Xavfsizlik tekshiruvi** — akkaunt himoyasini 0..100 ball bilan baholaydi. Bir qismini bot o‘zi biladi (Business ulanishi, ruxsatlar, kanal zaxira kaliti), qolganini foydalanuvchi tasdiqlaydi (ikki bosqichli parol, tiklash emaili, faol sessiyalarni tekshirish). O‘z-o‘zidan tasdiqlangan bandlar `safety.py` orqali saqlanadi.
- **Ishonchli kontakt** — egasi oldindan bitta ishonchli odamni (u ham botni ishga tushirgan bo‘lishi kerak) belgilaydi. Kontakt tasdiqlaydi, so‘ng akkauntga xavf bo‘lsa (Business ulanishi to‘satdan uzilsa yoki akkauntdan xavfli xabar ketsa) Qalqon ogohlantirishni **egaga emas, kontaktga** yuboradi — buzg‘unchi egadagi xabarni o‘chirishi mumkin. Ogohlantirishlar soatiga cheklangan.
- **Ishonchli havolalar** — foydalanuvchi o‘zi ishongan saytlarni (masalan, youtube.com, instagram.com) qo‘shadi: Mini App → Sozlamalar → «Ishonchli havolalar», bot chatida `/ishonchli youtube.com` (o‘chirish: `/ishonchli -youtube.com`) yoki oddiy havola ogohlantirishi ostidagi «✅ … — ishonchli» tugmasi. Bu saytlarga havolalar Business chatlarda ogohlantirilmaydi va avto o‘chirilmaydi. Moslik aniq: `youtube.com` qo‘shilsa `www.youtube.com` ham ishonchli, lekin `youtube.com.soxta.xyz` emas. Qisqartirilgan havola xizmatlari (bit.ly va h.k.), IP-manzillar va umumiy zonalar (com.uz, github.io) qo‘shilmaydi. APK fayllar, firibgar iboralar va soxta ko‘rinishdagi (text_link) havolalar baribir tekshiriladi. Ko‘pi bilan 50 ta domen. Guruhlarning o‘z ishonchli domenlari alohida (`/havola`).
- **Shubhali akkaunt ogohlantirishi** (standart holatda yoqilgan, Mini App’da o‘chirish mumkin) — Business chatlarga yozgan odam haqida egaga xabar beradi, agar: ismi egasining boshqa suhbatdoshiga aynan o‘xshasa (masalan, soxta “Timur”, kirillcha harflar bilan ham); ismi yoki @username’i yaqinda o‘zgargan bo‘lsa; yoki birinchi marta yozayotgan va akkaunt yangi ochilgan ko‘rinsa. Telegram botlarga ro‘yxatdan o‘tgan sanani bermaydi, shuning uchun akkaunt yoshi taxminiy: bot har kuni ko‘rgan eng katta foydalanuvchi ID’sini eslab qoladi (ID’lar vaqt bilan o‘sadi) — bu belgi bot bir necha kun ishlagach paydo bo‘ladi. Har bir odam uchun kuniga ko‘pi bilan bitta ogohlantirish.
- **O‘xshatilgan profilni aniqlash (guruhlar)** — guruhga kirgan yangi a’zo admin yoki egangiz nomiga/username’iga o‘xshatib olsa (kirill va raqamli o‘xshatmalar ham hisobga olinadi), bot guruhga ogohlantirish yozadi. Faqat ogohlantiradi, hech kimni bloklamaydi; buning uchun bot admin bo‘lishi kerak.
- **Kanal va guruhga qaytish** — kanal yoki superguruhni ulash (tiklash kodi ilovada bir marta ko‘rsatiladi), shu akkauntdan kod bilan qaytish, zaxira kalit yaratish/bekor qilish va boshqa akkauntdan zaxira kalit bilan kirish. Ilova bot chatidagi «🔑 Kanal / guruhga qaytish» bilan bir xil tekshiruvlardan foydalanadi (`channel_recovery.py`), kanal obunasi talab qilinmaydi va PostgreSQL ulangan bo‘lishi kerak. Yopiq kanalni tanlash uchun ilova bot chatida Telegram’ning tanlash tugmasini ochib beradi. Tiklash kodi va zaxira kalit **PDF fayl** sifatida ham yuboriladi (bir sahifali, tashqi kutubxonasiz `secret_pdf.py` orqali yasaladi) — uni telefoningizga saqlab, Telegram’dan tashqarida xavfsiz turasiz; xabar bir muddatdan so‘ng chatdan o‘chiriladi.

Xavfsizlik: har bir so‘rov Telegram imzolagan `initData` bilan keladi va bot tokeni bilan tekshiriladi (24 soat amal qiladi). Foydalanuvchi faqat o‘z sozlamalari, tarixi va hisobotini ko‘radi; guruh qoidasini o‘zgartirishdan oldin adminlik Telegram’dan qayta tekshiriladi. Kanal obunasi talabi ilovada ham amal qiladi, lekin tarixni o‘chirish/tozalash doim ochiq. Fayllar: `webapp.py` (API), `webapp.html` (ilova).

Bot guruhlar ro‘yxatini guruhga qo‘shilganda yoki guruhda xabar kelganda eslab qoladi, shuning uchun eski guruhlar ilovada birinchi xabardan keyin ko‘rinadi.

## O‘chirilgan xabarlarni vaqtincha ko‘rish

Pastdagi **📝 O‘chirilgan xabarlar → Roziman, yoqish** orqali ishga tushiriladi. Faqat botga ruxsat berilgan shaxsiy Business chatlaridan keladigan yangi kiruvchi xabarlar eslab turiladi. Sozlama yoqilmasdan oldingi yoki botga umuman kelmagan xabarlar tiklanmaydi. Telegram o‘chirish hodisasida xabar matnini hamda kim o‘chirganini yubormaydi; butun chatni o‘chirish har doim shu hodisani keltirib chiqarmasligi mumkin.

Tarix muddati — qabul qilingandan boshlab 24 soat. O‘chirish hodisasi aniqlansa yana 24 soat beriladi. Har egaga 1000, butun botga 20000 yozuv chegarasi bor: to‘lsa eng eski yozuvlar oldinroq o‘chadi. Matn/caption, rasm, video, ovozli xabar, audio, hujjat, GIF, video doira va stiker qo‘llanadi. Media uchun faqat Telegram `file_id` saqlanadi; faylning o‘zi yuklab olinmaydi. Qayta ko‘rish Telegram faylni qayta yuborishga ruxsat berishiga bog‘liq. Bir martalik, himoyalangan yoki pulli media arxivlanmaydi. Kontakt, lokatsiya va so‘rovnomalar bu versiyaga kirmaydi.

`HISTORY_DATABASE_URL` berilsa, tarix va uning yoqish/o‘chirish sozlamasi TLS orqali tashqi PostgreSQL’da saqlanadi va Render restartidan keyin qoladi. URL berilmasa RAM rejimi ishlaydi: restartda tarix yo‘qoladi. Menyu bu holatni ochiq ko‘rsatadi. Muddati tugagan yozuvlar ko‘rsatilmaydi, ishlayotgan server har daqiqada tozalaydi; server/baza o‘chiq bo‘lsa fizik tozalash qayta ishlaganda davom etadi. Baza nosoz bo‘lsa Telegram update qayta urinishi uchun vaqtinchalik xato qaytariladi.

### Bepul tashqi bazani ulash (Neon)

1. https://console.neon.tech da Free loyiha oching. Boshqa loyiha bazasini ishlatmang.
2. `Connect` bo‘limidan PostgreSQL connection URL nusxalang (TLS yoqilgan bo‘lsin).
3. Render → himoya-bot → Environment: `HISTORY_DATABASE_URL` qiymatiga URL qo‘ying va saqlab deploy qiling. Parol/URL’ni chatga yoki GitHubga yozmang.
4. Botdagi **O‘chirilgan xabarlar** menyusida **Tashqi baza ulangan** holatini tekshiring, rejimni qayta yoqing.
5. Ikkinchi akkauntdan oddiy matn/rasm yuboring, o‘chiring, botda ko‘ring. Restartdan so‘ng ham ro‘yxatni tekshiring.

Baza ulanganda jadvallar avtomatik yaratiladi (`qalqon_history`, `qalqon_history_settings`). Oldingi RAM nusxalari avtomatik ko‘chirilmaydi. Provider kvotalari va tariflari alohida amal qiladi. Bu versiya uchun tashqi baza hali provision qilinmagan: jonli PostgreSQL integratsiya testi URL qo‘shilgandan keyin bajariladi.

O‘chirish hodisasidan so‘ng bot bildirishnoma yuboradi; **Xabarlarni ko‘rish** yoki rejim menyusidagi **O‘chirilganlarni ko‘rish** orqali varaqlanadi. Spamni kamaytirish uchun bir egaga daqiqasiga 6 tagacha o‘chirish bildirishnomasi yuboriladi; ortiqcha hodisalarda ham matnlar cheklovlar doirasida ro‘yxatda ko‘rinadi. Botning o‘zi avto o‘chirgan xabarlari ikkinchi marta bu bildirishnomaga kiritilmaydi.

**O‘chirish** yoki **Vaqtinchalik xotirani tozalash** egasining saqlangan nusxalarini o‘chiradi. Bot allaqachon egasining Telegram chatiga yuborgan matnlar o‘sha chatda qoladi. Har bir egaga faqat o‘z yozuvlari ochiladi; callback token boshqa egaga matnni ko‘rsatmaydi.

## Muhim chegaralar

### Kuchaytirilgan havola va APK tekshiruvi

- Havola domenlari Phishing.Database faol domenlar ro‘yxati bilan serverda solishtiriladi. Baza 6 soatda yangilanadi, saytlar ochilmaydi va foydalanuvchi havolalari tashqi xizmatga yuborilmaydi. Moslik bazada qayd borligini bildiradi; ro‘yxatda yo‘qligi xavfsizlik kafolati emas. Manba uzilsa oldingi nusxa saqlanadi, 7 kundan eski baza ishlatilmaydi. Xavfsizlik markazida yuklangan domenlar soni va holati ko‘rinadi. Litsenziya: `THIRD_PARTY_NOTICES.md`.
- 100 MB yuklash sahifasi olib tashlangan: **🔬 APK · 100 MB** tugmasi endi faqat 20 MB gacha APK’ni bevosita botga yuborishni eslatadi. (`apk_upload.py` moduli va testlari keyinchalik qayta yoqish uchun saqlangan, lekin botga ulanmagan.)
- Telegram chatiga bevosita yuborilgan 20 MB gacha APK uchun **Roziman — APK’ni tekshirish** ishlaydi (RAM rejimi). Kattaroq APK yuborilsa, bot uni yuklab olmaydi va 20 MB chegarasini eslatadi (Telegram `getFile` cheklovi). Fayl ishga tushirilmaydi va VirusTotal’ga yuklanmaydi. Avtomatik Business/guruh kuzatuvida fayl yuklanmaydi.
- VirusTotal mavjud fayl hisoboti uchun Render’da `VIRUSTOTAL_API_KEY` qo‘shilishi kerak (hisobingiz va foydalanishingizga mos API litsenziya/kvotasi bilan). Faqat SHA-256 yuboriladi. Kalit berilmaganda mahalliy APK tahlili ishlaydi va virus bazasi ulanmagani ochiq aytiladi. Xesh topilmasa, limit tugasa yoki servis javob bermasa fayl xavfsiz deb belgilanmaydi.
- Rozilik tugmasi va yuklash havolasi 15 daqiqa va bir marta amal qiladi. Havola maxfiy 256 bit token bilan egasining chatiga bog‘langan. Brauzer sahifasi aniq rozilik so‘raydi; yuklashda Origin, token, kontent turi va haqiqiy oqim hajmi tekshiriladi. Bir foydalanuvchi soatiga 3 tagacha APK tekshiradi. Bir vaqtda eng ko‘pi ikki yuklash va uchta umumiy yuklash/tekshiruv qabul qilinadi. Bu statik tekshiruv; to‘liq antivirus yoki sandbox emas.

Bu versiya to‘liq antivirus emas. Avtomatik APK ogohlantirishi fayl turiga qaraydi. Qo‘lda statik tekshiruv ruxsatlar va xeshni aniqlaydi; VirusTotal ulangan bo‘lsa, bazadagi oldingi tahlil ham ko‘rsatiladi. Havola bahosi saytni ochmasdan, mahalliy belgilar va yuklangan reputatsiya ro‘yxati asosida beriladi.

Bot faqat foydalanuvchi Telegram Business’da unga ochib bergan chatlardagi va ulanishdan keyin kelgan xabarlarni oladi. Chat tanlashda mavjud/yangi chatlar hamda kontaktlar/kontakt bo‘lmaganlarni tanlang. Maxfiy chatlar va ruxsat berilmagan suhbatlar botga kelmaydi. BotFather sozlamalarida Business Mode yoqilgan bo‘lishi kerak.

Yuborilgan xabar ogohlantirishi Telegram Business’dagi **Javob berish** ruxsati va chat cheklovlariga bog‘liq; ayrim chatlarda Telegram javob yuborishni rad etishi mumkin. Avto o‘chirish rejimi esa faqat **barcha xabarlarni o‘chirish** huquqi berilganida ishlaydi. Bot shubhali belgilarni taxminiy aniqlaydi; APK’ni antivirus kabi tekshirmaydi.

Shaxsiy chatlarda avto o‘chirishni yoqish uchun botda **🗑 Avto o‘chirish sozlamasi → ✅ Yoqish** tugmasini bosing. Telegram Business → Chatbots sozlamasida **barcha xabarlarni o‘chirish** huquqini yoqing. Huquq berilmasa, bot xabarni o‘chira olmaydi va sizga ruxsat yetishmayotgani haqida xabar beradi. Bu sozlama guruh moderatsiyasiga ta’sir qilmaydi.

Yuborilgan xabar ostiga ogohlantirish yozish uchun **⚠️ Yuborilgan xabar ogohlantirishi → ✅ Yoqish**ni tanlang va Telegram Business’da **Javob berish** huquqini bering. Telegram ayrim chatlarda xabar yuborishni cheklashi mumkin.


### Guruh moderatsiyasi

BotFather’da bot uchun guruhlarga qo‘shishga ruxsat bering (**Allow Groups**). Botni guruhga qo‘shib, administrator qiling va **Delete Messages** huquqini bering. Admin botlar guruh xabarlarini oladi; oddiy a’zo bo‘lsa, Telegram maxfiylik rejimi sabab barcha xabarlarni ko‘rmasligi mumkin. Bot har qanday havolani o‘chiradi, shu jumladan xavfsiz havolalarni ham. APK va ishga tushadigan fayllar esa fayl turi bo‘yicha belgilanadi — ichidagi kod tahlil qilinmaydi. O‘chirish muvaffaqiyatli bo‘lgandan keyin guruhga yuboruvchi va sabab ko‘rsatilgan xabar yoziladi. Telegram Bot API xabarni faqat yuborilganidan keyingi 48 soat ichida o‘chirishga ruxsat beradi; bu bot xabarlarni kelishi bilan tekshiradi.

**Havola sozlamasi (faqat guruh adminlari):**

- `/havola` — joriy sozlamani ko‘rsatadi.
- `/havola hammasi` — ishonchli domenlardan tashqari barcha havolalar o‘chiriladi (standart).
- `/havola shubhali` — faqat xavf tekshiruvida shubhali chiqqan havolalar o‘chiriladi (qisqartirilgan havola, IP manzil, punycode, Telegram’ga o‘xshatilgan domen, fishing bazasi).
- `/havola ochiq` — havolalar o‘chirilmaydi.
- `/ruxsat youtube.com` va `/ruxsat_ochir youtube.com` — ishonchli domen (subdomenlari bilan) qo‘shish/olib tashlash, ko‘pi bilan 50 ta.

Adminlar havola va e’lon yubora oladi, ularning xabarlari tekshirilmaydi. APK va ishga tushiriladigan fayllar esa admindan kelsa ham o‘chiriladi: buzilgan admin akkaunti zararli dastur tarqatishning keng tarqalgan yo‘li. Sozlamalar PostgreSQL’da saqlanadi.

## O‘rnatish

1. `@BotFather` orqali bot yarating. BotFather’da botning **Business Mode** imkoniyatini yoqing.
2. `@BotFather` bergan tokenni hech kimga yubormang. `.env.example` faylidan `.env` nusxa oling va `BOT_TOKEN` qiymatiga tokenni kiriting.
3. Python 3.10 yoki undan yangi versiyani o‘rnating.
4. Terminalda loyiha papkasiga kirib:

   ```bash
   python -m venv .venv
   # Windows:
   .venv\Scripts\activate
   # macOS/Linux:
   source .venv/bin/activate
   pip install -r requirements.txt
   python main.py
   ```

5. Telegram’da botni ochib `/start` bosing.
6. Telegram **Sozlamalar → Telegram Business → Chatbots** bo‘limida botni ulang. Kerakli shaxsiy chatlarni tanlang; xabarlarni o‘qish va avto o‘chirishni ishlatmoqchi bo‘lsangiz, barcha xabarlarni o‘chirish ruxsatini bering.

Ulangandan so‘ng Telegram Business botga yangi xabarlar haqida `business_message` yangilanishlarini yuboradi. Render’da bot webhook orqali, kompyuterda ishga tushirganda esa long polling orqali oladi.

## Ishga tushirish muhiti

Botni doimiy ishlatish uchun pullik worker kerak bo‘ladi. Bepul Render web service’dan ham foydalanish mumkin, ammo servis 15 daqiqa kiruvchi so‘rov bo‘lmasa uxlaydi; keyingi so‘rovda uyg‘onishi taxminan bir daqiqa oladi. Shuning uchun xavfsizlik ogohlantirishlari kechikishi mumkin. Bepul servisning fayl tizimi doimiy emas, qayta ishga tushganda lokal baza yo‘qoladi. Bot ulanish ma’lumotini kerak bo‘lsa Telegram’dan qayta oladi.

### Render

Loyihada bepul Render web service uchun Blueprint (`render.yaml`) bor. GitHub repoga yuklangach, Render Dashboard’dan shu repoga Blueprint ulang. `BOT_TOKEN` va `WEBHOOK_SECRET` qiymatlarini maxfiy environment variable sifatida kiriting; `.env` faylini repoga joylamang. Render `RENDER_EXTERNAL_URL` va `PORT` qiymatlarini beradi, bot webhook’ni o‘zi sozlaydi. `WEBHOOK_SECRET` uchun terminalda `python -c "import secrets; print(secrets.token_urlsafe(48))"` buyrug‘i bilan tasodifiy qiymat yarating.

Render bepul rejasi doim uyg‘oq ishlash kafolatini bermaydi. Telegram webhook muvaffaqiyatsiz HTTP javobidan keyin yangilanishni bir necha bor qayta yuboradi, ammo Telegram ma’lum urinishlardan keyin yuborishni to‘xtatishi mumkin. Shu sabab bu sozlama bepul sinov va shaxsiy foydalanish uchun; xabarlarni darhol ogohlantirish zarur bo‘lsa, doimiy ishlaydigan pullik hosting tanlang.

## Ruxsatlar

Avto o‘chirish uchun Telegram Business’dagi `can_delete_all_messages`, yuborilgan xabar ogohlantirishi uchun `can_reply` huquqi kerak. Ikkala sozlama ham foydalanuvchi tanloviga ko‘ra saqlanadi va standart holatda o‘chiq turadi. Render bepul servisining fayl tizimi doimiy emasligi sabab qayta deploydan keyin sozlamalarni yana tekshirib, kerak bo‘lsa qayta yoqing.

## Xavfsizlik

Ishonchlilik: Telegram vaqtinchalik xatosi (429, 5xx, tarmoq yoki baza uzilishi) bo‘lsa webhook 503 qaytaradi va Telegram qayta yuboradi. Doimiy xato (bot bloklangan, xabar allaqachon o‘chgan va h.k.) logga sababi bilan yoziladi va update qabul qilinadi, shunda navbat qotib qolmaydi. Updatelar chat/Business ulanishi bo‘yicha alohida navbatda ishlanadi: bir foydalanuvchining sekin amali boshqalarni kuttirmaydi. `HISTORY_DATABASE_URL` ulangan bo‘lsa, Business ulanishlari ham PostgreSQL’da saqlanadi va Render restartidan keyin tiklanadi. Tiklash kodi va zaxira kalit xabarlari 10 daqiqadan so‘ng chatdan avtomatik o‘chiriladi (bot shu vaqt ichida restart bo‘lsa, xabarni qo‘lda o‘chiring).

Webhook autentifikatsiyasi, kiruvchi ma’lumot tekshiruvi, takrorlarni bloklash, shaxsiy spam cheklovi va maxfiy log formati qo‘shilgan. To‘liq amaliy ko‘rsatma va hosting cheklovlari: [SECURITY.md](SECURITY.md).

Sinov: `python -m unittest -v test_security`.


## ClamAV antivirus integration

APK files sent to the bot (up to 20 MB) now stream to a local clamd Unix socket when CLAMAV_SOCKET is configured. Existing permission analysis and VirusTotal hash lookup remain independent. This does not scan a phone, execute malware, disinfect files, or guarantee safety. Without the engine configured, the report explicitly states that no antivirus scan ran.

Deployment prerequisite: Linux server with at least 3 GiB RAM (prefer 4 GiB), at least 5 GiB free disk in addition to OS, current ClamAV and freshclam signatures. The existing free Render Python service has NOT been converted into a ClamAV server. Do not enable a paid service without owner authorization.

Install clamav and clamav-daemon from the OS package manager. Run freshclam updates and clamd on a local Unix socket, e.g. /run/clamav/clamd.ctl. Give the bot OS user socket access. Configure StreamMaxLength 110M, MaxFileSize 100M, MaxScanSize 200M, MaxRecursion 10, MaxFiles 1000, AlertExceedsMax yes, MaxThreads 1, and ReadTimeout 120 in clamd.conf. Do not expose clamd TCP ports publicly. Set CLAMAV_SOCKET to the socket path in the bot environment and restart the bot. Keep freshclam running for signature updates. Bot rejects a clean verdict if database version date cannot be checked or is older than 7 days; supervise database updates and alert on failures.

Acceptance check after deployment: use the harmless official EICAR antivirus test file under controlled conditions, confirm detection, then confirm a benign APK and an oversized/incomplete archive receive distinct results. Protocol unit tests alone do not establish live detection. Before enabling production scanning, test database age, timeouts, memory use, archive limits and concurrent bot responsiveness.

## Xatolar haqida xabar va haftalik hisobot

- **Xatolar haqida xabar:** Render → Environment'ga `ALERT_CHAT_ID` qo‘shing (o‘z Telegram ID raqamingiz; botda `/id` buyrug‘i ko‘rsatadi). Logda ERROR chiqsa yoki 5 daqiqada 10 ta ogohlantirish yig‘ilsa, bot sizga qisqa xabar yuboradi (15 daqiqada ko‘pi bilan bir marta). Xabarda token va foydalanuvchi matnlari bo‘lmaydi.
- **Haftalik hisobot:** PostgreSQL ulangan bo‘lsa, har dushanba 10:00 (Toshkent) dan keyin Business ulangan foydalanuvchilarga o‘tgan 7 kunlik qisqa hisobot boradi: nechta xavf topildi, nechtasi o‘chirildi. Har bir foydalanuvchi uni xabar ostidagi tugma bilan o‘chirib/yoqib qo‘yishi mumkin. Bir haftada bir martadan ortiq yuborilmaydi, restartdan keyin ham.

## Til (o‘zbekcha / русский)

Menyudagi **🌐 Til / Язык** tugmasi yoki `/lang` buyrug‘i bilan tilni tanlash mumkin. Tanlov saqlanmagan bo‘lsa, Telegram ilovasi rus tilida ishlayotgan foydalanuvchiga avtomatik ruscha ko‘rsatiladi. Ruscha hozircha: kirish xabari, asosiy menyu tugmalari va xavf ogohlantirishlari (daraja, sabablar, maslahat). Qolgan bo‘limlar hozircha o‘zbekcha. Matnlar `i18n.py` faylida.
