<div dir="rtl">

# راهنمای کامل نصب، راه‌اندازی و یکپارچه‌سازی HopGuard (نسخه فارسی)

**زبان / Language:** **[🇺🇸 English Guide (GUIDE.md)](GUIDE.md)** | **🇮🇷 راهنمای فارسی** | **[🏠 صفحه اصلی فارسی (README.fa.md)](../README.fa.md)**

این راهنما به‌صورت کاملاً کاربردی و گام‌به‌گام نحوه راه‌اندازی **HopGuard** در هر دو حالت **دو‌سرور (خارج + ایران)** و **تک‌سرور (`hopguard client` — فقط ۱ سرور خارج روی ویندوز/لینوکس/روتر)**، تغییر پورت ترنسپورت‌ها، اتصال به پنل‌ها و پروتکل‌های محبوب، فعال‌سازی پروکسی داخلی SOCKS5/HTTP، اتصال از پشت کلودفلر CDN، تنظیم پورت‌هاپینگ و مدیریت حرفه‌ای را آموزش می‌دهد.

---

## فهرست مطالب

1. [راه‌اندازی سریع در ۳ دقیقه (سرور خارج + سرور ایران)](#۱-راه‌اندازی-سریع-در-۳-دقیقه-سرور-خارج--سرور-ایران)
2. [اتصال به پروتکل‌ها و پنل‌های فعلی (Xray / 3x-ui، AmneziaWG، Hysteria 2، MTProxyMax)](#۲-اتصال-به-پروتکل‌ها-و-پنل‌های-فعلی)
3. [استفاده بدون نیاز به پنل: پروکسی داخلی SOCKS5 و HTTP + کد QR](#۳-استفاده-بدون-نیاز-به-پنل-پروکسی-داخلی-socks5-و-http--کد-qr)
4. [عبور از Cloudflare CDN، سرور خارج پشتیبان و حالت معکوس (Reverse-Dial)](#۴-عبور-از-cloudflare-cdn-سرور-خارج-پشتیبان-و-حالت-معکوس-reverse-dial)
5. [مقابله با DPI شدید: استخر کانکشن (`pool.size`) و پورت‌هاپینگ (`port_hop`)](#۵-مقابله-با-dpi-شدید-استخر-کانکشن-poolsize-و-پورت‌هاپینگ-port_hop)
6. [آپدیت بدون قطعی (`SIGHUP`) و کنترل مصرف کاربران (`[limits]`)](#۶-آپدیت-بدون-قطعی-sighup-و-کنترل-مصرف-کاربران-limits)
7. [تست سلامت (`hopguard doctor`)، پنل TUI، داشبورد وب و ربات تلگرام](#۷-تست-سلامت-hopguard-doctor-پنل-tui-داشبورد-وب-و-ربات-تلگرام)
8. [چرخش خودکار لاگ، عیب‌یابی سریع و چک‌لیست امنیت](#۸-چرخش-خودکار-لاگ-عیب‌یابی-سریع-و-چک‌لیست-امنیت)
9. [حالت تک‌سرور (`hopguard client` — اتصال با فقط ۱ سرور خارج)](#۹-حالت-تک‌سرور-hopguard-client--اتصال-با-فقط-۱-سرور-خارج)

---

## ۱. راه‌اندازی سریع در ۳ دقیقه (دو‌سرور یا تک‌سرور)

HopGuard از **هر دو مدل** پشتیبانی می‌کند:
- **حالت دو‌سرور (`Exit + Entry`):** اتصال **سرور خارج (Exit)** به **سرور ایران / داخلی (Entry)** — کاربران به سرور ایران وصل می‌شوند.
- **حالت تک‌سرور (`hopguard client` — بدون نیاز به سرور ایران):** اگر فقط **۱ سرور خارج** دارید، روی همان سرور خارج Exit را می‌سازید و مستقیم از **ویندوز، لینوکس یا روتر** به آن وصل می‌شوید ([بخش ۹ را ببینید](#۹-حالت-تک‌سرور-hopguard-client--اتصال-با-فقط-۱-سرور-خارج)).

### روش اول: نصب تک‌خطی و ویزارد تعاملی (پیشنهادی و ساده‌ترین روش)

ابتدا روی **سرور خارج (Exit)** و سپس روی **سرور ایران (Entry)** دستور زیر را اجرا کنید (یا در حالت تک‌سرور مستقیماً در ویزارد `hopguard setup` گزینه **`[3] Client`** را انتخاب کنید):

</div>

```bash
curl -fsSL https://raw.githubusercontent.com/SamNet-dev/hopguard/main/scripts/install.sh | sudo bash
```

<div dir="rtl">

1. روی **سرور خارج** گزینه `[1] Exit` را انتخاب کنید:
   - حالت `Direct` (پیشنهادی) یا `Reverse-Dial` (وقتی ایران به خارج مسدود است) را انتخاب کنید.
   - نوع کاربری را انتخاب کنید: `[1]` پروکسی داخلی SOCKS5 آماده (ساده‌ترین حالت با تولید خودکار رمز قوی)، `[2]` ریلی برای پنل/VPN فعلی شما (مثل Xray یا AmneziaWG)، یا `[3]` هر دو با هم.
   - در صورت تمایل آی‌پی سرور خارج پشتیبان (`Backup Exit`)، پورت‌هاپینگ، **پورت دلخواه ۴ ترنسپورت (`8443/2053/8080/9443`) در صورت اشغال بودن توسط پنل دیگر** و اندازه Pool (برای شرایط سخت عدد `4` پیشنهاد می‌شود) را وارد کنید.
   - ویزارد به‌صورت خودکار سلامت تنظیمات و آزاد بودن پورت‌ها را چک می‌کند و در پایان دستور آماده سرور ایران همراه با توکن `hg1://...` را چاپ می‌کند.

![گام اول — ویزارد تعاملی HopGuard](screenshots/01-setup-wizard.png)

2. روی **سرور ایران (`[2] Entry`)** یا سیستم شخصی (**`[3] Client`** در حالت تک‌سرور)، توکن `hg1://...` سرور خارج را پیست کنید. روی سرورهای لینوکس، نصب‌کننده پورت‌های UFW (شامل پورت‌های سفارشی ترنسپورت)، بهینه‌سازی BBR و سرویس `hopguard.service` را خودکار فعال می‌کند.

### روش دوم: نصب دستی با دستورات CLI

**گام ۱ — روی سرور خارج (Exit):**

</div>

```bash
hopguard init exit \
  --host YOUR_EXIT_PUBLIC_IP \
  --forward 443:10443/tcp \
  --forward 51820:51820/udp \
  --pool-size 4 \
  --output /etc/hopguard/config.toml

sudo hopguard tune --apply
sudo hopguard service --config /etc/hopguard/config.toml --apply
```

<div dir="rtl">

> **تغییر پورت ترنسپورت‌ها (اگر پورت‌های `8443` یا `8080` پر هستند):**
> کافی است در دستور بالا فلگ‌های `--tls-port`، `--wss-port`، `--ws-port` و `--tcp-port` را اضافه کنید (یا داخل ویزارد `hopguard setup` پورت جدید بدهید). این پورت‌ها **به‌صورت خودکار داخل توکن `hg1://`** ذخیره می‌شوند و سرور ایران و `hopguard client` خودکار روی همان پورت‌ها وصل می‌شوند:

</div>

```bash
hopguard init exit \
  --host YOUR_EXIT_PUBLIC_IP \
  --tls-port 18443 --wss-port 12053 --ws-port 18080 --tcp-port 19443 \
  --socks5-port 1080 --output /etc/hopguard/config.toml
```

<div dir="rtl">

**گام ۲ — روی سرور ایران (Entry):**

</div>

```bash
hopguard init entry --token "hg1://PASTE_TOKEN_HERE" --output /etc/hopguard/config.toml
sudo hopguard tune --apply
sudo hopguard service --config /etc/hopguard/config.toml --apply
```

<div dir="rtl">

> **نکته فایروال:** روی **سرور خارج** (در حالت Direct) پورت‌های TCP `8443`، `2053`، `8080`، `9443` (و در صورت فعال بودن `port_hop` بازه `20000:20999/tcp`) باید باز باشند. روی **سرور ایران** پورت‌های سرویس کاربران (مثلاً `443/tcp`، `51820/udp`، `1080/tcp` یا `8081/tcp`) باید باز باشند.

---

## ۲. اتصال به پروتکل‌ها و پنل‌های فعلی

HopGuard ترافیک TCP و UDP را **به‌صورت کاملاً شفاف (Transparent)** عبور می‌دهد و رمزنگاری داخلی پروتکل شما (مثل REALITY یا WireGuard) را دستکاری نمی‌کند.

### Xray / 3x-ui (`VLESS + REALITY` یا `XHTTP`)

> **هشدار تداخل پورت `8443`:** ترنسپورت `tcp-tls` خود HopGuard به‌طور پیش‌فرض روی پورت `8443` سرور خارج گوش می‌دهد. در پنل `3x-ui` اینباند را روی `127.0.0.1` و پورت **`10443`** تنظیم کنید — **یا** پورت ترنسپورت HopGuard را با `--tls-port 18443` (یا در `hopguard setup`) تغییر دهید.

1. **در پنل `3x-ui` روی سرور خارج:** Listen را روی `127.0.0.1` و Port را روی `10443` قرار دهید.
2. **روی HopGuard سرور خارج:**

</div>

```bash
hopguard init exit --host EXIT_PUBLIC_IP --forward 443:10443/tcp --output /etc/hopguard/config.toml
```

<div dir="rtl">

*(اگر از `XHTTP` با HTTP/3 QUIC روی همین پورت استفاده می‌کنید، به‌جای `/tcp` از `/both` استفاده کنید: `--forward 443:10443/both`.)*

3. **در اپلیکیشن کاربر (`v2rayNG` / `Hiddify` / `Nekobox` / `Shadowrocket`):** فقط فیلد **Address** را به **آی‌پی سرور ایران (Entry)** و **Port** را به **`443`** تغییر دهید. سایر مقادیر (UUID، کلید عمومی REALITY، ShortId و SNI) بدون تغییر باقی می‌مانند.

### AmneziaWG 2.0 و WireGuard (انتقال ترافیک UDP داخل تانل TLS/WSS)

1. سرویس WireGuard یا AmneziaWG را روی سرور خارج روی `127.0.0.1:51820/udp` تنظیم کنید.
2. روی HopGuard سرور خارج:

</div>

```bash
hopguard init exit --host EXIT_PUBLIC_IP --forward 51820:51820/udp --output /etc/hopguard/config.toml
```

<div dir="rtl">

3. در فایل کانفیگ کاربر فقط `Endpoint` را به `ENTRY_PUBLIC_IP:51820` تغییر دهید و برای جلوگیری از افت سرعت صفحات HTTPS مقدار `MTU = 1280` تا `1360` قرار دهید.

### Hysteria 2 و TrustTunnel (پشتیبانی هم‌زمان TCP + UDP با `/both`)

</div>

```bash
# Hysteria 2 (روی پورت محلی 4443 سرور خارج):
hopguard init exit --host EXIT_PUBLIC_IP --forward 443:4443/both

# TrustTunnel (روی پورت محلی 10443 سرور خارج):
hopguard init exit --host EXIT_PUBLIC_IP --forward 443:10443/both
```

<div dir="rtl">

### MTProxyMax (پروکسی تلگرام)

</div>

```bash
# MTProxyMax روی 127.0.0.1:8888 سرور خارج:
hopguard init exit --host EXIT_PUBLIC_IP --forward 443:8888/tcp
```

<div dir="rtl">

سپس در لینک `tg://proxy` فقط `server` را به آی‌پی سرور ایران و `port` را به `443` تغییر دهید (Secret ثابت می‌ماند).

---

## ۳. استفاده بدون نیاز به پنل: پروکسی داخلی SOCKS5 و HTTP + کد QR

اگر نمی‌خواهید هیچ نرم‌افزار جانبی (Xray/3x-ui/WireGuard) روی سرور خارج نصب کنید، پروکسی داخلی رمزدار HopGuard را فعال کنید (محافظت ضد‌SSRF روی آی‌پی‌های خصوصی و لوکال به‌صورت پیش‌فرض فعال است):

</div>

```bash
# روی سرور خارج:
hopguard init exit \
  --host EXIT_PUBLIC_IP \
  --socks5-port 1080 --socks5-user sam --socks5-pass "StrongPass#2026" \
  --http-proxy-port 8081 --http-proxy-user sam --http-proxy-pass "StrongPass#2026"
```

<div dir="rtl">

پس از راه‌اندازی سرور ایران، برای ساخت فوری **QR Code قابل اسکن با گوشی** دستور زیر را روی سرور ایران اجرا کنید:

</div>

```bash
hopguard qr --config /etc/hopguard/config.toml --host YOUR_ENTRY_PUBLIC_IP
```

<div dir="rtl">

کاربران موبایل (`v2rayNG`، `Shadowrocket`، `Hiddify`، `Nekobox`) می‌توانند کد QR را اسکن کنند و کاربران دسکتاپ/ترمینال می‌توانند مستقیم از `HTTP_PROXY=http://sam:StrongPass#2026@ENTRY_IP:8081` استفاده کنند.

---

## ۴. عبور از Cloudflare CDN، سرور خارج پشتیبان و حالت معکوس (Reverse-Dial)

### عبور `ws-mux` و `wss` از پشت Cloudflare CDN (`--ws-host`)
اگر آی‌پی مستقیم سرور خارج فیلتر شد، دامنه متصل به کلودفلر خود را با `--ws-host` و `--sni` تنظیم کنید:

</div>

```bash
hopguard init exit \
  --host YOUR_EXIT_IP \
  --sni cdn.yourdomain.com \
  --ws-host cdn.yourdomain.com \
  --forward 443:10443/tcp
```

<div dir="rtl">

### سرور خارج پشتیبان (`--backup-exit`)
برای داشتن Failover خودکار بین چند سرور خارج، کافی است همان `config.toml` سرور خارج (با همان `psk`) را روی سرور پشتیبان اجرا کرده و آی‌پی آن را با `--backup-exit` اضافه کنید:

</div>

```bash
hopguard init exit \
  --host PRIMARY_EXIT_IP \
  --backup-exit BACKUP_EXIT_1_IP \
  --backup-exit BACKUP_EXIT_2_IP \
  --forward 443:10443/tcp
```

<div dir="rtl">

### حالت معکوس (`--mode reverse`)
در شرایطی که فایروال یا NAT اجازه برقراری اتصال از ایران به خارج را نمی‌دهد، حالت معکوس را انتخاب کنید تا **سرور خارج به سرور ایران وصل شود**:

</div>

```bash
# ۱. روی سرور خارج (آی‌پی سرور ایران را وارد کنید):
hopguard init exit --mode reverse --entry-host YOUR_ENTRY_IP --forward 443:10443/tcp

# ۲. روی سرور ایران (توکن چاپ‌شده را پیست کنید):
hopguard init entry --token "hg1://..."
```

<div dir="rtl">

*(در حالت معکوس، پورت‌های `8443`، `2053`، `8080` و `9443` باید روی فایروال سرور ایران باز باشند.)*

---

## ۵. مقابله با DPI شدید: استخر کانکشن (`pool.size`) و پورت‌هاپینگ (`port_hop`)

- **`pool.size = 4` تا `8`:** به جای عبور همه کاربران از یک سشن TCP، ترافیک بین چند سشن موازی پخش شده و هر ۵ دقیقه (`max_session_age_secs = 300`) به‌آرامی بازسازی می‌شود تا محدودیت سرعت روی تک‌کانکشن‌ها بی‌اثر شود.
- **پورت‌هاپینگ همگام (`[port_hop]`):** هر دو سرور با کلید `psk` و زمان UTC به‌صورت مستقل پورت مشترک بعدی در بازه `20000..20999` را محاسبه می‌کنند (حتماً ساعت دو سرور با NTP همگام باشد و بازه `20000:20999/tcp` روی فایروال سرور خارج باز باشد):

</div>

```bash
hopguard init exit --host EXIT_IP --pool-size 4 --port-hop --forward 443:10443/tcp
```

---

<div dir="rtl">

## ۶. آپدیت بدون قطعی (`SIGHUP`) و کنترل مصرف کاربران (`[limits]`)

### بارگذاری مجدد تنظیمات بدون قطع شدن کاربران (`SIGHUP`)
هر زمان پورت جدیدی به `[[forwards]]` اضافه کردید یا آی‌پی جدیدی در `backup_exits` گذاشتید، بدون ری‌استارت کردن سرویس و بدون قطع شدن کانکشن کاربران فعلی اجرا کنید:

</div>

```bash
sudo systemctl reload hopguard
# یا مستقیم با سیگنال:
sudo kill -HUP $(pidof hopguard)
```

<div dir="rtl">

### محدودسازی کانکشن هر IP، سرعت و سهمیه روزانه (`[limits]`)
در `/etc/hopguard/config.toml` (یا هنگام `init`):

</div>

```toml
[limits]
max_conns_per_ip = 32      # حداکثر کانکشن هم‌زمان برای هر IP (۰ = نامحدود)
max_kbps_per_conn = 4096   # حداکثر سرعت هر کانکشن به کیلوبایت بر ثانیه (۰ = نامحدود)
max_daily_gb = 100         # سقف حجم روزانه کل سرور به گیگابایت UTC (۰ = نامحدود)
```

---

<div dir="rtl">

## ۷. تست سلامت (`hopguard doctor`)، پنل TUI، داشبورد وب و ربات تلگرام

### اجرای عیب‌یاب ۶ مرحله‌ای (`doctor`) و پروب DPI

</div>

```bash
hopguard doctor
hopguard probe --config /etc/hopguard/config.toml
```

![نتیجه زنده Doctor و Probe](screenshots/06-doctor-probe.png)

<div dir="rtl">

اگر در ستون `CUTOFF` عددی مثل `@6` یا `@8` دیدید، یعنی DPI روی آن پورت/ترنسپورت پس از ۶ تا ۸ بسته اتصال را قطع کرده و HopGuard به‌صورت خودکار آن را کنار گذاشته و روی ترنسپورت سالم (مثل `wss` یا پورت‌هاپ) سوئیچ کرده است.

### پنل ترمینال زنده (`hopguard ui` یا `hopguard top`)

- **تب `[1]` نمای کلی:** امتیاز هر ۴ ترنسپورت، سلامت Pool، وضعیت SOCKS5/HTTP، نمودار RTT و سرعت TX/RX و رویدادها.

![تب اول — نمای کلی TUI](screenshots/02-tui-overview.png)

- **تب `[2]` پورت‌ها و عیب‌یابی:** نمایش سرور خارج فعال + سرورهای پشتیبان، لیست پورت‌های فوروارد/SOCKS5/HTTP و سرعت تست‌شده هر ترنسپورت.

![تب دوم — پورت‌ها و عیب‌یابی](screenshots/03-tui-transports.png)

- **تب `[3]` لاگ زنده و رویدادها:** تاریخچه کامل Failover، چرخش Pool و تست‌ها (`Up/Down`، `j/k`).

![تب سوم — لاگ رویدادها](screenshots/04-tui-logs.png)

- **پنجره توکن (`[t]`):** با کلید `t` در هر لحظه توکن `hg1://` را ببینید و کپی کنید (و با `?` راهنمای کلیدها باز می‌شود).

![پنجره توکن TUI](screenshots/05-tui-token-modal.png)

### داشبورد وب امن (از طریق SSH Tunnel)

پورت مدیریت `9090` به‌صورت پیش‌فرض فقط روی `127.0.0.1` باز است. هرگز آن را عمومی باز نکنید و از طریق SSH Tunnel به آن وصل شوید:

</div>

```bash
ssh -N -L 9090:127.0.0.1:9090 root@YOUR_SERVER_IP
# سپس در مرورگر سیستم خود باز کنید: http://127.0.0.1:9090/
```

![داشبورد وب HopGuard](screenshots/07-web-dashboard.png)

<div dir="rtl">

### ربات ادمین تلگرام
با وارد کردن `--telegram-token` و `--telegram-chat-id` هنگام نصب (یا بخش `[alerts]` در `config.toml`) هشدارهای Failover را در تلگرام دریافت کرده و با دستورات `/status`، `/probe`، `/switch [transport]`، `/rotate` و `/token` سرور را از راه دور کنترل کنید.

---

## ۸. چرخش خودکار لاگ، عیب‌یابی سریع و چک‌لیست امنیت

### چرخش خودکار لاگ و جلوگیری از پر شدن دیسک
- با اجرای `hopguard service --apply` به‌صورت خودکار فایل‌های `/etc/systemd/journald.conf.d/99-hopguard.conf` (سقف `200M` و نگهداری `7day`)، `/etc/logrotate.d/hopguard` و محدودیت‌های `MemoryMax=512M`، `TasksMax=4096` و `LogRateLimitBurst=200` نصب می‌شوند.
- برای اجرا خارج از systemd (داکر یا ویندوز) از چرخش لاگ داخلی استفاده کنید:

</div>

```bash
hopguard --log-file /var/log/hopguard/hopguard.log --log-max-mb 10 --log-max-files 5 run --config /etc/hopguard/config.toml
```

<div dir="rtl">

### عیب‌یابی سریع
1. **سرویس اجرا نمی‌شود:** خروجی `journalctl -u hopguard -n 40 --no-pager` و `hopguard doctor` را چک کنید. معمولاً تداخل پورت (مثلاً پورت `443` در اختیار nginx/xray) یا خطای فایروال است.
2. **پروب روی همه ترنسپورت‌ها Timeout می‌شود:** مطمئن شوید سرویس روی **سرور خارج** فعال است و هم `ufw` و هم فایروال پنل کلود (Hetzner/AWS/...) پورت‌های `8443`، `2053`، `8080` و `9443` را باز گذاشته‌اند.
3. **پورت‌هاپینگ قطع می‌شود:** ساعت UTC دو سرور را با `date -u` مقایسه کنید (اختلاف باید کمتر از یک بازه باشد) و بازه `20000:20999/tcp` را روی سرور خارج باز بگذارید.

### چک‌لیست امنیت
- [ ] `metrics_addr` را همیشه روی `127.0.0.1:9090` نگه دارید و برای مشاهده داشبورد از SSH Tunnel استفاده کنید.
- [ ] دسترسی `/etc/hopguard/config.toml` را روی `chmod 600` نگه دارید و توکن `hg1://` را در جای عمومی منتشر نکنید.
- [ ] سرویس‌های پشت HopGuard روی سرور خارج (`3x-ui`، `AmneziaWG`، `MTProxyMax`) را به `127.0.0.1` محدود کنید تا اسکنرها مستقیماً به آن‌ها دسترسی نداشته باشند.

---

## ۹. حالت تک‌سرور (`hopguard client` — اتصال با فقط ۱ سرور خارج)

اگر فقط **یک سرور خارج (Exit)** دارید و نمی‌خواهید یا نمی‌توانید سرور ایران بخرید، با **حالت تک‌سرور (Single-Server Client Mode)** برنامه HopGuard مستقیماً روی سیستم شخصی شما (**ویندوز، لینوکس یا روتر خانگی / OpenWrt**) اجرا می‌شود (باینری ویندوز `.exe` و لینوکس در [صفحه Releases](https://github.com/SamNet-dev/hopguard/releases/tag/v1) آماده دانلود است) و بدون نیاز به هیچ سرور میانی، مستقیماً از داخل تانل رمزنگاری‌شده HopGuard به سرور خارج وصل می‌شود — تمام تنظیمات از جمله **پورت‌های سفارشی ترنسپورت (`--tls-port` / `--wss-port` / ...)**، کلودفلر CDN و پورت‌هاپینگ خودکار از توکن خوانده می‌شوند.

۱. **روی سرور خارج:** حتماً پروکسی داخلی را فعال کنید:

</div>

```bash
hopguard init exit \
  --host YOUR_EXIT_IP \
  --socks5-port 1080 --socks5-user sam --socks5-pass "STRONG_PASS" \
  --pool-size 4 --port-hop
```

<div dir="rtl">

۲. **روی ویندوز، لینوکس یا روتر خودتان:** توکن `hg1://...` را به `hopguard client` بدهید (یا در `hopguard setup` گزینه `[3] Client` را انتخاب کنید):

</div>

```bash
# لینوکس (پروکسی‌های لوکال 127.0.0.1:1080 SOCKS5 و 127.0.0.1:8080 HTTP را باز می‌کند):
hopguard client "hg1://PASTE_TOKEN_HERE"

# ویندوز (در PowerShell یا CMD کنار فایل hopguard-x86_64-pc-windows-msvc.exe):
.\hopguard-x86_64-pc-windows-msvc.exe client "hg1://PASTE_TOKEN_HERE"

# اشتراک‌گذاری با گوشی‌های وای‌فای خانه و ذخیره کانفیگ برای اجرای بعدی:
hopguard client "hg1://PASTE_TOKEN_HERE" --bind 0.0.0.0 --save client.toml
hopguard client --config client.toml
```

<div dir="rtl">

۳. در مرورگر، تنظیمات پروکسی سیستم یا اپلیکیشن خود آدرس **`127.0.0.1:1080` (SOCKS5)** یا **`127.0.0.1:8080` (HTTP)** را با نام کاربری و رمز وارد کنید. از این لحظه تمام ارتباط شما از سیستم تا سرور خارج از ۴ ترنسپورت ضدقطعی، کلودفلر CDN و پورت‌هاپینگ HopGuard عبور می‌کند.

</div>
