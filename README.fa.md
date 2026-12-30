<div align="center">

```text
+===========================================================================+
|                                                                           |
|     _   _  ___  ____   ____ _   _   _    ____  ____                       |
|    | | | |/ _ \|  _ \ / ___| | | | / \  |  _ \|  _ \                      |
|    | |_| | | | | |_) | |  _| | | |/ _ \ | |_) | | | |                     |
|    |  _  | |_| |  __/| |_| | |_| / ___ \|  _ <| |_| |                     |
|    |_| |_|\___/|_|    \____|\___/_/   \_\_| \_\____/                      |
|                                                                           |
|      Synchronized Dual-Hop Tunnel & Self-Healing Anti-Censorship Plane    |
|                          SamNet Technologies                              |
+===========================================================================+
```

[![CI & Release](https://img.shields.io/github/actions/workflow/status/SamNet-dev/hopguard/release.yml?branch=main&label=CI%20%26%20Build&style=flat-square)](https://github.com/SamNet-dev/hopguard/actions/workflows/release.yml)
[![Release](https://img.shields.io/github/v/release/SamNet-dev/hopguard?style=flat-square&color=blue)](https://github.com/SamNet-dev/hopguard/releases)
[![Rust](https://img.shields.io/badge/rust-stable-orange?style=flat-square&logo=rust)](Cargo.toml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-green?style=flat-square)](LICENSE)

**زبان / Language:** **[🇺🇸 English (README.md)](README.md)** | **🇮🇷 فارسی** | **[📘 راهنمای کامل گام‌به‌گام فارسی (docs/GUIDE.fa.md)](docs/GUIDE.fa.md)**

<p align="center">
  <a href="https://packetspan.com/fa">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/SamNet-dev/SamNet-dev/main/assets/packetspan-fa-dark.png">
      <img src="https://raw.githubusercontent.com/SamNet-dev/SamNet-dev/main/assets/packetspan-fa-light.png" width="640" alt="PacketSpan: لب‌های رایگان CCNA در مرورگر">
    </picture>
  </a>
  <br>
  <sub><a href="https://packetspan.com/fa">packetspan.com/fa</a> &nbsp;·&nbsp; <a href="https://packetspan.com">English</a></sub>
</p>

<br/>

![نمای کلی ترمینال زنده HopGuard](docs/screenshots/02-tui-overview.png)

</div>

---

<div dir="rtl">

## HopGuard چیست؟

**HopGuard** یک ابزار تانل هوشمند و کنترل‌پلین خودترمیم‌شونده با زبان **Rust** (در قالب **یک فایل باینری استاتیک واحد**) است که هم برای سناریوی **دو‌سرور (ایران ⇄ خارج)** و هم **حالت تک‌سرور (`hopguard client` — فقط با ۱ سرور خارج، بدون نیاز به سرور ایران)** طراحی شده است.

تانل‌های ساده و فورواردرهای قدیمی در برابر سیستم‌های جدید بازرسی عمیق بسته (DPI) به‌طور خاموش از کار می‌افتند:
- **قطع شدن پس از ۶ تا ۱۰ بسته (Graylist Cutoff):** DPI اجازه برقراری TCP SYN و چند بسته اول را می‌دهد اما وسط هندشیک یا جریان دیتا اتصال را RST یا بلاک‌هول می‌کند.
- **محدودسازی سرعت روی هر کانکشن (Per-Flow Throttling):** روی کانکشن‌های طولانی پس از انتقال چند مگابایت افت شدید سرعت یا قطع ناگهانی رخ می‌دهد.
- **بلاک شدن ICMP / پینگ:** ابزارهای چک سلامت مبتنی بر `ping` هیچ درکی از قطع واقعی دیتا ندارند.
- **اسکنرهای فعال (Active Probing):** سرورهای ریلی ساده را شناسایی و آی‌پی آن‌ها را لیست‌سیاه می‌کنند.
- **اختلال شدید روی UDP خام:** پروتکل‌هایی مثل `AmneziaWG`، `WireGuard`، `Hysteria 2` و `QUIC` روی لینک‌های بین‌المللی دچار پکت‌لاس شدید می‌شوند.

**HopGuard تمام این مشکلات را یک‌جا و بدون نیاز به اسکریپت‌های جانبی حل می‌کند:**
1. **۴ ترنسپورت هم‌زمان (`tcp-tls`، `wss`، `ws-mux`، `tcp-mux`)** روی مالتی‌پلکسر `yamux` با احراز هویت دوطرفه `HMAC-SHA256` و TLS Channel Binding.
2. **استخر چندکانکشنی (`pool.size` از ۱ تا ۱۶)** با چرخش خودکار سشن‌ها برای دور زدن محدودیت سرعت روی هر فلو.
3. **پورت‌هاپینگ همگام (`port_hop`)** با `HMAC-SHA256(psk, epoch_window)` بدون نیاز به سیگنالینگ جانبی.
4. **پروب جریان پیوسته (غیر از ICMP):** ارسال ۲۴ فریم ۱ کیلوبایتی رمزنگاری‌شده برای تشخیص دقیق نقطه قطع (`cutoff_at`)، اندازه‌گیری `p50/p95` و سوئیچ خودکار (Failover) به سالم‌ترین ترنسپورت یا **سرور خارج پشتیبان (`--backup-exit`)**.
5. **پاسخ فریبنده `HTTP/1.1 404 Not Found`** به اسکنرها و چک دقیق مسیر WebSocket.
6. پشتیبانی کامل از **هر دو حالت**: هم **ریلی شفاف TCP/UDP** برای سرویس‌های فعلی شما (`Xray/3x-ui`، `AmneziaWG 2.0`، `WireGuard`، `Hysteria 2`، `TrustTunnel`، `MTProxyMax`) و هم **پروکسی داخلی SOCKS5 و HTTP/HTTPS `CONNECT`** بدون نیاز به نصب هیچ ابزار اضافه‌ای روی سرور خارج!

---

## چرا HopGuard بهترین انتخاب است؟

بیشتر ادمین‌ها مجبورند بین `Backhaul` یا `Rathole`، کران‌جاب‌های شکننده، اسکریپت‌های منیجر جداگانه، تنظیم دستی فایروال و نصب جداگانه Xray/پروکسی سرگردان شوند. **HopGuard کل این چرخه را در یک باینری Rust سریع، امن و کم‌مصرف یکپارچه کرده است.**

<details>
<summary><strong>برای مشاهده مقایسه کامل با Backhaul، Rathole، WaterWall، GOST، wstunnel، frp و Chisel کلیک کنید</strong></summary>

<br/>

| قابلیت | **HopGuard** | Backhaul | Rathole | WaterWall | GOST | wstunnel | frp | Chisel |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **۴ ترنسپورت هم‌زمان + سوئیچ خودکار (Auto-Failover)** | **داخلی و خودکار** | دستی / اسکریپت | تک ترنسپورت | زنجیره JSON دستی | دستی | فقط WS/H2 | تک ترنسپورت | فقط WS/SSH |
| **تشخیص قطع ۶–۱۰ بسته‌ای DPI (بدون ICMP)** | **داخلی (۲۴×۱KB)** | ندارد | ندارد | ندارد | ندارد | ندارد | ندارد | ندارد |
| **پورت‌هاپینگ همگام `HMAC-SHA256`** | **داخلی** | ندارد | ندارد | ندارد | فقط با اسکریپت | ندارد | ندارد | ندارد |
| **Failover خودکار به سرور خارج پشتیبان (`--backup-exit`)** | **داخلی** | ندارد | ندارد | دستی | دستی | ندارد | ندارد | ندارد |
| **حالت مستقیم (Direct) + معکوس (Reverse-Dial)** | **هر دو داخلی** | تمرکز بر Reverse | فقط Reverse | دستی | دستی | دارد | فقط Reverse | دارد |
| **پروکسی داخلی SOCKS5 + HTTP `CONNECT` + ضد SSRF** | **داخلی** | ندارد | ندارد | پیچیده | دارد | دارد | با پلاگین | فقط SOCKS5 |
| **پشتیبانی Cloudflare CDN (`--ws-host`)** | **داخلی** | دارد | ندارد | دارد | دارد | دارد | محدود | هدر دستی |
| **بارگذاری مجدد بدون قطعی (`SIGHUP` Hot-Reload)** | **داخلی** | ندارد | دارد | ندارد | با API | ندارد | دستور reload | ندارد |
| **محدودیت کانکشن هر IP، سرعت و سهمیه روزانه (`[limits]`)** | **داخلی** | ندارد | ندارد | ندارد | محدود | ندارد | فقط پهنای باند | ندارد |
| **فریب اسکنر فعال (HTTP 404 Decoy) + قفل مسیر WS** | **داخلی** | ندارد | ندارد | محدود | ندارد | محدود | ندارد | ندارد |
| **ساخت QR Code ترمینال برای گوشی (`hopguard qr`)** | **داخلی** | ندارد | ندارد | ندارد | ندارد | ندارد | ندارد | ندارد |
| **پنل ترمینال ۳ تب (TUI) + داشبورد وب + ربات تلگرام** | **هر سه داخلی** | اسکریپت جانبی | ندارد | ندارد | ندارد | ندارد | وب ساده | ندارد |
| **ویزارد نصب تعاملی `hopguard setup` + ابزار `doctor`** | **داخلی** | اسکریپت جانبی | ندارد | ندارد | ندارد | ندارد | ندارد | ندارد |
| **چرخش خودکار لاگ + سقف حافظه و دیسک systemd** | **داخلی** | بیرونی | بیرونی | بیرونی | بیرونی | بیرونی | ساده | ندارد |

**تفاوت‌های کلیدی HopGuard با بقیه:**
- **در مقایسه با Backhaul:** در Backhaul برای TUI، مانیتورینگ و ربات نیاز به اسکریپت‌های جانبی دارید؛ همچنین سوئیچ خودکار ۴ ترنسپورت، تست ۲۴ فریمی برای تشخیص قطع DPI، پورت‌هاپینگ، سرور خارج پشتیبان و پروکسی داخلی SOCKS5/HTTP ندارد.
- **در مقایسه با Rathole:** هر تانل به یک پورت و یک ترنسپورت ثابت محدود است و ابزار عیب‌یابی DPI، پورت‌هاپینگ، Failover چندسروره، پروکسی داخلی و پنل TUI/Web/تلگرام ندارد.
- **در مقایسه با WaterWall:** تنظیم WaterWall نیازمند نوشتن فایل‌های JSON پیچیده و چندلایه است و فاقد ویزارد نصب ساده، پروب امتیازدهی خودکار، داشبورد گرافیکی و ربات تلگرام است.
- **در مقایسه با GOST / wstunnel / frp / Chisel:** این ابزارها عمومی هستند و ویژگی‌های ضد‌فیلترینگ مثل تشخیص قطع ۶–۱۰ بسته‌ای، پورت‌هاپینگ همگام، دکوی HTTP 404 و جفت‌سازی یک‌خطی با توکن `hg1://` را یکجا ندارند.

</details>

---

## نصب تک‌خطی (برای سرور ایران و خارج)

این دستور را ابتدا روی **سرور خارج (Exit)** و سپس روی **سرور ایران / داخلی (Entry)** اجرا کنید:

</div>

```bash
curl -fsSL https://raw.githubusercontent.com/SamNet-dev/hopguard/main/scripts/install.sh | sudo bash
```

<div dir="rtl">

نصب‌کننده هوشمند به‌صورت خودکار باینری استاتیک را دانلود و `SHA256` آن را بررسی می‌کند، ویزارد تعاملی **`hopguard setup`** را اجرا می‌کند، پورت‌های فایروال UFW را باز می‌کند، بهینه‌سازی کرنل (BBR) را اعمال می‌کند و سرویس `hopguard.service` را همراه با محدودیت لاگ و حافظه راه‌اندازی می‌کند.

برای **آپدیت بدون پاک شدن تنظیمات** یا **حذف کامل**:

</div>

```bash
curl -fsSL https://raw.githubusercontent.com/SamNet-dev/hopguard/main/scripts/install.sh | sudo bash -s -- --upgrade
curl -fsSL https://raw.githubusercontent.com/SamNet-dev/hopguard/main/scripts/install.sh | sudo bash -s -- --uninstall
```

---

<div dir="rtl">

## ویزارد تعاملی نصب (ساده‌ترین روش برای همه)

اگر باینری را نصب دارید کافی است اجرا کنید و بین **`[1] Exit` (سرور خارج)**، **`[2] Entry` (سرور ایران)** یا **`[3] Client` (حالت تک‌سرور روی سیستم شخصی یا روتر)** انتخاب کنید. همچنین در صورت تداخل پورت‌های پیش‌فرض (`8443/2053/8080/9443`) با `3x-ui` یا `nginx`، ویزارد امکان **تغییر پورت ترنسپورت‌ها** را هم می‌دهد:

</div>

```bash
sudo hopguard setup
```

![ویزارد نصب تعاملی HopGuard](docs/screenshots/01-setup-wizard.png)

---

<div dir="rtl">

## دو حالت کارکرد + امکانات پیشرفته

### ۱. حالت ریلی شفاف (Transparent Relay — بدون تغییر کانفیگ کاربران)
اگر روی سرور خارج از `Xray / 3x-ui`، `AmneziaWG 2.0`، `WireGuard`، `Hysteria 2`، `TrustTunnel` یا `MTProxyMax` استفاده می‌کنید، HopGuard ترافیک TCP و UDP را بدون دستکاری به سرور خارج می‌رساند. کاربران در اپلیکیشن خود فقط آی‌پی سرور را به **آی‌پی سرور ایران (Entry)** تغییر می‌دهند:

</div>

```bash
# روی سرور خارج (Exit):
hopguard init exit --host YOUR_EXIT_IP --forward 443:10443/tcp --forward 51820:51820/udp

# روی سرور ایران (Entry) با توکن چاپ‌شده:
hopguard init entry --token "hg1://..."
```

<div dir="rtl">

### ۲. حالت پروکسی داخلی آماده (SOCKS5 + HTTP/HTTPS `CONNECT` + QR Code)
بدون نیاز به نصب Xray یا VPN روی سرور خارج! با یک دستور هم SOCKS5 و هم HTTP Proxy رمزدار روی سرور ایران فعال می‌شود و می‌توانید با `hopguard qr` کد QR آن را مستقیم با گوشی (`v2rayNG`، `Shadowrocket`، `Hiddify`، `Nekobox`) اسکن کنید:

</div>

```bash
# روی سرور خارج:
hopguard init exit --host YOUR_EXIT_IP \
  --socks5-port 1080 --socks5-user sam --socks5-pass "STRONG_PASS" \
  --http-proxy-port 8081 --http-proxy-user sam --http-proxy-pass "STRONG_PASS"

# نمایش QR Code قابل اسکن روی سرور ایران:
hopguard qr --config /etc/hopguard/config.toml --host YOUR_ENTRY_IP
```

<div dir="rtl">

### ۳. اتصال از پشت Cloudflare CDN (`--ws-host`)
برای عبور `ws-mux` از پشت کلودفلر یا CDNهای دیگر:

</div>

```bash
hopguard init exit --host cdn.yourdomain.com --ws-host cdn.yourdomain.com --forward 443:10443/tcp
```

<div dir="rtl">

فقط `ws-mux` از CDN عبور می‌کند. `wss` و `tcp-tls` گواهی TLS خود سرور خارج را بررسی می‌کنند و CDN آن را عوض می‌کند، پس HopGuard اتصال را رد می‌کند. مقدار `--host` باید همان دامنه پروکسی‌شده (ابر نارنجی) باشد، نه آی‌پی سرور. خود `ws-mux` رمزنگاری ندارد؛ آن را برای ترافیک رمزشده مثل Xray یا WireGuard به کار ببرید.

### ۴. سرور خارج پشتیبان (Multi-Exit Failover) و حالت معکوس (Reverse-Dial)
- **سرور خارج پشتیبان:** با افزودن `--backup-exit BACKUP_IP` اگر سرور خارج اصلی قطع یا فیلتر شود، ترافیک به‌صورت خودکار روی سرور پشتیبان منتقل می‌شود.
- **حالت معکوس (`--mode reverse`):** وقتی ارتباط از ایران به خارج مسدود است، سرور خارج به سمت سرور ایران وصل می‌شود (`--entry-host YOUR_ENTRY_IP`).
- **آپدیت بدون قطعی (`SIGHUP`):** پس از ویرایش پورت‌های `[[forwards]]` یا `backup_exits` در فایل کانفیگ، دستور `sudo systemctl reload hopguard` را بزنید تا بدون قطع شدن کانکشن کاربران فعلی اعمال شود.
- **کنترل مصرف (`[limits]`):** با `--max-conns` (سقف کل، پیش‌فرض ۲۰۴۸)، `--max-conns-per-ip`، `--max-kbps-per-conn` و `--max-daily-gb` از اشباع سرور توسط یک کاربر جلوگیری کنید.

### ۵. حالت تک‌سرور (`hopguard client` — فقط با ۱ سرور خارج، بدون نیاز به سرور ایران)
اگر فقط یک سرور خارج دارید، کافی است روی سرور خارج Exit را با پروکسی داخلی راه‌اندازی کنید و از روی **ویندوز، لینوکس یا روتر شبکه خانگی** مستقیم با `hopguard client` (یا گزینه `[3] Client` در `hopguard setup`) به سرور خارج وصل شوید — ترافیک بین دستگاه شما تا سرور خارج کاملاً داخل تانل رمزنگاری‌شده TLS/WSS/Port-Hopping عبور می‌کند (فایل اجرایی ویندوز و لینوکس در [بخش Releases](https://github.com/SamNet-dev/hopguard/releases/latest) موجود است):

</div>

```bash
# ۱) روی سرور خارج (حتماً SOCKS5 یا HTTP Proxy را فعال کنید):
hopguard init exit --host YOUR_EXIT_IP --socks5-port 1080 --socks5-user sam --socks5-pass "STRONG_PASS" --pool-size 4

# ۲) روی لینوکس یا ویندوز (پروکسی لوکال 127.0.0.1:1080 SOCKS5 و 127.0.0.1:8080 HTTP می‌سازد):
hopguard client "hg1://PASTE_EXIT_TOKEN_HERE"
# در ویندوز:
hopguard-x86_64-pc-windows-msvc.exe client "hg1://PASTE_EXIT_TOKEN_HERE"

# ۳) اشتراک‌گذاری با گوشی‌های وای‌فای خانه و ذخیره کانفیگ:
hopguard client "hg1://PASTE_EXIT_TOKEN_HERE" --bind 0.0.0.0 --save client.toml
```

<div dir="rtl">

### ۶. تغییر پورت ترنسپورت‌ها در صورت اشغال بودن پورت (`8443` / `8080`)
اگر روی سرور خارج سرویس دیگری مثل `3x-ui` یا `nginx` پورت‌های `8443` یا `8080` را اشغال کرده است، کافی است پورت هر ۴ ترنسپورت را هم در `hopguard setup` و هم با فلگ‌های CLI تغییر دهید — تمام پورت‌های جدید خودکار داخل توکن `hg1://` ذخیره و به سرور ایران یا کلاینت منتقل می‌شوند:

</div>

```bash
hopguard init exit --host YOUR_EXIT_IP \
  --tls-port 18443 --wss-port 12053 --ws-port 18080 --tcp-port 19443 \
  --socks5-port 1080
```

<div dir="rtl">

---

## تست سلامت (`doctor`)، پنل ترمینال (TUI) و داشبورد وب

برای بررسی سلامت لینک، تشخیص قطع ۶–۱۰ بسته‌ای DPI و بررسی تداخل پورت‌ها:

</div>

```bash
hopguard doctor
hopguard probe --config /etc/hopguard/config.toml
```

![خروجی ابزار Doctor و Probe](docs/screenshots/06-doctor-probe.png)

<div dir="rtl">

### پنل ترمینال ۳ تب (`hopguard ui`)

</div>

| نمای کلی (`[1]`) | پورت‌ها، پروکسی‌ها و عیب‌یابی (`[2]`) |
| :---: | :---: |
| ![TUI Overview](docs/screenshots/02-tui-overview.png) | ![TUI Forwards and Diagnostics](docs/screenshots/03-tui-transports.png) |

| لاگ زنده و Failover (`[3]`) | پنجره توکن جفت‌سازی (`[t]`) |
| :---: | :---: |
| ![TUI Event Log](docs/screenshots/04-tui-logs.png) | ![TUI Pairing Token Modal](docs/screenshots/05-tui-token-modal.png) |

<div dir="rtl">

### داشبورد وب امن (از طریق SSH Tunnel)

</div>

```bash
ssh -L 9090:127.0.0.1:9090 root@YOUR_SERVER_IP
# سپس در مرورگر باز کنید: http://127.0.0.1:9090/
```

![داشبورد وب زنده HopGuard](docs/screenshots/07-web-dashboard.png)

---

<div dir="rtl">

## راهنمای کامل فارسی

برای آموزش گام‌به‌گام و کامل (اتصال به `3x-ui / Xray`، `AmneziaWG 2.0`، `WireGuard`، `Hysteria 2`، `TrustTunnel`، `MTProxyMax`، کلودفلر CDN، پورت‌هاپینگ، ربات تلگرام، چرخش لاگ و عیب‌یابی):

👉 **[مشاهده راهنمای کامل عملیاتی به زبان فارسی (docs/GUIDE.fa.md)](docs/GUIDE.fa.md)**

</div>

---

<div align="center">
ساخته‌شده توسط <strong>SamNet Technologies</strong> • منتشرشده تحت مجوز <a href="LICENSE">Apache License 2.0</a> (ذکر نام <strong>SamNet Technologies</strong> در هرگونه کپی یا فورک الزامی است)
</div>
