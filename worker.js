/**
 * V2Ray Subscription Relay & Aggregator — Cloudflare Worker
 * ---------------------------------------------------------
 * امکانات:
 *   - گرفتن چند لینک سابسکریپشن v2ray و تجمیع همه کانفیگ‌ها در یک لینک واحد
 *   - ادیت دسته‌جمعی کانفیگ‌ها: تغییر آدرس (address/host)، fingerprint، allowInsecure،
 *     SNI، ALPN، پورت، نام (remark) و ...
 *   - پشتیبانی از vmess / vless / trojan / ss (shadowsocks)
 *   - یک UI ساده در مسیر «/» برای تنظیمات و ساختن لینک نهایی
 *
 * نصب:
 *   1) در داشبورد Cloudflare یک Worker بساز و کل این فایل را جایگزین کن (یا wrangler deploy).
 *   2) (اختیاری) یک متغیر محیطی به نام TOKEN تعریف کن تا لینک سابت محافظت‌شده باشد.
 *
 * استفاده:
 *   https://your-worker.workers.dev/           -> صفحه‌ی تنظیمات (UI)
 *   https://your-worker.workers.dev/feed?src=... -> لینک نهایی برای کلاینت
 */

const DEFAULTS = {
  // اگر مقدار داده شود، روی همه کانفیگ‌ها اعمال می‌شود. خالی = بدون تغییر.
  address: "",        // آدرس/هاست جدید (مثلا یک دامنه‌ی cleanIP یا CDN)
  sni: "",            // Server Name Indication جدید
  host: "",           // Host header جدید (برای ws/http)
  fp: "",             // fingerprint مثل: chrome, firefox, safari, ios, random
  alpn: "",           // مثل: h2,http/1.1
  port: "",           // پورت جدید
  path: "",           // path جدید (ws/grpc)
  allowInsecure: "",  // "true" یا "false" یا خالی (بدون تغییر)
  remarkPrefix: "",   // پیشوند برای نام کانفیگ‌ها
  // --- فیلتر و مرتب‌سازی ---
  include: "",        // فقط کانفیگ‌هایی که این کلمه/کلمات را در نام دارند (با , جدا)
  exclude: "",        // حذف کانفیگ‌هایی که این کلمه/کلمات را در نام دارند (با , جدا)
  protocols: "",      // فقط این پروتکل‌ها: مثلا vless,vmess,trojan,ss
  sort: "",           // "" | "name" | "name-desc"
  limit: "",          // حداکثر تعداد کانفیگ خروجی
  number: "",         // "true" = شماره‌گذاری خودکار نام‌ها (1. 2. 3. ...)
};

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === "/" || path === "") {
      return new Response(renderUI(), {
        headers: { "content-type": "text/html; charset=utf-8" },
      });
    }

    if (path === "/feed") {
      return handleSub(url, env);
    }

    return new Response("Not Found", { status: 404 });
  },
};

async function handleSub(url, env) {
  const p = url.searchParams;

  // احراز هویت اختیاری با TOKEN
  if (env && env.TOKEN) {
    if (p.get("token") !== env.TOKEN) {
      return new Response("Unauthorized", { status: 401 });
    }
  }

  // لینک‌های سابسکریپشن ورودی (با کاما یا newline جدا می‌شوند)
  const subsRaw = p.get("src") || "";
  const subUrls = subsRaw
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);

  if (subUrls.length === 0) {
    return new Response("پارامتر src خالی است. حداقل یک لینک بده.", {
      status: 400,
    });
  }

  // تنظیمات ادیت دسته‌جمعی
  const opts = { ...DEFAULTS };
  for (const k of Object.keys(DEFAULTS)) {
    const v = p.get(k);
    if (v !== null) opts[k] = v;
  }

  // فرمت خروجی: base64 (پیش‌فرض، سازگار با اکثر کلاینت‌ها) یا raw
  const format = (p.get("format") || "base64").toLowerCase();

  // گرفتن همه‌ی سابسکریپشن‌ها به صورت موازی
  const results = await Promise.allSettled(
    subUrls.map((u) => fetchSub(u))
  );

  let allLines = [];
  for (const r of results) {
    if (r.status === "fulfilled" && r.value) {
      allLines = allLines.concat(r.value);
    }
  }

  // پارس، ادیت و بازسازی هر کانفیگ
  const protoFilter = (opts.protocols || "")
    .split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  const includeWords = (opts.include || "")
    .split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  const excludeWords = (opts.exclude || "")
    .split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);

  let outConfigs = [];
  const seen = new Set();
  for (const line of allLines) {
    // فیلتر پروتکل
    if (protoFilter.length) {
      const m = line.match(/^(\w+):\/\//);
      const proto = m ? m[1].toLowerCase() : "";
      if (!protoFilter.includes(proto)) continue;
    }

    const config = transformConfig(line, opts);
    if (!config) continue;
    if (seen.has(config)) continue; // حذف تکراری
    seen.add(config);

    // فیلتر بر اساس نام (include/exclude)
    if (includeWords.length || excludeWords.length) {
      const name = (getRemark(config) || "").toLowerCase();
      if (includeWords.length && !includeWords.some((w) => name.includes(w))) continue;
      if (excludeWords.length && excludeWords.some((w) => name.includes(w))) continue;
    }

    outConfigs.push(config);
  }

  // مرتب‌سازی بر اساس نام
  if (opts.sort === "name" || opts.sort === "name-desc") {
    outConfigs.sort((a, b) =>
      (getRemark(a) || "").localeCompare(getRemark(b) || "", "en")
    );
    if (opts.sort === "name-desc") outConfigs.reverse();
  }

  // محدودیت تعداد
  const lim = parseInt(opts.limit, 10);
  if (!isNaN(lim) && lim > 0) outConfigs = outConfigs.slice(0, lim);

  // شماره‌گذاری خودکار نام‌ها
  if (opts.number === "true") {
    outConfigs = outConfigs.map((c, i) => setRemark(c, `${i + 1}. ${getRemark(c) || ""}`.trim()));
  }

  const body = outConfigs.join("\n");

  if (format === "raw") {
    return new Response(body, {
      headers: {
        "content-type": "text/plain; charset=utf-8",
        "profile-update-interval": "6",
        "subscription-userinfo": "",
      },
    });
  }

  // خروجی base64 استاندارد سابسکریپشن
  return new Response(b64encode(body), {
    headers: {
      "content-type": "text/plain; charset=utf-8",
      "profile-update-interval": "6",
    },
  });
}

/** یک لینک سابسکریپشن را می‌گیرد و به آرایه‌ای از خطوط کانفیگ تبدیل می‌کند */
async function fetchSub(subUrl) {
  try {
    const resp = await fetch(subUrl, {
      headers: {
        "User-Agent": "v2rayN/6.0 SubRelay",
      },
      cf: { cacheTtl: 60, cacheEverything: true },
    });
    if (!resp.ok) return [];
    let text = await resp.text();
    text = text.trim();

    // اگر محتوا base64 باشد، دیکد کن
    if (looksLikeBase64(text)) {
      try {
        text = b64decode(text);
      } catch (e) {
        // اگر دیکد نشد همان متن خام
      }
    }

    return text
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && /^(vmess|vless|trojan|ss|ssr):\/\//i.test(l));
  } catch (e) {
    return [];
  }
}

/** یک خط کانفیگ را بر اساس opts ادیت می‌کند و رشته‌ی جدید برمی‌گرداند */
function transformConfig(line, opts) {
  try {
    if (/^vmess:\/\//i.test(line)) return transformVmess(line, opts);
    if (/^vless:\/\//i.test(line)) return transformUriStyle(line, opts, "vless");
    if (/^trojan:\/\//i.test(line)) return transformUriStyle(line, opts, "trojan");
    if (/^ss:\/\//i.test(line)) return transformSS(line, opts);
    // ssr و سایر پروتکل‌ها بدون تغییر عبور می‌کنند
    return line;
  } catch (e) {
    return line; // در صورت خطا، اصل کانفیگ حفظ می‌شود
  }
}

/** vmess: یا base64(JSON) است یا URI-style (v2rayN 6+: vmess://uuid@host:port?params#remark) */
function transformVmess(line, opts) {
  const raw = line.slice("vmess://".length);
  let json;
  try {
    json = JSON.parse(b64decode(raw));
  } catch (e) {
    // فرمت URI-style: مثل vless/trojan پردازش می‌شود
    return transformUriStyle(line, opts, "vmess");
  }

  // فیلدهای vmess: add(address), port, id, aid, net, type, host, path, tls, sni, alpn, fp, ps(remark)
  if (opts.address) json.add = opts.address;
  if (opts.port) json.port = opts.port;
  if (opts.host) json.host = opts.host;
  if (opts.path) json.path = opts.path;
  if (opts.sni) json.sni = opts.sni;
  if (opts.alpn) json.alpn = opts.alpn;
  if (opts.fp) json.fp = opts.fp;
  if (opts.allowInsecure === "true") json.allowInsecure = true;
  if (opts.allowInsecure === "false") json.allowInsecure = false;
  if (opts.remarkPrefix) json.ps = opts.remarkPrefix + (json.ps || "");

  return "vmess://" + b64encode(JSON.stringify(json));
}

/** vless و trojan فرمت URI با query دارند */
function transformUriStyle(line, opts, scheme) {
  // scheme://uuid@host:port?params#remark
  const hashIdx = line.indexOf("#");
  let remark = "";
  let base = line;
  if (hashIdx !== -1) {
    remark = decodeURIComponent(line.slice(hashIdx + 1));
    base = line.slice(0, hashIdx);
  }

  const schemeSep = base.indexOf("://");
  const rest = base.slice(schemeSep + 3);

  const atIdx = rest.lastIndexOf("@");
  const userInfo = rest.slice(0, atIdx);
  let hostPart = rest.slice(atIdx + 1);

  let query = "";
  const qIdx = hostPart.indexOf("?");
  if (qIdx !== -1) {
    query = hostPart.slice(qIdx + 1);
    hostPart = hostPart.slice(0, qIdx);
  }

  // hostPart = host:port
  let host = hostPart;
  let port = "";
  const colonIdx = hostPart.lastIndexOf(":");
  if (colonIdx !== -1) {
    host = hostPart.slice(0, colonIdx);
    port = hostPart.slice(colonIdx + 1);
  }

  if (opts.address) host = opts.address;
  if (opts.port) port = opts.port;

  const params = new URLSearchParams(query);
  if (opts.sni) params.set("sni", opts.sni);
  if (opts.host) params.set("host", opts.host);
  if (opts.path) params.set("path", opts.path);
  if (opts.fp) params.set("fp", opts.fp);
  if (opts.alpn) params.set("alpn", opts.alpn);
  if (opts.allowInsecure === "true") params.set("allowInsecure", "1");
  if (opts.allowInsecure === "false") params.set("allowInsecure", "0");

  let newRemark = remark;
  if (opts.remarkPrefix) newRemark = opts.remarkPrefix + remark;

  const portStr = port ? ":" + port : "";
  const queryStr = params.toString() ? "?" + params.toString() : "";
  const remarkStr = newRemark ? "#" + encodeURIComponent(newRemark) : "";

  return `${scheme}://${userInfo}@${host}${portStr}${queryStr}${remarkStr}`;
}

/** shadowsocks: ss://base64(method:pass)@host:port#remark یا ss://base64(all)#remark */
function transformSS(line, opts) {
  const hashIdx = line.indexOf("#");
  let remark = "";
  let base = line;
  if (hashIdx !== -1) {
    remark = decodeURIComponent(line.slice(hashIdx + 1));
    base = line.slice(0, hashIdx);
  }

  const rest = base.slice("ss://".length);
  const atIdx = rest.lastIndexOf("@");

  if (atIdx !== -1) {
    // فرمت SIP002: ss://base64(method:pass)@host:port
    const userInfo = rest.slice(0, atIdx);
    let hostPart = rest.slice(atIdx + 1);

    let query = "";
    const qIdx = hostPart.indexOf("?");
    if (qIdx !== -1) {
      query = hostPart.slice(qIdx + 1);
      hostPart = hostPart.slice(0, qIdx);
    }

    let host = hostPart;
    let port = "";
    const colonIdx = hostPart.lastIndexOf(":");
    if (colonIdx !== -1) {
      host = hostPart.slice(0, colonIdx);
      port = hostPart.slice(colonIdx + 1);
    }

    if (opts.address) host = opts.address;
    if (opts.port) port = opts.port;

    const params = new URLSearchParams(query);
    if (opts.sni) params.set("sni", opts.sni);
    if (opts.host) params.set("host", opts.host);
    if (opts.path) params.set("path", opts.path);
    if (opts.fp) params.set("fp", opts.fp);

    let newRemark = remark;
    if (opts.remarkPrefix) newRemark = opts.remarkPrefix + remark;

    const portStr = port ? ":" + port : "";
    const queryStr = params.toString() ? "?" + params.toString() : "";
    const remarkStr = newRemark ? "#" + encodeURIComponent(newRemark) : "";

    return `ss://${userInfo}@${host}${portStr}${queryStr}${remarkStr}`;
  }

  // فرمت قدیمی: کل بخش base64 است — فقط remark را ویرایش می‌کنیم
  let newRemark = remark;
  if (opts.remarkPrefix) newRemark = opts.remarkPrefix + remark;
  const remarkStr = newRemark ? "#" + encodeURIComponent(newRemark) : "";
  return `ss://${rest}${remarkStr}`;
}

/* ---------------- کمکی‌ها ---------------- */

/** نام (remark) یک کانفیگ را استخراج می‌کند — با هر پروتکلی */
function getRemark(line) {
  try {
    if (/^vmess:\/\//i.test(line)) {
      try {
        const json = JSON.parse(b64decode(line.slice("vmess://".length)));
        return json.ps || "";
      } catch (e) { /* URI-style vmess: به #fragment برمی‌گردیم */ }
    }
    const hashIdx = line.indexOf("#");
    if (hashIdx !== -1) return decodeURIComponent(line.slice(hashIdx + 1));
    return "";
  } catch (e) {
    return "";
  }
}

/** نام (remark) یک کانفیگ را تغییر می‌دهد — با هر پروتکلی */
function setRemark(line, newRemark) {
  try {
    if (/^vmess:\/\//i.test(line)) {
      try {
        const json = JSON.parse(b64decode(line.slice("vmess://".length)));
        json.ps = newRemark;
        return "vmess://" + b64encode(JSON.stringify(json));
      } catch (e) { /* URI-style vmess */ }
    }
    const hashIdx = line.indexOf("#");
    const base = hashIdx !== -1 ? line.slice(0, hashIdx) : line;
    return base + "#" + encodeURIComponent(newRemark);
  } catch (e) {
    return line;
  }
}

function looksLikeBase64(s) {
  if (!s || /\s/.test(s.slice(0, 20)) === false) {
    // اگر با vmess:// و ... شروع شود قطعا base64 نیست
    if (/^(vmess|vless|trojan|ss|ssr):\/\//i.test(s)) return false;
  }
  return /^[A-Za-z0-9+/=\r\n]+$/.test(s.trim());
}

function b64encode(str) {
  // UTF-8 safe
  const bytes = new TextEncoder().encode(str);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function b64decode(str) {
  // پشتیبانی از base64url و padding ناقص
  str = str.replace(/-/g, "+").replace(/_/g, "/").replace(/\s/g, "");
  while (str.length % 4) str += "=";
  const bin = atob(str);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

/* ---------------- رابط کاربری ---------------- */

/* ---------------- رابط کاربری ---------------- */

function renderUI() {
  return `<!DOCTYPE html>
<html lang="fa">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sub Relay</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@400;500;700&display=swap" rel="stylesheet">
<style>
  :root { color-scheme: light; }
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; }
  body {
    font-family: 'Vazirmatn', Tahoma, system-ui, sans-serif;
    background: linear-gradient(165deg, #f8f9fd 0%, #edf0f9 60%, #e9ecf8 100%);
    color: #1c2130; min-height: 100vh; padding: 36px 16px 48px;
  }
  .wrap { max-width: 860px; margin: 0 auto; }
  header { text-align: center; margin-bottom: 26px; }
  .logo {
    width: 58px; height: 58px; border-radius: 17px; margin: 0 auto 14px;
    background: linear-gradient(135deg, #6366f1 0%, #8b5cf6 100%);
    display: flex; align-items: center; justify-content: center;
    font-size: 27px; box-shadow: 0 10px 24px -6px rgba(99,102,241,.45);
  }
  h1 { font-size: 22px; font-weight: 700; margin: 0 0 7px; color: #14182a; }
  .sub { font-size: 13px; color: #6d7387; margin: 0; line-height: 1.8; }
  .card {
    background: #ffffff; border: 1px solid #e7eaf3; border-radius: 18px;
    padding: 22px 22px 20px; margin-bottom: 16px;
    box-shadow: 0 1px 2px rgba(20,24,40,.04), 0 12px 28px -14px rgba(20,24,40,.12);
  }
  .sec-title { display: flex; align-items: center; gap: 9px; font-size: 14.5px; font-weight: 700; color: #14182a; margin-bottom: 6px; }
  .sec-title .dot { width: 9px; height: 9px; border-radius: 3.5px; background: linear-gradient(135deg,#6366f1,#8b5cf6); flex: none; }
  .sec-desc { font-size: 11.5px; color: #8b90a3; margin: 0 0 8px 18px; line-height: 1.7; }
  label { display: block; font-size: 12px; font-weight: 500; margin: 13px 0 5px; color: #545b71; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(235px, 1fr)); gap: 0 18px; }
  textarea, input, select {
    width: 100%; padding: 10px 12px; border-radius: 11px;
    border: 1.5px solid #dde1ec; background: #fbfcfe; color: #1c2130;
    font-size: 13px; transition: border-color .15s ease, box-shadow .15s ease, background .15s ease;
    direction: ltr; text-align: left;
  }
  textarea { min-height: 100px; resize: vertical; font-family: ui-monospace, 'Cascadia Code', Consolas, monospace; line-height: 1.7; }
  select { cursor: pointer; }
  textarea:focus, input:focus, select:focus {
    outline: none; border-color: #818cf8; background: #ffffff;
    box-shadow: 0 0 0 3.5px rgba(99,102,241,.15);
  }
  textarea::placeholder, input::placeholder { color: #a7acbd; }
  .out {
    word-break: break-all; background: #f6f7fb; border: 1.5px dashed #d9dde9;
    padding: 13px 14px; border-radius: 12px; font-size: 11.5px; color: #3f465c;
    font-family: ui-monospace, 'Cascadia Code', Consolas, monospace;
    min-height: 50px; line-height: 1.7; transition: border-color .2s ease, background .2s ease;
  }
  .out.live { border-color: #b9bef2; background: #f4f5fe; }
  .btnrow { display: flex; gap: 10px; flex-wrap: wrap; margin-top: 14px; }
  button {
    font-family: inherit; cursor: pointer; border-radius: 12px; font-size: 13.5px; font-weight: 700;
    padding: 11px 20px; transition: transform .12s ease, box-shadow .12s ease, background .12s ease;
  }
  button:disabled { opacity: .55; cursor: not-allowed; transform: none !important; box-shadow: none !important; }
  .primary {
    background: linear-gradient(135deg, #6366f1, #8b5cf6); color: #fff; border: none;
    box-shadow: 0 8px 18px -6px rgba(99,102,241,.5);
  }
  .primary:not(:disabled):hover { transform: translateY(-1px); box-shadow: 0 12px 24px -8px rgba(99,102,241,.55); }
  .primary:not(:disabled):active { transform: translateY(0); }
  .ghost { background: #ffffff; color: #4f46e5; border: 1.5px solid #d9ddf3; }
  .ghost:hover { background: #f4f5fe; transform: translateY(-1px); }
  .hint { font-size: 11px; color: #8b90a3; margin-top: 10px; line-height: 1.8; }
  @media (max-width: 600px) { body { padding: 20px 10px 36px; } .card { padding: 16px; border-radius: 14px; } }
</style>
</head>
<body dir="rtl">
<div class="wrap">
  <header>
    <div class="logo">🔗</div>
    <h1>رله و تجمیع‌کننده سابسکریپشن</h1>
    <p class="sub">چند ساب را یکی کن • همه کانفیگ‌ها را یکجا ویرایش کن • یک لینک نهایی بگیر</p>
  </header>

  <div class="card">
    <div class="sec-title"><span class="dot"></span>لینک‌های ورودی</div>
    <p class="sec-desc">هر خط یک لینک سابسکریپشن — همه با هم تجمیع و تکراری‌ها حذف می‌شوند.</p>
    <textarea id="subs" placeholder="https://example.com/sub1&#10;https://example.com/sub2"></textarea>
  </div>

  <div class="card">
    <div class="sec-title"><span class="dot"></span>ویرایش دسته‌جمعی کانفیگ‌ها</div>
    <p class="sec-desc">هر فیلدی که خالی بماند روی کانفیگ‌ها تغییری نمی‌دهد.</p>
    <div class="grid">
      <div><label>آدرس جدید (address / cleanIP)</label><input id="address" placeholder="104.16.0.1 or cdn.example.com"></div>
      <div><label>پورت جدید</label><input id="port" placeholder="443"></div>
      <div><label>SNI</label><input id="sni" placeholder="example.com"></div>
      <div><label>Host header</label><input id="host" placeholder="example.com"></div>
      <div><label>Fingerprint (fp)</label>
        <select id="fp">
          <option value="">بدون تغییر</option>
          <option value="chrome">chrome</option>
          <option value="firefox">firefox</option>
          <option value="safari">safari</option>
          <option value="ios">ios</option>
          <option value="android">android</option>
          <option value="edge">edge</option>
          <option value="random">random</option>
        </select>
      </div>
      <div><label>allowInsecure</label>
        <select id="allowInsecure">
          <option value="">بدون تغییر</option>
          <option value="true">true — نادیده گرفتن گواهی TLS</option>
          <option value="false">false</option>
        </select>
      </div>
      <div><label>ALPN</label><input id="alpn" placeholder="h2,http/1.1"></div>
      <div><label>Path (ws / grpc)</label><input id="path" placeholder="/path"></div>
      <div><label>پیشوند نام کانفیگ‌ها</label><input id="remarkPrefix" placeholder="[Relay] "></div>
      <div><label>فرمت خروجی</label>
        <select id="format">
          <option value="base64">base64 (پیش‌فرض)</option>
          <option value="raw">raw — متن خام</option>
        </select>
      </div>
    </div>
  </div>

  <div class="card">
    <div class="sec-title"><span class="dot"></span>فیلتر، مرتب‌سازی و امنیت</div>
    <div class="grid">
      <div><label>فقط نام‌های شامل (include)</label><input id="include" placeholder="🇩🇪,Germany"></div>
      <div><label>حذف نام‌های شامل (exclude)</label><input id="exclude" placeholder="expire,ads"></div>
      <div><label>فقط این پروتکل‌ها</label><input id="protocols" placeholder="vless,vmess,trojan"></div>
      <div><label>حداکثر تعداد کانفیگ</label><input id="limit" placeholder="50"></div>
      <div><label>مرتب‌سازی</label>
        <select id="sort">
          <option value="">بدون مرتب‌سازی</option>
          <option value="name">صعودی (A→Z)</option>
          <option value="name-desc">نزولی (Z→A)</option>
        </select>
      </div>
      <div><label>شماره‌گذاری نام‌ها</label>
        <select id="number">
          <option value="">خیر</option>
          <option value="true">بله (1. 2. 3. …)</option>
        </select>
      </div>
      <div><label>توکن (در صورت تنظیم روی Worker)</label><input id="token" placeholder="optional"></div>
    </div>
  </div>

  <div class="card">
    <div class="sec-title"><span class="dot"></span>لینک سابسکریپشن نهایی</div>
    <p class="sec-desc">این لینک را در کلاینت خود به‌عنوان Subscription اضافه کنید — با هر آپدیت، تازه‌ترین کانفیگ‌ها با ویرایش‌های شما برمی‌گردد.</p>
    <div class="out" id="result">—</div>
    <div class="btnrow">
      <button class="primary" id="copyBtn" onclick="copyLink()" disabled>کپی لینک</button>
      <button class="ghost" onclick="openLink()">باز کردن خروجی ↗</button>
    </div>
    <div class="hint">سازگار با تمام کلاینت‌های رایج (NG، N، Nekobox، Streisand، Hiddify و …).</div>
  </div>
</div>

<script>
function gen() {
  const result = document.getElementById('result');
  const subs = document.getElementById('subs').value.trim();
  if (!subs) { result.textContent = '—'; result.classList.remove('live'); document.getElementById('copyBtn').disabled = true; return; }
  const p = new URLSearchParams();
  p.set('src', subs.split(/\\n+/).map(function(s){return s.trim();}).filter(Boolean).join(','));
  const fields = ['address','port','sni','host','fp','allowInsecure','alpn','path','remarkPrefix','include','exclude','protocols','limit','sort','number','format','token'];
  for (const f of fields) {
    const v = document.getElementById(f).value.trim();
    if (v) p.set(f, v);
  }
  result.textContent = location.origin + '/feed?' + p.toString();
  result.classList.add('live');
  document.getElementById('copyBtn').disabled = false;
}
function copyLink() {
  const t = document.getElementById('result').textContent;
  if (t && t !== '—') {
    navigator.clipboard.writeText(t);
    const b = document.getElementById('copyBtn');
    const old = b.textContent;
    b.textContent = '✓ کپی شد';
    setTimeout(function(){ b.textContent = old; }, 1500);
  }
}
function openLink() {
  const t = document.getElementById('result').textContent;
  if (t && t !== '—') window.open(t, '_blank');
}
document.addEventListener('input', gen);
document.addEventListener('change', gen);
gen();
</script>
</body>
</html>`;
}
