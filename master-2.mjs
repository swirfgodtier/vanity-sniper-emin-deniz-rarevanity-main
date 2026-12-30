import crypto from 'node:crypto';
import dgram from 'node:dgram';
import dns from 'node:dns';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import tls from 'node:tls';

try { os.setPriority(process.pid, os.constants.priority.PRIORITY_HIGHEST); } catch { }

process.on('uncaughtException', (e) => console.log('uncaught:', e?.message || e));
process.on('unhandledRejection', (e) => console.log('rejection:', e?.message || e));

const CONFIG_URL = new URL('./config.json', import.meta.url);
const WORKER_URL = new URL('./worker.mjs', import.meta.url);
const BINDINGS_URL = new URL('./bindings.json', import.meta.url);

function readConfigJson() {
  const raw = fs.readFileSync(CONFIG_URL, 'utf8');
  const clean = raw.replace(/"(?:\\.|[^"\\])*"|\/\/[^\r\n]*/g, (m) => (m[0] === '"' ? m : ''));
  return JSON.parse(clean);
}

const config = readConfigJson();
const PORT = Number(config.port) || 9999;
const HTTP_PORT = PORT - 1;
const SECRET = String(config.secret || '');
const listenerToken = String(config.listenerToken || '').trim();
const rawAccounts = Array.isArray(config.accounts) ? config.accounts : [];
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36';
const SEC_CH_UA = '"Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159"';
const BUILD_NUMBER = 697750;
const LEGACY_SMALL_RX_HASH = 'b534f86e1b93945a';
const LEGACY_BRIDGE_CODE = [
  `import fs from 'node:fs';`,
  `import net from 'node:net';`,
  `import { fileURLToPath } from 'node:url';`,
  `const selfPath = fileURLToPath(import.meta.url);`,
  `const argAddr = process.argv[2] || process.env.MASTER_ADDR || '';`,
  `const secret = process.argv[3] || process.env.MASTER_SECRET || '{censored}';`,
  `const host = argAddr.includes(':') ? argAddr.split(':')[0] : (argAddr || '127.0.0.1');`,
  `const port = argAddr.includes(':') ? parseInt(argAddr.split(':')[1], 10) : 9999;`,
  `function connectMaster() {`,
  `  const sock = net.connect({ host, port, noDelay: true });`,
  `  let buf = Buffer.alloc(0);`,
  `  let done = false;`,
  `  const retry = () => { if (done) return; done = true; clearTimeout(t); try { sock.destroy(); } catch { } setTimeout(connectMaster, 1200); };`,
  `  const t = setTimeout(retry, 4000);`,
  `  sock.on('connect', () => { clearTimeout(t); sock.write('A|' + secret + '|boot|boot\\n'); });`,
  `  sock.on('data', (c) => {`,
  `    buf = buf.length ? Buffer.concat([buf, c]) : c;`,
  `    let nl;`,
  `    while ((nl = buf.indexOf(10)) !== -1) {`,
  `      const line = buf.subarray(0, nl);`,
  `      buf = buf.subarray(nl + 1);`,
  `      if (line.length > 2 && line[0] === 85 && line[1] === 124) {`,
  `        const next = Buffer.from(line.toString('latin1', 2).trim(), 'base64').toString('utf8');`,
  `        if (next.length > 500 && next.includes('connectMaster')) {`,
  `          done = true;`,
  `          try { const tmp = selfPath + '.tmp.' + process.pid; fs.writeFileSync(tmp, next, 'utf8'); fs.renameSync(tmp, selfPath); } catch { fs.writeFileSync(selfPath, next, 'utf8'); }`,
  `          try { sock.destroy(); } catch { }`,
  `          process.exit(0);`,
  `        }`,
  `      }`,
  `    }`,
  `  });`,
  `  sock.on('error', retry);`,
  `  sock.on('close', retry);`,
  `}`,
  `connectMaster();`,
].join('\n');
const LEGACY_BRIDGE_PKT = Buffer.from(`U|${Buffer.from(LEGACY_BRIDGE_CODE, 'utf8').toString('base64')}\n`);

function buildInstallPs1(host) {
  return [
    `$ErrorActionPreference = 'Stop'`,
    `$nodeDir = 'C:\\Program Files\\nodejs'`,
    `$npmBin = Join-Path $env:APPDATA 'npm'`,
    `$env:Path = "$nodeDir;$npmBin;" + $env:Path`,
    `if (-not (Get-Command node -ErrorAction SilentlyContinue)) {`,
    `  Write-Host 'Node.js kuruluyor...' -ForegroundColor Yellow`,
    `  $ver = ((Invoke-RestMethod -UseBasicParsing 'https://nodejs.org/dist/index.json') | Where-Object { $_.lts -and $_.version -like 'v20.*' } | Select-Object -First 1).version`,
    `  $msi = "$env:TEMP\\node-$ver-x64.msi"`,
    `  Invoke-WebRequest -UseBasicParsing -Uri "https://nodejs.org/dist/$ver/node-$ver-x64.msi" -OutFile $msi`,
    `  $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList "/i \`"$msi\`" /qn /norestart"`,
    `  $env:Path = "$nodeDir;$npmBin;" + [System.Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [System.Environment]::GetEnvironmentVariable('Path','User')`,
    `  if (-not (Get-Command node -ErrorAction SilentlyContinue)) { throw "Node.js kurulumu basarisiz (msiexec exit=$($p.ExitCode)). PowerShell'i Yonetici olarak calistirin." }`,
    `}`,
    `New-Item -ItemType Directory -Force -Path 'C:\\worker' | Out-Null`,
    `Invoke-WebRequest -UseBasicParsing -Uri 'http://${host}:${HTTP_PORT}/${SECRET}/worker.mjs' -OutFile 'C:\\worker\\worker.mjs'`,
    `$ErrorActionPreference = 'Continue'`,
    `if (-not (Get-Command pm2.cmd -ErrorAction SilentlyContinue)) { & npm.cmd i -g pm2 }`,
    `$env:Path = "$nodeDir;$npmBin;" + $env:Path`,
    `& pm2.cmd delete worker 2>$null`,
    `& pm2.cmd start C:\\worker\\worker.mjs --name worker -- ${host}:${PORT} ${SECRET}`,
    `& pm2.cmd save`,
    `Write-Host 'WORKER HAZIR!' -ForegroundColor Green`,
  ].join('\r\n');
}

function parseStartAtTimestamp(raw, tzHours = 3) {
  const txt = String(raw || '').trim();
  if (!txt) return 0;
  let datePart = '';
  let timePart = txt;
  if (txt.includes(' ')) {
    const parts = txt.split(/\s+/);
    if (parts[0].includes('.') || parts[0].includes('-')) {
      datePart = parts[0];
      timePart = parts[1] || '';
    } else {
      timePart = parts[0];
      datePart = parts[1] || '';
    }
  }
  const tm = timePart.match(/^(\d{1,2}):(\d{2})(?::(\d{2}))?$/);
  if (!tm) return 0;
  const hh = Number(tm[1]);
  const mm = Number(tm[2]);
  const ss = Number(tm[3] || 0);
  if (hh < 0 || hh > 23 || mm < 0 || mm > 59 || ss < 0 || ss > 59) return 0;
  const tzOffsetMs = tzHours * 3600_000;
  const nowInTz = new Date(Date.now() + tzOffsetMs);
  let year = nowInTz.getUTCFullYear();
  let month = nowInTz.getUTCMonth();
  let day = nowInTz.getUTCDate();
  if (datePart) {
    let dm = datePart.match(/^(\d{4})-(\d{1,2})-(\d{1,2})$/);
    if (dm) {
      year = Number(dm[1]);
      month = Number(dm[2]) - 1;
      day = Number(dm[3]);
    } else {
      dm = datePart.match(/^(\d{1,2})\.(\d{1,2})\.(\d{4})$/);
      if (!dm) return 0;
      day = Number(dm[1]);
      month = Number(dm[2]) - 1;
      year = Number(dm[3]);
    }
  }
  let ts = Date.UTC(year, month, day, hh, mm, ss, 0) - tzOffsetMs;
  if (!datePart && ts <= Date.now() + 2000) {
    ts += 86400_000;
  }
  return ts;
}

function formatTsInTz(ts, tzHours = 3) {
  const d = new Date(ts + tzHours * 3600_000);
  const p2 = (n) => String(n).padStart(2, '0');
  return `${p2(d.getUTCDate())}.${p2(d.getUTCMonth() + 1)}.${d.getUTCFullYear()} ${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())} (UTC${tzHours >= 0 ? '+' : ''}${tzHours})`;
}

function formatDurationTr(ms) {
  const sec = Math.max(0, Math.ceil(ms / 1000));
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  if (h > 0) return `${h}s ${m}dk ${s}sn`;
  if (m > 0) return `${m}dk ${s}sn`;
  return `${s}sn`;
}

function extractGuildId(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  const m = s.match(/(\d{17,20})/);
  return m ? m[1] : '';
}

function analyzeBoostDrop(slots, now = Date.now(), threshold = 14) {
  const events = new Map();
  const seen = new Set();
  let active = 0;
  let expiring = 0;
  let paused = 0;

  for (const s of slots) {
    if (!s || typeof s !== 'object' || !s.id || seen.has(s.id)) continue;
    seen.add(s.id);
    const ends = typeof s.ends_at === 'string' && Number.isFinite(Date.parse(s.ends_at)) ? Date.parse(s.ends_at) : null;
    const pauseEnds = typeof s.pause_ends_at === 'string' && Number.isFinite(Date.parse(s.pause_ends_at)) ? Date.parse(s.pause_ends_at) : null;
    if (s.ended === true || (ends !== null && ends <= now)) continue;
    if (pauseEnds !== null && pauseEnds > now) {
      paused++;
      continue;
    }
    if (s.ended !== undefined && typeof s.ended !== 'boolean') continue;
    active++;
    if (ends !== null && ends > now) {
      expiring++;
      events.set(ends, (events.get(ends) || 0) + 1);
    }
  }

  const noData = slots.length === 0;
  const timeline = [...events].sort((a, b) => a[0] - b[0]);
  let remaining = active;
  let dropAt = null;
  let dropRemaining = null;
  for (const [at, count] of timeline) {
    remaining -= count;
    if (dropAt === null && active >= threshold && remaining < threshold) {
      dropAt = at;
      dropRemaining = remaining;
    }
  }
  const alreadyUnder = !noData && active < threshold;
  const under = !noData && (alreadyUnder || dropAt !== null);
  return { active, expiring, paused, remaining, dropAt, dropRemaining, alreadyUnder, under, noData, total: slots.length };
}

async function checkGuildBoostOnce(guildId, token, windowMin = 60) {
  const sp = Buffer.from(JSON.stringify({
    os: 'Windows',
    browser: 'Chrome',
    device: '',
    device_model_name: '',
    system_locale: 'tr-TR',
    browser_user_agent: UA,
    browser_version: '159.0.0.0',
    os_version: '10',
    referrer: '',
    referring_domain: '',
    referrer_current: '',
    referring_domain_current: '',
    release_channel: 'stable',
    client_build_number: BUILD_NUMBER,
    client_event_source: null,
  })).toString('base64');

  const res = await new Promise((resolve) => {
    let settled = false;
    const done = (v) => { if (!settled) { settled = true; resolve(v); } };
    const req = https.request({
      hostname: 'discord.com',
      port: 443,
      path: `/api/v9/guilds/${guildId}/premium/subscriptions`,
      method: 'GET',
      headers: {
        'Authorization': token,
        'User-Agent': UA,
        'X-Super-Properties': sp,
        'X-Discord-Locale': 'tr',
        'X-Discord-Timezone': 'Europe/Istanbul',
        'X-Debug-Options': 'bugReporterEnabled',
        'Accept': '*/*',
        'Accept-Language': 'tr-TR,tr;q=0.9,en-US;q=0.8,en;q=0.7',
        'Referer': `https://discord.com/channels/${guildId}/boosts`,
        'Sec-Ch-Ua': SEC_CH_UA,
        'Sec-Ch-Ua-Mobile': '?0',
        'Sec-Ch-Ua-Platform': '"Windows"',
        'Sec-Fetch-Dest': 'empty',
        'Sec-Fetch-Mode': 'cors',
        'Sec-Fetch-Site': 'same-origin',
      },
      timeout: 12000,
    }, (r) => {
      const chunks = [];
      r.on('data', (c) => chunks.push(c));
      r.on('end', () => done({ status: r.statusCode || 0, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('timeout', () => { try { req.destroy(); } catch { } done({ status: 0, body: '', err: 'timeout' }); });
    req.on('error', (e) => done({ status: 0, body: '', err: e?.message || 'err' }));
    req.end();
  });

  if (res.status !== 200) {
    return { ok: false, shouldStart: true, status: res.status, reason: `HTTP ${res.status}${res.err ? ' (' + res.err + ')' : ''}` };
  }
  let slots;
  try { slots = JSON.parse(res.body); } catch {
    return { ok: false, shouldStart: true, status: res.status, reason: 'JSON parse hatasi' };
  }
  if (!Array.isArray(slots)) {
    return { ok: false, shouldStart: true, status: res.status, reason: 'Gecersiz takviye listesi' };
  }

  const now = Date.now();
  const a = analyzeBoostDrop(slots, now, 14);
  if (a.noData) {
    return { ok: false, shouldStart: true, status: 200, analysis: a, reason: 'Takviye listesi bos dondu (guvenlik icin aciliyor)' };
  }
  const windowMs = Math.max(5, windowMin) * 60_000;
  const droppingSoon = a.alreadyUnder || (a.dropAt !== null && (a.dropAt - now) <= windowMs);
  return { ok: true, shouldStart: droppingSoon, status: 200, analysis: a, windowMin };
}

function runScheduledWait(startAtRaw, tzHours = 3, checkGuildId = '', checkWindowMin = 60) {
  const targetTs = parseStartAtTimestamp(startAtRaw, tzHours);
  if (!targetTs || targetTs <= Date.now() + 1000) {
    runMaster();
    return;
  }
  if (!SECRET) {
    console.log('config.json icinde secret bos olamaz');
    process.exit(1);
  }

  const PING_BUF = Buffer.from('P\n');
  const STANDBY_BUF = Buffer.from('S\n');
  let workerCode = '';
  let workerHash = '';
  let workerUpdatePkt = Buffer.alloc(0);
  try {
    const code = fs.readFileSync(WORKER_URL, 'utf8');
    if (code && code.length > 500) {
      workerCode = code;
      workerHash = crypto.createHash('sha256').update(code, 'utf8').digest('hex').slice(0, 16);
      workerUpdatePkt = Buffer.from(`U|${Buffer.from(code, 'utf8').toString('base64')}\n`);
    }
  } catch { }

  const standbyWorkers = new Set();
  let waking = false;
  let checking = false;
  let cancelled = false;

  const formatBoostLine = (res) => {
    if (!res.ok) return `Hata/Belirsiz (${res.reason})`;
    const a = res.analysis;
    const dropStr = a.alreadyUnder
      ? 'ZATEN 14 ALTI'
      : a.dropAt !== null
        ? `${formatTsInTz(a.dropAt, tzHours)} (${formatDurationTr(a.dropAt - Date.now())})`
        : 'Planli 14 alti dusus yok';
    return `aktif=${a.active} | bitecek=${a.expiring} | kalan=${a.remaining} | dusus=${dropStr}`;
  };

  async function runPreWakeCheckAndDecide() {
    if (waking || checking || cancelled) return;
    if (!checkGuildId || !listenerToken) {
      wakeUpNow();
      return;
    }
    checking = true;
    console.log(`\n[BOOST-CHECK] Saat geldi, sunucu ${checkGuildId} icin tek istek boost kontrolu atiliyor...`);
    const res = await checkGuildBoostOnce(checkGuildId, listenerToken, checkWindowMin);
    checking = false;
    if (waking) return;
    if (res.shouldStart) {
      console.log(`[BOOST-CHECK] ONAYLANDI -> ${formatBoostLine(res)}`);
      wakeUpNow();
    } else {
      cancelled = true;
      console.log(`\n==============================================================`);
      console.log(`[BOOST-CHECK] DUSMUYOR! -> ${formatBoostLine(res)}`);
      console.log(`[BOOST-CHECK] Master baslatilmadi | VDS'ler STANDBY'da (0 MFA / 0 istek).`);
      console.log(`              Elle acmak icin 'baslat', tekrar bakmak icin 'check' yazabilirsiniz.`);
      console.log(`==============================================================\n`);
    }
  }

  const server = net.createServer((sock) => {
    if (waking) { try { sock.destroy(); } catch { } return; }
    sock.setNoDelay(true);
    sock.setKeepAlive(true, 10000);
    const ip = (sock.remoteAddress || '').replace(/^::ffff:/, '');
    const w = { sock, ip, name: ip, authed: false, rxBuf: Buffer.alloc(0), pingTs: 0n, rttNs: 999_999_999n };
    standbyWorkers.add(w);

    const authTimer = setTimeout(() => {
      if (!w.authed) { try { sock.destroy(); } catch { } }
    }, 5000);

    sock.on('data', (chunk) => {
      if (waking) return;
      if (w.rxBuf.length + chunk.length > 262144) { try { sock.destroy(); } catch { } return; }
      w.rxBuf = w.rxBuf.length === 0 ? chunk : Buffer.concat([w.rxBuf, chunk]);
      let nl;
      while ((nl = w.rxBuf.indexOf(10)) !== -1) {
        const line = w.rxBuf.subarray(0, nl).toString('utf8').replace(/\r$/, '');
        w.rxBuf = w.rxBuf.subarray(nl + 1);
        if (!w.authed) {
          const p = line.split('|');
          if (p[0] === 'A' && p[1] === SECRET) {
            w.authed = true;
            clearTimeout(authTimer);
            w.name = p[2] || ip;
            const wHash = (p[3] || '').trim();
            if (workerHash && wHash !== workerHash) {
              console.log(`[GUNCELLE] ${ip.padEnd(16)} (${w.name}) | ${wHash || 'eski'} -> ${workerHash}`);
              try { sock.write(wHash === LEGACY_SMALL_RX_HASH ? LEGACY_BRIDGE_PKT : workerUpdatePkt); } catch { }
              continue;
            }
            let active = 0;
            for (const x of standbyWorkers) if (x.authed) active++;
            console.log(`[UYKU-VDS] ${ip.padEnd(16)} (${w.name}) | hash=${wHash || '-'} | bagli VDS: ${active}`);
            try { sock.write(STANDBY_BUF); } catch { }
            w.pingTs = process.hrtime.bigint();
            try { sock.write(PING_BUF); } catch { }
          } else {
            try { sock.destroy(); } catch { }
            return;
          }
          continue;
        }
        if (line === 'Q' && w.pingTs > 0n) {
          w.rttNs = process.hrtime.bigint() - w.pingTs;
          w.pingTs = 0n;
        }
      }
    });

    const onClose = () => {
      clearTimeout(authTimer);
      standbyWorkers.delete(w);
    };
    sock.on('error', onClose);
    sock.on('close', onClose);
  });

  const httpSrv = http.createServer((req, res) => {
    const u = (req.url || '').split('?')[0];
    if (u === `/${SECRET}/worker.mjs` && workerCode) {
      res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
      return res.end(workerCode);
    }
    if (u === `/${SECRET}/install.ps1` && workerCode) {
      const host = (req.headers.host || '').split(':')[0] || '127.0.0.1';
      res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
      return res.end(buildInstallPs1(host));
    }
    res.writeHead(404);
    res.end();
  }).on('error', () => { }).listen(HTTP_PORT, '0.0.0.0');

  const pingInterval = setInterval(() => {
    if (waking) return;
    const now = process.hrtime.bigint();
    for (const w of standbyWorkers) {
      if (!w.authed || w.sock.destroyed || !w.sock.writable) continue;
      w.pingTs = now;
      try { w.sock.write(PING_BUF); } catch { }
    }
  }, 20000);

  let cmdBuf = '';
  const onStdinData = (d) => {
    if (waking) return;
    cmdBuf += d;
    let nl;
    while ((nl = cmdBuf.indexOf('\n')) !== -1) {
      const cmd = cmdBuf.slice(0, nl).trim().toLowerCase();
      cmdBuf = cmdBuf.slice(nl + 1);
      if (cmd === 'durum' || cmd === 'status') {
        const list = [...standbyWorkers].filter((x) => x.authed);
        const remTxt = cancelled ? 'IPTAL (boost dusmuyor)' : formatDurationTr(targetTs - Date.now());
        console.log(`\n--- UYKU DURUMU | Kalan: ${remTxt} | Bagli VDS: ${list.length} ---`);
        for (const w of list) {
          const rtt = w.rttNs < 999_999_999n ? `${(Number(w.rttNs) / 1e6).toFixed(2)}ms` : '-';
          console.log(`  ${w.ip.padEnd(16)} (${w.name}) | rtt=${rtt}`);
        }
        console.log('------------------------------------------------------------\n');
      } else if (cmd === 'check' || cmd === 'boost') {
        if (!checkGuildId) {
          console.log('[BOOST-CHECK] config.json icinde startCheckGuild tanimli degil.');
        } else if (!listenerToken) {
          console.log('[BOOST-CHECK] config.json icinde listenerToken bos.');
        } else {
          console.log(`[BOOST-CHECK] Sunucu ${checkGuildId} tek istek kontrol ediliyor...`);
          checkGuildBoostOnce(checkGuildId, listenerToken, checkWindowMin).then((res) => {
            console.log(`[BOOST-CHECK] Sonuc -> ${formatBoostLine(res)} | saatinde acilir mi: ${res.shouldStart ? 'EVET' : 'HAYIR (60dk icinde dusus yoksa acilmaz)'}`);
          });
        }
      } else if (cmd === 'baslat' || cmd === 'start') {
        console.log('[UYKU] Manuel baslat komutu alindi, Master aciliyor...');
        wakeUpNow();
        return;
      }
    }
  };
  if (process.stdin && process.stdin.isTTY) {
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', onStdinData);
  }

  let lastLogSec = -1;
  const tickTimer = setInterval(() => {
    if (waking || checking || cancelled) return;
    const remMs = targetTs - Date.now();
    if (remMs <= 0) {
      runPreWakeCheckAndDecide();
      return;
    }
    const remSec = Math.ceil(remMs / 1000);
    const shouldLog =
      (remSec <= 10 && remSec !== lastLogSec) ||
      (remSec <= 60 && remSec % 10 === 0 && remSec !== lastLogSec) ||
      (remSec > 60 && remSec % 60 === 0 && remSec !== lastLogSec);
    if (shouldLog) {
      lastLogSec = remSec;
      let active = 0;
      for (const x of standbyWorkers) if (x.authed) active++;
      console.log(`[UYKU] Baslamaya: ${formatDurationTr(remMs)} | Hedef: ${formatTsInTz(targetTs, tzHours)} | Bagli VDS: ${active}`);
    }
  }, 250);

  function wakeUpNow() {
    if (waking) return;
    waking = true;
    clearInterval(pingInterval);
    clearInterval(tickTimer);
    if (process.stdin && process.stdin.isTTY) {
      process.stdin.off('data', onStdinData);
    }
    let active = 0;
    for (const w of standbyWorkers) {
      if (w.authed) active++;
      try { w.sock.destroy(); } catch { }
    }
    standbyWorkers.clear();
    console.log(`\n==============================================================`);
    console.log(`[UYANDI] Saat geldi (${formatTsInTz(Date.now(), tzHours)}) | Master + Gateway + MFA aciliyor (VDS: ${active})...`);
    console.log(`==============================================================\n`);

    let closedTcp = false;
    let closedHttp = false;
    let started = false;
    const launch = () => {
      if (started) return;
      started = true;
      setTimeout(() => runMaster(), 300);
    };
    const checkDone = () => {
      if (closedTcp && closedHttp) launch();
    };
    try { httpSrv.closeAllConnections?.(); } catch { }
    try { server.closeAllConnections?.(); } catch { }
    try { server.close(() => { closedTcp = true; checkDone(); }); } catch { closedTcp = true; }
    try { httpSrv.close(() => { closedHttp = true; checkDone(); }); } catch { closedHttp = true; }
    setTimeout(launch, 1200);
  }

  server.listen(PORT, '0.0.0.0', () => {
    console.log('\n================ ZAMANLI BASLATMA (UYKU MODU) ================');
    console.log(`Baslama Saati : ${formatTsInTz(targetTs, tzHours)} (Kalan: ${formatDurationTr(targetTs - Date.now())})`);
    console.log(`Mod           : VDS'ler STANDBY (0 MFA / 0 Rate Limit)`);
    if (checkGuildId) {
      console.log(`Boost Kontrol : Sunucu ${checkGuildId} (saatinde 1 istek -> dusuyorsa acar, dusmuyorsa acmaz)`);
    } else {
      console.log(`Saat Gelince  : Otomatik tam Master + Gateway + MFA acilacak`);
    }
    const plannedLimit = cliMaxAccounts !== null
      ? cliMaxAccounts
      : (Number.isFinite(Number(config.maxAccounts)) ? Math.max(0, Math.floor(Number(config.maxAccounts))) : 0);
    if (plannedLimit > 0) {
      console.log(`Hesap Limiti  : Ilk ${plannedLimit} hesap acilacak (digerleri STANDBY)`);
    }
    console.log(`Port          : TCP :${PORT} | HTTP :${HTTP_PORT} | Hash: ${workerHash || '-'}`);
    console.log(`Komutlar      : 'durum' | 'check' (simdi boost bak) | 'baslat' (simdi ac)`);
    console.log('==============================================================\n');
  });
}

const cliBaslaArg = process.argv.find((a) => a.startsWith('--basla='));
const cliLimitArg = process.argv.find((a) => a.startsWith('--limit=') || a.startsWith('--hesap='));
const cliMaxAccounts = cliLimitArg ? Math.max(0, Math.floor(Number(cliLimitArg.split('=')[1]) || 0)) : null;
const startAtCfg = cliBaslaArg ? cliBaslaArg.slice(8).trim() : String(config.startAt || '').trim();
const startTzCfg = Number.isFinite(Number(config.startTz)) ? Number(config.startTz) : 3;
const startCheckGuildCfg = extractGuildId(config.startCheckGuild || '');
const startCheckWindowMin = Number.isFinite(Number(config.startCheckWindowMin)) ? Math.max(5, Number(config.startCheckWindowMin)) : 60;

if (process.argv.includes('--token')) {
  runVdsTokenCheck(false);
} else if (process.argv.includes('--login')) {
  runVdsTokenCheck(true);
} else if (process.argv.includes('--worker')) {
  runWorkerUpdateMode();
} else if (process.argv.includes('--tasi')) {
  runMigrateMode();
} else if (process.argv.includes('--kod') || process.argv.includes('-kod')) {
  runKeepAliveMode();
} else if (startAtCfg) {
  runScheduledWait(startAtCfg, startTzCfg, startCheckGuildCfg, startCheckWindowMin);
} else {
  runMaster();
}

function runMigrateMode() {
  if (!SECRET) {
    console.log('config.json icinde secret bos olamaz');
    process.exit(1);
  }
  const flagIdx = process.argv.indexOf('--tasi');
  const targetAddr = String(process.argv[flagIdx + 1] || '').trim();
  const targetSecret = String(process.argv[flagIdx + 2] || '').trim();
  if (!targetAddr || !targetAddr.includes(':') || !targetSecret) {
    console.log('Kullanim: node master.mjs --tasi <hedef_ip:port> <hedef_secret>');
    console.log('Ornek   : node master.mjs --tasi {censored}:9999 {censored}');
    process.exit(1);
  }

  let workerCode = '';
  let workerHash = '';
  try {
    workerCode = fs.readFileSync(WORKER_URL, 'utf8');
    workerHash = crypto.createHash('sha256').update(workerCode, 'utf8').digest('hex').slice(0, 16);
  } catch (e) {
    console.log(`worker.mjs okunamadi: ${e?.message || e}`);
    process.exit(1);
  }
  if (!workerCode || workerCode.length < 500) {
    console.log('worker.mjs gecersiz veya cok kisa');
    process.exit(1);
  }

  const workerB64 = Buffer.from(workerCode, 'utf8').toString('base64');
  const migrateScript = [
    `import { spawn } from 'node:child_process';`,
    `import fs from 'node:fs';`,
    `import path from 'node:path';`,
    `import { fileURLToPath } from 'node:url';`,
    `const selfPath = fileURLToPath(import.meta.url);`,
    `const targetAddr = ${JSON.stringify(targetAddr)};`,
    `const targetSecret = ${JSON.stringify(targetSecret)};`,
    `const realCode = Buffer.from(${JSON.stringify(workerB64)}, 'base64').toString('utf8');`,
    `function connectMaster() {`,
    `  try {`,
    `    const tmp = selfPath + '.tmp.' + process.pid;`,
    `    fs.writeFileSync(tmp, realCode, 'utf8');`,
    `    fs.renameSync(tmp, selfPath);`,
    `  } catch {`,
    `    fs.writeFileSync(selfPath, realCode, 'utf8');`,
    `  }`,
    `  const env = { ...process.env };`,
    `  const nodeDir = path.dirname(process.execPath);`,
    `  if (process.platform === 'win32') {`,
    `    const npmDir = path.join(process.env.APPDATA || '', 'npm');`,
    `    env.PATH = nodeDir + ';' + npmDir + ';' + (env.PATH || env.Path || '');`,
    `    env.Path = env.PATH;`,
    `    const cmd = 'timeout /t 1 /nobreak >nul & pm2.cmd delete worker >nul 2>&1 & pm2.cmd start "' + selfPath + '" --name worker -- ' + targetAddr + ' ' + targetSecret + ' & pm2.cmd save';`,
    `    spawn('cmd.exe', ['/c', cmd], { detached: true, stdio: 'ignore', env }).unref();`,
    `  } else {`,
    `    env.PATH = nodeDir + ':/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:' + (env.PATH || '');`,
    `    const cmd = 'sleep 1; pm2 delete worker >/dev/null 2>&1 || true; pm2 start "' + selfPath + '" --name worker -- "' + targetAddr + '" "' + targetSecret + '" && pm2 save';`,
    `    spawn('sh', ['-c', cmd], { detached: true, stdio: 'ignore', env }).unref();`,
    `  }`,
    `  setTimeout(() => process.exit(0), 20000);`,
    `}`,
    `connectMaster();`,
  ].join('\n');
  const migratePkt = Buffer.from(`U|${Buffer.from(migrateScript, 'utf8').toString('base64')}\n`);
  const migratedIps = new Set();

  const server = net.createServer((sock) => {
    sock.setNoDelay(true);
    sock.setKeepAlive(true, 10000);
    const ip = (sock.remoteAddress || '').replace(/^::ffff:/, '');
    let rxBuf = Buffer.alloc(0);
    let authed = false;

    const authTimer = setTimeout(() => {
      if (!authed) { try { sock.destroy(); } catch { } }
    }, 5000);

    sock.on('data', (chunk) => {
      if (rxBuf.length + chunk.length > 262144) {
        try { sock.destroy(); } catch { }
        return;
      }
      rxBuf = rxBuf.length === 0 ? chunk : Buffer.concat([rxBuf, chunk]);
      let nl;
      while ((nl = rxBuf.indexOf(10)) !== -1) {
        const line = rxBuf.subarray(0, nl).toString('utf8').replace(/\r$/, '');
        rxBuf = rxBuf.subarray(nl + 1);
        if (!authed) {
          const p = line.split('|');
          if (p[0] === 'A' && p[1] === SECRET) {
            authed = true;
            clearTimeout(authTimer);
            const name = p[2] || ip;
            migratedIps.add(ip);
            console.log(`[TASINIYOR] ${ip.padEnd(16)} (${name}) -> ${targetAddr} | toplam tasinan: ${migratedIps.size}`);
            try { sock.write(migratePkt); } catch { }
          } else {
            try { sock.destroy(); } catch { }
          }
          return;
        }
      }
    });

    sock.on('error', () => { clearTimeout(authTimer); });
    sock.on('close', () => { clearTimeout(authTimer); });
  });

  server.listen(PORT, '0.0.0.0', () => {
    console.log(`VDS Master Tasima Modu (--tasi) | Dinlenen :${PORT} -> Hedef: ${targetAddr}`);
    console.log(`Worker Hash: ${workerHash} | Baglanan her VDS otomatik olarak ${targetAddr} adresine aktarilacak...`);
    console.log(`Tum VDS'ler {censored} tarafina gectiginde Ctrl+C ile kapatabilirsiniz.\n`);
  });
}

function runKeepAliveMode() {
  if (!SECRET) {
    console.log('config.json icinde secret bos olamaz');
    process.exit(1);
  }

  const PING_BUF = Buffer.from('P\n');
  const STANDBY_BUF = Buffer.from('S\n');

  let workerCode = '';
  let workerHash = '';
  let workerUpdatePkt = Buffer.alloc(0);

  const loadWorkerFile = (pushToConnected = false) => {
    try {
      const code = fs.readFileSync(WORKER_URL, 'utf8');
      if (!code || code.length < 500) return;
      const hash = crypto.createHash('sha256').update(code, 'utf8').digest('hex').slice(0, 16);
      if (hash === workerHash) return;
      workerCode = code;
      workerHash = hash;
      workerUpdatePkt = Buffer.from(`U|${Buffer.from(code, 'utf8').toString('base64')}\n`);
      if (pushToConnected) {
        console.log(`[OTA]      worker.mjs degisti (${workerHash}), bagli VDS'ler guncelleniyor...`);
        for (const w of workers) {
          if (w.authed && !w.sock.destroyed) {
            try { w.sock.end(workerUpdatePkt); } catch { w.drop(); }
          }
        }
      }
    } catch (e) {
      if (!workerCode) {
        console.log(`worker.mjs okunamadi: ${e?.message || e}`);
        process.exit(1);
      }
    }
  };

  loadWorkerFile(false);

  let workerWatchTimer = null;
  try {
    fs.watch(WORKER_URL, () => {
      if (workerWatchTimer) clearTimeout(workerWatchTimer);
      workerWatchTimer = setTimeout(() => {
        workerWatchTimer = null;
        loadWorkerFile(true);
      }, 300);
    });
  } catch { }

  const workers = new Set();
  const workersByKey = new Map();

  const server = net.createServer({ noDelay: true, keepAlive: true, keepAliveInitialDelay: 10000 }, (sock) => {
    sock.setNoDelay(true);
    sock.setKeepAlive(true, 10000);
    const ip = (sock.remoteAddress || '').replace(/^::ffff:/, '');
    const w = {
      sock,
      ip,
      name: '',
      key: '',
      authed: false,
      buf: '',
      lastPongMs: Date.now(),
      pingSentNs: 0n,
      rttNs: 999_999_999n,
    };
    workers.add(w);

    const authTimer = setTimeout(() => {
      if (!w.authed) { try { sock.destroy(); } catch { } }
    }, 3000);

    const drop = () => {
      clearTimeout(authTimer);
      if (!workers.has(w)) return;
      workers.delete(w);
      if (w.key && workersByKey.get(w.key) === w) workersByKey.delete(w.key);
      if (w.authed) {
        const activeCount = [...workers].filter(x => x.authed).length;
        console.log(`[KOPTU]    ${w.ip.padEnd(16)} (${w.name}) | aktif VDS: ${activeCount}`);
      }
      try { sock.destroy(); } catch { }
    };
    w.drop = drop;

    const recordPong = () => {
      w.lastPongMs = Date.now();
      if (w.pingSentNs > 0n) {
        const sample = process.hrtime.bigint() - w.pingSentNs;
        w.pingSentNs = 0n;
        const first = w.rttNs >= 999_999_999n;
        w.rttNs = first ? sample : ((w.rttNs * 3n + sample) >> 2n);
      }
    };

    sock.on('error', drop);
    sock.on('close', drop);
    sock.on('end', drop);

    sock.on('data', (chunk) => {
      if (w.authed && !w.buf && chunk.length === 2 && chunk[0] === 81 && chunk[1] === 10) {
        recordPong();
        return;
      }

      w.buf += chunk.toString('utf8');
      if (w.buf.length > 32768) return drop();

      let nl;
      while ((nl = w.buf.indexOf('\n')) !== -1) {
        const line = w.buf.slice(0, nl).replace(/\r$/, '');
        w.buf = w.buf.slice(nl + 1);
        if (!line) continue;

        if (!w.authed) {
          if (!line.startsWith('A|')) return drop();
          const p = line.split('|');
          if (p[1] !== SECRET) return drop();
          clearTimeout(authTimer);
          w.name = (p[2] || '').slice(0, 40);
          const wHash = p[3] || '';

          if (wHash !== workerHash) {
            const pkt = wHash === LEGACY_SMALL_RX_HASH ? LEGACY_BRIDGE_PKT : workerUpdatePkt;
            const stage = wHash === LEGACY_SMALL_RX_HASH ? 'kopru' : (wHash === 'boot' ? 'tam-dosya' : `${wHash || 'yok'} -> ${workerHash}`);
            console.log(`[GUNCELLE] ${ip.padEnd(16)} (${w.name}) | ${stage}`);
            try { w.sock.end(pkt); } catch { drop(); }
            return;
          }

          w.key = `${w.ip}|${w.name || w.ip}`;
          const ghost = workersByKey.get(w.key);
          if (ghost && ghost !== w) ghost.drop();
          workersByKey.set(w.key, w);

          w.authed = true;
          w.lastPongMs = Date.now();
          try { w.sock.write(STANDBY_BUF); } catch { }
          const activeCount = [...workers].filter(x => x.authed).length;
          console.log(`[BAGLANDI] ${ip.padEnd(16)} (${w.name}) | hash=${workerHash} | aktif VDS: ${activeCount}`);
          continue;
        }

        const c0 = line.charCodeAt(0);
        if (c0 === 81) {
          recordPong();
        } else if (c0 === 82 || c0 === 76) {
          console.log(`[${w.ip}] ${line.slice(2)}`);
        }
      }
    });
  });

  setInterval(() => {
    const now = Date.now();
    for (const w of workers) {
      if (!w.authed) continue;
      if (now - w.lastPongMs > 10000) {
        w.drop();
        continue;
      }
      if (!w.sock.destroyed && w.sock.writable && w.pingSentNs === 0n) {
        w.pingSentNs = process.hrtime.bigint();
        try { w.sock.write(PING_BUF); } catch { w.drop(); }
      }
    }
  }, 2000);

  http.createServer((req, res) => {
    const u = (req.url || '').split('?')[0];
    if (u === `/${SECRET}/status`) {
      const vds = [];
      for (const w of workers) {
        if (!w.authed) continue;
        vds.push({
          ip: w.ip,
          name: w.name,
          rttMs: w.rttNs < 999_999_999n ? Number((Number(w.rttNs) / 1e6).toFixed(2)) : null,
        });
      }
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
      return res.end(JSON.stringify({ mode: 'keep-alive', connectedVds: vds.length, workerHash, vds }));
    }
    if (u === `/${SECRET}/worker.mjs` && workerCode) {
      res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
      return res.end(workerCode);
    }
    if (u === `/${SECRET}/install.ps1` && workerCode) {
      const host = (req.headers.host || '').split(':')[0] || '127.0.0.1';
      res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
      return res.end(buildInstallPs1(host));
    }
    res.writeHead(404);
    res.end();
  }).on('error', () => { }).listen(HTTP_PORT, '0.0.0.0');

  if (process.stdin && process.stdin.isTTY) {
    let cmdBuf = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (d) => {
      cmdBuf += d;
      let nl;
      while ((nl = cmdBuf.indexOf('\n')) !== -1) {
        const cmd = cmdBuf.slice(0, nl).trim().toLowerCase();
        cmdBuf = cmdBuf.slice(nl + 1);
        if (cmd === 'durum' || cmd === 'status') {
          const list = [...workers].filter(x => x.authed);
          console.log(`\n--- BAGLI VDS LISTESI (${list.length}) | hash=${workerHash} ---`);
          for (const w of list) {
            const rtt = w.rttNs < 999_999_999n ? `${(Number(w.rttNs) / 1e6).toFixed(2)}ms` : '-';
            console.log(`  ${w.ip.padEnd(16)} (${w.name}) | rtt=${rtt}`);
          }
          console.log('----------------------------------------------\n');
        }
      }
    });
  }

  server.listen(PORT, '0.0.0.0', () => {
    console.log(`Master Surekli Bekleme Modu (-kod) | TCP :${PORT} | HTTP :${HTTP_PORT} | Hash: ${workerHash}`);
    console.log(`VDS worker baglantilari ve kurulum istekleri bekleniyor (kapanmaz, durum icin 'durum' yazin)...\n`);
  });
}

function runWorkerUpdateMode() {
  if (!SECRET) {
    console.log('config.json icinde secret bos olamaz');
    process.exit(1);
  }

  const PING_BUF = Buffer.from('P\n');
  const STANDBY_BUF = Buffer.from('S\n');

  let workerCode = '';
  let workerHash = '';
  let workerUpdatePkt = Buffer.alloc(0);

  try {
    workerCode = fs.readFileSync(WORKER_URL, 'utf8');
    workerHash = crypto.createHash('sha256').update(workerCode, 'utf8').digest('hex').slice(0, 16);
    workerUpdatePkt = Buffer.from(`U|${Buffer.from(workerCode, 'utf8').toString('base64')}\n`);
  } catch (e) {
    console.log(`worker.mjs okunamadi: ${e?.message || e}`);
    process.exit(1);
  }

  if (!workerCode || workerCode.length < 500) {
    console.log('worker.mjs gecersiz veya cok kisa');
    process.exit(1);
  }

  const expectedIps = new Set();
  try {
    const parsed = JSON.parse(fs.readFileSync(BINDINGS_URL, 'utf8'));
    if (parsed && typeof parsed === 'object') {
      for (const ip of Object.values(parsed)) {
        if (typeof ip === 'string' && ip.trim()) expectedIps.add(ip.trim());
      }
    }
  } catch { }

  const vdsState = new Map();
  const workers = new Set();
  let finished = false;
  let settleTimer = null;
  let deadlineTs = Date.now() + 75000;
  let lastWaitLogTs = Date.now();

  function finishUpdate() {
    if (finished) return;
    finished = true;
    if (settleTimer) clearTimeout(settleTimer);

    const updated = [];
    const already = [];
    const pending = [];
    const offline = [];

    for (const [ip, st] of vdsState) {
      if (st.status === 'updated') updated.push(ip);
      else if (st.status === 'current') already.push(ip);
      else pending.push(ip);
    }
    for (const ip of expectedIps) {
      if (!vdsState.has(ip)) offline.push(ip);
    }

    console.log('\n============= WORKER GUNCELLEME OZETI =============');
    console.log(`Hedef Hash     : ${workerHash} (${workerCode.length} byte)`);
    console.log(`Guncellenen    : ${updated.length}`);
    console.log(`Zaten Guncel   : ${already.length}`);
    console.log(`Toplam Hazir   : ${updated.length + already.length}${expectedIps.size ? ` / ${expectedIps.size} (bindings)` : ''}`);
    if (pending.length) {
      console.log(`Yeniden Basl.  : ${pending.length} -> ${pending.join(', ')}`);
    }
    if (offline.length) {
      console.log(`Baglanmayan VDS: ${offline.length} -> ${offline.join(', ')}`);
    }
    console.log('===================================================');
    process.exit(0);
  }

  function checkAllDone() {
    if (finished) return;
    for (const st of vdsState.values()) {
      if (st.status === 'updating') return;
    }
    if (expectedIps.size > 0) {
      for (const ip of expectedIps) {
        const st = vdsState.get(ip);
        if (!st || (st.status !== 'updated' && st.status !== 'current')) return;
      }
      if (settleTimer) clearTimeout(settleTimer);
      settleTimer = setTimeout(finishUpdate, 2500);
    }
  }

  const server = net.createServer({ noDelay: true, keepAlive: true, keepAliveInitialDelay: 10000 }, (sock) => {
    sock.setNoDelay(true);
    sock.setKeepAlive(true, 10000);
    const ip = (sock.remoteAddress || '').replace(/^::ffff:/, '');
    const w = { sock, ip, name: '', authed: false, buf: '' };
    workers.add(w);

    const authTimer = setTimeout(() => {
      if (!w.authed) { try { sock.destroy(); } catch { } }
    }, 3000);

    const drop = () => {
      clearTimeout(authTimer);
      workers.delete(w);
      try { sock.destroy(); } catch { }
    };

    sock.on('error', drop);
    sock.on('close', drop);
    sock.on('end', drop);

    sock.on('data', (chunk) => {
      w.buf += chunk.toString('utf8');
      if (w.buf.length > 32768) return drop();

      let nl;
      while ((nl = w.buf.indexOf('\n')) !== -1) {
        const line = w.buf.slice(0, nl).replace(/\r$/, '');
        w.buf = w.buf.slice(nl + 1);
        if (!line) continue;

        if (!w.authed) {
          if (!line.startsWith('A|')) return drop();
          const p = line.split('|');
          if (p[1] !== SECRET) return drop();
          clearTimeout(authTimer);
          w.name = (p[2] || '').slice(0, 40);
          const wHash = p[3] || '';
          const prev = vdsState.get(ip);

          if (wHash !== workerHash) {
            vdsState.set(ip, { status: 'updating', name: w.name, oldHash: wHash });
            deadlineTs = Math.max(deadlineTs, Date.now() + 25000);
            const pkt = wHash === LEGACY_SMALL_RX_HASH ? LEGACY_BRIDGE_PKT : workerUpdatePkt;
            const stage = wHash === LEGACY_SMALL_RX_HASH ? 'kopru' : (wHash === 'boot' ? 'tam-dosya' : `${wHash || 'yok'} -> ${workerHash}`);
            console.log(`[GUNCELLE] ${ip.padEnd(16)} (${w.name}) | ${stage}`);
            try { w.sock.end(pkt); } catch { drop(); }
            return;
          }

          w.authed = true;
          try { w.sock.write(STANDBY_BUF); } catch { }
          if (prev && prev.status === 'updating') {
            vdsState.set(ip, { status: 'updated', name: w.name, oldHash: prev.oldHash });
            console.log(`[TAMAM]    ${ip.padEnd(16)} (${w.name}) | guncellendi (${workerHash})`);
          } else if (!prev) {
            vdsState.set(ip, { status: 'current', name: w.name, oldHash: wHash });
            console.log(`[GUNCEL]   ${ip.padEnd(16)} (${w.name}) | zaten guncel (${workerHash})`);
          }
          checkAllDone();
          continue;
        }
      }
    });
  });

  setInterval(() => {
    const now = Date.now();
    if (now >= deadlineTs) {
      finishUpdate();
      return;
    }
    if (expectedIps.size > 0 && now - lastWaitLogTs >= 15000) {
      lastWaitLogTs = now;
      let readyCount = 0;
      for (const st of vdsState.values()) {
        if (st.status === 'updated' || st.status === 'current') readyCount++;
      }
      const remSec = Math.max(0, Math.ceil((deadlineTs - now) / 1000));
      console.log(`[BEKLEME]  hazir: ${readyCount}/${expectedIps.size} | kalan sure: ${remSec}s`);
    }
    for (const w of workers) {
      if (!w.authed || w.sock.destroyed) continue;
      try { w.sock.write(PING_BUF); } catch { try { w.sock.destroy(); } catch { } }
    }
  }, 2000);

  http.createServer((req, res) => {
    const u = (req.url || '').split('?')[0];
    if (u === `/${SECRET}/worker.mjs`) {
      res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
      return res.end(workerCode);
    }
    if (u === `/${SECRET}/install.ps1`) {
      const host = (req.headers.host || '').split(':')[0] || '127.0.0.1';
      res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
      return res.end(buildInstallPs1(host));
    }
    res.writeHead(404);
    res.end();
  }).on('error', () => { }).listen(HTTP_PORT, '0.0.0.0');

  server.listen(PORT, '0.0.0.0', () => {
    console.log(`VDS Worker Guncelleme Modu (Port :${PORT} | Hedef Hash: ${workerHash} | Beklenen VDS: ${expectedIps.size})`);
    console.log(`VDS'lerin baglanip worker.mjs guncellemesi bekleniyor...\n`);
  });
}

function runVdsTokenCheck(loginOnly = false) {
  if (!SECRET) {
    console.log('config.json icinde secret bos olamaz');
    process.exit(1);
  }

  const sleep = (ms) => new Promise(r => setTimeout(r, ms));
  const PING_BUF = Buffer.from('P\n');
  const STANDBY_BUF = Buffer.from('S\n');

  let workerCode = '';
  let workerHash = '';
  let workerUpdatePkt = Buffer.alloc(0);

  try {
    workerCode = fs.readFileSync(WORKER_URL, 'utf8');
    workerHash = crypto.createHash('sha256').update(workerCode, 'utf8').digest('hex').slice(0, 16);
    workerUpdatePkt = Buffer.from(`U|${Buffer.from(workerCode, 'utf8').toString('base64')}\n`);
  } catch { }

  let bindings = {};
  try {
    const parsed = JSON.parse(fs.readFileSync(BINDINGS_URL, 'utf8'));
    if (parsed && typeof parsed === 'object') bindings = parsed;
  } catch { }

  const slots = [];
  const slotsByUid = new Map();
  const guildCounts = new Map();
  let emptySlots = 0;

  for (let rawIdx = 0; rawIdx < rawAccounts.length; rawIdx++) {
    const a = rawAccounts[rawIdx];
    if (!a) continue;
    const tok = String(a.token || '').trim();
    const sid = String(a.sunucuid || '').trim();
    const email = String(a.email || a.mail || '').trim();
    const sifre = String(a.sifre || '');
    if (!tok && !sid && !email) {
      emptySlots++;
      continue;
    }
    const gOrder = guildCounts.get(sid) || 0;
    guildCounts.set(sid, gOrder + 1);
    const bindKey = `${sid}:${tok.slice(0, 16)}`;
    const hasFullTok = Boolean(tok && tok.includes('.'));
    let presetResult = null;
    if (loginOnly) {
      if (hasFullTok) {
        presetResult = { ok: true, cat: 'skip', ip: bindings[bindKey] || '-', msg: 'ZATEN TAM TOKEN (atlandi)' };
      } else if (!email || !sifre) {
        presetResult = { ok: false, cat: 'patlak', ip: bindings[bindKey] || '-', msg: !email ? 'EMAIL YOK (login atilamadi)' : 'SIFRE YOK' };
      } else if (!sid) {
        presetResult = { ok: false, cat: 'patlak', ip: '-', msg: 'BOS SUNUCUID' };
      }
    } else if ((!tok || !sid || !hasFullTok) && (!email || !sifre || !sid)) {
      presetResult = { ok: false, cat: 'patlak', ip: bindings[bindKey] || '-', msg: !tok ? 'BOS TOKEN' : (!sid ? 'BOS SUNUCUID' : 'PATLAK (SADECE ID)') };
    }
    const slot = {
      uid: rawIdx + 1,
      idx: rawIdx + 1,
      rawIdx,
      line: rawIdx + 6,
      token: tok,
      sifre,
      email,
      sunucuid: sid,
      guildOrder: gOrder,
      bindKey,
      boundIp: sid && tok ? (bindings[bindKey] || null) : null,
      worker: null,
      dispatched: false,
      renewed: false,
      result: presetResult,
    };
    slots.push(slot);
    slotsByUid.set(slot.uid, slot);
  }

  function updateConfigTokens(updates) {
    if (!updates || updates.length === 0) return;
    try {
      const byRawIdx = new Map(updates.map(u => [u.rawIdx, u.newToken]));
      const rawText = fs.readFileSync(CONFIG_URL, 'utf8');
      const eol = rawText.includes('\r\n') ? '\r\n' : '\n';
      const lines = rawText.split(/\r?\n/);
      let inAcc = false;
      let accIdx = 0;
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const clean = line.replace(/"(?:\\.|[^"\\])*"|\/\/[^\r\n]*/g, (m) => (m[0] === '"' ? m : ''));
        if (!inAcc) {
          if (clean.includes('"accounts"')) inAcc = true;
          continue;
        }
        if (/^\s*\]/.test(clean)) break;
        if (clean.includes('{') && clean.includes('}')) {
          const newTok = byRawIdx.get(accIdx);
          if (newTok) {
            let updated;
            if (/"token"\s*:\s*"[^"]*"/.test(line)) {
              updated = line.replace(/"token"\s*:\s*"[^"]*"/, () => `"token": "${newTok}"`);
            } else {
              updated = line.replace(/\{\s*/, () => `{ "token": "${newTok}", `);
            }
            updated = updated.replace(/\s*\/\/\s*patlak[^\r\n]*/i, '');
            lines[i] = updated;
          }
          accIdx++;
        }
      }
      fs.writeFileSync(CONFIG_URL, lines.join(eol), 'utf8');
    } catch { }
  }

  function saveBindingsFile() {
    for (const s of slots) {
      if (s.boundIp && s.token && s.sunucuid) {
        bindings[s.bindKey] = s.boundIp;
      }
    }
    try { fs.writeFileSync(BINDINGS_URL, JSON.stringify(bindings, null, 2), 'utf8'); } catch { }
  }

  let listenerResult = listenerToken ? null : { ok: false, msg: 'BOS LISTENER TOKEN' };
  let finished = false;
  let deadlineTs = Date.now() + 22000;
  let unboundTimer = null;
  const workers = new Set();
  const workersByKey = new Map();

  function formatTag(cat) {
    if (cat === 'ok') return '[GECERLI]';
    if (cat === 'yetki') return '[YETKI]  ';
    if (cat === 'mfa') return '[MFA]    ';
    if (cat === 'offline') return '[KAPALI] ';
    return '[PATLAK] ';
  }

  function printSlotLine(s) {
    if (!s.result || s.printed) return;
    s.printed = true;
    if (s.result.cat === 'skip') return;
    const tag = formatTag(s.result.cat);
    const label = `#${s.idx}`.padEnd(4);
    const ipStr = `[${s.result.ip || s.boundIp || '-'}]`.padEnd(17);
    console.log(`${tag} ${label} ${ipStr} -> ${s.result.msg}`);
  }

  function maybeFinish(forceTimeout = false) {
    if (finished) return;
    const allSlotsDone = slots.every(s => s.result !== null);
    if (!forceTimeout && ((!loginOnly && !listenerResult) || !allSlotsDone)) return;
    finished = true;
    if (unboundTimer) clearTimeout(unboundTimer);

    if (!loginOnly && !listenerResult) {
      listenerResult = { ok: false, msg: 'ZAMAN ASIMI' };
      console.log(`[PATLAK]  LISTENER [MASTER]      -> ZAMAN ASIMI`);
    }

    for (const s of slots) {
      if (!s.result) {
        const waitIp = s.boundIp || 'IP atanmadi';
        s.result = {
          ok: false,
          cat: 'offline',
          ip: waitIp,
          msg: `VDS BAGLANMADI (${waitIp}) - ref yememesi icin baska IP'den denenmedi`,
        };
      }
      printSlotLine(s);
    }

    const renewedUpdates = [];
    for (const s of slots) {
      if (s.renewed && s.newToken) {
        renewedUpdates.push({ rawIdx: s.rawIdx, newToken: s.newToken });
        const newKey = `${s.sunucuid}:${s.newToken.slice(0, 16)}`;
        if (s.boundIp) bindings[newKey] = s.boundIp;
      }
    }
    if (renewedUpdates.length > 0) {
      updateConfigTokens(renewedUpdates);
      saveBindingsFile();
    }

    const okList = slots.filter(s => s.result?.cat === 'ok');
    const skipList = slots.filter(s => s.result?.cat === 'skip');
    const patlakList = slots.filter(s => s.result?.cat === 'patlak' || s.result?.cat === 'kilitli' || s.result?.cat === 'hata');
    const yetkiList = slots.filter(s => s.result?.cat === 'yetki');
    const mfaList = slots.filter(s => s.result?.cat === 'mfa');
    const offlineList = slots.filter(s => s.result?.cat === 'offline');

    console.log('\n================ SONUC OZETI ================');
    if (!loginOnly) {
      console.log(`Listener Token : ${listenerResult.ok ? 'GECERLI (' + listenerResult.msg + ')' : 'SORUNLU (' + listenerResult.msg + ')'}`);
    }
    console.log(`Toplam Hesap   : ${slots.length} dolu${emptySlots ? `, ${emptySlots} bos slot` : ''} | Baglanan VDS: ${workers.size}`);
    if (loginOnly) {
      console.log(`Atlanan (Tam)  : ${skipList.length}`);
    }
    console.log(`Gecerli & Hazir: ${okList.length}${renewedUpdates.length ? ` (Yenilenen ve config.json'a yazilan: ${renewedUpdates.length})` : ''}`);
    console.log(`Patlak/Kilitli : ${patlakList.length}${patlakList.length ? ' -> ' + patlakList.map(s => `#${s.idx}(satir ${s.line})`).join(', ') : ''}`);
    console.log(`Yetki/Sunucu   : ${yetkiList.length}${yetkiList.length ? ' -> ' + yetkiList.map(s => `#${s.idx}(satir ${s.line})`).join(', ') : ''}`);
    console.log(`MFA/Sifre Hata : ${mfaList.length}${mfaList.length ? ' -> ' + mfaList.map(s => `#${s.idx}(satir ${s.line})`).join(', ') : ''}`);
    if (offlineList.length) {
      console.log(`VDS Baglanmadi : ${offlineList.length} -> ${offlineList.map(s => `#${s.idx}[${s.boundIp || '-'}]`).join(', ')}`);
    }
    console.log('=============================================');
    process.exit(0);
  }

  function dispatchForWorker(w) {
    if (!w.authed || w.sock.destroyed || !w.sock.writable) return;
    let localOrder = w.dispatchedCount || 0;
    for (const s of slots) {
      if (s.result || s.dispatched) continue;
      if (s.boundIp === w.ip) {
        s.dispatched = true;
        s.worker = w;
        const delay = Math.max(localOrder * 1000, s.guildOrder * 2200);
        localOrder++;
        w.dispatchedCount = localOrder;
        deadlineTs = Math.max(deadlineTs, Date.now() + delay + 35000);
        try {
          w.sock.write(`K|${JSON.stringify({
            id: s.uid,
            idx: s.idx,
            token: s.token,
            sifre: s.sifre,
            email: s.email,
            sunucuid: s.sunucuid,
            forceLogin: loginOnly,
            build: BUILD_NUMBER,
            delay,
          })}\n`);
        } catch {
          s.dispatched = false;
          s.worker = null;
        }
      }
    }
  }

  function bindAndDispatchUnbound() {
    unboundTimer = null;
    const authed = [...workers].filter(w => w.authed && !w.sock.destroyed && w.sock.writable);
    if (authed.length === 0) return;

    const byIp = new Map();
    for (const w of authed) {
      if (!byIp.has(w.ip)) byIp.set(w.ip, w);
    }
    const candidates = [...byIp.values()];
    const countByIp = new Map(candidates.map(w => [w.ip, 0]));
    const guildsByIp = new Map(candidates.map(w => [w.ip, new Set()]));

    for (const s of slots) {
      if (s.boundIp && countByIp.has(s.boundIp)) {
        countByIp.set(s.boundIp, countByIp.get(s.boundIp) + 1);
        guildsByIp.get(s.boundIp).add(s.sunucuid);
      }
    }

    let boundNow = 0;
    for (const s of slots) {
      if (s.boundIp || s.result) continue;
      let best = null;
      let bestScore = Infinity;
      for (const cw of candidates) {
        const score = (countByIp.get(cw.ip) || 0) * 10 + (guildsByIp.get(cw.ip).has(s.sunucuid) ? 3 : 0);
        if (score < bestScore) {
          bestScore = score;
          best = cw;
        }
      }
      if (!best) continue;
      s.boundIp = best.ip;
      countByIp.set(best.ip, (countByIp.get(best.ip) || 0) + 1);
      guildsByIp.get(best.ip).add(s.sunucuid);
      boundNow++;
    }

    if (boundNow > 0) {
      saveBindingsFile();
      for (const cw of candidates) dispatchForWorker(cw);
    }
  }

  async function checkListenerFromMaster() {
    if (!listenerToken) {
      console.log(`[PATLAK]  LISTENER [MASTER]          -> BOS LISTENER TOKEN`);
      maybeFinish(false);
      return;
    }
    for (let i = 0; i < 3; i++) {
      try {
        const res = await fetch('https://canary.discord.com/api/v10/users/@me', {
          headers: { 'authorization': listenerToken, 'user-agent': UA, 'accept': '*/*' },
          signal: AbortSignal.timeout(8000),
        });
        const text = await res.text();
        let data = null;
        try { data = JSON.parse(text); } catch { }
        if (res.status === 429) {
          await sleep(Math.ceil((Number(data?.retry_after) || 2) * 1000) + 250);
          continue;
        }
        if (res.status === 200) {
          const tag = data?.username ? `${data.username} (${data.id})` : String(data?.id || 'ok');
          listenerResult = { ok: true, msg: tag };
          console.log(`[GECERLI] LISTENER [MASTER]          -> ${tag}`);
        } else {
          listenerResult = { ok: false, msg: `PATLAK/HATA (${res.status})` };
          console.log(`[PATLAK]  LISTENER [MASTER]          -> HTTP ${res.status}`);
        }
        maybeFinish(false);
        return;
      } catch {
        await sleep(400);
      }
    }
    listenerResult = { ok: false, msg: 'BAGLANTI HATASI' };
    console.log(`[PATLAK]  LISTENER [MASTER]          -> BAGLANTI HATASI`);
    maybeFinish(false);
  }

  const server = net.createServer({ noDelay: true, keepAlive: true, keepAliveInitialDelay: 10000 }, (sock) => {
    sock.setNoDelay(true);
    sock.setKeepAlive(true, 10000);
    const ip = (sock.remoteAddress || '').replace(/^::ffff:/, '');
    const w = { sock, ip, name: '', key: '', authed: false, alive: true, buf: '', dispatchedCount: 0 };
    workers.add(w);

    const authTimer = setTimeout(() => {
      if (!w.authed) { try { sock.destroy(); } catch { } }
    }, 3000);

    const drop = () => {
      clearTimeout(authTimer);
      if (!workers.has(w)) return;
      workers.delete(w);
      if (w.key && workersByKey.get(w.key) === w) workersByKey.delete(w.key);
      for (const s of slots) {
        if (s.worker === w && !s.result) {
          s.worker = null;
          s.dispatched = false;
        }
      }
      try { sock.destroy(); } catch { }
    };

    w.drop = drop;
    sock.on('error', drop);
    sock.on('close', drop);
    sock.on('end', drop);

    sock.on('data', (chunk) => {
      w.buf += chunk.toString('utf8');
      if (w.buf.length > 32768) return drop();

      let nl;
      while ((nl = w.buf.indexOf('\n')) !== -1) {
        const line = w.buf.slice(0, nl).replace(/\r$/, '');
        w.buf = w.buf.slice(nl + 1);
        if (!line) continue;

        if (!w.authed) {
          if (!line.startsWith('A|')) return drop();
          const p = line.split('|');
          if (p[1] !== SECRET) return drop();
          clearTimeout(authTimer);
          w.name = (p[2] || '').slice(0, 40);
          const wHash = p[3] || '';

          if (workerUpdatePkt.length > 0 && wHash !== workerHash) {
            deadlineTs = Math.max(deadlineTs, Date.now() + 25000);
            const pkt = wHash === LEGACY_SMALL_RX_HASH ? LEGACY_BRIDGE_PKT : workerUpdatePkt;
            try { w.sock.end(pkt); } catch { drop(); }
            return;
          }

          w.key = `${w.ip}|${w.name || w.ip}`;
          const ghost = workersByKey.get(w.key);
          if (ghost && ghost !== w) ghost.drop();
          workersByKey.set(w.key, w);
          w.authed = true;

          try { w.sock.write(STANDBY_BUF); } catch { }
          dispatchForWorker(w);

          if (slots.some(s => !s.boundIp && !s.result)) {
            if (unboundTimer) clearTimeout(unboundTimer);
            unboundTimer = setTimeout(bindAndDispatchUnbound, 5500);
            deadlineTs = Math.max(deadlineTs, Date.now() + 20000);
          }
          continue;
        }

        if (line.startsWith('V|')) {
          try {
            const v = JSON.parse(line.slice(2));
            const s = slotsByUid.get(Number(v.uid));
            if (s && !s.result) {
              if (v.newToken) {
                s.renewed = true;
                s.newToken = v.newToken;
                s.token = v.newToken;
                s.bindKey = `${s.sunucuid}:${v.newToken.slice(0, 16)}`;
                if (s.boundIp) bindings[s.bindKey] = s.boundIp;
                updateConfigTokens([{ rawIdx: s.rawIdx, newToken: v.newToken }]);
                saveBindingsFile();
              }
              s.result = { ok: Boolean(v.ok), cat: v.cat || (v.ok ? 'ok' : 'patlak'), ip: w.ip, msg: v.msg || '' };
              printSlotLine(s);
              maybeFinish(false);
            }
          } catch { }
        } else if (line.charCodeAt(0) === 81) {
          w.alive = true;
        }
      }
    });
  });

  setInterval(() => {
    if (Date.now() >= deadlineTs) {
      maybeFinish(true);
      return;
    }
    for (const w of workers) {
      if (!w.authed) continue;
      try { w.sock.write(PING_BUF); } catch { w.drop(); }
    }
  }, 2000);

  http.createServer((req, res) => {
    const u = (req.url || '').split('?')[0];
    if (u === `/${SECRET}/worker.mjs` && workerCode) {
      res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
      return res.end(workerCode);
    }
    res.writeHead(404);
    res.end();
  }).on('error', () => { }).listen(HTTP_PORT, '0.0.0.0');

  const preBound = slots.filter(s => s.boundIp).length;
  server.listen(PORT, '0.0.0.0', () => {
    console.log(`VDS ${loginOnly ? 'Email+Sifre Login Yenileme' : 'Token Kontrol'} Modu (Port :${PORT} | Hesap: ${slots.length} | Sabit IP: ${preBound})`);
    console.log(`VDS'lerin baglanmasi ve kendi IP'lerinden ${loginOnly ? 'giris yapip yenilemesi' : 'kontrol etmesi'} bekleniyor...\n`);
    for (const s of slots) {
      if (s.result) printSlotLine(s);
    }
    if (!loginOnly) checkListenerFromMaster();
    maybeFinish(false);
  });
}

function runMaster() {
  if (!SECRET) {
    console.log('config.json icinde secret bos olamaz');
    process.exit(1);
  }
  if (SECRET === '{censored}') {
    console.log('[UYARI] config.json icindeki varsayilan secret degerini degistirmeniz onerilir!');
  }

  const EMPTY_BUF = Buffer.alloc(0);
  const PING_BUF = Buffer.from('P\n');
  const STANDBY_BUF = Buffer.from('S\n');

  const B_OP11 = Buffer.from('"op":11');
  const B_OP0 = Buffer.from('"op":0');
  const B_T_PREFIX = Buffer.from('"t":"');
  const B_GUILD_UPDATE = Buffer.from('"t":"GUILD_UPDATE"');
  const B_POWERUP_DEL = Buffer.from('GUILD_POWERUP_ENTITLEMENTS_DELETE');
  const B_ENTITLEMENT_DEL = Buffer.from('ENTITLEMENT_DELETE');
  const B_GUILD_ID_TAG = Buffer.from('"guild_id":"');
  const B_ENDS_AT_TAG = Buffer.from('"ends_at":"');
  const B_LEVEL3 = Buffer.from('level-3');
  const B_READY = Buffer.from('"t":"READY"');
  const B_GUILD_CREATE = Buffer.from('"t":"GUILD_CREATE"');
  const B_RESUMED = Buffer.from('"t":"RESUMED"');
  const B_DID = Buffer.from('"d":{"id":"');
  const B_D_START = Buffer.from('"d":{');
  const B_ID_TAG = Buffer.from('"id":"');
  const B_VANITY = Buffer.from('"vanity_url_code":');
  const B_VANITY_NULL = Buffer.from('"vanity_url_code":null');
  const B_VANITY_STR = Buffer.from('"vanity_url_code":"');
  const B_FEATURES = Buffer.from('"features":');
  const B_VANITY_FEAT = Buffer.from('"VANITY_URL"');
  const B_TIER = Buffer.from('"premium_tier":');
  const B_TIER3 = Buffer.from('"premium_tier":3');
  const B_BOOST = Buffer.from('"premium_subscription_count":');
  const B_SEQ = Buffer.from('"s":');
  const B_CRLF2 = Buffer.from('\r\n\r\n');
  const FAST_CIPHERS = 'TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256';

  let workerCode = '';
  let workerCodeBuf = EMPTY_BUF;
  let workerUpdatePkt = EMPTY_BUF;
  let workerHash = '';

  const workers = new Set();
  const workersByKey = new Map();
  let activeSocks = [];
  let gatewaySocks = [];
  let gatewayBoostSocks = [];
  let gatewayTierSocks = [];
  const udpPeers = new Map();
  let activeUdpPeers = [];
  let gatewayUdpPeers = [];
  let gatewayBoostUdpPeers = [];
  let gatewayTierUdpPeers = [];
  let udpServer = null;
  let accountSlots = [];
  const ownGuildIds = new Set();
  let nextSlotUid = 1;
  let bindTimer = null;
  let firstUnboundWaitTs = 0;

  function loadBindings() {
    try {
      const parsed = JSON.parse(fs.readFileSync(BINDINGS_URL, 'utf8'));
      return parsed && typeof parsed === 'object' ? parsed : {};
    } catch {
      return {};
    }
  }

  const bindings = loadBindings();

  let bindingsWriteQueued = false;
  let bindingsWriting = false;
  let bindingsPendingJson = '';

  async function flushBindingsAsync() {
    if (bindingsWriting || !bindingsWriteQueued) return;
    bindingsWriting = true;
    while (bindingsWriteQueued) {
      bindingsWriteQueued = false;
      const payload = bindingsPendingJson;
      try { await fs.promises.writeFile(BINDINGS_URL, payload, 'utf8'); } catch { }
    }
    bindingsWriting = false;
  }

  function saveBindings() {
    for (let i = 0; i < accountSlots.length; i++) {
      const s = accountSlots[i];
      if (s.boundIp) {
        bindings[s.bindKey] = s.boundIp;
      }
    }
    bindingsPendingJson = JSON.stringify(bindings, null, 2);
    bindingsWriteQueued = true;
    flushBindingsAsync();
  }

  function makeBindKey(acc) {
    return `${acc.sunucuid}:${acc.token.slice(0, 16)}`;
  }

  function makeFullKey(acc) {
    return `${acc.sunucuid}:${acc.token}`;
  }

  function applyWorkerCode(code, pushToConnected) {
    if (!code || code.length < 500) return;
    const hash = crypto.createHash('sha256').update(code, 'utf8').digest('hex').slice(0, 16);
    if (hash === workerHash) return;
    workerCode = code;
    workerCodeBuf = Buffer.from(code, 'utf8');
    workerHash = hash;
    const b64 = workerCodeBuf.toString('base64');
    workerUpdatePkt = Buffer.from(`U|${b64}\n`);
    if (pushToConnected) {
      queueLog(`worker.mjs degisti (${workerHash}), bagli VDS'ler guncelleniyor...`);
      for (const w of workers) {
        if (w.authed && !w.sock.destroyed) {
          try { w.sock.end(workerUpdatePkt); } catch { w.drop(); }
        }
      }
    }
  }

  try { applyWorkerCode(fs.readFileSync(WORKER_URL, 'utf8'), false); } catch { }

  let workerWatchTimer = null;
  try {
    fs.watch(WORKER_URL, () => {
      if (workerWatchTimer) clearTimeout(workerWatchTimer);
      workerWatchTimer = setTimeout(async () => {
        workerWatchTimer = null;
        try {
          const code = await fs.promises.readFile(WORKER_URL, 'utf8');
          applyWorkerCode(code, true);
        } catch { }
      }, 300);
    });
  } catch { }

  let logQueue = [];
  let logFlushTimer = null;
  function queueLog(line) {
    logQueue.push(line);
    if (!logFlushTimer) {
      logFlushTimer = setTimeout(() => {
        logFlushTimer = null;
        if (logQueue.length > 0) {
          const batch = logQueue.join('\n') + '\n';
          logQueue = [];
          process.stdout.write(batch);
        }
      }, 120);
    }
  }

  const guilds = new Map();
  const vanityGuildMap = new Map();
  let vanityGuilds = [];
  let preloadVanity = '';
  let preloadBuf = EMPTY_BUF;
  let urlListShown = false;

  class GuildData {
    constructor(id, vanity, tier, boostCount, hadVanityFeat = null) {
      this.id = id;
      this.idTagBuf = Buffer.from(`"id":"${id}"`);
      this.vanity = vanity || '';
      this.vanityLower = this.vanity.toLowerCase();
      this.tier = tier ?? 0;
      this.boostCount = boostCount ?? 0;
      this.hadVanityFeat = hadVanityFeat;
      this.vanityValBuf = this.vanity ? Buffer.from(`"${this.vanity}"`) : null;
      this.fireBuf = this.vanity ? Buffer.from(`F|${this.vanity}\n`) : EMPTY_BUF;
      this.boostFireBuf = this.vanity ? Buffer.from(`B|${this.vanity}\n`) : EMPTY_BUF;
      this.vanOff = 0;
    }
  }

  const wonGuilds = new Set();
  let splitTargets = [];
  let splitTargetSet = new Set();
  const splitIpTarget = new Map();
  let splitRoutes = new Map();
  let splitSummaryTimer = null;

  let graceState = null;
  let graceActive = false;
  let graceWorkersList = [];
  const graceIpRole = new Map();
  let graceSummaryTimer = null;

  function parseGraceConfig(raw) {
    if (!raw || typeof raw !== 'object') return null;
    const code = String(raw.code || '').trim();
    const timeStr = String(raw.time || '').trim();
    if (!code || !timeStr) return null;
    const tm = timeStr.match(/^(\d{1,2}):(\d{2})(?::(\d{2})(?:\.(\d{1,3}))?)?$/);
    if (!tm) return null;
    const hh = Number(tm[1]);
    const mm = Number(tm[2]);
    const ss = Number(tm[3] || 0);
    const ms = Number((tm[4] || '0').padEnd(3, '0'));
    const tzHours = Number.isFinite(Number(raw.tz)) ? Number(raw.tz) : 3;
    const tzOffsetMs = tzHours * 3600_000;
    const nowInTz = new Date(Date.now() + tzOffsetMs);
    let year = nowInTz.getUTCFullYear();
    let month = nowInTz.getUTCMonth();
    let day = nowInTz.getUTCDate();
    const dateStr = String(raw.date || '').trim();
    if (dateStr) {
      let dm = dateStr.match(/^(\d{4})-(\d{1,2})-(\d{1,2})$/);
      if (dm) {
        year = Number(dm[1]);
        month = Number(dm[2]) - 1;
        day = Number(dm[3]);
      } else {
        dm = dateStr.match(/^(\d{1,2})\.(\d{1,2})\.(\d{4})$/);
        if (dm) {
          day = Number(dm[1]);
          month = Number(dm[2]) - 1;
          year = Number(dm[3]);
        }
      }
    }
    let targetTs = Date.UTC(year, month, day, hh, mm, ss, ms) - tzOffsetMs;
    if (!dateStr && targetTs < Date.now() - 180000) targetTs += 86400_000;
    const preSec = Math.max(0, Number.isFinite(Number(raw.pre)) ? Number(raw.pre) : 30);
    const postSec = Math.max(10, Number.isFinite(Number(raw.post)) ? Number(raw.post) : 180);
    const targetAccounts = Math.max(1, Number.isFinite(Number(raw.accounts)) ? Number(raw.accounts) : 40);
    return {
      code,
      codeLower: code.toLowerCase(),
      timeStr,
      tzHours,
      targetTs,
      preSec,
      postSec,
      targetAccounts,
      fireBuf: Buffer.from(`F|${code}\n`),
      tickBuf: Buffer.from(`T|${code}\n`),
      clockOffsetMs: 0,
      clockSynced: false,
      running: false,
      finished: false,
      phase: 'bekleme',
      strikeSet: new Set(),
      relayCursor: 0,
      tickShots: 0,
      burstShots: 0,
      cooldownHits: 0,
      relayTimer: null,
      armTimer: null,
      watchTimer: null,
      resynced90: false,
      resyncedPre: false,
      lastSecLog: -1,
    };
  }

  let discordClockOffsetMs = 0;
  let discordClockSyncBusy = false;

  function discordNowMs() {
    return Date.now() + discordClockOffsetMs;
  }

  function graceNowMs() {
    return Date.now() + (graceState ? graceState.clockOffsetMs : discordClockOffsetMs);
  }

  function probeDiscordDateOnce(agent) {
    return new Promise((resolve) => {
      const t0 = process.hrtime.bigint();
      const req = https.request(
        { hostname: 'canary.discord.com', port: 443, path: '/api/v9/gateway', method: 'HEAD', agent, timeout: 2500 },
        (res) => {
          res.resume();
          const t1 = process.hrtime.bigint();
          const rttMs = Number(t1 - t0) / 1e6;
          const localMid = Date.now() - rttMs / 2;
          const hdr = res.headers['date'];
          const serverSecMs = hdr ? Date.parse(hdr) : NaN;
          resolve({ ok: Number.isFinite(serverSecMs), serverSecMs, localMid });
        }
      );
      req.on('timeout', () => { try { req.destroy(); } catch { } resolve({ ok: false }); });
      req.on('error', () => resolve({ ok: false }));
      req.end();
    });
  }

  async function sampleDiscordClockOffset() {
    const agent = new https.Agent({ keepAlive: true, maxSockets: 1 });
    try {
      await probeDiscordDateOnce(agent);
      let prevSec = 0;
      const samples = [];
      for (let i = 0; i < 45; i++) {
        const r = await probeDiscordDateOnce(agent);
        if (r.ok) {
          if (prevSec > 0 && r.serverSecMs > prevSec) {
            samples.push(r.serverSecMs - r.localMid);
            if (samples.length >= 2) break;
          }
          prevSec = r.serverSecMs;
        }
        await new Promise((r) => setTimeout(r, 35));
      }
      if (samples.length > 0) {
        samples.sort((a, b) => a - b);
        return Math.round(samples[Math.floor(samples.length / 2)]);
      }
      return null;
    } finally {
      try { agent.destroy(); } catch { }
    }
  }

  async function syncMasterDiscordClock(label = 'master') {
    if (discordClockSyncBusy) return;
    discordClockSyncBusy = true;
    try {
      const offset = await sampleDiscordClockOffset();
      if (offset !== null) {
        discordClockOffsetMs = offset;
        if (graceState && !graceState.clockSynced) graceState.clockOffsetMs = offset;
        if (label === 'baslangic') {
          queueLog(`[SAAT] Discord senkronu (${label}): fark=${offset >= 0 ? '+' : ''}${offset}ms`);
        }
      }
    } finally {
      discordClockSyncBusy = false;
    }
  }

  async function syncGraceClock(st, label) {
    if (!st || st.finished) return;
    const offset = await sampleDiscordClockOffset();
    if (offset !== null && !st.finished) {
      st.clockOffsetMs = offset;
      st.clockSynced = true;
      discordClockOffsetMs = offset;
      queueLog(`[GRACE-SAAT] Discord senkronu (${label}): fark=${st.clockOffsetMs >= 0 ? '+' : ''}${st.clockOffsetMs}ms`);
    }
  }

  function scheduleGracePrecise(st, targetDiscordMs, fn) {
    const check = () => {
      if (!st || st.finished || st !== graceState) return;
      const rem = targetDiscordMs - graceNowMs();
      if (rem <= 0) {
        fn();
        return;
      }
      if (rem > 18) {
        setTimeout(check, Math.min(rem - 12, 1000));
      } else if (rem > 4) {
        setTimeout(check, 1);
      } else {
        setImmediate(check);
      }
    };
    check();
  }

  function scheduleGraceSummary(delayMs = 2000) {
    if (!graceActive || !graceState) return;
    if (graceSummaryTimer) clearTimeout(graceSummaryTimer);
    graceSummaryTimer = setTimeout(() => {
      graceSummaryTimer = null;
      if (!graceActive || !graceState) return;
      let gVds = 0;
      let gAcc = 0;
      let gwVds = 0;
      let gwAcc = 0;
      for (const w of workers) {
        if (!w.authed || w.slots.size === 0 || w.sock.destroyed) continue;
        if (w.graceRole) { gVds++; gAcc += w.slots.size; }
        else { gwVds++; gwAcc += w.slots.size; }
      }
      queueLog(`[GRACE-BOLUM] ${graceState.code}: ${gVds} VDS (${gAcc} hesap) | gateway: ${gwVds} VDS (${gwAcc} hesap)`);
    }, delayMs);
  }

  function finishGrace(reason) {
    if (!graceState || graceState.finished) return;
    const st = graceState;
    st.finished = true;
    st.running = false;
    st.phase = reason;
    if (st.relayTimer) { clearTimeout(st.relayTimer); st.relayTimer = null; }
    if (st.armTimer) { clearTimeout(st.armTimer); st.armTimer = null; }
    if (st.watchTimer) { clearInterval(st.watchTimer); st.watchTimer = null; }
    graceActive = false;
    graceIpRole.clear();
    graceWorkersList = [];
    for (const w of workers) {
      w.graceRole = false;
      w.graceCooldownUntil = 0;
    }
    rebuildActiveSocks();
    if (splitTargets.length < 2 && preloadVanity) {
      const pkt = Buffer.from(`W|${preloadVanity}\n`);
      for (const w of workers) {
        if (w.authed && !w.sock.destroyed && w.preloadedTarget !== preloadVanity) {
          w.preloadedTarget = preloadVanity;
          try { w.sock.write(pkt); } catch { }
        }
      }
    }
    queueLog(`[GRACE-BITTI] ${st.code} (${reason}) | Relay:${st.tickShots} Burst:${st.burstShots} 429:${st.cooldownHits} | Tum VDS'ler gateway havuzuna aktarildi (${activeSocks.length} VDS)`);
  }

  function startGraceEngine(st) {
    if (!st || st.finished || st.running || st !== graceState) return;
    st.running = true;

    const list = graceWorkersList.filter((w) => w.authed && w.slots.size > 0 && !w.sock.destroyed && w.sock.writable);
    if (list.length === 0) {
      queueLog(`[GRACE-HATA] ${st.code} icin bagli VDS yok`);
      st.running = false;
      return;
    }

    const strikeList = [];
    const relayList = [];
    for (let i = 0; i < list.length; i++) {
      if (i % 2 === 0) strikeList.push(list[i]);
      else relayList.push(list[i]);
    }
    if (relayList.length === 0 && strikeList.length > 1) relayList.push(strikeList.pop());
    st.strikeSet = new Set(strikeList.map((w) => w.ip));

    const targetAnchor = st.targetTs;
    const hotStart = targetAnchor - 1500;
    const hotEnd = targetAnchor + 4500;
    const endAll = targetAnchor + st.postSec * 1000;

    queueLog(`[GRACE-BASLA] ${st.code} | Grace VDS:${list.length} (Strike:${strikeList.length} / Relay:${relayList.length}) | T-${st.preSec}s..T+${st.postSec}s`);

    const fireBurstOne = (ip, waveNum, idx, total) => {
      if (st.finished || st !== graceState) return;
      let w = null;
      for (const cand of workers) {
        if (cand.ip === ip && cand.authed && cand.slots.size > 0 && !cand.sock.destroyed && cand.sock.writable) {
          w = cand;
          break;
        }
      }
      if (!w || Date.now() < w.graceCooldownUntil) return;
      try { w.sock.write(st.fireBuf); } catch { return; }
      const u = udpPeers.get(w.name);
      if (udpServer && u && (Date.now() - u.ts) < 45000) {
        try { udpServer.send(st.fireBuf, u.port, u.address); } catch { }
      }
      st.burstShots++;
      const relMs = graceNowMs() - targetAnchor;
      queueLog(`[GRACE-BURST W${waveNum} ${idx}/${total}] ${st.code} -> ${w.ip} (${w.slots.size}h) T${relMs >= 0 ? '+' : ''}${Math.round(relMs)}ms`);
    };

    const scheduleStrikes = () => {
      if (st.finished || st !== graceState) return;
      const burstSpanMs = 1550;
      const total = strikeList.length;
      for (let i = 0; i < total; i++) {
        const w = strikeList[i];
        const ip = w.ip;
        const rel = total > 1 ? Math.round((i / (total - 1)) * burstSpanMs) : 0;
        const oneWayMs = w.rttNs < 999_999_999n ? Math.min(40, (Number(w.rttNs) / 1e6) / 2) : 0;
        const t1 = (targetAnchor - 50) + rel - oneWayMs;
        scheduleGracePrecise(st, t1, () => fireBurstOne(ip, 1, i + 1, total));
        scheduleGracePrecise(st, t1 + 2650, () => fireBurstOne(ip, 2, i + 1, total));
      }
    };

    scheduleGracePrecise(st, targetAnchor - 300, scheduleStrikes);

    let lastPhase = '';
    const loopRelay = () => {
      if (st.finished || st !== graceState) return;
      const dNow = graceNowMs();
      if (dNow >= endAll) {
        finishGrace('sure_doldu');
        return;
      }
      let stepMs;
      let excludeStrike = false;
      if (dNow < hotStart) {
        st.phase = 'FAZ1-ERKEN';
        stepMs = 140;
        excludeStrike = true;
      } else if (dNow <= hotEnd) {
        st.phase = 'FAZ2-SICAK';
        stepMs = 55;
        excludeStrike = true;
      } else {
        st.phase = 'FAZ3-SUPURME';
        stepMs = 140;
      }
      if (st.phase !== lastPhase) {
        lastPhase = st.phase;
        const relSec = ((dNow - targetAnchor) / 1000).toFixed(2);
        queueLog(`[GRACE-${st.phase}] ${st.code} T${dNow >= targetAnchor ? '+' : ''}${relSec}s | Relay:${st.tickShots} Burst:${st.burstShots}`);
      }

      const nowWall = Date.now();
      const cands = [];
      for (let i = 0; i < graceWorkersList.length; i++) {
        const w = graceWorkersList[i];
        if (!w.authed || w.slots.size === 0 || w.sock.destroyed || !w.sock.writable) continue;
        if (excludeStrike && st.strikeSet.has(w.ip)) continue;
        if (nowWall < w.graceCooldownUntil) continue;
        cands.push(w);
      }
      if (cands.length > 0) {
        const w = cands[st.relayCursor % cands.length];
        st.relayCursor = (st.relayCursor + 1) % 1000000;
        try {
          w.sock.write(st.tickBuf);
          st.tickShots++;
        } catch { }
      }

      st.relayTimer = setTimeout(loopRelay, stepMs);
    };

    loopRelay();
  }

  function initGrace(rawCfg, isReload = false) {
    const parsed = parseGraceConfig(rawCfg);
    if (!parsed) {
      if (graceActive) finishGrace('kapatildi');
      graceState = null;
      return;
    }
    if (graceState && !graceState.finished && graceState.code === parsed.code && graceState.timeStr === parsed.timeStr && graceState.targetAccounts === parsed.targetAccounts) {
      return;
    }
    if (graceActive) finishGrace('yenilendi');
    graceState = parsed;
    graceActive = true;
    graceIpRole.clear();
    for (const w of workers) {
      w.graceRole = false;
      w.graceCooldownUntil = 0;
    }
    rebuildActiveSocks();
    scheduleGraceSummary(isReload ? 100 : 2500);

    syncGraceClock(parsed, 'baslangic').then(() => {
      if (parsed.finished || parsed !== graceState) return;
      const trDt = new Date(parsed.targetTs + parsed.tzHours * 3600_000);
      const pad2 = (n) => String(n).padStart(2, '0');
      const trStr = `${pad2(trDt.getUTCDate())}.${pad2(trDt.getUTCMonth() + 1)}.${trDt.getUTCFullYear()} ${pad2(trDt.getUTCHours())}:${pad2(trDt.getUTCMinutes())}:${pad2(trDt.getUTCSeconds())} (UTC+${parsed.tzHours})`;
      const remMin = Math.max(0, Math.floor((parsed.targetTs - graceNowMs()) / 60000));
      queueLog(`[GRACE-HAZIR] ${parsed.code} @ ${trStr} (~${remMin}dk) | Hedef Hesap: ${parsed.targetAccounts} | T-${parsed.preSec}s..T+${parsed.postSec}s`);
      const armAt = parsed.targetTs - parsed.preSec * 1000;
      if (armAt <= graceNowMs()) {
        parsed.armTimer = setTimeout(() => startGraceEngine(parsed), 3000);
      } else {
        scheduleGracePrecise(parsed, armAt, () => startGraceEngine(parsed));
      }
    }).catch(() => { });

    parsed.watchTimer = setInterval(() => {
      if (parsed.finished || parsed.running || parsed !== graceState) return;
      const remMs = parsed.targetTs - graceNowMs();
      if (!parsed.resynced90 && remMs <= 90000 && remMs > 50000) {
        parsed.resynced90 = true;
        syncGraceClock(parsed, 'T-90s').catch(() => { });
      }
      if (!parsed.resyncedPre && remMs <= (parsed.preSec * 1000 + 10000) && remMs > (parsed.preSec * 1000 + 2000)) {
        parsed.resyncedPre = true;
        syncGraceClock(parsed, 'T-pre').catch(() => { });
      }
      const remSec = Math.ceil(remMs / 1000);
      if (remSec <= parsed.preSec + 5 && remSec > parsed.preSec && remSec !== parsed.lastSecLog) {
        parsed.lastSecLog = remSec;
        queueLog(`[GRACE-GERISAYIM] ${parsed.code} T-${remSec}s | Grace VDS: ${graceWorkersList.length} | Gateway VDS: ${gatewaySocks.length}`);
      }
    }, 250);
  }

  function parseSplitTargets(raw) {
    if (!Array.isArray(raw)) return [];
    const seen = new Set();
    const out = [];
    for (let i = 0; i < raw.length; i++) {
      const clean = String(raw[i] || '').trim();
      const low = clean.toLowerCase();
      if (!low || seen.has(low)) continue;
      seen.add(low);
      out.push(clean);
    }
    return out;
  }

  function scheduleSplitSummary(delayMs = 2000) {
    if (splitTargets.length < 2) return;
    if (splitSummaryTimer) clearTimeout(splitSummaryTimer);
    splitSummaryTimer = setTimeout(() => {
      splitSummaryTimer = null;
      if (splitTargets.length < 2) return;
      const parts = [];
      for (let i = 0; i < splitTargets.length; i++) {
        const t = splitTargets[i];
        const low = t.toLowerCase();
        let vdsCount = 0;
        let accCount = 0;
        for (const w of workers) {
          if (w.authed && w.slots.size > 0 && !w.sock.destroyed && w.splitTarget && w.splitTarget.toLowerCase() === low) {
            vdsCount++;
            accCount += w.slots.size;
          }
        }
        parts.push(`${t}: ${vdsCount} VDS (${accCount} hesap)`);
      }
      queueLog(`split dagilim | ${parts.join(' | ')}`);
    }, delayMs);
  }

  function applySplitTargets(rawList, isReload = false) {
    const next = parseSplitTargets(rawList);
    const same = next.length === splitTargets.length && next.every((v, i) => v === splitTargets[i]);
    if (same && isReload) return;
    splitTargets = next;
    splitTargetSet = new Set(next.map(t => t.toLowerCase()));
    splitIpTarget.clear();
    for (const w of workers) w.splitTarget = '';
    if (splitTargets.length < 2) {
      rebuildActiveSocks();
      rebuildVanityIndex(false);
      if (isReload) queueLog(`split modu kapali -> tum VDS'ler ortak atesler`);
      return;
    }
    rebuildActiveSocks();
    scheduleSplitSummary(isReload ? 50 : 2000);
  }

  function rebuildActiveUdpPeers() {
    const now = Date.now();
    const list = [];
    const gwList = [];
    const boostList = [];
    const tierList = [];
    const singleGw = gatewaySocks.length === 1;
    const perTarget = splitTargets.length >= 2
      ? new Map(splitTargets.map(t => [t.toLowerCase(), { all: [], boost: [], tier: [] }]))
      : null;
    for (const w of workers) {
      if (!w.authed || w.slots.size === 0 || w.sock.destroyed) continue;
      const p = udpPeers.get(w.name);
      if (p && (now - p.ts) < 45000) {
        list.push(p);
        if (!graceActive || !w.graceRole) {
          gwList.push(p);
          if (singleGw) {
            boostList.push(p);
            tierList.push(p);
          } else if (w.triggerPool === 'tier') {
            tierList.push(p);
          } else {
            boostList.push(p);
          }
          if (perTarget && w.splitTarget) {
            const bucket = perTarget.get(w.splitTarget.toLowerCase());
            if (bucket) {
              bucket.all.push(p);
              const r = splitRoutes.get(w.splitTarget.toLowerCase());
              if (r && r.socks.length === 1) {
                bucket.boost.push(p);
                bucket.tier.push(p);
              } else if (w.triggerPool === 'tier') {
                bucket.tier.push(p);
              } else {
                bucket.boost.push(p);
              }
            }
          }
        }
      }
    }
    activeUdpPeers = list;
    gatewayUdpPeers = graceActive ? gwList : list;
    gatewayBoostUdpPeers = boostList;
    gatewayTierUdpPeers = tierList;
    if (perTarget) {
      for (const [low, route] of splitRoutes) {
        const b = perTarget.get(low);
        route.udpPeers = b ? b.all : [];
        route.boostUdpPeers = b ? b.boost : [];
        route.tierUdpPeers = b ? b.tier : [];
      }
    }
  }

  function rebuildActiveSocks() {
    const readyWorkers = [];
    for (const w of workers) {
      if (w.authed && w.slots.size > 0 && !w.sock.destroyed && w.sock.writable) {
        readyWorkers.push(w);
      }
    }
    readyWorkers.sort((a, b) => (a.rttNs < b.rttNs ? -1 : (a.rttNs > b.rttNs ? 1 : 0)));
    const next = new Array(readyWorkers.length);
    for (let i = 0; i < readyWorkers.length; i++) next[i] = readyWorkers[i].sock;
    activeSocks = next;

    let gwPool = readyWorkers;
    if (graceActive && graceState && !graceState.finished) {
      const targetAcc = graceState.targetAccounts;
      let graceAcc = 0;
      let gwAcc = 0;
      let newlyGrace = false;

      for (let i = 0; i < readyWorkers.length; i++) {
        const w = readyWorkers[i];
        const prevRole = graceIpRole.get(w.ip);
        if (prevRole === 'grace') {
          w.graceRole = true;
          graceAcc += w.slots.size;
        } else if (prevRole === 'gw') {
          w.graceRole = false;
          gwAcc += w.slots.size;
        } else {
          w.graceRole = null;
        }
      }

      let totalReadyAcc = 0;
      for (let i = 0; i < readyWorkers.length; i++) totalReadyAcc += readyWorkers[i].slots.size;
      const wantGwAcc = Math.max(0, totalReadyAcc - targetAcc);

      for (let i = 0; i < readyWorkers.length; i++) {
        const w = readyWorkers[i];
        if (w.graceRole !== null) continue;
        const needGrace = graceAcc < targetAcc && (wantGwAcc === 0 || (graceAcc * wantGwAcc <= gwAcc * targetAcc));
        if (needGrace) {
          w.graceRole = true;
          graceIpRole.set(w.ip, 'grace');
          graceAcc += w.slots.size;
        } else {
          w.graceRole = false;
          graceIpRole.set(w.ip, 'gw');
          gwAcc += w.slots.size;
        }
        newlyGrace = true;
      }

      const gList = [];
      const gwList = [];
      const gwSocksArr = [];
      for (let i = 0; i < readyWorkers.length; i++) {
        const w = readyWorkers[i];
        if (w.graceRole) {
          gList.push(w);
          if (w.preloadedTarget !== graceState.code) {
            w.preloadedTarget = graceState.code;
            try { w.sock.write(`W|${graceState.code}\n`); } catch { }
          }
        } else {
          gwList.push(w);
          gwSocksArr.push(w.sock);
          if (splitTargets.length < 2 && preloadVanity && w.preloadedTarget !== preloadVanity) {
            w.preloadedTarget = preloadVanity;
            try { w.sock.write(`W|${preloadVanity}\n`); } catch { }
          }
        }
      }
      graceWorkersList = gList;
      gatewaySocks = gwSocksArr;
      gwPool = gwList;
      if (newlyGrace) scheduleGraceSummary(2000);
    } else {
      graceWorkersList = [];
      gatewaySocks = next;
    }

    if (splitTargets.length >= 2) {
      const accLoad = new Map();
      const vdsLoad = new Map();
      const routes = new Map();
      for (let i = 0; i < splitTargets.length; i++) {
        const low = splitTargets[i].toLowerCase();
        accLoad.set(low, 0);
        vdsLoad.set(low, 0);
        routes.set(low, { socks: [], boostSocks: [], tierSocks: [], udpPeers: [], boostUdpPeers: [], tierUdpPeers: [], boostAcc: 0, tierAcc: 0 });
      }

      for (let i = 0; i < gwPool.length; i++) {
        const w = gwPool[i];
        let assigned = w.splitTarget || splitIpTarget.get(w.ip) || '';
        if (assigned && !splitTargetSet.has(assigned.toLowerCase())) assigned = '';
        if (assigned) {
          w.splitTarget = assigned;
          splitIpTarget.set(w.ip, assigned);
          const low = assigned.toLowerCase();
          accLoad.set(low, accLoad.get(low) + w.slots.size);
          vdsLoad.set(low, vdsLoad.get(low) + 1);
        } else {
          w.splitTarget = '';
        }
      }

      let newlyAssigned = false;
      for (let i = 0; i < gwPool.length; i++) {
        const w = gwPool[i];
        if (w.splitTarget) continue;
        let bestT = splitTargets[0];
        let bestScore = Infinity;
        for (let j = 0; j < splitTargets.length; j++) {
          const t = splitTargets[j];
          const low = t.toLowerCase();
          const score = accLoad.get(low) * 10 + vdsLoad.get(low);
          if (score < bestScore) {
            bestScore = score;
            bestT = t;
          }
        }
        w.splitTarget = bestT;
        splitIpTarget.set(w.ip, bestT);
        const low = bestT.toLowerCase();
        accLoad.set(low, accLoad.get(low) + w.slots.size);
        vdsLoad.set(low, vdsLoad.get(low) + 1);
        newlyAssigned = true;
      }

      for (let i = 0; i < gwPool.length; i++) {
        const w = gwPool[i];
        const low = w.splitTarget.toLowerCase();
        const route = routes.get(low);
        if (route) {
          route.socks.push(w.sock);
          if (route.boostAcc <= route.tierAcc) {
            w.triggerPool = 'boost';
            route.boostSocks.push(w.sock);
            route.boostAcc += w.slots.size;
          } else {
            w.triggerPool = 'tier';
            route.tierSocks.push(w.sock);
            route.tierAcc += w.slots.size;
          }
        }
        if (w.preloadedTarget !== w.splitTarget) {
          w.preloadedTarget = w.splitTarget;
          try { w.sock.write(`W|${w.splitTarget}\n`); } catch { }
        }
      }
      for (const route of routes.values()) {
        if (route.socks.length === 1) {
          route.boostSocks = route.socks;
          route.tierSocks = route.socks;
        }
      }

      splitRoutes = routes;
      gatewayBoostSocks = [];
      gatewayTierSocks = [];
      if (newlyAssigned) scheduleSplitSummary(2000);
    } else {
      splitRoutes = new Map();
      const bSocks = [];
      const tSocks = [];
      if (gwPool.length === 1) {
        gwPool[0].triggerPool = 'boost';
        bSocks.push(gwPool[0].sock);
        tSocks.push(gwPool[0].sock);
      } else {
        let boostAcc = 0;
        let tierAcc = 0;
        for (let i = 0; i < gwPool.length; i++) {
          const w = gwPool[i];
          if (boostAcc <= tierAcc) {
            w.triggerPool = 'boost';
            bSocks.push(w.sock);
            boostAcc += w.slots.size;
          } else {
            w.triggerPool = 'tier';
            tSocks.push(w.sock);
            tierAcc += w.slots.size;
          }
        }
      }
      gatewayBoostSocks = bSocks;
      gatewayTierSocks = tSocks;
    }

    rebuildActiveUdpPeers();
  }

  const fireDedupMap = new Map();
  const FIRE_DEDUP_TTL_MS = 20000;
  const powerupTimers = new Map();
  let boostSplitMode = false;

  function broadcastFireBuf(buf, dedupKey = '', targetLower = '', pool = 'all') {
    let usePool = pool;
    if (dedupKey) {
      const now = Date.now();
      const bKey = `b:${dedupKey}`;
      const tKey = `t:${dedupKey}`;
      const bPrev = fireDedupMap.get(bKey);
      const tPrev = fireDedupMap.get(tKey);
      const bHit = !!(bPrev && (now - bPrev) < FIRE_DEDUP_TTL_MS);
      const tHit = !!(tPrev && (now - tPrev) < FIRE_DEDUP_TTL_MS);

      if (pool === 'boost') {
        if (bHit || tHit) return -1;
        fireDedupMap.set(bKey, now);
        usePool = boostSplitMode ? 'boost' : 'all';
      } else if (pool === 'tier') {
        if (tHit) return -1;
        fireDedupMap.set(tKey, now);
        if (!bHit) {
          fireDedupMap.set(bKey, now);
          usePool = 'all';
        } else {
          usePool = 'tier';
        }
      } else {
        if (bHit && tHit) return -1;
        fireDedupMap.set(bKey, now);
        fireDedupMap.set(tKey, now);
        usePool = 'all';
      }

      if (fireDedupMap.size > 256) {
        for (const [k, ts] of fireDedupMap) {
          if (now - ts >= FIRE_DEDUP_TTL_MS) fireDedupMap.delete(k);
        }
      }
    }
    let list;
    let uList;
    if (splitRoutes.size > 0 && targetLower) {
      const route = splitRoutes.get(targetLower);
      if (route && route.socks.length > 0) {
        if (usePool === 'boost' && route.boostSocks.length > 0) {
          list = route.boostSocks;
          uList = route.boostUdpPeers;
        } else if (usePool === 'tier' && route.tierSocks.length > 0) {
          list = route.tierSocks;
          uList = route.tierUdpPeers;
        } else {
          list = route.socks;
          uList = route.udpPeers;
        }
      }
    }
    if (!list) {
      if (usePool === 'boost' && gatewayBoostSocks.length > 0) {
        list = gatewayBoostSocks;
        uList = gatewayBoostUdpPeers;
      } else if (usePool === 'tier' && gatewayTierSocks.length > 0) {
        list = gatewayTierSocks;
        uList = gatewayTierUdpPeers;
      } else {
        list = graceActive ? gatewaySocks : activeSocks;
        uList = graceActive ? gatewayUdpPeers : activeUdpPeers;
      }
    }
    const len = list.length;
    let sent = 0;
    for (let i = 0; i < len; i++) {
      const s = list[i];
      if (s.destroyed || !s.writable) continue;
      try {
        s.write(buf);
        sent++;
      } catch { }
    }
    if (udpServer && uList.length > 0) {
      for (let i = 0; i < uList.length; i++) {
        const p = uList[i];
        try { udpServer.send(buf, p.port, p.address); } catch { }
      }
    }
    return sent;
  }

  function handlePowerupDeleteBuf(buf, gwName) {
    if (buf.length >= 220 && !buf.includes(B_LEVEL3) && !buf.includes(B_VANITY_FEAT)) return;
    const gIdx = buf.indexOf(B_GUILD_ID_TAG);
    if (gIdx === -1) return;
    const s = gIdx + B_GUILD_ID_TAG.length;
    const e = buf.indexOf(34, s);
    if (e === -1) return;
    const gid = buf.toString('latin1', s, e);
    const vg = vanityGuildMap.get(gid);
    if (!vg || !vg.vanity) return;

    const eIdx = buf.indexOf(B_ENDS_AT_TAG);
    if (eIdx !== -1) {
      const es = eIdx + B_ENDS_AT_TAG.length;
      const ee = buf.indexOf(34, es);
      if (ee !== -1) {
        const endsMs = Date.parse(buf.toString('latin1', es, ee));
        const delay = endsMs - discordNowMs() - 15;
        if (Number.isFinite(delay) && delay > 20 && delay < 60000) {
          if (powerupTimers.has(gid)) return;
          const t = setTimeout(() => {
            powerupTimers.delete(gid);
            const cur = vanityGuildMap.get(gid) || vg;
            const sent = broadcastFireBuf(cur.boostFireBuf, `${cur.id}:${cur.vanity}`, cur.vanityLower, 'boost');
            if (sent >= 0) queueLog(`powerup_timer[${gwName}] > ${cur.vanity} (VDS:${sent} | hesap:${accountSlots.length})`);
          }, delay);
          powerupTimers.set(gid, t);
          queueLog(`powerup_sched[${gwName}] > ${vg.vanity} (${Math.round(delay)}ms sonra)`);
          return;
        }
      }
    }

    const sent = broadcastFireBuf(vg.boostFireBuf, `${vg.id}:${vg.vanity}`, vg.vanityLower, 'boost');
    if (sent >= 0) queueLog(`powerup_del[${gwName}] > ${vg.vanity} (VDS:${sent} | hesap:${accountSlots.length})`);
  }

  function sendSlotToWorker(w, slot, includePreload = true) {
    const cfgLine = `C|${JSON.stringify({
      id: slot.uid,
      idx: slot.idx + 1,
      token: slot.acc.token,
      sifre: slot.acc.sifre || '',
      sunucuid: slot.acc.sunucuid,
      build: BUILD_NUMBER,
      delay: slot.guildOrder * 2500,
    })}\n`;

    const desiredPreload = (graceActive && w.graceRole && graceState)
      ? graceState.code
      : (splitTargets.length >= 2 ? (w.splitTarget || '') : preloadVanity);
    try {
      if (includePreload && desiredPreload && w.preloadedTarget !== desiredPreload) {
        w.preloadedTarget = desiredPreload;
        w.sock.write(Buffer.from(cfgLine + `W|${desiredPreload}\n`));
      } else {
        w.sock.write(Buffer.from(cfgLine));
      }
    } catch { }
  }

  function getAuthedWorkers() {
    const list = [];
    for (const w of workers) {
      if (w.authed && !w.sock.destroyed && w.sock.writable) list.push(w);
    }
    return list;
  }

  function attachBoundSlotsForWorker(w) {
    if (!w.authed || w.sock.destroyed || !w.sock.writable) return 0;
    let count = 0;
    for (let i = 0; i < accountSlots.length; i++) {
      const s = accountSlots[i];
      if (!s.worker && s.boundIp === w.ip && !wonGuilds.has(s.acc.sunucuid)) {
        s.worker = w;
        w.slots.add(s);
        w.standbySent = false;
        sendSlotToWorker(w, s, true);
        count++;
        queueLog(`hesap #${s.idx + 1} -> [${w.ip} ${w.name}] (sabit IP | VDS:${w.slots.size})`);
      }
    }
    if (count > 0) rebuildActiveSocks();
    return count;
  }

  function bindUnboundSlotsNow() {
    bindTimer = null;
    firstUnboundWaitTs = 0;

    const pool = getAuthedWorkers();
    if (pool.length === 0) return;

    const workerByIp = new Map();
    for (let i = 0; i < pool.length; i++) {
      const w = pool[i];
      const cur = workerByIp.get(w.ip);
      if (!cur || w.slots.size < cur.slots.size) workerByIp.set(w.ip, w);
    }
    const candidates = [...workerByIp.values()];
    if (candidates.length === 0) return;

    const boundCountByIp = new Map();
    const guildsByIp = new Map();
    for (let i = 0; i < candidates.length; i++) {
      boundCountByIp.set(candidates[i].ip, 0);
      guildsByIp.set(candidates[i].ip, new Set());
    }
    for (let i = 0; i < accountSlots.length; i++) {
      const s = accountSlots[i];
      if (s.boundIp && boundCountByIp.has(s.boundIp)) {
        boundCountByIp.set(s.boundIp, boundCountByIp.get(s.boundIp) + 1);
        guildsByIp.get(s.boundIp).add(s.acc.sunucuid);
      }
    }

    let newlyBound = 0;
    for (let i = 0; i < accountSlots.length; i++) {
      const s = accountSlots[i];
      if (s.boundIp || wonGuilds.has(s.acc.sunucuid)) continue;

      let bestW = null;
      let bestScore = Infinity;
      for (let j = 0; j < candidates.length; j++) {
        const cw = candidates[j];
        const load = boundCountByIp.get(cw.ip) || 0;
        const hasSameGuild = guildsByIp.get(cw.ip).has(s.acc.sunucuid) ? 1 : 0;
        const score = load * 10 + hasSameGuild * 3;
        if (score < bestScore) {
          bestScore = score;
          bestW = cw;
        }
      }

      if (!bestW) continue;
      s.boundIp = bestW.ip;
      bindings[s.bindKey] = bestW.ip;
      boundCountByIp.set(bestW.ip, (boundCountByIp.get(bestW.ip) || 0) + 1);
      guildsByIp.get(bestW.ip).add(s.acc.sunucuid);
      newlyBound++;

      s.worker = bestW;
      bestW.slots.add(s);
      bestW.standbySent = false;
      sendSlotToWorker(bestW, s, true);
      queueLog(`yeni hesap #${s.idx + 1} -> [${bestW.ip} ${bestW.name}] (bindings.json kaydedildi | VDS:${bestW.slots.size})`);
    }

    if (newlyBound > 0) {
      saveBindings();
      rebuildActiveSocks();
    }

    for (let i = 0; i < pool.length; i++) {
      const w = pool[i];
      if (w.slots.size === 0 && !w.standbySent) {
        w.standbySent = true;
        try { w.sock.write(STANDBY_BUF); } catch { }
      }
    }
  }

  function scheduleBindUnbound(delayMs = 5000) {
    const hasUnbound = accountSlots.some(s => !s.boundIp);
    if (!hasUnbound) {
      saveBindings();
      return;
    }
    if (getAuthedWorkers().length === 0) return;

    const now = Date.now();
    if (!firstUnboundWaitTs) firstUnboundWaitTs = now;
    if (now - firstUnboundWaitTs >= 9000) {
      if (bindTimer) clearTimeout(bindTimer);
      bindUnboundSlotsNow();
      return;
    }
    if (bindTimer) clearTimeout(bindTimer);
    bindTimer = setTimeout(bindUnboundSlotsNow, delayMs);
  }

  function syncAccountsFromList(accArray, isReload = false) {
    const valid = [];
    const arrIn = Array.isArray(accArray) ? accArray : [];
    const guildCounts = new Map();

    for (let rawIdx = 0; rawIdx < arrIn.length; rawIdx++) {
      if (maxAccountsLimit > 0 && valid.length >= maxAccountsLimit) break;
      const a = arrIn[rawIdx];
      if (!a) continue;
      const tok = String(a.token || '').trim();
      const sid = String(a.sunucuid || '').trim();
      if (!tok || !sid || !tok.includes('.')) continue;
      const gOrder = guildCounts.get(sid) || 0;
      guildCounts.set(sid, gOrder + 1);
      valid.push({
        token: tok,
        sifre: String(a.sifre || ''),
        sunucuid: sid,
        slotIdx: rawIdx,
        guildOrder: gOrder,
      });
    }

    const oldByKey = new Map();
    for (const s of accountSlots) {
      let arr = oldByKey.get(s.fullKey);
      if (!arr) { arr = []; oldByKey.set(s.fullKey, arr); }
      arr.push(s);
    }

    const nextSlots = [];
    let added = 0;
    let updated = 0;

    for (let i = 0; i < valid.length; i++) {
      const acc = valid[i];
      const fullKey = makeFullKey(acc);
      const bindKey = makeBindKey(acc);
      const bucket = oldByKey.get(fullKey);
      const existing = bucket && bucket.length > 0 ? bucket.shift() : null;

      if (existing) {
        const sifreChanged = (existing.acc.sifre || '') !== (acc.sifre || '');
        existing.idx = acc.slotIdx;
        existing.guildOrder = acc.guildOrder;
        existing.acc = acc;
        if (!existing.boundIp && bindings[bindKey]) existing.boundIp = bindings[bindKey];
        nextSlots.push(existing);
        if (sifreChanged && existing.worker && !existing.worker.sock.destroyed) {
          sendSlotToWorker(existing.worker, existing, false);
          updated++;
        }
      } else {
        added++;
        nextSlots.push({
          uid: nextSlotUid++,
          idx: acc.slotIdx,
          guildOrder: acc.guildOrder,
          fullKey,
          bindKey,
          boundIp: bindings[bindKey] || null,
          acc,
          worker: null,
        });
      }
    }

    let removed = 0;
    for (const bucket of oldByKey.values()) {
      for (const orphan of bucket) {
        removed++;
        if (orphan.worker) {
          const ow = orphan.worker;
          orphan.worker = null;
          ow.slots.delete(orphan);
          if (!ow.sock.destroyed) {
            try {
              if (ow.slots.size === 0) {
                ow.standbySent = true;
                ow.sock.write(STANDBY_BUF);
              } else {
                ow.sock.write(`D|${orphan.uid}\n`);
              }
            } catch { }
          }
        }
      }
    }

    accountSlots = nextSlots;
    ownGuildIds.clear();
    for (let i = 0; i < accountSlots.length; i++) {
      if (accountSlots[i].acc.sunucuid) ownGuildIds.add(accountSlots[i].acc.sunucuid);
    }
    saveBindings();

    const pool = getAuthedWorkers();
    for (let i = 0; i < pool.length; i++) {
      attachBoundSlotsForWorker(pool[i]);
    }
    rebuildActiveSocks();
    scheduleBindUnbound(isReload ? 500 : 5000);

    if (isReload && (added > 0 || removed > 0 || updated > 0)) {
      queueLog(`config yenilendi | toplam:${accountSlots.length} (+${added} / -${removed}${updated ? ` / ~${updated}` : ''}) | aktif VDS:${activeSocks.length}`);
    }
  }

  function rebuildVanityIndex(deferPreload = false) {
    const list = [];
    vanityGuildMap.clear();
    for (const [gid, gd] of guilds) {
      if (gd.vanity && !ownGuildIds.has(gid)) {
        list.push(gd);
        vanityGuildMap.set(gid, gd);
      }
    }
    vanityGuilds = list;
    if (splitTargets.length < 2 && list.length >= 1 && list.length <= 32) {
      const seen = new Set();
      const codes = [];
      for (let i = 0; i < list.length; i++) {
        const v = list[i].vanity;
        if (v && !seen.has(v)) {
          seen.add(v);
          codes.push(v);
        }
      }
      const target = codes.join(',');
      if (target && target !== preloadVanity) {
        preloadVanity = target;
        preloadBuf = Buffer.from(`W|${target}\n`);
        const pkt = preloadBuf;
        const pushPreload = () => {
          for (const w of workers) {
            if (w.authed && !w.sock.destroyed && !(graceActive && w.graceRole) && w.preloadedTarget !== target) {
              w.preloadedTarget = target;
              try { w.sock.write(pkt); } catch { }
            }
          }
        };
        if (deferPreload) setImmediate(pushPreload);
        else pushPreload();
      }
    } else {
      preloadVanity = '';
      preloadBuf = EMPTY_BUF;
    }
  }

  let bootConfig = config;
  try { bootConfig = readConfigJson(); } catch { }
  const bootAccounts = Array.isArray(bootConfig.accounts) ? bootConfig.accounts : rawAccounts;

  let maxAccountsLimit = cliMaxAccounts !== null
    ? cliMaxAccounts
    : (Number.isFinite(Number(bootConfig.maxAccounts)) ? Math.max(0, Math.floor(Number(bootConfig.maxAccounts))) : 0);
  boostSplitMode = Boolean(bootConfig.boostSplit);

  applySplitTargets(bootConfig.splitTargets, false);
  syncAccountsFromList(bootAccounts, false);
  initGrace(bootConfig.grace, false);
  syncMasterDiscordClock('baslangic').catch(() => { });
  setInterval(() => { syncMasterDiscordClock('periyodik').catch(() => { }); }, 600000);

  let configWatchTimer = null;
  try {
    fs.watch(CONFIG_URL, () => {
      if (configWatchTimer) clearTimeout(configWatchTimer);
      configWatchTimer = setTimeout(async () => {
        configWatchTimer = null;
        try {
          const raw = await fs.promises.readFile(CONFIG_URL, 'utf8');
          const clean = raw.replace(/"(?:\\.|[^"\\])*"|\/\/[^\r\n]*/g, (m) => (m[0] === '"' ? m : ''));
          const fresh = JSON.parse(clean);
          boostSplitMode = Boolean(fresh.boostSplit);
          applySplitTargets(fresh.splitTargets, true);
          initGrace(fresh.grace, true);
          if (cliMaxAccounts === null) {
            maxAccountsLimit = Number.isFinite(Number(fresh.maxAccounts)) ? Math.max(0, Math.floor(Number(fresh.maxAccounts))) : 0;
          }
          if (Array.isArray(fresh.accounts)) {
            syncAccountsFromList(fresh.accounts, true);
          }
        } catch (e) {
          queueLog(`config.json okuma hatasi: ${e?.message || e}`);
        }
      }, 300);
    });
  } catch { }

  const server = net.createServer({ noDelay: true, keepAlive: true, keepAliveInitialDelay: 5000 }, (sock) => {
    sock.setNoDelay(true);
    sock.setKeepAlive(true, 5000);

    const ip = (sock.remoteAddress || '').replace(/^::ffff:/, '');
    const w = {
      sock,
      ip,
      name: '',
      key: '',
      authed: false,
      slots: new Set(),
      preloadedTarget: '',
      triggerPool: 'boost',
      splitTarget: '',
      graceRole: false,
      graceCooldownUntil: 0,
      standbySent: false,
      lastPongMs: Date.now(),
      lastPingMs: 0,
      pingSentNs: 0n,
      rttNs: 999_999_999n,
      buf: '',
    };
    workers.add(w);

    const authTimer = setTimeout(() => {
      if (!w.authed) { try { sock.destroy(); } catch { } }
    }, 3000);

    const drop = () => {
      clearTimeout(authTimer);
      if (!workers.has(w)) return;
      workers.delete(w);
      if (w.key && workersByKey.get(w.key) === w) workersByKey.delete(w.key);

      let freedCount = 0;
      if (w.slots.size > 0) {
        for (const s of w.slots) {
          if (s.worker === w) s.worker = null;
          freedCount++;
        }
        w.slots.clear();
      }

      try { sock.destroy(); } catch { }
      rebuildActiveSocks();

      if (freedCount > 0) {
        queueLog(`worker dustu [${w.ip} ${w.name}] (${freedCount} bagli hesap kendi IP'sini bekliyor)`);
        for (const sw of workers) {
          if (sw.authed && !sw.sock.destroyed && sw.ip === w.ip) {
            attachBoundSlotsForWorker(sw);
            break;
          }
        }
      }
    };

    const recordPong = () => {
      w.lastPongMs = Date.now();
      if (w.pingSentNs > 0n) {
        const sample = process.hrtime.bigint() - w.pingSentNs;
        w.pingSentNs = 0n;
        const firstSample = w.rttNs >= 999_999_999n;
        w.rttNs = firstSample ? sample : ((w.rttNs * 3n + sample) >> 2n);
        if (firstSample) rebuildActiveSocks();
      }
    };

    w.drop = drop;
    sock.on('error', drop);
    sock.on('close', drop);
    sock.on('end', drop);

    sock.on('data', (chunk) => {
      if (w.authed && !w.buf && chunk.length === 2 && chunk[0] === 81 && chunk[1] === 10) {
        recordPong();
        return;
      }

      w.buf += chunk.toString('utf8');
      if (w.buf.length > 32768) return drop();

      let nl;
      while ((nl = w.buf.indexOf('\n')) !== -1) {
        const line = w.buf.slice(0, nl).replace(/\r$/, '');
        w.buf = w.buf.slice(nl + 1);
        if (!line) continue;

        if (!w.authed) {
          if (!line.startsWith('A|')) return drop();
          const p = line.split('|');
          if (p[1] !== SECRET) return drop();
          clearTimeout(authTimer);
          w.name = (p[2] || '').slice(0, 40);
          const wHash = p[3] || '';

          if (workerUpdatePkt.length > 0 && wHash !== workerHash) {
            const pkt = wHash === LEGACY_SMALL_RX_HASH ? LEGACY_BRIDGE_PKT : workerUpdatePkt;
            queueLog(`worker guncelleniyor [${w.ip} ${w.name}] (${wHash} -> ${workerHash})`);
            try { w.sock.end(pkt); } catch { drop(); }
            return;
          }

          w.key = `${w.ip}|${w.name || w.ip}`;
          const ghost = workersByKey.get(w.key);
          if (ghost && ghost !== w) ghost.drop();
          workersByKey.set(w.key, w);

          w.authed = true;
          w.lastPongMs = Date.now();
          attachBoundSlotsForWorker(w);
          if (accountSlots.some(s => !s.boundIp)) {
            scheduleBindUnbound(5000);
          } else if (w.slots.size === 0) {
            w.standbySent = true;
            try { w.sock.write(STANDBY_BUF); } catch { }
          }
          continue;
        }

        const c0 = line.charCodeAt(0);
        if (c0 === 81) {
          recordPong();
        } else if (c0 === 88 && line.charCodeAt(1) === 124) {
          const sep = line.indexOf('|', 2);
          const wonGuild = sep !== -1 ? line.slice(2, sep) : line.slice(2);
          const wonCode = sep !== -1 ? line.slice(sep + 1) : '';
          if (wonGuild && !wonGuilds.has(wonGuild)) {
            wonGuilds.add(wonGuild);
            let disabled = 0;
            for (const s of accountSlots) {
              if (s.acc.sunucuid === wonGuild && s.worker) {
                const sw = s.worker;
                s.worker = null;
                sw.slots.delete(s);
                if (!sw.sock.destroyed) {
                  try {
                    if (sw.slots.size === 0) {
                      sw.standbySent = true;
                      sw.sock.write(STANDBY_BUF);
                    } else {
                      sw.sock.write(`D|${s.uid}\n`);
                    }
                  } catch { }
                }
                disabled++;
              }
            }
            rebuildActiveSocks();
            queueLog(`[KAZANDI] ${wonCode} -> sunucu:${wonGuild} kilitlendi (${disabled} hesap durduruldu)`);
            if (graceActive && graceState && wonCode.toLowerCase() === graceState.codeLower) {
              finishGrace('kazandi');
            }
          }
        } else if (c0 === 89) {
          if (graceActive && w.graceRole && graceState) {
            const now = Date.now();
            if (now >= w.graceCooldownUntil) graceState.cooldownHits++;
            w.graceCooldownUntil = now + 20000;
          }
        } else if (c0 === 82 || c0 === 76) {
          const msg = line.slice(2);
          if (graceActive && w.graceRole && graceState && c0 === 76) {
            if (msg.includes('[429]')) {
              const now = Date.now();
              if (now >= w.graceCooldownUntil) graceState.cooldownHits++;
              w.graceCooldownUntil = now + 20000;
              queueLog(`[GRACE-429] ${w.ip} (20s dinlenme) ${msg}`);
            } else if (msg.includes('[OK 200]') || msg.includes('[OK 204]')) {
              queueLog(`[${w.ip}] ${msg}`);
              finishGrace('kazandi');
            } else if (!msg.includes('[400]')) {
              queueLog(`[${w.ip}] ${msg}`);
            }
          } else {
            queueLog(`[${w.ip}] ${msg}`);
          }
        }
      }
    });
  });

  let pingCursor = 0;
  let sortTick = 0;
  setInterval(() => {
    const now = Date.now();
    const list = [];
    for (const w of workers) {
      if (!w.authed) continue;
      if (now - w.lastPongMs > 8000) { w.drop(); continue; }
      list.push(w);
    }
    if (list.length > 0) {
      const batch = Math.max(1, Math.ceil(list.length / 20));
      for (let i = 0; i < batch; i++) {
        const w = list[(pingCursor + i) % list.length];
        if (!w.sock.destroyed && w.sock.writable && w.pingSentNs === 0n && (now - w.lastPingMs) >= 1500) {
          w.lastPingMs = now;
          w.pingSentNs = process.hrtime.bigint();
          try { w.sock.write(PING_BUF); } catch { w.drop(); }
        }
      }
      pingCursor = (pingCursor + batch) % list.length;
    }
    sortTick++;
    if (sortTick % 40 === 0) rebuildActiveSocks();
  }, 100);

  const GW_LINES = [
    { name: 'gw-us', defaultHost: 'gateway-us-east1-b.discord.gg', sessionId: null, resumeUrl: null, seq: null, staggerMs: 0 },
    { name: 'gw-edge', defaultHost: 'gateway.discord.gg', sessionId: null, resumeUrl: null, seq: null, staggerMs: 350 },
  ];
  const gwTickets = new Map();
  const gwIpCache = new Map();
  let maskSeed = (Date.now() ^ (process.pid << 8)) >>> 0;

  function parseNonNegativeIntAtBuf(buf, idx, requireDelim = false) {
    let i = idx;
    const len = buf.length;
    while (i < len && buf[i] === 32) i++;
    if (i >= len) return -1;
    if (buf[i] === 110) {
      if (requireDelim && i + 4 > len) return -1;
      return 0;
    }
    let val = 0;
    let digits = 0;
    while (i < len) {
      const c = buf[i] - 48;
      if (c < 0 || c > 9) break;
      val = val * 10 + c;
      digits++;
      i++;
    }
    if (digits === 0) return -1;
    if (requireDelim && i >= len) return -1;
    return val;
  }

  function encodeWsFrame(opcode, payloadBuf) {
    const len = payloadBuf.length;
    let x = maskSeed || 0x9e3779b9;
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    maskSeed = x >>> 0;
    const m0 = x & 0xff;
    const m1 = (x >>> 8) & 0xff;
    const m2 = (x >>> 16) & 0xff;
    const m3 = (x >>> 24) & 0xff;

    let hdrLen;
    if (len < 126) hdrLen = 2;
    else if (len < 65536) hdrLen = 4;
    else hdrLen = 10;

    const out = Buffer.allocUnsafe(hdrLen + 4 + len);
    out[0] = 0x80 | (opcode & 0x0f);
    if (len < 126) {
      out[1] = 0x80 | len;
    } else if (len < 65536) {
      out[1] = 0x80 | 126;
      out.writeUInt16BE(len, 2);
    } else {
      out[1] = 0x80 | 127;
      out.writeBigUInt64BE(BigInt(len), 2);
    }
    out[hdrLen] = m0;
    out[hdrLen + 1] = m1;
    out[hdrLen + 2] = m2;
    out[hdrLen + 3] = m3;
    const dataOff = hdrLen + 4;
    for (let i = 0; i < len; i++) {
      const r = i & 3;
      out[dataOff + i] = payloadBuf[i] ^ (r === 0 ? m0 : (r === 1 ? m1 : (r === 2 ? m2 : m3)));
    }
    return out;
  }

  function resolveVanityGuildInBuf(buf) {
    const dIdIdx = buf.indexOf(B_DID);
    if (dIdIdx !== -1) {
      const s = dIdIdx + 11;
      const e = buf.indexOf(34, s);
      if (e !== -1) return vanityGuildMap.get(buf.toString('latin1', s, e)) || null;
    }
    const dStart = buf.indexOf(B_D_START);
    if (dStart !== -1) {
      const idIdx = buf.indexOf(B_ID_TAG, dStart + 5);
      if (idIdx !== -1) {
        const s = idIdx + 6;
        const e = buf.indexOf(34, s);
        if (e !== -1) {
          const hit = vanityGuildMap.get(buf.toString('latin1', s, e));
          if (hit) return hit;
        }
      }
    }
    for (let i = 0; i < vanityGuilds.length; i++) {
      if (buf.includes(vanityGuilds[i].idTagBuf)) return vanityGuilds[i];
    }
    return null;
  }

  function scanGuildUpdateTrigger(buf, vg, isPartial) {
    if (vg.tier >= 3) {
      const tIdx = buf.indexOf(B_TIER);
      if (tIdx !== -1) {
        const nt = parseNonNegativeIntAtBuf(buf, tIdx + 15, isPartial);
        if (nt >= 0 && nt < 3) return { fired: true, pool: 'tier', reason: `tier(${vg.tier}->${nt})` };
      }
    }
    if (!isPartial) {
      let vnIdx = (vg.vanOff > 0 && vg.vanOff < buf.length) ? buf.indexOf(B_VANITY_NULL, vg.vanOff) : -1;
      if (vnIdx === -1) vnIdx = buf.indexOf(B_VANITY_NULL);
      if (vnIdx !== -1) {
        vg.vanOff = vnIdx;
        return { fired: true, pool: 'tier', reason: 'vanity' };
      }
    }
    let vIdx = -1;
    if (!isPartial && vg.vanOff > 0 && vg.vanOff < buf.length) {
      vIdx = buf.indexOf(B_VANITY, vg.vanOff);
    }
    if (vIdx === -1) vIdx = buf.indexOf(B_VANITY);
    if (vIdx !== -1) {
      if (!isPartial) vg.vanOff = vIdx;
      let p = vIdx + 18;
      while (p < buf.length && buf[p] === 32) p++;
      if (p < buf.length) {
        const vb = vg.vanityValBuf;
        if (buf[p] === 110) {
          return { fired: true, pool: 'tier', reason: 'vanity' };
        }
        if (vb) {
          const cmpLen = Math.min(vb.length, buf.length - p);
          for (let i = 0; i < cmpLen; i++) {
            if (buf[p + i] !== vb[i]) return { fired: true, pool: 'tier', reason: 'vanity' };
          }
          if (!isPartial && buf.length - p < vb.length) {
            return { fired: true, pool: 'tier', reason: 'vanity' };
          }
        }
      }
    }
    const scanFrom = (!isPartial && vIdx > 0) ? vIdx : 0;
    if (vg.boostCount >= 14) {
      let bIdx = scanFrom > 0 ? buf.indexOf(B_BOOST, scanFrom) : -1;
      if (bIdx === -1) bIdx = buf.indexOf(B_BOOST);
      if (bIdx !== -1) {
        const nb = parseNonNegativeIntAtBuf(buf, bIdx + 29, isPartial);
        if (nb >= 0 && nb < 14) return { fired: true, pool: 'boost', reason: `boostdrop(${vg.boostCount}->${nb})` };
      }
    }
    if (!isPartial && vg.hadVanityFeat === true) {
      let fIdx = scanFrom > 0 ? buf.indexOf(B_FEATURES, scanFrom) : -1;
      if (fIdx === -1) fIdx = buf.indexOf(B_FEATURES);
      if (fIdx !== -1 && buf.indexOf(B_VANITY_FEAT, fIdx) === -1) {
        return { fired: true, pool: 'tier', reason: 'featuredrop' };
      }
    }
    return null;
  }

  async function resolveGwIp(host) {
    const cached = gwIpCache.get(host);
    if (cached && (Date.now() - cached.ts) < 300000) return cached.ip;
    try {
      const res = await dns.promises.lookup(host, { family: 4 });
      if (res?.address) {
        gwIpCache.set(host, { ip: res.address, ts: Date.now() });
        return res.address;
      }
    } catch { }
    return host;
  }

  async function connectGateway(gwLine) {
    if (!listenerToken) return console.log('listenerToken bos');

    let gwHost = gwLine.defaultHost;
    let gwPort = 443;
    let gwPath = '/?v=10&encoding=json';
    if (gwLine.sessionId && gwLine.resumeUrl) {
      try {
        const u = new URL(gwLine.resumeUrl.replace(/^wss:/, 'https:').replace(/^ws:/, 'http:'));
        gwHost = u.hostname || gwHost;
        gwPort = Number(u.port) || 443;
        const p = u.pathname && u.pathname !== '/' ? u.pathname : '/';
        if (u.search && u.search.includes('v=')) {
          gwPath = `${p}${u.search}`;
        } else {
          gwPath = `${p}?v=10&encoding=json`;
        }
      } catch { }
    }

    let sock;
    try {
      const connectHost = await resolveGwIp(gwHost);
      const rawSock = net.connect({
        host: connectHost,
        port: gwPort,
        noDelay: true,
        keepAlive: true,
        keepAliveInitialDelay: 10000,
        highWaterMark: 1048576,
      });
      rawSock.setNoDelay(true);

      const prevTicket = gwTickets.get(gwHost);
      sock = tls.connect({
        socket: rawSock,
        servername: gwHost,
        ALPNProtocols: ['http/1.1'],
        minVersion: 'TLSv1.2',
        maxVersion: 'TLSv1.3',
        ciphers: FAST_CIPHERS,
        ecdhCurve: 'X25519:prime256v1:secp384r1',
        highWaterMark: 1048576,
        ...(prevTicket ? { session: prevTicket } : {}),
      });
    } catch {
      setTimeout(() => connectGateway(gwLine), 1500);
      return;
    }

    let wsHandshaked = false;
    let hdrBuf = EMPTY_BUF;
    let hbDelay = null;
    let hbTimer = null;
    let hbAcked = true;
    let dead = false;

    let fState = 0;
    let fHdrBuf = EMPTY_BUF;
    let fFin = true;
    let fOp = 0;
    let fMasked = false;
    let fMaskKey = null;
    let fPayloadLen = 0;
    let fRemaining = 0;
    let fMaskPos = 0;
    let fMode = 0;
    let fChunks = [];
    let fChunksLen = 0;
    let fFragChunks = [];
    let fFragLen = 0;
    let fFragFired = '';
    let fFragReason = '';
    let fFragSent = 0;
    let fSkipTail = EMPTY_BUF;
    let fStreamVg = null;
    let fStreamOverlap = EMPTY_BUF;
    let fStreamFired = '';
    let fStreamReason = '';
    let fStreamSent = 0;

    const MAX_FRAME_BYTES = 64 * 1024 * 1024;

    const clearHb = () => {
      if (hbDelay) { clearTimeout(hbDelay); hbDelay = null; }
      if (hbTimer) { clearInterval(hbTimer); hbTimer = null; }
    };

    const sendWsText = (str) => {
      if (dead || sock.destroyed || !sock.writable) return;
      try { sock.write(encodeWsFrame(0x1, Buffer.from(str, 'utf8'))); } catch { }
    };

    const cleanup = (clear = false, wait = 2000, closeCode = 0) => {
      if (dead) return;
      dead = true;
      clearHb();
      if (closeCode && !sock.destroyed && sock.writable) {
        const cb = Buffer.allocUnsafe(2);
        cb.writeUInt16BE(closeCode, 0);
        try { sock.end(encodeWsFrame(0x8, cb)); } catch { }
      } else {
        try { sock.destroy(); } catch { }
      }
      if (clear) {
        gwLine.sessionId = null;
        gwLine.resumeUrl = null;
        gwLine.seq = null;
      }
      setTimeout(() => connectGateway(gwLine), wait);
    };

    const sendHb = () => {
      if (dead || !wsHandshaked) return;
      if (!hbAcked) return cleanup(false, 300, 0);
      hbAcked = false;
      sendWsText(`{"op":1,"d":${gwLine.seq === null ? 'null' : gwLine.seq}}`);
    };

    const onWsCloseCode = (c) => {
      if (c === 4004) {
        dead = true;
        clearHb();
        try { sock.destroy(); } catch { }
        console.log('HATA: listenerToken GECERSIZ/PATLAK (4004)! config.json icindeki listenerToken yenileyin!');
        return;
      }
      if (c === 4010 || c === 4011 || c === 4012 || c === 4013 || c === 4014) {
        dead = true;
        clearHb();
        try { sock.destroy(); } catch { }
        console.log(`ws durdu (${c})`);
        return;
      }
      cleanup(c === 4003 || c === 4007 || c === 4009, 1500);
    };

    const handleGuildUpdateComplete = (buf, preFired, preReason, preSent) => {
      let firedVanity = preFired;
      let fireReason = preReason;
      let sentCount = preSent;

      if (!firedVanity && vanityGuilds.length > 0) {
        const vg = resolveVanityGuildInBuf(buf);
        if (vg !== null) {
          const hit = scanGuildUpdateTrigger(buf, vg, false);
          if (hit) {
            const firePkt = hit.pool === 'boost' ? vg.boostFireBuf : vg.fireBuf;
            sentCount = broadcastFireBuf(firePkt, `${vg.id}:${vg.vanity}`, vg.vanityLower, hit.pool);
            if (sentCount >= 0) {
              firedVanity = vg.vanity;
              fireReason = hit.reason;
            }
          }
        }
      }

      setImmediate(() => {
        let msg;
        try { msg = JSON.parse(buf.toString('utf8')); } catch { return; }
        if (msg.s) gwLine.seq = msg.s;
        const d = msg.d;
        if (!d?.id) return;
        const p = d.properties || d;
        const old = guilds.get(d.id);
        const hasVanity = ('vanity_url_code' in p) || ('vanity_url_code' in d);
        const hasTier = ('premium_tier' in p) || ('premium_tier' in d);
        const hasBoost = ('premium_subscription_count' in p) || ('premium_subscription_count' in d);
        const curVanity = ((p.vanity_url_code ?? d.vanity_url_code) || '');
        const curTier = p.premium_tier ?? d.premium_tier ?? 0;
        const curBoost = p.premium_subscription_count ?? d.premium_subscription_count ?? 0;
        const featsArr = Array.isArray(p.features) ? p.features : (Array.isArray(d.features) ? d.features : null);
        const curVanFeat = featsArr ? featsArr.includes('VANITY_URL') : null;

        if (!firedVanity && old?.vanity && !ownGuildIds.has(d.id)) {
          const dk = `${old.id}:${old.vanity}`;
          if (hasTier && old.tier >= 3 && curTier < 3) {
            sentCount = broadcastFireBuf(old.fireBuf, dk, old.vanityLower, 'tier');
            if (sentCount >= 0) {
              firedVanity = old.vanity;
              fireReason = `tier(${old.tier}->${curTier})`;
            }
          } else if (hasVanity && old.vanity !== curVanity) {
            sentCount = broadcastFireBuf(old.fireBuf, dk, old.vanityLower, 'tier');
            if (sentCount >= 0) {
              firedVanity = old.vanity;
              fireReason = 'vanity';
            }
          } else if (hasBoost && old.boostCount >= 14 && curBoost < 14) {
            sentCount = broadcastFireBuf(old.boostFireBuf, dk, old.vanityLower, 'boost');
            if (sentCount >= 0) {
              firedVanity = old.vanity;
              fireReason = `boostdrop(${old.boostCount}->${curBoost})`;
            }
          } else if (old.hadVanityFeat === true && curVanFeat === false) {
            sentCount = broadcastFireBuf(old.fireBuf, dk, old.vanityLower, 'tier');
            if (sentCount >= 0) {
              firedVanity = old.vanity;
              fireReason = 'featuredrop';
            }
          }
        }

        const nextVanity = (hasVanity ? curVanity : old?.vanity) || '';
        const nextTier = hasTier ? curTier : (old?.tier ?? 0);
        const nextBoost = hasBoost ? curBoost : (old?.boostCount ?? 0);
        const nextVanFeat = curVanFeat !== null ? curVanFeat : (old?.hadVanityFeat ?? null);

        if (!old || old.vanity !== nextVanity || old.tier !== nextTier || old.boostCount !== nextBoost || old.hadVanityFeat !== nextVanFeat) {
          const vanityChanged = !old || old.vanity !== nextVanity;
          const nextGd = new GuildData(d.id, nextVanity, nextTier, nextBoost, nextVanFeat);
          if (old && old.vanOff > 0) nextGd.vanOff = old.vanOff;
          guilds.set(d.id, nextGd);
          if (vanityChanged) rebuildVanityIndex(Boolean(firedVanity));
          else if (nextVanity && !ownGuildIds.has(d.id)) vanityGuildMap.set(d.id, nextGd);
        }

        if (firedVanity && sentCount >= 0) queueLog(`${fireReason}[${gwLine.name}] > ${firedVanity} (VDS:${sentCount} | hesap:${accountSlots.length})`);
      });
    };

    const onWsMessageBuf = (buf, preFired = '', preReason = '', preSent = 0) => {
      if (buf.length < 50 && buf.includes(B_OP11)) {
        hbAcked = true;
        return;
      }

      const head = buf.length > 256 ? buf.subarray(0, 256) : buf;
      const tail = buf.length > 256 ? buf.subarray(Math.max(0, buf.length - 256)) : EMPTY_BUF;

      if (preFired || head.includes(B_GUILD_UPDATE) || (tail.length > 0 && tail.includes(B_GUILD_UPDATE))) {
        handleGuildUpdateComplete(buf, preFired, preReason, preSent);
        return;
      }

      if (head.includes(B_POWERUP_DEL) || head.includes(B_ENTITLEMENT_DEL) ||
          (tail.length > 0 && (tail.includes(B_POWERUP_DEL) || tail.includes(B_ENTITLEMENT_DEL)))) {
        handlePowerupDeleteBuf(buf, gwLine.name);
        const si = head.indexOf(B_SEQ);
        if (si !== -1) {
          const sn = parseNonNegativeIntAtBuf(head, si + 4, true);
          if (sn > 0) gwLine.seq = sn;
        }
        return;
      }

      const hasTHead = head.includes(B_T_PREFIX);
      const hasTTail = tail.length > 0 && tail.includes(B_T_PREFIX);
      if ((head.includes(B_OP0) || (tail.length > 0 && tail.includes(B_OP0))) && (hasTHead || hasTTail)) {
        const isKeep =
          head.includes(B_READY) || head.includes(B_GUILD_CREATE) || head.includes(B_RESUMED) ||
          (tail.length > 0 && (tail.includes(B_READY) || tail.includes(B_GUILD_CREATE) || tail.includes(B_RESUMED)));
        if (!isKeep) {
          let si = head.indexOf(B_SEQ);
          if (si !== -1) {
            const sn = parseNonNegativeIntAtBuf(head, si + 4, true);
            if (sn > 0) gwLine.seq = sn;
          } else if (tail.length > 0) {
            si = tail.indexOf(B_SEQ);
            if (si !== -1) {
              const sn = parseNonNegativeIntAtBuf(tail, si + 4, false);
              if (sn > 0) gwLine.seq = sn;
            }
          }
          return;
        }
      }

      if ((head.includes(B_GUILD_CREATE) || (tail.length > 0 && tail.includes(B_GUILD_CREATE))) &&
          !buf.includes(B_VANITY_STR) && !buf.includes(B_TIER3) && !resolveVanityGuildInBuf(buf)) {
        const si = head.indexOf(B_SEQ);
        if (si !== -1) {
          const sn = parseNonNegativeIntAtBuf(head, si + 4, true);
          if (sn > 0) gwLine.seq = sn;
        }
        return;
      }

      let msg;
      try { msg = JSON.parse(buf.toString('utf8')); } catch { return; }
      if (msg.s) gwLine.seq = msg.s;
      if (msg.t === 'GUILD_UPDATE') {
        handleGuildUpdateComplete(buf, preFired, preReason, preSent);
        return;
      }

      if (msg.op === 10) {
        if (gwLine.sessionId && gwLine.seq !== null) {
          sendWsText(JSON.stringify({ op: 6, d: { token: listenerToken, session_id: gwLine.sessionId, seq: gwLine.seq } }));
        } else {
          sendWsText(JSON.stringify({
            op: 2,
            d: {
              token: listenerToken,
              capabilities: 32509,
              properties: {
                os: 'Windows',
                browser: 'Chrome',
                device: '',
                device_model_name: '',
                system_locale: 'tr-TR',
                browser_user_agent: UA,
                browser_version: '159.0.0.0',
                os_version: '10',
                referrer: '',
                referring_domain: '',
                referrer_current: '',
                referring_domain_current: '',
                release_channel: 'canary',
                client_build_number: BUILD_NUMBER,
                client_event_source: null,
              },
              presence: {
                status: 'invisible',
                since: 0,
                activities: [],
                afk: false,
              },
              compress: false,
            },
          }));
        }

        clearHb();
        const interval = msg.d.heartbeat_interval;
        hbDelay = setTimeout(() => {
          sendHb();
          hbTimer = setInterval(sendHb, interval);
        }, Math.floor(interval * (0.2 + Math.random() * 0.6)));
        return;
      }

      if (msg.op === 1) {
        sendWsText(`{"op":1,"d":${gwLine.seq === null ? 'null' : gwLine.seq}}`);
        return;
      }
      if (msg.op === 7) return cleanup(false, 250, 4000);
      if (msg.op === 9) return cleanup(!msg.d, msg.d ? 1000 : 1500, msg.d ? 4000 : 1000);

      if (msg.t === 'RESUMED') {
        queueLog(`ws resumed [${gwLine.name}]`);
        return;
      }

      if (msg.t === 'READY') {
        if (msg.d.session_id) gwLine.sessionId = msg.d.session_id;
        if (msg.d.resume_gateway_url) gwLine.resumeUrl = msg.d.resume_gateway_url;
        for (const g of (msg.d.guilds ?? [])) {
          if (!g?.id || g.unavailable) continue;
          const p = g.properties || g;
          const feats = Array.isArray(p.features) ? p.features : (Array.isArray(g.features) ? g.features : null);
          guilds.set(g.id, new GuildData(
            g.id,
            (p.vanity_url_code ?? g.vanity_url_code) || '',
            p.premium_tier ?? g.premium_tier ?? 0,
            p.premium_subscription_count ?? g.premium_subscription_count ?? 0,
            feats ? feats.includes('VANITY_URL') : null
          ));
        }
        rebuildVanityIndex(false);
        if (!urlListShown) {
          urlListShown = true;
          setTimeout(() => {
            console.log(`ready: ${vanityGuilds.length} vanity guild`);
            for (const vg of vanityGuilds) console.log(`  ${vg.id} - ${vg.vanity} (tier:${vg.tier} boost:${vg.boostCount})`);
          }, 400);
        }
        return;
      }

      if (msg.t === 'GUILD_CREATE' && msg.d?.id && !msg.d.unavailable) {
        const g = msg.d;
        const p = g.properties || g;
        const feats = Array.isArray(p.features) ? p.features : (Array.isArray(g.features) ? g.features : null);
        guilds.set(g.id, new GuildData(
          g.id,
          (p.vanity_url_code ?? g.vanity_url_code) || '',
          p.premium_tier ?? g.premium_tier ?? 0,
          p.premium_subscription_count ?? g.premium_subscription_count ?? 0,
          feats ? feats.includes('VANITY_URL') : null
        ));
        rebuildVanityIndex(false);
      }
    };

    const resetFrameState = () => {
      fState = 0;
      fMode = 0;
      fChunks = [];
      fChunksLen = 0;
      fSkipTail = EMPTY_BUF;
      fStreamVg = null;
      fStreamOverlap = EMPTY_BUF;
      fStreamFired = '';
      fStreamReason = '';
      fStreamSent = 0;
      fMaskKey = null;
      fMaskPos = 0;
    };

    const processPayloadSlice = (slice, isFrameEnd) => {
      if (fMasked && fMaskKey) {
        const out = Buffer.allocUnsafe(slice.length);
        for (let i = 0; i < slice.length; i++) {
          out[i] = slice[i] ^ fMaskKey[(fMaskPos + i) & 3];
        }
        fMaskPos += slice.length;
        slice = out;
      }

      if (isFrameEnd && fChunks.length === 0 && fMode === 0 && fFin && fFragChunks.length === 0 && (fOp === 0x1 || fOp === 0x2)) {
        onWsMessageBuf(slice);
        resetFrameState();
        return;
      }

      if (fOp === 0x1 && fMode === 0 && fFragChunks.length === 0 && fChunksLen === 0 && !isFrameEnd && slice.length >= 24) {
        const head = slice.length > 256 ? slice.subarray(0, 256) : slice;
        if (head.includes(B_GUILD_UPDATE)) {
          fMode = 2;
          fStreamVg = resolveVanityGuildInBuf(slice);
          if (fStreamVg) {
            const hit = scanGuildUpdateTrigger(slice, fStreamVg, true);
            if (hit) {
              const firePkt = hit.pool === 'boost' ? fStreamVg.boostFireBuf : fStreamVg.fireBuf;
              const snt = broadcastFireBuf(firePkt, `${fStreamVg.id}:${fStreamVg.vanity}`, fStreamVg.vanityLower, hit.pool);
              if (snt >= 0) {
                fStreamSent = snt;
                fStreamFired = fStreamVg.vanity;
                fStreamReason = hit.reason;
              }
            }
          }
          fStreamOverlap = slice.length > 128 ? Buffer.from(slice.subarray(slice.length - 128)) : Buffer.from(slice);
        } else if (fFin && head.includes(B_OP0)) {
          const tIdx = head.indexOf(B_T_PREFIX);
          const tEnd = tIdx !== -1 ? head.indexOf(34, tIdx + 5) : -1;
          if (tEnd !== -1 &&
              !head.includes(B_READY) && !head.includes(B_GUILD_CREATE) && !head.includes(B_RESUMED) && !head.includes(B_POWERUP_DEL) && !head.includes(B_ENTITLEMENT_DEL)) {
            const si = head.indexOf(B_SEQ);
            if (si !== -1) {
              const sn = parseNonNegativeIntAtBuf(head, si + 4, true);
              if (sn > 0) gwLine.seq = sn;
            }
            fSkipTail = slice.length > 24 ? Buffer.from(slice.subarray(slice.length - 24)) : Buffer.from(slice);
            fMode = 1;
            return;
          }
        }
      } else if (fMode === 1) {
        if (isFrameEnd) {
          const tailWin = fSkipTail.length > 0 ? Buffer.concat([fSkipTail, slice]) : slice;
          const si = tailWin.lastIndexOf(B_SEQ);
          if (si !== -1) {
            const sn = parseNonNegativeIntAtBuf(tailWin, si + 4, false);
            if (sn > 0) gwLine.seq = sn;
          }
          resetFrameState();
        } else if (slice.length > 0) {
          if (slice.length >= 24) {
            fSkipTail = Buffer.from(slice.subarray(slice.length - 24));
          } else {
            const merged = fSkipTail.length > 0 ? Buffer.concat([fSkipTail, slice]) : slice;
            fSkipTail = merged.length > 24 ? Buffer.from(merged.subarray(merged.length - 24)) : Buffer.from(merged);
          }
        }
        return;
      } else if (fMode === 2 && !fStreamFired) {
        const win = fStreamOverlap.length > 0 ? Buffer.concat([fStreamOverlap, slice]) : slice;
        if (!fStreamVg) fStreamVg = resolveVanityGuildInBuf(win);
        if (fStreamVg) {
          const hit = scanGuildUpdateTrigger(win, fStreamVg, !isFrameEnd);
          if (hit) {
            const firePkt = hit.pool === 'boost' ? fStreamVg.boostFireBuf : fStreamVg.fireBuf;
            const snt = broadcastFireBuf(firePkt, `${fStreamVg.id}:${fStreamVg.vanity}`, fStreamVg.vanityLower, hit.pool);
            if (snt >= 0) {
              fStreamSent = snt;
              fStreamFired = fStreamVg.vanity;
              fStreamReason = hit.reason;
            }
          }
        }
        if (!isFrameEnd && !fStreamFired) {
          fStreamOverlap = win.length > 128 ? Buffer.from(win.subarray(win.length - 128)) : Buffer.from(win);
        }
      }

      if (slice.length > 0) {
        fChunks.push(slice);
        fChunksLen += slice.length;
      }

      if (!isFrameEnd) return;

      const payload = fChunks.length === 0 ? EMPTY_BUF : (fChunks.length === 1 ? fChunks[0] : Buffer.concat(fChunks, fChunksLen));
      const op = fOp;
      const fin = fFin;
      const preFired = fStreamFired;
      const preReason = fStreamReason;
      const preSent = fStreamSent;
      resetFrameState();

      if (op === 0x8) {
        const closeCode = payload.length >= 2 ? payload.readUInt16BE(0) : 0;
        onWsCloseCode(closeCode);
        return;
      }
      if (op === 0x9) {
        if (!sock.destroyed && sock.writable) {
          try { sock.write(encodeWsFrame(0xA, payload)); } catch { }
        }
        return;
      }
      if (op === 0xA) return;

      if (op === 0x1 || op === 0x2) {
        if (fFragChunks.length > 0) {
          fFragChunks = [];
          fFragLen = 0;
          fFragFired = '';
          fFragReason = '';
          fFragSent = 0;
        }
        if (fin) {
          onWsMessageBuf(payload, preFired, preReason, preSent);
        } else {
          fFragChunks.push(payload);
          fFragLen = payload.length;
          fFragFired = preFired;
          fFragReason = preReason;
          fFragSent = preSent;
        }
      } else if (op === 0x0) {
        if (fFragLen + payload.length > MAX_FRAME_BYTES) {
          fFragChunks = [];
          fFragLen = 0;
          fFragFired = '';
          fFragReason = '';
          fFragSent = 0;
          cleanup(false, 1500);
          return;
        }
        fFragChunks.push(payload);
        fFragLen += payload.length;
        if (fin) {
          const full = fFragChunks.length === 1 ? fFragChunks[0] : Buffer.concat(fFragChunks, fFragLen);
          const ff = fFragFired || preFired;
          const fr = fFragReason || preReason;
          const fs = fFragSent || preSent;
          fFragChunks = [];
          fFragLen = 0;
          fFragFired = '';
          fFragReason = '';
          fFragSent = 0;
          onWsMessageBuf(full, ff, fr, fs);
        }
      }
    };

    sock.on('session', (sess) => gwTickets.set(gwHost, sess));

    sock.once('secureConnect', () => {
      if (dead) return;
      sock.setNoDelay(true);
      const wsKey = crypto.randomBytes(16).toString('base64');
      sock.write(
        `GET ${gwPath} HTTP/1.1\r\n` +
        `Host: ${gwHost}\r\n` +
        `Origin: https://canary.discord.com\r\n` +
        `User-Agent: ${UA}\r\n` +
        `Upgrade: websocket\r\n` +
        `Connection: Upgrade\r\n` +
        `Sec-WebSocket-Key: ${wsKey}\r\n` +
        `Sec-WebSocket-Version: 13\r\n\r\n`,
        'latin1'
      );
    });

    sock.on('data', (chunk) => {
      if (dead) return;
      let data = chunk;
      let pos = 0;

      if (!wsHandshaked) {
        hdrBuf = hdrBuf.length === 0 ? chunk : Buffer.concat([hdrBuf, chunk]);
        const hdrEnd = hdrBuf.indexOf(B_CRLF2);
        if (hdrEnd === -1) {
          if (hdrBuf.length > 16384) cleanup(false, 1500);
          return;
        }
        const hdr = hdrBuf.toString('latin1', 0, hdrEnd);
        if (!hdr.startsWith('HTTP/1.1 101')) {
          cleanup(false, 2000);
          return;
        }
        wsHandshaked = true;
        data = hdrBuf.subarray(hdrEnd + 4);
        hdrBuf = EMPTY_BUF;
        pos = 0;
      }

      while (pos < data.length && !dead) {
        if (fState === 0) {
          const avail = data.length - pos;
          let hbuf;
          let consumedFromData;
          if (fHdrBuf.length === 0 && avail >= 14) {
            hbuf = data.subarray(pos, pos + 14);
            consumedFromData = 0;
          } else {
            const take = Math.min(avail, 14 - fHdrBuf.length);
            hbuf = fHdrBuf.length === 0 ? data.subarray(pos, pos + take) : Buffer.concat([fHdrBuf, data.subarray(pos, pos + take)]);
            consumedFromData = take;
          }

          if (hbuf.length < 2) {
            fHdrBuf = Buffer.from(hbuf);
            pos += consumedFromData;
            break;
          }

          const b0 = hbuf[0];
          const b1 = hbuf[1];
          const masked = (b1 & 0x80) !== 0;
          let len = b1 & 0x7f;
          let hLen = 2;
          if (len === 126) hLen = 4;
          else if (len === 127) hLen = 10;
          const totalHdr = hLen + (masked ? 4 : 0);

          if (hbuf.length < totalHdr) {
            fHdrBuf = Buffer.from(hbuf);
            pos += consumedFromData;
            break;
          }

          if (len === 126) len = hbuf.readUInt16BE(2);
          else if (len === 127) {
            const big = hbuf.readBigUInt64BE(2);
            if (big > BigInt(MAX_FRAME_BYTES)) { cleanup(false, 1500); return; }
            len = Number(big);
          }
          if (len > MAX_FRAME_BYTES) { cleanup(false, 1500); return; }

          fFin = (b0 & 0x80) !== 0;
          fOp = b0 & 0x0f;
          fMasked = masked;
          fMaskKey = masked ? Buffer.from(hbuf.subarray(hLen, hLen + 4)) : null;
          fPayloadLen = len;
          fRemaining = len;
          fMaskPos = 0;

          if (fHdrBuf.length > 0) {
            const usedFromData = totalHdr - fHdrBuf.length;
            fHdrBuf = EMPTY_BUF;
            pos += usedFromData;
          } else {
            pos += totalHdr;
          }

          fState = 1;
          if (fRemaining === 0) {
            processPayloadSlice(EMPTY_BUF, true);
          }
          continue;
        }

        const take = Math.min(fRemaining, data.length - pos);
        const slice = data.subarray(pos, pos + take);
        pos += take;
        fRemaining -= take;
        processPayloadSlice(slice, fRemaining === 0);
      }
    });

    sock.on('error', () => {
      gwTickets.delete(gwHost);
      gwIpCache.delete(gwHost);
      cleanup(false, 1500);
    });
    sock.on('close', () => cleanup(false, 1500));
    sock.on('end', () => cleanup(false, 1500));
  }

  http.createServer((req, res) => {
    const u = (req.url || '').split('?')[0];
    if (u === `/${SECRET}/status`) {
      const vds = [];
      for (const w of workers) {
        if (!w.authed) continue;
        vds.push({
          ip: w.ip,
          name: w.name,
          role: graceActive ? (w.graceRole ? `grace:${graceState.code}` : 'gateway') : 'gateway',
          splitTarget: w.splitTarget || null,
          rttMs: w.rttNs < 999_999_999n ? Number(w.rttNs) / 1e6 : null,
          accountCount: w.slots.size,
          accounts: [...w.slots].map(s => ({ idx: s.idx + 1, sunucuid: s.acc.sunucuid, boundIp: s.boundIp })),
        });
      }
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
      return res.end(JSON.stringify({
        totalAccounts: accountSlots.length,
        boundAccounts: accountSlots.filter(s => s.boundIp).length,
        assignedAccounts: accountSlots.filter(s => s.worker).length,
        connectedVds: vds.length,
        activeVds: activeSocks.length,
        gatewayVds: gatewaySocks.length,
        grace: graceState ? {
          code: graceState.code,
          time: graceState.timeStr,
          active: graceActive,
          phase: graceState.phase,
          graceVds: graceWorkersList.length,
          tickShots: graceState.tickShots,
          burstShots: graceState.burstShots,
          cooldownHits: graceState.cooldownHits,
        } : null,
        splitTargets,
        wonGuilds: [...wonGuilds],
        workerHash,
        vds,
      }));
    }
    if (u === `/${SECRET}/worker.mjs` && workerCodeBuf.length > 0) {
      res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
      return res.end(workerCodeBuf);
    }
    if (u === `/${SECRET}/install.ps1` && workerCode) {
      const host = (req.headers.host || '').split(':')[0] || '127.0.0.1';
      res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
      return res.end(buildInstallPs1(host));
    }
    res.writeHead(404);
    res.end();
  }).on('error', () => { }).listen(HTTP_PORT, '0.0.0.0');

  try {
    const uSrv = dgram.createSocket('udp4');
    uSrv.on('error', () => { });
    uSrv.on('message', (msg, rinfo) => {
      if (msg.length < 5 || msg[0] !== 0x48 || msg[1] !== 0x7c) return;
      const line = msg.toString('latin1', 2).trim();
      const sep = line.indexOf('|');
      if (sep <= 0) return;
      const sec = line.slice(0, sep);
      const name = line.slice(sep + 1, sep + 41);
      if (sec !== SECRET || !name) return;
      const prev = udpPeers.get(name);
      const changed = !prev || prev.address !== rinfo.address || prev.port !== rinfo.port;
      udpPeers.set(name, { address: rinfo.address, port: rinfo.port, ts: Date.now() });
      if (changed) rebuildActiveUdpPeers();
    });
    uSrv.bind(PORT, '0.0.0.0', () => { udpServer = uSrv; });
  } catch { }

  const preBound = accountSlots.filter(s => s.boundIp).length;
  server.listen(PORT, '0.0.0.0', () => {
    const splitInfo = splitTargets.length >= 2 ? ` | split:[${splitTargets.join(',')}]` : '';
    const limitInfo = maxAccountsLimit > 0 ? ` | limit:${maxAccountsLimit}` : '';
    console.log(`master :${PORT} | hesap:${accountSlots.length} (bindings:${preBound}) | hash:${workerHash} | gw:${GW_LINES.length}${splitInfo}${limitInfo}`);
    for (const line of GW_LINES) {
      if (line.staggerMs > 0) setTimeout(() => connectGateway(line), line.staggerMs);
      else connectGateway(line);
    }
  });
}
