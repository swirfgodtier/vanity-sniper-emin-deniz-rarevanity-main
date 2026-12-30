import crypto from 'node:crypto';
import dgram from 'node:dgram';
import dns from 'node:dns';
import fs from 'node:fs';
import http2 from 'node:http2';
import net from 'node:net';
import os from 'node:os';
import tls from 'node:tls';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';

try { os.setPriority(process.pid, os.constants.priority.PRIORITY_HIGHEST); } catch { }
try { dns.setDefaultResultOrder('ipv4first'); } catch { }

let lastCrashLogTs = 0;
function reportFatalAsync(tag, err) {
  const now = Date.now();
  if (now - lastCrashLogTs < 2000) return;
  lastCrashLogTs = now;
  const msg = `${tag}: ${err?.stack || err?.message || err}`;
  try { process.stderr.write(msg + '\n'); } catch { }
  try {
    if (typeof log === 'function') log(msg.slice(0, 220));
  } catch { }
}
process.on('uncaughtException', (e) => reportFatalAsync('uncaughtException', e));
process.on('unhandledRejection', (e) => reportFatalAsync('unhandledRejection', e));

const SELF_PATH = fileURLToPath(import.meta.url);
const SELF_HASH = crypto.createHash('sha256').update(fs.readFileSync(SELF_PATH, 'utf8'), 'utf8').digest('hex').slice(0, 16);
const WORKER_ID = `${os.hostname().replace(/\|/g, '_')}_${crypto.createHash('md5').update(SELF_PATH).digest('hex').slice(0, 6)}`;

const argAddr = process.argv[2] || process.env.MASTER_ADDR || '';
const SECRET = process.argv[3] || process.env.MASTER_SECRET || 'degistir-gizli-anahtar-34';
const MASTER_HOST = argAddr.includes(':') ? argAddr.split(':')[0] : (argAddr || '127.0.0.1');
const MASTER_PORT = argAddr.includes(':') ? parseInt(argAddr.split(':')[1], 10) : 9999;
const FORCE_STDOUT = process.env.WORKER_STDOUT === '1';

const API_HOST = 'canary.discord.com';
const MFA_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36';
const SNIPE_UA = MFA_UA;
const SEC_CH_UA = '"Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159"';
const CLIENT_BUILD_NUMBER = 697750;
const CLIENT_LAUNCH_ID = crypto.randomUUID();
const LAUNCH_SIGNATURE = crypto.randomUUID();
const HEARTBEAT_SESSION_ID = crypto.randomUUID();
function makeSuperProps(channel) {
  return Buffer.from(JSON.stringify({
    os: 'Windows',
    browser: 'Chrome',
    device: '',
    device_model_name: '',
    system_locale: 'tr-TR',
    has_client_mods: false,
    browser_user_agent: MFA_UA,
    browser_version: '159.0.0.0',
    os_version: '10',
    referrer: '',
    referring_domain: '',
    referrer_current: '',
    referring_domain_current: '',
    release_channel: channel,
    client_build_number: CLIENT_BUILD_NUMBER,
    client_event_source: null,
    client_launch_id: CLIENT_LAUNCH_ID,
    launch_signature: LAUNCH_SIGNATURE,
    client_heartbeat_session_id: HEARTBEAT_SESSION_ID,
    client_app_state: 'focused',
  })).toString('base64');
}
const MFA_SP = makeSuperProps('canary');
const API_TARGETS = [
  { host: 'canary.discord.com', label: 'canary', sp: MFA_SP },
  { host: 'discord.com', label: 'discord', sp: makeSuperProps('stable') },
  { host: 'ptb.discord.com', label: 'ptb', sp: makeSuperProps('ptb') },
];
const API_VERSIONS = ['v9', 'v10'];
const VARIANT_COUNT = API_TARGETS.length * API_VERSIONS.length;
const VARIANT_LABELS = [];
for (let h = 0; h < API_TARGETS.length; h++) {
  for (let v = 0; v < API_VERSIONS.length; v++) {
    VARIANT_LABELS.push(`${API_TARGETS[h].label}/${API_VERSIONS[v]}`);
  }
}

const FAST_CIPHERS = 'TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256';

const TLS_PER_ACC = 4;
const H2_PER_ACC = 4;
const MAX_TLS_BURST = 12;
const MAX_H2_BURST = 10;
const H2_CONNS_PER_ACC = 4;
const MFA_CONNS = 2;
const MFA_REFRESH_MS = 210000;
const MFA_MAX_TTL_MS = 295000;

const H2_REQ_OPTS = { endStream: false };
const H2_END_OPTS = { endStream: true };
const H2_SESS_SETTINGS = {
  headerTableSize: 65536,
  enablePush: false,
  initialWindowSize: 6291456,
  maxConcurrentStreams: 100,
  maxHeaderListSize: 262144,
};

function encodeHpackInt(out, prefix, prefixBits, n) {
  const max = (1 << prefixBits) - 1;
  if (n < max) {
    out.push(prefix | n);
    return;
  }
  out.push(prefix | max);
  n -= max;
  while (n >= 128) {
    out.push((n & 0x7f) | 0x80);
    n >>= 7;
  }
  out.push(n);
}

function encodeHpackStr(out, str) {
  const b = Buffer.from(str, 'utf8');
  encodeHpackInt(out, 0, 7, b.length);
  for (let i = 0; i < b.length; i++) out.push(b[i]);
}

function encodeHpackIdxName(out, idx, val) {
  encodeHpackInt(out, 0x00, 4, idx);
  encodeHpackStr(out, val);
}

function encodeHpackLit(out, name, val) {
  out.push(0x00);
  encodeHpackStr(out, name);
  encodeHpackStr(out, val);
}

function buildH2Frame(type, flags, sid, payload) {
  const len = payload.length;
  const out = Buffer.allocUnsafe(9 + len);
  out[0] = (len >>> 16) & 0xff;
  out[1] = (len >>> 8) & 0xff;
  out[2] = len & 0xff;
  out[3] = type;
  out[4] = flags;
  out.writeUInt32BE(sid >>> 0, 5);
  if (len > 0) payload.copy(out, 9);
  return out;
}

const H2_PREFACE_BUF = (() => {
  const magic = Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n', 'latin1');
  const setPayload = Buffer.allocUnsafe(24);
  setPayload.writeUInt16BE(1, 0); setPayload.writeUInt32BE(0, 2);
  setPayload.writeUInt16BE(2, 6); setPayload.writeUInt32BE(0, 8);
  setPayload.writeUInt16BE(4, 12); setPayload.writeUInt32BE(6291456, 14);
  setPayload.writeUInt16BE(6, 18); setPayload.writeUInt32BE(262144, 20);
  const winPayload = Buffer.allocUnsafe(4);
  winPayload.writeUInt32BE(6225921, 0);
  return Buffer.concat([
    magic,
    buildH2Frame(0x04, 0x00, 0, setPayload),
    buildH2Frame(0x08, 0x00, 0, winPayload),
  ]);
})();
const H2_SETTINGS_ACK_BUF = Buffer.from([0, 0, 0, 4, 1, 0, 0, 0, 0]);
const H2_PING_BUF = Buffer.from([0, 0, 8, 6, 0, 0, 0, 0, 0, 0x6b, 0x65, 0x65, 0x70, 0x61, 0x6c, 0x69, 0x76]);
const H2_WARMUP_RAW_BUFS = API_TARGETS.map((t) => {
  const hp = [];
  encodeHpackIdxName(hp, 2, 'HEAD');
  encodeHpackIdxName(hp, 1, t.host);
  hp.push(0x87);
  encodeHpackIdxName(hp, 4, '/api/v9/gateway');
  encodeHpackLit(hp, 'sec-ch-ua-platform', '"Windows"');
  encodeHpackLit(hp, 'x-debug-options', 'bugReporterEnabled');
  encodeHpackLit(hp, 'sec-ch-ua', SEC_CH_UA);
  encodeHpackLit(hp, 'x-discord-timezone', 'Europe/Istanbul');
  encodeHpackLit(hp, 'sec-ch-ua-mobile', '?0');
  encodeHpackLit(hp, 'x-super-properties', t.sp);
  encodeHpackLit(hp, 'x-discord-locale', 'tr');
  encodeHpackIdxName(hp, 58, SNIPE_UA);
  encodeHpackIdxName(hp, 19, '*/*');
  encodeHpackLit(hp, 'origin', `https://${t.host}`);
  encodeHpackLit(hp, 'sec-fetch-site', 'same-origin');
  encodeHpackLit(hp, 'sec-fetch-mode', 'cors');
  encodeHpackLit(hp, 'sec-fetch-dest', 'empty');
  encodeHpackIdxName(hp, 51, `https://${t.host}/channels/@me`);
  encodeHpackIdxName(hp, 16, 'gzip, deflate, br');
  encodeHpackIdxName(hp, 17, 'tr-TR,tr;q=0.9,en-US;q=0.8,en;q=0.7');
  return buildH2Frame(0x01, 0x05, 1, Buffer.from(hp));
});

function decodeH2StatusHuff(pl, start, len) {
  let acc = 0;
  let bits = 0;
  let val = 0;
  let digits = 0;
  for (let i = 0; i < len && digits < 3; i++) {
    acc = (acc << 8) | pl[start + i];
    bits += 8;
    while (bits >= 5 && digits < 3) {
      const top5 = (acc >>> (bits - 5)) & 0x1f;
      if (top5 <= 2) {
        val = val * 10 + top5;
        bits -= 5;
        digits++;
      } else if (bits >= 6) {
        const top6 = (acc >>> (bits - 6)) & 0x3f;
        if (top6 >= 0x19 && top6 <= 0x1f) {
          val = val * 10 + (top6 - 0x16);
          bits -= 6;
          digits++;
        } else {
          return 0;
        }
      } else {
        break;
      }
    }
  }
  return digits === 3 ? val : 0;
}

function decodeH2Status(pl) {
  if (!pl || pl.length === 0) return 0;
  let off = 0;
  while (off < pl.length && (pl[off] & 0xe0) === 0x20) {
    let n = pl[off] & 0x1f;
    off++;
    if (n === 31) {
      while (off < pl.length && (pl[off] & 0x80) !== 0) off++;
      off++;
    }
  }
  if (off >= pl.length) return 0;
  const b0 = pl[off];
  if (b0 === 0x88) return 200;
  if (b0 === 0x89) return 204;
  if (b0 === 0x8a) return 206;
  if (b0 === 0x8b) return 304;
  if (b0 === 0x8c) return 400;
  if (b0 === 0x8d) return 404;
  if (b0 === 0x8e) return 500;
  if (((b0 >= 0x08 && b0 <= 0x0e) || (b0 >= 0x18 && b0 <= 0x1e) || (b0 >= 0x48 && b0 <= 0x4e)) && off + 1 < pl.length) {
    const b1 = pl[off + 1];
    const huff = (b1 & 0x80) !== 0;
    const slen = b1 & 0x7f;
    if (off + 2 + slen > pl.length) return 0;
    if (!huff) {
      return parseInt(pl.toString('latin1', off + 2, off + 2 + slen), 10) || 0;
    }
    return decodeH2StatusHuff(pl, off + 2, slen);
  }
  return 0;
}

function decompressRawH2Body(buf) {
  if (!buf || buf.length === 0 || buf[0] === 123 || buf[0] === 60) return buf;
  if (buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) {
    try { return zlib.gunzipSync(buf); } catch { }
  }
  try { return zlib.brotliDecompressSync(buf); } catch { }
  try { return zlib.inflateSync(buf); } catch { }
  return buf;
}

function buildRawH2Dynamic(hpackPrefix, bodyBuf, lenStr, sid = 3) {
  const lenB = Buffer.from(lenStr, 'latin1');
  const hpLen = hpackPrefix.length + 3 + lenB.length;
  const dataOff = 9 + hpLen;
  const out = Buffer.allocUnsafe(dataOff + 9 + bodyBuf.length);
  out[0] = (hpLen >>> 16) & 0xff;
  out[1] = (hpLen >>> 8) & 0xff;
  out[2] = hpLen & 0xff;
  out[3] = 0x01;
  out[4] = 0x04;
  out.writeUInt32BE(sid >>> 0, 5);
  hpackPrefix.copy(out, 9);
  const cOff = 9 + hpackPrefix.length;
  out[cOff] = 0x0f;
  out[cOff + 1] = 13;
  out[cOff + 2] = lenB.length;
  lenB.copy(out, cOff + 3);
  out[dataOff] = (bodyBuf.length >>> 16) & 0xff;
  out[dataOff + 1] = (bodyBuf.length >>> 8) & 0xff;
  out[dataOff + 2] = bodyBuf.length & 0xff;
  out[dataOff + 3] = 0x00;
  out[dataOff + 4] = 0x01;
  out.writeUInt32BE(sid >>> 0, dataOff + 5);
  bodyBuf.copy(out, dataOff + 9);
  return { buf: out, dataOff };
}
const H2_WARMUP_HDRS_BY_HOST = API_TARGETS.map((t) => ({
  ':method': 'HEAD',
  ':authority': t.host,
  ':scheme': 'https',
  ':path': '/api/v9/gateway',
  'sec-ch-ua-platform': '"Windows"',
  'x-debug-options': 'bugReporterEnabled',
  'sec-ch-ua': SEC_CH_UA,
  'x-discord-timezone': 'Europe/Istanbul',
  'sec-ch-ua-mobile': '?0',
  'x-super-properties': t.sp,
  'x-discord-locale': 'tr',
  'user-agent': SNIPE_UA,
  'accept': '*/*',
  'origin': `https://${t.host}`,
  'sec-fetch-site': 'same-origin',
  'sec-fetch-mode': 'cors',
  'sec-fetch-dest': 'empty',
  'referer': `https://${t.host}/channels/@me`,
  'accept-encoding': 'gzip, deflate, br',
  'accept-language': 'tr-TR,tr;q=0.9,en-US;q=0.8,en;q=0.7',
}));

const EMPTY_BUF = Buffer.alloc(0);
const CRLF2_BUF = Buffer.from('\r\n\r\n');
const PONG_BUF = Buffer.from('Q\n');
const HEAD_GW_BUFS = API_TARGETS.map((t) => Buffer.from(
  `HEAD /api/v9/gateway HTTP/1.1\r\n` +
  `Host: ${t.host}\r\n` +
  `Connection: keep-alive\r\n` +
  `sec-ch-ua-platform: "Windows"\r\n` +
  `sec-ch-ua: ${SEC_CH_UA}\r\n` +
  `sec-ch-ua-mobile: ?0\r\n` +
  `User-Agent: ${SNIPE_UA}\r\n` +
  `Accept: */*\r\n` +
  `Origin: https://${t.host}\r\n` +
  `sec-fetch-site: same-origin\r\n` +
  `sec-fetch-mode: cors\r\n` +
  `sec-fetch-dest: empty\r\n` +
  `Referer: https://${t.host}/channels/@me\r\n` +
  `Accept-Encoding: gzip, deflate, br\r\n` +
  `Accept-Language: tr-TR,tr;q=0.9,en-US;q=0.8,en;q=0.7\r\n\r\n`,
  'latin1'
));
const HEAD_GW_BUF = HEAD_GW_BUFS[0];
const B_60003 = Buffer.from('60003');
const B_50020 = Buffer.from('50020');
const B_RETRY_AFTER = Buffer.from('retry_after');
const B_TICKET = Buffer.from('"ticket"');
const B_10008 = Buffer.from('10008');
const B_1015 = Buffer.from('1015');
const B_HTML = Buffer.from('<html');
const B_CF = Buffer.from('cf-wrapper');

function decompressBody(buf, enc) {
  if (!enc || !buf || buf.length === 0) return buf;
  const e = enc.toLowerCase();
  try {
    if (e.includes('gzip')) return zlib.gunzipSync(buf);
    if (e.includes('br')) return zlib.brotliDecompressSync(buf);
    if (e.includes('deflate')) return zlib.inflateSync(buf);
  } catch { }
  return buf;
}

function buildCookieStrings(cookieMap) {
  if (!cookieMap || cookieMap.size === 0) return { full: '', shared: '' };
  const full = [];
  const shared = [];
  for (const [k, v] of cookieMap) {
    const pair = `${k}=${v}`;
    full.push(pair);
    if (!k.startsWith('__cf') && !k.startsWith('_cf') && !k.startsWith('cf_')) shared.push(pair);
  }
  return { full: full.join('; '), shared: shared.join('; ') };
}

function extractRetryAfter(bodyBuf, hdrRetry = '') {
  if (bodyBuf && bodyBuf.length > 0 && bodyBuf[0] === 123) {
    const m = bodyBuf.toString('utf8', 0, Math.min(bodyBuf.length, 256)).match(/"retry_after"\s*:\s*([0-9]+(?:\.[0-9]+)?)/);
    if (m) {
      const n = Number(m[1]);
      if (Number.isFinite(n) && n >= 0) return n;
    }
  }
  if (hdrRetry) {
    const n = Number(String(hdrRetry).trim());
    if (Number.isFinite(n) && n >= 0) return n;
  }
  return -1;
}

function isPoisonedResponse(status, bodyBuf) {
  if (status === 421) return true;
  if (status === 403 && (!bodyBuf || bodyBuf.length === 0)) return true;
  if (bodyBuf && bodyBuf.length > 0) {
    if (bodyBuf.includes(B_10008)) return true;
    if (bodyBuf.includes(B_HTML) || bodyBuf.includes(B_CF)) return true;
    if (status === 429 && bodyBuf.includes(B_1015)) return true;
  }
  return false;
}

const LEN_STR = Array.from({ length: 128 }, (_, i) => String(i));
const noop = () => { };

let resolvedIps = [];
let topIps = [];
let primaryIp = '';
let primaryFailStreak = 0;
let ipBenchBusy = false;
let masterSock = null;
let preCode = '';
let preCodeBuf = EMPTY_BUF;
let preFrameBuf = EMPTY_BUF;
let preBody = Buffer.from('{"code":""}');
let preLen = '11';
let preCodesKey = '';
let preCodesMeta = [];
const preCodesSet = new Set();

const tokenCookiesCache = new Map();
const tokenFingerprintCache = new Map();

class AccEntry {
  constructor(id, idx, token, sifre, sunucuid) {
    this.id = id;
    this.idx = idx;
    this.token = token;
    this.sifre = sifre;
    this.sifreJson = JSON.stringify(sifre);
    this.sunucuid = sunucuid;
    this.mfaToken = '';
    this.mfaTokenTs = 0;
    this.mfaBusy = false;
    this.mfaTimer = null;
    this.epoch = 1;
    this.lastRetryCode = '';
    this.lastRetryTs = 0;
    this.pendingRetryCode = '';
    this.pendingRetryEpoch = 0;
    this.pendingRetryTs = 0;
    this.fingerprint = tokenFingerprintCache.get(token) || '';
    const cachedCookies = tokenCookiesCache.get(token);
    this.cookies = cachedCookies ? new Map(cachedCookies) : new Map();
    const cs = buildCookieStrings(this.cookies);
    this.cookieStr = cs.full;
    this.sharedCookieStr = cs.shared;
    this.tlsPrefixBufs = new Array(VARIANT_COUNT);
    this.preTlsBufs = new Array(VARIANT_COUNT).fill(EMPTY_BUF);
    this.h2RawPrefixBufs = new Array(VARIANT_COUNT);
    this.preH2RawBufs = new Array(VARIANT_COUNT).fill(EMPTY_BUF);
    this.preH2DataOffs = new Int32Array(VARIANT_COUNT);
    this.preMap = new Map();
    this.rebuildPackets();
  }

  hasValidMfa() {
    return Boolean(this.mfaToken && this.mfaTokenTs && (Date.now() - this.mfaTokenTs) < MFA_MAX_TTL_MS);
  }

  rebuildPackets() {
    const validMfa = this.hasValidMfa();
    const mfaLine = validMfa ? `x-discord-mfa-authorization: ${this.mfaToken}\r\n` : '';
    const fpLine = this.fingerprint ? `x-fingerprint: ${this.fingerprint}\r\n` : '';
    const channelPath = `/channels/${this.sunucuid || '@me'}`;

    for (let h = 0; h < API_TARGETS.length; h++) {
      const target = API_TARGETS[h];
      const host = target.host;
      const origin = `https://${host}`;
      const referer = `${origin}${channelPath}`;
      const hostCookie = host === API_HOST ? this.cookieStr : this.sharedCookieStr;
      const cookieLine = hostCookie ? `Cookie: ${hostCookie}\r\n` : '';

      for (let v = 0; v < API_VERSIONS.length; v++) {
        const vi = h * API_VERSIONS.length + v;
        const path = `/api/${API_VERSIONS[v]}/guilds/${this.sunucuid}/vanity-url`;

        this.tlsPrefixBufs[vi] = Buffer.from(
          `PATCH ${path} HTTP/1.1\r\n` +
          `Host: ${host}\r\n` +
          `Connection: keep-alive\r\n` +
          `sec-ch-ua-platform: "Windows"\r\n` +
          `Authorization: ${this.token}\r\n` +
          fpLine +
          mfaLine +
          `x-debug-options: bugReporterEnabled\r\n` +
          `sec-ch-ua: ${SEC_CH_UA}\r\n` +
          `x-discord-timezone: Europe/Istanbul\r\n` +
          `sec-ch-ua-mobile: ?0\r\n` +
          `x-super-properties: ${target.sp}\r\n` +
          `x-discord-locale: tr\r\n` +
          `User-Agent: ${SNIPE_UA}\r\n` +
          `Content-Type: application/json\r\n` +
          `Accept: */*\r\n` +
          `Origin: ${origin}\r\n` +
          `sec-fetch-site: same-origin\r\n` +
          `sec-fetch-mode: cors\r\n` +
          `sec-fetch-dest: empty\r\n` +
          `Referer: ${referer}\r\n` +
          `Accept-Encoding: gzip, deflate, br\r\n` +
          `Accept-Language: tr-TR,tr;q=0.9,en-US;q=0.8,en;q=0.7\r\n` +
          cookieLine +
          `Content-Length: `,
          'latin1'
        );

        const hp = [];
        encodeHpackIdxName(hp, 2, 'PATCH');
        encodeHpackIdxName(hp, 1, host);
        hp.push(0x87);
        encodeHpackIdxName(hp, 4, path);
        encodeHpackLit(hp, 'sec-ch-ua-platform', '"Windows"');
        encodeHpackIdxName(hp, 23, this.token);
        if (this.fingerprint) encodeHpackLit(hp, 'x-fingerprint', this.fingerprint);
        if (validMfa) encodeHpackLit(hp, 'x-discord-mfa-authorization', this.mfaToken);
        encodeHpackLit(hp, 'x-debug-options', 'bugReporterEnabled');
        encodeHpackLit(hp, 'sec-ch-ua', SEC_CH_UA);
        encodeHpackLit(hp, 'x-discord-timezone', 'Europe/Istanbul');
        encodeHpackLit(hp, 'sec-ch-ua-mobile', '?0');
        encodeHpackLit(hp, 'x-super-properties', target.sp);
        encodeHpackLit(hp, 'x-discord-locale', 'tr');
        encodeHpackIdxName(hp, 58, SNIPE_UA);
        encodeHpackIdxName(hp, 31, 'application/json');
        encodeHpackIdxName(hp, 19, '*/*');
        encodeHpackLit(hp, 'origin', origin);
        encodeHpackLit(hp, 'sec-fetch-site', 'same-origin');
        encodeHpackLit(hp, 'sec-fetch-mode', 'cors');
        encodeHpackLit(hp, 'sec-fetch-dest', 'empty');
        encodeHpackIdxName(hp, 51, referer);
        encodeHpackIdxName(hp, 16, 'gzip, deflate, br');
        encodeHpackIdxName(hp, 17, 'tr-TR,tr;q=0.9,en-US;q=0.8,en;q=0.7');
        if (hostCookie) encodeHpackIdxName(hp, 32, hostCookie);
        this.h2RawPrefixBufs[vi] = Buffer.from(hp);
      }
    }

    this.rebuildPrePacket();
  }

  rebuildPrePacket() {
    this.preMap.clear();
    if (preCodesMeta.length === 0) {
      for (let vi = 0; vi < VARIANT_COUNT; vi++) {
        this.preTlsBufs[vi] = EMPTY_BUF;
        this.preH2RawBufs[vi] = EMPTY_BUF;
        this.preH2DataOffs[vi] = 0;
      }
      return;
    }
    for (let ci = 0; ci < preCodesMeta.length; ci++) {
      const meta = preCodesMeta[ci];
      const tlsBufs = new Array(VARIANT_COUNT);
      const h2Bufs = new Array(VARIANT_COUNT);
      const h2Offs = new Int32Array(VARIANT_COUNT);
      for (let vi = 0; vi < VARIANT_COUNT; vi++) {
        tlsBufs[vi] = Buffer.concat([
          this.tlsPrefixBufs[vi],
          meta.lenHdr,
          meta.body,
        ]);
        const built = buildRawH2Dynamic(this.h2RawPrefixBufs[vi], meta.body, meta.lenStr, 3);
        h2Bufs[vi] = built.buf;
        h2Offs[vi] = built.dataOff;
      }
      this.preMap.set(meta.code, { tlsBufs, h2Bufs, h2Offs });
      if (ci === 0) {
        this.preTlsBufs = tlsBufs;
        this.preH2RawBufs = h2Bufs;
        this.preH2DataOffs = h2Offs;
      }
    }
  }

  destroy() {
    this.epoch++;
    if (this.mfaTimer) {
      clearTimeout(this.mfaTimer);
      this.mfaTimer = null;
    }
    this.mfaBusy = false;
    this.pendingRetryCode = '';
    this.pendingRetryTs = 0;
  }
}

const accountsById = new Map();
let accounts = [];
let fireAccounts = [];

class TlsSlot {
  constructor(id) {
    this.id = id;
    const sIdx = id - 1;
    this.hostIdx = sIdx % API_TARGETS.length;
    this.verIdx = Math.floor(sIdx / API_TARGETS.length) % API_VERSIONS.length;
    this.variantIdx = this.hostIdx * API_VERSIONS.length + this.verIdx;
    this.apiHost = API_TARGETS[this.hostIdx].host;
    this.sock = null;
    this.hostIp = '';
    this.ready = false;
    this.retired = false;
    this.inFlight = false;
    this.rttUs = 9999999;
    this.createdAt = 0;
    this.deadline = 0;

    this.reqIsHead = false;
    this.headT0 = 0n;
    this.fireAcc = null;
    this.fireCode = '';
    this.fireEpoch = 0;

    this.rxBuf = EMPTY_BUF;
    this.hdrParsed = false;
    this.respStatus = 0;
    this.respContentLen = -1;
    this.respChunked = false;
    this.respClose = false;
    this.respEncoding = '';
    this.respRetryAfter = '';
    this.chunkChunks = [];
  }

  resetParser() {
    this.rxBuf = EMPTY_BUF;
    this.hdrParsed = false;
    this.respStatus = 0;
    this.respContentLen = -1;
    this.respChunked = false;
    this.respClose = false;
    this.respEncoding = '';
    this.respRetryAfter = '';
    this.chunkChunks = [];
    this.reqIsHead = false;
    this.deadline = 0;
  }
}

class H2Slot {
  constructor(id) {
    this.id = id;
    const sIdx = id - 1;
    this.hostIdx = sIdx % API_TARGETS.length;
    this.verIdx = Math.floor(sIdx / API_TARGETS.length) % API_VERSIONS.length;
    this.variantIdx = this.hostIdx * API_VERSIONS.length + this.verIdx;
    this.apiHost = API_TARGETS[this.hostIdx].host;
    this.sess = null;
    this.hostIp = '';
    this.ready = false;
    this.connecting = false;
    this.retired = false;
    this.rttUs = 9999999;
    this.createdAt = 0;
    this.pingPending = false;
    this.pingT0 = 0n;
    this.nextSid = 3;
    this.rxBuf = EMPTY_BUF;
    this.rxWinUsed = 0;
    this.streams = new Map();
  }
}

let tlsSlots = [];
let h2Slots = [];
let readyTls = [];
let readyH2 = [];
let burstTlsSlots = [];
let burstTlsAccs = [];
let burstH2Reqs = [];
let burstH2Accs = [];
let burstH2Vars = [];
let burstH2Slots = [];
let nextTlsSlotId = 1;
let nextH2SlotId = 1;

const mfaH2Slots = Array.from({ length: MFA_CONNS }, (_, i) => ({
  id: i + 1,
  sess: null,
  ready: false,
  connecting: false,
  createdAt: 0,
  pingPending: false,
}));
let mfaRr = 0;

function reorderFireAccounts() {
  const ready = [];
  const other = [];
  for (let i = 0; i < accounts.length; i++) {
    const a = accounts[i];
    if (a.hasValidMfa()) ready.push(a);
    else other.push(a);
  }
  fireAccounts = ready.length ? ready : other;
}

function syncPoolSizes() {
  const units = Math.max(1, accounts.length);
  const wantTlsBurst = Math.min(TLS_PER_ACC * units, MAX_TLS_BURST);
  const wantH2Burst = Math.min(H2_PER_ACC * units, MAX_H2_BURST);
  const targetTls = wantTlsBurst + 4;
  const targetH2 = Math.min(H2_CONNS_PER_ACC * units, MAX_H2_BURST);

  while (tlsSlots.length < targetTls) {
    const sl = new TlsSlot(nextTlsSlotId++);
    tlsSlots.push(sl);
    connectTlsSlot(sl);
  }
  while (tlsSlots.length > targetTls) {
    const sl = tlsSlots.pop();
    sl.retired = true;
    removeFromReadyTls(sl);
    if (sl.sock && !sl.sock.destroyed) { try { sl.sock.destroy(); } catch { } }
  }

  while (h2Slots.length < targetH2) {
    const hs = new H2Slot(nextH2SlotId++);
    h2Slots.push(hs);
    connectH2Slot(hs);
  }
  while (h2Slots.length > targetH2) {
    const hs = h2Slots.pop();
    hs.retired = true;
    removeFromReadyH2(hs);
    if (hs.sess && !hs.sess.destroyed) { try { hs.sess.destroy(); } catch { } }
  }

  if (burstTlsSlots.length < targetTls) {
    burstTlsSlots = new Array(targetTls);
    burstTlsAccs = new Array(targetTls);
  }
  if (burstH2Reqs.length < wantH2Burst) {
    burstH2Reqs = new Array(wantH2Burst);
    burstH2Accs = new Array(wantH2Burst);
    burstH2Vars = new Array(wantH2Burst);
    burstH2Slots = new Array(wantH2Burst);
  }
}

function rebuildAccountList() {
  accounts = [...accountsById.values()];
  reorderFireAccounts();
  syncPoolSizes();
}

let logBuf = [];
let logTimer = null;
function log(msg) {
  logBuf.push(msg);
  if (!logTimer) {
    logTimer = setTimeout(() => {
      logTimer = null;
      if (!logBuf.length) return;
      const lines = logBuf;
      logBuf = [];
      if (masterSock && !masterSock.destroyed && masterSock.writable) {
        const pkt = lines.map(l => `L|${l}\n`).join('');
        try { masterSock.write(pkt); } catch { }
        if (FORCE_STDOUT) process.stdout.write(lines.join('\n') + '\n');
      } else {
        process.stdout.write(lines.join('\n') + '\n');
      }
    }, 150);
  }
}

const burstAgg = new Map();
let burstAggTimer = null;
function queueBurstLog(accIdx, proto, status, bodyBuf, variantIdx = -1, retryAfterSec = -1) {
  const vLabel = variantIdx >= 0 && variantIdx < VARIANT_LABELS.length ? VARIANT_LABELS[variantIdx] : '';
  if (status === 200 || status === 204) {
    const s = bodyBuf.toString('utf8');
    const tag = vLabel ? ` (${vLabel})` : '';
    if (masterSock && !masterSock.destroyed && masterSock.writable) {
      try { masterSock.write(`L|#${accIdx} ${proto}${tag} [OK ${status}] ${s}\n`); } catch { }
    } else {
      process.stdout.write(`#${accIdx} ${proto}${tag} [OK ${status}] ${s}\n`);
    }
    return;
  }
  const key = `${accIdx}:${proto}:${status}`;
  let entry = burstAgg.get(key);
  if (!entry) {
    entry = { accIdx, proto, status, count: 1, retryAfter: retryAfterSec, variants: vLabel ? new Set([vLabel]) : new Set(), sample: bodyBuf.subarray(0, 140) };
    burstAgg.set(key, entry);
  } else {
    entry.count++;
    if (retryAfterSec >= 0 && retryAfterSec > entry.retryAfter) entry.retryAfter = retryAfterSec;
    if (vLabel) entry.variants.add(vLabel);
  }
  if (!burstAggTimer) {
    burstAggTimer = setTimeout(() => {
      burstAggTimer = null;
      for (const e of burstAgg.values()) {
        const vStr = e.variants.size > 0 ? ` [${[...e.variants].join(',')}]` : '';
        const raStr = e.retryAfter >= 0 ? ` retry_after=${Number.isInteger(e.retryAfter) ? e.retryAfter : e.retryAfter.toFixed(2)}s` : '';
        log(`#${e.accIdx} ${e.proto} [${e.status}${raStr}] x${e.count}${vStr} ${e.sample.toString('utf8')}`);
      }
      burstAgg.clear();
    }, 280);
  }
}

function insertReadyTlsSorted(sl) {
  const arr = readyTls;
  if (arr.includes(sl)) return;
  const rtt = sl.rttUs;
  let lo = 0;
  let hi = arr.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (arr[mid].rttUs <= rtt) lo = mid + 1;
    else hi = mid;
  }
  arr.splice(lo, 0, sl);
}

function removeFromReadyTls(sl) {
  const idx = readyTls.indexOf(sl);
  if (idx !== -1) readyTls.splice(idx, 1);
}

function insertReadyH2Sorted(hs) {
  const arr = readyH2;
  const oldIdx = arr.indexOf(hs);
  if (oldIdx !== -1) arr.splice(oldIdx, 1);
  const rtt = hs.rttUs;
  let lo = 0;
  let hi = arr.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (arr[mid].rttUs <= rtt) lo = mid + 1;
    else hi = mid;
  }
  arr.splice(lo, 0, hs);
}

function removeFromReadyH2(hs) {
  const idx = readyH2.indexOf(hs);
  if (idx !== -1) readyH2.splice(idx, 1);
}

function encodeVanityBody(code) {
  if (code.includes('"') || code.includes('\\')) {
    return Buffer.from(JSON.stringify({ code }), 'utf8');
  }
  const codeLen = Buffer.byteLength(code, 'utf8');
  const out = Buffer.allocUnsafe(11 + codeLen);
  out.write('{"code":"', 0, 9, 'latin1');
  out.write(code, 9, codeLen, 'utf8');
  out[9 + codeLen] = 0x22;
  out[10 + codeLen] = 0x7d;
  return out;
}

function preloadCode(raw) {
  const clean = raw.trim();
  if (!clean || clean === preCodesKey) return;
  const parts = clean.includes(',')
    ? clean.split(',').map((s) => s.trim()).filter(Boolean).slice(0, 32)
    : [clean];
  if (parts.length === 0) return;
  preCodesKey = clean;
  preCodesSet.clear();
  preCodesMeta = [];
  for (let i = 0; i < parts.length; i++) {
    const c = parts[i];
    if (preCodesSet.has(c)) continue;
    preCodesSet.add(c);
    const body = encodeVanityBody(c);
    const lenStr = LEN_STR[body.length] || String(body.length);
    const lenHdr = Buffer.from(`${lenStr}\r\n\r\n`);
    preCodesMeta.push({ code: c, body, lenStr, lenHdr });
  }
  const primary = preCodesMeta[0];
  preCode = primary.code;
  preCodeBuf = Buffer.from(primary.code, 'latin1');
  preFrameBuf = Buffer.from(`F|${primary.code}\n`, 'latin1');
  preBody = primary.body;
  preLen = primary.lenStr;
  for (let i = 0; i < accounts.length; i++) {
    accounts[i].rebuildPrePacket();
  }
}

const tlsTickets = new Map();
const h2Tickets = new Map();
function takeTicket(map, host) {
  const q = map.get(host);
  return q && q.length > 0 ? q.shift() : undefined;
}
function saveTicket(map, host, sess) {
  let q = map.get(host);
  if (!q) { q = []; map.set(host, q); }
  if (q.length >= 32) q.shift();
  q.push(sess);
}

function completeSlotRequest(sl, status, bodyBuf) {
  const fAcc = sl.fireAcc;
  const fCode = sl.fireCode;
  const fEpoch = sl.fireEpoch;
  const wasHead = sl.reqIsHead;
  const headT0 = sl.headT0;
  const shouldClose = sl.respClose;
  const respEnc = sl.respEncoding;
  const respRetryAfter = sl.respRetryAfter;

  sl.fireAcc = null;
  sl.fireCode = '';
  sl.resetParser();
  sl.inFlight = false;

  const cleanBody = !wasHead && respEnc ? decompressBody(bodyBuf, respEnc) : bodyBuf;
  const poisoned = !wasHead && isPoisonedResponse(status, cleanBody);
  if ((shouldClose || poisoned) && sl.sock && !sl.sock.destroyed) {
    try { sl.sock.destroy(); } catch { }
  } else if (!sl.retired && sl.ready && sl.sock && !sl.sock.destroyed && sl.sock.writable) {
    if (wasHead && headT0 > 0n) {
      const sample = Number((process.hrtime.bigint() - headT0) / 1000n) | 0;
      sl.rttUs = sl.rttUs >= 9999999 ? sample : ((sl.rttUs * 3 + sample) >> 2);
    }
    insertReadyTlsSorted(sl);
  }

  if (fAcc) {
    handleSnipeResponse(fAcc, 'tls', fCode, fEpoch, status, cleanBody, sl.variantIdx, respRetryAfter);
  }
}

function failSlotRequest(sl) {
  sl.fireAcc = null;
  sl.fireCode = '';
  sl.resetParser();
  sl.inFlight = false;
}

function parseChunkedBody(sl) {
  let buf = sl.rxBuf;
  for (;;) {
    const crlf = buf.indexOf('\r\n');
    if (crlf === -1) {
      sl.rxBuf = buf;
      return null;
    }
    let hexStr = buf.toString('latin1', 0, crlf);
    const semi = hexStr.indexOf(';');
    if (semi !== -1) hexStr = hexStr.slice(0, semi);
    const size = parseInt(hexStr.trim(), 16);
    if (Number.isNaN(size) || size < 0) throw new Error('bad_chunk');
    if (size === 0) {
      const rest = buf.subarray(crlf + 2);
      const endTrailers = rest.indexOf('\r\n');
      if (endTrailers === -1) {
        sl.rxBuf = buf;
        return null;
      }
      sl.rxBuf = rest.length === endTrailers + 2 ? EMPTY_BUF : rest.subarray(endTrailers + 2);
      const chunks = sl.chunkChunks;
      return chunks.length === 0 ? EMPTY_BUF : (chunks.length === 1 ? chunks[0] : Buffer.concat(chunks));
    }
    const need = crlf + 2 + size + 2;
    if (buf.length < need) {
      sl.rxBuf = buf;
      return null;
    }
    sl.chunkChunks.push(buf.subarray(crlf + 2, crlf + 2 + size));
    buf = buf.subarray(need);
  }
}

function onSlotData(sl, chunk) {
  if (!sl.inFlight) return;
  sl.rxBuf = sl.rxBuf.length === 0 ? chunk : Buffer.concat([sl.rxBuf, chunk]);

  if (!sl.hdrParsed) {
    const hdrEnd = sl.rxBuf.indexOf(CRLF2_BUF);
    if (hdrEnd === -1) {
      if (sl.rxBuf.length > 32768) { try { sl.sock?.destroy(); } catch { } }
      return;
    }

    const hdrBuf = sl.rxBuf.subarray(0, hdrEnd);
    sl.rxBuf = sl.rxBuf.length === hdrEnd + 4 ? EMPTY_BUF : sl.rxBuf.subarray(hdrEnd + 4);
    sl.hdrParsed = true;

    if (hdrBuf.length >= 12 && hdrBuf[8] === 32) {
      sl.respStatus = (hdrBuf[9] - 48) * 100 + (hdrBuf[10] - 48) * 10 + (hdrBuf[11] - 48);
    } else {
      const sp = hdrBuf.indexOf(32);
      sl.respStatus = sp !== -1 ? (parseInt(hdrBuf.toString('latin1', sp + 1, sp + 4), 10) || 0) : 0;
    }

    if (sl.reqIsHead || sl.respStatus === 204 || sl.respStatus === 304) {
      if (/\r\nconnection:\s*close/i.test(hdrBuf.toString('latin1'))) sl.respClose = true;
      completeSlotRequest(sl, sl.respStatus, EMPTY_BUF);
      return;
    }

    const hdrStr = hdrBuf.toString('latin1');
    const clMatch = hdrStr.match(/\r\ncontent-length:\s*(\d+)/i);
    if (clMatch) sl.respContentLen = parseInt(clMatch[1], 10);
    const ceMatch = hdrStr.match(/\r\ncontent-encoding:\s*([^\r\n]+)/i);
    if (ceMatch) sl.respEncoding = ceMatch[1].trim();
    if (sl.respStatus === 429) {
      const raMatch = hdrStr.match(/\r\n(?:retry-after|x-ratelimit-reset-after):\s*([^\r\n]+)/i);
      if (raMatch) sl.respRetryAfter = raMatch[1].trim();
    }
    if (/\r\ntransfer-encoding:[^\r\n]*chunked/i.test(hdrStr)) sl.respChunked = true;
    if (/\r\nconnection:\s*close/i.test(hdrStr)) sl.respClose = true;
  }

  if (sl.respChunked) {
    try {
      const body = parseChunkedBody(sl);
      if (body !== null) completeSlotRequest(sl, sl.respStatus, body);
    } catch {
      try { sl.sock?.destroy(); } catch { }
      failSlotRequest(sl);
    }
    return;
  }

  if (sl.respContentLen >= 0 && sl.rxBuf.length >= sl.respContentLen) {
    const body = sl.rxBuf.subarray(0, sl.respContentLen);
    sl.rxBuf = sl.rxBuf.length === sl.respContentLen ? EMPTY_BUF : sl.rxBuf.subarray(sl.respContentLen);
    completeSlotRequest(sl, sl.respStatus, body);
  }
}

function sendHeadProbe(sl) {
  if (sl.retired || !sl.ready || sl.inFlight || !sl.sock || sl.sock.destroyed || !sl.sock.writable) return;
  removeFromReadyTls(sl);
  sl.inFlight = true;
  sl.reqIsHead = true;
  sl.rxBuf = EMPTY_BUF;
  sl.headT0 = process.hrtime.bigint();
  sl.deadline = Date.now() + 2500;
  try {
    sl.sock.write(HEAD_GW_BUFS[sl.hostIdx]);
  } catch {
    failSlotRequest(sl);
    try { sl.sock?.destroy(); } catch { }
  }
}

function chooseTargetIp(slotId) {
  const pool = topIps.length > 0 ? topIps : resolvedIps;
  if (pool.length === 0) return API_HOST;
  if (primaryFailStreak >= 3 && resolvedIps.length > 1) {
    const alt = resolvedIps.filter(ip => ip !== primaryIp);
    if (alt.length > 0) return alt[slotId % alt.length];
  }
  return pool[slotId % pool.length];
}

function connectTlsSlot(sl) {
  if (sl.retired || (sl.sock && !sl.sock.destroyed)) return;

  const host = chooseTargetIp(sl.id);
  const ticketKey = `${sl.apiHost}:${host}`;
  const rawSock = net.connect({
    host,
    port: 443,
    noDelay: true,
    keepAlive: true,
    keepAliveInitialDelay: 10000,
    highWaterMark: 1048576,
  });
  rawSock.setNoDelay(true);

  const ticket = takeTicket(tlsTickets, ticketKey);
  const s = tls.connect({
    socket: rawSock,
    servername: sl.apiHost,
    ALPNProtocols: ['http/1.1'],
    minVersion: 'TLSv1.3',
    maxVersion: 'TLSv1.3',
    ciphers: FAST_CIPHERS,
    ecdhCurve: 'X25519:prime256v1:secp384r1',
    rejectUnauthorized: false,
    highWaterMark: 1048576,
    ...(ticket ? { session: ticket } : {}),
  });

  sl.sock = s;
  sl.hostIp = host;
  sl.ready = false;
  sl.inFlight = false;
  sl.rttUs = 9999999;
  sl.createdAt = Date.now();
  sl.rxBuf = EMPTY_BUF;
  sl.resetParser();

  s.on('session', (sess) => saveTicket(tlsTickets, ticketKey, sess));

  s.once('secureConnect', () => {
    if (sl.sock !== s || sl.retired) return;
    if (host === primaryIp) primaryFailStreak = 0;
    s.setNoDelay(true);
    sl.ready = true;
    sendHeadProbe(sl);
  });

  s.on('data', (chunk) => {
    if (sl.sock !== s) return;
    onSlotData(sl, chunk);
  });

  const drop = () => {
    if (sl.sock !== s) return;
    if (!sl.ready && host === primaryIp) primaryFailStreak++;
    sl.ready = false;
    sl.sock = null;
    removeFromReadyTls(sl);
    if (sl.inFlight) {
      if (sl.respContentLen === -1 && !sl.respChunked && sl.hdrParsed) {
        const body = sl.rxBuf;
        sl.rxBuf = EMPTY_BUF;
        completeSlotRequest(sl, sl.respStatus, body);
      } else {
        failSlotRequest(sl);
      }
    }
    try { s.destroy(); } catch { }
    if (!sl.retired) setTimeout(() => connectTlsSlot(sl), 120);
  };

  s.once('error', drop);
  s.once('close', drop);
  s.once('end', drop);
}

function pingH2Slot(hs) {
  if (hs.retired || !hs.ready || !hs.sess || hs.sess.destroyed) return;
  if (hs.pingPending) {
    try { hs.sess.destroy(); } catch { }
    return;
  }
  hs.pingPending = true;
  hs.pingT0 = process.hrtime.bigint();
  try {
    hs.sess.write(H2_PING_BUF);
  } catch {
    hs.pingPending = false;
    try { hs.sess.destroy(); } catch { }
  }
}

function finalizeRawH2Stream(hs, sid, st) {
  hs.streams.delete(sid);
  const rawBuf = st.rest !== null ? Buffer.concat(st.rest) : (st.first !== null ? st.first : EMPTY_BUF);
  const bodyBuf = decompressRawH2Body(rawBuf);
  let status = st.status;
  if (status === 0 && bodyBuf.length > 0) {
    if (bodyBuf.includes(B_10008)) status = 403;
    else if (bodyBuf.includes(B_RETRY_AFTER)) status = 429;
    else if (bodyBuf.includes(B_60003)) status = 401;
    else if (bodyBuf.includes(B_50020)) status = 400;
  }
  if (isPoisonedResponse(status, bodyBuf)) {
    try { hs.sess?.destroy(); } catch { }
  }
  handleSnipeResponse(st.acc, 'h2', st.code, st.ep, status, bodyBuf, st.vi, '');
}

function onRawH2Data(hs, chunk) {
  const buf = hs.rxBuf.length > 0 ? Buffer.concat([hs.rxBuf, chunk]) : chunk;
  let off = 0;
  const total = buf.length;
  while (off + 9 <= total) {
    const flen = (buf[off] << 16) | (buf[off + 1] << 8) | buf[off + 2];
    if (off + 9 + flen > total) break;
    const ftype = buf[off + 3];
    const flags = buf[off + 4];
    const sid = buf.readUInt32BE(off + 5) & 0x7fffffff;
    let pStart = off + 9;
    let pEnd = pStart + flen;
    off = pEnd;

    if (ftype === 0x04) {
      if ((flags & 1) === 0 && hs.sess && !hs.sess.destroyed) {
        try { hs.sess.write(H2_SETTINGS_ACK_BUF); } catch { }
      }
      continue;
    }
    if (ftype === 0x06) {
      if ((flags & 1) !== 0) {
        if (hs.pingPending) {
          hs.pingPending = false;
          const sample = Number(process.hrtime.bigint() - hs.pingT0) / 1000;
          const us = sample > 0 ? (sample | 0) : 1000;
          hs.rttUs = hs.rttUs >= 9999999 ? us : ((hs.rttUs * 3 + us) >> 2);
          insertReadyH2Sorted(hs);
        }
      } else if (flen === 8 && hs.sess && !hs.sess.destroyed) {
        try {
          const ack = Buffer.allocUnsafe(17);
          ack[0] = 0; ack[1] = 0; ack[2] = 8; ack[3] = 6; ack[4] = 1;
          ack.writeUInt32BE(0, 5);
          buf.copy(ack, 9, pStart, pEnd);
          hs.sess.write(ack);
        } catch { }
      }
      continue;
    }
    if (ftype === 0x07) {
      try { hs.sess?.destroy(); } catch { }
      return;
    }
    if (ftype === 0x03) {
      hs.streams.delete(sid);
      continue;
    }
    if (ftype !== 0x01 && ftype !== 0x00) continue;
    const st = hs.streams.get(sid);
    if (!st) continue;

    if ((flags & 0x08) !== 0 && pStart < pEnd) {
      const pad = buf[pStart];
      pStart += 1;
      if (pEnd - pad >= pStart) pEnd -= pad;
    }
    if (ftype === 0x01) {
      if ((flags & 0x20) !== 0 && pStart + 5 <= pEnd) pStart += 5;
      if (st.status === 0 && pStart < pEnd) {
        st.status = decodeH2Status(buf.subarray(pStart, pEnd));
      }
      if ((flags & 0x01) !== 0) finalizeRawH2Stream(hs, sid, st);
    } else if (ftype === 0x00) {
      if (flen > 0) {
        hs.rxWinUsed += flen;
        if (hs.rxWinUsed >= 65536 && hs.sess && !hs.sess.destroyed) {
          try {
            const wu = Buffer.allocUnsafe(13);
            wu[0] = 0; wu[1] = 0; wu[2] = 4; wu[3] = 8; wu[4] = 0;
            wu.writeUInt32BE(0, 5);
            wu.writeUInt32BE(hs.rxWinUsed & 0x7fffffff, 9);
            hs.sess.write(wu);
            hs.rxWinUsed = 0;
          } catch { }
        }
      }
      if (pStart < pEnd) {
        const slice = Buffer.from(buf.subarray(pStart, pEnd));
        if (st.first === null) st.first = slice;
        else if (st.rest === null) st.rest = [st.first, slice];
        else st.rest.push(slice);
      }
      if ((flags & 0x01) !== 0) finalizeRawH2Stream(hs, sid, st);
    }
  }
  hs.rxBuf = off < total ? Buffer.from(buf.subarray(off)) : EMPTY_BUF;
}

function writeRawH2Hot(hs, pktBuf, dataOff) {
  const s = hs.sess;
  if (!hs.ready || !s || s.destroyed || s.writableNeedDrain) return 0;
  const sid = hs.nextSid;
  hs.nextSid += 2;
  try {
    if (sid === 3) {
      s.write(pktBuf);
    } else {
      const copy = Buffer.from(pktBuf);
      copy.writeUInt32BE(sid >>> 0, 5);
      copy.writeUInt32BE(sid >>> 0, dataOff + 5);
      s.write(copy);
    }
    return sid;
  } catch {
    return 0;
  }
}

function sendRawH2(hs, pktBuf, dataOff, acc, code, myEpoch) {
  const sid = writeRawH2Hot(hs, pktBuf, dataOff);
  if (sid === 0) return false;
  hs.streams.set(sid, {
    acc,
    code,
    ep: myEpoch,
    vi: hs.variantIdx,
    status: 0,
    first: null,
    rest: null,
    dl: Date.now() + 5000,
  });
  return true;
}

function connectH2Slot(hs) {
  if (hs.retired || hs.connecting || (hs.sess && !hs.sess.destroyed)) return;
  hs.connecting = true;
  hs.ready = false;
  hs.pingPending = false;
  hs.rttUs = 9999999;
  hs.createdAt = Date.now();
  hs.nextSid = 3;
  hs.rxBuf = EMPTY_BUF;
  hs.rxWinUsed = 0;
  hs.streams.clear();

  const host = chooseTargetIp(hs.id);
  const ticketKey = `${hs.apiHost}:${host}`;
  hs.hostIp = host;
  let closed = false;

  const raw = net.connect({
    host,
    port: 443,
    noDelay: true,
    keepAlive: true,
    keepAliveInitialDelay: 10000,
    highWaterMark: 1048576,
  });
  raw.setNoDelay(true);
  const ticket = takeTicket(h2Tickets, ticketKey);
  const s = tls.connect({
    socket: raw,
    servername: hs.apiHost,
    ALPNProtocols: ['h2'],
    minVersion: 'TLSv1.3',
    maxVersion: 'TLSv1.3',
    ciphers: FAST_CIPHERS,
    ecdhCurve: 'X25519:prime256v1:secp384r1',
    rejectUnauthorized: false,
    highWaterMark: 1048576,
    ...(ticket ? { session: ticket } : {}),
  });

  hs.sess = s;
  hs.connecting = false;
  s.on('session', (st) => saveTicket(h2Tickets, ticketKey, st));

  s.once('secureConnect', () => {
    if (closed || hs.sess !== s || hs.retired) return;
    if (s.alpnProtocol && s.alpnProtocol !== 'h2') {
      try { s.destroy(); } catch { }
      return;
    }
    try { s.setNoDelay(true); } catch { }
    if (host === primaryIp) primaryFailStreak = 0;
    hs.pingPending = true;
    hs.pingT0 = process.hrtime.bigint();
    try {
      s.write(Buffer.concat([H2_PREFACE_BUF, H2_WARMUP_RAW_BUFS[hs.hostIdx], H2_PING_BUF]));
      hs.ready = true;
      insertReadyH2Sorted(hs);
    } catch {
      try { s.destroy(); } catch { }
    }
  });

  s.on('data', (chunk) => {
    if (closed || hs.sess !== s) return;
    onRawH2Data(hs, chunk);
  });

  const drop = () => {
    if (closed) return;
    closed = true;
    if (hs.sess === s) {
      if (!hs.ready && host === primaryIp) primaryFailStreak++;
      hs.ready = false;
      hs.sess = null;
      hs.pingPending = false;
      hs.rxBuf = EMPTY_BUF;
      hs.streams.clear();
      removeFromReadyH2(hs);
    }
    try { s.destroy(); } catch { }
    if (!hs.retired) setTimeout(() => connectH2Slot(hs), 150);
  };

  s.on('error', drop);
  s.on('close', drop);
  s.on('end', drop);
}

function createMfaH2(slot) {
  if (slot.connecting || (slot.sess && !slot.sess.destroyed && !slot.sess.closed)) return;
  slot.connecting = true;
  slot.ready = false;
  slot.pingPending = false;
  slot.createdAt = Date.now();

  const host = chooseTargetIp(slot.id);
  let closed = false;
  const sess = http2.connect(`https://${API_HOST}`, {
    createConnection: () => {
      const raw = net.connect({ host, port: 443, noDelay: true, keepAlive: true, keepAliveInitialDelay: 10000 });
      raw.setNoDelay(true);
      const s = tls.connect({
        socket: raw,
        servername: API_HOST,
        ALPNProtocols: ['h2'],
        minVersion: 'TLSv1.3',
        maxVersion: 'TLSv1.3',
        ciphers: FAST_CIPHERS,
        ecdhCurve: 'X25519:prime256v1:secp384r1',
        rejectUnauthorized: false,
      });
      s.once('secureConnect', () => { try { s.setNoDelay(true); } catch { } });
      return s;
    },
    maxDeflateDynamicTableSize: 65536,
    settings: { enablePush: false, headerTableSize: 65536, initialWindowSize: 6291456, maxHeaderListSize: 262144 },
    peerMaxHeaderListSize: 262144,
  });

  slot.sess = sess;
  slot.connecting = false;

  sess.on('connect', () => {
    if (closed || slot.sess !== sess) return;
    slot.ready = true;
  });
  sess.on('ping', noop);

  const reconnect = () => {
    if (closed) return;
    closed = true;
    if (slot.sess === sess) {
      slot.ready = false;
      slot.sess = null;
      slot.pingPending = false;
    }
    try { sess.destroy(); } catch { }
    setTimeout(() => createMfaH2(slot), 400);
  };

  sess.on('error', reconnect);
  sess.on('close', reconnect);
  sess.on('goaway', reconnect);
}

function probeEdgeIp(ip) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (rttUs) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { s.destroy(); } catch { }
      resolve({ ip, rttUs });
    };

    const raw = net.connect({ host: ip, port: 443, noDelay: true });
    raw.setNoDelay(true);
    const s = tls.connect({
      socket: raw,
      servername: API_HOST,
      ALPNProtocols: ['http/1.1'],
      minVersion: 'TLSv1.3',
      maxVersion: 'TLSv1.3',
      ciphers: FAST_CIPHERS,
      rejectUnauthorized: false,
    });

    const timer = setTimeout(() => finish(99999999), 1200);
    let step = 0;
    let t0 = 0n;
    let best = 99999999;
    let rx = EMPTY_BUF;

    s.once('secureConnect', () => {
      s.setNoDelay(true);
      t0 = process.hrtime.bigint();
      s.write(HEAD_GW_BUF);
    });

    s.on('data', (d) => {
      rx = rx.length === 0 ? d : Buffer.concat([rx, d]);
      const end = rx.indexOf(CRLF2_BUF);
      if (end === -1) return;
      const dt = Number((process.hrtime.bigint() - t0) / 1000n) | 0;
      if (dt < best) best = dt;
      rx = EMPTY_BUF;
      step++;
      if (step < 2) {
        t0 = process.hrtime.bigint();
        s.write(HEAD_GW_BUF);
      } else {
        finish(best);
      }
    });

    s.once('error', () => finish(99999999));
    s.once('close', () => finish(best));
  });
}

async function discoverAndBenchmarkIps(rotateIfFaster = false) {
  if (ipBenchBusy) return;
  ipBenchBusy = true;
  try {
    const ipSet = new Set();
    const dnsLookups = [];
    for (let i = 0; i < API_TARGETS.length; i++) {
      const h = API_TARGETS[i].host;
      dnsLookups.push(
        dns.promises.resolve4(h),
        dns.promises.lookup(h, { family: 4, all: true })
      );
    }
    const dnsResults = await Promise.allSettled(dnsLookups);
    for (let i = 0; i < dnsResults.length; i++) {
      const r = dnsResults[i];
      if (r.status !== 'fulfilled') continue;
      for (const item of r.value) {
        ipSet.add(typeof item === 'string' ? item : item.address);
      }
    }

    const list = [...ipSet];
    if (list.length === 0) return;

    const scored = await Promise.all(list.map(probeEdgeIp));
    scored.sort((a, b) => a.rttUs - b.rttUs);
    resolvedIps = scored.map(x => x.ip);
    const bestRtt = scored[0].rttUs;
    if (bestRtt < 99999999) {
      const fast = scored.filter(x => x.rttUs <= bestRtt + 2000).map(x => x.ip);
      topIps = fast.length > 0 ? fast : [resolvedIps[0]];
    } else {
      topIps = resolvedIps.slice();
    }
    const nextPrimary = resolvedIps[0];
    if (!primaryIp) {
      primaryIp = nextPrimary;
      primaryFailStreak = 0;
    } else if (bestRtt < 99999999) {
      if (nextPrimary === primaryIp) {
        primaryFailStreak = 0;
      } else if (rotateIfFaster) {
        const curEntry = scored.find(x => x.ip === primaryIp);
        if (!curEntry || curEntry.rttUs >= 99999999 || bestRtt + 400 < curEntry.rttUs) {
          primaryIp = nextPrimary;
          primaryFailStreak = 0;
        }
      }
    }
  } finally {
    ipBenchBusy = false;
  }
}

let probeTlsIdx = 0;
let tickCount = 0;
setInterval(() => {
  const now = Date.now();
  tickCount++;

  for (let i = 0; i < tlsSlots.length; i++) {
    const sl = tlsSlots[i];
    if (sl.inFlight && sl.deadline > 0 && now > sl.deadline) {
      if (sl.sock && !sl.sock.destroyed) { try { sl.sock.destroy(); } catch { } }
      failSlotRequest(sl);
    } else if (!sl.sock || sl.sock.destroyed) {
      connectTlsSlot(sl);
    } else if (!sl.ready && now - sl.createdAt > 2000) {
      try { sl.sock.destroy(); } catch { }
    }
  }

  if (tlsSlots.length > 0) {
    probeTlsIdx %= tlsSlots.length;
    const target = tlsSlots[probeTlsIdx];
    probeTlsIdx = (probeTlsIdx + 1) % tlsSlots.length;
    if (target.ready && !target.inFlight) {
      if (topIps.length > 0 && target.hostIp && !topIps.includes(target.hostIp) && primaryFailStreak === 0) {
        try { target.sock.destroy(); } catch { }
      } else {
        sendHeadProbe(target);
      }
    }
  }

  if (h2Slots.length > 0) {
    for (let i = 0; i < h2Slots.length; i++) {
      const hs = h2Slots[i];
      if (!hs.sess || hs.sess.destroyed) {
        connectH2Slot(hs);
      } else if ((!hs.ready && now - hs.createdAt > 2000) || hs.nextSid > 1000000) {
        try { hs.sess.destroy(); } catch { }
      } else if (hs.streams.size > 0) {
        for (const [sid, st] of hs.streams) {
          if (now > st.dl) hs.streams.delete(sid);
        }
      }
    }
    if (tickCount % 6 === 0) {
      for (let i = 0; i < h2Slots.length; i++) {
        const hTarget = h2Slots[i];
        if (!hTarget.ready) continue;
        if (topIps.length > 0 && hTarget.hostIp && !topIps.includes(hTarget.hostIp) && primaryFailStreak === 0) {
          try { hTarget.sess.destroy(); } catch { }
        } else {
          pingH2Slot(hTarget);
        }
      }
    }
  }

  if (primaryFailStreak >= 3) {
    discoverAndBenchmarkIps(true);
  }

  if (tickCount % 10 === 0) {
    let mfaChanged = false;
    for (let i = 0; i < accounts.length; i++) {
      const acc = accounts[i];
      if (acc.mfaToken && acc.mfaTokenTs && (now - acc.mfaTokenTs) >= MFA_MAX_TTL_MS) {
        acc.mfaToken = '';
        acc.mfaTokenTs = 0;
        acc.rebuildPackets();
        mfaChanged = true;
      }
    }
    if (mfaChanged) reorderFireAccounts();

    for (let i = 0; i < MFA_CONNS; i++) {
      const sl = mfaH2Slots[i];
      const s = sl.sess;
      if (!s || s.destroyed || s.closed) { createMfaH2(sl); continue; }
      if (!sl.ready && now - sl.createdAt > 5000) {
        try { s.destroy(); } catch { }
      } else if (sl.ready) {
        if (sl.pingPending) {
          try { s.destroy(); } catch { }
        } else {
          sl.pingPending = true;
          try {
            s.ping((err) => {
              if (sl.sess !== s) return;
              sl.pingPending = false;
              if (err) { try { s.destroy(); } catch { } }
            });
          } catch {
            if (sl.sess === s) sl.pingPending = false;
            try { s.destroy(); } catch { }
          }
        }
      }
    }
  }
}, 500);

setInterval(() => { discoverAndBenchmarkIps(true); }, 300000);

function pickMfaSlot() {
  for (let i = 0; i < MFA_CONNS; i++) {
    const sl = mfaH2Slots[(mfaRr + i) % MFA_CONNS];
    if (sl.ready && sl.sess && !sl.sess.destroyed && !sl.sess.closed) {
      mfaRr = (mfaRr + i + 1) % MFA_CONNS;
      return sl;
    }
  }
  return null;
}

function updateAccCookies(acc, setCookies) {
  if (!acc.cookies || !setCookies) return;
  const list = Array.isArray(setCookies) ? setCookies : [setCookies];
  let changed = false;
  for (let i = 0; i < list.length; i++) {
    const raw = String(list[i] || '');
    const semi = raw.indexOf(';');
    const pair = semi === -1 ? raw : raw.slice(0, semi);
    const eq = pair.indexOf('=');
    if (eq <= 0) continue;
    const k = pair.slice(0, eq).trim();
    const v = pair.slice(eq + 1).trim();
    if (!k) continue;
    if (acc.cookies.get(k) !== v) {
      acc.cookies.set(k, v);
      changed = true;
    }
  }
  if (changed) {
    const cs = buildCookieStrings(acc.cookies);
    acc.cookieStr = cs.full;
    acc.sharedCookieStr = cs.shared;
    if (acc.token) tokenCookiesCache.set(acc.token, new Map(acc.cookies));
    if (typeof acc.rebuildPackets === 'function') acc.rebuildPackets();
  }
}

async function mfaReq(acc, method, path, bodyStr = null) {
  let sl = pickMfaSlot();
  if (!sl) {
    for (let w = 0; w < 80 && !sl; w++) {
      await new Promise(r => setTimeout(r, 25));
      sl = pickMfaSlot();
    }
  }
  if (!sl) throw new Error('no_mfa_slot');

  return new Promise((resolve, reject) => {
    const hasBody = bodyStr !== null && bodyStr !== undefined;
    const bodyBuf = hasBody ? Buffer.from(bodyStr, 'utf8') : null;
    const headers = {
      ':method': method,
      ':authority': API_HOST,
      ':scheme': 'https',
      ':path': path,
      'sec-ch-ua-platform': '"Windows"',
      ...(acc.token ? { 'authorization': acc.token } : {}),
      ...(acc.fingerprint ? { 'x-fingerprint': acc.fingerprint } : {}),
      'x-debug-options': 'bugReporterEnabled',
      'sec-ch-ua': SEC_CH_UA,
      'x-discord-timezone': 'Europe/Istanbul',
      'sec-ch-ua-mobile': '?0',
      'x-super-properties': MFA_SP,
      'x-discord-locale': 'tr',
      'user-agent': MFA_UA,
      ...(hasBody ? { 'content-type': 'application/json' } : {}),
      'accept': '*/*',
      'origin': `https://${API_HOST}`,
      'sec-fetch-site': 'same-origin',
      'sec-fetch-mode': 'cors',
      'sec-fetch-dest': 'empty',
      'referer': acc.loginReferer ? `https://${API_HOST}/login` : `https://${API_HOST}/channels/${acc.sunucuid || '@me'}`,
      'accept-encoding': 'gzip, deflate, br',
      'accept-language': 'tr-TR,tr;q=0.9,en-US;q=0.8,en;q=0.7',
      ...(acc.cookieStr ? { 'cookie': acc.cookieStr } : {}),
      ...(hasBody ? { 'content-length': LEN_STR[bodyBuf.length] || String(bodyBuf.length) } : {}),
    };

    let stream;
    try {
      stream = sl.sess.request(headers, { endStream: !hasBody });
    } catch (e) {
      return reject(e);
    }

    let status = 0;
    let respEnc = '';
    const chunks = [];
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try { stream.close(http2.constants.NGHTTP2_CANCEL); } catch { }
      reject(new Error('timeout'));
    }, 6500);

    stream.on('response', (h) => {
      status = Number(h[':status']) || 0;
      if (h['content-encoding']) respEnc = String(h['content-encoding']);
      if (h['set-cookie']) updateAccCookies(acc, h['set-cookie']);
    });
    stream.on('data', c => chunks.push(c));
    stream.on('end', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const raw = Buffer.concat(chunks);
      const body = respEnc ? decompressBody(raw, respEnc) : raw;
      resolve({ status, body: body.toString('utf8') });
    });
    stream.on('error', (e) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(e);
    });
    if (hasBody) stream.end(bodyBuf);
  });
}

async function mfaReqRetry(acc, method, path, bodyStr = null) {
  for (let i = 0; i < 6; i++) {
    for (let w = 0; w < 60 && !pickMfaSlot(); w++) {
      await new Promise(r => setTimeout(r, 40));
    }
    try {
      const res = await mfaReq(acc, method, path, bodyStr);
      if (res.status === 429) {
        let waitMs = 2000;
        try {
          const j = JSON.parse(res.body);
          if (j.retry_after) waitMs = Math.ceil(Number(j.retry_after) * 1000) + 300;
        } catch { }
        await new Promise(r => setTimeout(r, Math.min(waitMs, 12000)));
        continue;
      }
      return res;
    } catch {
      await new Promise(r => setTimeout(r, 300));
    }
  }
  return { status: 0, body: '' };
}

async function loginOnVds(acc) {
  const loginAcc = {
    token: '',
    sunucuid: acc.sunucuid,
    cookies: acc.cookies,
    cookieStr: acc.cookieStr,
    fingerprint: '',
    loginReferer: true,
  };
  try {
    const expRes = await mfaReqRetry(loginAcc, 'GET', '/api/v9/experiments', null);
    if (expRes.status === 200 && expRes.body) {
      const expData = JSON.parse(expRes.body);
      if (expData.fingerprint) loginAcc.fingerprint = String(expData.fingerprint);
    }
  } catch { }
  const res = await mfaReqRetry(
    loginAcc,
    'POST',
    '/api/v9/auth/login',
    JSON.stringify({
      login: acc.email,
      password: acc.sifre,
      undelete: false,
      login_source: null,
      gift_code_sku_id: null,
    })
  );
  acc.cookieStr = loginAcc.cookieStr;
  let data = {};
  try { data = JSON.parse(res.body); } catch { }
  if (res.status === 200 && data.token) {
    return { ok: true, token: data.token };
  }
  if (data.mfa || data.ticket) {
    return { ok: false, reason: '2FA/MAIL ONAYI GEREKLI' };
  }
  if (Array.isArray(data.captcha_key) && data.captcha_key.length > 0) {
    return { ok: false, reason: `CAPTCHA GEREKLI (${data.captcha_key[0]})` };
  }
  let errMsg = data.message || '';
  if (data.errors) {
    try {
      const flat = JSON.stringify(data.errors);
      if (flat.includes('INVALID_LOGIN')) errMsg = 'EMAIL/SIFRE YANLIS';
      else if (flat.includes('ACCOUNT_LOGIN_VERIFICATION_EMAIL')) errMsg = 'YENI KONUM MAIL ONAYI';
      else if (!errMsg) errMsg = flat.slice(0, 80);
    } catch { }
  }
  return { ok: false, reason: errMsg || `HTTP ${res.status}` };
}

function encodeWsClientFrame(opcode, payloadBuf) {
  const len = payloadBuf.length;
  const mask = crypto.randomBytes(4);
  const hdrLen = len < 126 ? 2 : (len < 65536 ? 4 : 10);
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
  mask.copy(out, hdrLen);
  const off = hdrLen + 4;
  for (let i = 0; i < len; i++) out[off + i] = payloadBuf[i] ^ mask[i & 3];
  return out;
}

function warmupGatewaySession(token) {
  return new Promise((resolve) => {
    let settled = false;
    let handshaked = false;
    let identified = false;
    let rx = EMPTY_BUF;

    const finish = (ok, info = '') => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        if (handshaked && !sock.destroyed && sock.writable) {
          const cb = Buffer.allocUnsafe(2);
          cb.writeUInt16BE(1000, 0);
          sock.end(encodeWsClientFrame(0x8, cb));
        } else {
          sock.destroy();
        }
      } catch { }
      resolve({ ok, info });
    };

    const timer = setTimeout(() => finish(false, 'timeout'), 7000);
    const gwHost = 'gateway.discord.gg';
    const raw = net.connect({ host: gwHost, port: 443, noDelay: true });
    raw.setNoDelay(true);
    const sock = tls.connect({
      socket: raw,
      servername: gwHost,
      ALPNProtocols: ['http/1.1'],
      minVersion: 'TLSv1.3',
      maxVersion: 'TLSv1.3',
      ciphers: FAST_CIPHERS,
      rejectUnauthorized: false,
    });

    sock.once('secureConnect', () => {
      if (settled) return;
      const wsKey = crypto.randomBytes(16).toString('base64');
      sock.write(
        `GET /?v=10&encoding=json HTTP/1.1\r\n` +
        `Host: ${gwHost}\r\n` +
        `Origin: https://${API_HOST}\r\n` +
        `User-Agent: ${MFA_UA}\r\n` +
        `Upgrade: websocket\r\n` +
        `Connection: Upgrade\r\n` +
        `Sec-WebSocket-Key: ${wsKey}\r\n` +
        `Sec-WebSocket-Version: 13\r\n\r\n`,
        'latin1'
      );
    });

    const handleWsText = (txt) => {
      if (!identified && txt.includes('"op":10')) {
        identified = true;
        const identify = JSON.stringify({
          op: 2,
          d: {
            token,
            capabilities: 32509,
            properties: {
              os: 'Windows',
              browser: 'Chrome',
              device: '',
              device_model_name: '',
              system_locale: 'tr-TR',
              browser_user_agent: MFA_UA,
              browser_version: '159.0.0.0',
              os_version: '10',
              referrer: '',
              referring_domain: '',
              referrer_current: '',
              referring_domain_current: '',
              release_channel: 'canary',
              client_build_number: CLIENT_BUILD_NUMBER,
              client_event_source: null,
              client_launch_id: CLIENT_LAUNCH_ID,
              launch_signature: LAUNCH_SIGNATURE,
              client_heartbeat_session_id: HEARTBEAT_SESSION_ID,
              client_app_state: 'focused',
            },
            presence: { status: 'online', since: 0, activities: [], afk: false },
            compress: false,
          },
        });
        try { sock.write(encodeWsClientFrame(0x1, Buffer.from(identify, 'utf8'))); } catch { finish(false, 'write'); }
        return;
      }
      if (txt.includes('"t":"READY"')) {
        setTimeout(() => finish(true, 'OK'), 350);
      }
    };

    let fChunks = [];
    sock.on('data', (chunk) => {
      if (settled) return;
      rx = rx.length === 0 ? chunk : Buffer.concat([rx, chunk]);
      if (!handshaked) {
        const hdrEnd = rx.indexOf(CRLF2_BUF);
        if (hdrEnd === -1) return;
        const hdr = rx.toString('latin1', 0, hdrEnd);
        if (!hdr.startsWith('HTTP/1.1 101')) return finish(false, 'ws101');
        handshaked = true;
        rx = rx.subarray(hdrEnd + 4);
      }
      while (rx.length >= 2 && !settled) {
        const b0 = rx[0];
        const b1 = rx[1];
        const fin = (b0 & 0x80) !== 0;
        const op = b0 & 0x0f;
        const masked = (b1 & 0x80) !== 0;
        let len = b1 & 0x7f;
        let off = 2;
        if (len === 126) {
          if (rx.length < 4) break;
          len = rx.readUInt16BE(2);
          off = 4;
        } else if (len === 127) {
          if (rx.length < 10) break;
          len = Number(rx.readBigUInt64BE(2));
          off = 10;
        }
        const total = off + (masked ? 4 : 0) + len;
        if (rx.length < total) break;
        let payload = rx.subarray(off + (masked ? 4 : 0), total);
        if (masked) {
          const mk = rx.subarray(off, off + 4);
          const dec = Buffer.allocUnsafe(len);
          for (let i = 0; i < len; i++) dec[i] = payload[i] ^ mk[i & 3];
          payload = dec;
        }
        rx = rx.subarray(total);
        if (op === 0x8) {
          const code = payload.length >= 2 ? payload.readUInt16BE(0) : 0;
          return finish(false, `close:${code}`);
        }
        if (op === 0x9) {
          try { sock.write(encodeWsClientFrame(0xA, payload)); } catch { }
          continue;
        }
        if (op === 0x1 || op === 0x0) {
          if (op === 0x1) fChunks = [payload];
          else fChunks.push(payload);
          if (fin) {
            const full = fChunks.length === 1 ? fChunks[0] : Buffer.concat(fChunks);
            fChunks = [];
            handleWsText(full.toString('utf8'));
          }
        }
      }
    });

    sock.once('error', () => finish(false, 'err'));
    sock.once('close', () => finish(false, 'closed'));
  });
}

async function checkAccountOnVds(chk) {
  const uid = Number(chk.id ?? chk.idx) || 1;
  const idx = Number(chk.idx) || uid;

  const sendResult = (ok, cat, msg, extra = null) => {
    if (masterSock && !masterSock.destroyed && masterSock.writable) {
      try {
        masterSock.write(`V|${JSON.stringify({ uid, idx, ok, cat, msg, ...(extra || {}) })}\n`);
      } catch { }
    }
  };

  const waitDelay = Number(chk.delay) || 0;
  if (waitDelay > 0) await new Promise(r => setTimeout(r, Math.min(waitDelay, 30000)));

  const acc = {
    token: String(chk.token || '').trim(),
    sifre: String(chk.sifre || ''),
    email: String(chk.email || '').trim(),
    sunucuid: String(chk.sunucuid || '').trim(),
    cookies: new Map(),
    cookieStr: '',
    fingerprint: '',
  };

  const saveCookies = () => {
    if (acc.token && acc.cookies.size > 0) {
      tokenCookiesCache.set(acc.token, new Map(acc.cookies));
    }
  };

  let renewedToken = '';
  const tryAutoLogin = async (failLabel) => {
    if (!acc.email || !acc.sifre) return false;
    const lRes = await loginOnVds(acc);
    if (lRes.ok && lRes.token) {
      acc.token = lRes.token;
      renewedToken = lRes.token;
      return true;
    }
    sendResult(false, 'patlak', `${failLabel} | LOGIN HATA (${lRes.reason})`);
    return null;
  };

  if (!acc.token || !acc.token.includes('.') || chk.forceLogin) {
    if (!acc.email || !acc.sifre) {
      return sendResult(false, 'patlak', !acc.token ? 'BOS TOKEN' : 'PATLAK (SADECE ID / EMAIL YOK)');
    }
    const logged = await tryAutoLogin('PATLAK');
    if (logged !== true) return;
  }

  try {
    const expAcc = { token: '', sunucuid: acc.sunucuid, cookies: acc.cookies, cookieStr: acc.cookieStr };
    const expRes = await mfaReqRetry(expAcc, 'GET', '/api/v9/experiments', null);
    acc.cookieStr = expAcc.cookieStr;
    if (expRes.status === 200 && expRes.body) {
      const ej = JSON.parse(expRes.body);
      if (ej.fingerprint) acc.fingerprint = String(ej.fingerprint);
    }
  } catch { }

  let meRes = await mfaReqRetry(acc, 'GET', '/api/v9/users/@me', null);
  if (meRes.status === 401 && !renewedToken && acc.email && acc.sifre) {
    const logged = await tryAutoLogin('PATLAK (401)');
    if (logged !== true) return;
    meRes = await mfaReqRetry(acc, 'GET', '/api/v9/users/@me', null);
  }
  if (meRes.status === 401) return sendResult(false, 'patlak', 'PATLAK (401 Unauthorized)');
  if (meRes.status === 403) return sendResult(false, 'kilitli', 'KILITLI (403 Hesap Kilitli)');
  if (meRes.status !== 200) return sendResult(false, 'hata', `BAGLANTI/HTTP HATASI (${meRes.status})`);

  let meData = {};
  try { meData = JSON.parse(meRes.body); } catch { }
  const tag = meData.username ? `${meData.username} (${meData.id})` : String(meData.id || 'ok');

  const gwRes = await warmupGatewaySession(acc.token);
  const gwStr = gwRes.ok ? 'gw:OK' : `gw:${gwRes.info || 'err'}`;
  await new Promise(r => setTimeout(r, 250));

  const gRes = await mfaReqRetry(acc, 'GET', `/api/v9/guilds/${acc.sunucuid}`, null);
  if (gRes.status === 401) return sendResult(false, 'patlak', 'PATLAK (401 Unauthorized)');
  let gData = {};
  try { gData = JSON.parse(gRes.body); } catch { }
  if (gRes.status === 403 && gData.code === 40002) {
    saveCookies();
    return sendResult(false, 'kilitli', `DOGRULAMA KILIDI (40002) - ${tag}`, renewedToken ? { newToken: renewedToken } : null);
  }
  if (gRes.status === 404 || gData.code === 10004) {
    saveCookies();
    return sendResult(false, 'yetki', `SUNUCUDA DEGIL (10004) | sunucu:${acc.sunucuid} - ${tag}`, renewedToken ? { newToken: renewedToken } : null);
  }
  const tier = gData.premium_tier ?? 0;
  const boosts = gData.premium_subscription_count ?? 0;
  const hasVanityFeat = tier >= 3 || (Array.isArray(gData.features) && gData.features.includes('VANITY_URL'));
  const tierStr = gRes.status === 200 ? `tier:${tier} boost:${boosts}` : `guild:${gRes.status}`;
  let curVanity = gData.vanity_url_code ? String(gData.vanity_url_code) : '';

  const extra = renewedToken ? { newToken: renewedToken } : null;
  const prefixTag = renewedToken ? `${tag} [TOKEN YENILENDI]` : tag;

  if (gRes.status === 403 && gData.code === 50001) {
    saveCookies();
    return sendResult(false, 'yetki', `SUNUCU ERISIM YOK (50001) | sunucu:${acc.sunucuid} - ${prefixTag}`, extra);
  }

  let permLabel = 'YETKI?';
  if (gRes.status === 200 && meData.id) {
    if (gData.owner_id && String(gData.owner_id) === String(meData.id)) {
      permLabel = 'SAHIP';
    } else {
      try {
        const memRes = await mfaReqRetry(acc, 'GET', `/api/v9/guilds/${acc.sunucuid}/members/${meData.id}`, null);
        if (memRes.status === 200 && memRes.body) {
          const memData = JSON.parse(memRes.body);
          const roleIds = new Set(Array.isArray(memData.roles) ? memData.roles.map(String) : []);
          roleIds.add(String(acc.sunucuid));
          let perms = 0n;
          if (Array.isArray(gData.roles)) {
            for (const r of gData.roles) {
              if (r && roleIds.has(String(r.id)) && r.permissions !== undefined) {
                try { perms |= BigInt(r.permissions); } catch { }
              }
            }
          }
          if ((perms & 8n) !== 0n) permLabel = 'ADMIN';
          else if ((perms & 32n) !== 0n) permLabel = 'MANAGE';
          else {
            saveCookies();
            return sendResult(false, 'yetki', `YETKI EKSIK (Sunucuyu Yonet/Admin yok) | ${tierStr} | sunucu:${acc.sunucuid} - ${prefixTag}`, extra);
          }
        }
      } catch { }
    }
  }

  if (gRes.status === 200) {
    const vRes = await mfaReqRetry(acc, 'GET', `/api/v9/guilds/${acc.sunucuid}/vanity-url`, null);
    let vData = {};
    try { vData = JSON.parse(vRes.body); } catch { }
    if (vRes.status === 401) {
      saveCookies();
      return sendResult(false, 'patlak', 'PATLAK (401 Unauthorized)');
    }
    if (vData.code === 40002) {
      saveCookies();
      return sendResult(false, 'kilitli', `DOGRULAMA KILIDI (40002) - ${prefixTag}`, extra);
    }
    if (vData.code === 10004) {
      saveCookies();
      return sendResult(false, 'yetki', `SUNUCUDA DEGIL (10004) | sunucu:${acc.sunucuid} - ${prefixTag}`, extra);
    }
    if (vData.code === 50013) {
      saveCookies();
      return sendResult(false, 'yetki', `YETKI EKSIK (50013 Sunucuyu Yonet yok) | ${tierStr} | sunucu:${acc.sunucuid} - ${prefixTag}`, extra);
    }
    if (vData.code === 50001) {
      saveCookies();
      return sendResult(false, 'yetki', `ERISIM/TIER EKSIK (50001 ${tierStr}) | sunucu:${acc.sunucuid} - ${prefixTag}`, extra);
    }
    if (vRes.status === 200 && vData.code && typeof vData.code === 'string') {
      curVanity = vData.code;
    }
  }

  if (gRes.status === 200 && !hasVanityFeat) {
    saveCookies();
    return sendResult(false, 'yetki', `TIER DUSUK (${tierStr}) | yetki:${permLabel} | ${gwStr} - ${prefixTag}`, extra);
  }

  const vanityTag = curVanity ? ` | url:${curVanity}` : '';
  const pRes = await mfaReqRetry(acc, 'PATCH', `/api/v9/guilds/${acc.sunucuid}/vanity-url`, '{"code":"discord"}');
  let pData = {};
  try { pData = JSON.parse(pRes.body); } catch { }

  if (pData.code === 60003 && pData.mfa?.ticket) {
    if (!acc.sifre) {
      saveCookies();
      return sendResult(false, 'mfa', `MFA SIFRE BOS | ${prefixTag} (${tierStr} | yetki:${permLabel})`, extra);
    }
    const fRes = await mfaReqRetry(
      acc,
      'POST',
      '/api/v9/mfa/finish',
      JSON.stringify({ ticket: pData.mfa.ticket, mfa_type: 'password', data: acc.sifre })
    );
    let fData = {};
    try { fData = JSON.parse(fRes.body); } catch { }
    saveCookies();
    if (fData.token) {
      return sendResult(true, 'ok', `${prefixTag} | ${gwStr} | sunucu:OK (${tierStr}) | yetki:${permLabel}${vanityTag} | mfa:OK`, extra);
    }
    return sendResult(false, 'mfa', `MFA/SIFRE HATASI (${fData.message || fData.code || fRes.status}) - ${prefixTag}`, extra);
  }

  saveCookies();
  if (pRes.status === 401) return sendResult(false, 'patlak', 'PATLAK (401 Unauthorized)');

  if (pData.code === 40002) return sendResult(false, 'kilitli', `DOGRULAMA KILIDI (40002) - ${prefixTag}`, extra);
  if (pData.code === 10004) return sendResult(false, 'yetki', `SUNUCUDA DEGIL (10004) | sunucu:${acc.sunucuid} - ${prefixTag}`, extra);
  if (pData.code === 50013) return sendResult(false, 'yetki', `YETKI EKSIK (50013 Sunucuyu Yonet yok) | ${tierStr} | sunucu:${acc.sunucuid} - ${prefixTag}`, extra);
  if (pData.code === 50001) return sendResult(false, 'yetki', `ERISIM/TIER EKSIK (50001 ${tierStr}) | sunucu:${acc.sunucuid} - ${prefixTag}`, extra);
  if (pData.code === 10008) return sendResult(false, 'yetki', `ANTI-ABUSE KILIT (403/10008) | ${tierStr} | yetki:${permLabel} - ${prefixTag}`, extra);
  if (pRes.status === 200 || pRes.status === 204 || pData.code === 50020 || pData.code === 50035) {
    return sendResult(true, 'ok', `${prefixTag} | ${gwStr} | sunucu:OK (${tierStr}) | yetki:${permLabel}${vanityTag} | mfa:gerekmedi`, extra);
  }
  if (pRes.status === 429) return sendResult(false, 'hata', `RATE LIMIT (429) - ${prefixTag}`, extra);

  return sendResult(false, 'hata', `BEKLENMEYEN YANIT (HTTP ${pRes.status} kod:${pData.code || 0}) - ${prefixTag}`, extra);
}

async function mfaReqOnceWithRetry(acc, method, path, bodyStr) {
  try {
    return await mfaReq(acc, method, path, bodyStr);
  } catch {
    await new Promise(r => setTimeout(r, 150));
    return mfaReq(acc, method, path, bodyStr);
  }
}

async function solveTicket(acc, ticket, myEpoch) {
  if (!acc.sifre || myEpoch !== acc.epoch || accountsById.get(acc.id) !== acc) return 'abort';
  const res = await mfaReqOnceWithRetry(
    acc,
    'POST',
    '/api/v9/mfa/finish',
    `{"ticket":"${ticket}","mfa_type":"password","data":${acc.sifreJson}}`
  );
  if (myEpoch !== acc.epoch || accountsById.get(acc.id) !== acc) return 'abort';
  if (res.status === 429) {
    let waitMs = 15000;
    try {
      const j = JSON.parse(res.body);
      if (j.retry_after) waitMs = Math.ceil(Number(j.retry_after) * 1000) + 500;
    } catch { }
    return { rateWait: waitMs };
  }
  let j;
  try { j = JSON.parse(res.body); } catch { return 'fail'; }
  if (j.token) {
    acc.mfaToken = j.token;
    acc.mfaTokenTs = Date.now();
    acc.rebuildPackets();
    reorderFireAccounts();
    log(`#${acc.idx} mfa gecildi`);
    return 'ok';
  }
  log(`#${acc.idx} mfa hata (${res.status}): ${res.body.slice(0, 90)}`);
  return 'fail';
}

const MFA_TICKET_SOURCES = [
  { method: 'POST', path: '/api/v9/users/@me/mfa/codes-verification', body: '{"password":"x","nonce":"x"}' },
  { method: 'PATCH', path: null, body: '{"code":"discord"}' },
  { method: 'POST', path: '/api/v9/users/@me/mfa/totp/disable', body: '{"code":"000000"}' },
  { method: 'PATCH', path: '/api/v9/users/@me', body: '{"discriminator":null}' },
];

async function refreshMfa(acc, myEpoch = acc.epoch) {
  if (acc.mfaBusy || !acc.sifre) return 'busy';
  acc.mfaBusy = true;
  let result = 'fail';
  try {
    const startIdx = acc.mfaSrcIdx || 0;
    let lastRateWait = 0;
    for (let step = 0; step < MFA_TICKET_SOURCES.length; step++) {
      const si = (startIdx + step) % MFA_TICKET_SOURCES.length;
      const src = MFA_TICKET_SOURCES[si];
      const reqPath = src.path || `/api/v9/guilds/${acc.sunucuid}/vanity-url`;
      const res = await mfaReqOnceWithRetry(acc, src.method, reqPath, src.body);
      if (myEpoch !== acc.epoch || accountsById.get(acc.id) !== acc) return 'abort';

      if (res.status === 429) {
        const isCf1015 = res.body.includes('1015') || res.body.includes('<html') || res.body.includes('cf-wrapper');
        if (isCf1015) {
          acc.mfaSrcIdx = (si + 1) % MFA_TICKET_SOURCES.length;
          continue;
        }
        let waitMs = 15000;
        try {
          const j = JSON.parse(res.body);
          if (j.retry_after) waitMs = Math.ceil(Number(j.retry_after) * 1000) + 500;
        } catch { }
        lastRateWait = Math.max(lastRateWait, waitMs);
        acc.mfaSrcIdx = (si + 1) % MFA_TICKET_SOURCES.length;
        continue;
      }

      let data;
      try { data = JSON.parse(res.body); } catch { continue; }
      if (data.code === 60003 && data.mfa?.ticket) {
        acc.mfaSrcIdx = si;
        result = await solveTicket(acc, data.mfa.ticket, myEpoch);
        return result;
      }
      if (res.status === 401) {
        log(`#${acc.idx} token gecersiz (401)`);
        return 'unauthorized';
      }
      if (src.path === null && (data.code === 50020 || data.code === 50035)) return 'no_mfa';
      if (step === MFA_TICKET_SOURCES.length - 1) {
        log(`#${acc.idx} mfa uyari (${res.status}): ${res.body.slice(0, 90)}`);
      }
    }
    if (lastRateWait > 0) {
      log(`#${acc.idx} mfa 429 (${Math.ceil(lastRateWait / 1000)}s sonra tekrar)`);
      return { rateWait: lastRateWait };
    }
    return 'fail';
  } catch {
    return 'fail';
  } finally {
    acc.mfaBusy = false;
    const retryCode = acc.pendingRetryCode;
    const retryTs = acc.pendingRetryTs;
    const retryEpoch = acc.pendingRetryEpoch;
    acc.pendingRetryCode = '';
    acc.pendingRetryTs = 0;
    if (result === 'ok' && retryCode && (Date.now() - retryTs) < 3000 && retryEpoch === acc.epoch && accountsById.get(acc.id) === acc) {
      fireSingleAccount(acc, retryCode);
    }
  }
}

function scheduleMfa(acc, myEpoch, delayMs) {
  if (myEpoch !== acc.epoch || accountsById.get(acc.id) !== acc) return;
  if (acc.mfaTimer) clearTimeout(acc.mfaTimer);
  acc.mfaTimer = setTimeout(async () => {
    acc.mfaTimer = null;
    if (myEpoch !== acc.epoch || accountsById.get(acc.id) !== acc) return;

    const res = await refreshMfa(acc, myEpoch);
    if (myEpoch !== acc.epoch || accountsById.get(acc.id) !== acc || res === 'abort') return;

    if (res === 'ok') {
      scheduleMfa(acc, myEpoch, MFA_REFRESH_MS + Math.floor(Math.random() * 5000));
      return;
    }

    if (res === 'unauthorized') {
      acc.mfaToken = '';
      acc.mfaTokenTs = 0;
      acc.rebuildPackets();
      reorderFireAccounts();
      return;
    }

    if (res && typeof res === 'object' && res.rateWait) {
      scheduleMfa(acc, myEpoch, Math.max(5000, res.rateWait));
      return;
    }

    if (acc.hasValidMfa()) {
      const rem = MFA_MAX_TTL_MS - (Date.now() - acc.mfaTokenTs);
      scheduleMfa(acc, myEpoch, Math.max(8000, Math.min(25000, rem - 5000)));
    } else {
      acc.mfaToken = '';
      acc.mfaTokenTs = 0;
      acc.rebuildPackets();
      reorderFireAccounts();
      scheduleMfa(acc, myEpoch, res === 'no_mfa' ? 120000 : 20000);
    }
  }, delayMs);
}

async function autoMfaAndRetry(acc, ticket, code, myEpoch) {
  if (!acc.sifre || accountsById.get(acc.id) !== acc) return;
  const now = Date.now();
  const canRetry = Boolean(code && (acc.lastRetryCode !== code || (now - acc.lastRetryTs) > 4000));
  if (acc.mfaBusy) {
    if (canRetry) {
      acc.pendingRetryCode = code;
      acc.pendingRetryEpoch = myEpoch;
      acc.pendingRetryTs = now;
    }
    return;
  }

  acc.mfaBusy = true;
  let ok = false;
  try {
    ok = (await solveTicket(acc, ticket, myEpoch)) === 'ok';
  } catch { }
  finally { acc.mfaBusy = false; }

  if (ok && myEpoch === acc.epoch && accountsById.get(acc.id) === acc) {
    scheduleMfa(acc, myEpoch, MFA_REFRESH_MS + Math.floor(Math.random() * 5000));
    if (canRetry) {
      acc.lastRetryCode = code;
      acc.lastRetryTs = Date.now();
      fireSingleAccount(acc, code);
    }
  }
}

function extractTicketFromBuf(buf) {
  const ti = buf.indexOf(B_TICKET);
  if (ti === -1) return '';
  let i = ti + 8;
  while (i < buf.length && buf[i] !== 58) i++;
  i++;
  while (i < buf.length && buf[i] !== 34) i++;
  const start = i + 1;
  if (start >= buf.length) return '';
  const end = buf.indexOf(34, start);
  return end > start ? buf.toString('latin1', start, end) : '';
}

function handleSnipeResponse(acc, proto, code, myEpoch, status, bodyBuf, variantIdx = -1, hdrRetry = '') {
  if (!bodyBuf || myEpoch !== acc.epoch || accountsById.get(acc.id) !== acc) return;
  if (status === 200 || status === 204) {
    const wonGuild = acc.sunucuid;
    if (masterSock && !masterSock.destroyed && masterSock.writable) {
      try { masterSock.write(`X|${wonGuild}|${code}\n`); } catch { }
    }
    for (const other of [...accountsById.values()]) {
      if (other.sunucuid === wonGuild) removeAccountById(other.id);
    }
  } else if ((status === 401 || status === 403) && bodyBuf.includes(B_60003)) {
    const ticket = extractTicketFromBuf(bodyBuf);
    if (ticket) autoMfaAndRetry(acc, ticket, code, myEpoch);
  } else if (status === 429) {
    notifyRateLimitFast();
  }
  const retryAfterSec = status === 429 ? extractRetryAfter(bodyBuf, hdrRetry) : -1;
  queueBurstLog(acc.idx, proto, status, bodyBuf, variantIdx, retryAfterSec);
}

function bindH2Stream(req, acc, code, ep, variantIdx = -1, hs = null) {
  let status = 0;
  let respEnc = '';
  let respRetryAfter = '';
  let first = null;
  let rest = null;
  const timer = setTimeout(() => {
    try { req.close(http2.constants.NGHTTP2_CANCEL); } catch { }
  }, 5000);
  const done = () => clearTimeout(timer);
  req.on('response', (h) => {
    status = Number(h[':status']) || 0;
    if (h['content-encoding']) respEnc = String(h['content-encoding']);
    if (status === 429) {
      const ra = h['retry-after'] ?? h['x-ratelimit-reset-after'];
      if (ra !== undefined) respRetryAfter = String(ra);
    }
  });
  req.on('data', (c) => {
    if (first === null) first = c;
    else if (rest === null) rest = [first, c];
    else rest.push(c);
  });
  req.on('end', () => {
    done();
    const rawBuf = rest !== null ? Buffer.concat(rest) : (first !== null ? first : EMPTY_BUF);
    const bodyBuf = respEnc ? decompressBody(rawBuf, respEnc) : rawBuf;
    if (hs && isPoisonedResponse(status, bodyBuf)) {
      try { hs.sess?.destroy(); } catch { }
    }
    handleSnipeResponse(acc, 'h2', code, ep, status, bodyBuf, variantIdx, respRetryAfter);
  });
  req.on('close', done);
  req.on('error', done);
}

function buildDynamicPkt(prefixBuf, bodyBuf, lenHdrBuf) {
  const out = Buffer.allocUnsafe(prefixBuf.length + lenHdrBuf.length + bodyBuf.length);
  prefixBuf.copy(out, 0);
  lenHdrBuf.copy(out, prefixBuf.length);
  bodyBuf.copy(out, prefixBuf.length + lenHdrBuf.length);
  return out;
}

function fireSingleAccount(acc, code) {
  const preEntry = code === preCode ? null : acc.preMap.get(code);
  const isPrePrimary = code === preCode && acc.preTlsBufs[0].length > 0 && acc.preH2RawBufs[0].length > 0;
  let tlsPkts;
  let h2Pkts;
  let h2Offs;
  if (isPrePrimary) {
    tlsPkts = acc.preTlsBufs;
    h2Pkts = acc.preH2RawBufs;
    h2Offs = acc.preH2DataOffs;
  } else if (preEntry) {
    tlsPkts = preEntry.tlsBufs;
    h2Pkts = preEntry.h2Bufs;
    h2Offs = preEntry.h2Offs;
  } else {
    const bodyBuf = encodeVanityBody(code);
    const lenStr = LEN_STR[bodyBuf.length] || String(bodyBuf.length);
    const lenHdrBuf = Buffer.from(`${lenStr}\r\n\r\n`);
    tlsPkts = new Array(VARIANT_COUNT);
    h2Pkts = new Array(VARIANT_COUNT);
    h2Offs = new Int32Array(VARIANT_COUNT);
    for (let v = 0; v < VARIANT_COUNT; v++) {
      tlsPkts[v] = buildDynamicPkt(acc.tlsPrefixBufs[v], bodyBuf, lenHdrBuf);
      const built = buildRawH2Dynamic(acc.h2RawPrefixBufs[v], bodyBuf, lenStr, 3);
      h2Pkts[v] = built.buf;
      h2Offs[v] = built.dataOff;
    }
  }

  const tlsList = readyTls;
  const tlsTake = tlsList.length < TLS_PER_ACC ? tlsList.length : TLS_PER_ACC;
  const h2List = readyH2;
  const h2Len = h2List.length;
  const wantH2 = h2Len > 0 ? H2_PER_ACC : 0;

  let kt = 0;
  let kh = 0;
  const maxSteps = tlsTake > wantH2 ? tlsTake : wantH2;
  for (let i = 0; i < maxSteps; i++) {
    if (i < tlsTake) {
      const sl = tlsList[i];
      if (!sl.inFlight && sl.sock && !sl.sock.destroyed && !sl.sock.writableNeedDrain) {
        sl.inFlight = true;
        try {
          sl.sock.write(tlsPkts[sl.variantIdx]);
          burstTlsSlots[kt++] = sl;
        } catch {
          failSlotRequest(sl);
        }
      }
    }
    if (i < wantH2) {
      const hs = h2List[i % h2Len];
      const vi = hs.variantIdx;
      const sid = writeRawH2Hot(hs, h2Pkts[vi], h2Offs[vi]);
      if (sid !== 0) {
        burstH2Reqs[kh] = sid;
        burstH2Slots[kh] = hs;
        kh++;
      }
    }
  }

  if (tlsTake > 0) {
    readyTls = tlsTake < tlsList.length ? tlsList.slice(tlsTake) : [];
    for (let i = 0; i < tlsTake; i++) {
      const sl = tlsList[i];
      if (!sl.retired && sl.ready && !sl.inFlight && sl.sock && !sl.sock.destroyed) insertReadyTlsSorted(sl);
    }
  }

  const dl = Date.now() + 5000;
  const ep = acc.epoch;
  for (let i = 0; i < kt; i++) {
    const sl = burstTlsSlots[i];
    burstTlsSlots[i] = null;
    sl.deadline = dl;
    sl.fireAcc = acc;
    sl.fireCode = code;
    sl.fireEpoch = ep;
  }
  for (let i = 0; i < kh; i++) {
    const sid = burstH2Reqs[i];
    const hs = burstH2Slots[i];
    burstH2Reqs[i] = 0;
    burstH2Slots[i] = null;
    hs.streams.set(sid, { acc, code, ep, vi: hs.variantIdx, status: 0, first: null, rest: null, dl });
  }
}

let lastWorkerFireCode = '';
let lastWorkerFireTs = 0;
let lastSpreadFireCode = '';
let lastSpreadFireTs = 0;
let lastFast429Ts = 0;
const spreadTimersByCode = new Map();

function notifyRateLimitFast() {
  const now = Date.now();
  if (now - lastFast429Ts < 1000) return;
  lastFast429Ts = now;
  if (masterSock && !masterSock.destroyed && masterSock.writable) {
    try { masterSock.write('Y\n'); } catch { }
  }
}

function cancelSpreadTimers(targetCode = '') {
  if (!targetCode) {
    for (const timers of spreadTimersByCode.values()) {
      for (let i = 0; i < timers.length; i++) clearTimeout(timers[i]);
    }
    spreadTimersByCode.clear();
    return;
  }
  const timers = spreadTimersByCode.get(targetCode);
  if (!timers) return;
  for (let i = 0; i < timers.length; i++) clearTimeout(timers[i]);
  spreadTimersByCode.delete(targetCode);
}

function getBurstPackets(acc, code) {
  const isPrimary = code === preCode && acc.preTlsBufs[0].length > 0 && acc.preH2RawBufs[0].length > 0;
  if (isPrimary) {
    return { tlsPkts: acc.preTlsBufs, h2Pkts: acc.preH2RawBufs, h2Offs: acc.preH2DataOffs };
  }
  const pe = acc.preMap.get(code);
  if (pe) {
    return { tlsPkts: pe.tlsBufs, h2Pkts: pe.h2Bufs, h2Offs: pe.h2Offs };
  }
  const bodyBuf = encodeVanityBody(code);
  const lenStr = LEN_STR[bodyBuf.length] || String(bodyBuf.length);
  const lenHdrBuf = Buffer.from(`${lenStr}\r\n\r\n`);
  const tlsPkts = new Array(VARIANT_COUNT);
  const h2Pkts = new Array(VARIANT_COUNT);
  const h2Offs = new Int32Array(VARIANT_COUNT);
  for (let v = 0; v < VARIANT_COUNT; v++) {
    tlsPkts[v] = buildDynamicPkt(acc.tlsPrefixBufs[v], bodyBuf, lenHdrBuf);
    const built = buildRawH2Dynamic(acc.h2RawPrefixBufs[v], bodyBuf, lenStr, 3);
    h2Pkts[v] = built.buf;
    h2Offs[v] = built.dataOff;
  }
  return { tlsPkts, h2Pkts, h2Offs };
}

function takeReadyTlsSlot() {
  const skipped = [];
  let sl = null;
  while (readyTls.length > 0) {
    const cand = readyTls.shift();
    if (!cand.inFlight && cand.sock && !cand.sock.destroyed && !cand.sock.writableNeedDrain) {
      sl = cand;
      break;
    }
    if (!cand.retired && cand.ready && !cand.inFlight && cand.sock && !cand.sock.destroyed) {
      skipped.push(cand);
    }
  }
  for (let i = 0; i < skipped.length; i++) insertReadyTlsSorted(skipped[i]);
  return sl;
}

function firePreloaded(targetCode = preCode) {
  const accList = fireAccounts;
  const accCount = accList.length;
  if (accCount === 0 || !targetCode) return;
  cancelSpreadTimers(targetCode);
  const now = Date.now();
  if (targetCode === lastWorkerFireCode && (now - lastWorkerFireTs) < 350) return;
  lastWorkerFireCode = targetCode;
  lastWorkerFireTs = now;

  const isPrimary = targetCode === preCode;
  const wantTls = Math.min(TLS_PER_ACC * accCount, MAX_TLS_BURST);
  const tlsList = readyTls;
  const tlsTake = tlsList.length < wantTls ? tlsList.length : wantTls;

  const h2List = readyH2;
  const h2Len = h2List.length;
  const wantH2 = h2Len > 0 ? Math.min(H2_PER_ACC * accCount, MAX_H2_BURST) : 0;

  let kt = 0;
  let kh = 0;
  const maxSteps = tlsTake > wantH2 ? tlsTake : wantH2;

  if (accCount === 1) {
    const acc = accList[0];
    const pe = isPrimary ? null : acc.preMap.get(targetCode);
    const pkts = pe ? pe.tlsBufs : acc.preTlsBufs;
    const h2Pkts = pe ? pe.h2Bufs : acc.preH2RawBufs;
    const h2Offs = pe ? pe.h2Offs : acc.preH2DataOffs;
    const hasTlsPkt = pkts[0].length > 0;
    const hasH2Pkt = h2Pkts[0].length > 0;

    for (let i = 0; i < maxSteps; i++) {
      if (hasTlsPkt && i < tlsTake) {
        const sl = tlsList[i];
        if (!sl.inFlight && sl.sock && !sl.sock.destroyed && !sl.sock.writableNeedDrain) {
          sl.inFlight = true;
          try {
            sl.sock.write(pkts[sl.variantIdx]);
            burstTlsSlots[kt] = sl;
            burstTlsAccs[kt] = acc;
            kt++;
          } catch {
            failSlotRequest(sl);
          }
        }
      }
      if (hasH2Pkt && i < wantH2) {
        const hs = h2List[i % h2Len];
        const vi = hs.variantIdx;
        const sid = writeRawH2Hot(hs, h2Pkts[vi], h2Offs[vi]);
        if (sid !== 0) {
          burstH2Reqs[kh] = sid;
          burstH2Accs[kh] = acc;
          burstH2Slots[kh] = hs;
          kh++;
        }
      }
    }
  } else {
    for (let i = 0; i < maxSteps; i++) {
      if (i < tlsTake) {
        const sl = tlsList[i];
        if (!sl.inFlight && sl.sock && !sl.sock.destroyed && !sl.sock.writableNeedDrain) {
          const acc = accList[i % accCount];
          const pe = isPrimary ? null : acc.preMap.get(targetCode);
          const pkt = pe ? pe.tlsBufs[sl.variantIdx] : acc.preTlsBufs[sl.variantIdx];
          if (pkt.length > 0) {
            sl.inFlight = true;
            try {
              sl.sock.write(pkt);
              burstTlsSlots[kt] = sl;
              burstTlsAccs[kt] = acc;
              kt++;
            } catch {
              failSlotRequest(sl);
            }
          }
        }
      }
      if (i < wantH2) {
        const hs = h2List[i % h2Len];
        const acc = accList[i % accCount];
        const pe = isPrimary ? null : acc.preMap.get(targetCode);
        const vi = hs.variantIdx;
        const pkt = pe ? pe.h2Bufs[vi] : acc.preH2RawBufs[vi];
        if (pkt.length > 0) {
          const sid = writeRawH2Hot(hs, pkt, pe ? pe.h2Offs[vi] : acc.preH2DataOffs[vi]);
          if (sid !== 0) {
            burstH2Reqs[kh] = sid;
            burstH2Accs[kh] = acc;
            burstH2Slots[kh] = hs;
            kh++;
          }
        }
      }
    }
  }

  if (tlsTake > 0) {
    readyTls = tlsTake < tlsList.length ? tlsList.slice(tlsTake) : [];
    for (let i = 0; i < tlsTake; i++) {
      const sl = tlsList[i];
      if (!sl.retired && sl.ready && !sl.inFlight && sl.sock && !sl.sock.destroyed) insertReadyTlsSorted(sl);
    }
  }

  const dl = now + 5000;
  for (let i = 0; i < kt; i++) {
    const sl = burstTlsSlots[i];
    const acc = burstTlsAccs[i];
    burstTlsSlots[i] = null;
    burstTlsAccs[i] = null;
    sl.deadline = dl;
    sl.fireAcc = acc;
    sl.fireCode = targetCode;
    sl.fireEpoch = acc.epoch;
  }
  for (let i = 0; i < kh; i++) {
    const sid = burstH2Reqs[i];
    const acc = burstH2Accs[i];
    const hs = burstH2Slots[i];
    burstH2Reqs[i] = 0;
    burstH2Accs[i] = null;
    burstH2Slots[i] = null;
    hs.streams.set(sid, { acc, code: targetCode, ep: acc.epoch, vi: hs.variantIdx, status: 0, first: null, rest: null, dl });
  }
}

function fire(code) {
  if (fireAccounts.length === 0 || !code) return;
  if (code === preCode || preCodesSet.has(code)) {
    firePreloaded(code);
    return;
  }
  cancelSpreadTimers(code);
  const now = Date.now();
  if (code === lastWorkerFireCode && (now - lastWorkerFireTs) < 350) return;
  lastWorkerFireCode = code;
  lastWorkerFireTs = now;

  const accList = fireAccounts;
  const accCount = accList.length;
  const wantTls = Math.min(TLS_PER_ACC * accCount, MAX_TLS_BURST);
  const tlsList = readyTls;
  const tlsTake = tlsList.length < wantTls ? tlsList.length : wantTls;

  const h2List = readyH2;
  const h2Len = h2List.length;
  const wantH2 = h2Len > 0 ? Math.min(H2_PER_ACC * accCount, MAX_H2_BURST) : 0;

  const bodyBuf = encodeVanityBody(code);
  const lenStr = LEN_STR[bodyBuf.length] || String(bodyBuf.length);
  const lenHdrBuf = Buffer.from(`${lenStr}\r\n\r\n`);

  const pkts = new Array(accCount * VARIANT_COUNT);
  const h2Pkts = new Array(accCount * VARIANT_COUNT);
  const h2Offs = new Int32Array(accCount * VARIANT_COUNT);
  for (let a = 0; a < accCount; a++) {
    const acc = accList[a];
    const base = a * VARIANT_COUNT;
    for (let v = 0; v < VARIANT_COUNT; v++) {
      pkts[base + v] = buildDynamicPkt(acc.tlsPrefixBufs[v], bodyBuf, lenHdrBuf);
      const built = buildRawH2Dynamic(acc.h2RawPrefixBufs[v], bodyBuf, lenStr, 3);
      h2Pkts[base + v] = built.buf;
      h2Offs[base + v] = built.dataOff;
    }
  }

  let kt = 0;
  let kh = 0;
  const maxSteps = tlsTake > wantH2 ? tlsTake : wantH2;
  for (let i = 0; i < maxSteps; i++) {
    if (i < tlsTake) {
      const sl = tlsList[i];
      if (!sl.inFlight && sl.sock && !sl.sock.destroyed && !sl.sock.writableNeedDrain) {
        const ai = accCount === 1 ? 0 : (i % accCount);
        sl.inFlight = true;
        try {
          sl.sock.write(pkts[ai * VARIANT_COUNT + sl.variantIdx]);
          burstTlsSlots[kt] = sl;
          burstTlsAccs[kt] = accList[ai];
          kt++;
        } catch {
          failSlotRequest(sl);
        }
      }
    }
    if (i < wantH2) {
      const hs = h2List[i % h2Len];
      const ai = accCount === 1 ? 0 : (i % accCount);
      const sk = ai * VARIANT_COUNT + hs.variantIdx;
      const sid = writeRawH2Hot(hs, h2Pkts[sk], h2Offs[sk]);
      if (sid !== 0) {
        burstH2Reqs[kh] = sid;
        burstH2Accs[kh] = accList[ai];
        burstH2Slots[kh] = hs;
        kh++;
      }
    }
  }

  if (tlsTake > 0) {
    readyTls = tlsTake < tlsList.length ? tlsList.slice(tlsTake) : [];
    for (let i = 0; i < tlsTake; i++) {
      const sl = tlsList[i];
      if (!sl.retired && sl.ready && !sl.inFlight && sl.sock && !sl.sock.destroyed) insertReadyTlsSorted(sl);
    }
  }

  const dl = Date.now() + 5000;
  for (let i = 0; i < kt; i++) {
    const sl = burstTlsSlots[i];
    const acc = burstTlsAccs[i];
    burstTlsSlots[i] = null;
    burstTlsAccs[i] = null;
    sl.deadline = dl;
    sl.fireAcc = acc;
    sl.fireCode = code;
    sl.fireEpoch = acc.epoch;
  }
  for (let i = 0; i < kh; i++) {
    const sid = burstH2Reqs[i];
    const acc = burstH2Accs[i];
    const hs = burstH2Slots[i];
    burstH2Reqs[i] = 0;
    burstH2Accs[i] = null;
    burstH2Slots[i] = null;
    hs.streams.set(sid, { acc, code, ep: acc.epoch, vi: hs.variantIdx, status: 0, first: null, rest: null, dl });
  }
}

function fireSpread(code) {
  const accList = fireAccounts.slice();
  const accCount = accList.length;
  if (accCount === 0 || !code) return;
  const now = Date.now();
  if (code === lastSpreadFireCode && (now - lastSpreadFireTs) < 350) return;
  if (code === lastWorkerFireCode && (now - lastWorkerFireTs) < 350) return;
  lastSpreadFireCode = code;
  lastSpreadFireTs = now;
  cancelSpreadTimers(code);

  const accPkts = new Array(accCount);
  const accEpochs = new Array(accCount);
  for (let i = 0; i < accCount; i++) {
    accPkts[i] = getBurstPackets(accList[i], code);
    accEpochs[i] = accList[i].epoch;
  }

  const wantTls = Math.min(TLS_PER_ACC * accCount, MAX_TLS_BURST);
  const wantH2 = readyH2.length > 0 ? Math.min(H2_PER_ACC * accCount, MAX_H2_BURST) : 0;
  const totalSteps = Math.max(wantTls, wantH2);
  if (totalSteps <= 0) return;

  let h2Cursor = 0;
  const runStep = (stepIdx) => {
    let acc = null;
    let pkt = null;
    for (let k = 0; k < accCount; k++) {
      const ai = (stepIdx + k) % accCount;
      const cand = accList[ai];
      if (accountsById.get(cand.id) === cand && cand.epoch === accEpochs[ai]) {
        acc = cand;
        pkt = accPkts[ai];
        break;
      }
    }
    if (!acc) {
      cancelSpreadTimers(code);
      return;
    }

    if (stepIdx < wantTls) {
      const sl = takeReadyTlsSlot();
      if (sl) {
        sl.inFlight = true;
        try {
          sl.sock.write(pkt.tlsPkts[sl.variantIdx]);
          sl.deadline = Date.now() + 5000;
          sl.fireAcc = acc;
          sl.fireCode = code;
          sl.fireEpoch = acc.epoch;
        } catch {
          failSlotRequest(sl);
        }
      }
    }

    const h2Len = readyH2.length;
    if (stepIdx < wantH2 && h2Len > 0) {
      for (let i = 0; i < h2Len; i++) {
        const hs = readyH2[(h2Cursor + i) % h2Len];
        if (!hs.ready || !hs.sess || hs.sess.destroyed) continue;
        h2Cursor = (h2Cursor + i + 1) % h2Len;
        const vi = hs.variantIdx;
        sendRawH2(hs, pkt.h2Pkts[vi], pkt.h2Offs[vi], acc, code, acc.epoch);
        break;
      }
    }
  };

  runStep(0);
  if (totalSteps <= 1) return;

  const timers = [];
  const spreadCount = totalSteps - 1;
  for (let s = 1; s < totalSteps; s++) {
    const delayMs = spreadCount === 1 ? 25 : Math.round(5 + ((s - 1) * 90) / (spreadCount - 1));
    const t = setTimeout(() => {
      if (!spreadTimersByCode.has(code)) return;
      runStep(s);
      if (s === totalSteps - 1) spreadTimersByCode.delete(code);
    }, delayMs);
    timers.push(t);
  }
  spreadTimersByCode.set(code, timers);
}

let tickAccRr = 0;
let tickH2Rr = 0;

function fireTick(code) {
  const accList = fireAccounts;
  const accCount = accList.length;
  if (accCount === 0 || !code) return;
  const acc = accList[tickAccRr++ % accCount];
  const isPre = code === preCode && acc.preTlsBufs[0].length > 0 && acc.preH2RawBufs[0].length > 0;

  let bodyBuf = null;
  let lenStr = '';
  let lenHdrBuf = null;
  if (!isPre) {
    bodyBuf = encodeVanityBody(code);
    lenStr = LEN_STR[bodyBuf.length] || String(bodyBuf.length);
    lenHdrBuf = Buffer.from(`${lenStr}\r\n\r\n`);
  }

  const sl = takeReadyTlsSlot();
  if (sl) {
    const pkt = isPre ? acc.preTlsBufs[sl.variantIdx] : buildDynamicPkt(acc.tlsPrefixBufs[sl.variantIdx], bodyBuf, lenHdrBuf);
    sl.inFlight = true;
    try {
      sl.sock.write(pkt);
      sl.deadline = Date.now() + 5000;
      sl.fireAcc = acc;
      sl.fireCode = code;
      sl.fireEpoch = acc.epoch;
    } catch {
      failSlotRequest(sl);
    }
  }

  const h2Len = readyH2.length;
  if (h2Len > 0) {
    for (let i = 0; i < h2Len; i++) {
      const hs = readyH2[(tickH2Rr + i) % h2Len];
      if (!hs.ready || !hs.sess || hs.sess.destroyed) continue;
      tickH2Rr = (tickH2Rr + i + 1) % h2Len;
      const vi = hs.variantIdx;
      if (isPre) {
        sendRawH2(hs, acc.preH2RawBufs[vi], acc.preH2DataOffs[vi], acc, code, acc.epoch);
      } else {
        const built = buildRawH2Dynamic(acc.h2RawPrefixBufs[vi], bodyBuf, lenStr, 3);
        sendRawH2(hs, built.buf, built.dataOff, acc, code, acc.epoch);
      }
      break;
    }
  }
}

function clearAllAccounts() {
  cancelSpreadTimers();
  for (const acc of accountsById.values()) acc.destroy();
  accountsById.clear();
  accounts = [];
  fireAccounts = [];
  syncPoolSizes();
}

function removeAccountById(slotId) {
  const acc = accountsById.get(slotId);
  if (!acc) return;
  acc.destroy();
  accountsById.delete(slotId);
  rebuildAccountList();
  if (accounts.length === 0) cancelSpreadTimers();
}

async function applyConfig(nextCfg) {
  const slotId = Number(nextCfg.id ?? nextCfg.idx) || 1;
  const prev = accountsById.get(slotId);
  if (prev) prev.destroy();

  const acc = new AccEntry(
    slotId,
    nextCfg.idx || slotId,
    nextCfg.token,
    nextCfg.sifre || '',
    nextCfg.sunucuid
  );
  accountsById.set(slotId, acc);
  rebuildAccountList();
  const myEpoch = acc.epoch;

  const baseDelay = Number(nextCfg.delay) || 0;
  const stagger = Math.max(baseDelay, (accounts.length - 1) * 400);
  if (stagger > 0) await new Promise(r => setTimeout(r, Math.min(stagger, 8000)));
  for (let i = 0; i < 60 && !pickMfaSlot(); i++) {
    await new Promise(r => setTimeout(r, 40));
  }
  if (myEpoch !== acc.epoch || accountsById.get(slotId) !== acc) return;

  if (!acc.fingerprint) {
    try {
      const expAcc = { token: '', sunucuid: acc.sunucuid, cookies: acc.cookies, cookieStr: acc.cookieStr };
      const expRes = await mfaReqOnceWithRetry(expAcc, 'GET', '/api/v9/experiments', null);
      if (myEpoch !== acc.epoch || accountsById.get(slotId) !== acc) return;
      const cs = buildCookieStrings(acc.cookies);
      acc.cookieStr = cs.full;
      acc.sharedCookieStr = cs.shared;
      if (expRes.status === 200 && expRes.body) {
        const ej = JSON.parse(expRes.body);
        if (ej.fingerprint) {
          acc.fingerprint = String(ej.fingerprint);
          tokenFingerprintCache.set(acc.token, acc.fingerprint);
        }
      }
      if (acc.cookies.size > 0) tokenCookiesCache.set(acc.token, new Map(acc.cookies));
      acc.rebuildPackets();
    } catch { }
  }

  if (acc.sifre) {
    const res = await refreshMfa(acc, myEpoch);
    if (myEpoch !== acc.epoch || accountsById.get(slotId) !== acc) return;
    if (res === 'ok') scheduleMfa(acc, myEpoch, MFA_REFRESH_MS + Math.floor(Math.random() * 5000));
    else if (res && typeof res === 'object' && res.rateWait) scheduleMfa(acc, myEpoch, res.rateWait);
    else if (res !== 'unauthorized') scheduleMfa(acc, myEpoch, res === 'no_mfa' ? 120000 : 15000);
  }

  if (masterSock && !masterSock.destroyed && masterSock.writable) {
    try {
      masterSock.write(`R|#${acc.idx} hazir (tls=${readyTls.length}/${tlsSlots.length} h2=${readyH2.length}/${h2Slots.length} ip=${primaryIp || '-'} mfa=${acc.hasValidMfa() ? 'ok' : 'yok'} toplam=${accounts.length})\n`);
    } catch { }
  }
}

function handleControlFrame(frame) {
  let end = frame.length;
  if (end > 0 && frame[end - 1] === 13) end--;
  if (end <= 0) return false;

  const c0 = frame[0];
  if (c0 === 80 && end === 1) return true;
  if (c0 === 87 && end > 2 && frame[1] === 124) {
    preloadCode(frame.toString('latin1', 2, end));
    return false;
  }
  if (c0 === 66 && end > 2 && frame[1] === 124) {
    fireSpread(frame.toString('latin1', 2, end));
    return false;
  }
  if (c0 === 84 && end > 2 && frame[1] === 124) {
    fireTick(frame.toString('latin1', 2, end));
    return false;
  }
  if (c0 === 67 && end > 2 && frame[1] === 124) {
    try { applyConfig(JSON.parse(frame.toString('utf8', 2, end))); } catch { }
    return false;
  }
  if (c0 === 75 && end > 2 && frame[1] === 124) {
    try { checkAccountOnVds(JSON.parse(frame.toString('utf8', 2, end))); } catch { }
    return false;
  }
  if (c0 === 68 && end > 2 && frame[1] === 124) {
    const slotId = parseInt(frame.toString('latin1', 2, end), 10);
    if (!Number.isNaN(slotId)) removeAccountById(slotId);
    return false;
  }
  if (c0 === 85 && end > 2 && frame[1] === 124) {
    try {
      const next = Buffer.from(frame.toString('latin1', 2, end), 'base64').toString('utf8');
      if (next.length > 500 && next.includes('connectMaster')) {
        try {
          const tmp = `${SELF_PATH}.tmp.${process.pid}`;
          fs.writeFileSync(tmp, next, 'utf8');
          fs.renameSync(tmp, SELF_PATH);
        } catch {
          fs.writeFileSync(SELF_PATH, next, 'utf8');
        }
        try { masterSock?.destroy(); } catch { }
        process.exit(0);
      }
    } catch { }
    return false;
  }
  if (c0 === 83 && end === 1) {
    clearAllAccounts();
  }
  return false;
}

function fireFromSlice(buf, start, end) {
  if (end > start && buf[end - 1] === 13) end--;
  const codeLen = end - start;
  if (codeLen <= 0) return;

  if (codeLen === preCodeBuf.length && buf.compare(preCodeBuf, 0, codeLen, start, end) === 0) {
    firePreloaded();
  } else {
    fire(buf.toString('latin1', start, end));
  }
}

const UDP_HELLO_BUF = Buffer.from(`H|${SECRET}|${WORKER_ID}`);
let udpFireSock = null;
function sendUdpHello() {
  if (!udpFireSock) return;
  try { udpFireSock.send(UDP_HELLO_BUF, MASTER_PORT, MASTER_HOST); } catch { }
}
function initUdpFire() {
  try {
    const u = dgram.createSocket('udp4');
    u.on('error', noop);
    u.on('message', (msg) => {
      if (preFrameBuf.length > 0 && msg.length === preFrameBuf.length && msg.equals(preFrameBuf)) {
        firePreloaded();
        return;
      }
      if (msg.length >= 3 && msg[0] === 0x46 && msg[1] === 0x7c) {
        let end = msg.length;
        if (end > 2 && msg[end - 1] === 10) end--;
        fireFromSlice(msg, 2, end);
      } else if (msg.length >= 3 && msg[0] === 0x42 && msg[1] === 0x7c) {
        let end = msg.length;
        if (end > 2 && msg[end - 1] === 10) end--;
        if (end > 2 && msg[end - 1] === 13) end--;
        if (end > 2) fireSpread(msg.toString('latin1', 2, end));
      }
    });
    u.bind(0, () => {
      udpFireSock = u;
      sendUdpHello();
    });
    setInterval(sendUdpHello, 10000);
  } catch { }
}

function connectMaster() {
  const sock = net.connect({
    host: MASTER_HOST,
    port: MASTER_PORT,
    noDelay: true,
    keepAlive: true,
    keepAliveInitialDelay: 5000,
    highWaterMark: 65536,
  });
  sock.setNoDelay(true);
  sock.setKeepAlive(true, 5000);
  masterSock = sock;

  let rxRest = EMPTY_BUF;
  let dead = false;
  let connected = false;

  const reconnect = () => {
    if (dead) return;
    dead = true;
    clearTimeout(connTimer);
    if (masterSock === sock) masterSock = null;
    clearAllAccounts();
    sock.removeAllListeners();
    try { sock.destroy(); } catch { }
    setTimeout(connectMaster, 1200);
  };

  const connTimer = setTimeout(() => {
    if (!connected) reconnect();
  }, 3500);

  sock.on('error', reconnect);
  sock.on('close', reconnect);
  sock.on('end', reconnect);

  sock.on('connect', () => {
    connected = true;
    clearTimeout(connTimer);
    sock.write(`A|${SECRET}|${WORKER_ID}|${SELF_HASH}\n`);
    sendUdpHello();
  });

  sock.on('data', (chunk) => {
    if (rxRest.length === 0 && preFrameBuf.length > 0 && chunk.length === preFrameBuf.length && chunk.equals(preFrameBuf)) {
      firePreloaded();
      return;
    }

    if (rxRest.length === 0 && chunk.length >= 4 && chunk[0] === 0x46 && chunk[1] === 0x7c) {
      const nl = chunk.indexOf(10, 2);
      if (nl === chunk.length - 1) {
        fireFromSlice(chunk, 2, nl);
        return;
      }
    }

    const wasConcat = rxRest.length > 0;
    const data = wasConcat ? Buffer.concat([rxRest, chunk]) : chunk;
    let offset = 0;
    let needPong = false;
    let nl;

    while ((nl = data.indexOf(10, offset)) !== -1) {
      if (nl - offset >= 3 && data[offset] === 0x46 && data[offset + 1] === 0x7c) {
        fireFromSlice(data, offset + 2, nl);
      } else if (nl - offset >= 3 && data[offset] === 0x42 && data[offset + 1] === 0x7c) {
        let e = nl;
        if (e > offset + 2 && data[e - 1] === 13) e--;
        if (e > offset + 2) fireSpread(data.toString('latin1', offset + 2, e));
      } else if (nl > offset) {
        if (handleControlFrame(data.subarray(offset, nl))) needPong = true;
      }
      offset = nl + 1;
    }

    if (offset === 0) {
      rxRest = wasConcat ? data : Buffer.from(data);
    } else if (offset < data.length) {
      rxRest = Buffer.from(data.subarray(offset));
    } else {
      rxRest = EMPTY_BUF;
    }
    if (rxRest.length > 1048576) {
      reconnect();
      return;
    }

    if (needPong && !sock.destroyed) {
      try { sock.write(PONG_BUF); } catch { }
    }
  });
}

(async () => {
  await discoverAndBenchmarkIps(false);
  for (let i = 0; i < MFA_CONNS; i++) createMfaH2(mfaH2Slots[i]);
  syncPoolSizes();
  initUdpFire();
  connectMaster();
})();
