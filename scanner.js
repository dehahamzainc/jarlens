// JarLens scan engine. Reads jar files without ever running them.
// Plain script with no dependencies, so the same file works in a browser (even from file://) and in Node.
(() => {
  'use strict';

  const LIMITS = {
    entryBytes: 64 * 1024 * 1024,
    totalBytes: 512 * 1024 * 1024,
    entries: 60000,
    depth: 4,
  };

  const LEVELS = ['none', 'low', 'medium', 'high', 'critical'];

  // ---------------------------------------------------------------- messages

  const RULES = {
    'discord-webhook': {
      level: 'high',
      en: ['Discord webhook address', 'The mod contains a Discord webhook. Stealers often use one to send data out. Some mods use one for crash reports.'],
      tr: ['Discord webhook adresi', 'Modun içinde bir Discord webhook adresi var. Hırsız yazılımlar veriyi sık sık böyle gönderir. Bazı modlar bunu hata raporu için de kullanır.'],
    },
    'telegram-bot': {
      level: 'high',
      en: ['Telegram bot address', 'The mod contains a Telegram bot address, which can be used to send data out.'],
      tr: ['Telegram bot adresi', 'Modun içinde veri göndermek için kullanılabilecek bir Telegram bot adresi var.'],
    },
    'session-token': {
      level: 'low',
      en: ['Reads the Minecraft session token', 'This token lets someone join servers as you. Some login and account mods need it.'],
      tr: ['Minecraft oturum anahtarını okuyor', 'Bu anahtarla sunuculara senin adınla girilebilir. Bazı hesap ve giriş modlarının buna ihtiyacı vardır.'],
    },
    'session-token-network-class': {
      level: 'high',
      en: ['Session token and network access in the same class', 'One class reads your session token and also uses the network. Addresses seen in the class are in brackets, but others may be hidden.'],
      tr: ['Oturum anahtarı ve internet erişimi aynı sınıfta', 'Aynı sınıf hem oturum anahtarını okuyor hem de internete bağlanıyor. Sınıfta görülen adresler köşeli parantez içinde, ama gizlenmiş başka adresler olabilir.'],
    },
    'session-token-network-jar': {
      level: 'medium',
      en: ['Session token and network access in the same mod', 'Different classes read your session token and use the network. This can be normal in account mods.'],
      tr: ['Oturum anahtarı ve internet erişimi aynı modda', 'Farklı sınıflar oturum anahtarını okuyor ve internete bağlanıyor. Hesap modlarında normal olabilir.'],
    },
    'session-token-exfil': {
      level: 'critical',
      en: ['Session token together with a webhook or bot', 'The mod reads your session token and contains a webhook or bot address. This is a typical account stealer pattern.'],
      tr: ['Oturum anahtarı ile webhook veya bot birlikte', 'Mod oturum anahtarını okuyor ve içinde webhook ya da bot adresi var. Bu, hesap çalan yazılımlarda sık görülür.'],
    },
    'browser-data': {
      level: 'high',
      en: ['Names of browser password or cookie files', 'The mod names several files where browsers keep passwords and cookies. A normal mod has no reason to.'],
      tr: ['Tarayıcı şifre veya çerez dosyalarının adları', 'Modda tarayıcıların şifre ve çerez sakladığı birden fazla dosyanın adı geçiyor. Normal bir modun buna ihtiyacı olmaz.'],
    },
    'discord-token': {
      level: 'critical',
      en: ['Looks for Discord login tokens', 'The mod contains text used to find or decrypt Discord tokens on your computer.'],
      tr: ['Discord giriş anahtarı arıyor', 'Modda, bilgisayarındaki Discord anahtarlarını bulmak veya çözmek için kullanılan ifadeler var.'],
    },
    'launcher-accounts': {
      level: 'medium',
      en: ['Names a launcher account file', 'The mod names a file where a launcher keeps account details.'],
      tr: ['Launcher hesap dosyasının adı geçiyor', 'Modda, launcher\'ın hesap bilgilerini sakladığı bir dosyanın adı geçiyor.'],
    },
    'runs-programs': {
      level: 'low',
      en: ['Can start other programs', 'The mod can run programs or commands. Some mods do this to open folders or links.'],
      tr: ['Başka program çalıştırabiliyor', 'Mod, program veya komut çalıştırabiliyor. Bazı modlar bunu klasör ya da bağlantı açmak için yapar.'],
    },
    'download-and-run': {
      level: 'medium',
      en: ['Network access and running programs in the same class', 'One class can connect to the network and start programs. This can be an updater or a downloader for malware.'],
      tr: ['İnternet erişimi ve program çalıştırma aynı sınıfta', 'Aynı sınıf internete bağlanıp program çalıştırabiliyor. Güncelleyici de olabilir, zararlı yazılım indirici de.'],
    },
    'loads-code': {
      level: 'low',
      en: ['Can load extra code while running', 'The mod can load code that is not part of its normal classes. Libraries sometimes do this.'],
      tr: ['Çalışırken ek kod yükleyebiliyor', 'Mod, normal sınıfları dışında kod yükleyebiliyor. Bazı kütüphaneler de bunu yapar.'],
    },
    'remote-code': {
      level: 'high',
      en: ['Network access and code loading in the same class', 'One class can connect to the network and load code. Code from the internet is not visible to this scan.'],
      tr: ['İnternet erişimi ve kod yükleme aynı sınıfta', 'Aynı sınıf internete bağlanıp kod yükleyebiliyor. İnternetten gelen kodu bu tarama göremez.'],
    },
    'hidden-text': {
      level: 'high',
      en: ['Hidden address or system command', 'The mod hides this text with byte arrays, Base64, XOR or reversed letters.'],
      tr: ['Gizlenmiş adres veya sistem ifadesi', 'Mod bu metni byte dizisi, Base64, XOR veya ters yazı ile gizliyor.'],
    },
    'persistence': {
      level: 'medium',
      en: ['Refers to system startup', 'The mod contains text used to start programs with the computer. System information libraries may also contain it.'],
      tr: ['Bilgisayar açılışıyla ilgili ifade', 'Modda, programları bilgisayar açılışında başlatmak için kullanılan bir ifade var. Sistem bilgisi okuyan kütüphanelerde de bulunabilir.'],
    },
    'raw-ip': {
      level: 'medium',
      en: ['Connects to a bare IP address', 'The mod contains a web address that uses an IP number instead of a site name.'],
      tr: ['Doğrudan IP adresi', 'Modda, site adı yerine IP numarası kullanan bir internet adresi var.'],
    },
    'paste-site': {
      level: 'medium',
      en: ['Text sharing site address', 'The mod contains the address of a site often used to deliver changing instructions or links.'],
      tr: ['Metin paylaşım sitesi adresi', 'Modda, sonradan değiştirilebilen komut veya bağlantı dağıtmak için de kullanılan bir sitenin adresi var.'],
    },
    'blockchain-call': {
      level: 'medium',
      en: ['Reads data from a blockchain', 'Some malware keeps its server address on a blockchain. This is unusual in a mod.'],
      tr: ['Blok zincirinden veri okuyor', 'Bazı zararlılar sunucu adresini blok zincirinde saklar. Bir modda alışılmadık bir durumdur.'],
    },
    'screen-capture': {
      level: 'medium',
      en: ['Can capture the whole screen', 'The mod can take pictures of your screen, not only of the game.'],
      tr: ['Tüm ekranın görüntüsünü alabiliyor', 'Mod sadece oyunun değil, ekranının da görüntüsünü alabiliyor.'],
    },
    'program-inside': {
      level: 'medium',
      en: ['Contains a program or script', 'There is an executable program or script inside the jar.'],
      tr: ['İçinde program veya betik var', 'Jar dosyasının içinde çalıştırılabilir bir program veya betik bulunuyor.'],
    },
    'unreadable': {
      level: 'medium',
      en: ['Some parts could not be read', 'These parts are damaged, encrypted, too large or made to confuse scanners. They were not checked.'],
      tr: ['Bazı bölümler okunamadı', 'Bu bölümler bozuk, şifreli, çok büyük veya tarayıcıları yanıltmak için hazırlanmış olabilir. Kontrol edilemediler.'],
    },
  };

  // ---------------------------------------------------------------- zip

  const utf8 = new TextDecoder('utf-8');

  async function inflateRaw(data, limit) {
    const reader = new Blob([data]).stream().pipeThrough(new DecompressionStream('deflate-raw')).getReader();
    const chunks = [];
    let size = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > limit) {
        reader.cancel().catch(() => {});
        throw new Error('too large');
      }
      chunks.push(value);
    }
    const out = new Uint8Array(size);
    let at = 0;
    for (const chunk of chunks) { out.set(chunk, at); at += chunk.length; }
    return out;
  }

  // Java reads the central directory, so this does too. Local headers are only used to find the data.
  function listZip(bytes) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    let end = -1;
    for (let i = bytes.length - 22; i >= 0 && i >= bytes.length - 22 - 65535; i--) {
      if (view.getUint32(i, true) === 0x06054b50) { end = i; break; }
    }
    if (end < 0) throw new Error('not a jar');
    const count = view.getUint16(end + 10, true);
    const size = view.getUint32(end + 12, true);
    const declared = view.getUint32(end + 16, true);
    if (count === 0xffff || declared === 0xffffffff) throw new Error('zip64 is not supported');
    // Data may be placed in front of a zip. The directory always ends where the end record starts.
    const shift = end - size - declared;
    if (shift < 0) throw new Error('damaged directory');
    const entries = [];
    let at = declared + shift;
    while (at + 46 <= end && view.getUint32(at, true) === 0x02014b50) {
      const nameLength = view.getUint16(at + 28, true);
      entries.push({
        flags: view.getUint16(at + 8, true),
        method: view.getUint16(at + 10, true),
        packed: view.getUint32(at + 20, true),
        size: view.getUint32(at + 24, true),
        offset: view.getUint32(at + 42, true) + shift,
        name: utf8.decode(bytes.subarray(at + 46, at + 46 + nameLength)),
      });
      if (entries.length > LIMITS.entries) throw new Error('too many files');
      at += 46 + nameLength + view.getUint16(at + 30, true) + view.getUint16(at + 32, true);
    }
    if (entries.length !== count) throw new Error('damaged directory');
    return { view, entries };
  }

  async function readEntry(bytes, view, entry, budget) {
    // Java ignores the encryption flag for class loading in some versions, so it is reported, not trusted.
    if (entry.flags & 1) throw new Error('encrypted');
    if (view.getUint32(entry.offset, true) !== 0x04034b50) throw new Error('damaged header');
    const start = entry.offset + 30 + view.getUint16(entry.offset + 26, true) + view.getUint16(entry.offset + 28, true);
    if (start + entry.packed > bytes.length) throw new Error('damaged data');
    const raw = bytes.subarray(start, start + entry.packed);
    const limit = Math.min(LIMITS.entryBytes, budget.left);
    let data;
    if (entry.method === 0) data = raw;
    else if (entry.method === 8) data = await inflateRaw(raw, limit);
    else throw new Error('unknown compression');
    if (data.length > limit) throw new Error('too large');
    budget.left -= data.length;
    return data;
  }

  // ---------------------------------------------------------------- class files

  // Operand bytes for opcodes 0 to 201. -1 marks the variable-length ones.
  const OPERANDS = new Int8Array(202);
  const operands = (n, ...ranges) => { for (const [from, to = from] of ranges) OPERANDS.fill(n, from, to + 1); };
  operands(1, [16], [18], [21, 25], [54, 58], [169], [188]);
  operands(2, [17], [19, 20], [132], [153, 168], [178, 184], [187], [189], [192, 193], [198, 199]);
  operands(3, [197]);
  operands(4, [185, 186], [200, 201]);
  operands(-1, [170, 171], [196]);

  function parseClass(bytes) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (view.getUint32(0) !== 0xcafebabe) throw new Error('not a class');
    const count = view.getUint16(8);
    const pool = new Array(count);
    let at = 10;
    for (let i = 1; i < count; i++) {
      const tag = bytes[at];
      switch (tag) {
        case 1: {
          const length = view.getUint16(at + 1);
          pool[i] = utf8.decode(bytes.subarray(at + 3, at + 3 + length));
          at += 3 + length;
          break;
        }
        case 3: pool[i] = { tag, value: view.getInt32(at + 1) }; at += 5; break;
        case 4: at += 5; break;
        case 5: case 6: at += 9; i++; break;
        case 7: case 8: case 16: case 19: case 20: pool[i] = { tag, a: view.getUint16(at + 1) }; at += 3; break;
        case 9: case 10: case 11: case 12: case 17: case 18:
          pool[i] = { tag, a: view.getUint16(at + 1), b: view.getUint16(at + 3) }; at += 5; break;
        case 15: at += 4; break;
        default: throw new Error('damaged class');
      }
    }
    const strings = [];
    const refs = [];
    for (const item of pool) {
      if (!item || typeof item === 'string') continue;
      if (item.tag === 8) strings.push(pool[item.a] ?? '');
      if (item.tag >= 9 && item.tag <= 11) {
        const type = pool[item.b];
        refs.push(`${pool[pool[item.a]?.a]}.${pool[type?.a]}`);
      }
    }

    const arrays = [];
    at += 6;
    at += 2 + view.getUint16(at) * 2;
    for (let kind = 0; kind < 2; kind++) {
      const members = view.getUint16(at);
      at += 2;
      for (let m = 0; m < members; m++) {
        const attributes = view.getUint16(at + 6);
        at += 8;
        for (let a = 0; a < attributes; a++) {
          const name = pool[view.getUint16(at)];
          const length = view.getUint32(at + 2);
          if (kind === 1 && name === 'Code') {
            const code = at + 14;
            readArrays(bytes, view, pool, code, code + view.getUint32(at + 10), arrays);
          }
          at += 6 + length;
        }
      }
    }
    return { strings, refs, arrays };
  }

  // Finds byte and char arrays that are filled with constants, a common way to hide text.
  function readArrays(bytes, view, pool, start, end, out) {
    let current = null;
    let previous = 0;
    let last = 0;
    const push = (value) => { previous = last; last = value; };
    const finish = () => { if (current && current.length >= 4) out.push(current); current = null; };
    let at = start;
    while (at < end) {
      const op = bytes[at];
      if (op > 201) break;
      if (op >= 2 && op <= 8) push(op - 3);
      else if (op === 16) push(view.getInt8(at + 1));
      else if (op === 17) push(view.getInt16(at + 1));
      else if (op === 18 || op === 19) {
        const item = pool[op === 18 ? bytes[at + 1] : view.getUint16(at + 1)];
        if (item?.tag === 3) push(item.value);
      } else if (op === 188) {
        finish();
        if (bytes[at + 1] === 8 || bytes[at + 1] === 5) current = [];
      } else if ((op === 84 || op === 85) && current && previous >= 0 && previous < 8192) {
        current[previous] = last;
      }
      if (op === 170 || op === 171) {
        let p = at + 1;
        p += (4 - ((p - start) % 4)) % 4;
        const size = op === 170
          ? 12 + (view.getInt32(p + 8) - view.getInt32(p + 4) + 1) * 4
          : 8 + view.getInt32(p + 4) * 8;
        if (size < 8) break;
        at = p + size;
      } else if (op === 196) at += bytes[at + 1] === 132 ? 6 : 4;
      else at += 1 + OPERANDS[op];
    }
    finish();
  }

  // ---------------------------------------------------------------- hidden text

  const TELLING = /https?:\/\/[\w.-]+|discord(app)?\.com|api\/webhooks|api\.telegram\.org|java\.net\.URL|URLClassLoader|java\.lang\.(Runtime|ProcessBuilder)|powershell|cmd\.exe|CurrentVersion\\Run|leveldb|Login Data/i;
  const printable = (text) => /^[\x09\x0a\x0d\x20-\x7e]+$/.test(text);

  function decodeArray(values) {
    const codes = Array.from(values, (v) => (v ?? 0) & 0xffff);
    const text = String.fromCharCode(...codes);
    if (printable(text) && TELLING.test(text)) return text;
    if (codes.length < 8) return null;
    for (let key = 1; key < 256; key++) {
      const tried = String.fromCharCode(...codes.map((c) => (c ^ key) & 0xff));
      if (printable(tried) && TELLING.test(tried)) return tried;
    }
    return null;
  }

  function decodeString(text) {
    if (text.length < 8 || text.length > 20000) return null;
    if (/^[A-Za-z0-9+/_-]{12,}={0,2}$/.test(text)) {
      try {
        const plain = atob(text.replace(/-/g, '+').replace(/_/g, '/'));
        if (printable(plain) && TELLING.test(plain)) return plain;
      } catch { /* not Base64 */ }
    }
    if (!TELLING.test(text)) {
      const reversed = [...text].reverse().join('');
      if (/^(https?:\/\/|java\.net\.|java\.lang\.(Runtime|Process))/.test(reversed)) return reversed;
    }
    return null;
  }

  // ---------------------------------------------------------------- facts

  const NETWORK = /^(java\/net\/(URL\.(openConnection|openStream)|HttpURLConnection\.|URLConnection\.|Socket\.<init>|http\/HttpClient\.)|javax\/net\/ssl\/HttpsURLConnection\.|okhttp3\/OkHttpClient\.|org\/apache\/http\/(impl\/)?client\/)/;
  const RUNS = /^java\/lang\/(Runtime\.exec|ProcessBuilder\.start)$/;
  const LOADS = /^(java\/net\/URLClassLoader\.(<init>|newInstance)|java\/lang\/ClassLoader\.defineClass|java\/lang\/invoke\/MethodHandles\$Lookup\.define(Hidden)?Class)$/;
  // Fabric intermediary, Forge SRG (old and new) and Mojang names of the access token getter.
  const TOKEN = /^net\/minecraft\/(class_320\.(method_1674|method_1675|field_1983)|client\/User\.(getAccessToken|getSessionId|m_92547_)|(client\/)?util\/Session\.(getToken|getAccessToken|getSessionId|func_148254_d|func_111286_b))$/;

  const IP_URL = /https?:\/\/(\d{1,3}(?:\.\d{1,3}){3})(?=[:/]|$)/;
  const PRIVATE_IP = /^(0\.|10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/;
  const BROWSER = [/\bLogin Data\b/, /\bcookies\.sqlite\b/, /\blogins\.json\b/, /\bkey4\.db\b/, /\bLocal State\b/, /\bWeb Data\b/, /Network[\\/]+Cookies\b/];

  // Never repeat a working secret in a report.
  const clean = (text) => text
    .replace(/(api\/webhooks\/\d{1,6})[\w/-]*/gi, '$1…')
    .replace(/(api\.telegram\.org\/bot\d{0,4})[\w:-]*/gi, '$1…')
    .replace(/[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, ' ')
    .slice(0, 240);

  function inspectClass(path, parsed, report) {
    const add = (rule, evidence) => report.add(rule, path, evidence);
    const texts = [...parsed.strings];
    for (const values of parsed.arrays) {
      const text = decodeArray(values);
      if (text) { add('hidden-text', text); texts.push(text); }
    }
    for (const string of parsed.strings) {
      const text = decodeString(string);
      if (text) { add('hidden-text', text); texts.push(text); }
    }

    const network = parsed.refs.find((r) => NETWORK.test(r));
    const runs = parsed.refs.find((r) => RUNS.test(r));
    const loads = parsed.refs.find((r) => LOADS.test(r));
    const token = parsed.refs.find((r) => TOKEN.test(r));

    if (network) report.network ??= { path, evidence: network };
    if (runs) add('runs-programs', runs);
    if (loads) add('loads-code', loads);
    if (token) { report.token ??= { path, evidence: token }; add('session-token', token); }
    // Addresses help people judge a finding. They never lower its level, because a stealer could add a trusted one as a decoy.
    const hosts = [...new Set(texts.flatMap((t) => Array.from(t.matchAll(/https?:\/\/([\w.-]+)/gi), (m) => m[1].toLowerCase())))];
    const seen = hosts.length ? ` [${hosts.slice(0, 3).join(', ')}${hosts.length > 3 ? ', …' : ''}]` : '';
    if (token && network) add('session-token-network-class', `${token} + ${network}${seen}`);
    if (runs && network) add('download-and-run', `${network} + ${runs}${seen}`);
    if (loads && network) add('remote-code', `${network} + ${loads}${seen}`);
    if (parsed.refs.includes('java/awt/Robot.createScreenCapture')) add('screen-capture', 'java/awt/Robot.createScreenCapture');

    for (const text of texts) {
      if (/discord(app)?\.com\/api\/(v\d+\/)?webhooks/i.test(text)) { report.exfil ??= { path, evidence: text }; add('discord-webhook', text); }
      if (/api\.telegram\.org\/bot/i.test(text)) { report.exfil ??= { path, evidence: text }; add('telegram-bot', text); }
      if (/dQw4w9WgXcQ:|discord\w*[\\/]+Local Storage[\\/]+leveldb/i.test(text)) add('discord-token', text);
      if (/launcher_accounts(_microsoft_store)?\.json|microsoft_accounts\.json/i.test(text)) add('launcher-accounts', text);
      if (/CurrentVersion\\+Run\b|Start Menu[\\/]+Programs[\\/]+Startup|\bschtasks\b|Library\/LaunchAgents|\/etc\/systemd\/system|\.config\/systemd\/user/i.test(text)) add('persistence', text);
      if (/pastebin\.com\/raw|hastebin\.com\/raw|rentry\.co\//i.test(text)) add('paste-site', text);
      if (/\beth_call\b/.test(text)) add('blockchain-call', text);
      const ip = IP_URL.exec(text);
      if (ip && !PRIVATE_IP.test(ip[1])) add('raw-ip', text);
    }
    const browser = BROWSER.map((p) => texts.find((t) => p.test(t))).filter(Boolean);
    if (new Set(browser).size >= 2) add('browser-data', [...new Set(browser)].join(', '));
  }

  // ---------------------------------------------------------------- report

  class Report {
    constructor(name) {
      this.name = name;
      this.found = new Map();
      this.classes = 0;
      this.mod = null;
    }
    add(rule, path, evidence) {
      let item = this.found.get(rule);
      if (!item) this.found.set(rule, item = { rule, level: RULES[rule].level, count: 0, places: [] });
      item.count++;
      if (item.places.length < 10) item.places.push({ path: clean(path), evidence: clean(evidence) });
    }
    finish() {
      if (this.token && this.exfil) this.add('session-token-exfil', this.token.path, `${this.token.evidence} + ${this.exfil.evidence}`);
      else if (this.token && this.network && !this.found.has('session-token-network-class')) {
        this.add('session-token-network-jar', this.token.path, `${this.token.evidence} + ${this.network.path}`);
      }
      const findings = [...this.found.values()].sort((a, b) => LEVELS.indexOf(b.level) - LEVELS.indexOf(a.level));
      return { name: this.name, mod: this.mod, classes: this.classes, level: findings[0]?.level ?? 'none', findings };
    }
  }

  function readModInfo(name, data) {
    try {
      if (name === 'fabric.mod.json' || name === 'quilt.mod.json') {
        const json = JSON.parse(utf8.decode(data));
        const mod = json.quilt_loader ?? json;
        return { id: clean(String(mod.id ?? '')), version: clean(String(mod.version ?? '')) };
      }
      if (/^META-INF\/(neoforge\.)?mods\.toml$/.test(name)) {
        const text = utf8.decode(data);
        const get = (key) => new RegExp(`^\\s*${key}\\s*=\\s*["']([^"']*)`, 'm').exec(text)?.[1] ?? '';
        return { id: clean(get('modId')), version: clean(get('version')) };
      }
    } catch { /* The name is only shown to the user, so a bad file is not a finding. */ }
    return null;
  }

  async function walk(bytes, prefix, depth, budget, report) {
    const { view, entries } = listZip(bytes);
    let steps = 0;
    for (const entry of entries) {
      // Let the page repaint during large scans.
      if (++steps % 200 === 0) await new Promise((resolve) => setTimeout(resolve));
      const path = prefix + entry.name;
      // Java treats "Name.class/" as a readable class, so only skip real empty folders.
      if (entry.name.endsWith('/') && entry.size === 0) continue;
      const name = entry.name.replace(/\/+$/, '');
      const isClass = /\.class$/i.test(name);
      const isJar = /\.(jar|zip)$/i.test(name);
      const isInfo = depth === 0 && /^(fabric\.mod\.json|quilt\.mod\.json|META-INF\/(neoforge\.)?mods\.toml)$/.test(name);
      const isScript = /\.(exe|scr|bat|cmd|ps1|vbs|msi)$/i.test(name);
      if (isScript) report.add('program-inside', path, name.split('/').pop());
      if (!isClass && !isJar && !isInfo) continue;
      try {
        const data = await readEntry(bytes, view, entry, budget);
        if (isInfo) report.mod ??= readModInfo(name, data);
        else if (isJar) {
          if (depth + 1 > LIMITS.depth) throw new Error('too many nested jars');
          await walk(data, `${path}!/`, depth + 1, budget, report);
        } else {
          const parsed = parseClass(data);
          report.classes++;
          inspectClass(path, parsed, report);
        }
      } catch (error) {
        report.add('unreadable', path, error.message);
      }
    }
  }

  async function scan(name, bytes) {
    const report = new Report(name);
    try {
      await walk(bytes, '', 0, { left: LIMITS.totalBytes }, report);
    } catch (error) {
      report.add('unreadable', name, error.message);
    }
    return report.finish();
  }

  globalThis.JarLens = { scan, RULES, LEVELS };
})();
