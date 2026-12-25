// JarLens scan engine. Reads jar files without ever running them.
// Plain script with no dependencies, so the same file works in a browser (even from file://) and in Node.
(() => {
  'use strict';

  const LIMITS = {
    entryBytes: 64 * 1024 * 1024,
    totalBytes: 512 * 1024 * 1024,
    entries: 60000,
    textBytes: 1024 * 1024,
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
    'session-token-reflection': {
      level: 'medium',
      en: ['Looks up the session token indirectly', 'The mod finds the session token by its name instead of using it openly. This can hide what the mod does.'],
      tr: ['Oturum anahtarına dolaylı yoldan ulaşıyor', 'Mod oturum anahtarını açıkça kullanmak yerine adıyla arıyor. Bu, modun ne yaptığını gizleyebilir.'],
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
      en: ['Hidden address or system command', 'The mod does not store this text openly. It is split into letters, encoded, reversed or lightly encrypted.'],
      tr: ['Gizlenmiş adres veya sistem ifadesi', 'Mod bu metni açıkça yazmıyor. Harflere bölünmüş, kodlanmış, ters çevrilmiş veya basitçe şifrelenmiş.'],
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
    'analysis-check': {
      level: 'high',
      en: ['Looks for analysis tools', 'The mod names tools that security researchers use. Malware often stops when it finds them, so that it is not noticed.'],
      tr: ['Analiz araçlarını arıyor', 'Modda güvenlik araştırmacılarının kullandığı araçların adları var. Zararlılar fark edilmemek için bunları bulunca sık sık durur.'],
    },
    'tls-check-off': {
      level: 'medium',
      en: ['Accepts any secure connection', 'The mod turns off the check that shows whether it is talking to the right server.'],
      tr: ['Her güvenli bağlantıyı kabul ediyor', 'Mod, doğru sunucuyla konuşup konuşmadığını gösteren kontrolü kapatıyor.'],
    },
    'hidden-dns': {
      level: 'medium',
      en: ['Looks up addresses in an unusual way', 'The mod can ask for internet addresses over a web connection. This can get around network filters, and mods rarely need it.'],
      tr: ['Adresleri alışılmadık yoldan soruyor', 'Mod internet adreslerini web bağlantısı üzerinden sorabiliyor. Bu, ağ filtrelerini aşabilir ve modların buna nadiren ihtiyacı olur.'],
    },
    'fractureiser-name': {
      level: 'high',
      en: ['Method name like the fractureiser malware', 'In 2023, fractureiser added methods with names like this to infected mods.'],
      tr: ['fractureiser zararlısındaki gibi bir metot adı', '2023 yılında fractureiser, bulaştığı modlara böyle adlı metotlar ekliyordu.'],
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
    'disguised-file': {
      level: 'high',
      en: ['Code disguised as an ordinary file', 'This file is named like a picture, sound or text, but contains Java code or a Windows program.'],
      tr: ['Sıradan dosya gibi gösterilen kod', 'Bu dosyanın adı resim, ses veya metin gibi ama içinde Java kodu ya da Windows programı var.'],
    },
    'unusual-code-file': {
      level: 'low',
      en: ['Code with an unusual file name', 'This file contains Java code or a Windows program, but its name does not say so. Some libraries do this.'],
      tr: ['Alışılmadık adlı kod dosyası', 'Bu dosyada Java kodu veya Windows programı var ama adından anlaşılmıyor. Bazı kütüphaneler de bunu yapar.'],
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

  // A comment can contain a fake end record, so this accepts the same one as Java.
  function findEnd(bytes, view) {
    for (let i = bytes.length - 22; i >= 0 && i >= bytes.length - 22 - 65535; i--) {
      if (view.getUint32(i, true) !== 0x06054b50) continue;
      if (i + 22 + view.getUint16(i + 20, true) === bytes.length) return i;
      const directory = i - view.getUint32(i + 12, true);
      const first = directory - view.getUint32(i + 16, true);
      if (first >= 0 && view.getUint32(directory, true) === 0x02014b50 && view.getUint32(first, true) === 0x04034b50) return i;
    }
    throw new Error('not a jar');
  }

  // Large files keep their real numbers in an extra field.
  function readZip64(view, entry, at, end) {
    while (at + 4 <= end) {
      const next = at + 4 + view.getUint16(at + 2, true);
      if (view.getUint16(at, true) === 1) {
        at += 4;
        for (const key of ['size', 'packed', 'offset']) {
          if (entry[key] !== 0xffffffff || at + 8 > next) continue;
          entry[key] = Number(view.getBigUint64(at, true));
          at += 8;
        }
        return;
      }
      at = next;
    }
  }

  // Java reads the central directory, so this does too. Local headers are only used to find the data.
  function listZip(bytes) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const big = (at) => Number(view.getBigUint64(at, true));
    let end = findEnd(bytes, view);
    let count = view.getUint16(end + 10, true);
    let size = view.getUint32(end + 12, true);
    let declared = view.getUint32(end + 16, true);
    if ((count === 0xffff || size === 0xffffffff || declared === 0xffffffff)
      && end >= 20 && view.getUint32(end - 20, true) === 0x07064b50) {
      end = big(end - 12);
      if (end + 56 > bytes.length || view.getUint32(end, true) !== 0x06064b50) throw new Error('damaged directory');
      count = big(end + 32);
      size = big(end + 40);
      declared = big(end + 48);
    }
    // Data may be placed in front of a zip. The directory always ends where the end record starts.
    const shift = end - size - declared;
    if (shift < 0) throw new Error('damaged directory');
    const entries = [];
    let at = declared + shift;
    while (at + 46 <= end && view.getUint32(at, true) === 0x02014b50) {
      const nameLength = view.getUint16(at + 28, true);
      const entry = {
        flags: view.getUint16(at + 8, true),
        method: view.getUint16(at + 10, true),
        packed: view.getUint32(at + 20, true),
        size: view.getUint32(at + 24, true),
        offset: view.getUint32(at + 42, true),
        name: utf8.decode(bytes.subarray(at + 46, at + 46 + nameLength)),
      };
      const extra = at + 46 + nameLength;
      readZip64(view, entry, extra, extra + view.getUint16(at + 30, true));
      entry.offset += shift;
      entries.push(entry);
      if (entries.length > LIMITS.entries) throw new Error('too many files');
      at += 46 + nameLength + view.getUint16(at + 30, true) + view.getUint16(at + 32, true);
    }
    if (entries.length !== count) throw new Error('damaged directory');
    return { view, entries };
  }

  // The start of a file is enough to tell what it really is.
  async function peekEntry(bytes, view, entry) {
    const { raw, stored } = locate(bytes, view, entry);
    if (stored || !raw.length) return raw;
    const reader = new Blob([raw]).stream().pipeThrough(new DecompressionStream('deflate-raw')).getReader();
    let head = new Uint8Array();
    while (head.length < 1024) {
      const { done, value } = await reader.read();
      if (done) break;
      const joined = new Uint8Array(head.length + value.length);
      joined.set(head);
      joined.set(value, head.length);
      head = joined;
    }
    reader.cancel().catch(() => {});
    return head;
  }

  function locate(bytes, view, entry) {
    if (view.getUint32(entry.offset, true) !== 0x04034b50) throw new Error('damaged header');
    const start = entry.offset + 30 + view.getUint16(entry.offset + 26, true) + view.getUint16(entry.offset + 28, true);
    if (start + entry.packed > bytes.length) throw new Error('damaged data');
    if (entry.method !== 0 && entry.method !== 8) throw new Error('unknown compression');
    return { raw: bytes.subarray(start, start + entry.packed), stored: entry.method === 0 };
  }

  async function readEntry(bytes, view, entry, budget) {
    const { raw, stored } = locate(bytes, view, entry);
    const limit = Math.min(LIMITS.entryBytes, budget.left);
    const data = stored ? raw : await inflateRaw(raw, limit);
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
    const built = [];
    let damaged = false;
    const parent = pool[pool[view.getUint16(at + 4)]?.a];
    at += 6;
    const parents = [parent];
    for (let i = 0; i < view.getUint16(at); i++) parents.push(pool[pool[view.getUint16(at + 2 + i * 2)]?.a]);
    const methods = [];
    at += 2 + view.getUint16(at) * 2;
    for (let kind = 0; kind < 2; kind++) {
      const members = view.getUint16(at);
      at += 2;
      for (let m = 0; m < members; m++) {
        const attributes = view.getUint16(at + 6);
        const method = { name: pool[view.getUint16(at + 2)], type: pool[view.getUint16(at + 4)], first: -1 };
        if (kind === 1) methods.push(method);
        at += 8;
        for (let a = 0; a < attributes; a++) {
          const name = pool[view.getUint16(at)];
          const length = view.getUint32(at + 2);
          if (kind === 1 && name === 'Code') {
            const code = at + 14;
            method.first = bytes[code];
            try {
              readCode(bytes, view, pool, code, code + view.getUint32(at + 10), arrays, built);
            } catch { damaged = true; }
          }
          at += 6 + length;
        }
      }
    }
    return { strings, refs, arrays, built, damaged, parents, methods };
  }

  const MATH = {
    96: (a, b) => (a + b) | 0, 100: (a, b) => (a - b) | 0, 104: Math.imul, 120: (a, b) => a << b, 122: (a, b) => a >> b,
    124: (a, b) => (a >>> b) | 0, 126: (a, b) => a & b, 128: (a, b) => a | b, 130: (a, b) => a ^ b,
  };
  const CASTS = { 116: (a) => -a | 0, 145: (a) => (a << 24) >> 24, 146: (a) => a & 0xffff, 147: (a) => (a << 16) >> 16 };

  // Finds number and char arrays filled with constants, and text joined from constant pieces.
  function readCode(bytes, view, pool, start, end, out, built) {
    let pieces = [];
    const all = [];
    let builders = 0;
    const join = () => {
      if (pieces.length > 1) built.push(pieces);
      if (pieces.length) { all.push(...pieces); builders++; }
      pieces = [];
    };
    let current = null;
    // Works out sums of constants, because letters are often stored as two numbers. Anything else clears the stack.
    let stack = [];
    const locals = [];
    const push = (value) => { stack.push(value); };
    const number = () => { const value = stack.pop(); return typeof value === 'number' ? value : undefined; };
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
        else push(item?.tag === 8 ? pool[item.a] : undefined);
      } else if (op === 188) {
        finish();
        stack = [];
        if ([5, 8, 9, 10].includes(bytes[at + 1])) current = [];
      } else if (op === 79 || (op >= 84 && op <= 86)) {
        const value = number();
        const index = number();
        if (current && value !== undefined && index >= 0 && index < 8192) current[index] = value;
        stack = [];
      } else if (MATH[op]) {
        const right = number();
        const left = number();
        push(left === undefined || right === undefined ? undefined : MATH[op](left, right));
      } else if (CASTS[op]) {
        const value = number();
        push(value === undefined ? undefined : CASTS[op](value));
      } else if (op === 21 || (op >= 26 && op <= 29)) push(locals[op === 21 ? bytes[at + 1] : op - 26]);
      else if (op === 54 || (op >= 59 && op <= 62)) {
        locals[op === 54 ? bytes[at + 1] : op - 59] = number();
        stack = [];
      } else if (op === 132) locals[bytes[at + 1]] = undefined;
      else if (op === 89) push(stack.at(-1));
      else if (op === 182) {
        const ref = pool[view.getUint16(at + 1)];
        const type = pool[ref?.b];
        const constant = stack.pop();
        const call = `${pool[pool[ref?.a]?.a]}.${pool[type?.a]}${pool[type?.b]}`;
        if (/^java\/lang\/String(Builder|Buffer)\.append\(C\)/.test(call) && typeof constant === 'number') pieces.push(String.fromCharCode(constant & 0xffff));
        else if (/^java\/lang\/String(Builder|Buffer)\.append\(Ljava\/lang\/String;\)/.test(call) && typeof constant === 'string') pieces.push(constant);
        else join();
        stack = [];
      } else if (op !== 0) stack = [];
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
    join();
    // Text can also be split over several builders.
    if (builders > 1) built.push(Object.assign(all, { whole: true }));
  }

  // ---------------------------------------------------------------- hidden text

  const TELLING = /https?:\/\/[\w.-]+|discord(app)?\.com|api\/webhooks|api\.telegram\.org|java\.net\.URL|URLClassLoader|java\.lang\.(Runtime|ProcessBuilder)|powershell|cmd\.exe|CurrentVersion\\Run|leveldb|Login Data|net\.minecraft\.(class_320|client\.(User|util\.Session))|\bmethod_167[45]\b|getAccessToken|\beth_call\b|dns-(query|message)|wireshark|vboxservice/i;
  const printable = (text) => /^[\x09\x0a\x0d\x20-\x7e]+$/.test(text);

  // Undoes simple ciphers: XOR with one key, a fixed shift, and XOR with a key that grows by one per letter.
  const CIPHERS = [(c, key) => c ^ key, (c, key) => c + key, (c, key, i) => c ^ (key + i)];
  // It also tries XOR with every short text in the same class, because the key is often kept next to the data.
  function decipher(codes, keys) {
    if (codes.length < 8 || codes.length > 4096) return null;
    for (const key of keys) {
      let text = '';
      for (let i = 0; i < codes.length; i++) {
        const c = (codes[i] ^ key.charCodeAt(i % key.length)) & 0xff;
        if (c > 126 || (c < 32 && c !== 9 && c !== 10 && c !== 13)) { text = ''; break; }
        text += String.fromCharCode(c);
      }
      if (text && TELLING.test(text)) return text;
    }
    for (const cipher of CIPHERS) {
      for (let key = 0; key < 256; key++) {
        let text = '';
        for (let i = 0; i < codes.length; i++) {
          const c = cipher(codes[i], key, i) & 0xff;
          if (c > 126 || (c < 32 && c !== 9 && c !== 10 && c !== 13)) { text = ''; break; }
          text += String.fromCharCode(c);
        }
        if (text && TELLING.test(text)) return text;
      }
    }
    return null;
  }

  function decodeArray(values, keys) {
    const codes = Array.from(values, (v) => (v ?? 0) & 0xffff);
    return decipher(codes, keys);
  }

  function decodeString(text, keys) {
    if (text.length < 8 || text.length > 20000) return null;
    // Plain text never needs this, and trying every key on it would be slow.
    if (/[\x00-\x08\x0e-\x1f\x7f-\xff]/.test(text) && !/[^\x00-\xff]/.test(text)) {
      const plain = decipher(Array.from(text, (c) => c.charCodeAt(0)), keys);
      if (plain && !TELLING.test(text)) return plain;
    }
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

  const NETWORK = /^(java\/net\/(URL\.(openConnection|openStream)|HttpURLConnection\.|URLConnection\.|Socket\.<init>|http\/HttpClient\.)|javax\/net\/ssl\/(HttpsURLConnection\.|SSLSocketFactory\.createSocket)|java\/nio\/channels\/SocketChannel\.(open|connect)|okhttp3\/OkHttpClient\.|org\/apache\/http\/(impl\/)?client\/)/;
  const RUNS = /^java\/lang\/(Runtime\.exec|ProcessBuilder\.start)$/;
  const LOADS = /^(java\/net\/URLClassLoader\.(<init>|newInstance)|java\/lang\/ClassLoader\.defineClass|java\/lang\/invoke\/MethodHandles\$Lookup\.define(Hidden)?Class)$/;
  // Fabric intermediary, Forge SRG (old and new) and Mojang names of the access token getter.
  const TOKEN = /^net\/minecraft\/(class_320\.(method_1674|method_1675|field_1983)|client\/User\.(getAccessToken|getSessionId|m_92547_)|(client\/)?util\/Session\.(getToken|getAccessToken|getSessionId|func_148254_d|func_111286_b))$/;

  const TOKEN_NAME = /^(method_1674|method_1675|field_1983|func_148254_d|func_111286_b|m_92547_)$/;
  const SESSION_CLASS = /^(L?net[./]minecraft[./](class_320|client[./]User|(client[./])?util[./]Session);?)$/;
  const REFLECTION = /^java\/lang\/(Class\.get(Declared)?(Method|Field)s?|reflect\/(Method\.invoke|Field\.get)|invoke\/MethodHandles\$Lookup\.find\w+)$/;

  const TOOLS = /\b(wireshark|tcpview|fiddler|httpdebugger(?:ui|svc)|processhacker|x64dbg|ollydbg|vbox(?:tray|service)|vmtoolsd|vmusrvc|vmsrvc|prl_(?:cc|tools))\b/gi;

  const IP_URL = /https?:\/\/(\d{1,3}(?:\.\d{1,3}){3})(?=[:/]|$)/;
  const PRIVATE_IP = /^(0\.|10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/;
  const BROWSER = [/\bLogin Data\b/, /\bcookies\.sqlite\b/, /\blogins\.json\b/, /\bkey4\.db\b/, /\bLocal State\b/, /\bWeb Data\b/, /Network[\\/]+Cookies\b/];

  // Never repeat a working secret in a report.
  const clean = (text) => text
    .replace(/(api\/webhooks\/\d{1,6})[\w/-]*/gi, '$1…')
    .replace(/(api\.telegram\.org\/bot\d{0,4})[\w:-]*/gi, '$1…')
    .replace(/[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, ' ')
    .slice(0, 240);

  function inspectAddresses(path, text, report) {
    for (const [rule, pattern] of [
      ['discord-webhook', /[\w:/.-]{0,40}discord(app)?\.com\/api\/(v\d+\/)?webhooks[\w/-]*/i],
      ['telegram-bot', /[\w:/.-]{0,40}api\.telegram\.org\/bot[\w:/-]*/i],
    ]) {
      const evidence = pattern.exec(text)?.[0];
      if (!evidence) continue;
      report.exfil ??= { path, evidence };
      report.add(rule, path, evidence);
    }
  }

  function inspectClass(path, parsed, report) {
    const add = (rule, evidence) => report.add(rule, path, evidence);
    const texts = [...parsed.strings];
    if (parsed.damaged) add('unreadable', 'damaged code');
    const keys = parsed.strings.filter((s) => s.length >= 2 && s.length <= 64).slice(0, 300);
    for (const values of parsed.arrays) {
      const text = decodeArray(values, keys);
      if (text) { add('hidden-text', text); texts.push(text); }
    }
    for (const pieces of parsed.built) {
      let text = pieces.join('');
      if (pieces.whole) {
        if (texts.some((t) => t.length >= 8 && text.includes(t) && TELLING.test(t))) continue;
        text = /[\x21-\x7e]*/.exec(text.slice(Math.max(0, text.search(TELLING))))[0];
      }
      if (!TELLING.test(text) || pieces.some((p) => TELLING.test(p))) continue;
      // Joining a few words is normal. Joining single letters is not.
      if (pieces.length >= 6 && text.length / pieces.length <= 2) add('hidden-text', text);
      texts.push(text);
    }
    for (const string of parsed.strings) {
      const text = decodeString(string, keys);
      if (!text) continue;
      // Minecraft itself stores player skins as Base64 with an address on its own server.
      if (TELLING.test(text.replace(/https?:\/\/textures\.minecraft\.net\//g, ''))) add('hidden-text', text);
      texts.push(text);
    }

    // A class can also be used by its name, without a direct reference.
    const reflection = parsed.refs.find((r) => REFLECTION.test(r));
    const named = (pattern) => {
      const text = reflection && texts.find((t) => pattern.test(t));
      return text ? `"${text}" + ${reflection}` : undefined;
    };
    const network = parsed.refs.find((r) => NETWORK.test(r)) ?? named(/^java[./]net[./](URL|HttpURLConnection|Socket|http[./]HttpClient)$/);
    const runs = parsed.refs.find((r) => RUNS.test(r)) ?? named(/^java[./]lang[./](Runtime|ProcessBuilder)$/);
    const loads = parsed.refs.find((r) => LOADS.test(r)) ?? named(/^java[./]net[./]URLClassLoader$/);
    const direct = parsed.refs.find((r) => TOKEN.test(r));
    const lookup = !direct && reflection
      && (texts.find((t) => TOKEN_NAME.test(t)) ?? (texts.some((t) => SESSION_CLASS.test(t)) && texts.find((t) => /^(getAccessToken|getSessionId|accessToken)$/.test(t))));
    const token = direct ?? (lookup || undefined);

    if (network) report.network ??= { path, evidence: network };
    if (runs) add('runs-programs', runs);
    if (loads) add('loads-code', loads);
    if (token) { report.token ??= { path, evidence: token }; add(direct ? 'session-token' : 'session-token-reflection', token); }
    // Addresses help people judge a finding. They never lower its level, because a stealer could add a trusted one as a decoy.
    const hosts = [...new Set(texts.flatMap((t) => Array.from(t.matchAll(/https?:\/\/([\w.-]+)/gi), (m) => m[1].toLowerCase())))];
    const seen = hosts.length ? ` [${hosts.slice(0, 3).join(', ')}${hosts.length > 3 ? ', …' : ''}]` : '';
    if (token && network) add('session-token-network-class', `${token} + ${network}${seen}`);
    if (runs && network) add('download-and-run', `${network} + ${runs}${seen}`);
    if (loads && network) add('remote-code', `${network} + ${loads}${seen}`);
    if (parsed.refs.includes('java/awt/Robot.createScreenCapture')) add('screen-capture', 'java/awt/Robot.createScreenCapture');

    const tools = new Set(texts.flatMap((t) => Array.from(t.matchAll(TOOLS), (m) => m[1].toLowerCase())));
    if (tools.size >= 2) add('analysis-check', [...tools].join(', '));
    // A method that starts with "return" checks nothing.
    if (parsed.parents.some((p) => /^javax\/net\/ssl\/X509(Extended)?TrustManager$/.test(p))
      && parsed.methods.some((m) => m.name === 'checkServerTrusted' && m.first === 177)) add('tls-check-off', 'checkServerTrusted');
    const infected = parsed.methods.find((m) => /^_[0-9a-f]{32}$/.test(m.name) && m.type === '()V');
    if (infected) add('fractureiser-name', infected.name);

    for (const text of texts) {
      if (/application\/dns-(message|json)|\/dns-query\b/i.test(text)) add('hidden-dns', text);
      inspectAddresses(path, text, report);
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

  const ORDINARY = /\.(png|jpe?g|gif|webp|ico|svg|ogg|wav|mp3|ttf|otf|txt|md|json5?|lang|mcmeta|properties|toml|ya?ml|cfg|conf|xml|html?|css|csv|nbt|[fv]sh|glsl|obj|mtl)$/i;
  const NATIVE = /\.(dll|so|dylib|jnilib)$/i;

  function identify(head) {
    if (head.length < 8) return null;
    const view = new DataView(head.buffer, head.byteOffset, head.byteLength);
    const magic = view.getUint32(0);
    // macOS programs share this number, but have a small value where Java keeps its version.
    if (magic === 0xcafebabe && view.getUint16(6) >= 45) return 'class';
    if (magic === 0x504b0304) return 'zip';
    if (view.getUint16(0) === 0x4d5a && head.length >= 64) {
      const at = view.getUint32(60, true);
      if (at + 4 <= head.length && view.getUint32(at) === 0x50450000) return 'program';
    }
    return null;
  }

  async function walk(bytes, prefix, depth, budget, report) {
    const { view, entries } = listZip(bytes);
    let steps = 0;
    // The encryption mark can be false, so it is reported and the file is still read.
    for (const entry of entries) if (entry.flags & 1) report.add('unreadable', prefix + entry.name, 'marked as encrypted');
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
      try {
        if (!isClass && !isJar && !isInfo) {
          const head = await peekEntry(bytes, view, entry);
          const kind = identify(head);
          // An address can also be kept in a settings file. Files with zero bytes are not text.
          if (!kind && head.length && !head.subarray(0, 1024).includes(0) && entry.packed <= LIMITS.textBytes) {
            inspectAddresses(path, utf8.decode(await readEntry(bytes, view, entry, budget)), report);
          }
          const rule = ORDINARY.test(name) ? 'disguised-file' : 'unusual-code-file';
          if (kind === 'program' && !isScript && !NATIVE.test(name)) report.add(rule, path, 'Windows program');
          if (kind === 'class') {
            report.add(rule, path, 'Java class');
            const parsed = parseClass(await readEntry(bytes, view, entry, budget));
            report.classes++;
            inspectClass(path, parsed, report);
          } else if (kind === 'zip') {
            if (depth + 1 > LIMITS.depth) throw new Error('too many nested jars');
            await walk(await readEntry(bytes, view, entry, budget), `${path}!/`, depth + 1, budget, report);
          }
          continue;
        }
        const data = await readEntry(bytes, view, entry, budget);
        if (isInfo) {
          report.mod ??= readModInfo(name, data);
          inspectAddresses(path, utf8.decode(data), report);
        }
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
