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
    'remote-control': {
      level: 'critical',
      en: ['Can watch or control the computer', 'The mod has several abilities that remote access malware (RAT) uses, together with network access.'],
      tr: ['Bilgisayarı izleyebilir veya yönetebilir', 'Modda uzaktan erişim zararlılarının (RAT) kullandığı birkaç yetenek ve ağ erişimi bir arada.'],
    },
    'disables-protection': {
      level: 'critical',
      en: ['Turns off virus protection', 'The mod names commands that switch off Windows protection or hide files from it.'],
      tr: ['Virüs korumasını kapatıyor', 'Modda Windows korumasını kapatan veya dosyaları ondan gizleyen komutlar var.'],
    },
    'remote-shell': {
      level: 'high',
      en: ['Can run commands sent from outside', 'The same class opens a direct connection, starts programs and reads what they print. A remote shell works this way.'],
      tr: ['Dışarıdan gelen komutları çalıştırabilir', 'Aynı sınıf doğrudan bağlantı açıyor, program başlatıyor ve programın yazdıklarını okuyor. Uzaktan komut araçları böyle çalışır.'],
    },
    'hidden-command': {
      level: 'high',
      en: ['Runs a hidden command', 'The mod prepares a PowerShell command without a window or with its content encoded.'],
      tr: ['Gizli komut çalıştırıyor', 'Mod, penceresi görünmeyen veya içeriği kodlanmış bir PowerShell komutu hazırlıyor.'],
    },
    'locked-code': {
      level: 'high',
      en: ['Decrypts and loads hidden code', 'The same class decrypts data and loads code. The hidden code itself could not be checked.'],
      tr: ['Şifreli kodu açıp yüklüyor', 'Aynı sınıf hem şifre çözüyor hem kod yüklüyor. Gizlenen kodun kendisi kontrol edilemedi.'],
    },
    'encrypted-text-risk': {
      level: 'high',
      en: ['Hides its text next to risky abilities', 'Most text in this class is encrypted and could not be read, and the class can use the network, start programs, load code or read the session token.'],
      tr: ['Riskli bir yerde yazılarını gizliyor', 'Bu sınıftaki yazıların çoğu şifreli ve okunamadı. Sınıf ağa bağlanabiliyor, program başlatabiliyor, kod yükleyebiliyor veya oturum anahtarını okuyabiliyor.'],
    },
    'encrypted-text': {
      level: 'medium',
      en: ['Most text is encrypted', 'The text in this class could not be read. Some paid mods do this too, but it also hides harmful code.'],
      tr: ['Yazıların çoğu şifreli', 'Bu sınıftaki yazılar okunamadı. Bazı ücretli modlar da bunu yapar ama zararlı kod da böyle gizlenir.'],
    },
    'wallets': {
      level: 'high',
      en: ['Looks for crypto wallets', 'The mod names files or browser add-ons where crypto wallets keep their data.'],
      tr: ['Kripto cüzdanlarını arıyor', 'Modda kripto cüzdanlarının verilerini sakladığı dosyaların veya tarayıcı eklentilerinin adları var.'],
    },
    'app-accounts': {
      level: 'high',
      en: ['Looks for other accounts', 'The mod names files where Telegram or Steam keep the signed-in account.'],
      tr: ['Başka hesapları arıyor', 'Modda Telegram veya Steam hesabının oturum dosyalarının adları var.'],
    },
    'windows-secrets': {
      level: 'high',
      en: ['Opens passwords saved in Windows', 'The mod uses the Windows function that unlocks saved passwords and cookies.'],
      tr: ['Windows\'un sakladığı şifreleri açıyor', 'Mod, kayıtlı şifreleri ve çerezleri açan Windows işlevini kullanıyor.'],
    },
    'clipboard-address': {
      level: 'high',
      en: ['May replace copied wallet addresses', 'The same class reads and changes the clipboard and contains a wallet address.'],
      tr: ['Kopyalanan cüzdan adresini değiştirebilir', 'Aynı sınıf panoyu okuyup değiştiriyor ve içinde bir cüzdan adresi var.'],
    },
    'changes-jars': {
      level: 'medium',
      en: ['May change other mods', 'The same class lists folders, opens jar files and writes jar files. Malware such as fractureiser spread this way.'],
      tr: ['Başka modları değiştirebilir', 'Aynı sınıf klasörleri geziyor, jar dosyalarını açıyor ve jar yazıyor. fractureiser gibi zararlılar böyle yayıldı.'],
    },
    'launch-token': {
      level: 'high',
      en: ['Reads the session token from the start command', 'The mod looks for the session token in the command that started the game.'],
      tr: ['Oturum anahtarını başlatma komutundan okuyor', 'Mod, oturum anahtarını oyunu başlatan komutun içinde arıyor.'],
    },
    'many-signs': {
      level: 'high',
      en: ['Several signs together', 'Each of these findings can have a normal reason, but so many in one mod are unusual.'],
      tr: ['Birçok belirti bir arada', 'Bu bulguların her birinin normal bir nedeni olabilir ama hepsinin tek modda olması alışılmadık.'],
    },
    'starts-java': {
      level: 'medium',
      en: ['Starts a separate Java program', 'The mod can start another Java program that keeps running after the game closes.'],
      tr: ['Ayrı bir Java programı başlatıyor', 'Mod, oyun kapandıktan sonra da çalışabilen başka bir Java programı başlatabiliyor.'],
    },
    'key-reading': {
      level: 'medium',
      en: ['Can read keys outside the game', 'The mod uses a function that can see keys pressed in other programs.'],
      tr: ['Oyun dışındaki tuşları okuyabilir', 'Mod, başka programlarda basılan tuşları da görebilen bir işlev kullanıyor.'],
    },
    'camera': {
      level: 'medium',
      en: ['Can use the camera', 'The mod uses a library that takes pictures with the camera.'],
      tr: ['Kamerayı kullanabilir', 'Mod, kamerayla görüntü alan bir kütüphane kullanıyor.'],
    },
    'remote-code-linked': {
      level: 'medium',
      en: ['Network access next to code loading', 'A class with network access directly uses another class that loads code. Together they can run code from the internet.'],
      tr: ['Ağ erişimi ile kod yükleme yan yana', 'Ağa bağlanan bir sınıf, kod yükleyen başka bir sınıfı doğrudan kullanıyor. İkisi birlikte internetten gelen kodu çalıştırabilir.'],
    },
    'upload-site': {
      level: 'medium',
      en: ['Address of a file sharing service', 'Stealers often send stolen files to services like this one.'],
      tr: ['Dosya paylaşım sitesi adresi', 'Hırsız yazılımlar çaldıkları dosyaları sık sık böyle sitelere yükler.'],
    },
    'tunnel': {
      level: 'medium',
      en: ['Address of a tunnel service', 'These services can hide who is on the other side of a connection.'],
      tr: ['Tünel hizmeti adresi', 'Bu hizmetler bağlantının diğer ucunda kimin olduğunu gizleyebilir.'],
    },
    'input-control': {
      level: 'low',
      en: ['Can move the mouse or press keys', 'The mod can control the mouse or keyboard for other programs too.'],
      tr: ['Fareyi veya klavyeyi oynatabilir', 'Mod, başka programlarda da fareyi veya klavyeyi kullanabilir.'],
    },
    'microphone': {
      level: 'low',
      en: ['Can use the microphone', 'Voice chat mods need this. Other mods rarely do.'],
      tr: ['Mikrofonu kullanabilir', 'Sesli sohbet modlarına bu gerekir. Diğer modlara nadiren gerekir.'],
    },
    'ip-lookup': {
      level: 'low',
      en: ['Asks for your internet address', 'The mod uses a service that shows the internet address or location of this computer.'],
      tr: ['İnternet adresini soruyor', 'Mod, bu bilgisayarın internet adresini veya konumunu gösteren bir hizmet kullanıyor.'],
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

  // Java writes zero and characters above 0xffff in its own way, and encrypted text is full of them.
  function readText(bytes) {
    if (!bytes.includes(0xc0) && !bytes.includes(0xed)) return utf8.decode(bytes);
    let text = '';
    for (let i = 0; i < bytes.length;) {
      const a = bytes[i];
      if (a < 0x80) { text += String.fromCharCode(a); i++; }
      else if (a < 0xe0) { text += String.fromCharCode(((a & 0x1f) << 6) | (bytes[i + 1] & 0x3f)); i += 2; }
      else { text += String.fromCharCode(((a & 0x0f) << 12) | ((bytes[i + 1] & 0x3f) << 6) | (bytes[i + 2] & 0x3f)); i += 3; }
    }
    return text;
  }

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
          pool[i] = readText(bytes.subarray(at + 3, at + 3 + length));
          at += 3 + length;
          break;
        }
        case 3: pool[i] = { tag, value: view.getInt32(at + 1) }; at += 5; break;
        case 4: at += 5; break;
        case 5: case 6: pool[i] = { tag, value: view.getBigInt64(at + 1) }; at += 9; i++; break;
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

    const name = pool[pool[view.getUint16(at + 2)]?.a];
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
        const method = { name: pool[view.getUint16(at + 2)], type: pool[view.getUint16(at + 4)], first: -1, start: 0, end: 0 };
        if (kind === 1) methods.push(method);
        at += 8;
        for (let a = 0; a < attributes; a++) {
          const label = pool[view.getUint16(at)];
          const length = view.getUint32(at + 2);
          if (kind === 1 && label === 'Code') {
            const code = at + 14;
            method.first = bytes[code];
            method.start = code;
            method.end = code + view.getUint32(at + 10);
          }
          at += 6 + length;
        }
      }
    }
    // Newer Java versions join text with a pattern that is kept at the end of the class.
    const joins = [];
    try {
      for (let left = view.getUint16(at), p = at + 2; left > 0; left--) {
        const next = p + 6 + view.getUint32(p + 2);
        if (pool[view.getUint16(p)] === 'BootstrapMethods') {
          p += 8;
          while (p < next) {
            const count = view.getUint16(p + 2);
            joins.push(Array.from({ length: count }, (_, i) => pool[view.getUint16(p + 4 + i * 2)]));
            p += 4 + count * 2;
          }
        }
        p = next;
      }
    } catch { /* only needed to join text */ }
    return { joins, name, bytes, view, pool, strings, refs, parents, methods };
  }

  const MATH = {
    96: (a, b) => (a + b) | 0, 100: (a, b) => (a - b) | 0, 104: Math.imul, 120: (a, b) => a << b, 122: (a, b) => a >> b,
    124: (a, b) => (a >>> b) | 0, 126: (a, b) => a & b, 128: (a, b) => a | b, 130: (a, b) => a ^ b,
  };
  const CASTS = { 116: (a) => -a | 0, 145: (a) => (a << 24) >> 24, 146: (a) => a & 0xffff, 147: (a) => (a << 16) >> 16 };

  // Finds number and char arrays filled with constants, and text joined from constant pieces.
  // Calls to a text decoding method of the same jar are worked out by the decoder below.
  function readCode(parsed, method, decoder, { arrays: out, built, decoded }) {
    const { bytes, view, pool } = parsed;
    const { start, end } = method;
    const caller = [parsed.name.replaceAll('/', '.'), method.name];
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
      } else if (op === 20) {
        const item = pool[view.getUint16(at + 1)];
        push(item?.tag === 5 ? item.value : undefined);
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
      else if (op >= 182 && op <= 184 && decoder.classes.has(pool[pool[pool[view.getUint16(at + 1)]?.a]?.a])) {
        const ref = pool[view.getUint16(at + 1)];
        const name = pool[pool[ref.b]?.a];
        const type = pool[pool[ref.b]?.b];
        const count = readTypes(type).args.length;
        const args = count ? stack.slice(-count) : [];
        let text;
        if (count && args.length === count && args.every((a) => a !== undefined) && args.some((a) => typeof a !== 'object')) {
          text = decoder.call(pool[pool[ref.a].a], name, type, op === 184 ? undefined : UNKNOWN, args, caller);
          if (text !== undefined) decoded.push({ text, from: args.filter((a) => typeof a === 'string') });
        }
        stack = [text];
      } else if (op === 182) {
        const ref = pool[view.getUint16(at + 1)];
        const type = pool[ref?.b];
        const constant = stack.pop();
        const call = `${pool[pool[ref?.a]?.a]}.${pool[type?.a]}${pool[type?.b]}`;
        if (/^java\/lang\/String(Builder|Buffer)\.append\(C\)/.test(call) && typeof constant === 'number') pieces.push(String.fromCharCode(constant & 0xffff));
        else if (/^java\/lang\/String(Builder|Buffer)\.append\(Ljava\/lang\/String;\)/.test(call) && typeof constant === 'string') pieces.push(constant);
        else join();
        stack = [];
      } else if (op !== 0 && op !== 192) stack = [];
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

  // ---------------------------------------------------------------- text decoding methods

  // Many harmful mods hide every text and decode it with a method of their own. This works out the result of
  // such a method step by step. It is a calculator, not Java: it only knows numbers, arrays and text, so it has
  // no way to reach files, programs or the network. Anything it does not know becomes UNKNOWN.
  const UNKNOWN = { unknown: 1 };
  const UNKNOWN_WIDE = { unknown: 2 };
  const isUnknown = (v) => v === UNKNOWN || v === UNKNOWN_WIDE;
  const isWide = (v) => typeof v === 'bigint' || v === UNKNOWN_WIDE;
  const STEPS = { call: 60000, jar: 6000000, depth: 12, array: 65536, text: 65536 };

  function readTypes(descriptor) {
    const end = descriptor.lastIndexOf(')');
    return { args: descriptor.slice(1, end).match(/\[*(L[^;]*;|[A-Z])/g) ?? [], result: descriptor.slice(end + 1) };
  }
  const unknownOf = (type) => (type === 'J' || type === 'D' ? UNKNOWN_WIDE : UNKNOWN);
  const emptyOf = (type) => (type === 'J' ? 0n : type === 'D' ? UNKNOWN_WIDE : /^[IZBCS]$/.test(type) ? 0 : type === 'F' ? UNKNOWN : null);

  const INT_MATH = {
    ...MATH, 108: (a, b) => (a / b) | 0, 112: (a, b) => (a % b) | 0,
  };
  const LONG_MATH = {
    97: (a, b) => a + b, 101: (a, b) => a - b, 105: (a, b) => a * b, 109: (a, b) => a / b, 113: (a, b) => a % b,
    127: (a, b) => a & b, 129: (a, b) => a | b, 131: (a, b) => a ^ b,
  };
  const long = (v) => BigInt.asIntN(64, v);
  const COMPARE = [(a, b) => a === b, (a, b) => a !== b, (a, b) => a < b, (a, b) => a >= b, (a, b) => a > b, (a, b) => a <= b];

  function hashText(text) {
    let hash = 0;
    for (let i = 0; i < text.length; i++) hash = (Math.imul(hash, 31) + text.charCodeAt(i)) | 0;
    return hash;
  }
  const fromCodes = (codes) => {
    let text = '';
    for (let i = 0; i < codes.length; i += 4096) text += String.fromCharCode(...codes.slice(i, i + 4096));
    return text;
  };
  const codesOf = (text) => Array.from({ length: text.length }, (_, i) => text.charCodeAt(i));
  const toBytes = (text, charset) => (charset === 'latin1' ? codesOf(text).map((c) => (c > 255 ? 63 : (c << 24) >> 24)) : Array.from(new TextEncoder().encode(text), (b) => (b << 24) >> 24));
  const fromBytes = (list, charset) => (charset === 'latin1' ? fromCodes(list.map((b) => b & 255)) : utf8Text.decode(Uint8Array.from(list)));
  const utf8Text = new TextDecoder('utf-8', { ignoreBOM: true });
  const charsetOf = (v) => (/8859|latin|ascii/i.test(typeof v === 'string' ? v : v?.charset ?? '') ? 'latin1' : 'utf8');
  const array = (type, items) => ({ type, items });

  // The few Java library methods that decoders use. Returning undefined means "not known".
  function library(owner, name, types, self, args, frames) {
    if (owner === 'java/lang/String') {
      if (name === 'valueOf' || name === 'copyValueOf') {
        const [v, from, count] = args;
        if (types[0] === '[C') return fromCodes(count === undefined ? v.items : v.items.slice(from, from + count));
        if (types[0] === 'C') return String.fromCharCode(v);
        if (types[0] === 'I' || types[0] === 'J') return String(v);
        return typeof v === 'string' ? v : v?.text;
      }
      const at = args[0];
      switch (name) {
        case 'length': return self.length;
        case 'isEmpty': return +(self.length === 0);
        case 'charAt': if (!(at >= 0 && at < self.length)) throw new Error('index'); return self.charCodeAt(at);
        case 'toCharArray': return array('C', codesOf(self));
        case 'getBytes': return array('B', toBytes(self, charsetOf(at)));
        case 'substring': return self.substring(at, args[1]);
        case 'intern': case 'toString': return self;
        case 'concat': return self.length + at.length > STEPS.text ? undefined : self + at;
        case 'trim': case 'strip': return self.trim();
        case 'hashCode': return hashText(self);
        case 'equals': return +(self === at);
        case 'startsWith': return args.length === 1 ? +self.startsWith(at) : undefined;
        case 'endsWith': return +self.endsWith(at);
        case 'contains': return typeof at === 'string' ? +self.includes(at) : undefined;
        case 'toLowerCase': return self.toLowerCase();
        case 'toUpperCase': return self.toUpperCase();
        case 'indexOf': return self.indexOf(typeof at === 'number' ? String.fromCharCode(at) : at, args[1]);
        case 'replace':
          if ((self.length + 1) * (args[1].length || 1) > 1e6) return undefined;
          return self.replaceAll(...args.map((a) => (typeof a === 'number' ? String.fromCharCode(a) : a)).map((a, i) => (i ? () => a : a)));
        default: return undefined;
      }
    }
    if (/^java\/lang\/String(Builder|Buffer)$/.test(owner)) {
      const word = (v, type) => (type === 'C' ? String.fromCharCode(v) : type === '[C' ? fromCodes(v.items) : typeof v === 'object' && v ? v.text : String(v));
      switch (name) {
        case 'append': case 'insert': {
          const piece = word(args.at(-1), types.at(-1));
          if (piece === undefined || (name === 'append' && args.length > 1) || /[ZFD]/.test(types.at(-1)[0])) return undefined;
          if (self.text.length + piece.length > STEPS.text) throw new Error('too long');
          self.text = name === 'append' ? self.text + piece : self.text.slice(0, args[0]) + piece + self.text.slice(args[0]);
          return self;
        }
        case 'toString': return self.text;
        case 'length': return self.text.length;
        case 'charAt': return self.text.charCodeAt(args[0]);
        case 'reverse': self.text = fromCodes(codesOf(self.text).reverse()); return self;
        case 'setCharAt': self.text = self.text.slice(0, args[0]) + String.fromCharCode(args[1]) + self.text.slice(args[0] + 1); return null;
        case 'deleteCharAt': self.text = self.text.slice(0, args[0]) + self.text.slice(args[0] + 1); return self;
        case 'setLength': self.text = self.text.slice(0, args[0]); return null;
        default: return undefined;
      }
    }
    switch (`${owner}.${name}`) {
      case 'java/lang/Integer.parseInt': {
        const value = parseInt(args[0], args[1] ?? 10);
        return Number.isNaN(value) ? undefined : value | 0;
      }
      case 'java/lang/Integer.valueOf': case 'java/lang/Character.valueOf': case 'java/lang/Byte.valueOf':
        return typeof args[0] === 'number' ? { box: args[0] } : undefined;
      case 'java/lang/Integer.intValue': case 'java/lang/Character.charValue': case 'java/lang/Byte.byteValue': return self.box;
      case 'java/lang/Math.abs': return typeof args[0] === 'number' ? Math.abs(args[0]) | 0 : undefined;
      case 'java/lang/Math.min': return typeof args[0] === 'number' ? Math.min(...args) : undefined;
      case 'java/lang/Math.max': return typeof args[0] === 'number' ? Math.max(...args) : undefined;
      case 'java/lang/System.arraycopy': {
        const [from, start, to, target, count] = args;
        if (start < 0 || target < 0 || count < 0 || start + count > from.items.length || target + count > to.items.length) throw new Error('index');
        const part = from.items.slice(start, start + count);
        for (let i = 0; i < count; i++) to.items[target + i] = part[i];
        return null;
      }
      case 'java/util/Arrays.copyOf': case 'java/util/Arrays.copyOfRange': {
        const [from, a, b] = args;
        const [start, stop] = name === 'copyOf' ? [0, a] : [a, b];
        if (stop - start > STEPS.array || stop < start) throw new Error('size');
        return array(from.type, Array.from({ length: stop - start }, (_, i) => from.items[start + i] ?? emptyOf(from.type)));
      }
      case 'java/util/Base64.getDecoder': case 'java/util/Base64.getUrlDecoder': case 'java/util/Base64.getMimeDecoder': return { base64: true };
      case 'java/util/Base64$Decoder.decode': {
        const text = typeof args[0] === 'string' ? args[0] : fromBytes(args[0].items, 'latin1');
        return array('B', Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/').replace(/\s/g, '')), (c) => (c.charCodeAt(0) << 24) >> 24));
      }
      case 'java/nio/charset/Charset.forName': return { charset: args[0] };
      case 'java/lang/Thread.currentThread': return { thread: true };
      // The first line of a thread's list is the method that makes the list.
      case 'java/lang/Thread.getStackTrace': return array('L', [{ frame: ['java.lang.Thread', 'getStackTrace'] }, ...frames.map((frame) => ({ frame }))]);
      case 'java/lang/StackTraceElement.getClassName': return self.frame[0];
      case 'java/lang/StackTraceElement.getMethodName': return self.frame[1];
      case 'java/lang/Class.getName': return self.className;
      default: break;
    }
    if (name === 'getStackTrace' && self?.thrown) return array('L', self.thrown.map((frame) => ({ frame })));
    return undefined;
  }

  // Runs the calculator on the classes of one jar.
  class Decoder {
    constructor(classes) {
      this.classes = classes;
      this.left = STEPS.jar;
      this.fields = new Map();
      this.started = new Set();
      this.results = new Map();
      this.failed = new Map();
    }

    find(owner, name, type) {
      return this.classes.get(owner)?.methods.find((m) => m.name === name && m.type === type && m.start);
    }

    // The result of a call with known values, or undefined.
    call(owner, name, type, self, args, caller) {
      const method = this.find(owner, name, type);
      if (!method || !/^(Ljava\/lang\/(String|Object|CharSequence);|\[C)$/.test(readTypes(type).result)) return undefined;
      const target = `${owner}.${name}${type}`;
      if ((this.failed.get(target) ?? 0) >= 6 || this.left <= 0) return undefined;
      const id = `${target}|${caller.join('.')}|${args.map(String).join('|')}`;
      if (this.results.has(id)) return this.results.get(id);
      let result;
      try {
        this.start(owner);
        this.budget = STEPS.call;
        const value = this.run(owner, method, self === undefined ? args : [self, ...args], [caller]);
        result = typeof value === 'string' ? value : value?.type === 'C' && value.items.every((c) => typeof c === 'number') ? fromCodes(value.items) : undefined;
      } catch { /* not a method it can work out */ }
      if (result === undefined) this.failed.set(target, (this.failed.get(target) ?? 0) + 1);
      this.results.set(id, result);
      return result;
    }

    // Works out the start code of a class, which often fills a table of texts. Returns the texts it made.
    start(owner) {
      if (this.started.has(owner)) return;
      this.started.add(owner);
      const method = this.find(owner, '<clinit>', '()V');
      const before = this.budget;
      this.budget = STEPS.call;
      const made = this.made;
      this.made = [];
      if (method && this.left > 0) try { this.run(owner, method, [], []); } catch { /* the texts made so far still count */ }
      this.classes.get(owner).startTexts = this.made;
      this.made = made;
      this.budget = before;
    }

    // Large values cost more, so a harmful file cannot keep the scan busy or fill the memory.
    spend(amount) {
      this.budget -= amount;
      this.left -= amount;
      if (this.budget < 0 || this.left < 0) throw new Error('too long');
    }

    make(text) {
      if (text.length > STEPS.text) throw new Error('too long');
      if (this.made && text.length >= 4 && this.made.length < 4000) this.made.push(text);
      return text;
    }

    run(owner, method, args, callers) {
      if (callers.length > STEPS.depth) throw new Error('too deep');
      const { bytes, view, pool, joins } = this.classes.get(owner);
      const frames = [[owner.replaceAll('/', '.'), method.name], ...callers];
      const locals = [];
      for (const arg of args) { locals.push(arg); if (isWide(arg)) locals.push(undefined); }
      const stack = [];
      const pop = () => { if (!stack.length) throw new Error('empty'); return stack.pop(); };
      const { start, end } = method;
      const truth = (v) => { if (isUnknown(v)) throw new Error('unknown branch'); return v; };
      const size = (n) => { if (!(n >= 0 && n <= STEPS.array)) throw new Error('size'); return n; };
      let at = start;
      while (at < end) {
        this.spend(1);
        const op = bytes[at];
        const u2 = () => view.getUint16(at + 1);
        const jump = () => { at += view.getInt16(at + 1); };
        if (op === 0) at++;
        else if (op === 1) { stack.push(null); at++; }
        else if (op <= 8) { stack.push(op - 3); at++; }
        else if (op <= 10) { stack.push(BigInt(op - 9)); at++; }
        else if (op <= 15) { stack.push(op >= 14 ? UNKNOWN_WIDE : UNKNOWN); at++; }
        else if (op === 16) { stack.push(view.getInt8(at + 1)); at += 2; }
        else if (op === 17) { stack.push(view.getInt16(at + 1)); at += 3; }
        else if (op <= 20) {
          const item = pool[op === 18 ? bytes[at + 1] : u2()];
          if (op === 20) stack.push(item?.tag === 5 ? item.value : UNKNOWN_WIDE);
          else if (item?.tag === 3) stack.push(item.value);
          else if (item?.tag === 8) stack.push(pool[item.a]);
          else if (item?.tag === 7) stack.push({ className: pool[item.a].replaceAll('/', '.') });
          else stack.push(UNKNOWN);
          at += op === 18 ? 2 : 3;
        } else if (op <= 25) { stack.push(locals[bytes[at + 1]] ?? null); at += 2; }
        else if (op <= 45) { stack.push(locals[(op - 26) % 4] ?? null); at++; }
        else if (op <= 53) {
          const index = pop();
          const from = pop();
          const wide = op === 47 || op === 49;
          if (isUnknown(from) || isUnknown(index)) stack.push(wide ? UNKNOWN_WIDE : UNKNOWN);
          else if (!from || !(index >= 0 && index < from.items.length)) throw new Error('index');
          else stack.push(from.items[index]);
          at++;
        } else if (op <= 58) { locals[bytes[at + 1]] = pop(); at += 2; }
        else if (op <= 78) { locals[(op - 59) % 4] = pop(); at++; }
        else if (op <= 86) {
          let value = pop();
          const index = pop();
          const into = pop();
          if (!isUnknown(into)) {
            if (isUnknown(index) || !into || !(index >= 0 && index < into.items.length)) throw new Error('index');
            if (typeof value === 'number') value = op === 84 ? (value << 24) >> 24 : op === 85 ? value & 0xffff : op === 86 ? (value << 16) >> 16 : value;
            into.items[index] = value;
          }
          at++;
        } else if (op === 87) { pop(); at++; }
        else if (op === 88) { if (!isWide(pop())) pop(); at++; }
        else if (op === 89) { const a = pop(); stack.push(a, a); at++; }
        else if (op === 90) { const a = pop(); const b = pop(); stack.push(a, b, a); at++; }
        else if (op === 91) {
          const a = pop(); const b = pop();
          if (isWide(b)) stack.push(a, b, a); else { const c = pop(); stack.push(a, c, b, a); }
          at++;
        } else if (op === 92) {
          const a = pop();
          if (isWide(a)) stack.push(a, a); else { const b = pop(); stack.push(b, a, b, a); }
          at++;
        } else if (op === 93) {
          const a = pop(); const b = pop();
          if (isWide(a)) stack.push(a, b, a); else { const c = pop(); stack.push(b, a, c, b, a); }
          at++;
        } else if (op === 95) { const a = pop(); const b = pop(); stack.push(a, b); at++; }
        else if (INT_MATH[op]) {
          const b = pop(); const a = pop();
          if (isUnknown(a) || isUnknown(b)) stack.push(UNKNOWN);
          else { if (b === 0 && (op === 108 || op === 112)) throw new Error('zero'); stack.push(INT_MATH[op](a, b)); }
          at++;
        } else if (LONG_MATH[op]) {
          const b = pop(); const a = pop();
          stack.push(isUnknown(a) || isUnknown(b) ? UNKNOWN_WIDE : long(LONG_MATH[op](a, b)));
          at++;
        } else if (op === 121 || op === 123 || op === 125) {
          const b = pop(); const a = pop();
          if (isUnknown(a) || isUnknown(b)) stack.push(UNKNOWN_WIDE);
          else { const by = BigInt(b & 63); stack.push(long(op === 121 ? a << by : op === 123 ? a >> by : BigInt.asUintN(64, a) >> by)); }
          at++;
        } else if (op >= 98 && op <= 119 && op !== 116 && op !== 117) {
          pop(); if (op < 118) pop();
          stack.push(op % 4 === 3 ? UNKNOWN_WIDE : UNKNOWN);
          at++;
        } else if (CASTS[op]) { const a = pop(); stack.push(isUnknown(a) ? a : CASTS[op](a)); at++; }
        else if (op === 117) { const a = pop(); stack.push(isUnknown(a) ? a : long(-a)); at++; }
        else if (op === 132) {
          const i = bytes[at + 1];
          if (!isUnknown(locals[i])) locals[i] = (locals[i] + view.getInt8(at + 2)) | 0;
          at += 3;
        } else if (op === 133) { const a = pop(); stack.push(isUnknown(a) ? UNKNOWN_WIDE : BigInt(a)); at++; }
        else if (op === 136) { const a = pop(); stack.push(isUnknown(a) ? UNKNOWN : Number(BigInt.asIntN(32, a))); at++; }
        else if (op >= 134 && op <= 144) { pop(); stack.push([135, 138, 140, 141, 143].includes(op) ? UNKNOWN_WIDE : UNKNOWN); at++; }
        else if (op === 148) { const b = pop(); const a = pop(); stack.push(isUnknown(a) || isUnknown(b) ? UNKNOWN : a < b ? -1 : +(a > b)); at++; }
        else if (op >= 149 && op <= 152) { pop(); pop(); stack.push(UNKNOWN); at++; }
        else if (op >= 153 && op <= 158) { if (COMPARE[op - 153](truth(pop()), 0)) jump(); else at += 3; }
        else if (op >= 159 && op <= 166) {
          const b = truth(pop()); const a = truth(pop());
          if (COMPARE[op >= 165 ? op - 165 : op - 159](a, b)) jump(); else at += 3;
        } else if (op === 167) jump();
        else if (op === 170 || op === 171) {
          const value = truth(pop());
          let p = at + 1;
          p += (4 - ((p - start) % 4)) % 4;
          let to = view.getInt32(p);
          const a = view.getInt32(p + 4);
          if (op === 170) { if (value >= a && value <= view.getInt32(p + 8)) to = view.getInt32(p + 12 + (value - a) * 4); }
          else for (let i = 0; i < a; i++) if (view.getInt32(p + 8 + i * 8) === value) { to = view.getInt32(p + 12 + i * 8); break; }
          at += to;
        } else if (op === 177) return null;
        else if (op >= 172 && op <= 176) return pop();
        else if (op >= 178 && op <= 181) {
          const ref = pool[u2()];
          const holder = pool[pool[ref.a].a];
          const field = pool[ref.b];
          const type = pool[field.b];
          const id = `${holder}.${pool[field.a]}`;
          if (op === 181) { pop(); pop(); }
          else if (op === 180) { pop(); stack.push(unknownOf(type)); }
          else if (op === 179) this.fields.set(id, pop());
          else {
            if (this.classes.has(holder)) this.start(holder);
            stack.push(this.fields.has(id) ? this.fields.get(id) : holder === 'java/nio/charset/StandardCharsets' ? { charset: pool[field.a].replaceAll('_', '-') }
              : this.classes.has(holder) ? emptyOf(type) : unknownOf(type));
          }
          at += 3;
        } else if (op >= 182 && op <= 185) {
          const ref = pool[u2()];
          const holder = pool[pool[ref.a].a];
          const name = pool[pool[ref.b].a];
          const type = pool[pool[ref.b].b];
          const { args: types, result } = readTypes(type);
          const values = types.map(() => pop()).reverse();
          const self = op === 184 ? undefined : pop();
          let value;
          if (this.classes.has(holder)) {
            const target = this.find(holder, name, type);
            if (op === 184) this.start(holder);
            // Methods of objects may be replaced by a subclass, so only static ones are followed.
            value = target && op === 184 ? this.run(holder, target, values, frames) : unknownOf(result);
          } else if (name === '<init>') {
            if (!isUnknown(self)) this.create(self, types, values, frames, stack, locals);
            value = null;
          } else if (values.some(isUnknown) || (op !== 184 && (isUnknown(self) || self === null))) {
            // A known text or array may have been changed in a way that is not known.
            value = unknownOf(result);
            if (self && 'text' in self && /Builder|Buffer/.test(holder)) throw new Error('unknown text');
          } else {
            for (const v of [self, ...values]) this.spend((v?.items?.length ?? v?.text?.length ?? v?.length ?? 0) >> 3);
            value = library(holder, name, types, self, values, frames);
            if (value === undefined) {
              if (self && typeof self === 'object' && 'text' in self) throw new Error('unknown text');
              value = unknownOf(result);
            } else if (typeof value === 'string') this.make(value);
          }
          if (result !== 'V') stack.push(value);
          at += op === 185 ? 5 : 3;
        } else if (op === 186) {
          const item = pool[u2()];
          const { args: types, result } = readTypes(pool[pool[item.b].b]);
          const values = types.map(() => pop()).reverse();
          stack.push(pool[pool[item.b].a] === 'makeConcatWithConstants' ? this.join(joins[item.a], pool, types, values) : unknownOf(result));
          at += 5;
        } else if (op === 187) { stack.push({ made: pool[pool[u2()].a] }); at += 3; }
        else if (op === 188) {
          const type = 'ZCFDBSIJ'[bytes[at + 1] - 4];
          const n = truth(pop());
          this.spend(size(n) >> 3);
          stack.push(array(type, new Array(n).fill(emptyOf(type))));
          at += 2;
        } else if (op === 189) {
          const n = size(truth(pop()));
          this.spend(n >> 3);
          stack.push(array('L', new Array(n).fill(null)));
          at += 3;
        }
        else if (op === 190) { const a = pop(); if (a === null) throw new Error('null'); stack.push(isUnknown(a) ? UNKNOWN : a.items.length); at++; }
        else if (op === 192) at += 3;
        else if (op === 193) { pop(); stack.push(UNKNOWN); at += 3; }
        else if (op === 194 || op === 195) { pop(); at++; }
        else if (op === 198 || op === 199) { if ((truth(pop()) === null) === (op === 198)) jump(); else at += 3; }
        else if (op === 200) at += view.getInt32(at + 1);
        else throw new Error('not supported');
      }
      throw new Error('no return');
    }

    join(pattern, pool, types, values) {
      if (pattern?.[0]?.tag !== 8) return UNKNOWN;
      const words = values.map((v, i) => (types[i] === 'C' ? String.fromCharCode(v) : typeof v === 'string' || /^[ISBJ]$/.test(types[i]) ? String(v) : undefined));
      if (values.some(isUnknown) || words.includes(undefined)) return UNKNOWN;
      if (words.reduce((sum, w) => sum + w.length, 0) > STEPS.text) return UNKNOWN;
      const fixed = pattern.slice(1).map((item) => (item?.tag === 8 ? pool[item.a] : ''));
      return this.make(pool[pattern[0].a].replace(/[\x01\x02]/g, (mark) => (mark === '\x01' ? words : fixed).shift() ?? ''));
    }

    // Fills in an object made with "new".
    create(self, types, values, frames, stack, locals) {
      const kind = self.made;
      if (kind === 'java/lang/String') {
        const [v, a, b] = values;
        let text;
        this.spend((v?.items?.length ?? 0) >> 3);
        if (values.some(isUnknown)) text = UNKNOWN;
        else if (types[0] === '[C') text = fromCodes(types.length === 3 ? v.items.slice(a, a + b) : v.items);
        else if (types[0] === '[B') text = types[1] === 'I' ? fromBytes(v.items.slice(a, a + b), charsetOf(values[3])) : fromBytes(v.items, charsetOf(a));
        else text = types.length ? (typeof v === 'string' ? v : v?.text ?? UNKNOWN) : '';
        if (typeof text === 'string') this.make(text);
        if (text.length > STEPS.text) throw new Error('too long');
        // Text is a plain value here, so every copy of the unfinished object is replaced.
        for (const list of [stack, locals]) for (let i = 0; i < list.length; i++) if (list[i] === self) list[i] = text;
      } else if (/^java\/lang\/String(Builder|Buffer)$/.test(kind)) {
        if (isUnknown(values[0])) throw new Error('unknown text');
        self.text = typeof values[0] === 'string' ? values[0] : '';
      } else if (/^java\/lang\/\w*(Throwable|Exception|Error)$/.test(kind)) self.thrown = frames;
    }
  }

  // ---------------------------------------------------------------- hidden text

  const TELLING = /https?:\/\/[\w.-]+|discord(app)?\.com|api\/webhooks|api\.telegram\.org|java\.net\.URL|URLClassLoader|java\.lang\.(Runtime|ProcessBuilder)\b|powershell|cmd\.exe|CurrentVersion\\Run|leveldb|Login Data|net\.minecraft\.(class_320|client\.(User|util\.Session))|\bmethod_167[45]\b|getAccessToken|\beth_call\b|dns-(query|message)|wireshark|vboxservice/i;
  const printable = (text) => /^[\x09\x0a\x0d\x20-\x7e]+$/.test(text);

  // Base64 that holds neither text nor a known file is probably encrypted.
  function looksSealed(text) {
    if (text.length < 20 || text.length % 4 || !/^[A-Za-z0-9+/]+={0,2}$/.test(text)) return false;
    try { return (atob(text).match(/[^\x09\x0a\x0d\x20-\x7e]/g)?.length ?? 0) / (text.length * 0.75) > 0.3; } catch { return false; }
  }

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

  // Things a remote access tool does. Two of these with network access are reported together.
  const ABILITIES = {
    'screen-capture': [/^java\/awt\/Robot\.createScreenCapture$/],
    'key-reading': [/^(com\/github\/kwhat|org)\/jnativehook\/|\.(GetAsyncKeyState|GetKeyboardState|SetWindowsHookEx[AW]?)$/, /^(GetAsyncKeyState|SetWindowsHookEx[AW]?)$/],
    'camera': [/^com\/github\/sarxos\/webcam\/|^org\/bytedeco\/javacv\/(OpenCV)?FrameGrabber/, /^com[./]github[./]sarxos[./]webcam[./]/],
    'input-control': [/^java\/awt\/Robot\.(mouseMove|mousePress|keyPress)$/],
    'microphone': [/^javax\/sound\/sampled\/(TargetDataLine\.(open|read|start)|AudioSystem\.getTargetDataLine)$/],
  };
  const WALLETS = [/\bnkbihfbeogaeaoehlefnkodbefgpgknn\b/, /\bexodus\.wallet\b/i, /\bElectrum[\\/]+wallets\b/i, /\batomic[\\/]+Local Storage\b/i,
    /\bEthereum[\\/]+keystore\b/i, /\bCoinomi[\\/]+/i, /\bbfnaelmomeimhlpmgjnjophhpkkoljpa\b/, /\bGuarda[\\/]+Local Storage\b/i, /\bwallet\.dat\b/i];

  // Encrypted text is full of characters that do not belong together.
  const SCRIPTS = [/\p{sc=Latin}/u, /\p{sc=Cyrillic}/u, /\p{sc=Greek}/u, /\p{sc=Arabic}|\p{sc=Hebrew}/u, /\p{sc=Han}|\p{sc=Hiragana}|\p{sc=Katakana}/u, /\p{sc=Hangul}/u,
    /\p{sc=Devanagari}|\p{sc=Bengali}|\p{sc=Tamil}|\p{sc=Telugu}/u, /\p{sc=Thai}|\p{sc=Lao}|\p{sc=Khmer}|\p{sc=Myanmar}/u, /\p{sc=Ethiopic}|\p{sc=Canadian_Aboriginal}|\p{sc=Yi}/u];
  function scrambled(text) {
    if (text.length > 2000) return false;
    // Minecraft uses private characters for icons and a section sign for colors, so these do not count.
    const odd = text.match(/[\x00-\x08\x0e-\x1f\x7f-\x9f]|\p{Cn}|\p{Cs}/gu)?.length ?? 0;
    // Number tables consist almost only of control characters.
    return odd >= 2 && odd / text.length >= 0.12 && odd / text.length <= 0.85 || SCRIPTS.filter((p) => p.test(text)).length >= 3;
  }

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

  function inspectClass(path, parsed, report, decoder) {
    const add = (rule, evidence) => report.add(rule, path, evidence);
    const texts = [...parsed.strings];
    const found = { arrays: [], built: [], decoded: [] };
    for (const method of parsed.methods) {
      if (!method.start) continue;
      try { readCode(parsed, method, decoder, found); } catch { add('unreadable', 'damaged code'); break; }
    }
    // Texts that the class makes with its own decoding method or start code.
    const known = new Set(parsed.strings);
    decoder.start(parsed.name);
    const opened = new Set();
    const made = [...found.decoded, ...(parsed.startTexts ?? []).map((text) => ({ text, from: parsed.strings.filter((s) => s.length >= 4 && text.includes(s)) }))];
    for (const { text, from } of made) {
      if (text.length < 4 || known.has(text)) continue;
      known.add(text);
      texts.push(text);
      if (!scrambled(text)) for (const f of from) opened.add(f);
      const visible = from.some((f) => f.length >= 3 && (text.includes(f) || f.includes(text)));
      if (!visible && TELLING.test(text)) add('hidden-text', text);
    }
    parsed.startTexts = undefined;
    const keys = parsed.strings.filter((s) => s.length >= 2 && s.length <= 64).slice(0, 300);
    for (const values of found.arrays) {
      const text = decodeArray(values, keys);
      if (text) { add('hidden-text', text); texts.push(text); }
    }
    for (const pieces of found.built) {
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
    const loads = parsed.refs.find((r) => LOADS.test(r)) ?? named(/^java[./]net[./]URLClassLoader$/)
      // A class loader of its own calls defineClass on itself.
      ?? (/ClassLoader$/.test(parsed.parents[0]) ? parsed.refs.find((r) => /\.defineClass$/.test(r)) : undefined);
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
    report.facts.set(parsed.name, { path, network, loads, owners: parsed.refs });

    // JNA and LWJGL describe every Windows function. Only code that uses these descriptions matters.
    const describes = /^(com\/sun\/jna\/platform\/win32\/(Crypt32|User32)(Util)?|com\/sun\/jna\/platform\/KeyboardUtils|org\/lwjgl\/system\/windows\/(Crypt32|User32))(\$\w+)?$/.test(parsed.name);
    for (const [ability, [ref, text]] of Object.entries(ABILITIES)) {
      if (describes && ability === 'key-reading') continue;
      const evidence = parsed.refs.find((r) => ref.test(r)) ?? (text && texts.find((t) => text.test(t)));
      if (evidence) { add(ability, evidence); report.abilities.set(ability, { path, evidence }); }
    }
    const has = (pattern) => parsed.refs.find((r) => pattern.test(r));
    const socket = has(/^java\/net\/(Server)?Socket\.<init>$|^java\/nio\/channels\/SocketChannel\.(open|connect)$/);
    if (socket && runs && has(/^java\/lang\/Process\.getInputStream$/)) {
      add('remote-shell', `${socket} + ${runs} + java/lang/Process.getInputStream`);
      report.abilities.set('remote-shell', { path, evidence: socket });
    }
    if (runs && texts.includes('java.home') && texts.some((t) => /^-(cp|jar|classpath)$/.test(t))) add('starts-java', `java.home + ${runs}`);
    const cipher = has(/^javax\/crypto\/Cipher\.(doFinal|update)$/);
    if (cipher && loads) add('locked-code', `${cipher} + ${loads}`);
    const jarWriter = has(/^java\/util\/(jar\/JarOutputStream|zip\/ZipOutputStream)\.<init>$/);
    const jarReader = has(/^java\/util\/(jar\/Jar(File|InputStream)|zip\/Zip(File|InputStream))\.<init>$/);
    const lister = has(/^java\/(nio\/file\/Files\.(walk|walkFileTree|list|newDirectoryStream)|io\/File\.listFiles)$/);
    if (jarWriter && jarReader && lister && texts.some((t) => /\.(jar|class)$|^mods$/.test(t))) add('changes-jars', `${lister} + ${jarReader} + ${jarWriter}`);
    if (!describes && (has(/Crypt32(Util)?\.[cC]ryptUnprotectData$/) || texts.some((t) => /\bCryptUnprotectData\b|ProtectedData\]?::Unprotect/i.test(t)))) add('windows-secrets', 'CryptUnprotectData');
    if (has(/Clipboard\.setContents$/) && has(/Clipboard\.(getData|getContents)$/)) {
      const wallet = texts.find((t) => /^(0x[0-9a-fA-F]{40}|bc1[02-9ac-hj-np-z]{25,62}|[13][1-9A-HJ-NP-Za-km-z]{25,34}|T[1-9A-HJ-NP-Za-km-z]{33})$/.test(t));
      if (wallet) add('clipboard-address', wallet);
    }

    // The patterns used to join text contain marks that are not encryption.
    const patterns = new Set(parsed.joins.map(([first]) => (first?.tag === 8 ? parsed.pool[first.a] : '')));
    const long = parsed.strings.filter((t) => t.length >= 4 && !patterns.has(t));
    const encrypted = long.filter((t) => !opened.has(t) && scrambled(t));
    const sealed = cipher ? long.filter((t) => !opened.has(t) && looksSealed(t)) : [];
    const closed = encrypted.length + sealed.length;
    if (closed >= 4 && closed / long.length >= 0.4) {
      const risk = token ?? runs ?? loads ?? network;
      add(risk ? 'encrypted-text-risk' : 'encrypted-text', `${closed}/${long.length}${risk ? ` + ${risk}` : ''}`);
    }

    // Commands are often kept as separate words.
    const words = texts.filter((t) => t.length < 400).join(' ');
    if (/\b(Add|Set)-MpPreference\b|\bDisable(RealtimeMonitoring|AntiSpyware|BehaviorMonitoring)\b/i.test(words)) add('disables-protection', /[\w-]*(MpPreference|DisableRealtimeMonitoring|DisableAntiSpyware|DisableBehaviorMonitoring)/i.exec(words)[0]);
    if (/\bpowershell\b|\bpwsh\b/i.test(words)) {
      const flag = /(^|\s)-(w(indowstyle)?\s+hidden|e(nc|ncodedcommand)?\s|enc$)/i.exec(words);
      if (flag) add('hidden-command', `powershell${flag[0].trimEnd()}`);
    }
    const wallets = WALLETS.map((p) => p.exec(words)?.[0]).filter(Boolean);
    if (wallets.length >= 2) add('wallets', wallets.join(', '));
    const account = /Telegram Desktop[\\/]+tdata\b|\bloginusers\.vdf\b|[\\/]ssfn\b/i.exec(words);
    if (account) add('app-accounts', account[0]);
    if (texts.some((t) => /--accessToken\b/.test(t)) && (texts.includes('sun.java.command') || has(/^java\/lang\/(management\/RuntimeMXBean\.getInputArguments|ProcessHandle(\$Info)?\.)/))) add('launch-token', '--accessToken');

    const tools = new Set(texts.flatMap((t) => Array.from(t.matchAll(TOOLS), (m) => m[1].toLowerCase())));
    if (tools.size >= 2) add('analysis-check', [...tools].join(', '));
    // A method that starts with "return" checks nothing.
    if (parsed.parents.some((p) => /^javax\/net\/ssl\/X509(Extended)?TrustManager$/.test(p))
      && parsed.methods.some((m) => m.name === 'checkServerTrusted' && m.first === 177)) add('tls-check-off', 'checkServerTrusted');
    const infected = parsed.methods.find((m) => /^_[0-9a-f]{32}$/.test(m.name) && m.type === '()V');
    if (infected) add('fractureiser-name', infected.name);

    for (const text of texts) {
      if (/https?:\/\/[\w.-]{0,80}\b(gofile\.io|transfer\.sh|file\.io|catbox\.moe|temp\.sh|0x0\.st|bashupload\.com|anonfiles\.com|uguu\.se)\b/i.test(text)) add('upload-site', text);
      if (/[\w-]\.(ngrok(-free)?\.(io|app|dev)|trycloudflare\.com|portmap\.(io|host)|serveo\.net|duckdns\.org|ply\.gg)\b/i.test(text)) add('tunnel', text);
      if (/\b(api\.ipify\.org|ip-api\.com|checkip\.amazonaws\.com|ipinfo\.io|icanhazip\.com|ifconfig\.me|api\.myip\.com)\b/i.test(text)) add('ip-lookup', text);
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
      this.facts = new Map();
      this.abilities = new Map();
      this.jars = new Map();
    }
    add(rule, path, evidence) {
      let item = this.found.get(rule);
      if (!item) this.found.set(rule, item = { rule, level: RULES[rule].level, count: 0, places: [] });
      item.count++;
      if (item.places.length < 10) item.places.push({ path: clean(path), evidence: clean(evidence) });
    }
    // Classes are checked after all of them are read, because one class can decode the text of another.
    inspect(prefix, path, parsed) {
      if (!this.jars.has(prefix)) this.jars.set(prefix, []);
      this.jars.get(prefix).push([path, parsed]);
      this.classes++;
    }
    async inspectAll() {
      let steps = 0;
      for (const [prefix, classes] of this.jars) {
        const decoder = new Decoder(new Map(classes.map(([, parsed]) => [parsed.name, parsed])));
        this.facts.clear();
        for (const [path, parsed] of classes) {
          if (++steps % 200 === 0) await new Promise((resolve) => setTimeout(resolve));
          try { inspectClass(path, parsed, this, decoder); } catch { this.add('unreadable', path, 'damaged class'); }
        }
        if (decoder.left <= 0) this.add('unreadable', prefix || this.name, 'too much code to work out');
        this.link();
        this.jars.set(prefix, []);
      }
    }
    // Splitting the work over two classes should not hide it.
    link() {
      for (const [name, a] of this.facts) {
        if (!a.network || a.loads) continue;
        const other = a.owners.map((r) => r.slice(0, r.lastIndexOf('.'))).find((o) => o !== name && this.facts.get(o)?.loads);
        if (other) this.add('remote-code-linked', a.path, `${a.network} + ${other}: ${this.facts.get(other).loads}`);
      }
    }
    finish() {
      const strong = [...this.abilities].filter(([ability]) => ability !== 'microphone');
      if (this.network && (strong.length >= 2 || (strong.length && this.abilities.has('microphone')))) {
        const [, { path }] = strong[0];
        this.add('remote-control', path, [...this.abilities].map(([ability]) => ability).join(' + ') + ` + ${this.network.evidence}`);
      }
      if (this.token && this.exfil) this.add('session-token-exfil', this.token.path, `${this.token.evidence} + ${this.exfil.evidence}`);
      else if (this.token && this.network && !this.found.has('session-token-network-class')) {
        this.add('session-token-network-jar', this.token.path, `${this.token.evidence} + ${this.network.path}`);
      }
      const signs = [...this.found.values()].filter((f) => f.level === 'medium' && f.rule !== 'unreadable');
      if (signs.length >= 4) this.add('many-signs', this.name, signs.map((f) => f.rule).join(', '));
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
            report.inspect(prefix, path, parsed);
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
          report.inspect(prefix, path, parsed);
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
    await report.inspectAll();
    return report.finish();
  }

  globalThis.JarLens = { scan, RULES, LEVELS };
})();
