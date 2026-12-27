(() => {
  'use strict';
  const { scan, RULES, LEVELS } = globalThis.JarLens;
  const TEXT = {
    tr: {
      switch: 'English', intro: 'Minecraft modlarını çalıştırmadan inceler ve şüpheli noktaları nedenleriyle gösterir. Dosyaların bilgisayarından çıkmaz.',
      drop: 'Mod dosyalarını buraya bırak', hint: 'veya seçmek için tıkla (.jar)',
      scanning: (i, n, name) => `${i}/${n} inceleniyor: ${name}`, done: (n) => `${n} dosya incelendi.`, noJar: 'Burada .jar dosyası yok. Mod dosyalarını seç.',
      none: 'Bulgu yok', low: 'Düşük', medium: 'Orta', high: 'Yüksek', critical: 'Kritik',
      empty: 'Bilinen şüpheli bir davranış bulunmadı. Bu, modun güvenli olduğunu kanıtlamaz.', more: (n) => `ve ${n} yer daha`, classes: (n) => `${n} sınıf`,
      lookup: 'VirusTotal\'da ara', lookupNote: 'Antivirüslerin bu dosyayı tanıyıp tanımadığını gösterir. Dosyan yüklenmez, sadece parmak izi gönderilir.',
      note: 'Bulgu, modun zararlı olduğunu kanıtlamaz. Modları resmi sayfalarından indir. Şüpheli bir modu çalıştırdıysan Microsoft ve Discord şifreni temiz bir cihazdan değiştir.',
    },
    en: {
      switch: 'Türkçe', intro: 'Checks Minecraft mods without running them and explains anything suspicious. Your files stay on your computer.',
      drop: 'Drop mod files here', hint: 'or click to choose them (.jar)',
      scanning: (i, n, name) => `Checking ${i}/${n}: ${name}`, done: (n) => `Files checked: ${n}.`, noJar: 'There are no .jar files here. Choose your mod files.',
      none: 'No findings', low: 'Low', medium: 'Medium', high: 'High', critical: 'Critical',
      empty: 'No known suspicious behavior was found. This does not prove that the mod is safe.', more: (n) => `and ${n} more`, classes: (n) => `Classes: ${n}`,
      lookup: 'Look up on VirusTotal', lookupNote: 'Shows whether antivirus programs know this file. Your file is not uploaded, only its fingerprint is sent.',
      note: 'A finding does not prove that a mod is harmful. Download mods from their official pages. If you ran a suspicious mod, change your Microsoft and Discord passwords from a clean device.',
    },
  };
  const $ = (id) => document.getElementById(id);
  let lang = navigator.language.startsWith('tr') ? 'tr' : 'en';
  let results = [];
  let status = () => '';
  let busy = false;

  // File names and evidence come from untrusted files, so they are only ever set as text.
  const el = (tag, className, text) => {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  };

  async function fingerprint(bytes) {
    try {
      return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)), (b) => b.toString(16).padStart(2, '0')).join('');
    } catch { return ''; }
  }

  function card(result) {
    const t = TEXT[lang];
    const item = el('li');
    const details = el('details');
    details.open = LEVELS.indexOf(result.level) >= 3;
    const summary = el('summary');
    const name = el('span', 'name', result.name);
    const info = [result.mod?.id, result.mod?.version, t.classes(result.classes)].filter(Boolean).join(' · ');
    name.append(el('small', '', info));
    summary.append(name, el('span', `level ${result.level}`, t[result.level]));
    details.append(summary);
    if (!result.findings.length) {
      const box = el('div', 'finding');
      box.append(el('p', '', t.empty));
      details.append(box);
    }
    for (const finding of result.findings) {
      const [title, detail] = RULES[finding.rule][lang];
      const box = el('div', 'finding');
      box.append(el('h3', finding.level, `${t[finding.level]}: ${title}`), el('p', '', detail));
      const list = el('ul');
      for (const place of finding.places) {
        const row = el('li');
        row.append(el('b', '', place.evidence), el('br'), place.path);
        list.append(row);
      }
      if (finding.count > finding.places.length) list.append(el('li', '', t.more(finding.count - finding.places.length)));
      box.append(list);
      details.append(box);
    }
    if (result.hash) {
      const box = el('div', 'finding');
      const link = el('a', '', t.lookup);
      link.href = `https://www.virustotal.com/gui/file/${result.hash}`;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      const text = el('p', '', `${t.lookupNote} `);
      text.append(link);
      box.append(text);
      details.append(box);
    }
    item.append(details);
    return item;
  }

  function render() {
    const t = TEXT[lang];
    document.documentElement.lang = lang;
    $('lang').textContent = t.switch;
    $('lang').lang = lang === 'tr' ? 'en' : 'tr';
    $('intro').textContent = t.intro;
    $('dropTitle').textContent = t.drop;
    $('dropHint').textContent = t.hint;
    $('note').textContent = t.note;
    $('status').textContent = status(t);
    $('results').replaceChildren(...results.map(card));
  }

  async function check(list) {
    if (busy) return;
    const files = [...list].filter((f) => /\.jar$/i.test(f.name));
    if (!files.length) { status = (t) => t.noJar; render(); return; }
    busy = true;
    $('files').disabled = true;
    results = [];
    try {
      for (const [i, file] of files.entries()) {
        status = (t) => t.scanning(i + 1, files.length, file.name);
        render();
        let bytes;
        try { bytes = new Uint8Array(await file.arrayBuffer()); } catch { bytes = new Uint8Array(); }
        results.push({ ...await scan(file.name, bytes), hash: bytes.length ? await fingerprint(bytes) : '' });
        results.sort((a, b) => LEVELS.indexOf(b.level) - LEVELS.indexOf(a.level));
      }
      status = (t) => t.done(files.length);
    } finally {
      busy = false;
      $('files').disabled = false;
      render();
    }
  }

  $('lang').addEventListener('click', () => { lang = lang === 'tr' ? 'en' : 'tr'; render(); });
  $('files').addEventListener('change', (event) => { check(event.target.files); event.target.value = ''; });
  // A file dropped beside the box would otherwise open in the browser.
  addEventListener('dragover', (event) => { event.preventDefault(); $('drop').classList.add('over'); });
  addEventListener('dragleave', (event) => { if (!event.relatedTarget) $('drop').classList.remove('over'); });
  addEventListener('drop', (event) => { event.preventDefault(); $('drop').classList.remove('over'); check(event.dataTransfer.files); });
  render();
})();
