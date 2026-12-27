// Compiles the harmless samples with javac, packs them and scans them. The samples are never run.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { crc32, deflateRawSync } from 'node:zlib';
import '../scanner.js';

const { scan, RULES, LEVELS } = globalThis.JarLens;
const samples = join(import.meta.dirname, 'samples');
let out;

before(() => {
  out = mkdtempSync(join(tmpdir(), 'jarlens-'));
  const sources = readdirSync(join(samples, 'demo')).map((f) => join(samples, 'demo', f));
  execFileSync('javac', ['--release', '17', '-d', out, '-sourcepath', samples, ...sources]);
});
after(() => rmSync(out, { recursive: true, force: true }));

const cls = (name) => [`demo/${name}.class`, readFileSync(join(out, 'demo', `${name}.class`))];

function zip(files, { flags = 0, store = false } = {}) {
  const parts = [];
  const directory = [];
  let offset = 0;
  for (const [name, content] of files) {
    const data = Buffer.from(content);
    const packed = store ? data : deflateRawSync(data);
    const title = Buffer.from(name);
    const common = Buffer.alloc(26);
    common.writeUInt16LE(20, 0);
    common.writeUInt16LE(flags, 2);
    common.writeUInt16LE(store ? 0 : 8, 4);
    common.writeUInt32LE(crc32(data), 10);
    common.writeUInt32LE(packed.length, 14);
    common.writeUInt32LE(data.length, 18);
    common.writeUInt16LE(title.length, 22);
    const local = Buffer.concat([Buffer.from('PK\x03\x04'), common, title, packed]);
    const tail = Buffer.alloc(14);
    tail.writeUInt32LE(offset, 10);
    directory.push(Buffer.concat([Buffer.from('PK\x01\x02'), Buffer.from([20, 0]), common, tail.subarray(0, 14), title]));
    parts.push(local);
    offset += local.length;
  }
  const central = Buffer.concat(directory);
  const end = Buffer.alloc(22);
  end.write('PK\x05\x06', 0, 'latin1');
  end.writeUInt16LE(files.length, 8);
  end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(central.length, 12);
  end.writeUInt32LE(offset, 16);
  return new Uint8Array(Buffer.concat([...parts, central, end]));
}

const run = async (...files) => {
  const result = await scan('test.jar', zip(files));
  return { ...result, rules: result.findings.map((f) => f.rule).sort() };
};

test('a harmless class has no findings', async () => {
  const result = await run(cls('Clean'));
  assert.deepEqual(result.rules, []);
  assert.equal(result.level, 'none');
  assert.equal(result.classes, 1);
});

test('network access alone is not a finding', async () => {
  assert.deepEqual((await run(cls('Network'))).rules, []);
});

test('token use is low alone, medium with network elsewhere, high in the same class', async () => {
  assert.equal((await run(cls('TokenOnly'))).level, 'low');
  assert.equal((await run(cls('TokenOnly'), cls('Network'))).level, 'medium');
  assert.equal((await run(cls('TokenAndNetwork'))).level, 'high');
});

test('addresses in the class are shown but do not lower the level', async () => {
  const result = await run(cls('TokenAndNetwork'));
  const finding = result.findings.find((f) => f.rule === 'session-token-network-class');
  assert.equal(finding.level, 'high');
  assert.match(finding.places[0].evidence, / \[example\.invalid\]$/);
});

test('token use with a webhook is critical and the webhook secret is not shown', async () => {
  const result = await run(cls('TokenOnly'), cls('Webhook'));
  assert.equal(result.level, 'critical');
  assert.ok(result.rules.includes('session-token-exfil'));
  assert.ok(!JSON.stringify(result).includes('not-a-real-secret'));
});

test('text hidden in byte arrays, XOR and Base64 is decoded', async () => {
  const result = await run(cls('Hidden'));
  const hidden = result.findings.find((f) => f.rule === 'hidden-text');
  assert.equal(hidden.count, 3);
  for (const place of hidden.places) assert.equal(place.evidence, 'http://example.invalid');
});

test('shifted, rolling XOR, encrypted text and single letters are decoded', async () => {
  const result = await run(cls('HiddenMore'));
  const hidden = result.findings.find((f) => f.rule === 'hidden-text');
  assert.equal(hidden.count, 4);
  for (const place of hidden.places) assert.equal(place.evidence, 'http://example.invalid');
});

test('player skins are not hidden text, but other addresses next to them are', async () => {
  const skin = (extra) => Buffer.from(`{"textures":{"SKIN":{"url":"http://textures.minecraft.net/texture/00"}}${extra}}`).toString('base64');
  const jar = (value) => [['demo/Skin.class', textClass(value)]];
  assert.deepEqual((await run(...jar(skin('')))).rules, []);
  assert.deepEqual((await run(...jar(skin(',"a":"http://example.invalid"')))).rules, ['hidden-text']);
  assert.deepEqual((await run(...jar(skin(',"a":"http://textures.minecraft.net.example.invalid/"')))).rules, ['hidden-text']);
});

test('joining a few words is not treated as hiding', async () => {
  assert.deepEqual((await run(cls('JoinedWords'))).rules, []);
});

test('indirect token use is found and combined with a webhook', async () => {
  assert.deepEqual((await run(cls('TokenLookup'))).rules, ['session-token-reflection']);
  assert.equal((await run(cls('TokenLookup'), cls('Webhook'))).level, 'critical');
});

test('code disguised as another file is found and scanned', async () => {
  const [, data] = cls('Webhook');
  assert.deepEqual((await run(['assets/logo.png', data])).rules, ['discord-webhook', 'disguised-file']);
  assert.deepEqual((await run(['Probe.bin', data])).rules, ['discord-webhook', 'unusual-code-file']);
  assert.deepEqual((await run(['assets/data.bin', zip([cls('Webhook')])])).rules, ['discord-webhook']);
  const program = Buffer.alloc(200);
  program.write('MZ');
  program.writeUInt32LE(128, 60);
  program.write('PE', 128);
  assert.deepEqual((await run(['assets/sound.ogg', program])).rules, ['disguised-file']);
  assert.deepEqual((await run(['natives/library.dll', program])).rules, []);
});

test('ordinary files are not findings', async () => {
  assert.deepEqual((await run(['a.txt', ''], ['b.txt', 'hello'], ['c.png', Buffer.from('89504e470d0a1a0a', 'hex')])).rules, []);
});

test('browser file names are found', async () => {
  assert.deepEqual((await run(cls('BrowserNames'))).rules, ['browser-data']);
});

test('remote code patterns are found', async () => {
  assert.deepEqual((await run(cls('RemoteCode'))).rules, ['download-and-run', 'loads-code', 'remote-code', 'runs-programs']);
});

test('jars inside jars are scanned', async () => {
  const result = await run(['META-INF/jars/inner.jar', zip([cls('Webhook')])]);
  assert.equal(result.findings[0].places[0].path, 'META-INF/jars/inner.jar!/demo/Webhook.class');
});

test('uncompressed entries and data in front of the zip are read', async () => {
  const jar = zip([cls('Webhook')], { store: true });
  const result = await scan('test.jar', new Uint8Array(Buffer.concat([Buffer.from('prefix'), jar])));
  assert.equal(result.findings[0].rule, 'discord-webhook');
});

test('a class disguised as a folder is still scanned', async () => {
  const [name, data] = cls('Webhook');
  assert.deepEqual((await run([`${name}/`, data])).rules, ['discord-webhook']);
});

test('anything unreadable is reported instead of skipped', async () => {
  assert.deepEqual((await run(['demo/Broken.class', 'not a class'])).rules, ['unreadable']);
  const encrypted = await scan('test.jar', zip([cls('Clean')], { flags: 1 }));
  assert.equal(encrypted.findings[0].rule, 'unreadable');
  for (const bytes of [new Uint8Array(), new Uint8Array(100), zip([cls('Clean')]).subarray(0, 200)]) {
    assert.equal((await scan('bad.jar', bytes)).findings[0].rule, 'unreadable');
  }
});

test('programs inside the jar are reported', async () => {
  assert.deepEqual((await run(['tools/setup.exe', 'x'])).rules, ['program-inside']);
});

test('mod details are read', async () => {
  const result = await run(['fabric.mod.json', '{"id":"demo","version":"1.2"}']);
  assert.deepEqual(result.mod, { id: 'demo', version: '1.2' });
});

test('every rule has a known level and both languages', () => {
  for (const [id, rule] of Object.entries(RULES)) {
    assert.ok(LEVELS.includes(rule.level), id);
    for (const lang of ['en', 'tr']) assert.equal(rule[lang].filter(Boolean).length, 2, id);
  }
});

test('int arrays and text encrypted with a word in the class are decoded', async () => {
  const hidden = (await run(cls('HiddenKeys'))).findings.find((f) => f.rule === 'hidden-text');
  assert.equal(hidden?.count, 2);
  for (const place of hidden.places) assert.equal(place.evidence, 'http://example.invalid');
});

test('running programs through reflection is found', async () => {
  assert.deepEqual((await run(cls('ReflectedRun'))).rules, ['runs-programs']);
});

test('a webhook kept in a text file is found', async () => {
  const address = 'https://discord.com/api/webhooks/000000000000000000/not-a-real-token';
  for (const name of ['assets/config.json', 'data.bin', 'fabric.mod.json']) {
    const result = await run([name, JSON.stringify({ address })]);
    assert.deepEqual(result.rules, ['discord-webhook'], name);
    assert.doesNotMatch(JSON.stringify(result), /not-a-real-token/);
  }
});

test('a fake end record in the comment does not stop the scan', async () => {
  const jar = Buffer.from(zip([cls('Webhook')]));
  const comment = Buffer.alloc(40, 0x41);
  comment.write('PK\x05\x06', 4, 'latin1');
  jar.writeUInt16LE(comment.length, jar.length - 2);
  const result = await scan('test.jar', new Uint8Array(Buffer.concat([jar, comment])));
  assert.deepEqual(result.findings.map((f) => f.rule), ['discord-webhook']);
});

test('zip64 jars are read', async () => {
  const jar = Buffer.from(zip([cls('Webhook')]));
  const end = jar.length - 22;
  const record = Buffer.alloc(56);
  record.write('PK\x06\x06', 0, 'latin1');
  record.writeBigUInt64LE(44n, 4);
  record.writeBigUInt64LE(1n, 24);
  record.writeBigUInt64LE(1n, 32);
  record.writeBigUInt64LE(BigInt(jar.readUInt32LE(end + 12)), 40);
  record.writeBigUInt64LE(BigInt(jar.readUInt32LE(end + 16)), 48);
  const locator = Buffer.alloc(20);
  locator.write('PK\x06\x07', 0, 'latin1');
  locator.writeBigUInt64LE(BigInt(end), 8);
  locator.writeUInt32LE(1, 16);
  const last = Buffer.from(jar.subarray(end));
  last.fill(0xff, 8, 20);
  const result = await scan('test.jar', new Uint8Array(Buffer.concat([jar.subarray(0, end), record, locator, last])));
  assert.deepEqual(result.findings.map((f) => f.rule), ['discord-webhook']);
});

test('a false encryption mark is reported and the class is still scanned', async () => {
  const result = await scan('test.jar', zip([cls('Webhook')], { flags: 1 }));
  assert.deepEqual(result.findings.map((f) => f.rule).sort(), ['discord-webhook', 'unreadable']);
});

// Writes a class that only holds one text.
function textClass(value) {
  const u2 = (...values) => Buffer.from(values.flatMap((v) => [v >> 8, v & 255]));
  const text = (t) => Buffer.concat([Buffer.from([1]), u2(t.length), Buffer.from(t)]);
  return Buffer.concat([Buffer.from('cafebabe', 'hex'), u2(0, 52, 7), text('demo/Skin'), Buffer.from([7, 0, 1]), text('java/lang/Object'),
    Buffer.from([7, 0, 3]), text(value), Buffer.from([8, 0, 5]), u2(0x21, 2, 4, 0, 0, 0, 0)]);
}

// Writes a class with one method by hand, because javac works out constant sums itself.
function rawClass(method, code) {
  const text = (value) => { const b = Buffer.from(value); return Buffer.concat([Buffer.from([1, 0, b.length]), b]); };
  const u2 = (...values) => Buffer.from(values.flatMap((v) => [v >> 8, v & 255]));
  const u4 = (value) => { const b = Buffer.alloc(4); b.writeUInt32BE(value); return b; };
  const pool = [text('demo/Raw'), Buffer.from([7, 0, 1]), text('java/lang/Object'), Buffer.from([7, 0, 3]), text(method), text('()V'), text('Code')];
  const body = Buffer.concat([u2(8, 0), u4(code.length), Buffer.from(code), u2(0, 0)]);
  return ['demo/Raw.class', Buffer.concat([u4(0xcafebabe), u2(0, 52, pool.length + 1), ...pool, u2(0x21, 2, 4, 0, 0, 1),
    u2(9, 5, 6, 1, 7), u4(body.length), body, u2(0)])];
}

test('letters made with arithmetic and split text are decoded', async () => {
  const hidden = (await run(cls('HiddenMath'))).findings.find((f) => f.rule === 'hidden-text');
  assert.deepEqual(hidden?.places.map((place) => place.evidence), ['http://example.invalid', 'https://example.invalid']);
});

test('letters made from two constants are decoded', async () => {
  const address = 'http://example.invalid';
  const code = [16, address.length, 188, 5];
  [...address].forEach((c, i) => code.push(89, 16, i, 16, c.charCodeAt(0) ^ (i + 7), 16, i + 7, 130, 146, 85));
  const hidden = (await run(rawClass('letters', [...code, 87, 177]))).findings.find((f) => f.rule === 'hidden-text');
  assert.equal(hidden?.places[0].evidence, address);
});

test('traits from published malware reports are found', async () => {
  assert.deepEqual((await run(cls('AnalysisCheck'))).rules, ['analysis-check']);
  assert.deepEqual((await run(cls('TrustEveryone'))).rules, ['tls-check-off']);
  assert.deepEqual((await run(cls('TrustChecked'))).rules, []);
  assert.deepEqual((await run(cls('HiddenDns'))).rules, ['hidden-dns']);
  assert.deepEqual((await run(cls('TlsSocket'))).rules, ['session-token', 'session-token-network-class']);
  assert.deepEqual((await run(rawClass('_0123456789abcdef0123456789abcdef', [177]))).rules, ['fractureiser-name']);
  assert.deepEqual((await run(rawClass('_short', [177]))).rules, []);
});

const evidence = (result, rule) => result.findings.find((f) => f.rule === rule)?.places.map((p) => p.evidence);

test('text hidden with a decoding method of the mod is worked out', async () => {
  assert.deepEqual(evidence(await run(cls('EncodedCalls'), cls('TextDecoder')), 'hidden-text'), ['https://example.invalid/panel']);
  assert.deepEqual(evidence(await run(cls('EncodedTable')), 'hidden-text'), ['https://example.invalid/table']);
  assert.deepEqual(evidence(await run(cls('EncodedByCaller'), cls('CallerDecoder')), 'hidden-text'), ['https://example.invalid/caller']);
});

test('a method that never ends does not stop the scan', async () => {
  // goto itself, in the start code of the class
  const [name, data] = rawClass('<clinit>', [167, 0, 0]);
  assert.deepEqual((await run([name, data])).rules, []);
});

test('text that cannot be read is reported next to risky abilities', async () => {
  assert.deepEqual((await run(cls('Unreadable'))).rules, ['encrypted-text-risk']);
});

test('patterns for joining text are not taken for encryption', async () => {
  assert.deepEqual((await run(cls('JoinPatterns'))).rules, []);
});

test('code loading is found in a class loader of its own and across classes', async () => {
  assert.deepEqual((await run(cls('OwnLoader'))).rules, ['loads-code']);
  assert.deepEqual((await run(cls('LockedLoader'))).rules, ['loads-code', 'locked-code']);
  assert.deepEqual((await run(cls('SplitNetwork'), cls('OwnLoader'))).rules, ['loads-code', 'remote-code-linked']);
});

test('remote access abilities are critical together, not alone', async () => {
  assert.equal((await run(cls('ScreenView'))).level, 'medium');
  assert.equal((await run(cls('RemoteInput'), cls('Network'))).level, 'low');
  assert.equal((await run(cls('ScreenView'), cls('RemoteInput'))).level, 'medium');
  const both = await run(cls('ScreenView'), cls('RemoteInput'), cls('Network'));
  assert.equal(both.level, 'critical');
  assert.ok(both.rules.includes('remote-control'));
  assert.ok((await run(cls('RemoteShell'))).rules.includes('remote-shell'));
});

test('names used by stealers and remote access malware are found', async () => {
  for (const [sample, rule] of [['KeyNames', 'key-reading'], ['CommandTexts', 'hidden-command'], ['ProtectionTexts', 'disables-protection'],
    ['WalletNames', 'wallets'], ['AccountNames', 'app-accounts'], ['LaunchArguments', 'launch-token'], ['JarWriter', 'changes-jars'], ['UploadTexts', 'upload-site']]) {
    assert.deepEqual((await run(cls(sample))).rules, [rule], sample);
  }
  assert.deepEqual((await run(cls('StartsJava'))).rules, ['runs-programs', 'starts-java']);
});
