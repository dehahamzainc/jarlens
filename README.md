# JarLens

![JarLens: look inside a mod before you run it](docs/cover.png)

[![Discord](https://img.shields.io/badge/Discord-Join%20us-5865F2?logo=discord&logoColor=white)](https://discord.gg/Yt55FpTN77)

Checks Minecraft mods for suspicious behavior **without running them**, and explains each finding in English or Turkish.

[Türkçe](#türkçe)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/en-dark.png">
  <img src="docs/en-light.png" width="640" alt="JarLens rates a sample file Critical and lists each finding with its reason and location">
</picture>

*The file in the screenshot is a harmless sample made for testing.*

Fake mods can steal Minecraft sessions, Discord accounts and browser passwords. JarLens looks inside `.jar` files and shows what a mod is able to do and where in the mod it found it.

- **Nothing to install.** Open [the JarLens page](https://dehahamzainc.github.io/jarlens/) and drop your mods on it.
- **Private.** Files stay on your computer. The page's security policy blocks it from sending data.
- **Small enough to read.** It uses no third-party packages.

> **No findings does not prove that a mod is safe.** Well-hidden malware can get past any scan like this. A finding does not prove that a mod is harmful either.

## Use

**Browser:** open https://dehahamzainc.github.io/jarlens/ and choose your `.jar` files. To use it offline, download this repository and open `index.html`. You need a recent version of Chrome, Edge, Firefox or Safari.

**Command line:** needs Node.js 22.2 or later.

```
node cli.mjs path/to/mods
node cli.mjs --lang tr path/to/mod.jar
node cli.mjs --json path/to/mods
```

The exit code is 1 if any mod is rated high or critical, and 2 if the command could not run.

## What it looks for

| Level | Examples |
| --- | --- |
| Critical | Session token use together with a webhook or bot address, searches for Discord login tokens, several remote access (RAT) abilities together, commands that turn off virus protection |
| High | Webhooks, browser password files, hidden addresses, code disguised as a picture or text file, searches for analysis tools, crypto wallets or Telegram and Steam sign-ins, hidden PowerShell commands, remote shells, encrypted code or text next to risky abilities, network access and code loading in one class |
| Medium | Indirect session token lookups, session token and network use in different classes, startup entries, bare IP addresses, programs inside the jar, connections that accept any certificate, address lookups over the web, screen, camera or key access outside the game, file sharing and tunnel services, unreadable parts |
| Low | Session token use alone, starting programs, loading extra code, microphone or mouse control |

It also opens jars inside jars, whatever their file name, and decodes text hidden with:

- byte arrays, single letters joined together, Base64 or reversed letters
- XOR with one key or a key that grows by one per letter
- a fixed shift of each letter
- XOR with a word kept in the same class
- simple sums for each letter, also when the text is split into parts
- a decoding method of the mod itself, including ones that use the name of the calling method as the key

It also checks text files inside the mod for webhook and Telegram bot addresses, and finds some classes that are used by name instead of directly.

## How it works

`scanner.js` reads the zip directory and parses each Java class file. It collects the methods the class refers to, its text and any arrays filled with constants, then applies the rules. No mod code is loaded or run by Java.

To read text that a mod hides with its own method, JarLens works out that method step by step in a small calculator. It only knows numbers, arrays and text, stops after a fixed number of steps, and has no way to reach files, programs or the network.

Each result on the page also has a link to VirusTotal, which shows whether antivirus programs know the file. Only the file's fingerprint (SHA-256) is in the link, and nothing is sent unless you click it.

## Limits

- It cannot see code that a mod downloads later.
- Strong obfuscation, encryption and native code can hide behavior from it.
- Launcher, library and account mods can trigger findings for good reasons.
- The rules have been tested on harmless samples, not on real malware.

## False alarm check

On 26 December 2026, JarLens 0.5.0 scanned 20 of the most downloaded Fabric mods for Minecraft 1.21.11 on Modrinth:

| Result | Mods |
| --- | --- |
| No findings | 13 |
| Low | 4 |
| Medium | 2 |
| High | 1 |

The high and medium results were checked by hand and had an ordinary explanation:

- **Entity Texture Features** (high) sends the session token to Minecraft's official service to change the player's skin.
- **Xaero's Minimap** and **Xaero's World Map** (medium) share an updater that downloads and starts a program.

These results are not a statement that any of the mods is safe or unsafe.

The rules are made for mods. Server plugins load code and use webhooks more often, so expect more findings there.

## Malware reports used

Some rules follow methods described in public reports. They were tested with harmless samples that copy the method, not with the malware itself.

- [SonicWall: fake mod that uses the Polygon blockchain](https://www.sonicwall.com/blog/fake-minecraft-mod-uses-the-polygon-blockchain-to-deliver-a-python-infostealer) (2026)
- [Check Point Research: Stargazers Ghost Network](https://research.checkpoint.com/2025/minecraft-mod-malware-stargazers/) (2025)
- [What we know about fractureiser](https://hackmd.io/@jaskarth4/B1gaTOaU2) (2023)

## Tests

The tests need Node.js and a JDK (17 or later). They compile the harmless samples in `test/samples` and never run them.

```
npm test
```

## Reporting problems

Open an issue for false alarms and missed behavior. Include the mod's name, version and official download page. **Do not upload malware or your own tokens.**

## Community

News and help are on [Discord](https://discord.gg/Yt55FpTN77).

## Türkçe

JarLens, Minecraft modlarını **çalıştırmadan** inceler ve şüpheli noktaları nedenleriyle gösterir.

<img src="docs/tr-dark.png" width="640" alt="JarLens örnek bir dosyayı Kritik olarak işaretliyor ve bulguları nedenleriyle listeliyor">

*Görüntüdeki dosya, test için yapılmış zararsız bir örnektir.*

1. https://dehahamzainc.github.io/jarlens/ adresini aç. İnternetsiz kullanmak için bu repoyu indirip `index.html` dosyasını aç.
2. `.jar` dosyalarını sayfaya bırak.
3. Bulguları oku. Dosyaların bilgisayarından çıkmaz.

> **Bulgu olmaması modun güvenli olduğunu kanıtlamaz.** Bulgu olması da modun zararlı olduğunu kanıtlamaz.

Duyurular ve yardım için [Discord sunucumuza](https://discord.gg/Yt55FpTN77) gel.

## Credits

Built with [Claude](https://claude.com). Released under the [MIT License](LICENSE).
