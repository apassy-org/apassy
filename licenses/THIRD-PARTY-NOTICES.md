# Third-party notices

Date: 2026-09-26.
Source: `Cargo.lock` at commit `768bbf3`, the additions for the iPhone companion (ADR 0020) on 2026-09-30, and the storage stack (SQLCipher 4.20.0, rusqlite 0.42.0) on 2026-11-12. Review: [storage dependencies](../docs/reviews/storage-dependencies.md).

This file lists the licenses of the storage stack, the TLS stack, eframe/egui, the Linux session observer, and the QR code crate.
The license texts are in the subdirectories of `licenses/`. They are verbatim copies from the crate sources in `~/.cargo/registry/src/`, except `egui/LICENSE-MIT`. That file comes from the egui repository at the crate commit `49682f8b`, because the egui crates do not include a license file.

## Scope and limits

This file does not cover all crates in the build. `Cargo.lock` has 371 packages.
The desktop build also links winit, glutin, glow, accesskit, objc2, image, arboard, and other crates. They are not in this file.
Before the app bundle ships, generate a complete notice for all linked crates. Use the inventory command in [development checks](../docs/operations/checks.md) as a start.

## How the app bundle uses this file

Copy this directory into `Apassy.app/Contents/Resources/Licenses/`.
Show this file, or a link to it, in the About window of the app.
The MIT, ISC, BSD, OFL, and Ubuntu Font licenses need the copyright notice and the license text in the distribution. Apache-2.0 needs a copy of the license.

Where a crate has a choice of licenses ("OR"), Apassy uses the MIT license. The table shows the choice.

## Native Mac app

The native Mac app includes icons from Lucide (`lucide-static` 0.460.0).
The Swift package includes the [ISC license and copyright notice](../mac/ApassyMacKit/LICENSE-lucide).

It also includes the marks of services and agents from Simple Icons (npm package `simple-icons`
16.41.0, CC0-1.0, `simple-icons/LICENSE.md`), the same files as the iPhone app. `mark-codex` comes
from the design prototype of Apassy. The marks are trademarks of their owners. They only name the
service or the agent of a request; CC0 gives no right to a trademark.

## Storage stack

| Component | Version | License used | Text | In the binary |
| --- | --- | --- | --- | --- |
| SQLCipher (Community Edition, Zetetic LLC) | 4.20.0, from sqlcipher-src | BSD-3-Clause | `sqlcipher/LICENSE` | Yes, compiled from `sqlcipher/sqlcipher.c` of sqlcipher-src |
| SQLite | 3.54.1, the base of SQLCipher 4.20.0 | Public domain | None required | Yes |
| OpenSSL (libcrypto) | 3.6.3 | Apache-2.0 | `openssl/LICENSE.txt` | Yes, static `libcrypto.a` (and `libssl.a`, linked by openssl-sys) |
| rusqlite | 0.42.0 | MIT | `rusqlite/LICENSE` | Yes |
| libsqlite3-sys | 0.40.0 | MIT | `libsqlite3-sys/LICENSE` | Yes |
| sqlcipher-src | 420.0.0+sqlcipher-4.20.0-sqlite-3.54.1-libtomcrypt-1.18.2 | MIT (crate code) | `sqlcipher-src/LICENSE` | No. Build dependency of libsqlite3-sys only. It supplies the SQLCipher source. Its libtomcrypt sources are not compiled: the build uses OpenSSL (or CommonCrypto on the Apple Watch). |
| openssl-sys | 0.9.117 | MIT | `openssl-sys/LICENSE-MIT` | Yes |
| openssl-src | 300.6.1+3.6.3 | MIT (choice from MIT/Apache-2.0) | `openssl-src/LICENSE-MIT` | No. Build script only. It supplies the OpenSSL source. |

### SQLCipher notice

The SQLCipher source in the binary has this notice (file `sqlcipher.c` of the amalgamation `sqlcipher/sqlcipher.c` in sqlcipher-src).
The file `sqlcipher/LICENSE` is the `sqlcipher/LICENSE-sqlcipher` file of sqlcipher-src. It has the same terms with the line "Copyright (c) 2025, ZETETIC LLC".

```
SQLCipher
http://zetetic.net

Copyright (c) 2008-2024, ZETETIC LLC
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:
    * Redistributions of source code must retain the above copyright
      notice, this list of conditions and the following disclaimer.
    * Redistributions in binary form must reproduce the above copyright
      notice, this list of conditions and the following disclaimer in the
      documentation and/or other materials provided with the distribution.
    * Neither the name of the ZETETIC LLC nor the
      names of its contributors may be used to endorse or promote products
      derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY ZETETIC LLC ''AS IS'' AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL ZETETIC LLC BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### SQLite notice

The SQLite authors disclaim copyright to the SQLite source code. In place of a legal notice, SQLite gives this blessing:

```
May you do good and not evil.
May you find forgiveness for yourself and forgive others.
May you share freely, never taking more than you give.
```

The xoshiro256++ generator in SQLCipher is also public domain (source comment in the amalgamation). SQLCipher does not use it for cryptography.

### OpenSSL notice

OpenSSL 3.6.3 is licensed under the Apache License 2.0. The full text is in `openssl/LICENSE.txt`.
OpenSSL 3.6.3 has no `NOTICE` file. The advertising clause of the old OpenSSL license does not apply to OpenSSL 3.

```
Copyright 1995-2026 The OpenSSL Project Authors. All Rights Reserved.
Licensed under the Apache License 2.0.
```

The copyright years in the source headers differ by file. The range above is the range of the headers in `crypto/`, `providers/`, `ssl/`, and `include/` of OpenSSL 3.6.3. The license text is the binding part.

## TLS stack

These crates are linked on macOS (`cargo tree --target aarch64-apple-darwin`). `webpki-root-certs` and `rustls-native-certs` are in `Cargo.lock`, but they are not linked on macOS.

| Component | Version | License used | Text |
| --- | --- | --- | --- |
| rustls | 0.23.45 | MIT (choice from Apache-2.0 OR ISC OR MIT) | `rustls/LICENSE-MIT` |
| ring | 0.17.14 (also a direct dependency, see below) | Apache-2.0 AND ISC | `ring/LICENSE`, `ring/LICENSE-other-bits` (ISC), `ring/LICENSE-BoringSSL` (Apache-2.0 and other BoringSSL notices), `ring/LICENSE-once_cell-MIT` |
| rustls-webpki | 0.103.15 | ISC | `rustls-webpki/LICENSE` |
| rustls-platform-verifier | 0.7.0 | MIT (choice from MIT OR Apache-2.0) | `rustls-platform-verifier/LICENSE-MIT` |
| rustls-pki-types | 1.15.1 | MIT (choice from MIT OR Apache-2.0) | `rustls-pki-types/LICENSE-MIT` |
| untrusted | 0.9.0 | ISC | `untrusted/LICENSE.txt` |
| subtle | 2.6.1 | BSD-3-Clause | `subtle/LICENSE` |
| zeroize | 1.9.0 | MIT (choice from Apache-2.0 OR MIT) | `zeroize/LICENSE-MIT` |
| security-framework, security-framework-sys | 3.7.0, 2.17.0 | MIT (choice from MIT OR Apache-2.0) | `security-framework/LICENSE-MIT` (same text in both crates) |
| core-foundation, core-foundation-sys | 0.10.1, 0.8.7 | MIT (choice from MIT OR Apache-2.0) | `core-foundation/LICENSE-MIT` (same text in both crates) |

ring is also a direct dependency of the `vault` feature since ADR 0020. The iPhone companion uses it for ECDSA P-256 verification, HMAC-SHA256, and SHA-256. It is the version and the code that rustls and rcgen already build, so the notice above already covers it.

## eframe and egui

| Component | Version | License used | Text |
| --- | --- | --- | --- |
| eframe, egui, epaint, emath, egui-winit, egui_glow | 0.36.2 | MIT (choice from MIT OR Apache-2.0) | `egui/LICENSE-MIT` |
| epaint_default_fonts (code) | 0.36.2 | MIT (choice from MIT OR Apache-2.0) | `egui/LICENSE-MIT` |

The `default_fonts` feature embeds four fonts in the binary:

| Font file | License | Text |
| --- | --- | --- |
| `Hack-Regular.ttf` | MIT (Source Foundry Authors), Bitstream Vera License, DejaVu public domain | `egui-default-fonts/Hack-Regular.txt` |
| `NotoEmoji-Regular.ttf` | SIL Open Font License 1.1 | `egui-default-fonts/OFL.txt` |
| `Ubuntu-Light.ttf` | Ubuntu Font Licence 1.0 | `egui-default-fonts/UFL.txt` |
| `emoji-icon-font.ttf` | MIT (John Slegers) | `egui-default-fonts/emoji-icon-font-mit-license.txt` |

The OFL and the Ubuntu Font Licence permit embedding in an application. They do not permit the sale of the font files alone. Reserved font names ("Bitstream", "Vera") must not be used for a modified font.

## Linux session observer

[Dependency review](../docs/reviews/linux-session-bus.md), 2026-12-30.

| Component | Version | License used | Text |
| --- | --- | --- | --- |
| zbus, zbus_macros | 6.10.0 | MIT | `zbus/LICENSE` |
| zbus_utils | 6.2.1 | MIT | `zbus/LICENSE` |
| zruntime | 0.3.0 | MIT | `zruntime/LICENSE` |
| zocket | 0.2.2 | MIT | `zocket/LICENSE` |
| zcheapstr | 1.3.0 | MIT | `zcheapstr/LICENSE` |
| futures-lite | 2.6.1 | MIT | `futures-lite/LICENSE-MIT`, `futures-lite/LICENSE-THIRD-PARTY` |
| libc | 0.2.191 | MIT | `libc/LICENSE-MIT` |

## QR code

| Component | Version | License used | Text | In the binary |
| --- | --- | --- | --- | --- |
| qrcode | 0.14.1, without default features (no `image`, no other dependency) | MIT (choice from MIT OR Apache-2.0) | `qrcode/LICENSE-MIT.txt` | Yes, in the `desktop` feature. It makes the pairing QR code of Settings > Companion. |

## Patent notices

- Apache-2.0 (OpenSSL, the BoringSSL parts of ring) includes a patent license from each contributor (section 3). The license ends for a party that starts patent litigation about the work.
- BSD-3-Clause, MIT, ISC, OFL, and the Ubuntu Font Licence have no patent grant.
- The only patent text in the OpenSSL 3.6.3 source is a prior-art comment in `crypto/ec/ec2_oct.c` about binary-field point compression. SQLCipher does not use that code.
- The SQLCipher and SQLite sources have no patent notice.

## The iPhone app (ADR 0023)

The vault core of the iPhone app (`ios/ApassyCore`) links the storage and TLS stacks above, built for iOS. It adds this data file:

| Component | Version | License used | Text | In the binary |
| --- | --- | --- | --- | --- |
| EFF Long Wordlist (Electronic Frontier Foundation) | 2016 | CC BY 3.0 US | `eff-wordlist/NOTICE.md` | Yes, the words, for memorable passwords |

The iPhone app has these vector images (`ios/ApassyCompanion/Resources/Assets.xcassets`):

| Component | Version | License used | Text | In the binary |
| --- | --- | --- | --- | --- |
| Simple Icons (npm package `simple-icons`): the marks of Anthropic, Claude, Cloudflare, Cursor, Fly.io, GitHub, Linear, Netflix, PostgreSQL, Resend, Sentry, Stripe, Supabase, and Vercel | 16.41.0 | CC0-1.0 | `simple-icons/LICENSE.md` | Yes, `Marks`, each path unchanged, in the colors of Apassy |
| Lucide: `key-round`, `circle-check`, `bot`, and `refresh-cw` (`icon-vault`, `icon-requests`, `icon-agents`, `icon-refresh`) | 0.460.0 | ISC | `lucide/LICENSE` | Yes, `Icons` |

`mark-codex`, `icon-move`, `icon-passport`, and `icon-vault-box` come from the design prototype of Apassy, and `icon-options` is drawn for Apassy. The marks are trademarks of their owners. They only name the service or the agent of a credential or a request; CC0 gives no right to a trademark. Simple Icons 16.41.0 has no mark of OpenAI, AWS, or Slack: these have a letter.

## Browser domain matching

IDNA and public suffix dependency notices and license texts are in [browser-domains](browser-domains/README.md).
