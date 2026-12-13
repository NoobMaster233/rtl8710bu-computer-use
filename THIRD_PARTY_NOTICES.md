# Third-party components

The original project code is MIT licensed. Source headers that specify another
license take precedence for those files.

- Linux parser/decoder test harnesses (including `owner_linux_oracle.c` and
  generated oracle translation units) use GPL-2.0-only. Their purpose is offline
  verification. The firmware codec is independently implemented MIT C.
- Mbed TLS 2.28.10 is an external dependency; its upstream license and notices
  apply to its source and any linked distribution. It is not bundled here.
- Realtek SDK, radio firmware, OEM programs and Microsoft drivers are external
  references. Vendor binary libraries, proprietary firmware images, Windows manifests, driver
  binaries, PDBs and raw hardware dumps are not included in this repository.
- All keys and passwords used by portable tests are synthetic fixtures.

Pinned Linux v6.8 verification source files under `research/.../sources/` retain their upstream GPL-2.0 notices. The Windows native-instruction tests require the corresponding driver binaries from the test machine; those binaries are not distributed.
