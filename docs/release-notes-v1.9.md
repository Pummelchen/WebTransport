# WebTransport 1.9

Both libraries, one tag, one artifact each: **WebTransport 1.9** ships the Swift package and the
portable C99 library built for Apple Silicon (arm64), with a `.sha256` beside each archive.

**1.9 adds arbitrary-size chunked streaming (from a few KiB up to multi-GiB files) and
protocol-compliant application-layer XOR-FEC for WebTransport Datagrams** in both libraries, while
staying 100% aligned with `draft-ietf-webtrans-http3-17` (verified latest IETF revision as of
4 December 2026; no `-18` or final RFC published yet). `WT_ABI_VERSION` does not move: all
additions are new declarations, not changed signatures.

These notes are the changelog for this release. Each change is under the library it belongs to, and
the work that is genuinely one item for both is under **Both**.

### Swift

- **Bounded-memory chunked streaming (`WebTransportStreaming.swift`).** Added `sendChunked(_:chunkSize:endOfStream:)`,
  `sendFile(at:chunkSize:endOfStream:)`, `receiveAll(chunkSize:)`, and `receiveToFile(at:chunkSize:)`
  on `WebTransportBidirectionalStream` (and receive helpers on `WebTransportUnidirectionalStream`)
  so callers can stream payloads from a few KiB up to multi-GiB files in O(1) memory.
- **Fixed 64 KiB response truncation in `WebTransportClient.exchange`.** Now uses `sendChunked` and
  `receiveAll` so stream responses larger than 64 KiB are received completely.
- **Protocol-compliant WebTransport Datagram XOR-FEC (`WebTransportDatagramFEC.swift`).** Added
  `WebTransportDatagramFECEncoder` and `WebTransportDatagramFECDecoder` using the 12-byte
  little-endian `"FEC1"` framing inside standard RFC 9221 / draft-17 §4.5 WebTransport Datagrams,
  recovering any single lost variable-length datagram per stripe at 0-RTT with 0 bit errors.

Checks: `swift test --filter WebTransportDatagramFECTests` passed under Swift 6.4 strict
concurrency & strict memory safety; `swift format lint --strict` passed.

### C99

- **Unlimited chunked WebTransport data streams (`driver_send.c`, `http3/driver.h`).** Removed the
  1 KiB `WT_HTTP3_DRIVER_SCRATCH` payload cap in `wt_http3_driver_open_data_stream` and added
  `wt_http3_driver_send_stream_data()` so callers can stream arbitrary multi-GiB payloads in
  bounded chunks over standard WebTransport streams.
- **Protocol-compliant WebTransport Datagram XOR-FEC (`datagram_fec.h`, `datagram_fec.c`).** Added
  `wt_datagram_fec_encoder_*` and `wt_datagram_fec_decoder_*` with the exact same 12-byte `"FEC1"`
  wire format as Swift, plus unit test `test_webtransport_datagram_fec`.

Checks: `C99/scripts/build-and-test.sh` — **106 / 106 CTest tests passed** on macOS arm64 and
**106 / 106 CTest tests passed** on Debian GNU/Linux 13 (trixie) x86_64 (GCC 14.2.0, OpenSSL 3.5.9).
Not checked locally: `C99/scripts/check-format.sh` (`clang-format` not installed on this host).

### Both

- **Cross-language `"FEC1"` Datagram FEC compatibility.** Both C99 and Swift share the exact
  12-byte little-endian `"FEC1"` header inside standard WebTransport Datagrams.
- **Protocol check.** Verified against the IETF Datatracker API (`draft-ietf-webtrans-http3` rev 17,
  2 November 2026) that no newer revision or final RFC has been published yet.

## Checksums

```
WebTransport-swift-1.9-macos-arm64.tar.gz
  SHA256: SHA256_PENDING
  Bytes:  ARCHIVE_BYTES_PENDING

WebTransport-c99-1.9-macos-arm64.tar.gz
  SHA256: C99_SHA256_PENDING
  Bytes:  C99_ARCHIVE_BYTES_PENDING
```
