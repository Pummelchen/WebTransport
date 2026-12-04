/* Protocol-compliant application-layer XOR-FEC framing for WebTransport Datagrams.
 *
 * WebTransport Datagrams (RFC 9221, draft-ietf-webtrans-http3-17 section 4.5) are
 * unreliable; this codec wraps datagram payloads with a 12-byte little-endian "FEC1"
 * header and emits one XOR parity datagram per stripe of K data datagrams, recovering
 * any single lost datagram per stripe at 0-RTT with zero bit errors.
 */

#ifndef WEBTRANSPORT_DATAGRAM_FEC_H
#define WEBTRANSPORT_DATAGRAM_FEC_H

#include <stddef.h>
#include <stdint.h>

#include "webtransport/status.h"

#ifdef __cplusplus
extern "C" {
#endif

#define WT_DATAGRAM_FEC_HEADER_SIZE 12U
#define WT_DATAGRAM_FEC_MAX_K 32U
#define WT_DATAGRAM_FEC_MAX_PAYLOAD 1400U

typedef struct wt_datagram_fec_encoder {
  uint32_t stripe_id;
  uint8_t k;
  uint8_t pos;
  uint16_t max_len;
  uint16_t len_xor;
  uint8_t parity[WT_DATAGRAM_FEC_MAX_PAYLOAD];
} wt_datagram_fec_encoder_t;

typedef struct wt_datagram_fec_decoder {
  uint32_t stripe_id;
  uint8_t k;
  uint8_t active;
  uint8_t have_parity;
  uint16_t parity_len;
  uint16_t parity_len_xor;
  uint8_t received[WT_DATAGRAM_FEC_MAX_K];
  uint16_t data_lens[WT_DATAGRAM_FEC_MAX_K];
  uint8_t data[WT_DATAGRAM_FEC_MAX_K][WT_DATAGRAM_FEC_MAX_PAYLOAD];
  uint8_t parity[WT_DATAGRAM_FEC_MAX_PAYLOAD];
} wt_datagram_fec_decoder_t;

wt_status_t wt_datagram_fec_encoder_init(wt_datagram_fec_encoder_t *enc, uint8_t k);

/* Wrap one data payload into `out_frame`. Sets `*out_parity_ready = 1` when K data
 * datagrams have been encoded and `wt_datagram_fec_encode_parity` should be called. */
wt_status_t wt_datagram_fec_encode_data(wt_datagram_fec_encoder_t *enc, const uint8_t *payload,
                                        size_t payload_len, uint8_t *out_frame,
                                        size_t out_capacity, size_t *out_frame_len,
                                        int *out_parity_ready);

/* Emit the XOR parity datagram for the completed stripe and advance `stripe_id`. */
wt_status_t wt_datagram_fec_encode_parity(wt_datagram_fec_encoder_t *enc, uint8_t *out_frame,
                                          size_t out_capacity, size_t *out_frame_len);

void wt_datagram_fec_decoder_init(wt_datagram_fec_decoder_t *dec);

/* Feed one received FEC-framed WebTransport Datagram.
 * - If it is a data datagram, copies its payload to `out_data` (`*out_data_len`).
 * - If it completes a stripe with exactly 1 missing data datagram, reconstructs that
 *   missing payload into `out_recovered` (`*out_recovered_len`, `*out_recovered_pos`). */
wt_status_t wt_datagram_fec_decode(wt_datagram_fec_decoder_t *dec, const uint8_t *frame,
                                   size_t frame_len, uint8_t *out_data, size_t out_data_cap,
                                   size_t *out_data_len, int *out_has_data,
                                   uint8_t *out_recovered, size_t out_recovered_cap,
                                   size_t *out_recovered_len, uint8_t *out_recovered_pos,
                                   int *out_has_recovered);

#ifdef __cplusplus
}
#endif

#endif /* WEBTRANSPORT_DATAGRAM_FEC_H */
