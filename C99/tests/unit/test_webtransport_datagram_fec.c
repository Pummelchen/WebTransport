#include "webtransport/webtransport/datagram_fec.h"

#include <stdio.h>
#include <string.h>

int main(void) {
  wt_datagram_fec_encoder_t enc;
  wt_datagram_fec_decoder_t dec;
  if (wt_datagram_fec_encoder_init(&enc, 4U) != WT_OK) return 1;
  wt_datagram_fec_decoder_init(&dec);

  /* Variable-length datagrams (64 B, 512 B, 1200 B, 333 B) */
  static const size_t lens[4] = {64U, 512U, 1200U, 333U};
  uint8_t payloads[4][1200];
  uint8_t frames[5][WT_DATAGRAM_FEC_HEADER_SIZE + WT_DATAGRAM_FEC_MAX_PAYLOAD];
  size_t flens[5];

  for (size_t i = 0U; i < 4U; i++) {
    for (size_t b = 0U; b < lens[i]; b++) {
      payloads[i][b] = (uint8_t)((i * 53U + b * 17U + 9U) & 0xFFU);
    }
    int ready = 0;
    if (wt_datagram_fec_encode_data(&enc, payloads[i], lens[i], frames[i], sizeof(frames[i]),
                                    &flens[i], &ready) != WT_OK) {
      return 2;
    }
    if ((i < 3U && ready != 0) || (i == 3U && ready != 1)) return 3;
  }
  if (wt_datagram_fec_encode_parity(&enc, frames[4], sizeof(frames[4]), &flens[4]) != WT_OK) {
    return 4;
  }

  /* Drop datagram #2 (1200 B) and verify 0-bit-error recovery from parity */
  uint8_t out_data[WT_DATAGRAM_FEC_MAX_PAYLOAD];
  uint8_t out_rec[WT_DATAGRAM_FEC_MAX_PAYLOAD];
  size_t out_dlen = 0U, out_rlen = 0U;
  uint8_t rec_pos = 0U;
  int has_data = 0, has_rec = 0;

  for (size_t i = 0U; i < 5U; i++) {
    if (i == 2U) continue; /* simulate packet loss */
    if (wt_datagram_fec_decode(&dec, frames[i], flens[i], out_data, sizeof(out_data), &out_dlen,
                               &has_data, out_rec, sizeof(out_rec), &out_rlen, &rec_pos,
                               &has_rec) != WT_OK) {
      return 5;
    }
    if (i < 4U) {
      if (!has_data || out_dlen != lens[i] || memcmp(out_data, payloads[i], lens[i]) != 0) {
        return 6;
      }
    }
  }
  if (!has_rec || rec_pos != 2U || out_rlen != lens[2] ||
      memcmp(out_rec, payloads[2], lens[2]) != 0) {
    fprintf(stderr, "FEC recovery mismatch: has_rec=%d pos=%u len=%zu\n", has_rec,
            (unsigned)rec_pos, out_rlen);
    return 7;
  }
  return 0;
}
