#include "webtransport/webtransport/datagram_fec.h"

#include <string.h>

#define WT_FEC_MAGIC 0x31434546U /* "FEC1" */

static void put_u32_le(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xFFU);
  p[1] = (uint8_t)((v >> 8) & 0xFFU);
  p[2] = (uint8_t)((v >> 16) & 0xFFU);
  p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static uint32_t get_u32_le(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put_u16_le(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v & 0xFFU);
  p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static uint16_t get_u16_le(const uint8_t *p) {
  return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

wt_status_t wt_datagram_fec_encoder_init(wt_datagram_fec_encoder_t *enc, uint8_t k) {
  if (enc == NULL || k == 0U || k > WT_DATAGRAM_FEC_MAX_K) return WT_ERR_INVALID_ARGUMENT;
  memset(enc, 0, sizeof(*enc));
  enc->k = k;
  return WT_OK;
}

wt_status_t wt_datagram_fec_encode_data(wt_datagram_fec_encoder_t *enc, const uint8_t *payload,
                                        size_t payload_len, uint8_t *out_frame,
                                        size_t out_capacity, size_t *out_frame_len,
                                        int *out_parity_ready) {
  if (enc == NULL || out_frame == NULL || out_frame_len == NULL || out_parity_ready == NULL) {
    return WT_ERR_INVALID_ARGUMENT;
  }
  if (payload == NULL && payload_len != 0U) return WT_ERR_INVALID_ARGUMENT;
  if (payload_len > WT_DATAGRAM_FEC_MAX_PAYLOAD) return WT_ERR_LIMIT;
  if (out_capacity < WT_DATAGRAM_FEC_HEADER_SIZE + payload_len) return WT_ERR_LIMIT;
  if (enc->pos >= enc->k) return WT_ERR_STATE;

  put_u32_le(out_frame, WT_FEC_MAGIC);
  put_u32_le(out_frame + 4U, enc->stripe_id);
  out_frame[8] = enc->k;
  out_frame[9] = enc->pos;
  put_u16_le(out_frame + 10U, (uint16_t)payload_len);
  if (payload_len > 0U) {
    memcpy(out_frame + WT_DATAGRAM_FEC_HEADER_SIZE, payload, payload_len);
  }
  for (size_t i = 0U; i < payload_len; i++) {
    enc->parity[i] ^= payload[i];
  }
  if (payload_len > enc->max_len) enc->max_len = (uint16_t)payload_len;
  enc->len_xor ^= (uint16_t)payload_len;
  enc->pos++;
  *out_frame_len = WT_DATAGRAM_FEC_HEADER_SIZE + payload_len;
  *out_parity_ready = (enc->pos == enc->k) ? 1 : 0;
  return WT_OK;
}

wt_status_t wt_datagram_fec_encode_parity(wt_datagram_fec_encoder_t *enc, uint8_t *out_frame,
                                          size_t out_capacity, size_t *out_frame_len) {
  if (enc == NULL || out_frame == NULL || out_frame_len == NULL) return WT_ERR_INVALID_ARGUMENT;
  if (enc->pos == 0U) return WT_ERR_STATE;
  if (out_capacity < WT_DATAGRAM_FEC_HEADER_SIZE + (size_t)enc->max_len) return WT_ERR_LIMIT;

  put_u32_le(out_frame, WT_FEC_MAGIC);
  put_u32_le(out_frame + 4U, enc->stripe_id);
  out_frame[8] = enc->k;
  out_frame[9] = enc->k;
  put_u16_le(out_frame + 10U, enc->len_xor);
  if (enc->max_len > 0U) {
    memcpy(out_frame + WT_DATAGRAM_FEC_HEADER_SIZE, enc->parity, enc->max_len);
  }
  *out_frame_len = WT_DATAGRAM_FEC_HEADER_SIZE + (size_t)enc->max_len;

  enc->stripe_id++;
  enc->pos = 0U;
  enc->max_len = 0U;
  enc->len_xor = 0U;
  memset(enc->parity, 0, sizeof(enc->parity));
  return WT_OK;
}

void wt_datagram_fec_decoder_init(wt_datagram_fec_decoder_t *dec) {
  if (dec != NULL) memset(dec, 0, sizeof(*dec));
}

static wt_status_t try_recover(wt_datagram_fec_decoder_t *dec, uint8_t *out_recovered,
                               size_t out_recovered_cap, size_t *out_recovered_len,
                               uint8_t *out_recovered_pos, int *out_has_recovered) {
  if (dec->have_parity == 0U) return WT_OK;
  uint8_t missing = 0U;
  uint8_t miss_pos = 0U;
  for (uint8_t i = 0U; i < dec->k; i++) {
    if (dec->received[i] == 0U) {
      missing++;
      miss_pos = i;
    }
  }
  if (missing != 1U) return WT_OK;

  uint16_t rec_len = dec->parity_len_xor;
  for (uint8_t i = 0U; i < dec->k; i++) {
    if (i != miss_pos) rec_len ^= dec->data_lens[i];
  }
  if (rec_len > WT_DATAGRAM_FEC_MAX_PAYLOAD || (size_t)rec_len > out_recovered_cap) {
    return WT_ERR_LIMIT;
  }
  memcpy(dec->data[miss_pos], dec->parity, dec->parity_len);
  for (uint8_t i = 0U; i < dec->k; i++) {
    if (i == miss_pos) continue;
    for (uint16_t b = 0U; b < dec->data_lens[i]; b++) {
      dec->data[miss_pos][b] ^= dec->data[i][b];
    }
  }
  dec->received[miss_pos] = 1U;
  dec->data_lens[miss_pos] = rec_len;
  if (rec_len > 0U) memcpy(out_recovered, dec->data[miss_pos], rec_len);
  *out_recovered_len = rec_len;
  *out_recovered_pos = miss_pos;
  *out_has_recovered = 1;
  return WT_OK;
}

wt_status_t wt_datagram_fec_decode(wt_datagram_fec_decoder_t *dec, const uint8_t *frame,
                                   size_t frame_len, uint8_t *out_data, size_t out_data_cap,
                                   size_t *out_data_len, int *out_has_data,
                                   uint8_t *out_recovered, size_t out_recovered_cap,
                                   size_t *out_recovered_len, uint8_t *out_recovered_pos,
                                   int *out_has_recovered) {
  if (dec == NULL || frame == NULL || out_data == NULL || out_data_len == NULL ||
      out_has_data == NULL || out_recovered == NULL || out_recovered_len == NULL ||
      out_recovered_pos == NULL || out_has_recovered == NULL) {
    return WT_ERR_INVALID_ARGUMENT;
  }
  *out_has_data = 0;
  *out_data_len = 0U;
  *out_has_recovered = 0;
  *out_recovered_len = 0U;
  *out_recovered_pos = 0U;

  if (frame_len < WT_DATAGRAM_FEC_HEADER_SIZE) return WT_ERR_PROTOCOL;
  if (get_u32_le(frame) != WT_FEC_MAGIC) return WT_ERR_PROTOCOL;
  uint32_t stripe_id = get_u32_le(frame + 4U);
  uint8_t k = frame[8];
  uint8_t pos = frame[9];
  uint16_t hdr_len = get_u16_le(frame + 10U);
  size_t body_len = frame_len - WT_DATAGRAM_FEC_HEADER_SIZE;
  if (k == 0U || k > WT_DATAGRAM_FEC_MAX_K || pos > k || body_len > WT_DATAGRAM_FEC_MAX_PAYLOAD) {
    return WT_ERR_PROTOCOL;
  }
  if (pos < k && body_len != (size_t)hdr_len) return WT_ERR_PROTOCOL;

  if (dec->active == 0U || dec->stripe_id != stripe_id) {
    memset(dec, 0, sizeof(*dec));
    dec->active = 1U;
    dec->stripe_id = stripe_id;
    dec->k = k;
  }
  if (dec->k != k) return WT_ERR_PROTOCOL;

  if (pos < k) {
    if (body_len > out_data_cap) return WT_ERR_LIMIT;
    if (body_len > 0U) {
      memcpy(dec->data[pos], frame + WT_DATAGRAM_FEC_HEADER_SIZE, body_len);
      memcpy(out_data, frame + WT_DATAGRAM_FEC_HEADER_SIZE, body_len);
    }
    dec->received[pos] = 1U;
    dec->data_lens[pos] = (uint16_t)body_len;
    *out_data_len = body_len;
    *out_has_data = 1;
  } else {
    if (body_len > 0U) {
      memcpy(dec->parity, frame + WT_DATAGRAM_FEC_HEADER_SIZE, body_len);
    }
    dec->parity_len = (uint16_t)body_len;
    dec->parity_len_xor = hdr_len;
    dec->have_parity = 1U;
  }

  return try_recover(dec, out_recovered, out_recovered_cap, out_recovered_len, out_recovered_pos,
                     out_has_recovered);
}
