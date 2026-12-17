/*
 *  SPDX-License-Identifier: MIT
 */

// Reference - https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.197.pdf
// Tested against Appendix C.1

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include "../aes.h"
#include "../compat.h"
#include "../fields_bf8.h"
#include "parameters.h"

#include "catch2_helpers.hpp"
#include <algorithm>
#include <array>
#include <cstring>
#include <random>
#include <vector>

#include "faest_tvs.hpp"
#include "utils.hpp"

namespace {
  typedef std::array<uint8_t, 16> block_t;
  typedef std::array<uint8_t, 24> block192_t;
  typedef std::array<uint8_t, 32> block256_t;
} // namespace

namespace aes {

  TEST_CASE("aes/test_aes128", "[aes]") {
    constexpr uint8_t key_128[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    };
    constexpr uint8_t plaintext_128[16] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    };
    constexpr block_t expected_128 = {
        0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
        0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a,
    };

    aes_round_keys_t ctx;
    aes128_init_round_keys(&ctx, key_128);

    block_t output_128;
    aes128_encrypt_block(&ctx, plaintext_128, output_128.data());

    CHECK(output_128 == expected_128);
  }

  TEST_CASE("aes/test_aes192", "[aes]") {
    constexpr uint8_t key_192[24] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    };
    constexpr uint8_t plaintext_192[16] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    };
    constexpr block_t expected_192 = {
        0xdd, 0xa9, 0x7c, 0xa4, 0x86, 0x4c, 0xdf, 0xe0,
        0x6e, 0xaf, 0x70, 0xa0, 0xec, 0x0d, 0x71, 0x91,
    };

    aes_round_keys_t ctx;
    aes192_init_round_keys(&ctx, key_192);

    block_t output_192;
    aes192_encrypt_block(&ctx, plaintext_192, output_192.data());

    CHECK(output_192 == expected_192);
  }

  TEST_CASE("aes/test_aes256", "[aes]") {
    constexpr uint8_t key_256[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
        0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
        0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    };
    constexpr uint8_t plaintext_256[16] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    };
    constexpr block_t expected_256 = {
        0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf,
        0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89,
    };

    aes_round_keys_t ctx;
    aes256_init_round_keys(&ctx, key_256);

    block_t output_256;
    aes256_encrypt_block(&ctx, plaintext_256, output_256.data());

    CHECK(output_256 == expected_256);
  }

  TEST_CASE("aes/test_rijndael192", "[aes]") {
    constexpr block192_t key_192       = {0x80, 0x00};
    constexpr block192_t expected_192  = {0x56, 0x4d, 0x36, 0xfd, 0xeb, 0x8b, 0xf7, 0xe2,
                                          0x75, 0xf0, 0x10, 0xb2, 0xf5, 0xee, 0x69, 0xcf,
                                          0xea, 0xe6, 0x7e, 0xa0, 0xe3, 0x7e, 0x32, 0x09};
    constexpr block192_t plaintext_192 = {0};

    aes_round_keys_t ctx;
    rijndael192_init_round_keys(&ctx, key_192.data());

    block192_t output_192;
    rijndael192_encrypt_block(&ctx, plaintext_192.data(), output_192.data());

    CHECK(output_192 == expected_192);
  }

  TEST_CASE("aes/test_rijndael256", "[aes]") {
    constexpr block256_t key_256      = {0x80, 0x00};
    constexpr block256_t expected_256 = {
        0xE6, 0x2A, 0xBC, 0xE0, 0x69, 0x83, 0x7B, 0x65, 0x30, 0x9B, 0xE4,
        0xED, 0xA2, 0xC0, 0xE1, 0x49, 0xFE, 0x56, 0xC0, 0x7B, 0x70, 0x82,
        0xD3, 0x28, 0x7F, 0x59, 0x2C, 0x4A, 0x49, 0x27, 0xA2, 0x77,
    };
    constexpr block256_t plaintext_256 = {0};

    aes_round_keys_t ctx;
    rijndael256_init_round_keys(&ctx, key_256.data());

    block256_t output_256;
    rijndael256_encrypt_block(&ctx, plaintext_256.data(), output_256.data());

    CHECK(output_256 == expected_256);
  }

  TEST_CASE("aes/test_extend_witness_new_aes128", "[aes]") {
    namespace tv = faest_tvs::faest_128s;
    auto params  = faest_get_paramset(FAEST_128S);

    std::vector<uint8_t> witness;
    witness.resize(params->ell / 8);

    aes_extend_witness_7(witness.data(), tv::sk.data() + params->owf_input_size, tv::sk.data(),
                         params);

    std::vector<uint8_t> expected_witness{tv::witness.begin(), tv::witness.end()};
    CHECK(expected_witness == witness);
  }

  TEST_CASE("aes/test_extend_witness_new_aes192", "[aes]") {
    namespace tv = faest_tvs::faest_192s;
    auto params  = faest_get_paramset(FAEST_192S);

    std::vector<uint8_t> witness;
    witness.resize(params->ell / 8);

    aes_extend_witness_7(witness.data(), tv::sk.data() + params->owf_input_size, tv::sk.data(),
                         params);

#if !(defined(FAEST_BETA2_SHARED_STATE2) && FAEST_BETA2_SHARED_STATE2)
    std::vector<uint8_t> expected_witness{tv::witness.begin(), tv::witness.end()};
    CHECK(expected_witness == witness);
#else
    const size_t lke_b  = params->Lke / 8;
    const size_t lenc_b = params->Lenc / 8;
    REQUIRE(witness.size() == lke_b + 2 * lenc_b - 12);
    // Key schedule + Block 0 match upstream identically.
    CHECK(std::equal(witness.begin(), witness.begin() + static_cast<std::ptrdiff_t>(lke_b + lenc_b),
                     tv::witness.begin()));
    // Block 1 state_2 shares 12 bytes with Block 0; the 4 differing bytes are {0, 13, 10, 7}.
    const size_t b0_s2 = lke_b;
    const size_t b1_s2 = lke_b + lenc_b;
    constexpr std::array<size_t, 4> diff_idx{0, 13, 10, 7};
    for (size_t i = 0; i < 16; ++i) {
      if (std::find(diff_idx.begin(), diff_idx.end(), i) == diff_idx.end()) {
        CHECK(tv::witness[b1_s2 + i] == tv::witness[b0_s2 + i]);
      }
    }
    for (size_t j = 0; j < 4; ++j) {
      CHECK(witness[b1_s2 + j] == tv::witness[b1_s2 + diff_idx[j]]);
    }
    // Block 1 rounds 4..10 match upstream identically.
    CHECK(std::equal(witness.begin() + static_cast<std::ptrdiff_t>(b1_s2 + 4), witness.end(),
                     tv::witness.begin() + static_cast<std::ptrdiff_t>(b1_s2 + 16)));
#endif
  }

  TEST_CASE("aes/test_extend_witness_new_aes256", "[aes]") {
    namespace tv = faest_tvs::faest_256s;
    auto params  = faest_get_paramset(FAEST_256S);

    std::vector<uint8_t> witness;
    witness.resize(params->ell / 8);

    aes_extend_witness_7(witness.data(), tv::sk.data() + params->owf_input_size, tv::sk.data(),
                         params);

#if !(defined(FAEST_AES256_ODD_STRAND) && FAEST_AES256_ODD_STRAND) &&                              \
    !(defined(FAEST_BETA2_SHARED_STATE2) && FAEST_BETA2_SHARED_STATE2)
    std::vector<uint8_t> expected_witness{tv::witness.begin(), tv::witness.end()};
    CHECK(expected_witness == witness);
#else
    const size_t lke_b    = params->Lke / 8;
    const size_t lenc_b   = params->Lenc / 8;
    const size_t tv_lke_b = 84;
    const size_t tv_b0_s2 = tv_lke_b;

#if defined(FAEST_BETA2_SHARED_STATE2) && FAEST_BETA2_SHARED_STATE2
    const size_t tv_b1_s2 = tv_lke_b + lenc_b;
    REQUIRE(witness.size() == lke_b + 2 * lenc_b - 12);
    CHECK(std::equal(witness.begin() + static_cast<std::ptrdiff_t>(lke_b),
                     witness.begin() + static_cast<std::ptrdiff_t>(lke_b + lenc_b),
                     tv::witness.begin() + static_cast<std::ptrdiff_t>(tv_b0_s2)));
    constexpr std::array<size_t, 4> diff_idx{0, 13, 10, 7};
    for (size_t i = 0; i < 16; ++i) {
      if (std::find(diff_idx.begin(), diff_idx.end(), i) == diff_idx.end()) {
        CHECK(tv::witness[tv_b1_s2 + i] == tv::witness[tv_b0_s2 + i]);
      }
    }
    for (size_t j = 0; j < 4; ++j) {
      CHECK(witness[lke_b + lenc_b + j] == tv::witness[tv_b1_s2 + diff_idx[j]]);
    }
    CHECK(std::equal(witness.begin() + static_cast<std::ptrdiff_t>(lke_b + lenc_b + 4),
                     witness.end(),
                     tv::witness.begin() + static_cast<std::ptrdiff_t>(tv_b1_s2 + 16)));
#else
    REQUIRE(witness.size() == lke_b + 2 * lenc_b);
    CHECK(std::equal(witness.begin() + static_cast<std::ptrdiff_t>(lke_b), witness.end(),
                     tv::witness.begin() + static_cast<std::ptrdiff_t>(tv_b0_s2)));
#endif

#if defined(FAEST_AES256_ODD_STRAND) && FAEST_AES256_ODD_STRAND
    REQUIRE(params->Lke == 352);

    // All 60 FIPS-197 round-key words reconstruct uniquely from the 11 committed words via A^{-1}.
    const auto sbox = [](uint8_t x) -> uint8_t {
      const uint8_t inv = bf8_inv(x);
      return static_cast<uint8_t>(inv ^ rotl8(inv, 1) ^ rotl8(inv, 2) ^ rotl8(inv, 3) ^
                                  rotl8(inv, 4) ^ 0x63);
    };
    const auto inv_sbox = [](uint8_t y) -> uint8_t {
      return bf8_inv(static_cast<uint8_t>(rotl8(y, 1) ^ rotl8(y, 3) ^ rotl8(y, 6) ^ 0x05));
    };

    aes_round_keys_t expected_rk{};
    expand_key(&expected_rk, tv::sk.data() + params->owf_input_size, 8, 4, 14);

    uint8_t rk[60 * 4] = {0};
    std::memcpy(rk, witness.data(), 16);
    for (unsigned int t = 1; t <= 7; ++t) {
      const unsigned int base_w = 8 * t;
      std::memcpy(rk + 4 * base_w, witness.data() + 4 * (3 + t), 4);
      for (unsigned int c = 1; c < 4; ++c) {
        const unsigned int cur = base_w + c;
        for (unsigned int b = 0; b < 4; ++b) {
          rk[4 * cur + b] = static_cast<uint8_t>(rk[4 * (cur - 8) + b] ^ rk[4 * (cur - 1) + b]);
        }
      }
    }
    uint8_t y[7][4] = {};
    uint8_t s[6][4] = {};
    for (unsigned int t = 1; t <= 7; ++t) {
      for (unsigned int j = 0; j < 4; ++j) {
        uint8_t x = static_cast<uint8_t>(rk[32 * t + j] ^ rk[32 * (t - 1) + j] ^
                                         (j == 0 ? aes_round_constants[t - 1] : 0));
        y[t - 1][(j + 1) % 4] = inv_sbox(x);
      }
    }
    for (unsigned int r = 1; r <= 6; ++r) {
      for (unsigned int b = 0; b < 4; ++b) {
        s[r - 1][b] = sbox(rk[4 * (8 * r + 3) + b]);
      }
    }
    for (unsigned int b = 0; b < 4; ++b) {
      const uint8_t u0 = y[0][b];
      const uint8_t u1 = static_cast<uint8_t>(y[1][b] ^ s[0][b]);
      const uint8_t u2 = static_cast<uint8_t>(y[2][b] ^ s[1][b]);
      const uint8_t u3 = static_cast<uint8_t>(y[3][b] ^ s[2][b]);
      rk[4 * 7 + b]    = u0;
      rk[4 * 6 + b]    = static_cast<uint8_t>(u0 ^ u3);
      rk[4 * 5 + b]    = static_cast<uint8_t>(u0 ^ u2);
      rk[4 * 4 + b]    = static_cast<uint8_t>(u0 ^ u1 ^ u2 ^ u3);
    }
    for (unsigned int r = 1; r < 7; ++r) {
      const unsigned int cur  = 8 * r + 4;
      const unsigned int prev = 8 * (r - 1) + 4;
      for (unsigned int b = 0; b < 4; ++b) {
        rk[4 * cur + b] = static_cast<uint8_t>(rk[4 * prev + b] ^ s[r - 1][b]);
      }
      for (unsigned int c = 1; c < 4; ++c) {
        for (unsigned int b = 0; b < 4; ++b) {
          rk[4 * (cur + c) + b] =
              static_cast<uint8_t>(rk[4 * (prev + c) + b] ^ rk[4 * (cur + c - 1) + b]);
        }
      }
    }
    for (unsigned int w_idx = 0; w_idx < 60; ++w_idx) {
      const aes_word_t word = expected_rk.round_keys[w_idx / 4][w_idx % 4];
      uint8_t exp_w[4];
      for (unsigned int b = 0; b < 4; ++b) {
        exp_w[b] = static_cast<uint8_t>(word >> (8 * b));
      }
      CHECK(std::memcmp(rk + 4 * w_idx, exp_w, 4) == 0);
    }
    for (unsigned int idx = 0; idx < 3; ++idx) {
      for (unsigned int b = 0; b < 4; ++b) {
        CHECK((y[4 + idx][b] ^ y[idx][b] ^ s[3 + idx][b]) == 0);
      }
    }
#else
    CHECK(std::equal(witness.begin(), witness.begin() + static_cast<std::ptrdiff_t>(tv_lke_b),
                     tv::witness.begin()));
#endif
#endif
  }

  TEST_CASE("aes/test_extend_witness_new_em128", "[aes]") {
    namespace tv = faest_tvs::faest_em_128s;
    auto params  = faest_get_paramset(FAEST_EM_128S);

    std::vector<uint8_t> witness;
    witness.resize(params->ell / 8);

    aes_extend_witness_7(witness.data(), tv::sk.data() + params->owf_input_size, tv::sk.data(),
                         params);

    std::vector<uint8_t> expected_witness{tv::witness.begin(), tv::witness.end()};
    CHECK(expected_witness == witness);
  }

  TEST_CASE("aes/test_extend_witness_new_em192", "[aes]") {
    namespace tv = faest_tvs::faest_em_192s;
    auto params  = faest_get_paramset(FAEST_EM_192S);

    std::vector<uint8_t> witness;
    witness.resize(params->ell / 8);

    aes_extend_witness_7(witness.data(), tv::sk.data() + params->owf_input_size, tv::sk.data(),
                         params);

    std::vector<uint8_t> expected_witness{tv::witness.begin(), tv::witness.end()};
    CHECK(expected_witness == witness);
  }

  TEST_CASE("aes/test_extend_witness_new_em256", "[aes]") {
    namespace tv = faest_tvs::faest_em_256s;
    auto params  = faest_get_paramset(FAEST_EM_256S);

    std::vector<uint8_t> witness;
    witness.resize(params->ell / 8);

    aes_extend_witness_7(witness.data(), tv::sk.data() + params->owf_input_size, tv::sk.data(),
                         params);

    std::vector<uint8_t> expected_witness{tv::witness.begin(), tv::witness.end()};
    CHECK(expected_witness == witness);
  }
} // namespace aes
