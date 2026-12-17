/*
 *  SPDX-License-Identifier: MIT
 */

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include "field_test_backend.hpp"

#include "aes.h"
#include "compat.h"
#include "fields_bf8.h"
#include "parameters.h"

#include "catch2_helpers.hpp"
#include <algorithm>
#include <array>
#include <cstring>
#include <random>
#include <vector>

#include "faest_tvs.hpp"
#include "utils.hpp"

FAEST_FIELD_TEST_BEGIN

namespace aes_prover_verifier {
  namespace {
    void check_constraints_match_expected() {
      std::mt19937_64 rd{0x5eed};

      const struct {
        faest_paramid_t id;
        const uint8_t* pk;
        const uint8_t* sk;
        const uint8_t* witness;
      } test_cases[] = {
          {FAEST_128S, faest_tvs::faest_128s::pk.data(), faest_tvs::faest_128s::sk.data(),
           faest_tvs::faest_128s::witness.data()},
          {FAEST_192S, faest_tvs::faest_192s::pk.data(), faest_tvs::faest_192s::sk.data(),
           faest_tvs::faest_192s::witness.data()},
          {FAEST_256S, faest_tvs::faest_256s::pk.data(), faest_tvs::faest_256s::sk.data(),
           faest_tvs::faest_256s::witness.data()},
          {FAEST_EM_128S, faest_tvs::faest_em_128s::pk.data(), faest_tvs::faest_em_128s::sk.data(),
           faest_tvs::faest_em_128s::witness.data()},
          {FAEST_EM_192S, faest_tvs::faest_em_192s::pk.data(), faest_tvs::faest_em_192s::sk.data(),
           faest_tvs::faest_em_192s::witness.data()},
          {FAEST_EM_256S, faest_tvs::faest_em_256s::pk.data(), faest_tvs::faest_em_256s::sk.data(),
           faest_tvs::faest_em_256s::witness.data()},
          {FAEST_192F, faest_tvs::faest_192f::pk.data(), faest_tvs::faest_192f::sk.data(),
           faest_tvs::faest_192f::witness.data()},
      };

      for (const auto& tv : test_cases) {
        const auto id      = tv.id;
        const auto* params = faest_get_paramset(id);
        const size_t bytes = params->lambda / 8;

        std::vector<uint8_t> matrix_data(params->ell * bytes);
        std::vector<uint8_t> challenge(3 * bytes + 8);
        std::vector<uint8_t> delta(bytes);
        for (auto& buffer : {&matrix_data, &challenge, &delta}) {
          std::generate(buffer->begin(), buffer->end(),
                        [&rd] { return static_cast<uint8_t>(rd() >> 56); });
        }

        std::vector<uint8_t> witness((params->ell + 7) / 8);
        bool recompute_witness = false;
#if defined(FAEST_AES256_ODD_STRAND) && FAEST_AES256_ODD_STRAND
        if (params->lambda == 256 && !faest_is_em(params)) {
          recompute_witness = true;
        }
#endif
#if defined(FAEST_BETA2_SHARED_STATE2) && FAEST_BETA2_SHARED_STATE2
        if (params->lambda >= 192 && !faest_is_em(params)) {
          recompute_witness = true;
        }
#endif
        if (recompute_witness) {
          aes_extend_witness_7(witness.data(), tv.sk + params->owf_input_size, tv.sk, params);
        } else {
          std::copy_n(tv.witness, witness.size(), witness.begin());
        }
        std::vector<uint8_t> in(params->owf_input_size);
        std::copy_n(tv.pk, in.size(), in.begin());
        std::vector<uint8_t> out(params->owf_output_size);
        std::copy_n(tv.pk + in.size(), out.size(), out.begin());

        const byte_matrix_t matrix{matrix_data.data(), bytes};
        std::vector<uint8_t> u((D_ZK - 1) * bytes);
        std::vector<uint8_t> v(D_ZK * bytes);
        std::vector<uint8_t> a0(bytes);
        std::vector<uint8_t> coefficients((D_ZK - 1) * bytes);
        std::vector<uint8_t> expected_a0(bytes);
        std::vector<uint8_t> expected_coefficients((D_ZK - 1) * bytes);
        std::vector<uint8_t> actual(bytes);
        std::vector<uint8_t> expected(bytes);

        const auto prover = [params](const faest_field_backend_t& backend) {
          return params->lambda == 128   ? backend.aes_128_prover
                 : params->lambda == 192 ? backend.aes_192_prover
                                         : backend.aes_256_prover;
        };
        const auto verifier = [params](const faest_field_backend_t& backend) {
          return params->lambda == 128   ? backend.aes_128_verifier
                 : params->lambda == 192 ? backend.aes_192_verifier
                                         : backend.aes_256_verifier;
        };

        const auto& reference = FAEST_BACKEND_TABLE(FAEST_TEST_REFERENCE_BACKEND);
        const auto& backend   = FAEST_BACKEND_TABLE(FAEST_FIELD_BACKEND);
        prover(reference)(expected_a0.data(), expected_coefficients.data(), witness.data(), &matrix,
                          u.data(), v.data(), in.data(), out.data(), challenge.data(), params);
        verifier(reference)(expected.data(), witness.data(), &matrix, v.data(), in.data(),
                            out.data(), challenge.data(), delta.data(),
                            expected_coefficients.data(), params);
        INFO("reference " << reference.name << ", parameter set " << faest_get_param_name(id));
        CHECK(expected == expected_a0);

        INFO("backend " FAEST_FIELD_TEST_STRING(FAEST_FIELD_BACKEND) " parameter set "
             << faest_get_param_name(id));
        prover(backend)(a0.data(), coefficients.data(), witness.data(), &matrix, u.data(), v.data(),
                        in.data(), out.data(), challenge.data(), params);
        CHECK(a0 == expected_a0);
        for (unsigned int degree = 1; degree < D_ZK; ++degree) {
          const auto offset               = (degree - 1) * bytes;
          const auto coefficient          = coefficients.begin() + offset;
          const auto expected_coefficient = expected_coefficients.begin() + offset;
          INFO("coefficient a" << degree);
          CHECK(std::vector<uint8_t>(coefficient, coefficient + bytes) ==
                std::vector<uint8_t>(expected_coefficient, expected_coefficient + bytes));
        }

        verifier(backend)(actual.data(), witness.data(), &matrix, v.data(), in.data(), out.data(),
                          challenge.data(), delta.data(), expected_coefficients.data(), params);
        CHECK(actual == expected);
      }
    }
  } // namespace

  FAEST_FIELD_TEST_CASE("aes_prover_verifier/matches_expected", "aes_prover_verifier") {
    check_constraints_match_expected();
  }

#if (defined(FAEST_AES256_ODD_STRAND) && FAEST_AES256_ODD_STRAND) ||                               \
    (defined(FAEST_BETA2_SHARED_STATE2) && FAEST_BETA2_SHARED_STATE2)
  namespace {
    uint8_t test_sbox(uint8_t x) {
      const uint8_t inv = bf8_inv(x);
      return static_cast<uint8_t>(inv ^ rotl8(inv, 1) ^ rotl8(inv, 2) ^ rotl8(inv, 3) ^
                                  rotl8(inv, 4) ^ 0x63);
    }

#if defined(FAEST_AES256_ODD_STRAND) && FAEST_AES256_ODD_STRAND
    uint8_t test_inv_sbox(uint8_t y) {
      return bf8_inv(static_cast<uint8_t>(rotl8(y, 1) ^ rotl8(y, 3) ^ rotl8(y, 6) ^ 0x05));
    }
#endif

    void test_shift_rows(std::array<uint8_t, 16>& st) {
      const auto src = st;
      for (size_t c = 0; c < 4; ++c) {
        for (size_t r = 0; r < 4; ++r) {
          st[4 * c + r] = src[4 * ((c + r) % 4) + r];
        }
      }
    }

    void test_mix_columns(std::array<uint8_t, 16>& st) {
      for (size_t c = 0; c < 4; ++c) {
        const uint8_t a0 = st[4 * c + 0];
        const uint8_t a1 = st[4 * c + 1];
        const uint8_t a2 = st[4 * c + 2];
        const uint8_t a3 = st[4 * c + 3];
        st[4 * c + 0]    = static_cast<uint8_t>(bf8_mul(2, a0) ^ bf8_mul(3, a1) ^ a2 ^ a3);
        st[4 * c + 1]    = static_cast<uint8_t>(a0 ^ bf8_mul(2, a1) ^ bf8_mul(3, a2) ^ a3);
        st[4 * c + 2]    = static_cast<uint8_t>(a0 ^ a1 ^ bf8_mul(2, a2) ^ bf8_mul(3, a3));
        st[4 * c + 3]    = static_cast<uint8_t>(bf8_mul(3, a0) ^ a1 ^ a2 ^ bf8_mul(2, a3));
      }
    }

    // Continue AES rounds 3..num_rounds from a post-ShiftRows Round-2 state, writing even states
    // (state_4, state_6, ..., state_{R-2}) into tail_states and the final ciphertext into out_blk.
    void test_continue_from_state2(const std::array<uint8_t, 16>& state2, const uint8_t* rk,
                                   unsigned int num_rounds, uint8_t* tail_states,
                                   uint8_t* out_blk) {
      auto st = state2;
      test_mix_columns(st);
      for (size_t i = 0; i < 16; ++i) {
        st[i] ^= rk[2 * 16 + i];
      }
      size_t off = 0;
      for (unsigned int rnd = 3; rnd < num_rounds; ++rnd) {
        for (auto& b : st) {
          b = test_sbox(b);
        }
        test_shift_rows(st);
        if (rnd % 2 == 0) {
          std::copy(st.begin(), st.end(), tail_states + off);
          off += 16;
        }
        test_mix_columns(st);
        for (size_t i = 0; i < 16; ++i) {
          st[i] ^= rk[rnd * 16 + i];
        }
      }
      for (auto& b : st) {
        b = test_sbox(b);
      }
      test_shift_rows(st);
      for (size_t i = 0; i < 16; ++i) {
        out_blk[i] = static_cast<uint8_t>(st[i] ^ rk[num_rounds * 16 + i]);
      }
    }

#if defined(FAEST_AES256_ODD_STRAND) && FAEST_AES256_ODD_STRAND
    // Encrypt a single block under arbitrary round keys rk[0..num_rounds], returning state_2,
    // even tail states (state_4..state_{R-2}), and ciphertext.
    void test_encrypt_with_rkeys(const uint8_t* in_blk, const uint8_t* rk, unsigned int num_rounds,
                                 std::array<uint8_t, 16>& state2, uint8_t* tail_states,
                                 uint8_t* out_blk) {
      std::array<uint8_t, 16> st{};
      for (size_t i = 0; i < 16; ++i) {
        st[i] = static_cast<uint8_t>(in_blk[i] ^ rk[i]);
      }
      for (unsigned int rnd = 1; rnd <= 2; ++rnd) {
        for (auto& b : st) {
          b = test_sbox(b);
        }
        test_shift_rows(st);
        if (rnd == 1) {
          test_mix_columns(st);
          for (size_t i = 0; i < 16; ++i) {
            st[i] ^= rk[16 + i];
          }
        }
      }
      state2 = st;
      test_continue_from_state2(state2, rk, num_rounds, tail_states, out_blk);
    }
#endif
  } // namespace
#endif

#if defined(FAEST_AES256_ODD_STRAND) && FAEST_AES256_ODD_STRAND
  FAEST_FIELD_TEST_CASE("aes_prover_verifier/odd_strand_rejects_tampered_keysched",
                        "aes_prover_verifier") {
    std::mt19937_64 rd{0x256a};
    const auto* params  = faest_get_paramset(FAEST_256S);
    const size_t bytes  = params->lambda / 8;
    const auto& backend = FAEST_BACKEND_TABLE(FAEST_FIELD_BACKEND);

    std::vector<uint8_t> matrix_data(params->ell * bytes);
    std::vector<uint8_t> challenge(3 * bytes + 8);
    std::vector<uint8_t> delta(bytes);
    for (auto& buffer : {&matrix_data, &challenge, &delta}) {
      std::generate(buffer->begin(), buffer->end(),
                    [&rd] { return static_cast<uint8_t>(rd() >> 56); });
    }
    const byte_matrix_t matrix{matrix_data.data(), bytes};

    std::vector<uint8_t> witness(params->ell / 8);
    aes_extend_witness_7(witness.data(),
                         faest_tvs::faest_256s::sk.data() + params->owf_input_size,
                         faest_tvs::faest_256s::sk.data(), params);
    const uint8_t* in  = faest_tvs::faest_256s::pk.data();
    const uint8_t* out = faest_tvs::faest_256s::pk.data() + params->owf_input_size;

    std::vector<uint8_t> u((D_ZK - 1) * bytes, 0);
    std::vector<uint8_t> v(D_ZK * bytes, 0);
    std::vector<uint8_t> a0(bytes), coeffs((D_ZK - 1) * bytes), ver_out(bytes);

    // Flipping a bit in any of the 11 committed key-schedule words must violate constraints.
    for (unsigned int word = 0; word < 11; ++word) {
      auto bad = witness;
      bad[4 * word] ^= 0x01;
      REQUIRE(backend.aes_256_prover(a0.data(), coeffs.data(), bad.data(), &matrix, u.data(),
                                     v.data(), in, out, challenge.data(), params) == 0);
      REQUIRE(backend.aes_256_verifier(ver_out.data(), bad.data(), &matrix, v.data(), in, out,
                                       challenge.data(), delta.data(), coeffs.data(), params) == 0);
      INFO("tampered key-schedule word " << word);
      CHECK(ver_out != a0);
    }

    // Isolate the degree-7 key-schedule periodicity identities from all encryption constraints
    // and the <w[0]><w[1]> = 0 check: flip bit 0 of W[8*(5+idx)] (witness word 8+idx, for
    // idx = 0, 1, 2), reconstruct all 15 round keys from the tampered 11-word key witness, and
    // re-encrypt both blocks under those round keys so every encryption constraint holds
    // identically while periodicity checks fail (W[56] violates only Y_7^Y_3^S_6, W[48] violates
    // two identities, and W[40] violates all three).
    const auto reconstruct_and_reencrypt = [&](const std::vector<uint8_t>& key_wit,
                                               std::vector<uint8_t>& full_wit,
                                               std::array<uint8_t, 32>& full_out) {
      uint8_t rk[15 * 16] = {0};
      std::memcpy(rk, key_wit.data(), 16);
      for (unsigned int t = 1; t <= 7; ++t) {
        const unsigned int base_w = 8 * t;
        std::memcpy(rk + 4 * base_w, key_wit.data() + 4 * (3 + t), 4);
        for (unsigned int c = 1; c < 4; ++c) {
          const unsigned int cur = base_w + c;
          for (unsigned int b = 0; b < 4; ++b) {
            rk[4 * cur + b] = static_cast<uint8_t>(rk[4 * (cur - 8) + b] ^ rk[4 * (cur - 1) + b]);
          }
        }
      }
      uint8_t y[4][4] = {};
      uint8_t s[6][4] = {};
      for (unsigned int t = 1; t <= 4; ++t) {
        for (unsigned int j = 0; j < 4; ++j) {
          const uint8_t x = static_cast<uint8_t>(rk[32 * t + j] ^ rk[32 * (t - 1) + j] ^
                                                 (j == 0 ? aes_round_constants[t - 1] : 0));
          y[t - 1][(j + 1) % 4] = test_inv_sbox(x);
        }
      }
      for (unsigned int r = 1; r <= 6; ++r) {
        for (unsigned int b = 0; b < 4; ++b) {
          s[r - 1][b] = test_sbox(rk[4 * (8 * r + 3) + b]);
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
      full_wit = key_wit;
      std::array<uint8_t, 16> s2_0{}, s2_1{};
      std::array<uint8_t, 16> in1{};
      std::copy_n(in, 16, in1.begin());
      in1[0] ^= 0x01;
      const size_t lke_b  = params->Lke / 8;
      const size_t lenc_b = params->Lenc / 8;
      test_encrypt_with_rkeys(in, rk, params->R, s2_0, full_wit.data() + lke_b + 16,
                              full_out.data());
      std::copy(s2_0.begin(), s2_0.end(), full_wit.data() + lke_b);
#if defined(FAEST_BETA2_SHARED_STATE2) && FAEST_BETA2_SHARED_STATE2
      test_encrypt_with_rkeys(in1.data(), rk, params->R, s2_1, full_wit.data() + lke_b + lenc_b + 4,
                              full_out.data() + 16);
      constexpr std::array<size_t, 4> diff_idx{0, 13, 10, 7};
      for (size_t j = 0; j < 4; ++j) {
        full_wit[lke_b + lenc_b + j] = s2_1[diff_idx[j]];
      }
#else
      test_encrypt_with_rkeys(in1.data(), rk, params->R, s2_1,
                              full_wit.data() + lke_b + lenc_b + 16, full_out.data() + 16);
      std::copy(s2_1.begin(), s2_1.end(), full_wit.data() + lke_b + lenc_b);
#endif
    };

    // Self-check helper on unmodified honest witness before testing periodicity violations.
    std::vector<uint8_t> honest_check;
    std::array<uint8_t, 32> honest_out{};
    reconstruct_and_reencrypt(witness, honest_check, honest_out);
    REQUIRE(honest_check == witness);
    REQUIRE(std::memcmp(honest_out.data(), out, 32) == 0);

    for (unsigned int idx = 0; idx < 3; ++idx) {
      auto bad_key = witness;
      bad_key[4 * (8 + idx)] ^= 0x01;
      std::vector<uint8_t> isolated_wit;
      std::array<uint8_t, 32> isolated_out{};
      reconstruct_and_reencrypt(bad_key, isolated_wit, isolated_out);
      REQUIRE(backend.aes_256_prover(a0.data(), coeffs.data(), isolated_wit.data(), &matrix,
                                     u.data(), v.data(), in, isolated_out.data(), challenge.data(),
                                     params) == 0);
      REQUIRE(backend.aes_256_verifier(ver_out.data(), isolated_wit.data(), &matrix, v.data(), in,
                                       isolated_out.data(), challenge.data(), delta.data(),
                                       coeffs.data(), params) == 0);
      INFO("isolated periodicity identity idx=" << idx);
      CHECK(ver_out != a0);
    }
  }
#endif

#if defined(FAEST_BETA2_SHARED_STATE2) && FAEST_BETA2_SHARED_STATE2
  FAEST_FIELD_TEST_CASE("aes_prover_verifier/beta2_shared_state2_rejects_tamper",
                        "aes_prover_verifier") {
    std::mt19937_64 rd{0x192b};
    const auto& backend = FAEST_BACKEND_TABLE(FAEST_FIELD_BACKEND);

    const struct {
      faest_paramid_t id;
      const uint8_t* pk;
      const uint8_t* sk;
    } cases[] = {
        {FAEST_192S, faest_tvs::faest_192s::pk.data(), faest_tvs::faest_192s::sk.data()},
        {FAEST_256S, faest_tvs::faest_256s::pk.data(), faest_tvs::faest_256s::sk.data()},
    };

    for (const auto& tc : cases) {
      const auto* params = faest_get_paramset(tc.id);
      const size_t bytes = params->lambda / 8;

      std::vector<uint8_t> matrix_data(params->ell * bytes);
      std::vector<uint8_t> challenge(3 * bytes + 8);
      std::vector<uint8_t> delta(bytes);
      for (auto& buffer : {&matrix_data, &challenge, &delta}) {
        std::generate(buffer->begin(), buffer->end(),
                      [&rd] { return static_cast<uint8_t>(rd() >> 56); });
      }
      const byte_matrix_t matrix{matrix_data.data(), bytes};

      std::vector<uint8_t> witness(params->ell / 8);
      aes_extend_witness_7(witness.data(), tc.sk + params->owf_input_size, tc.sk, params);
      const uint8_t* in  = tc.pk;
      const uint8_t* out = tc.pk + params->owf_input_size;

      // Expand honest round keys so we can recompute Block 1 rounds 3..R consistently when
      // isolating each of the 4 Round 1-2 differential constraints.
      aes_round_keys_t rk_struct{};
      expand_key(&rk_struct, tc.sk + params->owf_input_size, params->lambda / 32, 4, params->R);
      std::vector<uint8_t> rk_bytes((params->R + 1) * 16, 0);
      for (unsigned int r = 0; r <= params->R; ++r) {
        for (unsigned int c = 0; c < 4; ++c) {
          const aes_word_t w_word = rk_struct.round_keys[r][c];
          for (unsigned int b = 0; b < 4; ++b) {
            rk_bytes[16 * r + 4 * c + b] = static_cast<uint8_t>(w_word >> (8 * b));
          }
        }
      }

      std::vector<uint8_t> u((D_ZK - 1) * bytes, 0);
      std::vector<uint8_t> v(D_ZK * bytes, 0);
      std::vector<uint8_t> a0(bytes), coeffs((D_ZK - 1) * bytes), ver_out(bytes);

      const auto run_check = [&](const std::vector<uint8_t>& w_in, const uint8_t* out_in) {
        if (params->lambda == 192) {
          REQUIRE(backend.aes_192_prover(a0.data(), coeffs.data(), w_in.data(), &matrix, u.data(),
                                         v.data(), in, out_in, challenge.data(), params) == 0);
          REQUIRE(backend.aes_192_verifier(ver_out.data(), w_in.data(), &matrix, v.data(), in,
                                           out_in, challenge.data(), delta.data(), coeffs.data(),
                                           params) == 0);
        } else {
          REQUIRE(backend.aes_256_prover(a0.data(), coeffs.data(), w_in.data(), &matrix, u.data(),
                                         v.data(), in, out_in, challenge.data(), params) == 0);
          REQUIRE(backend.aes_256_verifier(ver_out.data(), w_in.data(), &matrix, v.data(), in,
                                           out_in, challenge.data(), delta.data(), coeffs.data(),
                                           params) == 0);
        }
      };

      // Honest witness must pass.
      run_check(witness, out);
      CHECK(ver_out == a0);

      // Self-check Block 1 continuation helper on honest state_2.
      const size_t b0_s2_off = params->Lke / 8;
      const size_t b1_s2_off = (params->Lke + params->Lenc) / 8;
      constexpr std::array<size_t, 4> diff_idx{0, 13, 10, 7};
      std::array<uint8_t, 16> b1_s2{};
      std::copy_n(witness.data() + b0_s2_off, 16, b1_s2.begin());
      for (size_t j = 0; j < 4; ++j) {
        b1_s2[diff_idx[j]] = witness[b1_s2_off + j];
      }
      auto self_wit = witness;
      std::array<uint8_t, 32> self_out{};
      std::copy_n(out, 32, self_out.begin());
      test_continue_from_state2(b1_s2, rk_bytes.data(), params->R, self_wit.data() + b1_s2_off + 4,
                                self_out.data() + 16);
      REQUIRE(self_wit == witness);
      REQUIRE(std::memcmp(self_out.data(), out, 32) == 0);

      // Isolate each of the 4 Round 1-2 differential constraints: flip bit 0 of committed
      // Block 1 state_2 byte j and recompute Block 1 rounds 3..R and out_1 consistently so
      // every key-schedule, Block 0, and Block 1 Round 3..R constraint remains satisfied.
      for (size_t j = 0; j < 4; ++j) {
        auto bad_wit = witness;
        bad_wit[b1_s2_off + j] ^= 0x01;
        auto bad_s2 = b1_s2;
        bad_s2[diff_idx[j]] ^= 0x01;
        std::array<uint8_t, 32> bad_out{};
        std::copy_n(out, 32, bad_out.begin());
        test_continue_from_state2(bad_s2, rk_bytes.data(), params->R,
                                  bad_wit.data() + b1_s2_off + 4, bad_out.data() + 16);
        run_check(bad_wit, bad_out.data());
        INFO("param=" << faest_get_param_name(tc.id) << " isolated diff constraint j=" << j);
        CHECK(ver_out != a0);
      }

      // Flipping a shared byte (index 1) of Block 0 state_2 must also fail.
      auto bad_shared = witness;
      bad_shared[b0_s2_off + 1] ^= 0x01;
      run_check(bad_shared, out);
      CHECK(ver_out != a0);
    }
  }
#endif
} // namespace aes_prover_verifier

FAEST_FIELD_TEST_END
