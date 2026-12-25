// SPDX-License-Identifier: MPL-2.0
#include "snitun/evp_crypto.hpp"

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

namespace snitun {

namespace {

const unsigned char* bytes(const std::byte* p) noexcept { return reinterpret_cast<const unsigned char*>(p); }
unsigned char* bytes(std::byte* p) noexcept { return reinterpret_cast<unsigned char*>(p); }

void* cipher_new(void*, bool encrypt, const std::byte* key, const std::byte* iv) noexcept {
  EVP_CIPHER_CTX* cipher = EVP_CIPHER_CTX_new();
  if (cipher == nullptr) return nullptr;
  if (EVP_CipherInit_ex(cipher, EVP_aes_256_cbc(), nullptr, bytes(key), bytes(iv), encrypt ? 1 : 0) != 1 ||
      EVP_CIPHER_CTX_set_padding(cipher, 0) != 1) {
    EVP_CIPHER_CTX_free(cipher);
    return nullptr;
  }
  return cipher;
}

bool cipher_update(void*, void* cipher, std::byte* data, std::size_t size) noexcept {
  int written = 0;
  return EVP_CipherUpdate(static_cast<EVP_CIPHER_CTX*>(cipher), bytes(data), &written, bytes(data),
                          static_cast<int>(size)) == 1 &&
         static_cast<std::size_t>(written) == size;
}

void cipher_free(void*, void* cipher) noexcept { EVP_CIPHER_CTX_free(static_cast<EVP_CIPHER_CTX*>(cipher)); }

bool sha256(void*, const std::byte* data, std::size_t size, std::byte* out) noexcept {
  return SHA256(bytes(data), size, bytes(out)) != nullptr;
}

// OpenSSL takes the size as `int`, AWS-LC and BoringSSL as `size_t`.
template <typename Size>
bool fill_random(int (*fill)(unsigned char*, Size), std::byte* out, std::size_t size) noexcept {
  return fill(bytes(out), static_cast<Size>(size)) == 1;
}

bool random_bytes(void*, std::byte* out, std::size_t size) noexcept { return fill_random(&RAND_bytes, out, size); }

}  // namespace

const Crypto& evp_crypto() noexcept {
  static const Crypto crypto{nullptr, cipher_new, cipher_update, cipher_free, sha256, random_bytes};
  return crypto;
}

}  // namespace snitun
