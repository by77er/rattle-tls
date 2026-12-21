// ChaCha20-Poly1305 of OpenSSL, for foreign/src/main.rt. What the contracts there say has to hold of these.
#include <openssl/evp.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

void tls_seal(const uint8_t *key, const uint8_t *nonce, const uint8_t *aad, size_t aad_len, uint8_t *data,
              size_t len, uint8_t *tag) {
  int out;
  EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
  if (!c || !EVP_EncryptInit_ex(c, EVP_chacha20_poly1305(), NULL, key, nonce) ||
      (aad_len && !EVP_EncryptUpdate(c, NULL, &out, aad, (int)aad_len)) ||
      (len && !EVP_EncryptUpdate(c, data, &out, data, (int)len)) || !EVP_EncryptFinal_ex(c, data + len, &out) ||
      !EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, 16, tag))
    abort();
  EVP_CIPHER_CTX_free(c);
}

// OpenSSL writes the plaintext before it knows that the tag is right. So a wrong tag wipes the data.
uint8_t tls_open(const uint8_t *key, const uint8_t *nonce, const uint8_t *aad, size_t aad_len, uint8_t *data,
                 size_t len, const uint8_t *tag) {
  int out;
  EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
  if (!c || !EVP_DecryptInit_ex(c, EVP_chacha20_poly1305(), NULL, key, nonce) ||
      !EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, 16, (void *)tag) ||
      (aad_len && !EVP_DecryptUpdate(c, NULL, &out, aad, (int)aad_len)) ||
      (len && !EVP_DecryptUpdate(c, data, &out, data, (int)len)))
    abort();
  uint8_t good = EVP_DecryptFinal_ex(c, data + len, &out) == 1;
  EVP_CIPHER_CTX_free(c);
  if (!good && len) memset(data, 0, len);
  return good;
}
