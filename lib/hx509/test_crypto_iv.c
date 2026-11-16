#include "hx_locl.h"

int
main(void)
{
    const heim_oid *oid = hx509_crypto_enctype_by_name("aes-128-cbc");
    hx509_context context = NULL;
    hx509_crypto crypto = NULL;
    heim_octet_string ivec, clear;
    unsigned char key[16] = { 0 }, iv[16] = { 0 }, ciphertext[16] = { 0 };
    size_t len;
    int ret = 1;

    if (oid == NULL || hx509_context_init(&context))
	return 1;
    if (hx509_crypto_init(context, NULL, oid, &crypto) ||
	hx509_crypto_set_key_data(crypto, key, sizeof(key)))
	goto out;

    hx509_crypto_set_padding(crypto, HX509_CRYPTO_PADDING_NONE);
    ivec.data = iv;
    for (len = 0; len < sizeof(iv); len++) {
	ivec.length = len;
	if (hx509_crypto_decrypt(crypto, ciphertext, sizeof(ciphertext),
				 &ivec, &clear) != HX509_CRYPTO_INTERNAL_ERROR)
	    goto out;
    }

    ivec.length = sizeof(iv);
    if (hx509_crypto_decrypt(crypto, ciphertext, sizeof(ciphertext),
			    &ivec, &clear) == 0) {
	ret = clear.length != sizeof(ciphertext);
	der_free_octet_string(&clear);
    }

 out:
    if (crypto)
	hx509_crypto_destroy(crypto);
    hx509_context_free(&context);
    return ret;
}
