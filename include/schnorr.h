#ifndef SCHNORR_H
#define SCHNORR_H

#include "structures.h"


int schnorr_sign(private_key_t pk, const unsigned char* message, size_t message_len, signature_t* signature);


int ec_schnorr_sign(ec_private_key_t pk, const unsigned char* message, size_t message_len, signature_t* signature);


int schnorr_verify(public_key_t pk, const unsigned char* message, size_t message_len, signature_t sign, bool* valid);


int ec_schnorr_verify(ec_public_key_t pk, const unsigned char* message, size_t message_len, signature_t sign, bool* valid);

#endif /* SCHNORR_H */
