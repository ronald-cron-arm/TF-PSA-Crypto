/* Helpers for choosing attributes for generated PSA tests. */
/*
 * Copyright The Mbed TLS Contributors
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */
#ifndef PSA_TEST_KEY_ATTRIBUTES_H
#define PSA_TEST_KEY_ATTRIBUTES_H

#include "psa/crypto.h"

/* Most key types allow import to infer their bit size. ML-DSA seeds do
 * not encode their parameter set. Use the parameter set of the seed
 * fixtures produced by generate_psa_tests.py for operation-failure tests.
 * Tests of specific sizes should set their bits explicitly instead.
 */
static inline void mbedtls_test_set_default_key_bits(psa_key_attributes_t *attributes)
{
    if (psa_get_key_type(attributes) == PSA_KEY_TYPE_ML_DSA_KEY_PAIR) {
        psa_set_key_bits(attributes, 87);
    }
}

#endif /* PSA_TEST_KEY_ATTRIBUTES_H */
