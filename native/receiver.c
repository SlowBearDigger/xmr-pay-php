/* PHP binding for the upstream Monero receiver primitives. */
#include <php.h>
#include "crypto-ops.h"
#include <Zend/zend_exceptions.h>
#include <ext/spl/spl_exceptions.h>
#include <mx25519.h>
#include <string.h>

static const mx25519_impl *implementation;

PHP_MINIT_FUNCTION(xmrpay_receiver)
{
    implementation = mx25519_select_impl(MX25519_TYPE_AUTO);
    return implementation ? SUCCESS : FAILURE;
}

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(multiply_args, 0, 1, IS_STRING, 0)
    ZEND_ARG_TYPE_INFO(0, scalar, IS_STRING, 0)
    ZEND_ARG_TYPE_INFO(0, point, IS_STRING, 0)
ZEND_END_ARG_INFO()

PHP_FUNCTION(xmrpay_montgomery_multiply)
{
    zend_string *scalar;
    zend_string *point = NULL;
    mx25519_privkey private_key;
    mx25519_pubkey public_point;
    mx25519_pubkey result;

    ZEND_PARSE_PARAMETERS_START(1, 2)
        Z_PARAM_STR(scalar)
        Z_PARAM_OPTIONAL
        Z_PARAM_STR(point)
    ZEND_PARSE_PARAMETERS_END();

    if (ZSTR_LEN(scalar) != sizeof(private_key.data) ||
        (point && ZSTR_LEN(point) != sizeof(public_point.data))) {
        zend_throw_exception(spl_ce_InvalidArgumentException, "Expected 32 bytes per argument", 0);
        return;
    }

    memcpy(private_key.data, ZSTR_VAL(scalar), sizeof(private_key.data));
    if (point) {
        memcpy(public_point.data, ZSTR_VAL(point), sizeof(public_point.data));
        mx25519_scmul_key_unclamped(implementation, &result, &private_key, &public_point);
    } else {
        mx25519_scmul_base_unclamped(implementation, &result, &private_key);
    }
    explicit_bzero(&private_key, sizeof(private_key));
    RETVAL_STRINGL((const char *)result.data, sizeof(result.data));
    explicit_bzero(&result, sizeof(result));
}

static const unsigned char *bytes(zend_string *value)
{
    return (const unsigned char *)ZSTR_VAL(value);
}

static int length(zend_string *value, size_t expected)
{
    if (ZSTR_LEN(value) == expected) return 1;
    zend_throw_exception(spl_ce_InvalidArgumentException, "Invalid receiver argument length", 0);
    return 0;
}

/* Only chain-supplied or fixed public points enter the variable-time decoder. */
static int public_point(zend_string *value, ge_p3 *point)
{
    unsigned char canonical[32];
    if (!length(value, 32)) return 0;
    if (ge_frombytes_vartime(point, bytes(value)) == 0) {
        ge_p3_tobytes(canonical, point);
        if (memcmp(canonical, bytes(value), 32) == 0) return 1;
    }
    zend_throw_exception(spl_ce_InvalidArgumentException, "Invalid receiver point", 0);
    return 0;
}

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(scalar_args, 0, 1, _IS_BOOL, 0)
    ZEND_ARG_TYPE_INFO(0, scalar, IS_STRING, 0)
ZEND_END_ARG_INFO()

PHP_FUNCTION(xmrpay_valid_view_scalar)
{
    zend_string *scalar;
    ZEND_PARSE_PARAMETERS_START(1, 1)
        Z_PARAM_STR(scalar)
    ZEND_PARSE_PARAMETERS_END();
    if (!length(scalar, 32)) return;
    RETURN_BOOL((sc_check(bytes(scalar)) == 0) & sc_isnonzero(bytes(scalar)));
}

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(reduce_args, 0, 1, IS_STRING, 0)
    ZEND_ARG_TYPE_INFO(0, wide, IS_STRING, 0)
ZEND_END_ARG_INFO()

PHP_FUNCTION(xmrpay_reduce_wide)
{
    zend_string *input;
    unsigned char wide[64];
    ZEND_PARSE_PARAMETERS_START(1, 1)
        Z_PARAM_STR(input)
    ZEND_PARSE_PARAMETERS_END();
    if (!length(input, 64)) return;
    memcpy(wide, bytes(input), 64);
    sc_reduce(wide);
    RETVAL_STRINGL((const char *)wide, 32);
    explicit_bzero(wide, sizeof(wide));
}

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(product_args, 0, 1, IS_STRING, 0)
    ZEND_ARG_TYPE_INFO(0, scalar, IS_STRING, 0)
    ZEND_ARG_TYPE_INFO(0, publicPoint, IS_STRING, 0)
    ZEND_ARG_TYPE_INFO(0, montgomeryOutput, _IS_BOOL, 0)
ZEND_END_ARG_INFO()

PHP_FUNCTION(xmrpay_ed_product)
{
    zend_string *scalar, *point = NULL;
    zend_bool montgomery = 0;
    ge_p3 base, product;
    unsigned char out[32];
    ZEND_PARSE_PARAMETERS_START(1, 3)
        Z_PARAM_STR(scalar)
        Z_PARAM_OPTIONAL
        Z_PARAM_STR(point)
        Z_PARAM_BOOL(montgomery)
    ZEND_PARSE_PARAMETERS_END();
    if (!length(scalar, 32)) return;
    if (sc_check(bytes(scalar)) != 0) {
        zend_throw_exception(spl_ce_InvalidArgumentException, "Expected canonical scalar", 0);
        return;
    }
    if (point) {
        if (!public_point(point, &base)) return;
        ge_scalarmult_p3(&product, bytes(scalar), &base);
    } else {
        ge_scalarmult_base(&product, bytes(scalar));
    }
    if (montgomery) {
        ge_p3_to_x25519(out, &product);
    } else {
        ge_p3_tobytes(out, &product);
    }
    RETVAL_STRINGL((const char *)out, 32);
    explicit_bzero(&product, sizeof(product));
    explicit_bzero(out, sizeof(out));
}

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(combine_args, 0, 3, IS_STRING, 0)
    ZEND_ARG_TYPE_INFO(0, baseScalar, IS_STRING, 0)
    ZEND_ARG_TYPE_INFO(0, otherScalar, IS_STRING, 0)
    ZEND_ARG_TYPE_INFO(0, generator, IS_STRING, 0)
    ZEND_ARG_TYPE_INFO(0, address, IS_STRING, 0)
    ZEND_ARG_TYPE_INFO(0, subtract, _IS_BOOL, 0)
ZEND_END_ARG_INFO()

/* With an address, compute address +/- (aG + bJ) in projective coordinates. */
PHP_FUNCTION(xmrpay_ed_combine)
{
    zend_string *a, *b, *generator, *address = NULL;
    zend_bool subtract = 0;
    ge_p3 base, other, total, anchor;
    ge_cached cached;
    ge_p1p1 step;
    unsigned char scalar[32], out[32];
    ZEND_PARSE_PARAMETERS_START(3, 5)
        Z_PARAM_STR(a)
        Z_PARAM_STR(b)
        Z_PARAM_STR(generator)
        Z_PARAM_OPTIONAL
        Z_PARAM_STR(address)
        Z_PARAM_BOOL(subtract)
    ZEND_PARSE_PARAMETERS_END();
    if (!length(a, 32) || !length(b, 32) || !public_point(generator, &base)) return;
    if (address && !public_point(address, &anchor)) return;
    if (sc_check(bytes(b)) != 0) {
        zend_throw_exception(spl_ce_InvalidArgumentException, "Expected canonical multiplier", 0);
        return;
    }
    /* The public commitment API accepts a full 256-bit mask for the prime-order G. */
    memcpy(scalar, bytes(a), 32);
    sc_reduce32(scalar);
    ge_scalarmult_base(&total, scalar);
    ge_scalarmult_p3(&other, bytes(b), &base);
    ge_p3_to_cached(&cached, &other);
    ge_add(&step, &total, &cached);
    ge_p1p1_to_p3(&total, &step);
    if (address) {
        ge_p3_to_cached(&cached, &total);
        if (subtract) ge_sub(&step, &anchor, &cached);
        else ge_add(&step, &anchor, &cached);
        ge_p1p1_to_p3(&total, &step);
    }
    ge_p3_tobytes(out, &total);
    RETVAL_STRINGL((const char *)out, 32);
    explicit_bzero(scalar, sizeof(scalar));
    explicit_bzero(&total, sizeof(total));
    explicit_bzero(&other, sizeof(other));
    explicit_bzero(&cached, sizeof(cached));
    explicit_bzero(&step, sizeof(step));
    explicit_bzero(out, sizeof(out));
}

PHP_FUNCTION(xmrpay_classic_derivation)
{
    zend_string *scalar, *key;
    ge_p3 point;
    ge_p2 product;
    ge_p1p1 cofactored;
    unsigned char reduced[32], out[32];
    ZEND_PARSE_PARAMETERS_START(2, 2)
        Z_PARAM_STR(scalar)
        Z_PARAM_STR(key)
    ZEND_PARSE_PARAMETERS_END();
    if (!length(scalar, 32) || !public_point(key, &point)) return;
    memcpy(reduced, bytes(scalar), 32);
    sc_reduce32(reduced);
    ge_scalarmult(&product, reduced, &point);
    ge_mul8(&cofactored, &product);
    ge_p1p1_to_p2(&product, &cofactored);
    ge_tobytes(out, &product);
    RETVAL_STRINGL((const char *)out, 32);
    explicit_bzero(&cofactored, sizeof(cofactored));
    explicit_bzero(&product, sizeof(product));
    explicit_bzero(reduced, sizeof(reduced));
    explicit_bzero(out, sizeof(out));
}

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(offset_args, 0, 2, IS_STRING, 0)
    ZEND_ARG_TYPE_INFO(0, scalar, IS_STRING, 0)
    ZEND_ARG_TYPE_INFO(0, point, IS_STRING, 0)
    ZEND_ARG_TYPE_INFO(0, subtract, _IS_BOOL, 0)
ZEND_END_ARG_INFO()

PHP_FUNCTION(xmrpay_ed_offset)
{
    zend_string *scalar, *key;
    zend_bool subtract = 0;
    ge_p3 point, offset;
    ge_cached cached;
    ge_p1p1 step;
    unsigned char reduced[32], out[32];
    ZEND_PARSE_PARAMETERS_START(2, 3)
        Z_PARAM_STR(scalar)
        Z_PARAM_STR(key)
        Z_PARAM_OPTIONAL
        Z_PARAM_BOOL(subtract)
    ZEND_PARSE_PARAMETERS_END();
    if (!length(scalar, 32) || !public_point(key, &point)) return;
    memcpy(reduced, bytes(scalar), 32);
    sc_reduce32(reduced);
    ge_scalarmult_base(&offset, reduced);
    ge_p3_to_cached(&cached, &offset);
    if (subtract) ge_sub(&step, &point, &cached);
    else ge_add(&step, &point, &cached);
    ge_p1p1_to_p3(&offset, &step);
    ge_p3_tobytes(out, &offset);
    RETVAL_STRINGL((const char *)out, 32);
    explicit_bzero(&step, sizeof(step));
    explicit_bzero(&offset, sizeof(offset));
    explicit_bzero(&cached, sizeof(cached));
    explicit_bzero(reduced, sizeof(reduced));
    explicit_bzero(out, sizeof(out));
}

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(pair_args, 0, 2, IS_STRING, 0)
    ZEND_ARG_TYPE_INFO(0, left, IS_STRING, 0)
    ZEND_ARG_TYPE_INFO(0, right, IS_STRING, 0)
ZEND_END_ARG_INFO()

PHP_FUNCTION(xmrpay_scalar_difference)
{
    zend_string *left, *right;
    unsigned char out[32];
    ZEND_PARSE_PARAMETERS_START(2, 2)
        Z_PARAM_STR(left)
        Z_PARAM_STR(right)
    ZEND_PARSE_PARAMETERS_END();
    if (!length(left, 32) || !length(right, 32)) return;
    sc_sub(out, bytes(left), bytes(right));
    RETVAL_STRINGL((const char *)out, 32);
    explicit_bzero(out, sizeof(out));
}

static const zend_function_entry functions[] = {
    PHP_FE(xmrpay_montgomery_multiply, multiply_args)
    PHP_FE(xmrpay_valid_view_scalar, scalar_args)
    PHP_FE(xmrpay_reduce_wide, reduce_args)
    PHP_FE(xmrpay_ed_product, product_args)
    PHP_FE(xmrpay_ed_combine, combine_args)
    PHP_FE(xmrpay_classic_derivation, pair_args)
    PHP_FE(xmrpay_ed_offset, offset_args)
    PHP_FE(xmrpay_scalar_difference, pair_args)
    PHP_FE_END
};

zend_module_entry xmrpay_receiver_module_entry = {
    STANDARD_MODULE_HEADER, "xmrpay_receiver", functions,
    PHP_MINIT(xmrpay_receiver), NULL, NULL, NULL, NULL, "0.1.0-dev",
    STANDARD_MODULE_PROPERTIES
};

ZEND_GET_MODULE(xmrpay_receiver)
