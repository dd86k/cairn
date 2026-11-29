/* Cairn hash function, spec version 1. Toy design, do not use for security. */
#ifndef CAIRN_H
#define CAIRN_H

#include <stddef.h>
#include <stdint.h>

/// Parameter set.
typedef enum cairn_variant {
	CAIRN128,
	CAIRN256,
} cairn_variant;

/// Chunk size of the tree mode in bytes.
constexpr size_t CAIRN_CHUNK = 8192;
/// Digest size of Cairn128 in bytes.
constexpr size_t CAIRN128_DIGEST = 32;
/// Digest size of Cairn256 in bytes.
constexpr size_t CAIRN256_DIGEST = 64;

/// One sponge, 24 lanes plus the byte position in the current rate block.
typedef struct cairn_sponge {
	uint64_t a[24];
	size_t pos;
} cairn_sponge;

/// Streaming hasher. Treat fields as private.
typedef struct cairn_ctx {
	cairn_sponge root;
	cairn_sponge leaf;
	uint64_t total; ///< Message bytes absorbed so far.
	uint8_t rate;   ///< Rate in bytes.
	uint8_t sec;    ///< Security in bytes. Chaining value is twice this.
	uint8_t phase;  ///< Absorbing, squeezing or wiped.
} cairn_ctx;

/// Digest size in bytes of variant `v`, or 0 if unknown.
[[nodiscard]] size_t cairn_digest_size(cairn_variant v);

/// Start a hash. Key and context are optional (nullptr or length 0 means
/// absent). False on an unknown variant or nullptr with nonzero length.
[[nodiscard]] bool cairn_init(cairn_ctx *c, cairn_variant v,
	const void *key, size_t keylen, const void *context, size_t contextlen);

/// Absorb `len` message bytes. Any number of calls of any size.
void cairn_update(cairn_ctx *c, const void *data, size_t len);

/// Write the digest (cairn_digest_size bytes) to `out` and wipe the state.
void cairn_final(cairn_ctx *c, void *out);

/// Read `len` XOF bytes. The first call ends absorption. Can be repeated.
void cairn_squeeze(cairn_ctx *c, void *out, size_t len);

/// Wipe the state. Call after the last cairn_squeeze.
void cairn_wipe(cairn_ctx *c);

/// One-shot digest of `msg` with optional key and context. False on bad args.
[[nodiscard]] bool cairn_hash(cairn_variant v, void *out,
	const void *key, size_t keylen, const void *context, size_t contextlen,
	const void *msg, size_t msglen);

/// One-shot XOF of `outlen` bytes. False on bad args.
[[nodiscard]] bool cairn_xof(cairn_variant v, void *out, size_t outlen,
	const void *key, size_t keylen, const void *context, size_t contextlen,
	const void *msg, size_t msglen);

/// HMAC state. Treat fields as private.
typedef struct cairn_hmac_ctx {
	cairn_ctx inner;
	uint8_t key[160]; ///< Key zero padded to the rate, or its digest if longer.
} cairn_hmac_ctx;

/// Start an HMAC (RFC 2104) with the rate as block size. False on an unknown
/// variant or nullptr with nonzero length.
[[nodiscard]] bool cairn_hmac_init(cairn_hmac_ctx *h, cairn_variant v,
	const void *key, size_t keylen);

/// Absorb `len` message bytes.
void cairn_hmac_update(cairn_hmac_ctx *h, const void *data, size_t len);

/// Write the tag (cairn_digest_size bytes) to `out` and wipe the state.
void cairn_hmac_final(cairn_hmac_ctx *h, void *out);

/// Wipe the state, key included.
void cairn_hmac_wipe(cairn_hmac_ctx *h);

/// One-shot HMAC of `msg`. False on bad args.
[[nodiscard]] bool cairn_hmac(cairn_variant v, void *out,
	const void *key, size_t keylen, const void *msg, size_t msglen);

/// True if the `len` bytes at `a` and `b` are equal, in constant time.
[[nodiscard]] bool cairn_verify(const void *a, const void *b, size_t len);

#endif
