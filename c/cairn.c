/* Cairn reference implementation. Scalar, serial tree hashing. */
#include "cairn.h"

#include <stdbit.h>
#include <string.h>

/// Round count of the permutation.
constexpr int ROUNDS = 16;
/// Lane holding the parameter word.
constexpr int PARAM_LANE = 23;

/// Parameter word flag bits.
enum {
	FLAG_KEY = 0x01,
	FLAG_CONTEXT = 0x02,
	FLAG_LEAF = 0x04,
	FLAG_FULL_LEAF = 0x08,
};

/// Padding domain bytes.
enum {
	DOM_DIGEST = 0x01,
	DOM_XOF = 0x02,
	DOM_LAST_LEAF = 0x03,
	DOM_ROOT_DIGEST = 0x04,
	DOM_ROOT_XOF = 0x05,
};

/// Context phases.
enum {
	PHASE_ABSORB,
	PHASE_SQUEEZE,
	PHASE_WIPED,
};

/// Round constants, outputs 1 to 16 of splitmix64 started at state 0.
static constexpr uint64_t RC[ROUNDS] = {
	0xE220A8397B1DCDAF, 0x6E789E6AA1B965F4,
	0x06C45D188009454F, 0xF88BB8A8724C81EC,
	0x1B39896A51A8749B, 0x53CB9F0C747EA2EA,
	0x2C829ABE1F4532E1, 0xC584133AC916AB3C,
	0x3EE5789041C98AC3, 0xF3B8488C368CB0A6,
	0x657EECDD3CB13D09, 0xC2D326E0055BDEF6,
	0x8621A03FE0BBDB7B, 0x8E1F7555983AA92F,
	0xB54E0F1600CC4D19, 0x84BB3F97971D80AB,
};

/// Left rotation of `v` by `n`, 0 < n < 64.
static inline uint64_t rotl(uint64_t v, unsigned n)
{
	return (v << n) | (v >> (64 - n));
}

/// Little-endian 64-bit load.
static inline uint64_t load64(const uint8_t *p)
{
#if __STDC_ENDIAN_NATIVE__ == __STDC_ENDIAN_LITTLE__
	uint64_t v;
	memcpy(&v, p, sizeof v);
	return v;
#else
	uint64_t v = 0;
	for (int i = 7; i >= 0; i--)
		v = (v << 8) | p[i];
	return v;
#endif
}

/// Byte `i` of the state, little endian within each lane.
static inline uint8_t state_byte(const uint64_t *a, size_t i)
{
	return (uint8_t)(a[i / 8] >> (8 * (i % 8)));
}

/// XOR `b` into byte `i` of the state.
static inline void state_xor_byte(uint64_t *a, size_t i, uint8_t b)
{
	a[i / 8] ^= (uint64_t)b << (8 * (i % 8));
}

/// Apply the 16-round permutation to the state.
static void permute(uint64_t *a)
{
	uint64_t p[8], t[8];

	for (int r = 0; r < ROUNDS; r++) {
		// theta
		for (int x = 0; x < 8; x++)
			p[x] = a[x] ^ a[8 + x] ^ a[16 + x];
		for (int x = 0; x < 8; x++) {
			uint64_t e = rotl(p[(x + 7) & 7], 7) ^
				rotl(p[(x + 5) & 7], 29);
			a[x] ^= e;
			a[8 + x] ^= e;
			a[16 + x] ^= e;
		}
		// rho-west
		for (int x = 0; x < 8; x++)
			t[x] = a[8 + x];
		for (int x = 0; x < 8; x++) {
			a[8 + x] = t[(x + 7) & 7];
			a[16 + x] = rotl(a[16 + x], 23);
		}
		// iota
		a[0] ^= RC[r];
		// chi
		for (int x = 0; x < 8; x++) {
			uint64_t b0 = a[x], b1 = a[8 + x], b2 = a[16 + x];
			a[x] = b0 ^ (~b1 & b2);
			a[8 + x] = b1 ^ (~b2 & b0);
			a[16 + x] = b2 ^ (~b0 & b1);
		}
		// rho-east
		for (int x = 0; x < 8; x++)
			t[x] = a[16 + x];
		for (int x = 0; x < 8; x++) {
			a[8 + x] = rotl(a[8 + x], 1);
			a[16 + x] = rotl(t[(x + 5) & 7], 17);
		}
	}
}

/// Zero `n` bytes at `p` in a way the compiler cannot drop.
static void wipe(void *p, size_t n)
{
#if defined(CAIRN_HAVE_MEMSET_EXPLICIT) || \
	(defined(__STDC_VERSION_STRING_H__) && \
	__STDC_VERSION_STRING_H__ >= 202311L)
	memset_explicit(p, 0, n);
#else
	volatile uint8_t *v = p;
	while (n--)
		*v++ = 0;
#endif
}

/// Reset sponge `s` to zero plus the parameter word for `sec` and `flags`.
static void sponge_init(cairn_sponge *s, uint8_t sec, uint8_t flags)
{
	static constexpr uint8_t name[5] = { 'C', 'a', 'i', 'r', 'n' };
	uint64_t w = 0;

	for (int i = 0; i < 5; i++)
		w |= (uint64_t)name[i] << (8 * i);
	w |= (uint64_t)0x01 << 40;
	w |= (uint64_t)sec << 48;
	w |= (uint64_t)flags << 56;
	memset(s->a, 0, sizeof s->a);
	s->a[PARAM_LANE] = w;
	s->pos = 0;
}

/// XOR `len` bytes into the rate, permuting a full block only once more
/// input arrives.
static void sponge_absorb(cairn_sponge *s, size_t rate, const uint8_t *in,
	size_t len)
{
	while (len > 0) {
		if (s->pos == rate) {
			permute(s->a);
			s->pos = 0;
		}
		if (s->pos % 8 == 0 && len >= 8) {
			size_t lane = s->pos / 8;
			size_t n = (rate - s->pos) / 8;
			if (n > len / 8)
				n = len / 8;
			for (size_t i = 0; i < n; i++)
				s->a[lane + i] ^= load64(in + 8 * i);
			s->pos += 8 * n;
			in += 8 * n;
			len -= 8 * n;
			continue;
		}
		state_xor_byte(s->a, s->pos++, *in++);
		len--;
	}
}

/// Pad with `domain` at the next position and 0x80 in the last rate byte,
/// then permute.
static void sponge_pad(cairn_sponge *s, size_t rate, uint8_t domain)
{
	if (s->pos == rate) {
		permute(s->a);
		s->pos = 0;
	}
	state_xor_byte(s->a, s->pos, domain);
	state_xor_byte(s->a, rate - 1, 0x80);
	permute(s->a);
	s->pos = 0;
}

/// Read `len` bytes from the rate, permuting before each further block.
static void sponge_squeeze(cairn_sponge *s, size_t rate, uint8_t *out,
	size_t len)
{
	while (len > 0) {
		if (s->pos == rate) {
			permute(s->a);
			s->pos = 0;
		}
		*out++ = state_byte(s->a, s->pos++);
		len--;
	}
}

/// Append LEB128(`len`) and `len` bytes of `p` to the root.
static void absorb_prefix(cairn_ctx *c, const uint8_t *p, size_t len)
{
	uint8_t leb[10];
	size_t n = 0;
	uint64_t v = len;

	do {
		leb[n] = v & 0x7F;
		v >>= 7;
		if (v != 0)
			leb[n] |= 0x80;
		n++;
	} while (v != 0);
	sponge_absorb(&c->root, c->rate, leb, n);
	sponge_absorb(&c->root, c->rate, p, len);
}

/// Absorb the chaining value of the finished leaf into the root.
static void leaf_to_root(cairn_ctx *c)
{
	uint8_t cv[2 * 32];
	size_t cvlen = 2 * (size_t)c->sec;

	sponge_squeeze(&c->leaf, c->rate, cv, cvlen);
	sponge_absorb(&c->root, c->rate, cv, cvlen);
	wipe(cv, sizeof cv);
}

size_t cairn_digest_size(cairn_variant v)
{
	switch (v) {
	case CAIRN128:
		return CAIRN128_DIGEST;
	case CAIRN256:
		return CAIRN256_DIGEST;
	}
	return 0;
}

bool cairn_init(cairn_ctx *c, cairn_variant v,
	const void *key, size_t keylen, const void *context, size_t contextlen)
{
	uint8_t flags = 0;

	if (c == nullptr)
		return false;
	if ((key == nullptr && keylen != 0) ||
	    (context == nullptr && contextlen != 0))
		return false;
	switch (v) {
	case CAIRN128:
		c->rate = 160;
		c->sec = 16;
		break;
	case CAIRN256:
		c->rate = 128;
		c->sec = 32;
		break;
	default:
		return false;
	}
	if (keylen != 0)
		flags |= FLAG_KEY;
	if (contextlen != 0)
		flags |= FLAG_CONTEXT;
	sponge_init(&c->root, c->sec, flags);
	memset(&c->leaf, 0, sizeof c->leaf);
	c->total = 0;
	c->phase = PHASE_ABSORB;
	if (keylen != 0)
		absorb_prefix(c, key, keylen);
	if (contextlen != 0)
		absorb_prefix(c, context, contextlen);
	return true;
}

void cairn_update(cairn_ctx *c, const void *data, size_t len)
{
	const uint8_t *in = data;

	if (c->phase != PHASE_ABSORB)
		return;
	// First chunk goes straight into the root.
	if (c->total < CAIRN_CHUNK && len > 0) {
		size_t n = CAIRN_CHUNK - (size_t)c->total;
		if (n > len)
			n = len;
		sponge_absorb(&c->root, c->rate, in, n);
		c->total += n;
		in += n;
		len -= n;
	}
	while (len > 0) {
		size_t off = (size_t)((c->total - CAIRN_CHUNK) % CAIRN_CHUNK);
		size_t n = CAIRN_CHUNK - off;
		if (off == 0)
			sponge_init(&c->leaf, c->sec, FLAG_LEAF);
		if (n > len)
			n = len;
		sponge_absorb(&c->leaf, c->rate, in, n);
		c->total += n;
		in += n;
		len -= n;
		if (off + n == CAIRN_CHUNK) {
			c->leaf.a[PARAM_LANE] ^= (uint64_t)FLAG_FULL_LEAF << 56;
			permute(c->leaf.a);
			c->leaf.pos = 0;
			leaf_to_root(c);
		}
	}
}

/// End absorption and pad the root with the digest or XOF domain.
static void finish(cairn_ctx *c, bool xof)
{
	if (c->total <= CAIRN_CHUNK) {
		sponge_pad(&c->root, c->rate, xof ? DOM_XOF : DOM_DIGEST);
	} else {
		if ((c->total - CAIRN_CHUNK) % CAIRN_CHUNK != 0) {
			sponge_pad(&c->leaf, c->rate, DOM_LAST_LEAF);
			leaf_to_root(c);
		}
		sponge_pad(&c->root, c->rate,
			xof ? DOM_ROOT_XOF : DOM_ROOT_DIGEST);
	}
	wipe(&c->leaf, sizeof c->leaf);
	c->phase = PHASE_SQUEEZE;
}

void cairn_final(cairn_ctx *c, void *out)
{
	size_t n = 2 * (size_t)c->sec;

	if (c->phase != PHASE_ABSORB) {
		// NOTE: final after squeeze or wipe yields zeros.
		memset(out, 0, n);
		cairn_wipe(c);
		return;
	}
	finish(c, false);
	sponge_squeeze(&c->root, c->rate, out, n);
	cairn_wipe(c);
}

void cairn_squeeze(cairn_ctx *c, void *out, size_t len)
{
	if (c->phase == PHASE_WIPED) {
		memset(out, 0, len);
		return;
	}
	if (c->phase == PHASE_ABSORB)
		finish(c, true);
	sponge_squeeze(&c->root, c->rate, out, len);
}

void cairn_wipe(cairn_ctx *c)
{
	uint8_t sec = c->sec;

	wipe(c, sizeof *c);
	c->sec = sec;
	c->phase = PHASE_WIPED;
}

bool cairn_hash(cairn_variant v, void *out,
	const void *key, size_t keylen, const void *context, size_t contextlen,
	const void *msg, size_t msglen)
{
	cairn_ctx c;

	if (msg == nullptr && msglen != 0)
		return false;
	if (cairn_init(&c, v, key, keylen, context, contextlen) == false)
		return false;
	cairn_update(&c, msg, msglen);
	cairn_final(&c, out);
	return true;
}

bool cairn_xof(cairn_variant v, void *out, size_t outlen,
	const void *key, size_t keylen, const void *context, size_t contextlen,
	const void *msg, size_t msglen)
{
	cairn_ctx c;

	if (msg == nullptr && msglen != 0)
		return false;
	if (cairn_init(&c, v, key, keylen, context, contextlen) == false)
		return false;
	cairn_update(&c, msg, msglen);
	cairn_squeeze(&c, out, outlen);
	cairn_wipe(&c);
	return true;
}

/// Restart the inner hash unkeyed and absorb the HMAC key block XOR `x`.
static void hmac_start(cairn_hmac_ctx *h, cairn_variant v, uint8_t x)
{
	uint8_t pad[sizeof h->key];
	size_t rate;

	(void)cairn_init(&h->inner, v, nullptr, 0, nullptr, 0);
	rate = h->inner.rate;
	for (size_t i = 0; i < sizeof pad; i++)
		pad[i] = h->key[i] ^ x;
	cairn_update(&h->inner, pad, rate);
	wipe(pad, rate);
}

bool cairn_hmac_init(cairn_hmac_ctx *h, cairn_variant v,
	const void *key, size_t keylen)
{
	size_t rate;

	if (h == nullptr || (key == nullptr && keylen != 0))
		return false;
	if (cairn_init(&h->inner, v, nullptr, 0, nullptr, 0) == false)
		return false;
	rate = h->inner.rate;
	memset(h->key, 0, sizeof h->key);
	if (keylen > rate)
		(void)cairn_hash(v, h->key, nullptr, 0, nullptr, 0, key, keylen);
	else if (keylen != 0)
		memcpy(h->key, key, keylen);
	hmac_start(h, v, 0x36);
	return true;
}

void cairn_hmac_update(cairn_hmac_ctx *h, const void *data, size_t len)
{
	cairn_update(&h->inner, data, len);
}

void cairn_hmac_final(cairn_hmac_ctx *h, void *out)
{
	uint8_t inner[CAIRN256_DIGEST];
	size_t n = 2 * (size_t)h->inner.sec;
	cairn_variant v = h->inner.sec == 16 ? CAIRN128 : CAIRN256;

	if (h->inner.phase != PHASE_ABSORB) {
		// NOTE: final after wipe yields zeros, like cairn_final.
		memset(out, 0, n);
		cairn_hmac_wipe(h);
		return;
	}
	cairn_final(&h->inner, inner);
	hmac_start(h, v, 0x5c);
	cairn_update(&h->inner, inner, n);
	cairn_final(&h->inner, out);
	wipe(inner, sizeof inner);
	cairn_hmac_wipe(h);
}

void cairn_hmac_wipe(cairn_hmac_ctx *h)
{
	wipe(h->key, sizeof h->key);
	cairn_wipe(&h->inner);
}

bool cairn_hmac(cairn_variant v, void *out,
	const void *key, size_t keylen, const void *msg, size_t msglen)
{
	cairn_hmac_ctx h;

	if (msg == nullptr && msglen != 0)
		return false;
	if (cairn_hmac_init(&h, v, key, keylen) == false)
		return false;
	cairn_hmac_update(&h, msg, msglen);
	cairn_hmac_final(&h, out);
	return true;
}

bool cairn_verify(const void *a, const void *b, size_t len)
{
	// Volatile reads keep the compiler from stopping at the first difference.
	const volatile uint8_t *x = a;
	const volatile uint8_t *y = b;
	uint8_t d = 0;

	for (size_t i = 0; i < len; i++)
		d |= x[i] ^ y[i];
	return d == 0;
}
