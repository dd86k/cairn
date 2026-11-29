/* Cairn test vectors from ../SPEC.md. Run with --huge for the 2^32 vectors. */
#include "cairn.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/// One row of the spec vector table.
typedef struct vector {
	const char *name;
	const char *key;
	const char *context;
	const char *msg;    ///< Literal message, or nullptr for pattern.
	uint64_t len;       ///< Pattern length when msg is nullptr.
	const char *hex128;
	const char *hex256;
	size_t keypat;      ///< Pattern key length when key is nullptr.
	size_t ctxpat;      ///< Pattern context length when context is nullptr.
} vector;

/// Vectors that fit in memory.
static const vector VECTORS[] = {
	{ "empty", nullptr, nullptr, "", 0,
	  "bec3aa959bcf926f8640eb6a29fcdcb6152bb80f7ea32841e2479b2ec8fe565f",
	  "504e17f697dd472577c0a10bd5ebbe371844262846e24fc38ed3bade930e8647"
	  "1365bcd51dba0661aa27f129100a7e258124d131ef4cd66c4d2774e99faabc9b", 0, 0 },
	{ "abc", nullptr, nullptr, "abc", 0,
	  "d7bc3c42090e39bc5819501defbcb2c1e585eb077b9c4b07d19b85a1830fd905",
	  "fd2e113bf2181c2a72b00a9e36440d2e5e0750f29e95243385879e8bd50e4146"
	  "252df4fb96b791a2102295af47e2307dd55c6409db85ddab6de30ecb04d6244a", 0, 0 },
	{ "key+ctx abc", "key", "ctx", "abc", 0,
	  "86dca001d4879739d0976db58bbdf4530fe01bd68382aea9665de63a87412f1a",
	  "6dae8238b5b9a86d4218fd3399c693ab533ad29833302442e6a6de882e593ae6"
	  "b2e16ebef35ae7fe660ab1d9e51ac044d63008492c8425c0a526309bf8fe6c3f", 0, 0 },
	{ "key abc", "key", nullptr, "abc", 0,
	  "3c009297c7fec7c63ab4ddf78e6464d70c3cd8fceb7cd63112134934eada0408",
	  "3a07ac090d8e6e8b26f987a835f1075a91f75811f8484105ae863ce0ae69a90b"
	  "e1922503efa08d2ab504bb51027a26f6e0432221b5467f55d02bf9fe90665831", 0, 0 },
	{ "ctx abc", nullptr, "ctx", "abc", 0,
	  "4a1e14c47bdde30d105b218a0c4d39af192c2c354b30a93602a9ef08c6ab40de",
	  "8071eca44f0dd799e73673ee1e26fd058f2164a6809a0e11be086a6f0e9b1d94"
	  "9a5cf729c8bcebbae700d6c5def6726b9fc07461e663867715b9160d80647847", 0, 0 },
	{ "pattern 8192", nullptr, nullptr, nullptr, 8192,
	  "f78b4f89932daf0dd46cecf795e5e6d3d1e14d421106389b334a33264deb3d77",
	  "753414d7fdcbcefd4e092790890aebd6fc245357a1f8ff27f5966d356a2057be"
	  "d58d6008f334e7391fa2fc13ee098cbc94a6d63a2952118ad503485ee74b6d08", 0, 0 },
	{ "pattern 8193", nullptr, nullptr, nullptr, 8193,
	  "f798258aa76f28321f8ef7db298b4b8c23bdbfb49f2eccf2fd587f19c9dee488",
	  "280852dd6aebd8eef5d613b1c8bf593ed8120a6d9865b860a1ffa445d385fc55"
	  "1718e2437b3d7e32682a87bfbce621bbbd0498dacb22ac9e7d5982fc11c598ce", 0, 0 },
	{ "pattern 40961", nullptr, nullptr, nullptr, 40961,
	  "ad87a3d286ccc2fa4a43c659cdc9078e3edd6716cb1e0a9789a61ace27ee9207",
	  "6953d9d72aa9bbe129e851273df57638e675318dd5b0a78b3475bc15d99cc129"
	  "652b5f42bcdf5af4c94b46fc4da622afa0cdccacacab77974c53054cb1b0ef28", 0, 0 },
	{ "key200 ctx130 pattern 20000", nullptr, nullptr, nullptr, 20000,
	  "c72174505442a6f87ef57e1717592843b076f216b7cc6ce1d54a41793c764eca",
	  "1ea05f6abfd7a43769af3b040b0f416218ec61e7810e1fe505ccbada75a8be63"
	  "6b3a03d90e601d50367f6b6fde7ebea843493ba641ee451bb224ca174e7fb21e",
	  200, 130 },
};

/// Expected digests of pattern 2^32 and 2^32+1, Cairn128 then Cairn256.
static const char *const HUGE_HEX[2][2] = {
	{ "7532005683d6f01c39db7fefcde9ce78fa25359464c203b3b29f3af5851431fd",
	  "16aa8a14b7717e1ca3260a7e22a5fe25f138fcb6d7687b91cbc733e66db7a9a6"
	  "f424b92ac184258180b113afeb50cd5a985e583140036c461106624f15e1345d" },
	{ "578186b1605ae78e2489a6f5222b8fbcbba50573c0ff5f1d88d335a120da0533",
	  "54d749435a876f992e64d9dd9e8adf59825521000b223331382d73803f0b560b"
	  "f8b1d1acb78b69c4ab6fbdd6b893c8c0946c582c6c41183798af0e10f40dbadc" },
};

/// Expected XOF of "abc", bytes 0 to 39 then 288 to 319, Cairn128 then Cairn256.
static const char *const XOF_HEX[2][2] = {
	{ "cbf4f88e5c6019c85de2277e084aa27e71278c5b45058a34f9b918af6a77482d"
	  "16aa47f8ae9a1e19",
	  "2c912aff9d483cb8fc24234b26bc5c0650bcbc03294d7a297ee4faa09fe28d08" },
	{ "c31f41bddf65dbc145ac5aa89c5363b014eea588a165813dc844438145691959"
	  "d0e9b26e3fd1f68c",
	  "008be4509e5c54fdbf6c3f27d16b86b76811716e1cf14cec56115b3d8d5344dc" },
};

/// Pattern bytes for messages, keys and contexts.
static uint8_t *pat;

/// Piece sizes for split feeding: odd sizes, primes, rate and chunk edges.
static const size_t PIECES[] = {
	1, 2, 3, 7, 8, 13, 31, 64, 127, 128, 129, 159, 160, 161, 251,
	1021, 4096, 8191, 8192, 8193, 16385,
};

/// Mixed piece cycle used as one more split pattern.
static const size_t MIXED[] = { 1, 7, 160, 3, 8191, 128, 2, 8193, 13 };

/// Count of failed checks.
static int failures;
/// Count of passed checks.
static int passes;

/// Decode `hex` into `out`, returns byte count.
static size_t unhex(const char *hex, uint8_t *out)
{
	size_t n = strlen(hex) / 2;

	for (size_t i = 0; i < n; i++) {
		unsigned v;
		sscanf(hex + 2 * i, "%2x", &v);
		out[i] = (uint8_t)v;
	}
	return n;
}

/// Print `n` bytes of `p` as hex.
static void print_hex(const uint8_t *p, size_t n)
{
	for (size_t i = 0; i < n; i++)
		printf("%02x", p[i]);
	printf("\n");
}

/// Record a check of `got` against hex `want`, printing on mismatch.
static void check(const char *what, const uint8_t *got, const char *want)
{
	uint8_t exp[256];
	size_t n = unhex(want, exp);

	if (memcmp(got, exp, n) == 0) {
		passes++;
		return;
	}
	failures++;
	printf("FAIL %s\n  got  ", what);
	print_hex(got, n);
	printf("  want %s\n", want);
}

/// Fill `buf` with `n` pattern bytes starting at message offset `off`.
static void fill_pattern(uint8_t *buf, size_t n, uint64_t off)
{
	unsigned v = (unsigned)(off % 251);

	for (size_t i = 0; i < n; i++) {
		buf[i] = (uint8_t)v;
		if (++v == 251)
			v = 0;
	}
}

/// Key of vector `t`, its length in `len`.
static const void *key_of(const vector *t, size_t *len)
{
	*len = t->key != nullptr ? strlen(t->key) : t->keypat;
	return t->key != nullptr ? (const void *)t->key : pat;
}

/// Context of vector `t`, its length in `len`.
static const void *ctx_of(const vector *t, size_t *len)
{
	*len = t->context != nullptr ? strlen(t->context) : t->ctxpat;
	return t->context != nullptr ? (const void *)t->context : pat;
}

/// Start `c` for variant `v` with vector `t`'s key and context.
static void init_or_die(cairn_ctx *c, cairn_variant v, const vector *t)
{
	size_t kl, cl;
	const void *k = key_of(t, &kl), *x = ctx_of(t, &cl);

	if (cairn_init(c, v, k, kl, x, cl) == false) {
		printf("cairn_init failed\n");
		exit(1);
	}
}

/// Check vector `t` for variant `v` one-shot and in every split pattern.
static void test_vector(const vector *t, cairn_variant v, const uint8_t *msg,
	size_t len)
{
	const char *want = v == CAIRN128 ? t->hex128 : t->hex256;
	const char *vname = v == CAIRN128 ? "Cairn128" : "Cairn256";
	uint8_t out[64];
	char what[128];
	cairn_ctx c;
	size_t kl, cl;
	const void *k = key_of(t, &kl), *x = ctx_of(t, &cl);

	if (cairn_hash(v, out, k, kl, x, cl, msg, len) == false) {
		printf("cairn_hash failed\n");
		exit(1);
	}
	snprintf(what, sizeof what, "%s %s one-shot", vname, t->name);
	check(what, out, want);

	for (size_t p = 0; p < sizeof PIECES / sizeof PIECES[0]; p++) {
		init_or_die(&c, v, t);
		for (size_t off = 0; off < len; off += PIECES[p]) {
			size_t n = len - off < PIECES[p] ? len - off : PIECES[p];
			cairn_update(&c, msg + off, n);
			cairn_update(&c, msg + off, 0);
		}
		cairn_final(&c, out);
		snprintf(what, sizeof what, "%s %s pieces of %zu", vname,
			t->name, PIECES[p]);
		check(what, out, want);
	}

	init_or_die(&c, v, t);
	for (size_t off = 0, i = 0; off < len; i++) {
		size_t step = MIXED[i % (sizeof MIXED / sizeof MIXED[0])];
		size_t n = len - off < step ? len - off : step;
		cairn_update(&c, msg + off, n);
		off += n;
	}
	cairn_final(&c, out);
	snprintf(what, sizeof what, "%s %s mixed pieces", vname, t->name);
	check(what, out, want);
}

/// Check the XOF vector one-shot, read in pieces and fed in pieces.
static void test_xof(void)
{
	static const size_t reads[] = { 1, 2, 3, 7, 13, 39, 40 };
	uint8_t out[40], big[1000], ref[1000];
	char what[128];
	cairn_ctx c;

	if (cairn_xof(CAIRN128, out, sizeof out, nullptr, 0, nullptr, 0,
		"abc", 3) == false) {
		printf("cairn_xof failed\n");
		exit(1);
	}
	check("XOF one-shot", out, XOF_HEX[0][0]);

	for (size_t r = 0; r < sizeof reads / sizeof reads[0]; r++) {
		if (cairn_init(&c, CAIRN128, nullptr, 0, nullptr, 0) == false)
			exit(1);
		cairn_update(&c, "a", 1);
		cairn_update(&c, "bc", 2);
		for (size_t off = 0; off < sizeof out; off += reads[r]) {
			size_t n = sizeof out - off;
			if (n > reads[r])
				n = reads[r];
			cairn_squeeze(&c, out + off, n);
		}
		cairn_wipe(&c);
		snprintf(what, sizeof what, "XOF read in pieces of %zu",
			reads[r]);
		check(what, out, XOF_HEX[0][0]);
	}

	// Self-consistency past several rate blocks, both variants.
	for (int v = CAIRN128; v <= CAIRN256; v++) {
		if (cairn_xof(v, ref, sizeof ref, nullptr, 0, nullptr, 0,
			"abc", 3) == false)
			exit(1);
		if (cairn_init(&c, v, nullptr, 0, nullptr, 0) == false)
			exit(1);
		cairn_update(&c, "abc", 3);
		for (size_t off = 0, i = 0; off < sizeof big; i++) {
			size_t n = sizeof big - off;
			if (n > PIECES[i % 15])
				n = PIECES[i % 15];
			cairn_squeeze(&c, big + off, n);
			off += n;
		}
		snprintf(what, sizeof what, "XOF %d bytes 0 to 39", v);
		check(what, ref, XOF_HEX[v][0]);
		snprintf(what, sizeof what, "XOF %d bytes 288 to 319", v);
		check(what, ref + 288, XOF_HEX[v][1]);
		cairn_wipe(&c);
		if (memcmp(big, ref, sizeof big) == 0) {
			passes++;
		} else {
			failures++;
			printf("FAIL XOF %d long read in pieces\n", v);
		}
	}
}

/// HMAC of "abc" with key "key" and pattern 200 B, by variant.
static const char *const HMAC_HEX[2][2] = {
	{ "5fdbd2f795beb0e386c5a5145720c3d8a34b9f8383c53d70da94c66ec3f1d9b5",
	  "c9b824122ea3dca296f6d513975f7f27c28654796acea49e81093c548ffcab49"
	  "a11b6f0ebf3f0e0f27a6f511041472ffcfdc5d361f545d368e17d15cf6d6e905" },
	{ "bedc9b182251c2c8471fc4f9eea0b5d0f3b9704811303424fa42d01d9717aacd",
	  "b01c19479a38d163b6a7c839b539ffa6597283e28832c0c8b510701260dca291"
	  "a2472e534f45278f7dfa643eaf01e3986b700af5c166e9080a6ea9d53d3fe96e" },
};

/// Count a pass if `ok`, else report `what`.
static void expect(bool ok, const char *what)
{
	if (ok) {
		passes++;
	} else {
		failures++;
		printf("FAIL %s\n", what);
	}
}

/// Check the HMAC vectors one-shot and streamed, and cairn_verify.
static void test_hmac(void)
{
	uint8_t out[CAIRN256_DIGEST], want[CAIRN256_DIGEST];
	char what[128];
	cairn_hmac_ctx h;

	for (int k = 0; k < 2; k++) {
		const void *key = k == 0 ? "key" : (const void *)pat;
		size_t keylen = k == 0 ? 3 : 200;
		for (int v = CAIRN128; v <= CAIRN256; v++) {
			size_t n = cairn_digest_size(v);
			if (cairn_hmac(v, out, key, keylen, "abc", 3) == false)
				exit(1);
			snprintf(what, sizeof what, "HMAC %d key %zu one-shot",
				v, keylen);
			check(what, out, HMAC_HEX[k][v]);
			if (cairn_hmac_init(&h, v, key, keylen) == false)
				exit(1);
			cairn_hmac_update(&h, "a", 1);
			cairn_hmac_update(&h, "bc", 2);
			cairn_hmac_final(&h, out);
			snprintf(what, sizeof what, "HMAC %d key %zu streamed",
				v, keylen);
			check(what, out, HMAC_HEX[k][v]);
			unhex(HMAC_HEX[k][v], want);
			expect(cairn_verify(out, want, n), "verify equal");
			want[n - 1] ^= 1;
			expect(cairn_verify(out, want, n) == false,
				"verify last byte differs");
		}
	}
	expect(cairn_hmac(CAIRN128, out, nullptr, 1, "abc", 3) == false,
		"HMAC nullptr key rejected");
}

/// Stream pattern 2^32 and 2^32+1 for variant `v` in pieces of `step`.
static void test_huge(cairn_variant v, size_t step, uint8_t *buf)
{
	constexpr uint64_t N = (uint64_t)1 << 32;
	const char *vname = v == CAIRN128 ? "Cairn128" : "Cairn256";
	uint8_t out[64];
	char what[128];
	cairn_ctx c, fork;

	if (cairn_init(&c, v, nullptr, 0, nullptr, 0) == false)
		exit(1);
	// NOTE: buf holds step + 251 pattern bytes so any offset mod 251 fits.
	for (uint64_t off = 0; off < N; ) {
		size_t n = N - off < step ? (size_t)(N - off) : step;
		cairn_update(&c, buf + off % 251, n);
		off += n;
	}
	fork = c;
	cairn_final(&fork, out);
	snprintf(what, sizeof what, "%s pattern 2^32 pieces of %zu", vname,
		step);
	check(what, out, HUGE_HEX[0][v]);

	cairn_update(&c, buf + N % 251, 1);
	cairn_final(&c, out);
	snprintf(what, sizeof what, "%s pattern 2^32+1 pieces of %zu", vname,
		step);
	check(what, out, HUGE_HEX[1][v]);
	printf("%s huge, pieces of %zu done\n", vname, step);
	fflush(stdout);
}

/// Run all checks, the huge ones only with --huge.
int main(int argc, char **argv)
{
	static const size_t huge_steps[] = { 1u << 20, 1000003 };
	bool huge = argc > 1 && strcmp(argv[1], "--huge") == 0;
	pat = malloc(40961);

	if (pat == nullptr)
		return 1;
	fill_pattern(pat, 40961, 0);
	for (size_t i = 0; i < sizeof VECTORS / sizeof VECTORS[0]; i++) {
		const vector *t = &VECTORS[i];
		const uint8_t *msg = t->msg != nullptr ?
			(const uint8_t *)t->msg : pat;
		size_t len = t->msg != nullptr ?
			strlen(t->msg) : (size_t)t->len;
		test_vector(t, CAIRN128, msg, len);
		test_vector(t, CAIRN256, msg, len);
	}
	test_xof();
	test_hmac();
	free(pat);

	if (huge) {
		size_t max = 1u << 20;
		uint8_t *buf = malloc(max + 251);
		if (buf == nullptr)
			return 1;
		fill_pattern(buf, max + 251, 0);
		for (size_t s = 0; s < 2; s++) {
			test_huge(CAIRN128, huge_steps[s], buf);
			test_huge(CAIRN256, huge_steps[s], buf);
		}
		free(buf);
	}

	printf("%d passed, %d failed\n", passes, failures);
	return failures == 0 ? 0 : 1;
}
