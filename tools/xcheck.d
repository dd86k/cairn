#!/usr/bin/env dub
/+ dub.sdl:
	name "xcheck"
	dependency "cairn" path=".."
	preBuildCommands "make -C $PACKAGE_DIR/../c cairn.o"
	lflags "$PACKAGE_DIR/../c/cairn.o"
+/
/// Randomized comparison of the D library against the C23 reference in `c/`.
///
/// Each case draws a variant, a message length near a block or chunk
/// boundary, an optional key and context, then compares digest, XOF and HMAC.
/// D absorbs in one call and C in random pieces. Prints the seed and case on
/// the first mismatch.
/// Run with `dub run -b release-nobounds --single tools/xcheck.d -- [seconds] [seed]`.
/// NOTE: `cairn_ctx` below mirrors `c/cairn.h` and must follow it.
module xcheck;

import cairn;
import std.conv : to;
import std.datetime.stopwatch : StopWatch, AutoStart;
import std.random : Random, uniform, unpredictableSeed;
import std.stdio : writefln;

extern (C) nothrow @nogc
{
	/// C parameter set.
	enum cairn_variant : int { CAIRN128, CAIRN256 }

	/// C sponge.
	struct cairn_sponge
	{
		ulong[24] a;
		size_t pos;
	}

	/// C streaming hasher.
	struct cairn_ctx
	{
		cairn_sponge root;
		cairn_sponge leaf;
		ulong total;
		ubyte rate;
		ubyte sec;
		ubyte phase;
	}

	/// C HMAC state.
	struct cairn_hmac_ctx
	{
		cairn_ctx inner;
		ubyte[160] key;
	}

	bool cairn_init(cairn_ctx* c, cairn_variant v,
		const(void)* key, size_t keylen, const(void)* context, size_t contextlen);
	void cairn_update(cairn_ctx* c, const(void)* data, size_t len);
	void cairn_final(cairn_ctx* c, void* output);
	void cairn_squeeze(cairn_ctx* c, void* output, size_t len);
	bool cairn_hash(cairn_variant v, void* output, const(void)* key, size_t keylen,
		const(void)* context, size_t contextlen, const(void)* msg, size_t msglen);
	bool cairn_xof(cairn_variant v, void* output, size_t outlen, const(void)* key, size_t keylen,
		const(void)* context, size_t contextlen, const(void)* msg, size_t msglen);
	bool cairn_hmac_init(cairn_hmac_ctx* h, cairn_variant v, const(void)* key, size_t keylen);
	void cairn_hmac_update(cairn_hmac_ctx* h, const(void)* data, size_t len);
	void cairn_hmac_final(cairn_hmac_ctx* h, void* output);
}

/// Longest message in chunks.
enum size_t maxChunks = 40;

/// Message length near a multiple of `rate` or `chunkSize`, or uniform.
size_t drawLength(size_t rate, ref Random rng)
{
	switch (uniform(0, 3, rng))
	{
	case 0:
		size_t n = uniform(0, maxChunks, rng) * chunkSize;
		return n + uniform(0, 7, rng) - (n >= 3 ? 3 : 0);
	case 1:
		size_t n = uniform(0, chunkSize * 2 / rate, rng) * rate;
		return n + uniform(0, 3, rng);
	default:
		return uniform(0, maxChunks * chunkSize, rng);
	}
}

/// Random bytes of length 0 to `max`, empty half the time.
ubyte[] drawBytes(size_t max, ref Random rng)
{
	if (uniform(0, 2, rng) == 0)
		return null;
	ubyte[] r = new ubyte[uniform(1, max + 1, rng)];
	foreach (ref ubyte b; r)
		b = uniform!ubyte(rng);
	return r;
}

/// Calls `feed` on `m` in random pieces: tiny, near a chunk, or large.
void feedPieces(const(ubyte)[] m, ref Random rng, scope void delegate(const(ubyte)[]) feed)
{
	for (size_t i; i < m.length;)
	{
		size_t n;
		switch (uniform(0, 3, rng))
		{
		case 0:  n = uniform(1, 200, rng); break;
		case 1:  n = chunkSize + uniform(0, 5, rng) - 2; break;
		default: n = uniform(1, 6 * chunkSize, rng); break;
		}
		if (n > m.length - i)
			n = m.length - i;
		feed(m[i .. i + n]);
		i += n;
	}
}

/// Runs one case for digest `H`, returning a description of the first mismatch or null.
string runCase(H)(const(ubyte)[] msgAll, ref Random rng)
{
	enum cairn_variant v = H.digestSize == 32 ? cairn_variant.CAIRN128 : cairn_variant.CAIRN256;
	const(ubyte)[] m = msgAll[0 .. drawLength(H.rate, rng)];
	ubyte[] key = drawBytes(300, rng);
	ubyte[] ctx = drawBytes(300, rng);
	string desc = H.stringof ~ " len=" ~ m.length.to!string ~ " key=" ~ key.length.to!string
		~ " ctx=" ~ ctx.length.to!string;

	H d;
	d.start(key, ctx);
	d.put(m);
	ubyte[H.digestSize] want = d.finish();

	cairn_ctx c;
	if (cairn_init(&c, v, key.ptr, key.length, ctx.ptr, ctx.length) == false)
		return desc ~ ": cairn_init failed";
	feedPieces(m, rng, (const(ubyte)[] p) { cairn_update(&c, p.ptr, p.length); });
	ubyte[H.digestSize] got;
	cairn_final(&c, got.ptr);
	if (got != want)
		return desc ~ ": digest mismatch";

	// XOF, C read in random pieces
	size_t outLen = uniform(1, 3 * H.rate, rng);
	ubyte[] xd = new ubyte[outLen];
	ubyte[] xc = new ubyte[outLen];
	d.put(m);
	d.squeeze(xd);
	if (cairn_init(&c, v, key.ptr, key.length, ctx.ptr, ctx.length) == false)
		return desc ~ ": cairn_init failed";
	feedPieces(m, rng, (const(ubyte)[] p) { cairn_update(&c, p.ptr, p.length); });
	for (size_t i; i < outLen;)
	{
		size_t n = uniform(1, H.rate + 9, rng);
		if (n > outLen - i)
			n = outLen - i;
		cairn_squeeze(&c, xc.ptr + i, n);
		i += n;
	}
	if (xd != xc)
		return desc ~ ": xof mismatch";

	// one-shot D helpers against one-shot C
	enum uint sec = H.digestSize * 4;
	if (cairn_hash(v, got.ptr, key.ptr, key.length, ctx.ptr, ctx.length, m.ptr, m.length) == false)
		return desc ~ ": cairn_hash failed";
	if (got != cairnKeyed!sec(key, ctx, m))
		return desc ~ ": one-shot digest mismatch";
	if (cairn_xof(v, xc.ptr, outLen, key.ptr, key.length, ctx.ptr, ctx.length, m.ptr, m.length) == false)
		return desc ~ ": cairn_xof failed";
	if (xc != cairnXof!sec(outLen, m, key, ctx))
		return desc ~ ": one-shot xof mismatch";

	// HMAC keyed with the context bytes, so key lengths past the rate show up
	CairnHMAC!sec hd = CairnHMAC!sec(ctx);
	hd.put(m);
	ubyte[H.digestSize] td = hd.finish();
	cairn_hmac_ctx hc;
	if (cairn_hmac_init(&hc, v, ctx.ptr, ctx.length) == false)
		return desc ~ ": cairn_hmac_init failed";
	feedPieces(m, rng, (const(ubyte)[] p) { cairn_hmac_update(&hc, p.ptr, p.length); });
	ubyte[H.digestSize] tc;
	cairn_hmac_final(&hc, tc.ptr);
	if (td != tc)
		return desc ~ ": hmac mismatch";
	return null;
}

int main(string[] args)
{
	double seconds = args.length > 1 ? args[1].to!double : 60;
	uint seed = args.length > 2 ? args[2].to!uint : unpredictableSeed;
	Random rng = Random(seed);

	ubyte[] msg = new ubyte[maxChunks * chunkSize + 8];
	foreach (ref ubyte b; msg)
		b = uniform!ubyte(rng);

	StopWatch sw = StopWatch(AutoStart.yes);
	ulong cases;
	while (sw.peek.total!"msecs" < seconds * 1000)
	{
		string err = uniform(0, 2, rng) ? runCase!Cairn128(msg, rng) : runCase!Cairn256(msg, rng);
		++cases;
		if (err !is null)
		{
			writefln("FAIL seed=%d case=%d %s", seed, cases, err);
			return 1;
		}
	}
	writefln("ok seed=%d cases=%d", seed, cases);
	return 0;
}
