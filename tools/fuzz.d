#!/usr/bin/env dub
/+ dub.sdl:
	name "fuzz"
	dependency "cairn" path=".."
+/
/// Randomized check that every way of feeding input gives the same output.
///
/// Each case draws a message length near a block or chunk boundary, an
/// optional key and context, and compares one `put` call against random
/// `put`/`putParallel` splits, a copy taken mid-stream, and XOF reads in
/// random pieces. Prints the seed and case on the first mismatch.
/// Run with `dub run -b release-nobounds --single tools/fuzz.d -- [seconds] [seed]`.
module fuzz;

import cairn;
import std.conv : to;
import std.datetime.stopwatch : StopWatch, AutoStart;
import std.random : Random, uniform, unpredictableSeed;
import std.stdio : writefln;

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

/// Piece size for a split: tiny, near a chunk, or large.
size_t drawPiece(ref Random rng)
{
	switch (uniform(0, 3, rng))
	{
	case 0:  return uniform(1, 200, rng);
	case 1:  return chunkSize + uniform(0, 5, rng) - 2;
	default: return uniform(1, 6 * chunkSize, rng);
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

/// Runs one case for digest `H`, returning a description of the first mismatch or null.
string runCase(H)(const(ubyte)[] msgAll, ref Random rng)
{
	const(ubyte)[] m = msgAll[0 .. drawLength(H.rate, rng)];
	ubyte[] key = drawBytes(H.rate + 5, rng);
	ubyte[] ctx = drawBytes(40, rng);
	string desc = H.stringof ~ " len=" ~ m.length.to!string ~ " key=" ~ key.length.to!string
		~ " ctx=" ~ ctx.length.to!string;

	H one;
	one.start(key, ctx);
	one.put(m);
	ubyte[H.digestSize] want = one.finish();

	// random split, mixing put and putParallel, with a mid-stream copy
	H h;
	h.start(key, ctx);
	H copy;
	bool copied;
	size_t copyAt = uniform(0, m.length + 1, rng);
	for (size_t i; i < m.length;)
	{
		if (copied == false && i >= copyAt)
		{
			copy = h;
			copied = true;
		}
		size_t n = drawPiece(rng);
		if (n > m.length - i)
			n = m.length - i;
		if (uniform(0, 4, rng) == 0)
			h.putParallel(m[i .. i + n]);
		else
			h.put(m[i .. i + n]);
		if (copied)
			copy.put(m[i .. i + n]);
		i += n;
	}
	if (h.finish() != want)
		return desc ~ ": split mismatch";
	if (copied && copy.finish() != want)
		return desc ~ ": copy mismatch";
	// finish restores the keyed start
	h.put(m);
	if (h.finish() != want)
		return desc ~ ": reuse mismatch";

	// XOF in random pieces against one read
	size_t outLen = uniform(1, 3 * H.rate, rng);
	ubyte[] whole = new ubyte[outLen];
	ubyte[] parts = new ubyte[outLen];
	H x;
	x.start(key, ctx);
	x.put(m);
	x.squeeze(whole);
	H y;
	y.start(key, ctx);
	y.putParallel(m);
	for (size_t i; i < outLen;)
	{
		size_t n = uniform(1, H.rate + 9, rng);
		if (n > outLen - i)
			n = outLen - i;
		y.squeeze(parts[i .. i + n]);
		i += n;
	}
	if (whole != parts)
		return desc ~ ": xof mismatch";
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
