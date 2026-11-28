#!/usr/bin/env dub
/+ dub.sdl:
	name "hugevec"
	dependency "cairn" path=".."
+/
/// Checks the Cairn test vectors for inputs of 2^32 bytes and more.
///
/// Message byte i is `i % 251`. Each vector is computed with one `put` call,
/// with `put` in odd-sized pieces and with `putParallel`, and all three must
/// match the expected value. Needs about 4 GiB of memory.
/// Run with `dub run -b release-nobounds --single tools/hugevec.d`.
module hugevec;

import cairn;
import std.stdio : writefln;

static assert(size_t.sizeof >= 8, "needs a 64-bit target");

/// Piece size for the chunked run, odd so pieces straddle leaf boundaries.
enum size_t pieceSize = 1_000_003;

/// Known vector: message length and hex digest.
struct Vector
{
	ulong length;
	string hex;
}

immutable Vector[] vectors128 = [
	Vector((1UL << 32),
		"7532005683d6f01c39db7fefcde9ce78fa25359464c203b3b29f3af5851431fd"),
	Vector((1UL << 32) + 1,
		"578186b1605ae78e2489a6f5222b8fbcbba50573c0ff5f1d88d335a120da0533"),
];

immutable Vector[] vectors256 = [
	Vector((1UL << 32),
		"16aa8a14b7717e1ca3260a7e22a5fe25f138fcb6d7687b91cbc733e66db7a9a6"~
		"f424b92ac184258180b113afeb50cd5a985e583140036c461106624f15e1345d"),
	Vector((1UL << 32) + 1,
		"54d749435a876f992e64d9dd9e8adf59825521000b223331382d73803f0b560b"~
		"f8b1d1acb78b69c4ab6fbdd6b893c8c0946c582c6c41183798af0e10f40dbadc"),
];

/// Hex digest of `m` under `H` after checking all three input methods agree.
string check(H)(const(ubyte)[] m)
{
	import std.format : format;

	H a;
	a.put(m);
	ubyte[H.digestSize] one = a.finish();

	for (size_t i; i < m.length; i += pieceSize)
		a.put(m[i .. i + pieceSize < m.length ? i + pieceSize : m.length]);
	ubyte[H.digestSize] pieces = a.finish();

	a.putParallel(m);
	ubyte[H.digestSize] par = a.finish();

	if (one != pieces || one != par)
		throw new Exception("input methods disagree at length " ~ format("%d", m.length));
	return format("%(%02x%)", one);
}

int main()
{
	ulong longest = (1UL << 32) + 1;
	ubyte[] m = new ubyte[longest];
	foreach (size_t i, ref ubyte b; m)
		b = cast(ubyte)(i % 251);

	int failed;
	foreach (string name, immutable(Vector)[] vs; ["Cairn128": vectors128, "Cairn256": vectors256])
	{
		foreach (Vector v; vs)
		{
			string got = name == "Cairn128" ? check!Cairn128(m[0 .. v.length]) : check!Cairn256(m[0 .. v.length]);
			bool ok = got == v.hex;
			if (ok == false)
				++failed;
			writefln("%s  %s  len=%d  %s", ok ? "ok  " : "FAIL", name, v.length, got);
		}
	}
	return failed != 0;
}
