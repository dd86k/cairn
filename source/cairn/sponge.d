/// Sponge core and tree leaf hashing shared by the Cairn variants.
///
/// Messages longer than `chunkSize` become a flat tree. The first chunk goes
/// into the root sponge, each later chunk is hashed alone into a chaining
/// value which the root then absorbs. A full leaf has a fixed length, so it
/// skips padding and is closed by a flag in the parameter word instead. That
/// saves one permutation call per leaf at 256-bit security.
module cairn.sponge;

import cairn.permutation;
import std.algorithm.comparison : min;
import std.bitmanip : littleEndianToNative, nativeToLittleEndian;
import core.volatile : volatileStore;

/// Message bytes per tree chunk.
enum size_t chunkSize = 8192;

/// Spec version stored in the parameter word.
package enum ubyte specVersion = 1;

/// Padding byte placed after the last input byte.
package enum Domain : ubyte
{
	hash     = 0x01, /// single-chunk digest
	xof      = 0x02, /// single-chunk XOF
	leaf     = 0x03, /// last tree leaf, shorter than a chunk
	treeHash = 0x04, /// tree root digest
	treeXof  = 0x05, /// tree root XOF
}

/// Parameter word flags.
package enum Flag : ubyte
{
	keyed    = 0x01, /// key prefix present
	context  = 0x02, /// context (personalization) prefix present
	leaf     = 0x04, /// tree leaf sponge
	fullLeaf = 0x08, /// XORed in before the last call of a full leaf
}

/// Leaves hashed side by side, one per SIMD vector slot.
package enum size_t leafWidth = vectorWidth;

/// Parameter word, low byte first: "Cairn", spec version, security in bytes, flags.
package ulong paramWord(uint securityBits, ubyte flags) @safe pure nothrow @nogc
{
	ubyte[8] w = ['C', 'a', 'i', 'r', 'n', specVersion, cast(ubyte)(securityBits / 8), flags];
	return littleEndianToNative!ulong(w);
}

/// Zeroes `x`, or the elements of slice `x`, with stores the optimizer keeps.
package void secureZero(T)(ref T x) @trusted pure nothrow @nogc
{
	alias Impure = void function(void*, size_t) nothrow @nogc;
	alias Pure = void function(void*, size_t) pure nothrow @nogc;
	// HACK: volatileStore is not pure but only writes memory owned by x
	static if (is(T == U[], U))
		(cast(Pure) cast(Impure) &zeroVolatile)(x.ptr, x.length * U.sizeof);
	else
		(cast(Pure) cast(Impure) &zeroVolatile)(&x, T.sizeof);
}

/// Zeroes `n` bytes at `p` with volatile stores, 8 bytes at a time where aligned.
private void zeroVolatile(void* p, size_t n) @system nothrow @nogc
{
	ubyte* b = cast(ubyte*) p;
	size_t i;
	for (; i < n && (cast(size_t)(b + i) & 7) != 0; ++i)
		volatileStore(b + i, 0);
	for (; i + 8 <= n; i += 8)
		volatileStore(cast(ulong*)(b + i), 0);
	for (; i < n; ++i)
		volatileStore(b + i, 0);
}

/// Sponge state with capacity twice `securityBits`.
package struct Sponge(uint securityBits)
{
	/// Rate in bytes.
	enum size_t rate = stateLanes * 8 - securityBits / 4;
	/// Chaining value length in bytes.
	enum size_t cvSize = securityBits / 4;

	static assert(rate % 8 == 0 && cvSize <= rate);

	ulong[stateLanes] s;
	/// Byte position in the rate, `rate` when a block awaits permutation.
	size_t pos;

	/// Fresh sponge with the parameter word for `flags`.
	static Sponge make(ubyte flags) @safe pure nothrow @nogc
	{
		Sponge r;
		r.s[stateLanes - 1] = paramWord(securityBits, flags);
		return r;
	}

	/// XORs `data` into the rate. A full block is permuted only when more input or padding follows.
	void absorb(scope const(ubyte)[] data) @safe pure nothrow @nogc
	{
		while (data.length)
		{
			if (pos == rate)
			{
				cairnPermute(s);
				pos = 0;
			}
			if ((pos & 7) == 0 && data.length >= 8)
			{
				size_t n = min((rate - pos) / 8, data.length / 8);
				foreach (i; 0 .. n)
					s[pos / 8 + i] ^= littleEndianToNative!ulong(data[i * 8 .. $][0 .. 8]);
				pos += n * 8;
				data = data[n * 8 .. $];
			}
			else
			{
				s[pos >> 3] ^= ulong(data[0]) << ((pos & 7) * 8);
				++pos;
				data = data[1 .. $];
			}
		}
	}

	/// Absorbs `n` as unsigned LEB128.
	void absorbLength(size_t n) @safe pure nothrow @nogc
	{
		ubyte[10] b;
		size_t i;
		do
		{
			ubyte v = n & 0x7F;
			n >>= 7;
			if (n)
				v |= 0x80;
			b[i++] = v;
		}
		while (n);
		absorb(b[0 .. i]);
	}

	/// Applies multi-rate padding with `domain` and permutes.
	void pad(ubyte domain) @safe pure nothrow @nogc
	{
		if (pos == rate)
		{
			cairnPermute(s);
			pos = 0;
		}
		s[pos >> 3] ^= ulong(domain) << ((pos & 7) * 8);
		s[rate / 8 - 1] ^= 0x80UL << 56;
		cairnPermute(s);
		pos = 0;
	}

	/// Closes a full leaf without padding.
	void seal() @safe pure nothrow @nogc
	{
		s[stateLanes - 1] ^= ulong(Flag.fullLeaf) << 56;
		cairnPermute(s);
		pos = 0;
	}

	/// Fills `output` from the rate after `pad` or `seal`, permuting as needed.
	void squeeze(scope ubyte[] output) @safe pure nothrow @nogc
	{
		while (output.length)
		{
			if (pos == rate)
			{
				cairnPermute(s);
				pos = 0;
			}
			if ((pos & 7) == 0 && output.length >= 8)
			{
				size_t n = min((rate - pos) / 8, output.length / 8);
				foreach (i; 0 .. n)
					output[i * 8 .. i * 8 + 8] = nativeToLittleEndian(s[pos / 8 + i]);
				pos += n * 8;
				output = output[n * 8 .. $];
			}
			else
			{
				output[0] = cast(ubyte)(s[pos >> 3] >> ((pos & 7) * 8));
				++pos;
				output = output[1 .. $];
			}
		}
	}
}

/// Writes the chaining value of each full chunk in `data` to `cvs`.
package void hashFullLeaves(uint securityBits)(scope const(ubyte)[] data, scope ubyte[] cvs)
	@safe pure nothrow @nogc
{
	alias S = Sponge!securityBits;
	assert(data.length % chunkSize == 0);
	assert(cvs.length == data.length / chunkSize * S.cvSize);
	static if (leafWidth > 1)
	{
		while (data.length >= leafWidth * chunkSize)
		{
			hashLeavesWide!(securityBits, leafWidth)(data[0 .. leafWidth * chunkSize],
				cvs[0 .. leafWidth * S.cvSize]);
			data = data[leafWidth * chunkSize .. $];
			cvs = cvs[leafWidth * S.cvSize .. $];
		}
	}
	while (data.length)
	{
		S l = S.make(Flag.leaf);
		l.absorb(data[0 .. chunkSize]);
		l.seal();
		l.squeeze(cvs[0 .. S.cvSize]);
		secureZero(l);
		data = data[chunkSize .. $];
		cvs = cvs[S.cvSize .. $];
	}
}

/// Hashes W full chunks in `data` at once, writing W chaining values to `cvs`.
package void hashLeavesWide(uint securityBits, size_t W)(scope const(ubyte)[] data, scope ubyte[] cvs)
	@safe pure nothrow @nogc
{
	alias S = Sponge!securityBits;
	enum size_t blocks = chunkSize / S.rate;
	enum size_t tail = chunkSize % S.rate;
	static assert(tail % 8 == 0);
	assert(data.length == W * chunkSize && cvs.length == W * S.cvSize);

	Lanes!W[stateLanes] st;
	st[stateLanes - 1] ^= paramWord(securityBits, Flag.leaf);
	foreach (size_t b; 0 .. blocks)
	{
		size_t off = b * S.rate;
		foreach (size_t i; 0 .. S.rate / 8)
			st[i] ^= gatherLanes!W(data, off + i * 8);
		if (b + 1 < blocks || tail)
			cairnPermute(st);
	}
	foreach (size_t i; 0 .. tail / 8)
		st[i] ^= gatherLanes!W(data, blocks * S.rate + i * 8);
	st[stateLanes - 1] ^= ulong(Flag.fullLeaf) << 56;
	cairnPermute(st);
	static foreach (j; 0 .. W)
		foreach (size_t i; 0 .. S.cvSize / 8)
			cvs[j * S.cvSize + i * 8 .. j * S.cvSize + i * 8 + 8] = nativeToLittleEndian(st[i][j]);
	secureZero(st);
}

/// Little-endian words at byte `off` of each of the W chunks in `data`.
private ulong[W] gatherLanes(size_t W)(scope const(ubyte)[] data, size_t off) @safe pure nothrow @nogc
{
	ulong[W] t = void;
	static foreach (j; 0 .. W)
		t[j] = littleEndianToNative!ulong(data[j * chunkSize + off .. $][0 .. 8]);
	return t;
}

// wide leaf hashing matches one leaf at a time
@safe unittest
{
	static foreach (sec; [128, 256])
	{{
		alias S = Sponge!sec;
		ubyte[] data = new ubyte[4 * chunkSize];
		foreach (i, ref b; data)
			b = cast(ubyte)(i * 7 + (i >> 9));
		ubyte[4 * S.cvSize] wide;
		hashLeavesWide!(sec, 4)(data, wide);
		foreach (j; 0 .. 4)
		{
			S l = S.make(Flag.leaf);
			l.absorb(data[j * chunkSize .. (j + 1) * chunkSize]);
			l.seal();
			ubyte[S.cvSize] cv;
			l.squeeze(cv);
			assert(wide[j * S.cvSize .. (j + 1) * S.cvSize] == cv);
		}
	}}
}
