/// Cairn hash, XOF and keyed modes behind the Phobos digest API.
///
/// Sponge over `cairnPermute` with capacity twice the security level. A
/// parameter word in the last capacity lane separates variants and modes.
/// Key and context are absorbed ahead of the message with LEB128 length
/// prefixes, so the output commits to all three. The final padding byte
/// separates fixed-length digests from XOF output.
module cairn.digest;

import cairn.permutation;
import std.algorithm.comparison : min;
import std.bitmanip : littleEndianToNative, nativeToLittleEndian;
import std.digest : digest, WrapperDigest;

/// Spec version stored in the parameter word.
private enum ubyte specVersion = 1;

/// Padding byte placed after the last input byte.
private enum Domain : ubyte
{
	hash = 0x01, /// fixed-length digest via `finish`
	xof  = 0x02, /// extendable output via `squeeze`
}

/// Parameter word flags.
private enum Flag : ubyte
{
	keyed   = 0x01, /// key prefix present
	context = 0x02, /// context (personalization) prefix present
}

/// Cairn sponge at 128 or 256 bits of security.
struct Cairn(uint securityBits) if (securityBits == 128 || securityBits == 256)
{
	/// Rate in bytes.
	enum size_t rate = stateLanes * 8 - securityBits / 4;
	/// Rate in bits, as `std.digest.hasBlockSize` expects.
	enum size_t blockSize = rate * 8;
	/// Digest length in bytes, twice the security level for collision resistance.
	enum size_t digestSize = securityBits / 4;

	static assert(rate % 8 == 0);

	private ulong[stateLanes] state = initialState(0);
	private size_t pos;
	private bool squeezing;
	/// State right after `start`, restored by `finish`.
	private ulong[stateLanes] startState = initialState(0);
	private size_t startPos;

	/// Resets to plain unkeyed hashing.
	void start() @safe pure nothrow @nogc
	{
		this = typeof(this).init;
	}

	/// Resets to keyed mode with `key` and optional `context` string. Empty
	/// values are treated as absent. NOTE: the raw key sits in the state until
	/// the first permutation call.
	void start(scope const(ubyte)[] key, scope const(ubyte)[] context = null) @safe pure nothrow @nogc
	{
		ubyte flags;
		if (key.length)
			flags |= Flag.keyed;
		if (context.length)
			flags |= Flag.context;
		state = initialState(flags);
		pos = 0;
		squeezing = false;
		if (key.length)
		{
			absorbLength(key.length);
			absorb(key);
		}
		if (context.length)
		{
			absorbLength(context.length);
			absorb(context);
		}
		startState = state;
		startPos = pos;
	}

	/// Absorbs message bytes. Not allowed after `squeeze`.
	void put(scope const(ubyte)[] data...) @safe pure nothrow @nogc
	{
		assert(squeezing == false, "Cairn: put after squeeze");
		absorb(data);
	}

	/// Returns the digest and restores the state set by the last `start`.
	ubyte[digestSize] finish() @safe pure nothrow @nogc
	{
		assert(squeezing == false, "Cairn: finish after squeeze");
		pad(Domain.hash);
		ubyte[digestSize] r;
		static foreach (i; 0 .. digestSize / 8)
			r[i * 8 .. i * 8 + 8] = nativeToLittleEndian(state[i]);
		state = startState;
		pos = startPos;
		return r;
	}

	/// Fills `output` with XOF bytes. Repeated calls continue the stream.
	/// Call `start` to absorb again.
	void squeeze(scope ubyte[] output) @safe pure nothrow @nogc
	{
		if (squeezing == false)
		{
			pad(Domain.xof);
			squeezing = true;
		}
		while (output.length)
		{
			if (pos == rate)
			{
				cairnPermute(state);
				pos = 0;
			}
			if ((pos & 7) == 0 && output.length >= 8)
			{
				size_t n = min((rate - pos) / 8, output.length / 8);
				foreach (i; 0 .. n)
					output[i * 8 .. i * 8 + 8] = nativeToLittleEndian(state[pos / 8 + i]);
				pos += n * 8;
				output = output[n * 8 .. $];
			}
			else
			{
				output[0] = cast(ubyte)(state[pos >> 3] >> ((pos & 7) * 8));
				++pos;
				output = output[1 .. $];
			}
		}
	}

	/// XORs `data` into the rate, permuting on each full block.
	private void absorb(scope const(ubyte)[] data) @safe pure nothrow @nogc
	{
		while (data.length)
		{
			if ((pos & 7) == 0 && data.length >= 8)
			{
				size_t n = min((rate - pos) / 8, data.length / 8);
				foreach (i; 0 .. n)
					state[pos / 8 + i] ^= littleEndianToNative!ulong(data[i * 8 .. $][0 .. 8]);
				pos += n * 8;
				data = data[n * 8 .. $];
			}
			else
			{
				state[pos >> 3] ^= ulong(data[0]) << ((pos & 7) * 8);
				++pos;
				data = data[1 .. $];
			}
			if (pos == rate)
			{
				cairnPermute(state);
				pos = 0;
			}
		}
	}

	/// Absorbs `n` as unsigned LEB128.
	private void absorbLength(size_t n) @safe pure nothrow @nogc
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
	private void pad(ubyte domain) @safe pure nothrow @nogc
	{
		state[pos >> 3] ^= ulong(domain) << ((pos & 7) * 8);
		state[rate / 8 - 1] ^= 0x80UL << 56;
		cairnPermute(state);
		pos = 0;
	}

	/// Zero state with the parameter word in the last capacity lane.
	/// Layout, low byte first: "Cairn", spec version, security in bytes, flags.
	private static ulong[stateLanes] initialState(ubyte flags) @safe pure nothrow @nogc
	{
		ulong[stateLanes] s;
		ubyte[8] w = ['C', 'a', 'i', 'r', 'n', specVersion, securityBits / 8, flags];
		s[stateLanes - 1] = littleEndianToNative!ulong(w);
		return s;
	}
}

/// Cairn at 128-bit security, 32-byte digest.
alias Cairn128 = Cairn!128;
/// Cairn at 256-bit security, 64-byte digest.
alias Cairn256 = Cairn!256;

/// OOP wrapper for Cairn128.
alias Cairn128Digest = WrapperDigest!Cairn128;
/// OOP wrapper for Cairn256.
alias Cairn256Digest = WrapperDigest!Cairn256;

/// Cairn128 digest of `data`.
ubyte[Cairn128.digestSize] cairn128Of(T...)(T data)
{
	return digest!(Cairn128, T)(data);
}

/// Cairn256 digest of `data`.
ubyte[Cairn256.digestSize] cairn256Of(T...)(T data)
{
	return digest!(Cairn256, T)(data);
}

version (unittest)
{
	import std.digest : isDigest, hasBlockSize, digestLength;
	import std.string : representation;

	/// Deterministic test bytes of length `n`.
	private ubyte[] pattern(size_t n) @safe pure nothrow
	{
		ubyte[] r = new ubyte[n];
		foreach (i, ref b; r)
			b = cast(ubyte)(i * 31 + (i >> 8));
		return r;
	}

	/// Lowercase hex of `d`.
	private string hex(const(ubyte)[] d) @safe pure
	{
		import std.format : format;
		return format("%(%02x%)", d);
	}
}

// Phobos API conformance
@safe unittest
{
	static assert(isDigest!Cairn128 && isDigest!Cairn256);
	static assert(hasBlockSize!Cairn128 && hasBlockSize!Cairn256);
	static assert(digestLength!Cairn128 == 32);
	static assert(digestLength!Cairn256 == 64);
	static assert(Cairn128.rate == 160 && Cairn256.rate == 128);
}

// Regression vectors, spec version 1
@safe unittest
{
	assert(hex(cairn128Of("")) ==
		"bec3aa959bcf926f8640eb6a29fcdcb6152bb80f7ea32841e2479b2ec8fe565f");
	assert(hex(cairn128Of("abc")) ==
		"d7bc3c42090e39bc5819501defbcb2c1e585eb077b9c4b07d19b85a1830fd905");
	assert(hex(cairn256Of("")) ==
		"504e17f697dd472577c0a10bd5ebbe371844262846e24fc38ed3bade930e8647"~
		"1365bcd51dba0661aa27f129100a7e258124d131ef4cd66c4d2774e99faabc9b");
	assert(hex(cairn256Of("abc")) ==
		"fd2e113bf2181c2a72b00a9e36440d2e5e0750f29e95243385879e8bd50e4146"~
		"252df4fb96b791a2102295af47e2307dd55c6409db85ddab6de30ecb04d6244a");

	Cairn128 k;
	k.start("key".representation, "ctx".representation);
	k.put("abc".representation);
	assert(hex(k.finish()) ==
		"86dca001d4879739d0976db58bbdf4530fe01bd68382aea9665de63a87412f1a");

	ubyte[40] x;
	Cairn128 g;
	g.put("abc".representation);
	g.squeeze(x);
	assert(hex(x) ==
		"cbf4f88e5c6019c85de2277e084aa27e71278c5b45058a34f9b918af6a77482d16aa47f8ae9a1e19");
}

// Chunked input matches single-call input across block boundaries
@safe unittest
{
	static foreach (H; [ "Cairn128", "Cairn256" ])
	{{
		mixin("alias D = " ~ H ~ ";");
		foreach (size_t n; [0, 1, 7, 8, 9, D.rate - 1, D.rate, D.rate + 1, 3 * D.rate + 5])
		{
			ubyte[] m = pattern(n);
			D one;
			one.put(m);
			ubyte[D.digestSize] ref_ = one.finish();
			foreach (size_t step; [1, 3, 8, 13, D.rate])
			{
				D h;
				for (size_t i; i < n; i += step)
					h.put(m[i .. min(i + step, n)]);
				assert(h.finish() == ref_);
			}
		}
	}}
}

// XOF stream is chunk-independent and separated from finish
@safe unittest
{
	ubyte[] m = pattern(200);
	ubyte[1000] whole;
	Cairn256 a;
	a.put(m);
	a.squeeze(whole);

	ubyte[1000] parts;
	Cairn256 b;
	b.put(m);
	for (size_t i; i < parts.length; i += 37)
		b.squeeze(parts[i .. min(i + 37, $)]);
	assert(whole == parts);

	Cairn256 c;
	c.put(m);
	assert(c.finish() != whole[0 .. 64]);
}

// Modes, variants and key framing stay separated
@safe unittest
{
	immutable(ubyte)[] msg = "message".representation;

	Cairn128 plain;
	plain.put(msg);
	ubyte[32] p = plain.finish();

	Cairn128 keyed;
	keyed.start("k".representation);
	keyed.put(msg);
	ubyte[32] k = keyed.finish();

	Cairn128 ctx;
	ctx.start(null, "k".representation);
	ctx.put(msg);
	ubyte[32] c = ctx.finish();

	assert(p != k && p != c && k != c);
	assert(cairn128Of(msg) == p);
	assert(cairn256Of(msg)[0 .. 32] != p);

	// empty key equals unkeyed
	Cairn128 e;
	e.start(null, null);
	e.put(msg);
	assert(e.finish() == p);

	// finish restores the keyed state
	keyed.put(msg);
	assert(keyed.finish() == k);

	// key length prefix stops bytes moving between key and message
	Cairn128 s1;
	s1.start("ab".representation);
	s1.put("c".representation);
	Cairn128 s2;
	s2.start("a".representation);
	s2.put("bc".representation);
	assert(s1.finish() != s2.finish());
}

// OOP wrapper agrees with the struct
unittest
{
	import std.digest : Digest;
	Digest d = new Cairn128Digest();
	d.put(cast(const(ubyte)[]) "abc");
	assert(d.finish() == cairn128Of("abc"));
}
