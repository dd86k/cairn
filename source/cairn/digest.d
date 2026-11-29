/// Cairn hash, XOF and keyed modes behind the Phobos digest API.
///
/// Sponge over `cairnPermute` with capacity twice the security level. A
/// parameter word in the last capacity lane separates variants and modes.
/// Key and context are absorbed ahead of the message with LEB128 length
/// prefixes, so the output commits to all three. Messages over `chunkSize`
/// switch to the tree described in `cairn.sponge`.
module cairn.digest;

import cairn.sponge;
import std.algorithm.comparison : min;
import std.digest : digest, secureEqual, WrapperDigest;
import std.parallelism : TaskPool, taskPool;
import std.range : iota;

/// Cairn hash at 128 or 256 bits of security.
struct Cairn(uint securityBits) if (securityBits == 128 || securityBits == 256)
{
	private alias S = Sponge!securityBits;

	/// Rate in bytes.
	enum size_t rate = S.rate;
	/// Rate in bits, as `std.digest.hasBlockSize` expects.
	enum size_t blockSize = rate * 8;
	/// Digest length in bytes, twice the security level for collision resistance.
	enum size_t digestSize = securityBits / 4;

	/// Root sponge, holding the prefix, the first chunk and leaf chaining values.
	private S root = S.make(0);
	/// Root right after `start`, restored by `finish`.
	private S rootStart = S.make(0);
	/// Leaf in progress, valid while `leafLen` is not zero.
	private S leaf;
	private size_t leafLen;
	/// Message bytes absorbed so far.
	private ulong msgLen;
	private bool squeezing;
	/// Key absorbed by the last `start`.
	private bool keyed;

	/// Resets to plain unkeyed hashing.
	void start() @safe pure nothrow @nogc
	{
		this = typeof(this).init;
	}

	/// Zeroes all state, key material included, and resets to unkeyed hashing.
	/// NOTE: copies of this struct made by the caller or compiler are not wiped.
	void wipe() @safe pure nothrow @nogc
	{
		wipeState();
		this = typeof(this).init;
	}

	/// Zeroes all state on destruction.
	~this() @safe pure nothrow @nogc
	{
		wipeState();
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
		this = typeof(this).init;
		keyed = key.length != 0;
		root = S.make(flags);
		if (key.length)
		{
			root.absorbLength(key.length);
			root.absorb(key);
		}
		if (context.length)
		{
			root.absorbLength(context.length);
			root.absorb(context);
		}
		rootStart = root;
	}

	/// Absorbs message bytes. Not allowed after `squeeze`.
	void put(scope const(ubyte)[] data...) @safe pure nothrow @nogc
	{
		assert(squeezing == false, "Cairn: put after squeeze");
		absorbMessage!false(data, null);
	}

	/// Absorbs message bytes like `put`, hashing full leaves on `pool`
	/// threads, or the default pool when null. Same output as `put`.
	void putParallel(scope const(ubyte)[] data, TaskPool pool = null)
	{
		assert(squeezing == false, "Cairn: put after squeeze");
		absorbMessage!true(data, pool is null ? taskPool : pool);
	}

	/// Returns the digest and restores the state set by the last `start`.
	ubyte[digestSize] finish() @safe pure nothrow @nogc
	{
		assert(squeezing == false, "Cairn: finish after squeeze");
		finalize(false);
		ubyte[digestSize] r;
		root.squeeze(r);
		root = rootStart;
		leafLen = 0;
		msgLen = 0;
		return r;
	}

	/// Finishes and compares the digest with `tag` in constant time, true on match.
	/// Restores the state like `finish`.
	bool verify(scope const(ubyte)[] tag) @safe pure nothrow @nogc
	{
		ubyte[digestSize] d = finish();
		bool ok = secureEqual(d[], tag);
		secureZero(d);
		return ok;
	}

	/// Fills `output` with XOF bytes. Repeated calls continue the stream.
	/// Call `start` to absorb again.
	void squeeze(scope ubyte[] output) @safe pure nothrow @nogc
	{
		if (squeezing == false)
		{
			finalize(true);
			squeezing = true;
		}
		root.squeeze(output);
	}

	/// Routes message bytes to the root, the current leaf, or bulk leaf hashing.
	private void absorbMessage(bool parallel)(scope const(ubyte)[] data, TaskPool pool)
	{
		while (data.length)
		{
			size_t take;
			if (msgLen < chunkSize)
			{
				take = cast(size_t) min(chunkSize - msgLen, data.length);
				root.absorb(data[0 .. take]);
			}
			else if (leafLen == 0 && data.length >= chunkSize)
			{
				take = data.length / chunkSize * chunkSize;
				static if (parallel)
					absorbLeavesParallel(data[0 .. take], pool);
				else
					absorbLeaves(data[0 .. take]);
			}
			else
			{
				if (leafLen == 0)
					leaf = S.make(Flag.leaf);
				take = min(chunkSize - leafLen, data.length);
				leaf.absorb(data[0 .. take]);
				leafLen += take;
				if (leafLen == chunkSize)
				{
					leaf.seal();
					ubyte[S.cvSize] cv;
					leaf.squeeze(cv);
					root.absorb(cv);
					secureZero(cv);
					secureZero(leaf);
					leafLen = 0;
				}
			}
			msgLen += take;
			data = data[take .. $];
		}
	}

	/// Hashes whole chunks in `data` and absorbs their chaining values.
	private void absorbLeaves(scope const(ubyte)[] data) @safe pure nothrow @nogc
	{
		ubyte[leafWidth * S.cvSize] cvs;
		while (data.length)
		{
			size_t n = min(data.length / chunkSize, leafWidth);
			hashFullLeaves!securityBits(data[0 .. n * chunkSize], cvs[0 .. n * S.cvSize]);
			root.absorb(cvs[0 .. n * S.cvSize]);
			data = data[n * chunkSize .. $];
		}
		secureZero(cvs);
	}

	/// Like `absorbLeaves`, spreading groups of leaves over `pool`.
	private void absorbLeavesParallel(scope const(ubyte)[] data, TaskPool pool)
	{
		enum size_t group = 64;          // leaves per task
		enum size_t batch = group * 256; // leaves per chaining value buffer
		ubyte[] cvs = new ubyte[min(data.length / chunkSize, batch) * S.cvSize];
		while (data.length)
		{
			size_t n = min(data.length / chunkSize, batch);
			const(ubyte)[] d = data[0 .. n * chunkSize];
			ubyte[] c = cvs[0 .. n * S.cvSize];
			foreach (size_t g; pool.parallel(iota((n + group - 1) / group), 1))
			{
				size_t a = g * group;
				size_t b = min(n, a + group);
				hashFullLeaves!securityBits(d[a * chunkSize .. b * chunkSize], c[a * S.cvSize .. b * S.cvSize]);
			}
			root.absorb(c);
			data = data[n * chunkSize .. $];
		}
		secureZero(cvs);
	}

	/// Closes any partial leaf and pads the root for a digest or XOF.
	private void finalize(bool xof) @safe pure nothrow @nogc
	{
		if (msgLen <= chunkSize)
		{
			root.pad(xof ? Domain.xof : Domain.hash);
			return;
		}
		if (leafLen)
		{
			leaf.pad(Domain.leaf);
			ubyte[S.cvSize] cv;
			leaf.squeeze(cv);
			root.absorb(cv);
			secureZero(cv);
			secureZero(leaf);
			leafLen = 0;
		}
		root.pad(xof ? Domain.treeXof : Domain.treeHash);
	}

	/// Zeroes every sponge state that can hold key or message data.
	private void wipeState() @safe pure nothrow @nogc
	{
		if (keyed || msgLen || squeezing)
			secureZero(root);
		if (keyed)
			secureZero(rootStart);
		if (leafLen)
			secureZero(leaf);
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

/// Digest of `data` under `key` and `context`, empty values treated as absent.
ubyte[Cairn!securityBits.digestSize] cairnKeyed(uint securityBits)(scope const(ubyte)[] key,
	scope const(ubyte)[] context, scope const(ubyte)[] data) @safe pure nothrow @nogc
{
	Cairn!securityBits h;
	h.start(key, context);
	h.put(data);
	return h.finish();
}

/// Cairn128 digest of `data` under `key` and `context`.
alias cairn128Keyed = cairnKeyed!128;
/// Cairn256 digest of `data` under `key` and `context`.
alias cairn256Keyed = cairnKeyed!256;

/// XOF of `data`, optionally under `key` and `context`, into a buffer or a new array.
template cairnXof(uint securityBits)
{
	/// Fills `output` with XOF bytes of `data`.
	void cairnXof(scope ubyte[] output, scope const(ubyte)[] data, scope const(ubyte)[] key = null,
		scope const(ubyte)[] context = null) @safe pure nothrow @nogc
	{
		Cairn!securityBits h;
		h.start(key, context);
		h.put(data);
		h.squeeze(output);
	}

	/// New array of `length` XOF bytes of `data`.
	ubyte[] cairnXof(size_t length, scope const(ubyte)[] data, scope const(ubyte)[] key = null,
		scope const(ubyte)[] context = null) @safe pure nothrow
	{
		ubyte[] r = new ubyte[length];
		cairnXof!securityBits(r, data, key, context);
		return r;
	}
}

/// Cairn128 XOF of `data`.
alias cairn128Xof = cairnXof!128;
/// Cairn256 XOF of `data`.
alias cairn256Xof = cairnXof!256;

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

	Cairn256 k2;
	k2.start("key".representation, "ctx".representation);
	k2.put("abc".representation);
	assert(hex(k2.finish()) ==
		"6dae8238b5b9a86d4218fd3399c693ab533ad29833302442e6a6de882e593ae6"~
		"b2e16ebef35ae7fe660ab1d9e51ac044d63008492c8425c0a526309bf8fe6c3f");

	Cairn128 ko;
	ko.start("key".representation);
	ko.put("abc".representation);
	assert(hex(ko.finish()) ==
		"3c009297c7fec7c63ab4ddf78e6464d70c3cd8fceb7cd63112134934eada0408");

	Cairn256 co;
	co.start(null, "ctx".representation);
	co.put("abc".representation);
	assert(hex(co.finish()) ==
		"8071eca44f0dd799e73673ee1e26fd058f2164a6809a0e11be086a6f0e9b1d94"~
		"9a5cf729c8bcebbae700d6c5def6726b9fc07461e663867715b9160d80647847");

	ubyte[320] x;
	Cairn128 g;
	g.put("abc".representation);
	g.squeeze(x);
	assert(hex(x[0 .. 40]) ==
		"cbf4f88e5c6019c85de2277e084aa27e71278c5b45058a34f9b918af6a77482d16aa47f8ae9a1e19");
	assert(hex(x[288 .. 320]) ==
		"2c912aff9d483cb8fc24234b26bc5c0650bcbc03294d7a297ee4faa09fe28d08");
	Cairn256 g2;
	g2.put("abc".representation);
	g2.squeeze(x);
	assert(hex(x[0 .. 40]) ==
		"c31f41bddf65dbc145ac5aa89c5363b014eea588a165813dc844438145691959d0e9b26e3fd1f68c");
	assert(hex(x[288 .. 320]) ==
		"008be4509e5c54fdbf6c3f27d16b86b76811716e1cf14cec56115b3d8d5344dc");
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

// One-shot helpers agree with the struct
@safe unittest
{
	immutable(ubyte)[] key = "key".representation;
	immutable(ubyte)[] ctx = "ctx".representation;
	ubyte[] m = pattern(chunkSize + 7);

	Cairn256 h;
	h.start(key, ctx);
	h.put(m);
	assert(cairn256Keyed(key, ctx, m) == h.finish());
	assert(cairn128Keyed(null, null, m) == cairn128Of(m));

	ubyte[300] want;
	h.put(m);
	h.squeeze(want);
	ubyte[300] got;
	cairn256Xof(got, m, key, ctx);
	assert(got == want);
	assert(cairn256Xof(want.length, m, key, ctx) == want);

	Cairn128 x;
	x.put(m);
	x.squeeze(want[0 .. 40]);
	assert(cairn128Xof(40, m) == want[0 .. 40]);
	assert(cairn128Xof(0, m).length == 0);
}

version (unittest)
{
	/// Buffered tree reference built from the sponge core, for one-shot `msg`.
	private ubyte[] referenceTree(uint sec)(const(ubyte)[] key, const(ubyte)[] msg, bool xof, size_t outLen)
	{
		alias S = Sponge!sec;
		S root = S.make(key.length ? Flag.keyed : 0);
		if (key.length)
		{
			root.absorbLength(key.length);
			root.absorb(key);
		}
		if (msg.length <= chunkSize)
		{
			root.absorb(msg);
			root.pad(xof ? Domain.xof : Domain.hash);
		}
		else
		{
			root.absorb(msg[0 .. chunkSize]);
			for (size_t i = chunkSize; i < msg.length; i += chunkSize)
			{
				const(ubyte)[] c = msg[i .. min(i + chunkSize, $)];
				S l = S.make(Flag.leaf);
				l.absorb(c);
				if (c.length == chunkSize)
					l.seal();
				else
					l.pad(Domain.leaf);
				ubyte[S.cvSize] cv;
				l.squeeze(cv);
				root.absorb(cv);
			}
			root.pad(xof ? Domain.treeXof : Domain.treeHash);
		}
		ubyte[] r = new ubyte[outLen];
		root.squeeze(r);
		return r;
	}
}

// Tree mode: streaming, bulk and parallel paths match the reference
unittest
{
	static foreach (sec; [128, 256])
	{{
		alias D = Cairn!sec;
		ubyte[] big = pattern(19 * chunkSize + 300);
		foreach (size_t n; [chunkSize - 1, chunkSize, chunkSize + 1, 2 * chunkSize, 2 * chunkSize + 1,
			9 * chunkSize, 9 * chunkSize + 77, 19 * chunkSize + 300])
		{
			const(ubyte)[] m = big[0 .. n];
			ubyte[] want = referenceTree!sec(null, m, false, D.digestSize);

			D one;
			one.put(m);
			assert(one.finish() == want);

			foreach (size_t step; [1000, chunkSize - 3, chunkSize, 3 * chunkSize + 5])
			{
				D h;
				D p;
				for (size_t i; i < n; i += step)
				{
					h.put(m[i .. min(i + step, n)]);
					p.putParallel(m[i .. min(i + step, n)]);
				}
				assert(h.finish() == want);
				assert(p.finish() == want);
			}

			D x;
			x.putParallel(m);
			ubyte[300] xo;
			x.squeeze(xo);
			assert(xo == referenceTree!sec(null, m, true, 300));

			D k;
			k.start("key".representation);
			k.put(m);
			assert(k.finish() == referenceTree!sec("key".representation, m, false, D.digestSize));
		}
	}}
}

// Tree regression vectors, spec version 1, byte i is i % 251
@safe unittest
{
	ubyte[] m = new ubyte[5 * chunkSize + 1];
	foreach (i, ref b; m)
		b = cast(ubyte)(i % 251);
	assert(hex(cairn128Of(m[0 .. chunkSize + 1])) ==
		"f798258aa76f28321f8ef7db298b4b8c23bdbfb49f2eccf2fd587f19c9dee488");
	assert(hex(cairn256Of(m[0 .. chunkSize + 1])) ==
		"280852dd6aebd8eef5d613b1c8bf593ed8120a6d9865b860a1ffa445d385fc55"~
		"1718e2437b3d7e32682a87bfbce621bbbd0498dacb22ac9e7d5982fc11c598ce");
	assert(hex(cairn128Of(m)) ==
		"ad87a3d286ccc2fa4a43c659cdc9078e3edd6716cb1e0a9789a61ace27ee9207");
	assert(hex(cairn256Of(m)) ==
		"6953d9d72aa9bbe129e851273df57638e675318dd5b0a78b3475bc15d99cc129"~
		"652b5f42bcdf5af4c94b46fc4da622afa0cdccacacab77974c53054cb1b0ef28");
	assert(hex(cairn128Of(m[0 .. chunkSize])) ==
		"f78b4f89932daf0dd46cecf795e5e6d3d1e14d421106389b334a33264deb3d77");

	// 200-byte key and 130-byte context take two LEB128 bytes each
	Cairn256 k;
	k.start(m[0 .. 200], m[0 .. 130]);
	k.put(m[0 .. 20000]);
	assert(hex(k.finish()) ==
		"1ea05f6abfd7a43769af3b040b0f416218ec61e7810e1fe505ccbada75a8be63"~
		"6b3a03d90e601d50367f6b6fde7ebea843493ba641ee451bb224ca174e7fb21e");
}

// wipe clears key material and leaves a fresh unkeyed digest
@safe unittest
{
	Cairn128 h;
	h.start("secret".representation);
	h.put("abc".representation);
	h.wipe();
	assert(h.root.s == Cairn128.init.root.s && h.rootStart.s == Cairn128.init.rootStart.s);
	assert(h.leaf.s == ulong[24].init);
	h.put("abc".representation);
	assert(h.finish() == cairn128Of("abc"));

	ulong[4] z = [1, 2, 3, 4];
	secureZero(z);
	assert(z == ulong[4].init);

	ubyte[] sl = [1, 2, 3];
	ubyte* p = &sl[0];
	secureZero(sl);
	assert(&sl[0] == p && sl == [0, 0, 0]);
}

// verify compares keyed tags and restores the keyed state
@safe unittest
{
	Cairn256 h;
	h.start("key".representation);
	h.put("abc".representation);
	ubyte[64] t = h.finish();
	h.put("abc".representation);
	assert(h.verify(t));
	t[0] ^= 1;
	h.put("abc".representation);
	assert(h.verify(t) == false);
	h.put("abc".representation);
	assert(h.verify(t[0 .. 32]) == false);
}
