/// HMAC (RFC 2104) over Cairn, with the rate as block size.
///
/// Keyed mode (`Cairn.start(key)`) is the native MAC and needs one pass.
/// HMAC is for protocols that require it. Same output as Phobos
/// `std.digest.hmac.HMAC!Cairn128`, which does not wipe its key.
module cairn.hmac;

import cairn.digest;
import cairn.sponge : secureZero;
import std.digest : secureEqual;

/// HMAC with Cairn at 128 or 256 bits of security. Wipes its state on destruction.
struct CairnHMAC(uint securityBits) if (securityBits == 128 || securityBits == 256)
{
	private alias H = Cairn!securityBits;

	/// Rate in bits, the HMAC block size.
	enum size_t blockSize = H.blockSize;
	/// Tag length in bytes.
	enum size_t digestSize = H.digestSize;

	/// Inner hash, then outer hash in `finish`.
	private H h;
	/// Key zero padded to the rate, or its digest if longer than the rate.
	private ubyte[H.rate] key;

	/// No key means no inner pad, so the tag would be wrong. Use `CairnHMAC(null)` for an empty key.
	@disable this();

	/// Sets the key to `secret` and starts.
	this(scope const(ubyte)[] secret) @safe pure nothrow @nogc
	{
		if (secret.length > H.rate)
		{
			h.put(secret);
			ubyte[digestSize] d = h.finish();
			key[0 .. digestSize] = d;
			secureZero(d);
		}
		else
			key[0 .. secret.length] = secret;
		start();
	}

	/// Zeroes the key on destruction.
	~this() @safe pure nothrow @nogc
	{
		secureZero(key);
	}

	/// Restarts with the same key.
	void start() @safe pure nothrow @nogc
	{
		ubyte[H.rate] pad = key;
		pad[] ^= 0x36;
		h.start();
		h.put(pad);
		secureZero(pad);
	}

	/// Absorbs message bytes.
	void put(scope const(ubyte)[] data...) @safe pure nothrow @nogc
	{
		h.put(data);
	}

	/// Returns the tag and restarts with the same key.
	ubyte[digestSize] finish() @safe pure nothrow @nogc
	{
		ubyte[digestSize] inner = h.finish();
		ubyte[H.rate] pad = key;
		pad[] ^= 0x5c;
		h.start();
		h.put(pad);
		h.put(inner);
		ubyte[digestSize] r = h.finish();
		secureZero(pad);
		secureZero(inner);
		start();
		return r;
	}

	/// Finishes and compares the tag with `tag` in constant time, true on match.
	bool verify(scope const(ubyte)[] tag) @safe pure nothrow @nogc
	{
		ubyte[digestSize] t = finish();
		bool ok = secureEqual(t[], tag);
		secureZero(t);
		return ok;
	}

	/// Zeroes all state, key included. Gives HMAC with an empty key afterwards.
	void wipe() @safe pure nothrow @nogc
	{
		h.wipe();
		secureZero(key);
		start();
	}
}

/// HMAC with Cairn128, 32-byte tag.
alias Cairn128HMAC = CairnHMAC!128;
/// HMAC with Cairn256, 64-byte tag.
alias Cairn256HMAC = CairnHMAC!256;

version (unittest)
{
	import std.string : representation;

	/// `n` bytes where byte `i` is `i % 251`.
	private ubyte[] pattern(size_t n) @safe pure nothrow
	{
		ubyte[] r = new ubyte[n];
		foreach (i, ref b; r)
			b = cast(ubyte) (i % 251);
		return r;
	}
}

// matches Phobos HMAC, key shorter and longer than the rate, split input
@safe unittest
{
	import std.digest.hmac : HMAC;

	static foreach (sec; [128, 256])
	{{
		alias M = CairnHMAC!sec;
		ubyte[] msg = pattern(9000);
		foreach (size_t klen; [0, 3, Cairn!sec.rate, Cairn!sec.rate + 1, 200])
		{
			ubyte[] k = pattern(klen);
			HMAC!(Cairn!sec) want = HMAC!(Cairn!sec)(k);
			want.put(msg);
			M m = M(k);
			m.put(msg[0 .. 1]);
			m.put(msg[1 .. 8193]);
			m.put(msg[8193 .. $]);
			ubyte[M.digestSize] t = m.finish();
			assert(t == want.finish());
			m.put(msg);
			assert(m.finish() == t, "finish restarts with the same key");
		}
	}}
}

// spec vectors
@safe unittest
{
	import std.conv : hexString;

	Cairn128HMAC a = Cairn128HMAC("key".representation);
	a.put("abc".representation);
	assert(a.verify(cast(immutable(ubyte)[]) hexString!(
		"5fdbd2f795beb0e386c5a5145720c3d8a34b9f8383c53d70da94c66ec3f1d9b5")));
	Cairn256HMAC b = Cairn256HMAC("key".representation);
	b.put("abc".representation);
	assert(b.verify(cast(immutable(ubyte)[]) hexString!(
		"c9b824122ea3dca296f6d513975f7f27c28654796acea49e81093c548ffcab49"
		~ "a11b6f0ebf3f0e0f27a6f511041472ffcfdc5d361f545d368e17d15cf6d6e905")));

	ubyte[] k = pattern(200);
	Cairn128HMAC c = Cairn128HMAC(k);
	c.put("abc".representation);
	assert(c.verify(cast(immutable(ubyte)[]) hexString!(
		"bedc9b182251c2c8471fc4f9eea0b5d0f3b9704811303424fa42d01d9717aacd")));
	Cairn256HMAC d = Cairn256HMAC(k);
	d.put("abc".representation);
	assert(d.verify(cast(immutable(ubyte)[]) hexString!(
		"b01c19479a38d163b6a7c839b539ffa6597283e28832c0c8b510701260dca291"
		~ "a2472e534f45278f7dfa643eaf01e3986b700af5c166e9080a6ea9d53d3fe96e")));
}

// verify rejects wrong tags and lengths, wipe clears the key
@safe unittest
{
	Cairn128HMAC m = Cairn128HMAC("key".representation);
	m.put("abc".representation);
	ubyte[32] t = m.finish();
	m.put("abc".representation);
	assert(m.verify(t));
	t[31] ^= 1;
	m.put("abc".representation);
	assert(m.verify(t) == false);
	m.put("abc".representation);
	assert(m.verify(t[0 .. 31]) == false);

	static assert(__traits(compiles, { Cairn128HMAC x; }) == false);

	m.wipe();
	assert(m.key == ubyte[160].init);
	Cairn128HMAC e = Cairn128HMAC(null);
	e.put("abc".representation);
	m.put("abc".representation);
	assert(m.finish() == e.finish());
}
