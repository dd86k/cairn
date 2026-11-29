/// Cairn permutation over a 1536-bit state.
///
/// State is 3 planes of 8 lanes of 64 bits, lane index `plane * 8 + x`. Each
/// plane fits one 512-bit vector register and chi maps to one ternary op per
/// plane. Offsets were picked by measured diffusion: every output bit depends
/// on every input bit after 5 rounds, so 16 rounds gives a 3.2x margin.
/// The round is written once over a lane type, either `ulong` or `Lanes!W`
/// which holds W independent states in SIMD vectors on LDC and GDC.
/// NOTE: Not analyzed by anyone. Changing an offset changes every output.
module cairn.permutation;

/// Number of 64-bit lanes in the state.
enum size_t stateLanes = 24;
/// Number of rounds per permutation call.
enum uint rounds = 16;

/// Round constants, the first splitmix64 outputs from seed 0.
immutable ulong[rounds] roundConstants = splitmix64Constants();

/// States per SIMD vector inside `Lanes`, 1 for plain `ulong` math.
/// NOTE: DMD lacks vector shifts. LDC splits 256-bit vectors without AVX2, so it gets 128-bit ones there.
version (LDC)
	enum size_t vectorWidth = __traits(targetHasFeature, "avx2") ? 4 : 2;
else version (GNU)
	enum size_t vectorWidth = is(__vector(ulong[4])) ? 4 : is(__vector(ulong[2])) ? 2 : 1;
else
	enum size_t vectorWidth = 1;

/// One lane from each of W independent states, indexed by state.
/// NOTE: Ops are forced inline, GDC otherwise emits them as weak calls and runs 8 times slower.
struct Lanes(size_t W)
{
	/// States per element of `x`.
	enum size_t width = W % vectorWidth == 0 ? vectorWidth : 1;
	static if (width > 1)
		alias Element = __vector(ulong[width]);
	else
		alias Element = ulong;

	Element[W / width] x;

	/// Lane of state `j`.
	ulong opIndex(size_t j) const @safe pure nothrow @nogc
	{
		pragma(inline, true);
		static if (width > 1)
			return x[j / width][j % width];
		else
			return x[j];
	}

	/// Sets the lane of state `j` to `c`.
	void opIndexAssign(ulong c, size_t j) @safe pure nothrow @nogc
	{
		pragma(inline, true);
		static if (width > 1)
			x[j / width].array[j % width] = c;
		else
			x[j] = c;
	}

	/// Lane-wise XOR or AND.
	Lanes opBinary(string op)(const Lanes b) const @safe pure nothrow @nogc
		if (op == "^" || op == "&")
	{
		pragma(inline, true);
		Lanes r = void;
		static foreach (k; 0 .. W / width)
			mixin("r.x[k] = x[k] " ~ op ~ " b.x[k];");
		return r;
	}

	/// Lane-wise NOT.
	Lanes opUnary(string op : "~")() const @safe pure nothrow @nogc
	{
		pragma(inline, true);
		Lanes r = void;
		static foreach (k; 0 .. W / width)
			r.x[k] = ~x[k];
		return r;
	}

	/// XORs `b` into this lane, the same constant into every state, or `t[j]` into state j.
	void opOpAssign(string op : "^")(const Lanes b) @safe pure nothrow @nogc
	{
		pragma(inline, true);
		static foreach (k; 0 .. W / width)
			x[k] ^= b.x[k];
	}
	/// ditto
	void opOpAssign(string op : "^")(ulong c) @safe pure nothrow @nogc
	{
		pragma(inline, true);
		static foreach (k; 0 .. W / width)
			x[k] ^= c;
	}
	/// ditto
	void opOpAssign(string op : "^")(const ulong[W] t) @safe pure nothrow @nogc
	{
		pragma(inline, true);
		static foreach (k; 0 .. W / width)
		{{
			ulong[width] s = t[k * width .. (k + 1) * width];
			static if (width > 1)
				x[k] ^= cast(Element) s;
			else
				x[k] ^= s[0];
		}}
	}
}

/// Left rotation of every lane by `n`.
private ulong rol(uint n)(ulong x) @safe pure nothrow @nogc
{
	pragma(inline, true);
	static assert(n > 0 && n < 64);
	return (x << n) | (x >> (64 - n));
}
/// ditto
private Lanes!W rol(uint n, size_t W)(const Lanes!W x) @safe pure nothrow @nogc
{
	pragma(inline, true);
	Lanes!W r = void;
	static foreach (k; 0 .. W / Lanes!W.width)
		r.x[k] = (x.x[k] << n) | (x.x[k] >> (64 - n));
	return r;
}

/// Applies the Cairn permutation to state `a` in place.
void cairnPermute(ref ulong[stateLanes] a) @safe pure nothrow @nogc
{
	permuteLanes(a, 0, rounds);
}

/// Applies the Cairn permutation to W interleaved states in place.
void cairnPermute(size_t W)(ref Lanes!W[stateLanes] a) @safe pure nothrow @nogc
{
	permuteLanes(a, 0, rounds);
}

/// Applies rounds `first` up to `last` to `a`. For reduced-round analysis.
void cairnRounds(ref ulong[stateLanes] a, uint first, uint last) @safe pure nothrow @nogc
{
	assert(first <= last && last <= rounds);
	permuteLanes(a, first, last);
}

/// Rounds `first` up to `last` over lane type `L`.
private void permuteLanes(L)(ref L[stateLanes] a, uint first, uint last) @safe pure nothrow @nogc
{
	foreach (uint r; first .. last)
	{
		// theta: mix in rotated column parities from lanes x-1 and x-3
		L[8] p = void;
		L[8] e = void;
		static foreach (x; 0 .. 8)
			p[x] = a[x] ^ a[8 + x] ^ a[16 + x];
		static foreach (x; 0 .. 8)
			e[x] = rol!7(p[(x + 7) & 7]) ^ rol!29(p[(x + 5) & 7]);
		static foreach (i; 0 .. stateLanes)
			a[i] ^= e[i & 7];

		// rho-west: plane 1 moves one lane, plane 2 rotates
		L t = a[15];
		static foreach_reverse (x; 1 .. 8)
			a[8 + x] = a[7 + x];
		a[8] = t;
		static foreach (x; 0 .. 8)
			a[16 + x] = rol!23(a[16 + x]);

		// iota
		a[0] ^= roundConstants[r];

		// chi: 3-bit invertible S-box on each column
		static foreach (x; 0 .. 8)
		{{
			L a0 = a[x];
			L a1 = a[8 + x];
			L a2 = a[16 + x];
			a[x]      = a0 ^ (a2 & ~a1);
			a[8 + x]  = a1 ^ (a0 & ~a2);
			a[16 + x] = a2 ^ (a1 & ~a0);
		}}

		// rho-east: plane 1 rotates, plane 2 moves three lanes and rotates
		static foreach (x; 0 .. 8)
			a[8 + x] = rol!1(a[8 + x]);
		L[8] q = a[16 .. 24];
		static foreach (x; 0 .. 8)
			a[16 + x] = rol!17(q[(x + 5) & 7]);
	}
}

/// Inverts `cairnPermute` on state `a` in place. For analysis and tests.
void cairnPermuteInverse(ref ulong[stateLanes] a) @safe pure nothrow @nogc
{
	cairnRoundsInverse(a, 0, rounds);
}

/// Undoes rounds `first` up to `last` on `a`, last round first.
void cairnRoundsInverse(ref ulong[stateLanes] a, uint first, uint last) @safe pure nothrow @nogc
{
	assert(first <= last && last <= rounds);
	foreach_reverse (uint r; first .. last)
	{
		// rho-east
		ulong[8] q = a[16 .. 24];
		static foreach (x; 0 .. 8)
			a[16 + x] = rol!(64 - 17)(q[(x + 3) & 7]);
		static foreach (x; 0 .. 8)
			a[8 + x] = rol!(64 - 1)(a[8 + x]);

		// chi on 3 bits is an involution
		static foreach (x; 0 .. 8)
		{{
			ulong a0 = a[x];
			ulong a1 = a[8 + x];
			ulong a2 = a[16 + x];
			a[x]      = a0 ^ (a2 & ~a1);
			a[8 + x]  = a1 ^ (a0 & ~a2);
			a[16 + x] = a2 ^ (a1 & ~a0);
		}}

		a[0] ^= roundConstants[r];

		// rho-west
		static foreach (x; 0 .. 8)
			a[16 + x] = rol!(64 - 23)(a[16 + x]);
		ulong t = a[8];
		static foreach (x; 0 .. 7)
			a[8 + x] = a[9 + x];
		a[15] = t;

		// theta: parity maps as P' = (1 + e)P with e^64 = 0, so recover P
		// through the product of (1 + e^(2^k)) for k in 0 .. 6
		ulong[8] p;
		static foreach (x; 0 .. 8)
			p[x] = a[x] ^ a[8 + x] ^ a[16 + x];
		static foreach (k; 0 .. 6)
		{{
			enum uint s = 1u << k;
			ulong[8] n = void;
			static foreach (x; 0 .. 8)
				n[x] = p[x]
					^ rol!((7 * s) & 63)(p[(x + 8 - (s & 7)) & 7])
					^ rol!((29 * s) & 63)(p[(x + 8 - ((3 * s) & 7)) & 7]);
			p = n;
		}}
		static foreach (x; 0 .. 8)
		{{
			ulong e = rol!7(p[(x + 7) & 7]) ^ rol!29(p[(x + 5) & 7]);
			a[x] ^= e;
			a[8 + x] ^= e;
			a[16 + x] ^= e;
		}}
	}
}

/// First `rounds` outputs of splitmix64 seeded with 0.
private ulong[rounds] splitmix64Constants() @safe pure nothrow @nogc
{
	ulong[rounds] r;
	ulong s;
	foreach (ref c; r)
	{
		s += 0x9E3779B97F4A7C15;
		ulong z = s;
		z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9;
		z = (z ^ (z >> 27)) * 0x94D049BB133111EB;
		c = z ^ (z >> 31);
	}
	return r;
}

@safe unittest
{
	// splitmix64 reference output for seed 0
	assert(roundConstants[0] == 0xE220A8397B1DCDAF);

	ulong[stateLanes] z;
	cairnPermute(z);
	assert(z[0] == 0xA57796EE6A53ABFD);
	assert(z[23] == 0xE5C0BA5767B3AF01);
}

// inverse undoes the permutation
@safe unittest
{
	ulong[stateLanes] a;
	foreach (i, ref w; a)
		w = 0x0123456789ABCDEF * (i + 1);
	ulong[stateLanes] b = a;
	cairnPermute(b);
	assert(b != a);
	cairnPermuteInverse(b);
	assert(b == a);
}

// wide states match the scalar permutation
@safe unittest
{
	static foreach (W; [1, 2, 4, 8])
	{{
		Lanes!W[stateLanes] w;
		ulong[stateLanes][W] s;
		foreach (j; 0 .. W)
			foreach (i; 0 .. stateLanes)
				w[i][j] = s[j][i] = (i + 1) * 0x9E3779B97F4A7C15 ^ j;
		cairnPermute(w);
		foreach (j; 0 .. W)
		{
			cairnPermute(s[j]);
			foreach (i; 0 .. stateLanes)
				assert(w[i][j] == s[j][i]);
		}
	}}
}
