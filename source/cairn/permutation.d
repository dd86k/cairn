/// Cairn permutation over a 1536-bit state.
///
/// State is 3 planes of 8 lanes of 64 bits, lane index `plane * 8 + x`. Each
/// plane fits one 512-bit vector register and chi maps to one ternary op per
/// plane. Offsets were picked by measured diffusion: every output bit depends
/// on every input bit after 5 rounds, so 16 rounds gives a 3.2x margin.
/// NOTE: Not analyzed by anyone. Changing an offset changes every output.
module cairn.permutation;

import core.bitop : rol;

/// Number of 64-bit lanes in the state.
enum size_t stateLanes = 24;
/// Number of rounds per permutation call.
enum uint rounds = 16;

/// Round constants, the first splitmix64 outputs from seed 0.
immutable ulong[rounds] roundConstants = splitmix64Constants();

/// Applies the full Cairn permutation to state `a` in place.
void cairnPermute(ref ulong[stateLanes] a) @safe pure nothrow @nogc
{
	foreach (uint r; 0 .. rounds)
	{
		// theta: mix in rotated column parities from lanes x-1 and x-3
		ulong[8] p = void;
		ulong[8] e = void;
		static foreach (x; 0 .. 8)
			p[x] = a[x] ^ a[8 + x] ^ a[16 + x];
		static foreach (x; 0 .. 8)
			e[x] = rol!7(p[(x + 7) & 7]) ^ rol!29(p[(x + 5) & 7]);
		static foreach (i; 0 .. stateLanes)
			a[i] ^= e[i & 7];

		// rho-west: plane 1 moves one lane, plane 2 rotates
		ulong t = a[15];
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
			ulong a0 = a[x];
			ulong a1 = a[8 + x];
			ulong a2 = a[16 + x];
			a[x]      = a0 ^ (a2 & ~a1);
			a[8 + x]  = a1 ^ (a0 & ~a2);
			a[16 + x] = a2 ^ (a1 & ~a0);
		}}

		// rho-east: plane 1 rotates, plane 2 moves three lanes and rotates
		static foreach (x; 0 .. 8)
			a[8 + x] = rol!1(a[8 + x]);
		ulong[8] q = a[16 .. 24];
		static foreach (x; 0 .. 8)
			a[16 + x] = rol!17(q[(x + 5) & 7]);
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

	// distinct inputs stay distinct and zero does not map to zero
	ulong[stateLanes] z;
	ulong[stateLanes] o;
	o[23] = 1;
	cairnPermute(z);
	cairnPermute(o);
	assert(z != o);
	assert(z != ulong[stateLanes].init);
}
