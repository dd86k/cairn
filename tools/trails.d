#!/usr/bin/env dub
/+ dub.sdl:
	name "trails"
	dependency "cairn" path=".."
+/
/// Searches low-weight differential and linear trails of Cairn and Xoodoo.
///
/// Works on chi-input states. Every active column costs weight 2 in both
/// cases, and the chi-compatible values of a column form an affine space,
/// so the best choice through chi is a walk over that space in Gray order.
/// The same code runs Xoodoo's geometry, whose published minima (2 rounds 8,
/// 3 rounds 36) check the method. Weights below are in active columns, the
/// trail weight is twice that.
/// Run with `dub run -b release-nobounds --single tools/trails.d -- cairn|xoodoo dc|lc [k] [cap]`.
module trails;

import cairn.permutation : cairnRounds, roundConstants;
import core.atomic : atomicLoad, atomicOp, cas;
import core.bitop : bsf, popcnt;
import std.algorithm.comparison : max, min;
import std.conv : to;
import std.parallelism : parallel;
import std.random : Random, uniform;
import std.range : iota;
import std.stdio : writefln, writeln;

/// Linear layer description, shifts are (dx, dz) moving bit (x, z) to (x+dx, z+dz).
struct Geometry
{
	string name;
	uint lanes;    /// X
	uint width;    /// Z
	int[2][2] theta;
	int[2] west1, west2, east1, east2;
}

immutable Geometry cairnGeo = Geometry("Cairn", 8, 64, [[1, 7], [3, 29]], [1, 0], [0, 23], [0, 1], [3, 17]);
immutable Geometry xoodooGeo = Geometry("Xoodoo", 4, 32, [[1, 5], [1, 14]], [1, 0], [0, 11], [0, 1], [2, 8]);

/// Three planes of up to 8 lanes.
struct State
{
	ulong[8][3] p;

	/// XORs `b` in.
	void opOpAssign(string op : "^")(auto ref const State b)
	{
		foreach (y; 0 .. 3)
			foreach (x; 0 .. 8)
				p[y][x] ^= b.p[y][x];
	}
}

/// Chi-compatible values of a column value as offset plus span of two generators.
struct Affine
{
	ubyte offset, g1, g2;
}

/// Compatible-value spaces for 3-bit chi, the same for differences and masks.
immutable Affine[8] chiSpace = buildChiSpace();

/// Builds `chiSpace` from the difference table of 3-bit chi.
Affine[8] buildChiSpace()
{
	static ubyte chi(ubyte v)
	{
		ubyte r;
		foreach (y; 0 .. 3)
		{
			int a = v >> y & 1, b = v >> ((y + 1) % 3) & 1, c = v >> ((y + 2) % 3) & 1;
			r |= cast(ubyte)((a ^ ((b ^ 1) & c)) << y);
		}
		return r;
	}
	Affine[8] t;
	foreach (ubyte d; 1 .. 8)
	{
		ubyte[] outs;
		foreach (ubyte o; 0 .. 8)
			foreach (ubyte x; 0 .. 8)
				if ((chi(x) ^ chi(cast(ubyte)(x ^ d))) == o)
				{
					outs ~= o;
					break;
				}
		assert(outs.length == 4);
		t[d] = Affine(outs[0], cast(ubyte)(outs[1] ^ outs[0]), cast(ubyte)(outs[2] ^ outs[0]));
		assert((outs[0] ^ t[d].g1 ^ t[d].g2) == outs[3]);
	}
	return t;
}

/// Linear layer between two chi layers, forward and inverse, on one geometry.
struct Layer
{
	Geometry g;
	bool linear; /// masks (transpose inverse) instead of differences
	ulong mask;
	uint columns;

	this(Geometry geo, bool lc)
	{
		g = geo;
		linear = lc;
		mask = g.width == 64 ? ulong.max : (1UL << g.width) - 1;
		columns = g.lanes * g.width;
	}

	/// Rotation within the lane width.
	ulong rot(ulong v, int n) const
	{
		uint s = cast(uint)(((n % cast(int) g.width) + g.width) % g.width);
		return s == 0 ? v : ((v << s) | (v >> (g.width - s))) & mask;
	}

	/// Plane `a` moved by (dx, dz).
	ulong[8] shift(ref const ulong[8] a, int dx, int dz) const
	{
		ulong[8] r;
		foreach (x; 0 .. g.lanes)
			r[x] = rot(a[((x - dx) % cast(int) g.lanes + g.lanes) % g.lanes], dz);
		return r;
	}

	/// Column parity mixer with `terms`.
	void theta(ref State s, const int[2][2] terms) const
	{
		ulong[8] par;
		foreach (x; 0 .. g.lanes)
			par[x] = s.p[0][x] ^ s.p[1][x] ^ s.p[2][x];
		ulong[8] e = shift(par, terms[0][0], terms[0][1]);
		ulong[8] e2 = shift(par, terms[1][0], terms[1][1]);
		foreach (y; 0 .. 3)
			foreach (x; 0 .. g.lanes)
				s.p[y][x] ^= e[x] ^ e2[x];
	}

	/// Inverse of `theta` with `terms`, through the product of (1 + e^(2^k)).
	void thetaInverse(ref State s, const int[2][2] terms) const
	{
		ulong[8] par;
		foreach (x; 0 .. g.lanes)
			par[x] = s.p[0][x] ^ s.p[1][x] ^ s.p[2][x];
		for (uint m = 1; m < max(g.lanes, g.width); m <<= 1)
		{
			ulong[8] a = shift(par, terms[0][0] * cast(int) m, terms[0][1] * cast(int) m);
			ulong[8] b = shift(par, terms[1][0] * cast(int) m, terms[1][1] * cast(int) m);
			foreach (x; 0 .. g.lanes)
				par[x] ^= a[x] ^ b[x];
		}
		ulong[8] e = shift(par, terms[0][0], terms[0][1]);
		ulong[8] e2 = shift(par, terms[1][0], terms[1][1]);
		foreach (y; 0 .. 3)
			foreach (x; 0 .. g.lanes)
				s.p[y][x] ^= e[x] ^ e2[x];
	}

	/// `terms` negated, the transpose of the mixer.
	int[2][2] transposed() const
	{
		return [[-g.theta[0][0], -g.theta[0][1]], [-g.theta[1][0], -g.theta[1][1]]];
	}

	/// Moves planes 1 and 2 by `s1` and `s2`, or back when `back` is set.
	void rho(ref State s, int[2] s1, int[2] s2, bool back) const
	{
		int k = back ? -1 : 1;
		s.p[1] = shift(s.p[1], k * s1[0], k * s1[1]);
		s.p[2] = shift(s.p[2], k * s2[0], k * s2[1]);
	}

	/// Chi output of one round to chi input of the next.
	State forward(State s) const
	{
		rho(s, g.east1, g.east2, false);
		if (linear)
			thetaInverse(s, transposed());
		else
			theta(s, g.theta);
		rho(s, g.west1, g.west2, false);
		return s;
	}

	/// Inverse of `forward`.
	State backward(State s) const
	{
		rho(s, g.west1, g.west2, true);
		if (linear)
			theta(s, transposed());
		else
			thetaInverse(s, g.theta);
		rho(s, g.east1, g.east2, true);
		return s;
	}

	/// Number of active columns.
	uint active()(auto ref const State s) const
	{
		uint n;
		foreach (x; 0 .. g.lanes)
			n += popcnt(s.p[0][x] | s.p[1][x] | s.p[2][x]);
		return n;
	}

	/// State with value `v` in column `c`.
	State unit(uint c, uint v) const
	{
		State s;
		foreach (y; 0 .. 3)
			if (v >> y & 1)
				s.p[y][c / g.width] = 1UL << (c % g.width);
		return s;
	}

	/// Value of column `c`.
	uint column(ref const State s, uint c) const
	{
		uint x = c / g.width, z = c % g.width;
		return cast(uint)((s.p[0][x] >> z & 1) | (s.p[1][x] >> z & 1) << 1 | (s.p[2][x] >> z & 1) << 2);
	}
}

/// Images of every single-column state under both directions of a layer.
struct Units
{
	State[][8] fwd; /// fwd[v][c]
	State[][8] inv; /// inv[v][c]

	this(ref const Layer l)
	{
		foreach (v; 1 .. 8)
		{
			fwd[v] = new State[l.columns];
			inv[v] = new State[l.columns];
			foreach (c; 0 .. l.columns)
			{
				fwd[v][c] = l.forward(l.unit(c, v));
				inv[v][c] = l.backward(l.unit(c, v));
			}
		}
	}
}

/// Fewest active columns in `base ^ span(gens)`, walking the space in Gray order.
/// The best state goes to `arg` when given.
uint minOverSpace(ref const Layer l, State base, const State[] gens, State* arg = null)
{
	uint best = l.active(base);
	if (arg)
		*arg = base;
	ulong count = 1UL << gens.length;
	foreach (ulong i; 1 .. count)
	{
		base ^= gens[bsf(i)];
		uint a = l.active(base);
		if (a < best)
		{
			best = a;
			if (arg)
				*arg = base;
		}
	}
	return best;
}

/// Fewest active columns one chi layer away from `s`, through `images` of the
/// compatible values, or uint.max when `s` has more than `cap` active columns.
/// The resulting state goes to `arg` when given.
uint bestThroughChi(ref const Layer l, ref const State s, const State[][8] images, uint cap, State* arg = null)
{
	State base;
	State[] gens;
	foreach (c; 0 .. l.columns)
	{
		uint v = l.column(s, c);
		if (v == 0)
			continue;
		if (gens.length >= 2 * cap)
			return uint.max;
		Affine a = chiSpace[v];
		base ^= images[a.offset][c];
		gens ~= images[a.g1][c];
		gens ~= images[a.g2][c];
	}
	return minOverSpace(l, base, gens, arg);
}

/// Shared search result, updated with compare-and-swap.
shared uint bestFound = uint.max;
shared uint unresolved = uint.max;
shared ulong examined;

/// Lowers `target` to `v` if smaller.
void lower(ref shared uint target, uint v)
{
	uint cur = atomicLoad(target);
	while (v < cur && cas(&target, cur, v) == false)
		cur = atomicLoad(target);
}

/// Exact 2-round minimum over states with at most `k` active columns on either side.
uint twoRound(ref const Layer l, uint k)
{
	uint best = uint.max;
	enumerate(l, k, (ref const State s, uint n) {
		State f = l.forward(s);
		State b = l.backward(s);
		uint w = n + min(l.active(f), l.active(b));
		return w;
	}, best);
	return best;
}

/// Calls `visit` on every state with at most `k` active columns, one of them
/// in column 0, keeping the smallest returned value in `best`.
void enumerate(ref const Layer l, uint k, uint delegate(ref const State, uint) visit, ref uint best)
{
	shared uint sb = uint.max;
	foreach (uint v0; parallel(iota(1u, 8u), 1))
	{
		State s0 = l.unit(0, v0);
		uint lb = visit(s0, 1);
		if (k >= 2)
			foreach (uint c1; 1 .. l.columns)
				foreach (uint v1; 1 .. 8)
				{
					State s1 = s0;
					s1 ^= l.unit(c1, v1);
					lb = min(lb, visit(s1, 2));
					if (k >= 3)
						foreach (uint c2; c1 + 1 .. l.columns)
							foreach (uint v2; 1 .. 8)
							{
								State s2 = s1;
								s2 ^= l.unit(c2, v2);
								lb = min(lb, visit(s2, 3));
							}
				}
		lower(sb, lb);
	}
	best = min(best, atomicLoad(sb));
}

/// 3-round search: first, middle or last chi input has at most `k` active columns.
void threeRound(ref const Layer l, ref const Units u, uint k, uint cap)
{
	foreach (uint c1; parallel(iota(0u, l.columns), 1))
	{
		// column 0 fixed, second and third column from c1 on keep tasks balanced
		foreach (uint v0; 1 .. 8)
		{
			State s0 = l.unit(0, v0);
			if (c1 == 0)
				visit3(l, u, s0, 1, cap);
			else
				foreach (uint v1; 1 .. 8)
				{
					State s1 = s0;
					s1 ^= l.unit(c1, v1);
					visit3(l, u, s1, 2, cap);
					if (k >= 3)
						foreach (uint c2; c1 + 1 .. l.columns)
							foreach (uint v2; 1 .. 8)
							{
								State s2 = s1;
								s2 ^= l.unit(c2, v2);
								visit3(l, u, s2, 3, cap);
							}
				}
		}
	}
}

/// 3-round trail, kept by its first chi output and last chi input.
struct Trail
{
	State first;   /// chi output of the first round
	State last;    /// chi input of the last round
	uint weight;   /// active columns over all rounds
	uint[] profile; /// active columns per round
}

/// Trails of the lowest weight seen so far.
__gshared Trail[] found;
/// Most trails kept.
enum size_t keepTrails = 256;

/// Records a 3-round trail and lowers `bestFound`.
void record(ref const State b1, ref const State a3, uint c1, uint c2, uint c3)
{
	uint t = c1 + c2 + c3;
	lower(bestFound, t);
	synchronized
	{
		if (found.length && found[0].weight > t)
			found.length = 0;
		if ((found.length == 0 || found[0].weight == t) && found.length < keepTrails)
			found ~= Trail(b1, a3, t, [c1, c2, c3]);
	}
}

/// Tries state `s` with `n` active columns as first, middle and last chi input.
void visit3(ref const Layer l, ref const Units u, ref const State s, uint n, uint cap)
{
	atomicOp!"+="(examined, 1);
	uint best = atomicLoad(bestFound);
	State arg;

	// middle: previous chi output is fixed, next one is chosen
	{
		State b1 = l.backward(s);
		uint c1 = l.active(b1);
		if (c1 + n + 1 <= best)
		{
			uint c3 = bestThroughChi(l, s, u.fwd, cap, &arg);
			if (c1 + n + c3 <= best)
				record(b1, arg, c1, n, c3);
		}
	}
	// first: s is the first chi output, its input has the same columns
	{
		State a2 = l.forward(s);
		uint c2 = l.active(a2);
		if (n + c2 + 1 <= best)
		{
			uint c3 = bestThroughChi(l, a2, u.fwd, cap, &arg);
			if (c3 == uint.max)
				lower(unresolved, n + c2 + 1);
			else if (n + c2 + c3 <= best)
				record(s, arg, n, c2, c3);
		}
	}
	// last: s is the third chi input, the middle chi output is fixed
	{
		State b2 = l.backward(s);
		uint c2 = l.active(b2);
		if (c2 + n + 1 <= best)
		{
			uint c1 = bestThroughChi(l, b2, u.inv, cap, &arg);
			if (c1 == uint.max)
				lower(unresolved, c2 + n + 1);
			else if (c1 + c2 + n <= best)
				record(arg, s, c1, c2, n);
		}
	}
}

/// True when the theta step after chi output `b` acts as the identity.
bool inKernel(ref const Layer l, State b)
{
	l.rho(b, l.g.east1, l.g.east2, false);
	foreach (x; 0 .. l.g.lanes)
		if ((b.p[0][x] ^ b.p[1][x] ^ b.p[2][x]) != 0)
			return false;
	return true;
}

/// Prints the profile of 3-round trail `t` after checking it is consistent.
void describe(ref const Layer l, ref const Trail t)
{
	State a2 = l.forward(t.first);
	State b2 = l.backward(t.last);
	foreach (c; 0 .. l.columns)
	{
		uint va = l.column(a2, c), vb = l.column(b2, c);
		assert((va == 0) == (vb == 0));
		if (va)
		{
			Affine s = chiSpace[va];
			uint d = vb ^ s.offset;
			assert(d == 0 || d == s.g1 || d == s.g2 || d == (s.g1 ^ s.g2));
		}
	}
	writefln("  profile %s, theta steps in kernel: %s %s", t.profile,
		inKernel(l, t.first), inKernel(l, b2));
}


/// Checks the layer model: inverses, the transpose relation, and one real Cairn round.
void selfTest(ref const Layer l)
{
	Random rng = Random(7);
	State rnd()
	{
		State s;
		foreach (y; 0 .. 3)
			foreach (x; 0 .. l.g.lanes)
				s.p[y][x] = uniform!ulong(rng) & l.mask;
		return s;
	}
	foreach (i; 0 .. 100)
	{
		State a = rnd();
		assert(l.backward(l.forward(a)) == a);
		assert(l.forward(l.backward(a)) == a);
	}
	// <u, L x> == <L^T u, x> where L^T is the inverse of the mask layer
	Layer dc = Layer(l.g, false);
	Layer lc = Layer(l.g, true);
	foreach (i; 0 .. 100)
	{
		State x = rnd();
		State m = rnd();
		State lx = dc.forward(x);
		State tm = lc.backward(m);
		uint p1, p2;
		foreach (y; 0 .. 3)
			foreach (j; 0 .. l.g.lanes)
			{
				p1 += popcnt(m.p[y][j] & lx.p[y][j]);
				p2 += popcnt(tm.p[y][j] & x.p[y][j]);
			}
		assert((p1 & 1) == (p2 & 1));
	}
	if (l.g.name != "Cairn")
		return;
	// one full round through the model matches cairnRounds
	foreach (i; 0 .. 10)
	{
		State s = rnd();
		ulong[24] real_;
		foreach (y; 0 .. 3)
			foreach (x; 0 .. 8)
				real_[y * 8 + x] = s.p[y][x];
		cairnRounds(real_, 0, 1);
		dc.theta(s, l.g.theta);
		dc.rho(s, l.g.west1, l.g.west2, false);
		s.p[0][0] ^= roundConstants[0];
		foreach (x; 0 .. 8)
		{
			ulong a0 = s.p[0][x], a1 = s.p[1][x], a2 = s.p[2][x];
			s.p[0][x] = a0 ^ (~a1 & a2);
			s.p[1][x] = a1 ^ (~a2 & a0);
			s.p[2][x] = a2 ^ (~a0 & a1);
		}
		dc.rho(s, l.g.east1, l.g.east2, false);
		foreach (y; 0 .. 3)
			foreach (x; 0 .. 8)
				assert(real_[y * 8 + x] == s.p[y][x]);
	}
}

int main(string[] args)
{
	Geometry g = args.length > 1 && args[1] == "xoodoo" ? xoodooGeo : cairnGeo;
	bool lc = args.length > 2 && args[2] == "lc";
	uint k = args.length > 3 ? args[3].to!uint : 3;
	uint cap = args.length > 4 ? args[4].to!uint : 10;
	assert(k >= 1 && k <= 3);

	Layer l = Layer(g, lc);
	selfTest(l);
	Units u = Units(l);
	writefln("%s %s, k=%d cap=%d (weights in active columns, trail weight is twice)",
		g.name, lc ? "linear" : "differential", k, cap);

	uint m2 = twoRound(l, k);
	writefln("2 rounds: minimum %d, exact if at most %d", m2, 2 * (k + 1));

	// cheap pass seeds the pruning bound, the real pass resets the bound tracking
	threeRound(l, u, min(k, 2), cap);
	unresolved = uint.max;
	examined = 0;
	threeRound(l, u, k, cap);
	uint f = atomicLoad(bestFound);
	uint unr = atomicLoad(unresolved);
	writefln("3 rounds: best found %d, lower bound %d (unresolved %s, coverage %d), %d states",
		f, min(f, unr, 3 * (k + 1)), unr == uint.max ? "none" : unr.to!string, 3 * (k + 1),
		atomicLoad(examined));
	if (found.length)
		describe(l, found[0]);
	return 0;
}
