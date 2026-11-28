#!/usr/bin/env dub
/+ dub.sdl:
	name "diffusion"
	dependency "cairn" path=".."
+/
/// Measures forward and backward diffusion of reduced-round Cairn.
///
/// For each input bit, flips it in many random states and ORs the output
/// differences. Full diffusion means every output bit changed for every input
/// bit. Backward runs the inverse of the last rounds.
/// Run with `dub run -b release-nobounds --single tools/diffusion.d`.
module diffusion;

import cairn.permutation;
import core.bitop : popcnt;
import std.random : Random, uniform;
import std.stdio : writefln, writeln;

/// Random states per input bit.
enum size_t samples = 64;

/// Minimum dependency count and mean flipped bits after `r` rounds.
void measure(bool backward, uint r, ref int minDeps, ref double avgFlips)
{
	Random rng = Random(0xCA1);
	ulong[stateLanes][samples] base;
	foreach (ref b; base)
		foreach (ref w; b)
			w = uniform!ulong(rng);
	minDeps = stateLanes * 64;
	ulong total;
	foreach (uint bit; 0 .. stateLanes * 64)
	{
		ulong[stateLanes] acc;
		foreach (ref const(ulong[stateLanes]) b; base)
		{
			ulong[stateLanes] u = b;
			ulong[stateLanes] v = b;
			v[bit >> 6] ^= 1UL << (bit & 63);
			if (backward)
			{
				cairnRoundsInverse(u, rounds - r, rounds);
				cairnRoundsInverse(v, rounds - r, rounds);
			}
			else
			{
				cairnRounds(u, 0, r);
				cairnRounds(v, 0, r);
			}
			foreach (i; 0 .. stateLanes)
			{
				acc[i] |= u[i] ^ v[i];
				total += popcnt(u[i] ^ v[i]);
			}
		}
		int deps;
		foreach (w; acc)
			deps += popcnt(w);
		if (deps < minDeps)
			minDeps = deps;
	}
	avgFlips = cast(double) total / (stateLanes * 64 * samples);
}

void main()
{
	writeln("rounds  forward(min deps, avg flips)  backward(min deps, avg flips)");
	foreach (uint r; 1 .. 9)
	{
		int fd, bd;
		double fa, ba;
		measure(false, r, fd, fa);
		measure(true, r, bd, ba);
		writefln("%6d  %8d %8.1f %18d %8.1f", r, fd, fa, bd, ba);
	}
}
