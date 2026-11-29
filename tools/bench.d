#!/usr/bin/env dub
/+ dub.sdl:
	name "bench"
	dependency "cairn" path=".."
+/
/// Speed of Cairn for short messages, one block, one chunk, long input and
/// `putParallel`, then the permutation alone over 1 to 8 interleaved states.
///
/// Each case keeps the best of several trials, so a busy machine mostly costs
/// time. cpb counts TSC ticks per byte, which tick at the base clock and not
/// the boosted core clock, so the TSC rate is printed alongside.
/// Run with `dub run -b release-nobounds --single tools/bench.d -- [ms per trial] [trials]`.
module bench;

import cairn;
import core.time : Duration, MonoTime;
import std.algorithm.comparison : max;
import std.conv : to;
import std.parallelism : totalCPUs;
import std.stdio : writefln;

/// Message size for the long and parallel cases.
enum size_t longSize = 256 << 20;

/// Collects output bytes so the optimizer keeps the work.
__gshared ulong sink;

/// Raw TSC ticks, or 0 where there is no TSC.
ulong ticks() @trusted nothrow @nogc
{
	version (X86_64)
	{
		version (LDC)
		{
			import ldc.intrinsics : llvm_readcyclecounter;
			return llvm_readcyclecounter();
		}
		else version (GNU)
		{
			import gcc.builtins : __builtin_ia32_rdtsc;
			return __builtin_ia32_rdtsc();
		}
		else
		{
			asm nothrow @nogc
			{
				naked;
				rdtsc;
				shl RDX, 32;
				or RAX, RDX;
				ret;
			}
		}
	}
	else
		return 0;
}

/// Time of one call, in nanoseconds and TSC ticks.
struct Sample
{
	double ns = double.infinity;
	double tsc = 0;
}

/// Best per-call time of `fn` over `trials` runs of about `trialMs` each.
Sample measure(scope void delegate() fn, double trialMs, uint trials)
{
	ulong reps = 1;
	for (;;)
	{
		MonoTime t0 = MonoTime.currTime;
		foreach (ulong i; 0 .. reps)
			fn();
		long us = (MonoTime.currTime - t0).total!"usecs";
		if (us >= 5_000)
		{
			reps = max(1, cast(ulong)(reps * trialMs * 1000 / us));
			break;
		}
		reps *= 2;
	}
	Sample best;
	foreach (uint t; 0 .. trials)
	{
		ulong c0 = ticks();
		MonoTime t0 = MonoTime.currTime;
		foreach (ulong i; 0 .. reps)
			fn();
		Duration d = MonoTime.currTime - t0;
		ulong c1 = ticks();
		double ns = d.total!"nsecs" / cast(double) reps;
		if (ns < best.ns)
			best = Sample(ns, (c1 - c0) / cast(double) reps);
	}
	return best;
}

/// Prints one result row for `bytes` of input per call.
void row(string name, size_t bytes, Sample s)
{
	double mbs = bytes / s.ns * 1e3;
	if (s.tsc > 0)
		writefln("  %-10s %10d %12.1f %10.1f %8.2f", name, bytes, s.ns, mbs, s.tsc / bytes);
	else
		writefln("  %-10s %10d %12.1f %10.1f %8s", name, bytes, s.ns, mbs, "-");
}

/// Benchmarks digest `H` over `msg`, returning the TSC ticks per nanosecond seen.
double runVariant(H)(const(ubyte)[] msg, double trialMs, uint trials)
{
	writefln("%s, rate %d", H.stringof, H.rate);
	writefln("  %-10s %10s %12s %10s %8s", "case", "bytes", "ns/op", "MB/s", "cpb");
	static immutable string[4] names = ["16 B", "64 B", "1 block", "1 chunk"];
	immutable size_t[4] sizes = [16, 64, H.rate - 1, chunkSize];
	foreach (size_t i, size_t n; sizes)
	{
		const(ubyte)[] m = msg[0 .. n];
		Sample s = measure(() { H h; h.put(m); sink += h.finish()[0]; }, trialMs, trials);
		row(names[i], n, s);
	}
	const(ubyte)[] big = msg[0 .. longSize];
	Sample s = measure(() { H h; h.put(big); sink += h.finish()[0]; }, trialMs, trials);
	row("long", longSize, s);
	double rate = s.tsc / s.ns;
	s = measure(() { H h; h.putParallel(big); sink += h.finish()[0]; }, trialMs, trials);
	row("parallel", longSize, s);
	return rate;
}

/// Benchmarks the permutation on the scalar state and on W interleaved states.
void runPermutation(double trialMs, uint trials)
{
	writefln("permutation");
	writefln("  %-10s %10s %12s %10s", "state", "states", "ns/state", "speedup");
	ulong[stateLanes] a;
	Sample base = measure(() { cairnPermute(a); }, trialMs, trials);
	sink += a[0];
	writefln("  %-10s %10d %12.1f %10.2f", "ulong", 1, base.ns, 1.0);
	static foreach (size_t W; [1, 2, 4, 8])
	{{
		Lanes!W[stateLanes] st;
		Sample s = measure(() { cairnPermute(st); }, trialMs, trials);
		sink += st[0].v[0];
		writefln("  %-10s %10d %12.1f %10.2f", "Lanes!" ~ W.to!string, W, s.ns / W, base.ns * W / s.ns);
	}}
}

int main(string[] args)
{
	double trialMs = args.length > 1 ? args[1].to!double : 100;
	uint trials = args.length > 2 ? args[2].to!uint : 5;

	ubyte[] msg = new ubyte[longSize];
	foreach (size_t i, ref ubyte b; msg)
		b = cast(ubyte)(i * 31 + (i >> 8));

	writefln("%s %d.%03d, %d threads, best of %d x %g ms", __VENDOR__, __VERSION__ / 1000,
		__VERSION__ % 1000, totalCPUs, trials, trialMs);
	double rate = runVariant!Cairn128(msg, trialMs, trials);
	runVariant!Cairn256(msg, trialMs, trials);
	runPermutation(trialMs, trials);
	if (rate > 0)
		writefln("TSC %.2f GHz, sink %x", rate, sink);
	else
		writefln("no TSC, sink %x", sink);
	return 0;
}
