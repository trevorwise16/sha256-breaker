const std = @import("std");
const Io = std.Io;
const Thread = std.Thread;
const Value = std.atomic.Value(bool);
const Allocator = std.mem.Allocator;

const cracker = @import("cracker");

const DIGEST_LEN = std.crypto.hash.sha2.Sha256.digest_length;

const Result = struct {
    buf: [32]u8,
    len: u8,
};

const Config = struct {
    target: [DIGEST_LEN]u8,
    candidate_len: u8,
    num_threads: u8,
};

const Error = error{
    InvalidArgCount,
};

const ALPHABET = "abcdefghijklmnopqrstuvwxyz";

const Range = struct { start: u64, end: u64 };

pub fn main(init: std.process.Init) !void {
    const arena = init.arena;
    const allocator = arena.allocator();

    const args = try init.minimal.args.toSlice(allocator);
    const config = try parse_args(args);

    var result = Result{ .buf = undefined, .len = 0 };
    try run(config, &result, allocator);

    if (result.len != 0) {
        std.debug.print("found: {s}\n", .{result.buf[0..result.len]});
    } else {
        std.debug.print("not found\n", .{});
    }
}

pub fn run(config: Config, result: *Result, allocator: Allocator) !void {
    const total = std.math.pow(u64, ALPHABET.len, config.candidate_len);
    const threads_to_use: u8 = if (total < config.num_threads) @intCast(@max(total, 1)) else config.num_threads;

    var stop = Value.init(false);

    var threads = try allocator.alloc(Thread, threads_to_use);
    for (0..threads_to_use) |i| {
        const r = thread_range(total, threads_to_use, @intCast(i));

        threads[i] = try std.Thread.spawn(.{}, crack, .{ &config.target, config.candidate_len, r, result, &stop });
    }
    for (threads) |thread| thread.join();
}

fn thread_range(total: u64, num_threads: u8, thread_idx: u8) Range {
    std.debug.assert(thread_idx < num_threads);
    const chunk = total / num_threads;
    const start = thread_idx * chunk;
    const end = if (thread_idx == num_threads - 1) total else start + chunk;
    return .{ .start = start, .end = end };
}

fn parse_args(args: []const []const u8) !Config {
    if (args.len < 3 or args.len > 4) {
        return Error.InvalidArgCount;
    }

    var decoded: [DIGEST_LEN]u8 = undefined;
    _ = try std.fmt.hexToBytes(&decoded, args[1]);

    const candidate_len = try std.fmt.parseInt(u8, args[2], 10);

    const num_threads: u8 = if (args.len == 4)
        try std.fmt.parseInt(u8, args[3], 10)
    else
        @intCast((try std.Thread.getCpuCount()) - 1);

    return Config{
        .target = decoded,
        .candidate_len = candidate_len,
        .num_threads = num_threads,
    };
}

pub fn crack(target: []const u8, candidate_len: u8, range: Range, result: *Result, stop: *Value) void {
    // upper bounding this to 32 chars to avoid heap allocations
    var buf: [32]u8 = undefined;
    const trimmed = buf[0..candidate_len];
    for (range.start..range.end) |i| {
        if (i & 0xFFFF == 0 and stop.load(.monotonic)) {
            std.debug.print("result found. stopping.\n", .{});
            return;
        }

        string_from_int(i, ALPHABET, trimmed);

        var out: [DIGEST_LEN]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(trimmed, &out, .{});

        if (std.mem.eql(u8, &out, target)) {
            stop.store(true, .monotonic);
            result.buf = buf;
            result.len = candidate_len;
            return;
        }
    }
}

pub fn string_from_int(index: u64, alphabet: []const u8, out: []u8) void {
    // treats i as number in base of alphabet.len
    // writes back to out to avoid memory-reallocation
    var cur = index;
    var pos = out.len;
    while (pos > 0) {
        pos -= 1;
        out[pos] = alphabet[cur % alphabet.len];
        cur /= alphabet.len;
    }
}

test "thread_range divides evenly" {
    const r0 = thread_range(100, 4, 0);
    const r3 = thread_range(100, 4, 3);
    try std.testing.expectEqual(@as(u64, 0), r0.start);
    try std.testing.expectEqual(@as(u64, 25), r0.end);
    try std.testing.expectEqual(@as(u64, 75), r3.start);
    try std.testing.expectEqual(@as(u64, 100), r3.end);
}

test "thread_range last absorbs remainder" {
    const r_last = thread_range(101, 4, 3);
    try std.testing.expectEqual(@as(u64, 75), r_last.start);
    try std.testing.expectEqual(@as(u64, 101), r_last.end);
}

test "thread_range full coverage" {
    const total: u64 = 1000;
    const n: u8 = 7;
    var expected: u64 = 0;
    for (0..n) |i| {
        const r = thread_range(total, n, @intCast(i));
        try std.testing.expectEqual(expected, r.start);
        expected = r.end;
    }
    try std.testing.expectEqual(total, expected);
}

test "string_from_int" {
    const alphabet = "abc";
    var buf: [3]u8 = undefined;
    string_from_int(1, alphabet, &buf);
    std.debug.assert(std.mem.eql(u8, &buf, "aab"));
}

test "crack" {
    var result = Result{
        .buf = undefined,
        .len = 0,
    };
    const target = "abzabzz";
    var out: [DIGEST_LEN]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(target, &out, .{});

    const max = std.math.pow(u64, ALPHABET.len, target.len);

    var stop = Value.init(false);
    crack(&out, target.len, 0, max, &result, &stop);

    if (result.len != 0) {
        std.debug.print("found: {s}\n", .{result.buf});
    } else {
        std.debug.print("not found\n", .{});
    }

    std.debug.assert(std.mem.eql(u8, result.buf[0..result.len], target));
}
