//! Limits for range scans. Values from the UI/CLI are checked here before
//! any packet is sent.

use std::ops::RangeInclusive;

/// Largest range in one scan: a /16 (65 536 addresses).
pub const MAX_RANGE_SIZE: u64 = 65_536;

// --- Device discovery (ping sweep) ---

/// Probes in flight at the same time.
pub const CONCURRENCY: RangeInclusive<u32> = 1..=256;
pub const DEFAULT_CONCURRENCY: u32 = 64;

/// New probes started per second (rate limit).
pub const RATE_PER_SECOND: RangeInclusive<u32> = 1..=500;
pub const DEFAULT_RATE_PER_SECOND: u32 = 200;

/// Per-probe timeout (ms).
pub const TIMEOUT_MS: RangeInclusive<u32> = 200..=5_000;
pub const DEFAULT_TIMEOUT_MS: u32 = 1_000;

// --- Port scans (TCP connect) ---

/// Hosts × ports in one scan (e.g. a /24 with ~1 000 ports).
pub const MAX_PORT_PROBES: u64 = 262_144;

/// Connections in flight at the same time.
pub const PORT_CONCURRENCY: RangeInclusive<u32> = 1..=512;
pub const DEFAULT_PORT_CONCURRENCY: u32 = 128;

/// New connections started per second.
pub const PORT_RATE_PER_SECOND: RangeInclusive<u32> = 1..=1_000;
pub const DEFAULT_PORT_RATE_PER_SECOND: u32 = 300;

/// Connect timeout (ms).
pub const PORT_TIMEOUT_MS: RangeInclusive<u32> = 200..=5_000;
pub const DEFAULT_PORT_TIMEOUT_MS: u32 = 1_000;
