import { describe, expect, it } from "vitest";

import {
  ancestorIds,
  asciiChar,
  formatBytes,
  formatElapsed,
  formatTime,
  hexByte,
  hexRows,
  nodeAtOffset,
  protocolTint,
} from "@/features/capture/format";
import { LAYERS } from "@/test/capture-fixtures";

describe("capture format helpers", () => {
  it("formats bytes, times and elapsed time", () => {
    expect([0, 999, 1000, 12_345, 2_500_000, null].map(formatBytes)).toEqual([
      "0 B",
      "999 B",
      "1.00 kB",
      "12.3 kB",
      "2.50 MB",
      "0 B",
    ]);
    expect(formatTime(1.5)).toBe("1.500000");
    expect(formatTime(null)).toBe("0.000000");
    expect([0, 59.9, 65, 3600].map(formatElapsed)).toEqual(["0:00", "0:59", "1:05", "60:00"]);
  });

  it("splits bytes into rows of 16", () => {
    const rows = hexRows(Array.from({ length: 18 }, (_, i) => i));
    expect(rows.map((r) => [r.offset, r.bytes.length])).toEqual([
      [0, 16],
      [16, 2],
    ]);
    expect(hexRows([])).toEqual([]);
    expect([hexByte(0), hexByte(255)]).toEqual(["00", "ff"]);
    expect([0x1f, 0x20, 0x41, 0x7e, 0x7f, 0xff].map(asciiChar).join("")).toBe(". A~..");
  });

  it("tints by protocol, malformed packets first", () => {
    expect(protocolTint("TLSv1.3")).toContain("indigo");
    expect(protocolTint("ICMPv6")).toContain("pink");
    expect(protocolTint("DNS [Malformed]")).toContain("red");
    expect(protocolTint("0x88cc")).toBe("");
  });

  it("finds the most specific node at a byte", () => {
    expect(nodeAtOffset(LAYERS, 7)).toEqual({ id: "0/1", offset: 6, length: 6 });
    // Nested field wins over its parent, which is longer.
    expect(nodeAtOffset(LAYERS, 20)?.id).toBe("1/1/0");
    expect(nodeAtOffset(LAYERS, 21)?.id).toBe("1/1");
    // No field: the layer itself.
    expect(nodeAtOffset(LAYERS, 33)?.id).toBe("1");
    expect(nodeAtOffset(LAYERS, 34)).toBeNull();
  });

  it("lists the ancestors of a node", () => {
    expect(ancestorIds("1/1/0")).toEqual(["1", "1/1"]);
    expect(ancestorIds("1")).toEqual([]);
  });
});
