import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  formatEvidenceBasis,
  formatMatchStrength,
  formatUtcDateTime,
  formatUtcShort,
  formatUtcHourRange,
  formatLocalHourRange,
  matchStrengthRank,
  normalizeTimestamp,
  parseCveId,
  UNCOMMON_PATH_LABEL,
  displayEventHttpPath,
} from "./format.ts";

describe("timestamp parsing for PostgreSQL shapes", () => {
  it("normalizes a bare +HH offset and a space separator", () => {
    assert.equal(normalizeTimestamp("2026-01-01T12:00:00+00"), "2026-01-01T12:00:00+00:00");
    assert.equal(normalizeTimestamp("2026-01-01 12:00:00+00"), "2026-01-01T12:00:00+00:00");
    assert.equal(normalizeTimestamp("2026-01-01T12:00:00-05"), "2026-01-01T12:00:00-05:00");
    assert.equal(normalizeTimestamp("2026-01-01T12:00:00+00:00"), "2026-01-01T12:00:00+00:00");
    assert.equal(normalizeTimestamp("2026-01-01T12:00:00Z"), "2026-01-01T12:00:00Z");
    assert.equal(normalizeTimestamp("2026-01-01T12:00:00.5+00"), "2026-01-01T12:00:00.5+00:00");
    // Date-only values are not offsets.
    assert.equal(normalizeTimestamp("2026-01-01"), "2026-01-01");
    assert.notEqual(formatUtcDateTime("2026-01-01"), "—");
  });

  it("formats every shape PostgreSQL/PostgREST can return", () => {
    for (const value of [
      "2026-01-01T12:00:00+00",
      "2026-01-01 12:00:00+00",
      "2026-01-01T12:00:00+00:00",
      "2026-01-01T12:00:00.123456+00:00",
      "2026-01-01T21:00:00+09",
    ]) {
      assert.equal(formatUtcDateTime(value), "2026-01-01 12:00:00 UTC", value);
    }
    assert.equal(formatUtcShort("2026-01-01T12:00:00+00"), formatUtcShort("2026-01-01T12:00:00Z"));
  });

  it("still returns the fallback for garbage", () => {
    assert.equal(formatUtcDateTime("not a date"), "—");
    assert.equal(formatUtcDateTime(null), "—");
  });
});

describe("match strength and CVE ids (#84)", () => {
  it("shows a graded label, never a percentage", () => {
    assert.equal(formatMatchStrength("high"), "High");
    assert.equal(formatMatchStrength("medium"), "Medium");
    assert.equal(formatMatchStrength("low"), "Low");
    for (const v of [null, undefined, "", "0.7", "HIGH", "70%"]) {
      assert.equal(formatMatchStrength(v), "Ungraded");
    }
    assert.ok(matchStrengthRank("high") > matchStrengthRank("medium"));
    assert.ok(matchStrengthRank("low") > matchStrengthRank(null));
  });

  it("formats the evidence basis", () => {
    assert.equal(formatEvidenceBasis("sap_path", "url"), "sap_path in url");
    assert.equal(formatEvidenceBasis(null, "url"), "in url");
    assert.equal(formatEvidenceBasis(null, null), null);
  });

  it("accepts only well-formed CVE ids", () => {
    assert.equal(parseCveId("CVE-2025-31324"), "CVE-2025-31324");
    assert.equal(parseCveId(" cve-2021-44228 "), "CVE-2021-44228");
    assert.equal(parseCveId("CVE-2021-1234567"), "CVE-2021-1234567");
    assert.equal(parseCveId("CVE-2026-12345678"), "CVE-2026-12345678");
    for (const bad of ["CVE-21-1234", "CVE-2021-123", `CVE-2021-${"9".repeat(40)}`, "CVE-2021-1234;drop", null, undefined]) {
      assert.equal(parseCveId(bad), null, String(bad));
    }
  });
});

describe("displayEventHttpPath (#88)", () => {
  it("labels a withheld path as uncommon instead of showing '/'", () => {
    assert.equal(displayEventHttpPath(null), UNCOMMON_PATH_LABEL);
    assert.equal(displayEventHttpPath(""), UNCOMMON_PATH_LABEL);
    assert.equal(displayEventHttpPath("/wp-login.php"), "/wp-login.php");
  });
});

describe("formatUtcHourRange", () => {
  it("shows the hour an observation fell in as a range", () => {
    assert.equal(formatUtcHourRange("2026-11-30T19:00:00Z"), "2026-11-30 19:00–20:00 UTC");
    assert.equal(formatUtcHourRange("2026-11-30 19:00:00+00", "short"), "11-30 19:00–20:00 UTC");
  });

  it("floors unrounded input and crosses midnight", () => {
    assert.equal(formatUtcHourRange("2026-11-30T19:42:13Z", "short"), "11-30 19:00–20:00 UTC");
    assert.equal(formatUtcHourRange("2026-11-30T23:10:00Z"), "2026-11-30 23:00–00:00 UTC");
  });

  it("falls back for missing or invalid input", () => {
    assert.equal(formatUtcHourRange(null), "—");
    assert.equal(formatUtcHourRange("not a date"), "—");
  });
});

describe("formatLocalHourRange", () => {
  function inZone<T>(tz: string, fn: () => T): T {
    const prev = process.env.TZ;
    process.env.TZ = tz;
    try {
      return fn();
    } finally {
      if (prev === undefined) delete process.env.TZ;
      else process.env.TZ = prev;
    }
  }

  it("shows the UTC hour in local time, including half-hour offsets", () => {
    inZone("Asia/Tokyo", () => {
      assert.equal(formatLocalHourRange("2026-11-30T19:00:00Z", "short", "GMT+9"), "12-01 04:00–05:00 GMT+9");
    });
    inZone("Asia/Kolkata", () => {
      assert.equal(
        formatLocalHourRange("2026-11-30T19:00:00Z", "datetime", "GMT+5:30"),
        "2026-12-01 00:30–01:30 GMT+5:30",
      );
    });
  });

  it("falls back to UTC when a daylight-saving change splits the hour", () => {
    inZone("America/New_York", () => {
      // 2026-11-01 05:00Z is 01:00 EDT; 06:00Z is 01:00 EST (clocks went back).
      assert.equal(formatLocalHourRange("2026-11-01T05:00:00Z", "short", "EST"), "11-01 05:00–06:00 UTC");
      // An ordinary hour on the same day stays local.
      assert.equal(formatLocalHourRange("2026-11-01T15:00:00Z", "short", "EST"), "11-01 10:00–11:00 EST");
    });
  });

  it("labels the hour with the zone name in effect then, not the current one", () => {
    inZone("America/New_York", () => {
      // The caller's label was taken "now" (EDT); the hour after the change is EST.
      assert.equal(formatLocalHourRange("2026-11-01T06:00:00Z", "short", "EDT"), "11-01 01:00–02:00 EST");
      assert.equal(formatLocalHourRange("2026-07-01T16:00:00Z", "short", "EST"), "07-01 12:00–13:00 EDT");
    });
  });
});
