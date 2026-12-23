import { describe, expect, it } from "vitest";

import cs from "@/i18n/cs.json";
import en from "@/i18n/en.json";
import { UDP_FACT_KEYS } from "@/lib/bindings";

type Labels = Record<string, Record<string, string>>;

describe("UDP fact labels", () => {
  it.each([
    ["cs", cs.scan.udpFact as Labels],
    ["en", en.scan.udpFact as Labels],
  ])("every fact key has a %s label", (_lang, labels) => {
    for (const key of UDP_FACT_KEYS) {
      const [group, name] = key.split(".");
      expect(labels[group]?.[name], key).toBeTruthy();
    }
  });
});
