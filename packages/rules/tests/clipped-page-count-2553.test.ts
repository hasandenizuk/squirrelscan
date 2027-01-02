// A rule that clips the pages of an item says how many there are (#2553): `details.pagesTruncated` is what every
// renderer reads as the affected-page count. Values are built from parts: no secret-shaped literal is committed.

import type { LinkData } from "@squirrelscan/core-contracts";

import { parsePage } from "@squirrelscan/parser";
import { describe, expect, test } from "bun:test";

import type { CheckResult, ParsedPage, Rule, RuleContext } from "../src/types";

import { buildCollectedPageSignal } from "../src/collected-signals";
import { anchorTargetConflictRule } from "../src/links/anchor-target-conflict";
import { leakedSecretsRule } from "../src/security/leaked-secrets";

const BASE = "https://example.com";
const article = (i: number) => `${BASE}/p${i}.html`;
const articles = (n: number) => Array.from({ length: n }, (_, i) => article(i));

async function run(
  rule: Rule,
  ctx: unknown,
  name: string
): Promise<CheckResult> {
  const { checks } = await rule.run(ctx as RuleContext);
  return checks.find((c) => c.name === name)!;
}

const listedPages = (c: CheckResult) =>
  new Set(c.items!.flatMap((i) => i.sourcePages ?? [])).size;

describe("links/anchor-target-conflict counts the pages it clips (#2553)", () => {
  const link = (path: string, text: string): LinkData => ({
    url: path,
    text,
    isInternal: true,
    isChrome: false,
  });

  function conflicts(targets: string[], linksFor: (i: number) => LinkData[]) {
    const page = (url: string, links: LinkData[] = []) => ({
      url,
      finalUrl: url,
      statusCode: 200,
      parsed: {
        meta: { title: url },
        h1: { count: 0, texts: [] },
        links,
      } as unknown as ParsedPage,
    });
    return run(
      anchorTargetConflictRule,
      {
        site: {
          baseUrl: BASE,
          pages: [
            page(`${BASE}/`),
            ...targets.map((t) => page(`${BASE}${t}`)),
            ...articles(70).map((url, i) => page(url, linksFor(i))),
          ],
          robotsTxt: null,
          sitemaps: null,
        },
        options: {},
      },
      "anchor-target-conflict"
    );
  }
  const guides = ["/guide.html", "/old-guide.html"];
  const guideLink = (i: number, deviating: number) =>
    link(guides[i < deviating ? 1 : 0]!, "Buying guide");

  test("12 deviating pages are counted while 5 are listed", async () => {
    const c = await conflicts(guides, (i) => [guideLink(i, 12)]);
    expect(listedPages(c)).toBe(5);
    expect(c.details?.pagesTruncated).toBe(12);
  });

  test("a page in two conflicts is counted once", async () => {
    const c = await conflicts(
      [...guides, "/sizes.html", "/old-sizes.html"],
      (i) => [
        guideLink(i, 12),
        // Articles 6 to 19 deviate here, 0 to 11 above: 20 pages in all.
        link(
          i >= 6 && i < 20 ? "/old-sizes.html" : "/sizes.html",
          "Size chart"
        ),
      ]
    );
    expect(c.items).toHaveLength(2);
    expect(c.details?.pagesTruncated).toBe(20);
  });

  test("a finding whose pages all fit has no truncated count", async () => {
    const c = await conflicts(guides, (i) => [guideLink(i, 5)]);
    expect(listedPages(c)).toBe(5);
    expect(c.details).not.toHaveProperty("pagesTruncated");
  });
});

describe("security/leaked-secrets counts the pages it clips (#2553)", () => {
  const value = (n: number) =>
    `aB3dE5gH7jK9mN1pQ3rS5tU7vW9xY1zA3bC5d${100 + n}`;
  const config = (n: number) =>
    `window.cfg${n}={"${["api", "Secret"].join("")}":"${value(n)}"};`;

  function leaks(
    inline: { url: string; body: string }[],
    scripts: { url: string; content: string; sourcePages: string[] }[] = []
  ) {
    return run(
      leakedSecretsRule,
      {
        site: {
          baseUrl: BASE,
          pages: [],
          scripts: scripts.map((s) => ({
            ...s,
            status: 200,
            error: null,
            contentType: "application/javascript",
            sizeBytes: s.content.length,
          })),
        },
        collectedSignals: {
          pages: inline.map(({ url, body }) =>
            buildCollectedPageSignal({
              url,
              parsed: parsePage(
                `<html><body><script>${body}</script></body></html>`,
                url
              ),
              rendered: false,
            })
          ),
        },
        options: {},
      },
      "leaked-secrets-medium"
    );
  }
  const onPages = (n: number) =>
    articles(n).map((url) => ({ url, body: config(0) }));

  test("an inline value on 70 pages is counted on 70 while 50 are listed", async () => {
    const c = await leaks(onPages(70));
    expect(c.items).toHaveLength(1);
    expect(listedPages(c)).toBe(50);
    expect(c.details?.pagesTruncated).toBe(70);
  });

  test("the pages that load a script count, once each", async () => {
    const c = await leaks(onPages(10), [
      {
        url: `${BASE}/app.js`,
        content: config(0) + config(1),
        sourcePages: articles(70),
      },
    ]);
    expect(c.items).toHaveLength(2);
    expect(c.details?.pagesTruncated).toBe(70);
  });

  test("pages of a finding that is not listed are counted", async () => {
    // The first page fills the item list, so the values of the second are counted in `additional`.
    const configs = (from: number, to: number) =>
      Array.from({ length: to - from }, (_, i) => config(from + i)).join("");
    const c = await leaks([
      { url: article(0), body: configs(0, 1000) },
      { url: article(1), body: configs(1000, 1005) },
    ]);
    expect(listedPages(c)).toBe(1);
    expect(c.details).toEqual({ additional: 5, pagesTruncated: 2 });
  });

  test("a finding whose pages all fit has no truncated count", async () => {
    const c = await leaks(onPages(50));
    expect(listedPages(c)).toBe(50);
    expect(c.details).toBeUndefined();
  });
});
