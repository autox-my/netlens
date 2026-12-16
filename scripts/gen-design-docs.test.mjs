import assert from "node:assert/strict";
import test from "node:test";

import {
  ROOT_DIR,
  checkDesignJsonParity,
  extractComponentFileProps,
  extractCssTokens,
  extractTypeAliases,
  generateDesignDocs,
  injectGeneratedBlocks,
} from "./gen-design-docs.mjs";

test("extractCssTokens parses direct tokens and resolves var() aliases", () => {
  const css = `
    :root {
      color-scheme: dark;
      --nl-canvas: #09090b;
      --nl-slate: #111113;
      --bg-canvas: var(--nl-canvas);
    }
  `;
  const tokens = extractCssTokens(css);
  assert.equal(tokens.length, 3);
  assert.equal(tokens[0].name, "--nl-canvas");
  assert.equal(tokens[0].resolved, "#09090b");
  assert.equal(tokens[0].slug, "obsidian-canvas");
  assert.equal(tokens[2].name, "--bg-canvas");
  assert.equal(tokens[2].resolved, "#09090b");
});

test("checkDesignJsonParity fails fast on token hex drift", () => {
  const tokens = [
    { name: "--nl-canvas", value: "#000000", resolved: "#000000", slug: "obsidian-canvas" },
  ];
  const designJson = {
    extensions: {
      colorMeta: {
        "obsidian-canvas": { canonical: "#09090B" },
      },
    },
  };
  const errors = checkDesignJsonParity(tokens, designJson);
  assert.ok(errors.some((e) => e.includes("--nl-canvas") && e.includes("#000000")));
});

test("extractComponentFileProps resolves imported union types inline and captures defaults", () => {
  const aliases = extractTypeAliases(`export type NavPage = "overview" | "topology";`);
  const src = `
    interface Props {
      page: NavPage;
      compact?: boolean;
    }
    export function DemoView({ page, compact = false }: Props) { return null; }
    export function InlineCard({ label }: { label: string }) { return null; }
  `;
  const recs = extractComponentFileProps("DemoView.tsx", src, aliases);
  assert.equal(recs.length, 2);
  assert.equal(recs[0].component, "DemoView");
  assert.equal(recs[0].props[0].type, '"overview" | "topology"');
  assert.equal(recs[0].props[1].defaultValue, "false");
  assert.equal(recs[1].component, "InlineCard");
  assert.equal(recs[1].props[0].name, "label");
});

test("injectGeneratedBlocks replaces marker sections cleanly", () => {
  const md = [
    "# Title",
    "<!-- BEGIN GENERATED:TOKENS -->",
    "old-tokens",
    "<!-- END GENERATED:TOKENS -->",
    "<!-- BEGIN GENERATED:PROPS -->",
    "old-props",
    "<!-- END GENERATED:PROPS -->",
  ].join("\n");
  const out = injectGeneratedBlocks(md, "new-tokens", "new-props");
  assert.ok(out.includes("new-tokens"));
  assert.ok(out.includes("new-props"));
  assert.ok(!out.includes("old-tokens"));
  assert.ok(!out.includes("old-props"));
});

test("live repository extraction completes under 120ms and passes parity", () => {
  const start = performance.now();
  const res = generateDesignDocs(ROOT_DIR);
  const elapsed = performance.now() - start;
  assert.ok(elapsed < 120, `Expected <120ms, got ${elapsed.toFixed(1)}ms`);
  assert.equal(res.tokenCount, 20);
  assert.ok(res.componentCount >= 12);
  assert.ok(res.propCount >= 35);
});
