#!/usr/bin/env node
/**
 * Zero-dependency machine-literal Design System extractor & drift checker for NetLens.
 *
 * Extracts:
 *   1. All CSS custom properties from frontend/src/index.css + parity check against .impeccable/design.json
 *   2. All exported component props, inline-resolved union types, and defaults from frontend/src/components/*.tsx
 *
 * Usage:
 *   node scripts/gen-design-docs.mjs          # update DESIGN.md in place
 *   node scripts/gen-design-docs.mjs --check  # exit 1 on token parity or DESIGN.md drift
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const ROOT_DIR = path.resolve(__dirname, "..");

export const COMPONENT_ORDER = [
  "PulseHero.tsx",
  "KpiCard.tsx",
  "LatencyChart.tsx",
  "RouterMetricsChart.tsx",
  "InlineDiagnosticDrawer.tsx",
  "OverviewView.tsx",
  "TopologyView.tsx",
  "DevicesView.tsx",
  "IncidentsView.tsx",
  "SecurityView.tsx",
  "OptimizeView.tsx",
  "LogsMcpView.tsx",
];

export const TOKEN_TO_DESIGN_JSON_SLUG = {
  "--nl-canvas": "obsidian-canvas",
  "--nl-console": "console-well",
  "--nl-slate": "rack-slate",
  "--nl-chassis": "chassis-zinc",
  "--nl-hairline": "hairline-zinc",
  "--nl-bezel": "bezel-zinc",
  "--nl-muted": "muted-ash",
  "--nl-silver": "secondary-silver",
  "--nl-white": "instrument-white",
  "--nl-emerald": "signal-emerald",
  "--nl-phosphor": "phosphor-emerald",
  "--nl-sky": "fiber-sky",
  "--nl-amber": "alert-amber",
  "--nl-rose": "fault-rose",
  "--nl-violet": "mesh-violet",
};

const TOKENS_BEGIN = "<!-- BEGIN GENERATED:TOKENS -->";
const TOKENS_END = "<!-- END GENERATED:TOKENS -->";
const PROPS_BEGIN = "<!-- BEGIN GENERATED:PROPS -->";
const PROPS_END = "<!-- END GENERATED:PROPS -->";

/** Extract all CSS custom properties declared inside :root { ... }. */
export function extractCssTokens(cssText) {
  const rootMatch = cssText.match(/:root\s*\{([\s\S]*?)\}/);
  if (!rootMatch) {
    throw new Error("Could not locate :root block in frontend/src/index.css");
  }
  const body = rootMatch[1];
  const tokens = [];
  const rawMap = new Map();
  const re = /(--[a-z0-9-]+)\s*:\s*([^;]+);/gi;
  let match;
  while ((match = re.exec(body)) !== null) {
    const name = match[1].trim();
    const value = match[2].trim();
    rawMap.set(name, value);
    tokens.push({ name, value });
  }
  return tokens.map((tok) => {
    const aliasMatch = tok.value.match(/^var\((--[a-z0-9-]+)\)$/i);
    const resolved = aliasMatch && rawMap.has(aliasMatch[1]) ? rawMap.get(aliasMatch[1]) : tok.value;
    return {
      name: tok.name,
      value: tok.value,
      resolved,
      slug: TOKEN_TO_DESIGN_JSON_SLUG[tok.name] ?? null,
    };
  });
}

/** Verify 1:1 case-insensitive hex parity between --nl-* CSS tokens and .impeccable/design.json. */
export function checkDesignJsonParity(tokens, designJson) {
  const colorMeta = designJson?.extensions?.colorMeta;
  if (!colorMeta || typeof colorMeta !== "object") {
    return ["Missing extensions.colorMeta in .impeccable/design.json"];
  }
  const tokenMap = new Map(tokens.map((t) => [t.name, t.resolved]));
  const errors = [];
  for (const [cssVar, slug] of Object.entries(TOKEN_TO_DESIGN_JSON_SLUG)) {
    const cssVal = tokenMap.get(cssVar);
    const jsonVal = colorMeta[slug]?.canonical;
    if (!cssVal) {
      errors.push(`Missing CSS token ${cssVar} in frontend/src/index.css`);
      continue;
    }
    if (!jsonVal) {
      errors.push(`Missing colorMeta.${slug}.canonical in .impeccable/design.json`);
      continue;
    }
    if (cssVal.toLowerCase() !== jsonVal.toLowerCase()) {
      errors.push(
        `Token drift: ${cssVar} is ${cssVal} in index.css, but .impeccable/design.json colorMeta.${slug}.canonical is ${jsonVal}`,
      );
    }
  }
  return errors;
}

/** Extract exported union/primitive type aliases from frontend/src/types.ts. */
export function extractTypeAliases(typesText) {
  const aliases = new Map();
  const re = /export\s+type\s+([A-Za-z0-9_]+)\s*=\s*([^;]+);/g;
  let match;
  while ((match = re.exec(typesText)) !== null) {
    const name = match[1].trim();
    const rhs = match[2].replace(/\s+/g, " ").trim();
    aliases.set(name, rhs);
  }
  return aliases;
}

/** Resolve known union type aliases inline so DESIGN.md is self-contained. */
export function resolveInlineTypes(typeExpr, aliases) {
  let out = typeExpr.replace(/\s+/g, " ").trim();
  for (const [name, definition] of aliases.entries()) {
    const wordRe = new RegExp(`\\b${name}\\b`, "g");
    out = out.replace(wordRe, definition);
  }
  return out;
}

/** Find balanced brace block starting at openBraceIdx. */
function readBalancedBlock(text, openBraceIdx) {
  let depth = 0;
  for (let i = openBraceIdx; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === "{") depth += 1;
    else if (ch === "}") {
      depth -= 1;
      if (depth === 0) return text.slice(openBraceIdx + 1, i);
    }
  }
  throw new Error("Unbalanced brace block while parsing component source");
}

/** Parse prop declarations from an interface or inline object type body. */
function parsePropDeclarations(body, aliases) {
  const props = [];
  const lines = body
    .split(/\r?\n|;/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("//") && !l.startsWith("/*"));

  for (const line of lines) {
    const m = line.match(/^([A-Za-z0-9_]+)(\?)?\s*:\s*(.+?)(?:;|\s*)$/);
    if (!m) continue;
    const propName = m[1];
    const optional = Boolean(m[2]);
    const rawType = m[3].replace(/;$/, "").trim();
    props.push({
      name: propName,
      optional,
      type: resolveInlineTypes(rawType, aliases),
    });
  }
  return props;
}

/** Extract destructured default values from function parameters: `{ a = 1, b = "x" }`. */
function parseDestructuredDefaults(destructureBody) {
  const defaults = new Map();
  let current = "";
  let depth = 0;
  const parts = [];
  for (const ch of destructureBody) {
    if (ch === "(" || ch === "{" || ch === "[") depth += 1;
    else if (ch === ")" || ch === "}" || ch === "]") depth -= 1;
    if (ch === "," && depth === 0) {
      parts.push(current.trim());
      current = "";
    } else {
      current += ch;
    }
  }
  if (current.trim()) parts.push(current.trim());

  for (const part of parts) {
    const eqIdx = part.indexOf("=");
    if (eqIdx === -1) continue;
    const lhs = part.slice(0, eqIdx).trim().split(":")[0].trim();
    const rhs = part.slice(eqIdx + 1).replace(/\s+/g, " ").trim();
    if (lhs) defaults.set(lhs, rhs);
  }
  return defaults;
}

/** Extract exported React components and their props from a single .tsx source string. */
export function extractComponentFileProps(fileName, sourceText, aliases) {
  const interfaces = new Map();
  const ifaceRe = /interface\s+([A-Za-z0-9_]+)\s*\{/g;
  let im;
  while ((im = ifaceRe.exec(sourceText)) !== null) {
    const openIdx = sourceText.indexOf("{", im.index);
    interfaces.set(im[1], readBalancedBlock(sourceText, openIdx));
  }

  const results = [];
  const fnRe = /export\s+function\s+([A-Z][A-Za-z0-9_]*)\s*\(/g;
  let fm;
  while ((fm = fnRe.exec(sourceText)) !== null) {
    const compName = fm[1];
    const openParen = sourceText.indexOf("(", fm.index);
    // Find matching closing paren of function parameter list
    let pDepth = 0;
    let closeParen = -1;
    for (let i = openParen; i < sourceText.length; i += 1) {
      if (sourceText[i] === "(") pDepth += 1;
      else if (sourceText[i] === ")") {
        pDepth -= 1;
        if (pDepth === 0) {
          closeParen = i;
          break;
        }
      }
    }
    if (closeParen === -1) continue;
    const paramText = sourceText.slice(openParen + 1, closeParen).trim();
    if (!paramText) {
      results.push({ component: compName, source: fileName, props: [] });
      continue;
    }

    let defaults = new Map();
    let typePart = paramText;
    if (paramText.startsWith("{")) {
      const destructured = readBalancedBlock(paramText, 0);
      defaults = parseDestructuredDefaults(destructured);
      const afterDestructure = paramText.slice(destructured.length + 2).trim();
      typePart = afterDestructure.startsWith(":") ? afterDestructure.slice(1).trim() : "";
    } else if (paramText.includes(":")) {
      typePart = paramText.slice(paramText.indexOf(":") + 1).trim();
    }

    let propBody = "";
    if (typePart.startsWith("{")) {
      propBody = readBalancedBlock(typePart, 0);
    } else if (interfaces.has(typePart)) {
      propBody = interfaces.get(typePart);
    }

    const parsedProps = parsePropDeclarations(propBody, aliases).map((p) => ({
      ...p,
      defaultValue: defaults.get(p.name) ?? "—",
    }));
    results.push({ component: compName, source: fileName, props: parsedProps });
  }
  return results;
}

function escapeCell(text) {
  return String(text).replace(/\|/g, "\\|").replace(/\n/g, " ");
}

export function renderTokensMarkdown(tokens, designJson) {
  const colorMeta = designJson?.extensions?.colorMeta ?? {};
  const lines = [
    "| CSS Token | Value | Resolved / Role | `.impeccable/design.json` Slug |",
    "| :--- | :--- | :--- | :--- |",
  ];
  for (const tok of tokens) {
    const role = tok.slug && colorMeta[tok.slug]?.role ? `${tok.resolved} (${colorMeta[tok.slug].role})` : tok.resolved;
    const slugCell = tok.slug ? `\`${tok.slug}\`` : "alias";
    lines.push(`| \`${tok.name}\` | \`${escapeCell(tok.value)}\` | \`${escapeCell(role)}\` | ${slugCell} |`);
  }
  return lines.join("\n");
}

export function renderPropsMarkdown(componentRecords) {
  const lines = [
    "| Component | Source | Prop | Type | Required | Default |",
    "| :--- | :--- | :--- | :--- | :---: | :--- |",
  ];
  for (const rec of componentRecords) {
    for (const p of rec.props) {
      const req = p.optional || p.defaultValue !== "—" ? "No" : "Yes";
      const def = p.defaultValue === "—" ? "—" : `\`${escapeCell(p.defaultValue)}\``;
      lines.push(
        `| \`${rec.component}\` | \`${rec.source}\` | \`${p.name}\` | \`${escapeCell(p.type)}\` | ${req} | ${def} |`,
      );
    }
  }
  return lines.join("\n");
}

export function injectGeneratedBlocks(markdown, tokensMd, propsMd) {
  const replaceBlock = (text, begin, end, content) => {
    const startIdx = text.indexOf(begin);
    const endIdx = text.indexOf(end);
    if (startIdx === -1 || endIdx === -1 || endIdx < startIdx) {
      throw new Error(`Missing marker pair ${begin} ... ${end} in DESIGN.md`);
    }
    return `${text.slice(0, startIdx + begin.length)}\n${content}\n${text.slice(endIdx)}`;
  };
  let updated = replaceBlock(markdown, TOKENS_BEGIN, TOKENS_END, tokensMd);
  updated = replaceBlock(updated, PROPS_BEGIN, PROPS_END, propsMd);
  return updated;
}

export function generateDesignDocs(rootDir = ROOT_DIR) {
  const cssPath = path.join(rootDir, "frontend/src/index.css");
  const designJsonPath = path.join(rootDir, ".impeccable/design.json");
  const typesPath = path.join(rootDir, "frontend/src/types.ts");
  const componentsDir = path.join(rootDir, "frontend/src/components");
  const designMdPath = path.join(rootDir, "DESIGN.md");

  const cssText = fs.readFileSync(cssPath, "utf8");
  const tokens = extractCssTokens(cssText);

  let designJson = null;
  if (fs.existsSync(designJsonPath)) {
    designJson = JSON.parse(fs.readFileSync(designJsonPath, "utf8"));
    const parityErrors = checkDesignJsonParity(tokens, designJson);
    if (parityErrors.length > 0) {
      throw new Error(`Design token parity check failed:\n- ${parityErrors.join("\n- ")}`);
    }
  }

  const typesText = fs.readFileSync(typesPath, "utf8");
  const aliases = extractTypeAliases(typesText);

  const componentRecords = [];
  for (const fileName of COMPONENT_ORDER) {
    const filePath = path.join(componentsDir, fileName);
    const src = fs.readFileSync(filePath, "utf8");
    componentRecords.push(...extractComponentFileProps(fileName, src, aliases));
  }

  const tokensMd = renderTokensMarkdown(tokens, designJson);
  const propsMd = renderPropsMarkdown(componentRecords);
  const currentMd = fs.readFileSync(designMdPath, "utf8");
  const nextMd = injectGeneratedBlocks(currentMd, tokensMd, propsMd);

  return {
    designMdPath,
    currentMd,
    nextMd,
    tokenCount: tokens.length,
    componentCount: componentRecords.length,
    propCount: componentRecords.reduce((sum, r) => sum + r.props.length, 0),
  };
}

function main() {
  const checkMode = process.argv.includes("--check");
  const start = performance.now();
  const result = generateDesignDocs(ROOT_DIR);
  const elapsedMs = (performance.now() - start).toFixed(1);

  if (checkMode) {
    if (result.currentMd !== result.nextMd) {
      console.error(
        `ERROR: DESIGN.md is out of sync with frontend/src/index.css or frontend/src/components/*.tsx (${elapsedMs}ms).`,
      );
      console.error("Run `node scripts/gen-design-docs.mjs` to regenerate.");
      process.exit(1);
    }
    console.log(
      `OK: DESIGN.md in sync (${result.tokenCount} tokens, ${result.componentCount} components, ${result.propCount} props in ${elapsedMs}ms).`,
    );
    return;
  }

  fs.writeFileSync(result.designMdPath, result.nextMd, "utf8");
  console.log(
    `Updated DESIGN.md (${result.tokenCount} tokens, ${result.componentCount} components, ${result.propCount} props in ${elapsedMs}ms).`,
  );
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
