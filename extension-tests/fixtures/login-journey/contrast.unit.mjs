// The primary button of the field panel, the save banner and the popup: its text
// must be readable on its fill (WCAG AA, 4.5:1) in light and dark, also on hover.
// The panel once kept its dark-theme text colour on the hover fill (1.4:1).
import assert from "node:assert/strict";
import { test } from "node:test";
import { extensionSource } from "./mini-dom.mjs";

function luminance(hex) {
  const value = hex.replace("#", "");
  const full = value.length === 3 ? [...value].map((c) => c + c).join("") : value;
  const [r, g, b] = [0, 2, 4].map((i) => parseInt(full.slice(i, i + 2), 16) / 255)
    .map((c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
function contrast(a, b) {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}
// light-dark(a, b) for one theme, or a plain colour.
const pick = (value, theme) => {
  const m = /light-dark\(\s*(#[0-9a-f]{3,6})\s*,\s*(#[0-9a-f]{3,6})\s*\)/i.exec(value);
  return m ? m[theme === "light" ? 1 : 2] : /#[0-9a-f]{3,6}/i.exec(value)?.[0];
};
// The rules of a minified stylesheet, as [selector, declarations].
const rules = (css) => [...css.matchAll(/([^{}]+)\{([^{}]*)\}/g)].map(([, selector, body]) => [selector.trim(), body]);
const declaration = (body, name) => new RegExp(`(?:^|;)\\s*${name}\\s*:\\s*([^;]+)`).exec(body)?.[1];
// Specificity of the few selectors these sheets use: classes and pseudo-classes, then tags.
const specificity = (selector) => [
  (selector.match(/[.:][\w-]+/g) || []).length,
  (selector.match(/(?:^|[\s>+~])[a-z]+/gi) || []).length,
];
// The value of `name` for a button with `classes`, hovered or not: the most specific
// matching rule wins, then the later one.
function computed(css, name, { classes, hover }) {
  let best = null, bestRank = [-1, -1], index = 0;
  for (const [list, body] of rules(css)) {
    index++;
    const value = declaration(body, name);
    if (!value) continue;
    for (const selector of list.split(",").map((s) => s.trim())) {
      const m = /^(button)?((?:\.[\w-]+)*)((?::hover)?)$/.exec(selector);
      if (!m || (!m[1] && !m[2])) continue;
      const needs = (m[2].match(/\.[\w-]+/g) || []).map((c) => c.slice(1));
      if (!needs.every((c) => classes.includes(c)) || (m[3] && !hover)) continue;
      const rank = specificity(selector);
      if (rank[0] > bestRank[0] || (rank[0] === bestRank[0] && rank[1] >= bestRank[1])) { best = value; bestRank = rank; }
    }
  }
  return best;
}
const panelCss = () => /const css = `([^`]*)`/.exec(extensionSource("login-suggestions.js"))[1];
const bannerCss = () => /el\("style", `([^`]*)`\)/.exec(extensionSource("login-save.js"))[1];

for (const [name, css] of [["field panel", panelCss], ["save banner", bannerCss]]) {
  for (const theme of ["light", "dark"]) {
    for (const hover of [false, true]) {
      test(`${name}: primary text on its fill, ${theme}${hover ? ", hover" : ""}`, () => {
        const sheet = css();
        const fill = pick(computed(sheet, "background", { classes: ["primary"], hover }), theme);
        const text = pick(computed(sheet, "color", { classes: ["primary"], hover }), theme);
        assert.ok(fill && text, `${fill} ${text}`);
        const ratio = contrast(fill, text);
        assert.ok(ratio >= 4.5, `${text} on ${fill}: ${ratio.toFixed(2)}:1`);
      });
    }
  }
}

test("popup: the .action button text on its fill, light, dark and hover", () => {
  const css = extensionSource("popup.css");
  const vars = (block) => Object.fromEntries([...block.matchAll(/(--[\w-]+)\s*:\s*(#[0-9a-f]{3,6})/gi)].map((m) => [m[1], m[2]]));
  const light = vars(/:root\s*\{([^}]*)\}/.exec(css)[1]);
  const dark = { ...light, ...vars(/prefers-color-scheme:\s*dark\)\s*\{\s*:root\s*\{([^}]*)\}/.exec(css)[1]) };
  const rule = (selector) => new RegExp(`(?:^|\\n)${selector.replace(/[.:()]/g, "\\$&")}\\s*\\{([^}]*)\\}`).exec(css)?.[1] || "";
  const ref = (body, name) => /var\((--[\w-]+)\)/.exec(declaration(body.replace(/\n/g, ""), name) || "")?.[1];
  const action = rule(".action"), hover = rule(".action:hover:not(:disabled)");
  for (const theme of [light, dark]) {
    for (const body of [action, hover]) {
      const fill = theme[ref(body, "background")], text = theme[ref(action, "color")];
      assert.ok(fill && text, `${fill} ${text}`);
      assert.ok(contrast(fill, text) >= 4.5, `${text} on ${fill}: ${contrast(fill, text).toFixed(2)}:1`);
    }
  }
});

test("the contrast check itself: the old dark hover pair fails, white on the fill passes", () => {
  assert.ok(contrast("#303c50", "#10233a") < 2);
  assert.ok(contrast("#0066d6", "#ffffff") >= 4.5);
  assert.ok(contrast("#0052ad", "#ffffff") >= 4.5);
});
