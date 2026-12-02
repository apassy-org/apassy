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
// The pseudo-classes these sheets use on buttons, for a button state.
const PSEUDO = {
  ":hover": (s) => s.hover, ":disabled": (s) => s.disabled, ":not(:disabled)": (s) => !s.disabled, ":focus-visible": (s) => s.focus,
};
// The value of `name` for a button with `classes` in a state (hover, disabled, focus):
// an !important declaration wins, then the most specific matching rule, then the later
// one. Specificity: classes and pseudo-classes (`:not(x)` counts as x), then the type.
function computed(css, name, { classes, hover = false, disabled = false, focus = false }) {
  const state = { hover, disabled, focus };
  let best = null, bestRank = [-1, -1, -1];
  for (const [list, body] of rules(css)) {
    const value = declaration(body, name);
    if (!value) continue;
    for (const selector of list.split(",").map((s) => s.trim())) {
      const m = /^(button)?((?:\.[\w-]+)*)((?::not\(:[\w-]+\)|:[\w-]+)*)$/.exec(selector);
      if (!m || (!m[1] && !m[2])) continue;
      const needs = (m[2].match(/\.[\w-]+/g) || []).map((c) => c.slice(1));
      const pseudos = m[3].match(/:not\(:[\w-]+\)|:[\w-]+/g) || [];
      if (!needs.every((c) => classes.includes(c)) || !pseudos.every((p) => PSEUDO[p]?.(state))) continue;
      const rank = [/!important/.test(value) ? 1 : 0, needs.length + pseudos.length, m[1] ? 1 : 0];
      const wins = rank.findIndex((v, i) => v !== bestRank[i]);
      if (wins === -1 || rank[wins] > bestRank[wins]) { best = value; bestRank = rank; }
    }
  }
  return best;
}
// The background of the panel's or banner's own surface.
const surface = (sheet) => declaration(/(?:^|\})section\{([^}]*)\}/.exec(sheet)[1], "background");
const panelCss = () => /const css = `([^`]*)`/.exec(extensionSource("login-suggestions.js"))[1];
const bannerCss = () => /el\("style", `([^`]*)`\)/.exec(extensionSource("login-save.js"))[1];

for (const [name, css] of [["save banner", bannerCss]]) {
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

for (const [name, css] of [["save banner", bannerCss]]) {
  test(`${name}: hovering a disabled primary keeps its fill`, () => {
    for (const theme of ["light", "dark"]) {
      const fill = (state) => pick(computed(css(), "background", { classes: ["primary"], ...state }), theme);
      assert.equal(fill({ disabled: true, hover: true }), fill({ disabled: true }), theme);
      assert.equal(fill({ disabled: true }), "#0066d6", theme);
    }
  });
  test(`${name}: the focus ring of the primary is offset and contrasts with its fill and the surface`, () => {
    const sheet = css(), state = { classes: ["primary"], focus: true };
    const offset = parseFloat(computed(sheet, "outline-offset", state));
    assert.ok(offset > 0, `outline-offset ${offset}`);
    for (const theme of ["light", "dark"]) {
      const ring = pick(computed(sheet, "outline-color", state) || computed(sheet, "outline", state), theme);
      const fill = pick(computed(sheet, "background", state), theme), page = pick(surface(sheet), theme);
      // WCAG 1.4.11: 3:1 for a focus indicator against what is next to it.
      for (const [what, against] of [["fill", fill], ["surface", page]]) {
        assert.ok(contrast(ring, against) >= 3, `${theme}: ring ${ring} on ${what} ${against}: ${contrast(ring, against).toFixed(2)}:1`);
      }
    }
  });
}

test("popup: the .action focus ring is offset and contrasts with the fill and the surface", () => {
  const css = extensionSource("popup.css");
  const vars = (block) => Object.fromEntries([...block.matchAll(/(--[\w-]+)\s*:\s*(#[0-9a-f]{3,6})/gi)].map((m) => [m[1], m[2]]));
  const light = vars(/:root\s*\{([^}]*)\}/.exec(css)[1]);
  const dark = { ...light, ...vars(/prefers-color-scheme:\s*dark\)\s*\{\s*:root\s*\{([^}]*)\}/.exec(css)[1]) };
  const block = (selector) => new RegExp(`(?:^|\\n)${selector.replace(/[.:()]/g, "\\$&")}\\s*\\{([^}]*)\\}`).exec(css)?.[1]?.replace(/\n/g, "") || "";
  assert.ok(parseFloat(/outline-offset:\s*([\d.]+)px/.exec(block("button:focus-visible,\ninput:focus-visible") || css)[1]) > 0);
  const ring = /outline-color:\s*var\((--[\w-]+)\)/.exec(block(".action:focus-visible"))?.[1];
  assert.ok(ring, "the .action focus ring has its own colour");
  for (const theme of [light, dark]) {
    for (const against of [theme["--action"], theme["--surface"]]) {
      assert.ok(contrast(theme[ring], against) >= 3, `${theme[ring]} on ${against}`);
    }
  }
});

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

// The field menu: the tokens of the approved design (light / dark), and AA for every
// text on its fill, the highlighted row included; 3:1 for the focus ring and icons.
function menuTokens() {
  const block = /\.menu,\.launcher\{([^}]*)\}/.exec(panelCss())[1];
  return Object.fromEntries([...block.matchAll(/--([\w-]+):light-dark\(([^,()]+(?:\([^)]*\))?),([^,()]+(?:\([^)]*\))?)\)/g)]
    .map(([, name, light, dark]) => [name, { light: light.trim(), dark: dark.trim() }]));
}
test("field menu: the tokens are the approved ones", () => {
  const tokens = menuTokens();
  const want = { surface: ["#ffffff", "#2b2b2e"], label: ["#1d1d1f", "#f5f5f7"], secondary: ["#6e6e73", "#a1a1a6"],
    accent: ["#0066d6", "#4f9dff"], hover: ["#eaf2fd", "#33425c"], sep: ["rgba(0,0,0,.09)", "rgba(255,255,255,.1)"],
    ok: ["#1e7f38", "#4cd471"], err: ["#c0261c", "#ff7066"], warn: ["#9a5b00", "#ffb340"] };
  for (const [name, [light, dark]] of Object.entries(want)) assert.deepEqual(tokens[name], { light, dark }, name);
});
test("field menu: text, highlighted rows, the focus ring and the icons keep their contrast in both themes", () => {
  const tokens = menuTokens();
  for (const theme of ["light", "dark"]) {
    const t = (name) => tokens[name][theme];
    const pairs = [
      ["label on the menu", t("label"), t("surface"), 4.5],
      ["label on a highlighted row", t("label"), t("hover"), 4.5],
      ["secondary on the menu", t("secondary"), t("surface"), 4.5],
      ["secondary on a highlighted row", t("secondary-sel"), t("hover"), 4.5],
      ["accent row on the menu", t("accent"), t("surface"), 4.5],
      ["accent row highlighted", t("accent-sel"), t("hover"), 4.5],
      ["focus ring on a highlighted row", t("accent"), t("hover"), 3],
      ["focus ring on the menu", t("accent"), t("surface"), 3],
      ["ok icon", t("ok"), t("surface"), 3],
      ["error icon", t("err"), t("surface"), 3],
      ["warning icon", t("warn"), t("surface"), 3],
    ];
    for (const [what, fg, bg, min] of pairs) {
      assert.ok(contrast(fg, bg) >= min, `${theme}: ${what}: ${fg} on ${bg}: ${contrast(fg, bg).toFixed(2)}:1`);
    }
  }
  // Highlighted rows really use the stronger tones, and the focus ring is the accent.
  const sheet = panelCss();
  assert.match(sheet, /\.row\.sel \.s,[^{]*\{color:var\(--secondary-sel\)!important\}/);
  assert.match(sheet, /\.row\.sel\.act \.t,[^{]*\{color:var\(--accent-sel\)!important\}/);
  assert.match(sheet, /\.row\.sel,button\.row:hover\{background:var\(--hover\)!important\}/);
  assert.match(sheet, /button\.row:focus-visible\{outline:2px solid var\(--accent\)!important;outline-offset:-2px!important\}/);
  // Letter avatars: white on each colour.
  const avatars = JSON.parse(/const AVATARS = (\[[^\]]*\]);/.exec(extensionSource("login-suggestions.js"))[1]);
  for (const color of avatars) assert.ok(contrast("#ffffff", color) >= 4.5, color);
});
test("field menu: the page cannot restyle the host, the menu or the text of its rows", () => {
  const sheet = panelCss();
  const host = /:host\{([^}]*)\}/.exec(sheet)[1];
  assert.match(host, /^all:initial!important;/, "the host resets every property, beating the page's important rules");
  for (const property of ["position", "font", "color"]) assert.match(host, new RegExp(`(^|;)${property}:[^;]*!important`), property);
  const block = (selector) => new RegExp(`(?:^|\\})${selector.replace(/[.*,()]/g, "\\$&")}\\{([^}]*)\\}`).exec(sheet)?.[1] || "";
  const hardened = block(".menu,.menu *,.launcher");
  for (const property of ["opacity:1", "filter:none", "letter-spacing:normal", "text-indent:0", "-webkit-text-fill-color:currentcolor"]) {
    assert.ok(hardened.includes(`${property}!important`), property);
  }
  assert.match(block(".menu"), /font:13px[^;]*!important/);
  assert.match(block(".menu"), /color:var\(--label\)!important/);
  assert.match(block(".menu"), /background:var\(--surface\)!important/);
  const row = block(".row");
  for (const property of ["font-family", "font-size:13px", "color"]) assert.match(row, new RegExp(`(^|;)${property}[^;]*!important`), property);
});

test("popup rows: secondary text, highlighted rows and the focus ring keep their contrast", () => {
  const css = extensionSource("popup.css");
  const vars = (block) => Object.fromEntries([...block.matchAll(/(--[\w-]+)\s*:\s*(#[0-9a-f]{3,6})/gi)].map((m) => [m[1], m[2]]));
  const light = vars(/:root\s*\{([^}]*)\}/.exec(css)[1]);
  const dark = { ...light, ...vars(/prefers-color-scheme:\s*dark\)\s*\{\s*:root\s*\{([^}]*)\}/.exec(css)[1]) };
  for (const theme of [light, dark]) {
    for (const [fg, bg, min] of [["--text", "--row-hover", 4.5], ["--row-secondary", "--surface", 4.5], ["--row-secondary-sel", "--row-hover", 4.5],
      ["--row-accent", "--row-hover", 3], ["--row-accent", "--surface", 3]]) {
      assert.ok(contrast(theme[fg], theme[bg]) >= min, `${fg} on ${bg}: ${theme[fg]} on ${theme[bg]}`);
    }
  }
});
