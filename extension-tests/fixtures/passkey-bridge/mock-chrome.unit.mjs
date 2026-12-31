// Unit checks of `flush` in mock-chrome.mjs: what a test may expect after it.
//
//   node --test fixtures/passkey-bridge/*.unit.mjs        (from extension-tests/)

import assert from "node:assert/strict";
import { test } from "node:test";
import { flush, trackedCrypto } from "./mock-chrome.mjs";

const turn = () => new Promise((resolve) => setImmediate(resolve));

// A WebCrypto call that takes `turns` turns, and then two turns until its message arrives.
async function answerAfter(turns) {
  const { subtle } = trackedCrypto({
    digest: async () => { for (let i = 0; i < turns; i += 1) await turn(); },
  });
  const received = [];
  const work = (async () => {
    await subtle.digest();
    await turn();
    await turn();
    received.push("answer");
  })();
  await flush();
  const seen = [...received];
  await work;
  return seen;
}

test("flush waits for the callbacks of a WebCrypto call that ends in any of its turns", async () => {
  for (let turns = 0; turns <= 45; turns += 1) {
    assert.deepEqual(await answerAfter(turns), ["answer"], `the call took ${turns} turns`);
  }
});

test("flush waits for a second WebCrypto call that starts when the first one ends", async () => {
  const { subtle } = trackedCrypto({
    digest: async () => { for (let i = 0; i < 19; i += 1) await turn(); },
  });
  let done = false;
  const work = (async () => {
    await subtle.digest();
    await turn();
    await subtle.digest();
    await turn();
    done = true;
  })();
  await flush();
  assert.equal(done, true);
  await work;
});
