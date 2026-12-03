// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import test from "node:test";
import assert from "node:assert/strict";

test("dashboard bootstrap blocks embedded UI before loading the app", async t => {
  const originals = ["document", "window"].map(name => [
    name, Object.getOwnPropertyDescriptor(globalThis, name)
  ]);
  t.after(() => {
    for (const [name, descriptor] of originals) {
      if (descriptor) Object.defineProperty(globalThis, name, descriptor);
      else delete globalThis[name];
    }
  });

  const notices = [];
  Object.defineProperty(globalThis, "window", {
    configurable: true,
    value: { top: {}, self: {} }
  });
  Object.defineProperty(globalThis, "document", {
    configurable: true,
    value: {
      createElement(tagName) {
        return { tagName, textContent: "" };
      },
      body: {
        replaceChildren(...children) {
          notices.push(...children);
        }
      }
    }
  });

  await import(`../../web/ui/app.js?embedded-test=${Date.now()}`);

  assert.deepEqual(notices, [{
    tagName: "p",
    textContent: "This dashboard cannot be embedded. Open it in a separate tab."
  }]);
});
