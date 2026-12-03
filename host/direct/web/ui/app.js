// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
if (window.top === window.self) {
  await import("./dashboard-app.js");
} else {
  const notice = document.createElement("p");
  notice.textContent = "This dashboard cannot be embedded. Open it in a separate tab.";
  document.body.replaceChildren(notice);
}
