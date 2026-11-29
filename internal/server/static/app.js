// mangwon dashboard: table filtering. Loaded as a file (script-src 'self');
// the CSP forbids inline scripts and event-handler attributes.
"use strict";

document.addEventListener("DOMContentLoaded", () => {
  for (const input of document.querySelectorAll("input.filter[data-table]")) {
    const table = document.getElementById(input.dataset.table);
    if (!table) continue;
    const rows = Array.from(table.tBodies[0]?.rows ?? []);
    input.addEventListener("input", () => {
      const q = input.value.trim().toLowerCase();
      for (const row of rows) {
        // textContent, never innerHTML: page titles are attacker-chosen.
        row.hidden = q !== "" && !row.textContent.toLowerCase().includes(q);
      }
    });
  }
});
