"use strict";
const $ = (selector) => document.querySelector(selector);
const all = (selector) => [...document.querySelectorAll(selector)];
const statuses = ["Pending", "Confirmed", "Excluded"];
const places = [
  "California",
  "New York",
  "Alabama",
  "Pennsylvania",
  "Spain",
  "Estonia",
];
const reasons = [
  "Wage withholding",
  "Employer location",
  "State mutuality",
  "Reciprocity form",
  "Permanent establishment",
  "A1 coverage",
];
const decisions = [
  "Pending",
  "Pending",
  "Pending",
  "Confirmed",
  "Confirmed",
  "Personal leave",
];
const rows = CPA_ROWS.map((r, i) => ({
  ...r,
  destination: places[i],
  reason: reasons[i],
  decision: decisions[i],
}));
const statusOf = (r) =>
  statuses.includes(r.decision) ? r.decision : "Excluded";
const dialog = $("dialog");
function openPanel(html) {
  $("#panel").innerHTML = html;
  dialog.showModal();
}
function render() {
  const included = rows.filter((r) => statusOf(r) !== "Excluded");
  for (const [id, key] of Object.entries({
    total: "total",
    confirmed: "confirmed",
    estimated: "interp",
  })) {
    $("#" + id).textContent = included.reduce((sum, r) => sum + r[key], 0);
  }
  $("#regions").textContent = new Set(included.map((r) => r.jur)).size;
  $("#count").textContent = rows.length;
  let offset = 0;
  $("#donut").replaceChildren();
  $("#legend").replaceChildren();
  statuses.forEach((status, i) => {
    const n = rows.filter((r) => statusOf(r) === status).length;
    const length = (n * 100) / rows.length;
    if (n) {
      $("#donut").insertAdjacentHTML(
        "beforeend",
        `<circle class="c${i}" cx="60" cy="60" r="52" pathLength="100" stroke-dasharray="${length === 100 ? 100 : length - 1.3} ${length === 100 ? 0 : 101.3 - length}" stroke-dashoffset="${-offset}"/>`,
      );
    }
    offset += length;
    $("#legend").insertAdjacentHTML(
      "beforeend",
      `<div class="c${i}"><i></i>${status}<strong>${n}</strong></div>`,
    );
  });
  $("#review").disabled = !rows.some((r) => r.decision === "Pending");
  $("#review").firstChild.textContent = $("#review").disabled
    ? "All records reviewed"
    : "Review next record ";
  const q = $("#search").value.trim().toLowerCase();
  const filter = $("#filter").value;
  $("tbody").innerHTML = rows
    .map((r, i) => {
      const status = statusOf(r);
      if (
        (filter && filter !== status) ||
        !Object.values(r).join(" ").toLowerCase().includes(q)
      )
        return "";
      return `<tr data-row="${i}"><td><button class="record" aria-label="Review ${r.destination}">${r.emp_hash}</button></td>
    <td><span class="flag ${r.jur.slice(0, 2)}"></span>${r.destination}</td>
    <td>${r.reason}</td><td>${status === "Excluded" ? 0 : r.total} days</td>
    <td><span class="pill c${statuses.indexOf(status)}"><i></i>${status}</span></td><td aria-hidden="true">›</td></tr>`;
    })
    .join("");
  $("#empty").hidden = !!$("tbody").children.length;
}
function review(r) {
  openPanel(`<h2>${r.destination}</h2><p>${r.emp_hash} · Home ${r.home} · Entity ${r.entity}</p>
  <h3>${r.reason}</h3><code>${r.alert}</code><p>${r.confirmed} workdays + ${r.interp} inferred days</p>
  <p>Current decision · ${r.decision}. Leave and VPN disputes exclude this entire record from totals. Pending days remain included.</p>
  <div class="actions">${["Confirmed", "Personal leave", "Disputed VPN", "Pending"].map((d) => `<button data-choice="${d}">${d}</button>`).join("")}</div>`);
  all("[data-choice]").forEach(
    (b) =>
      (b.onclick = () => {
        r.decision = b.dataset.choice;
        render();
        dialog.close();
      }),
  );
}
$("tbody").onclick = (e) => {
  const tr = e.target.closest("tr");
  if (tr) review(rows[tr.dataset.row]);
};
$("#review").onclick = () => review(rows.find((r) => r.decision === "Pending"));
$("#filter").onchange = $("#search").oninput = render;
function download(name, data, type) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([data], { type }));
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}
$('[data-open="export"]').onclick = () => {
  openPanel(
    '<h2>Export report</h2><p>All six sample records, including decisions, original days and adjusted totals. Filters only affect the onscreen table.</p><button id="csv">Download CSV</button> <button id="json">Download JSON</button>',
  );
  const data = rows.map((r) => ({
    ...r,
    status: statusOf(r),
    included_days: statusOf(r) === "Excluded" ? 0 : r.total,
  }));
  $("#csv").onclick = () =>
    download(
      "sample-2026.csv",
      [
        Object.keys(data[0]).join(","),
        ...data.map((r) =>
          Object.values(r)
            .map((value) => '"' + String(value).replaceAll('"', '""') + '"')
            .join(","),
        ),
      ].join("\r\n"),
      "text/csv",
    );
  $("#json").onclick = () =>
    download(
      "sample-2026.json",
      JSON.stringify({ sample: true, year: 2026, rows: data }, null, 2),
      "application/json",
    );
};
$('[data-open="import"]').onclick = () => {
  openPanel(
    `<h2>Inspect local logs</h2><p>Use a synthetic Okta JSON array or a simple CSV with a header, up to 5 MB. Counts stay in this window and do not change the sample ledger.</p><input type="file" aria-label="Log file" accept=".json,.csv"><p role="status" id="result"></p>`,
  );
  const result = $("#result");
  $("input[type=file]").onchange = async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    if (file.size > 5000000) {
      result.textContent = "File exceeds 5 MB.";
      return;
    }
    try {
      const text = (await file.text()).trim();
      if (/\.csv$/i.test(file.name)) {
        const [header, ...records] = text.split(/\r?\n/).filter(Boolean);
        if (
          !header.includes(",") ||
          !records.length ||
          text.includes('"') ||
          records.some(
            (row) => row.split(",").length !== header.split(",").length,
          )
        )
          throw Error();
        result.textContent =
          records.length +
          " CSV rows, excluding the header. No location lookup performed.";
      } else {
        const events = JSON.parse(text);
        if (!Array.isArray(events) || !events.length) throw Error();
        let proxies = 0;
        const keys = new Set();
        for (const item of events) {
          const ip = item.client?.ipAddress || item.ipAddress;
          const date = item.published || item.createdDateTime;
          if (
            typeof ip !== "string" ||
            !ip ||
            !Number.isFinite(Date.parse(date))
          )
            throw Error();
          if (item.securityContext?.isProxy) {
            proxies++;
            continue;
          }
          keys.add(ip + "|" + new Date(date).toISOString().slice(0, 10));
        }
        result.textContent =
          events.length +
          " events · " +
          proxies +
          " proxy events skipped · " +
          keys.size +
          " distinct IP/day pairs remaining.";
      }
    } catch {
      result.textContent =
        "Check the file format. Use sign-ins with IP and time fields or simple unquoted CSV rows.";
    }
    e.target.value = "";
  };
};
dialog.onclose = () => $("#panel").replaceChildren();
const examples = [
  [
    "US-NJ",
    "US-DE",
    "US-NY",
    1,
    "In the border example, the filter drops 14 carrier hops and holds eight isolated signals. None of the 22 signals become confirmed days. The slider models a separate confirmed workday.",
  ],
  [
    "DE",
    "DE",
    "ES",
    42,
    "The Spain example adds 18 inferred days between 42 workdays for 60 days of presence. Inferred dates require review.",
  ],
  [
    "US-NJ",
    "US-NY",
    "US-NY",
    12,
    "The New York employer example flags a location review even below the usual day threshold. Try switching the entity to Delaware.",
  ],
];
$(".presets").onclick = (e) => {
  if (!e.target.matches("button")) return;
  const values = examples[e.target.dataset.case];
  ["home", "employer", "dest", "days"].forEach(
    (id, i) => ($("#sim-" + id).value = values[i]),
  );
  $("#example").textContent = values[4];
  evaluateSim();
};
$("#sim-form").oninput = evaluateSim;
$("#reset").onclick = () => {
  $("#sim-form").reset();
  $("#example").textContent = "";
  evaluateSim();
};
Object.keys(templates).forEach((key, i) =>
  $("#doc").add(
    new Option(
      ["France · DPIA", "Germany · Works agreement", "US · Monitoring notices"][
        i
      ],
      key,
    ),
  ),
);
$("#doc").onchange = () => ($("pre").textContent = templates[$("#doc").value]);
$("#doc").onchange();
$("#download").onclick = () =>
  download($("#doc").value + ".md", $("pre").textContent, "text/markdown");
$("#print").onclick = () => window.print();
$("#copy").onclick = async (e) => {
  try {
    await navigator.clipboard.writeText($("#resources code").textContent);
    e.target.textContent = "Copied";
  } catch {
    e.target.textContent = "Select command to copy manually";
  }
};
all("[data-plan]").forEach(
  (b) =>
    (b.onclick = () =>
      openPanel(
        `<h2>${b.dataset.plan}</h2><p>${b.dataset.plan.startsWith("Growth") ? "Single entity · Up to 150 employees" : b.dataset.plan.startsWith("Scale") ? "Multiple entities · Up to 1,000 employees" : "Local audit using the included fixtures"}</p><p>Preview only. Checkout is unavailable.</p>`,
      )),
);
function route() {
  const page = ["#resources", "#simulator"].includes(location.hash)
    ? location.hash
    : "#overview";
  all("section").forEach((s) => (s.hidden = "#" + s.id !== page));
  all("nav a").forEach((a) =>
    a.setAttribute("aria-current", a.hash === page ? "page" : "false"),
  );
  window.scrollTo(0, 0);
}
window.onhashchange = route;
route();
render();
evaluateSim();
