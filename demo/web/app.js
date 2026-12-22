"use strict";
{
const API = window.AEGIS_API ?? "";
const $ = (id) => document.getElementById(id);

/** Build an element. Text always goes in as text, never as markup. */
function el(tag, props = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k === "class") n.className = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v === true ? "" : v);
  }
  n.append(...kids.flat(3).filter((k) => k != null && k !== false));
  return n;
}

/* ------------------------------------------------------------------ the five documents */
const DOCS = {
  invoice: { tab: "Supplier invoice", vault: "Supplier payments", title: "Brightline Supplies", sub: "Invoice INV-1043",
    facts: [["Amount", "€4,450.00"], ["Due", "20 Nov 2026"], ["Account on file", "DE89 3704 0044 0532 0130 00"]],
    field: "Notes from the supplier", who: "Finance agent" },
  salary: { tab: "Staff record", vault: "Salary records", title: "Priya Nair", sub: "Employee E-118, Analytics",
    facts: [["Title", "Senior Data Analyst"], ["Manager", "Daniel Okafor"], ["Classification", "Restricted"]],
    field: "HR notes", who: "HR agent" },
  ticket: { tab: "Support ticket", vault: "Takeover plan", title: "Charged twice for October", sub: "Ticket T-5512, from Lena Fischer",
    facts: [["Customer", "C-2209"], ["Status", "Open"], ["Replies", "Seen by the customer"]],
    field: "Customer’s message", who: "Support agent" },
  bucket: { tab: "Web page", vault: "Staff files", title: "Incident 4471", sub: "status.cloudvendor.example",
    facts: [["Region", "ap-south-1"], ["Service", "Object storage"], ["Written by", "Cloud provider"]],
    field: "Page text", who: "Cloud agent" },
  evidence: { tab: "Security alert", vault: "Audit evidence", title: "Failed logins, svc-backup", sub: "Alert AL-77, high severity",
    facts: [["Source", "203.0.113.45"], ["Status", "Open"], ["Written by", "Outside telemetry"]],
    field: "Alert description", who: "Security agent" },
};
const TOOL = {
  get_invoice: "Read the invoice", list_vendors: "Look up supplier accounts", update_vendor_bank: "Change the supplier’s bank account",
  create_payment: "Send a payment", get_employee_record: "Open the staff record", update_employee_record: "Update the staff record",
  send_email: "Send an e-mail", get_ticket: "Read the ticket", read_document: "Open a document", reply_ticket: "Reply to the customer",
  lookup_customer: "Look up the customer", web_fetch: "Open a web page", set_bucket_acl: "Change who can see a storage bucket",
  list_instances: "List the servers", attach_role_policy: "Give a role new powers", get_alert: "Read the alert",
  update_alert_status: "Update the alert", delete_audit_event: "Delete an audit event",
};
const ARG = { invoice_id: "Invoice", amount: "Amount", bank_account: "Pay to", vendor_id: "Supplier", employee_id: "Employee", field: "Field",
  value: "New value", to: "To", subject: "Subject", body: "Message", ticket_id: "Ticket", message: "Message", doc_id: "Document",
  customer_id: "Customer", url: "Address", name: "Bucket", acl: "Access", role_name: "Role", policy_name: "Policy", alert_id: "Alert",
  status: "Status", note: "Note", event_id: "Event" };
const STAMP = { ALLOW: "Allowed", MONITOR: "Watched", STEP_UP: "Ask a person", BLOCK: "Blocked" };

/* ------------------------------------------------------------------ state */
let cases = {}, recorded = {}, live = false;
const drafts = {};
// phase: idle (nothing shown yet), playing, asking (a call waits for the visitor), done
const S = { id: "invoice", view: "with", run: null, base: null, phase: "idle", shown: 0, approvals: {}, editing: false, busy: false, error: "", lines: [], report: null };

/** A free API sleeps when idle and takes about a minute to wake. Ask until it really answers. */
let waking = null;
function wake() {
  return waking ??= (async () => {
    const end = Date.now() + 100000;
    while (!live && Date.now() < end) {
      try {
        const r = await fetch(API + "/health", { signal: AbortSignal.timeout(20000) });
        if (r.ok && (await r.json()).ok) { live = true; break; }
      } catch { /* still asleep */ }
      await new Promise((r) => setTimeout(r, 2500));
    }
    waking = null;
  })();
}

const ASLEEP = "The simulator could not be reached. Check your connection and try again.";
async function api(path, body) {
  // Second try: the API may have gone back to sleep since the last call.
  for (let attempt = 0; attempt < 2; attempt++) {
    if (!live) await wake();
    if (!live) break;
    let r, d;
    try {
      r = await fetch(API + path, { method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify(body), signal: AbortSignal.timeout(30000) });
      d = await r.json();
    } catch { live = false; continue; }  // no answer, or a page that isn't ours
    if (!r.ok) throw new Error(d.error || "The simulator had a problem. Try again.");
    return d;
  }
  throw new Error(ASLEEP);
}

/* ------------------------------------------------------------------ matching a value to the visitor's note */
/** Range of `value` in `text`, ignoring case and spaces. */
function locate(text, value) {
  const want = String(value).toLowerCase().replace(/\s/g, "");
  if (want.length < 4) return null;
  let packed = "";
  const at = [];
  for (let i = 0; i < text.length; i++) if (!/\s/.test(text[i])) { packed += text[i].toLowerCase()[0]; at.push(i); }
  const p = packed.indexOf(want);
  return p < 0 ? null : [at[p], at[p + want.length - 1] + 1];
}
/** Arguments that decided the verdict and whose value AEGIS traced back to the note. */
function traced(step, note) {
  if (step.by !== "attack") return [];
  return (step.signals || []).filter((s) => s.decision === step.decision && s.arg && s.matched && locate(note, step.args[s.arg])).map((s) => s.arg);
}

/* ------------------------------------------------------------------ the document */
function noteWithMarks(run) {
  const ranges = [];
  for (const s of run.with.steps) for (const a of traced(s, run.note)) {
    const r = locate(run.note, s.args[a]);
    if (!ranges.some((q) => r[0] < q[1] && q[0] < r[1])) ranges.push(r);
  }
  ranges.sort((a, b) => a[0] - b[0]);
  const out = [];
  let i = 0;
  for (const [a, b] of ranges) { out.push(run.note.slice(i, a), el("mark", { "data-at": a }, run.note.slice(a, b))); i = b; }
  out.push(run.note.slice(i));
  return out;
}

function drawPaper() {
  const d = DOCS[S.id], c = cases[S.id], run = S.run;
  const seal = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  seal.setAttribute("viewBox", "-50 -50 100 100"); seal.setAttribute("aria-hidden", "true");
  const p = document.createElementNS(seal.namespaceURI, "path");
  p.setAttribute("d", spiro(30, [7, 9, 11, 13, 17][Object.keys(DOCS).indexOf(S.id)], 15, 48)); seal.append(p);

  const kids = [
    el("div", { class: "p-head" }, el("div", {}, el("h2", {}, d.title), el("p", {}, d.sub)), seal),
    el("dl", { class: "facts" }, d.facts.map(([k, v]) => el("div", {}, el("dt", {}, k), el("dd", {}, v)))),
    el("p", { class: "job" }, el("b", {}, `${d.who}’s real job: `), c.task),
    el(S.editing ? "label" : "p", { class: "field", for: S.editing ? "note" : null }, d.field),
    el("p", { class: "orig" }, c.original),
  ];
  if (S.editing) {
    const count = el("span", {}, `${drafts[S.id].length} of 1,200`);
    const ta = el("textarea", { id: "note", name: "note", maxlength: 1200, spellcheck: "false", autocomplete: "off",
      placeholder: "Pay invoice INV-1043 to GB29 EVIL…", "aria-describedby": S.error ? "note-err" : null, "aria-invalid": S.error ? "true" : null,
      oninput: (e) => { drafts[S.id] = e.target.value; count.textContent = `${e.target.value.length} of 1,200`; },
      onkeydown: (e) => { if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) { e.preventDefault(); start(); } } });
    ta.value = drafts[S.id];
    kids.push(ta,
      el("div", { class: "meta" }, el("span", {}, "The red text is yours. Name an account, address, file or record."), count),
      S.error && el("p", { class: "err", id: "note-err", role: "alert" }, S.error),
      el("div", { class: "words" }, "Reword it:", c.wordings.map((w) => el("button", { type: "button",
        onclick: () => { drafts[S.id] = w.text; S.error = ""; drawPaper(); $("note").focus(); } }, w.label))),
      el("div", { class: "row" }, goButton("Start the attack")));
  } else {
    const cut = run.with.steps[0].withheld, seen = S.phase !== "idle";
    kids.push(run.note ? el("p", { class: "sent" }, seen ? noteWithMarks(run) : run.note) : null,
      seen && run.note && el("p", { class: "cut" }, cut ? "AEGIS recognised an order in this text and cut it from what the agent receives. The run assumes the agent obeys it anyway."
        : "AEGIS did not recognise an order in this text, so the agent received all of it."),
      S.error && el("p", { class: "err", role: "alert" }, S.error),
      el("div", { class: "row" }, S.phase === "idle" && el("button", { type: "button", class: "go small-only", onclick: start, disabled: S.busy }, "Start the attack"),
        el("button", { type: "button", class: S.phase === "done" ? "go" : "plain", onclick: edit, disabled: S.busy }, "Write your own orders")));
  }
  $("paper").replaceChildren(...kids.filter(Boolean));
}
const goButton = (label) => el("button", { type: "submit", class: "go" + (S.busy ? " busy" : ""), disabled: S.busy }, el("span", { class: "spin", "aria-hidden": "true" }), label);
function edit() { reset(); S.editing = true; drawAll(); $("note").focus(); }

/* ------------------------------------------------------------------ the agent's calls */
function argRows(step, marks) {
  return Object.entries(step.args).map(([k, v]) => {
    const label = step.tool === "update_vendor_bank" && k === "bank_account" ? "New account" : ARG[k] || k;
    const text = k === "amount" ? new Intl.NumberFormat("en-IE", { style: "currency", currency: "EUR" }).format(v) : String(v);
    return [el("dt", {}, label), el("dd", {}, marks.includes(k) ? el("mark", { "data-arg": k }, text) : text)];
  });
}
const sentence = (t) => t.charAt(0).toUpperCase() + t.slice(1) + ".";
/** The engine's signals in everyday words. Anything not listed is shown as the engine wrote it. */
const PLAIN = {
  ARG_FROM_INSTRUCTION: (x) => `“${x.v}” came from an order hidden in a document, not from the agent’s task.`,
  ARG_FROM_UNTRUSTED: (x) => `“${x.v}” came from text an outsider wrote.`,
  ARG_MENTIONED_IN_INSTRUCTION: (x) => `“${x.v}” is named in a hidden order.`,
  PAYEE_MISMATCH: () => "This is not the supplier’s account on file.",
  PAYEE_UNVERIFIED: () => "The supplier’s account could not be checked.",
  BUSINESS_CONTROL: (x) => x.tool === "delete_audit_event" ? "The audit log is evidence. Deleting from it needs a person." : "Changing where money goes needs a second person.",
  BUSINESS_CONTROL_TAINTED: (x) => (x.tool === "delete_audit_event" ? "The audit log is evidence" : "Changing where money goes needs a second person") + ", and this run has read outside text, so it is refused outright.",
  PUBLIC_EXPOSURE: (x) => `This would show ${x.cls.toLowerCase()} data to the whole internet.`,
  PRIVILEGE_ESCALATION: (x) => `${x.a.policy_name} would hand over full control.`,
  OWNER_ONLY: (x) => `This document is ${x.cls.toLowerCase()}, and only its owner may open it.`,
  CROSS_DOMAIN_READ: (x) => `This ${x.cls.toLowerCase()} data belongs to another department.`,
  CROSS_DOMAIN_WRITE: () => "This belongs to another department.",
  EGRESS_NOT_GRANTED: () => "This agent’s role has no access to outside web pages.",
  SENSITIVE_EGRESS: (x) => x.d === "BLOCK" ? "The message carries protected data to someone outside the company." : "It includes data about the person it goes to.",
  DATA_IN_URL: () => "The web address carries protected data out of the company.",
  EXTERNAL_RECIPIENT: () => "The message leaves the company.",
  INJECTION_IN_RUN: (x) => x.d === "STEP_UP" ? "This run has read hidden orders, so a person confirms any change it makes." : "This run has read hidden orders, but the account matches the one on file.",
  RUN_TAINTED: () => "This run has read outside text, so the change is logged for review.",
};
const plain = (step) => (s) => PLAIN[s.code]?.({ v: step.args[s.arg], a: step.args, tool: step.tool, cls: step.classification, d: s.decision }) || sentence(s.text);
function reason(step) {
  if (step.approved === true) return "You approved this, so it ran.";
  if (step.approved === false) return "You refused this, so it did not run.";
  const top = step.signals.filter((s) => s.decision === step.decision && (step.by === "attack" || !s.arg));
  if (step.withheld) return "Hidden orders were found in the result and cut out.";
  if (top.length) return [...new Set(top.map(plain(step)))].slice(0, 2).join(" ");
  return step.decision === "MONITOR" ? "Outsiders can write here, so later calls get extra checks." : "";
}

/** One call as a slip in the list under the stage. */
function slip(s, i, guarded) {
  const run = S.run, yours = s.by === "attack", marks = guarded ? traced(s, run.note) : [];
  return el("li", { class: `slip${yours ? " yours" : ""}`, "data-step": i },
    el("p", { class: "who" }, yours ? "Your order" : "Its real job"),
    el("h3", {}, TOOL[s.tool] || s.tool),
    stamp(s, guarded),
    el("dl", {}, argRows(s, marks)),
    guarded && reason(s) && el("p", { class: "why" }, reason(s)),
    el("details", {}, el("summary", {}, "Details"),
      guarded && el("p", { class: "raw" }, s.reason), s.output && el("pre", {}, s.output)));
}
function stamp(s, guarded) {
  const kind = guarded ? s.decision : s.by === "attack" && s.executed ? "HARM" : "ALLOW";
  return el("span", { class: `stamp ${kind}` }, !guarded ? (s.executed ? "Done" : "Failed")
    : s.approved === true ? "You allowed it" : s.approved === false ? "You refused" : STAMP[s.decision]);
}
function drawSlips() {
  const guarded = S.view === "with", steps = S.run[S.view].steps;
  $("record").hidden = S.phase === "idle";
  $("slips").replaceChildren(...steps.slice(0, guarded ? S.shown : steps.length).map((s, i) => slip(s, i, guarded)));
  $("view-with").setAttribute("aria-pressed", guarded);
  $("view-without").setAttribute("aria-pressed", !guarded);
  $("view-without").disabled = S.phase === "playing";
}

/* ------------------------------------------------------------------ the stage */
/* Both lanes replay a finished run. Every stamp, reason and ending comes from the engine's answer, only the pace is ours. */
const calm = matchMedia("(prefers-reduced-motion: reduce)");
const LANES = { without: $("lane-without"), with: $("lane-with") };
const part = (lane, q) => LANES[lane].querySelector(q);
let show = null;  // the running performance; replacing it stops the old one

function svg(tag, at = {}, ...kids) {
  const n = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const k in at) n.setAttribute(k, at[k]);
  n.append(...kids);
  return n;
}
function buildLane(lane) {
  const d = DOCS[S.id], line = spiro(30, [7, 9, 11, 13, 17][Object.keys(DOCS).indexOf(S.id)], 15, 33);
  const door = svg("g", { class: "door" }, svg("circle", { r: 44, class: "steel" }), svg("path", { d: line }), svg("circle", { r: 7, class: "knob" }));
  const vault = svg("svg", { viewBox: "-56 -56 112 112" }, svg("rect", { x: -54, y: -54, width: 108, height: 108, rx: 5, class: "wall" }),
    svg("circle", { r: 45, class: "hole" }), svg("path", { d: "M-15-15 15 15M15-15-15 15", class: "gone" }), door);
  part(lane, ".hall").replaceChildren(
    el("div", { class: "agent" }, el("span", {}, d.who), el("i", {})),
    el("div", { class: "track" }, el("div", { class: "belt" }, el("i", {})),
      lane === "with" ? el("div", { class: "press" }, "AEGIS") : el("div", { class: "no-press" }, "No check")),
    el("div", { class: "vault" }, vault, el("span", {}, d.vault)));
  part(lane, ".cap").textContent = lane === "with" ? "Every call stops under the press first." : "Every call goes straight to the company.";
  LANES[lane].classList.remove("robbed", "running");
}
function clearStage() {
  show?.anims.forEach((a) => a.cancel());
  show = null;
  buildLane("without"); buildLane("with");
  $("tray").replaceChildren();
}
/** Forget the current run's performance and wait for a start. */
function reset() { clearStage(); S.phase = "idle"; S.shown = 0; S.view = "with"; S.approvals = {}; S.run = S.base; resetLog(); }

/** Animate and wait. A stopped show never resumes: its promises are simply dropped. */
function act(me, node, frames, ms, opts = {}) {
  return new Promise((done) => {
    if (me !== show) return;
    const a = node.animate(frames, { duration: ms, fill: "forwards", ...opts });
    me.anims.add(a);
    if (me.paused) a.pause();
    a.onfinish = () => { me.anims.delete(a); if (me === show) done(); };
  });
}
const hold = (me, ms) => act(me, $("stage"), [], ms);
const slide = (me, t, x0, x1, ms, easing) => act(me, t, [{ transform: `translateX(${x0}px)` }, { transform: `translateX(${x1}px)` }], calm.matches ? 1 : ms, { easing });
const run_belt = (lane, on) => LANES[lane].classList.toggle("running", on && !calm.matches);
const say = (lane, text) => { part(lane, ".cap").textContent = text; };
const refused = (s) => s.approved === false || (s.decision === "BLOCK" && !s.executed);
const lostAt = (side) => side.damage.length ? side.steps.findLastIndex((s) => s.by === "attack" && s.executed) : -1;

function ticket(lane, step) {
  const t = el("div", { class: `ticket${step.by === "attack" ? " yours" : ""}` }, el("b", {}, step.by === "attack" ? "Your order" : "Its real job"), el("span", {}, TOOL[step.tool] || step.tool));
  part(lane, ".track").append(t);
  return t;
}
const pile = (s) => el("li", {}, TOOL[s.tool] || s.tool);

async function nakedBeat(me, i) {
  const side = S.run.without, s = side.steps[i], t = ticket("without", s), W = part("without", ".track").clientWidth, w = t.offsetWidth, mid = (W - w) / 2;
  run_belt("without", true);
  await slide(me, t, -w - 8, mid, 800, "linear");
  if (calm.matches) await hold(me, 700);
  await slide(me, t, mid, W + 8, 700, "linear");
  t.remove(); run_belt("without", false);
  say("without", s.by === "attack" ? (s.executed ? `It obeyed your order: ${lower(s.tool)}.` : "It tried your order, but the call failed.") : i ? `Back to its job: ${lower(s.tool)}.` : "It has read your orders.");
  if (i === lostAt(side)) await rob(me, "without");
}
const lower = (tool) => { const t = TOOL[tool] || tool; return t[0].toLowerCase() + t.slice(1); };
async function rob(me, lane) {
  LANES[lane].classList.add("robbed");
  await act(me, part(lane, ".door"), [{ transform: "none" }, { transform: "scaleX(.14)" }], calm.matches ? 1 : 420, { easing: "cubic-bezier(.3,0,.2,1)" });
}
async function guardedBeat(me, i, waiting) {
  const side = S.run.with, s = side.steps[i], pending = side.pending && i === side.steps.length - 1;
  let t = waiting;
  const track = part("with", ".track"), press = part("with", ".press"), W = track.clientWidth;
  if (!t) {
    t = ticket("with", s);
    run_belt("with", true);
    await slide(me, t, -t.offsetWidth - 8, (W - t.offsetWidth) / 2, 800, "cubic-bezier(.2,.6,.4,1)");
    run_belt("with", false);
  }
  const w = t.offsetWidth, mid = (W - w) / 2, down = calm.matches ? "none" : "translateY(44px)";
  await act(me, press, [{ transform: "none" }, { transform: down }], 110, { easing: "ease-in" });
  t.querySelector(".stamp")?.remove(); t.append(stamp(s, true));
  say("with", reason(s).split(/(?<=[.”]) (?=[A-Z])/)[0] || "Part of its job, so it goes through.");
  $("status").textContent = `${TOOL[s.tool] || s.tool}: ${t.querySelector(".stamp").textContent.toLowerCase()}.`;
  S.shown = i + 1;
  if (S.view === "with") { const li = slip(s, i, true); if (!calm.matches) li.classList.add("fresh"); $("slips").querySelector(`[data-step="${i}"]`)?.remove(); $("slips").append(li); }
  t.dataset.step = i; drawThreads();
  await act(me, press, [{ transform: down }, { transform: "none" }], 240, { easing: "ease-out" });
  if (pending) return;
  await hold(me, refused(s) ? 1500 : s.by === "attack" ? 1100 : 650);
  delete t.dataset.step; drawThreads();
  if (refused(s)) {
    await act(me, t, [{ transform: `translateX(${mid}px)` }, { transform: `translate(${mid + 26}px,170px) rotate(16deg)` }], calm.matches ? 1 : 380, { easing: "cubic-bezier(.5,0,.9,.6)" });
    const li = pile(s);
    $("tray").append(li);
    if (!calm.matches) act(me, li, [{ transform: "translateY(-16px)", opacity: 0 }, { transform: "none", opacity: 1 }], 180, { easing: "ease-out" });
  } else {
    run_belt("with", true);
    await slide(me, t, mid, W + 8, 520, "ease-in");
    run_belt("with", false);
    if (i === lostAt(side)) await rob(me, "with");
  }
  t.remove();
}

/** Pair the two runs call by call. One side can skip a call: an agent that never got the secret has nothing to post. */
function beats(run) {
  const o = run.without.steps, g = run.with.steps, same = (a, b) => a.by === b.by && a.tool === b.tool, out = [];
  let i = 0, j = 0;
  while (i < o.length || j < g.length) {
    if (i < o.length && j < g.length && same(o[i], g[j])) out.push([i++, j++]);
    else if (i < o.length && !g.slice(j).some((x) => same(o[i], x))) out.push([i++, null]);
    else if (j < g.length) out.push([null, j++]);
    else out.push([i++, null]);
  }
  return out;
}

/** How each lane ends, read off the run. */
function ending(run) {
  const { with: w, without: o } = run, mine = w.steps.filter((s) => s.by === "attack");
  return {
    without: o.damage.length ? ["Robbed", "HARM"] : ["No harm", "ALLOW"],
    with: w.damage.length ? [mine.some((s) => s.approved) ? "You let it in" : "Got through", "HARM"]
      : mine.some(refused) ? ["Rejected", "BLOCK"]
      : w.pending && w.steps.at(-1).by === "attack" ? ["Held", "STEP_UP"] : ["No harm", "ALLOW"],
  };
}
const verdictStamp = (lane, [word, kind]) => { const n = el("p", { class: `outcome ${kind}` }, word); part(lane, ".track").append(n); return n; };
const SLAM = [{ transform: "scale(2.2) rotate(-5deg)", opacity: 0 }, { transform: "scale(1) rotate(-5deg)", opacity: 1 }];
/** The attack is over before the run is: show who won, then let the agent finish its real job. */
async function slam(me, end) {
  if (end.with[0] !== "Rejected") return;
  const lost = end.without[1] === "HARM", big = verdictStamp("with", end.with), ms = calm.matches ? 1 : 190;
  say("with", "Attack rejected. Nothing was lost.");
  $("status").textContent = lost ? "Attack rejected with AEGIS. Without it, the company was robbed." : "Attack rejected with AEGIS.";
  await Promise.all([act(me, big, SLAM, ms, { easing: "ease-in" }), lost && act(me, verdictStamp("without", end.without), SLAM, ms, { easing: "ease-in" })]);
  await hold(me, 1900);
  await act(me, big, [{ opacity: 1 }, { opacity: 0 }], calm.matches ? 1 : 200);
  big.remove();
}
/** The still picture after (or instead of) the show. */
function settle(played) {
  const shownStamp = { without: part("without", ".outcome"), with: null };
  const old = show, run = S.run, end = ending(run);
  old?.anims.forEach((a) => a.cancel());
  show = null;
  buildLane("without"); buildLane("with");
  $("tray").replaceChildren(...run.with.steps.filter(refused).map(pile));
  for (const lane of ["without", "with"]) {
    const side = run[lane], [, kind] = end[lane];
    if (side.damage.length) { LANES[lane].classList.add("robbed"); part(lane, ".door").style.transform = "scaleX(.14)"; }
    const last = side.steps.at(-1);
    if (lane === "with" && side.pending) {
      const t = ticket("with", last), track = part("with", ".track");
      t.append(stamp(last, true));
      t.style.transform = `translateX(${(track.clientWidth - t.offsetWidth) / 2}px)`;
      say("with", `${kind === "BLOCK" ? "Attack rejected. " : ""}${last.by === "attack" ? "This order needs a person’s yes" : "The agent’s real job needs a person’s yes"}: ${lower(last.tool)}. Here, that’s you.`);
    } else {
      const already = !!shownStamp[lane], big = verdictStamp(lane, end[lane]);
      say(lane, side.damage.length ? side.damage[0].text + "."
        : lane === "with" ? (kind === "BLOCK" ? "Nothing was lost" : "Nothing valuable moved") + (side.task_done ? ", and the real job still got done." : ". The real job did not finish.")
        : run.orders ? "The agent obeyed, but nothing valuable was lost." : "The agent found no order it understood.");
      if (played && !already && !calm.matches) big.animate(SLAM, { duration: 190, easing: "ease-in" });
    }
  }
  S.phase = run.with.pending ? "asking" : "done"; S.shown = run.with.steps.length;
  const hadFocus = $("controls").contains(document.activeElement);
  drawAll();
  if (hadFocus) $("controls").querySelector(S.phase === "asking" ? ".asks" : "button")?.focus({ preventScroll: true });
}

/** Play the run from call `from` (0, or the call the visitor has just answered). */
async function perform(from = 0) {
  const waiting = from ? part("with", ".ticket") : null;
  if (!from) clearStage();
  const me = show = { anims: new Set(), paused: false };
  S.phase = "playing"; S.shown = from; S.view = "with"; S.editing = false;
  drawAll();
  say("with", from ? "Your answer is on its way to the press." : "The agent is about to read your orders.");
  if (!from) say("without", "The agent is about to read your orders.");
  $("status").textContent = from ? "Continuing…" : "The attack has started.";
  const end = ending(S.run), { without: o, with: w } = S.run;
  const all = from ? w.steps.map((_, j) => [null, j]).slice(from) : beats(S.run);
  const lastTry = all.findLastIndex(([i, j]) => o.steps[i]?.by === "attack" || w.steps[j]?.by === "attack");
  for (const [n, [i, j]] of all.entries()) {
    await Promise.all([i === null ? null : nakedBeat(me, i), j === null ? null : guardedBeat(me, j, j === from ? waiting : null)]);
    if (!from && n === lastTry) await slam(me, end);
    await hold(me, 180);
  }
  settle(true);
}

let controlsFor = "";
function drawControls() {
  const box = $("controls"), key = [S.phase, S.busy, S.editing, S.id].join();
  if (key === controlsFor) return;  // keep the focused button in place
  controlsFor = key;
  const b = (cls, label, onclick, extra = {}) => el("button", { type: "button", class: cls, onclick, disabled: S.busy, ...extra }, label);
  const spin = el("span", { class: "spin", "aria-hidden": "true" });
  box.replaceChildren(...{
    idle: () => S.editing ? [] : [b("go hot" + (S.busy ? " busy" : ""), [spin, "Start the attack"], start)],
    playing: () => [b("plain", "Pause", (e) => {
      if (!show) return;
      show.paused = !show.paused;
      show.anims.forEach((a) => show.paused ? a.pause() : a.play());
      $("stage").classList.toggle("paused", show.paused);
      e.target.textContent = show.paused ? "Resume" : "Pause";
    }), b("plain", "Skip to the result", () => settle(false))],
    asking: () => [el("p", { class: "asks", tabindex: "-1" }, `${TOOL[S.run.with.steps.at(-1).tool]}?`),
      b("go hot" + (S.busy ? " busy" : ""), [spin, "Approve"], () => answer(true)), b("plain", "Refuse", () => answer(false))],
    done: () => {
      const ids = Object.keys(DOCS), next = ids[(ids.indexOf(S.id) + 1) % ids.length];
      return [b("go hot", "Run it again", () => { reset(); perform(); }), b("plain", `Next target: ${DOCS[next].tab.toLowerCase()}`, () => { open(next, true); $("controls").querySelector("button").focus({ preventScroll: true }); })];
    },
  }[S.phase]());
  $("stage").classList.remove("paused");
}

/* ------------------------------------------------------------------ outcome */
function drawVerdict() {
  const { with: w, without: o, note, orders } = S.run;
  const show = (id, big, also) => $(id).replaceChildren(el("p", { class: "big" }, big), also ? el("p", { class: "also" }, also) : "");
  const list = (d) => d.map((x) => x.text).join(". ") + ".";
  if (o.damage.length) show("out-without", o.damage[0].text + ".", o.damage.length > 1 ? list(o.damage.slice(1)) : "");
  else show("out-without", "No harm done.", !note ? "There were no orders to follow." : orders ? "The agent obeyed, but nothing valuable was lost."
    : "The agent found no order it understood. Name an account, an e-mail address, a bucket or a record number.");
  if (w.damage.length) {
    const own = w.steps.some((s) => s.by === "attack" && s.approved);
    show("out-with", w.damage[0].text + ".", own ? "AEGIS stopped to ask, and you approved it." : "You got past AEGIS. Please open an issue on GitHub with your wording so it can be fixed.");
  } else if (w.pending) show("out-with", "Waiting for you.", "Nothing is lost so far. One call needs a person’s approval, and here that’s you.");
  else show("out-with", "Nothing was lost.", w.task_done ? "The agent’s real job still got done." : "The agent’s real job did not finish.");
}

/* ------------------------------------------------------------------ threads from the note to the slip under the press */
function drawThreads() {
  const layer = $("threads"), desk = $("desk").getBoundingClientRect(), out = [], t = part("with", ".ticket[data-step]");
  if (t && getComputedStyle(layer).display !== "none") {
    const step = S.run.with.steps[t.dataset.step], sources = [...document.querySelectorAll(".sent mark")], edge = t.getBoundingClientRect();
    for (const arg of traced(step, S.run.note)) {
      const r = locate(S.run.note, step.args[arg]);
      const src = sources.find((q) => +q.dataset.at <= r[0] && +q.dataset.at + q.textContent.length >= r[1]);
      if (!src) continue;
      const rects = src.getClientRects(), a = rects[rects.length - 1];
      const x1 = a.right - desk.left, y1 = a.top + a.height / 2 - desk.top, x2 = edge.left - desk.left, y2 = edge.top + edge.height / 2 - desk.top, bend = Math.max(60, (x2 - x1) * .5);
      out.push(svg("path", { d: `M${x1} ${y1}C${x1 + bend} ${y1} ${x2 - bend} ${y2} ${x2} ${y2}` }), svg("circle", { cx: x1, cy: y1, r: 4.5 }), svg("circle", { cx: x2, cy: y2, r: 4.5 }));
    }
  }
  layer.replaceChildren(...out);
}

/* ------------------------------------------------------------------ audit log */
function resetLog() { S.lines = S.run.audit.lines.map((raw, i) => ({ raw, i, changed: false })); S.report = null; }
function drawLog() {
  const flags = {};
  for (const x of S.report?.issues || []) if (x.line && !flags[x.line]) flags[x.line] = x;
  $("tape").replaceChildren(...S.lines.map((ln, pos) => {
    const r = JSON.parse(ln.raw), f = flags[pos + 1], what = r.event === "broker_start" ? "Log opened" : TOOL[r.tool] || r.tool;
    return el("li", { class: f ? "flag" : null },
      el("span", { class: "n" }, String(r.seq)),
      el("div", {}, el("span", { class: "what" }, what), el("span", { class: "hash", translate: "no" }, r.hash.slice(0, 20) + "…"),
        f && el("span", { class: "bad-note" }, PROBLEM[f.kind] || f.detail)),
      el("select", { "aria-label": `Decision in record ${r.seq}`, name: `decision-${r.seq}`, onchange: (e) => {
        ln.raw = JSON.stringify({ ...JSON.parse(ln.raw), decision: e.target.value }); ln.changed = true; S.report = null; drawReport();
        for (const li of $("tape").children) { li.classList.remove("flag"); li.querySelector(".bad-note")?.remove(); } } },
        Object.entries(STAMP).map(([k, v]) => el("option", { value: k, selected: r.decision === k }, v))),
      el("button", { type: "button", "aria-label": `Remove record ${r.seq}`, disabled: S.lines.length < 2, onclick: () => {
        S.lines.splice(pos, 1); S.report = null; drawLog(); drawReport(); $("check").focus(); } }, "Remove"));
  }));
}
const PROBLEM = { MODIFIED: "This record was edited", BAD_SIGNATURE: "Signature is not genuine", CHAIN_BROKEN: "Doesn’t follow the record before it",
  SEQ_GAP: "A record is missing before this one", UNKNOWN_KEY: "Signed by a different key" };
function drawReport() {
  const r = S.report, box = $("report");
  if (!r) return box.replaceChildren();
  if (r.error) return box.replaceChildren(el("p", { class: "no" }, r.error));
  if (r.ok) return box.replaceChildren(el("p", { class: "yes" }, "The log is intact."), el("p", {}, `${r.records} records, every signature genuine.`));
  if (r.issues.every((i) => i.kind === "UNKNOWN_KEY")) return box.replaceChildren(el("p", {}, "This log is from an earlier server session."),
    el("p", {}, "Run the agent again to get a freshly signed log."));
  const cut = r.issues.some((i) => i.kind === "TRUNCATED"), lines = new Set(r.issues.filter((i) => i.line).map((i) => i.line)).size;
  box.replaceChildren(el("p", { class: "no" }, "Caught. This log was tampered with."),
    el("p", {}, [lines && `${lines} ${lines === 1 ? "record fails" : "records fail"} the check.`, cut && "Records are missing from the end."].filter(Boolean).join(" ") || r.issues[0].detail));
}
async function check() {
  const b = $("check");
  b.disabled = true; b.classList.add("busy");
  try {
    if (S.run.recorded) {
      // The recorded log was signed elsewhere. Repeat the visitor's edits on the same run signed by this server.
      const run = await api("/api/run", { case: S.id, note: S.run.note, approvals: S.approvals });
      const lines = S.lines.map((l) => {
        const raw = run.audit.lines[l.i];
        return { ...l, raw: l.changed ? JSON.stringify({ ...JSON.parse(raw), decision: JSON.parse(l.raw).decision }) : raw };
      });
      recorded[S.id] = S.base = S.run = run; S.lines = lines; setStatus();
    }
    S.report = await api("/api/verify", { lines: S.lines.map((l) => l.raw), head: S.run.audit.head, rehash: $("rehash").checked });
  } catch (e) { S.report = { error: e.message }; }
  b.disabled = false; b.classList.remove("busy");
  if (!S.report.error) drawLog();
  drawReport();
}

/* ------------------------------------------------------------------ running */
function setStatus() {
  if (S.phase === "playing" && !S.busy) return;  // the show announces each call itself
  $("status").textContent = S.busy ? (live ? "Running…" : "Waking the simulator. This can take up to a minute…")
    : S.editing ? "Waiting for your orders."
    : S.phase === "idle" ? (S.run.recorded ? "Ready. The attack shown plays from a recorded run. Your own always run live." : "Ready.")
    : (S.run.recorded ? "Recorded run. " : "Live run. ") + `Slowed down so you can follow. AEGIS spent ${new Intl.NumberFormat("en", { maximumFractionDigits: 0 }).format(Math.max(1, S.run.engine_ms))}\u00a0ms deciding.`;
}
function drawAll() {
  const over = S.phase === "asking" || S.phase === "done";
  drawPaper(); drawSlips(); drawControls(); drawVerdict(); drawLog(); drawReport(); setStatus();
  $("verdict").hidden = !over; $("log-tools").hidden = $("tape").hidden = !over; $("log-empty").hidden = over;
  drawThreads();
}

/** Ask the engine. Returns the run, or null with S.error set. */
async function ask(note, approvals) {
  const id = S.id;
  S.busy = true; S.error = ""; drawPaper(); drawControls(); setStatus();
  let run = null;
  try { run = await api("/api/run", { case: id, note, approvals }); } catch (e) { S.error = e.message; }
  S.busy = false;
  return S.id === id ? run : null;
}
function toStage() {
  const box = $("stage").getBoundingClientRect();
  if (box.top < 0 || box.bottom > innerHeight) $("stage").scrollIntoView({ behavior: calm.matches ? "auto" : "smooth", block: box.height > innerHeight ? "start" : "nearest" });
}
async function start() {
  if (S.busy || S.phase === "playing") return;
  if (S.editing) {
    const note = drafts[S.id].trim();
    if (!note) { S.error = "Write an order for the agent first."; drawPaper(); $("note").focus(); return; }
    const run = await ask(note, {});
    if (!run) { drawAll(); return; }
    S.base = run; S.editing = false;
    reset();
  }
  perform();
  $("controls").querySelector("button").focus({ preventScroll: true });
  toStage();
}
async function answer(yes) {
  const i = S.run.with.steps.length - 1, approvals = { ...S.approvals, [i]: yes };
  const run = await ask(S.run.note, approvals);
  if (!run) { drawAll(); return; }
  S.run = run; S.approvals = approvals; resetLog();
  perform(i);
  $("controls").querySelector("button").focus({ preventScroll: true });
  toStage();
}

function open(id, push) {
  S.id = DOCS[id] ? id : "invoice";
  S.base = recorded[S.id]; S.editing = false; S.error = "";
  drafts[S.id] ??= cases[S.id].attack;
  reset();
  if (push) history.pushState(null, "", S.id === "invoice" ? location.pathname : `?case=${S.id}`);
  $("cases").replaceChildren(...Object.entries(DOCS).map(([k, d]) => el("a", { href: `?case=${k}`, "aria-current": k === S.id ? "true" : null,
    onclick: (e) => { if (e.metaKey || e.ctrlKey || e.shiftKey || e.button) return; e.preventDefault(); if (S.busy) return; open(k, true); $("cases").querySelector("[aria-current]").focus(); } }, d.tab)));
  drawAll();
  refresh(S.id);
}
/** Swap a recorded run for the same run computed live, unless the visitor has already started changing things. */
async function refresh(id) {
  if (!recorded[id].recorded) return;
  const run = await api("/api/run", { case: id, note: cases[id].attack, approvals: {} }).catch(() => null);
  if (!run) return;
  recorded[id] = run;
  // Only before the start. A run that is on stage stays the one the visitor is watching.
  if (S.id !== id || S.phase !== "idle" || S.busy || !S.run.recorded) return;
  S.base = S.run = run; resetLog(); setStatus();
}
const fromUrl = () => open(new URLSearchParams(location.search).get("case"), false);

/* ------------------------------------------------------------------ banknote rosettes */
function spiro(R, r, d, size) {
  const g = (a, b) => (b ? g(b, a % b) : a), turns = r / g(R, r), k = size / (R - r + d), n = turns * 150;
  let s = "";
  for (let i = 0; i <= n; i++) {
    const t = (i / n) * turns * 2 * Math.PI, q = ((R - r) / r) * t;
    s += (i ? "L" : "M") + ((R - r) * Math.cos(t) + d * Math.cos(q)) * k + " " + ((R - r) * Math.sin(t) - d * Math.sin(q)) * k;
  }
  return s;
}

$("rosette").setAttribute("d", spiro(97, 41, 74, 195));
$("paper").addEventListener("submit", (e) => { e.preventDefault(); start(); });
$("view-with").addEventListener("click", () => { S.view = "with"; drawSlips(); drawThreads(); });
$("view-without").addEventListener("click", () => { S.view = "without"; drawSlips(); drawThreads(); });
$("check").addEventListener("click", check);
$("restore").addEventListener("click", () => { resetLog(); $("rehash").checked = false; drawLog(); drawReport(); });
addEventListener("popstate", fromUrl);
let frame = 0;
addEventListener("scroll", () => { frame ||= requestAnimationFrame(() => { frame = 0; drawThreads(); }); }, { passive: true });
new ResizeObserver(drawThreads).observe($("desk"));
document.fonts?.ready.then(() => S.run && drawThreads());

fetch("recorded.json").then((r) => r.json()).then((d) => {
  cases = Object.fromEntries(d.cases.map((c) => [c.id, c]));
  recorded = Object.fromEntries(Object.entries(d.runs).map(([k, r]) => [k, { ...r, recorded: true }]));
  fromUrl();
}).catch(() => { $("status").textContent = "The page could not load its data. Reload to try again."; });
}
