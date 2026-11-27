"use strict";

const $ = (sel, el = document) => el.querySelector(sel);
const TOKEN = $('meta[name="token"]').content;
const KINDS = {
  private_key: "Private key", public_key: "Public key", config: "Config",
  known_hosts: "Known hosts", authorized_keys: "Authorized keys", other: "Other file",
};
const ACTIONS = { restore: "Restore", skip: "Skip", overwrite: "Replace", merge: "Merge lines" };
const STATUS = { new: "Not on this computer yet", identical: "Already identical", differs: "Differs from the file here" };
let info = {};

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v == null) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) {
    if (kid == null || kid === false) continue;
    el.append(kid.nodeType ? kid : document.createTextNode(kid));
  }
  return el;
}

async function api(path, body) {
  const opts = { headers: { "X-Token": TOKEN } };
  if (body !== undefined) {
    opts.method = "POST";
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(path, opts);
  if (!res.ok) {
    let msg = res.statusText;
    try { msg = (await res.json()).error || msg; } catch (e) { /* keep status text */ }
    throw new Error(msg);
  }
  return res;
}

function say(sel, text, kind) {
  const el = $(sel);
  el.textContent = text || "";
  el.className = "msg" + (kind ? " " + kind : "");
}

function fmtSize(n) {
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
  return (n / 1024 / 1024).toFixed(1) + " MB";
}

function defaultName() {
  const d = new Date();
  const p = (n) => String(n).padStart(2, "0");
  return "ssh-backup-" + info.host + "-" + d.getFullYear() + p(d.getMonth() + 1) + p(d.getDate());
}

function cleanName(value) {
  const base = value.replace(/[\\/:*?"<>|\u0000-\u001f]/g, "").trim()
    .replace(/\.sshbak$/i, "").replace(/^\.+/, "").replace(/[. ]+$/, "");
  return (base || defaultName().replace(/[\\/:*?"<>|\u0000-\u001f\s]/g, "")) + ".sshbak";
}

function passphraseText(f) {
  if (f.kind !== "private_key" || f.passphrase == null) return "";
  return f.passphrase ? "Protected by a passphrase" : "No passphrase";
}

async function busy(btn, fn) {
  btn.disabled = true;
  try { await fn(); } finally { btn.disabled = false; }
}

/* ------------------------------------------------------------------ tabs */

document.querySelectorAll(".mode").forEach((b) => b.addEventListener("click", () => {
  document.querySelectorAll(".mode").forEach((x) => x.classList.toggle("on", x === b));
  $("#tab-backup").hidden = b.dataset.tab !== "backup";
  $("#tab-restore").hidden = b.dataset.tab !== "restore";
}));

/* ---------------------------------------------------------------- backup */

let bFiles = [];
let bSel = new Set();

function renderBackup() {
  const box = $("#b-list");
  box.replaceChildren();
  if (!bFiles.length) {
    box.append(h("div", { class: "list" }, h("div", { class: "empty" }, "No files found. Check the folder path and scan again.")));
    renderBackupNote();
    return;
  }
  const count = h("span", {});
  const all = h("input", {
    type: "checkbox", "aria-label": "Select all files",
    onchange: (e) => {
      bSel = e.target.checked ? new Set(bFiles.map((f) => f.path)) : new Set();
      renderBackup();
    },
  });
  all.checked = bSel.size === bFiles.length;
  count.textContent = bSel.size + " of " + bFiles.length + " files selected";
  const list = h("div", { class: "list" }, h("div", { class: "list-head" }, h("label", {}, all, " Select all"), count));
  for (const f of bFiles) {
    const cb = h("input", {
      type: "checkbox", "aria-label": f.path,
      onchange: (e) => {
        e.target.checked ? bSel.add(f.path) : bSel.delete(f.path);
        renderBackup();
      },
    });
    cb.checked = bSel.has(f.path);
    const pp = passphraseText(f);
    list.append(h("label", { class: "item k-" + f.kind },
      cb,
      h("span", { class: "name" }, f.path, pp ? h("span", { class: "sub" }, pp) : null),
      h("span", { class: "kind" }, KINDS[f.kind] || f.kind),
      h("span", { class: "size" }, fmtSize(f.size))));
  }
  box.append(list);
  renderBackupNote();
}

function selectedHasPrivate() {
  return bFiles.some((f) => bSel.has(f.path) && f.kind === "private_key");
}

function renderBackupNote() {
  const box = $("#b-note");
  box.replaceChildren();
  if (selectedHasPrivate() && !$("#b-pw").value && !info.password_file) {
    box.append(h("div", { class: "note" }, "Private keys are selected and no password is set. Anyone who gets the backup file could use your keys."));
  }
}

async function scan() {
  say("#b-msg", "");
  try {
    const d = await (await api("/api/scan?dir=" + encodeURIComponent($("#b-dir").value.trim()))).json();
    bFiles = d.files;
    bSel = new Set(d.files.map((f) => f.path));
    $("#b-dir").value = d.dir;
  } catch (e) {
    bFiles = [];
    bSel = new Set();
    say("#b-msg", e.message, "err");
  }
  renderBackup();
}

$("#b-scan").addEventListener("click", scan);
$("#b-dir").addEventListener("keydown", (e) => { if (e.key === "Enter") scan(); });
/* Rough, conservative estimate for typed passwords. Generated passphrases show exact bits. */
function estimateBits(pw) {
  let bits = 0;
  const seen = new Set();
  for (const t of pw.match(/[A-Za-z]+|[^A-Za-z]/g) || []) {
    if (/^[A-Za-z]+$/.test(t)) {
      if (/^[A-Za-z]?[a-z]+$/.test(t)) bits += Math.min(13, 2.6 * t.length) + 2 * Math.max(0, t.length - 10);
      else bits += 5.2 * t.length;
    } else {
      bits += seen.has(t) ? 1 : 5;
    }
    seen.add(t);
  }
  return bits;
}

function rate(bits) {
  if (bits >= 75) return ["Strong", "strong"];
  if (bits >= 60) return ["Good", "good"];
  if (bits >= 40) return ["Fair", "fair"];
  return ["Weak", "weak"];
}

let gen = null; // { value, words, bits } while the field still holds the generated passphrase

function updateMeter() {
  const pw = $("#b-pw").value;
  const box = $("#b-meter");
  box.hidden = !pw;
  if (!pw) return;
  const exact = gen && gen.value === pw;
  const bits = exact ? gen.bits : estimateBits(pw);
  const [label, cls] = rate(bits);
  box.className = "meter " + cls;
  $("#b-bar").style.width = Math.min(100, (bits / 90) * 100) + "%";
  $("#b-meter-text").textContent = label + (exact
    ? ", " + bits + " bits from " + gen.words + " random words"
    : ", estimated " + Math.round(bits) + " bits");
}

function setPwType(type) {
  $("#b-pw").type = type;
  $("#b-pw2").type = type;
  $("#b-show").textContent = type === "text" ? "Hide" : "Show";
}

$("#b-pw").addEventListener("input", () => { renderBackupNote(); updateMeter(); });
$("#b-show").addEventListener("click", () => setPwType($("#b-pw").type === "password" ? "text" : "password"));

$("#b-gen").addEventListener("click", async () => {
  try {
    const d = await (await api("/api/passphrase?words=" + $("#b-words").value)).json();
    gen = { value: d.passphrase, words: d.words, bits: d.bits };
    $("#b-pw").value = d.passphrase;
    $("#b-pw2").value = d.passphrase;
    setPwType("text");
    $("#b-copy").hidden = false;
    $("#b-gen-note").hidden = false;
    renderBackupNote();
    updateMeter();
  } catch (e) {
    say("#b-msg", e.message, "err");
  }
});

$("#b-copy").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText($("#b-pw").value);
    $("#b-copy").textContent = "Copied";
    setTimeout(() => { $("#b-copy").textContent = "Copy"; }, 1500);
  } catch (e) {
    $("#b-pw").select();
    say("#b-msg", "Copy is blocked here. The passphrase is selected, press Ctrl+C.", "err");
  }
});

$("#b-go").addEventListener("click", (ev) => busy(ev.target, async () => {
  say("#b-msg", "");
  const pw = $("#b-pw").value;
  if (pw !== $("#b-pw2").value) return say("#b-msg", "The passwords do not match.", "err");
  if (pw && pw.length < 10) return say("#b-msg", "Use a password of at least 10 characters.", "err");
  const files = [...bSel];
  if (!files.length) return say("#b-msg", "Select at least one file.", "err");
  if (!pw && !info.password_file && selectedHasPrivate() && !confirm("Create the backup without a password? Your private keys will be stored unencrypted.")) return;
  try {
    const res = await api("/api/backup", { dir: $("#b-dir").value.trim(), files, password: pw });
    const blob = await res.blob();
    const name = cleanName($("#b-name").value);
    const a = h("a", { href: URL.createObjectURL(blob), download: name });
    document.body.append(a);
    a.click();
    a.remove();
    const encrypted = Boolean(pw || info.password_file);
    say("#b-msg", "Created " + name + " with " + files.length + " files" +
      (encrypted ? (pw ? ", encrypted." : ", encrypted using password.txt.") : "."), "ok");
  } catch (e) {
    say("#b-msg", e.message, "err");
  }
}));

/* --------------------------------------------------------------- restore */

let rData = null;
let rItems = [];
let rPlan = {};

function readB64(file) {
  return new Promise((resolve, reject) => {
    const fr = new FileReader();
    fr.onload = () => resolve(String(fr.result).split(",")[1] || "");
    fr.onerror = () => reject(new Error("Could not read the file."));
    fr.readAsDataURL(file);
  });
}

async function loadFile(file) {
  if (!file) return;
  say("#r-top-msg", "");
  try {
    rData = await readB64(file);
  } catch (e) {
    return say("#r-top-msg", e.message, "err");
  }
  $("#r-drop-main").textContent = file.name;
  $("#r-drop-sub").textContent = fmtSize(file.size) + ". Choose another file to replace it.";
  $("#r-pw").value = "";
  await inspect();
}

async function inspect() {
  say("#r-top-msg", "");
  say("#r-msg", "");
  $("#r-result").replaceChildren();
  try {
    const d = await (await api("/api/inspect", {
      data: rData, password: $("#r-pw").value, dir: $("#r-dir").value.trim(),
    })).json();
    if (d.needs_password) {
      $("#r-unlock").hidden = false;
      $("#r-body").hidden = true;
      $("#r-pw").focus();
      return;
    }
    $("#r-unlock").hidden = true;
    $("#r-body").hidden = false;
    rItems = d.files;
    rPlan = {};
    rItems.forEach((f) => { rPlan[f.path] = f.default; });
    renderSource(d.source);
    renderRestore();
  } catch (e) {
    if (info.password_file) $("#r-unlock").hidden = false;
    say("#r-top-msg", e.message, "err");
  }
}

function renderSource(src) {
  const box = $("#r-source");
  box.replaceChildren();
  const when = src.created ? new Date(src.created).toLocaleString() : "unknown date";
  box.append(h("div", { class: "note info" },
    "Created on " + src.source_os + " by " + src.source_user + " (" + src.source_host + "), " + when + ". "
    + (src.source_os !== info.os
      ? "Line endings, file permissions and key paths are adapted for " + info.os + "."
      : "File permissions are set the way SSH expects.")));
}

function renderRestore() {
  const box = $("#r-list");
  box.replaceChildren();
  const list = h("div", { class: "list" }, h("div", { class: "list-head" },
    h("span", {}, rItems.length + " files in this backup"), h("span", {}, "Action")));
  for (const f of rItems) {
    const subs = [h("span", { class: "sub status " + f.status }, STATUS[f.status])];
    if (f.path_fixes) subs.push(h("span", { class: "sub" }, f.path_fixes + " key path(s) can be adapted"));
    if (f.path_warnings) subs.push(h("span", { class: "sub warn" }, f.path_warnings + " line(s) to review after restoring"));
    const sel = h("select", {
      "aria-label": "Action for " + f.path,
      onchange: (e) => { rPlan[f.path] = e.target.value; },
    }, f.actions.map((a) => {
      const o = h("option", { value: a }, ACTIONS[a]);
      if (a === rPlan[f.path]) o.selected = true;
      return o;
    }));
    list.append(h("div", { class: "item restore k-" + f.kind },
      h("span", { class: "name" }, f.path, subs),
      h("span", { class: "kind" }, KINDS[f.kind] || f.kind),
      sel));
  }
  box.append(list);
}

function quickSet(fn) {
  rItems.forEach((f) => { rPlan[f.path] = fn(f); });
  renderRestore();
}

$("#r-q-new").addEventListener("click", () => quickSet((f) => (f.status === "new" ? "restore" : "skip")));
$("#r-q-all").addEventListener("click", () => quickSet((f) =>
  f.status === "new" ? "restore" : (f.status === "differs" ? "overwrite" : "skip")));

$("#r-file").addEventListener("change", (e) => loadFile(e.target.files[0]));
const drop = $("#r-drop");
["dragenter", "dragover"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.add("over"); }));
["dragleave", "drop"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
drop.addEventListener("drop", (e) => loadFile(e.dataTransfer.files[0]));
$("#r-open").addEventListener("click", inspect);
$("#r-pw").addEventListener("keydown", (e) => { if (e.key === "Enter") inspect(); });
$("#r-check").addEventListener("click", inspect);

$("#r-go").addEventListener("click", (ev) => busy(ev.target, async () => {
  say("#r-msg", "");
  $("#r-result").replaceChildren();
  const acting = Object.values(rPlan).filter((a) => a !== "skip");
  if (!acting.length) return say("#r-msg", "Every file is set to skip. Nothing to restore.", "err");
  if (acting.some((a) => a === "overwrite" || a === "merge")
      && !confirm("Existing files will be changed. A copy of each is saved first. Continue?")) return;
  try {
    const d = await (await api("/api/restore", {
      data: rData, password: $("#r-pw").value, dir: $("#r-dir").value.trim(),
      plan: rPlan, fix_paths: $("#r-fix").checked,
    })).json();
    renderResult(d);
    await inspect();
    renderResult(d);
  } catch (e) {
    say("#r-msg", e.message, "err");
  }
}));

function renderResult(d) {
  const done = d.results.filter((r) => r.result !== "skipped");
  const box = $("#r-result");
  box.replaceChildren();
  const res = h("div", { class: "result" }, h("h3", {}, done.length + " file(s) written to " + d.target));
  res.append(h("ul", {}, done.map((r) => h("li", {}, h("code", {}, r.path), " " + r.result))));
  if (d.safety_dir) {
    res.append(h("p", {}, "Previous versions were copied to ", h("code", {}, d.safety_dir), "."));
  }
  if (d.warnings.length) {
    res.append(h("p", {}, "Review these lines, they look specific to the old machine:"));
    res.append(h("ul", {}, d.warnings.map((w) => h("li", {}, h("code", {}, w)))));
  }
  box.append(res);
}

/* ------------------------------------------------------------------ boot */

$("#quit").addEventListener("click", async () => {
  try { await api("/api/shutdown", {}); } catch (e) { /* server closes the socket */ }
  document.body.replaceChildren(h("main", {}, h("h2", {}, "Tool stopped"), h("p", { class: "lead" }, "You can close this tab.")));
});

(async function init() {
  try {
    info = await (await api("/api/info")).json();
  } catch (e) {
    return say("#b-msg", e.message, "err");
  }
  $("#machine").append(
    ...[["System", info.os], ["User", info.user], [info.local ? "Computer" : "Server", info.host]].map(([k, v]) =>
      h("div", {}, h("dt", {}, k), h("dd", {}, v))));
  if (!info.local) $("#quit").hidden = true;
  $("#b-dir").value = info.default_dir;
  $("#b-name").value = defaultName();
  $("#r-dir").value = info.default_dir;
  if (!info.encryption) {
    $("#b-pw").disabled = true;
    $("#b-pw2").disabled = true;
    $("#b-gen").disabled = true;
    $("#b-pw-help").textContent = "Encryption is unavailable because the cryptography package is not installed. Start the tool with start.sh or start.bat to set it up.";
  }
  scan();
})();
