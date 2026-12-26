// Roswell VPN Gateway. The only script the web interface has.
// It does two small things; every page works without it.
// A field marked data-refresh makes its form redraw when it changes, so
// that the fields depending on it (the Local Address list under the
// Outside Interface) follow at once. Without this script the "Update"
// button beside the field does the same.
document.addEventListener("change", function (event) {
  var field = event.target;
  if (!field.matches("[data-refresh]") || !field.form) { return; }
  var action = document.createElement("input");
  action.type = "hidden";
  action.name = "action";
  action.value = "refresh";
  field.form.appendChild(action);
  field.form.submit();
});
// A switch marked data-submit takes effect when it is moved (D234): its
// form is sent at once. Without this script the "Apply" button beside it
// does the same.
document.addEventListener("change", function (event) {
  var field = event.target;
  if (field.matches && field.matches("[data-submit]") && field.form) { field.form.submit(); }
});
document.documentElement.classList.add("js");

// The tabs of a form (the VPN Connection) change what is shown without
// asking the gateway. Every part of the form is in the page all the time,
// so nothing typed is lost. Without this script a tab is a button that
// sends the form and gets it back with that tab open.
function showTab(tab) {
  var want = tab.getAttribute("data-tab");
  tab.form.querySelectorAll("[data-panel]").forEach(function (panel) {
    panel.hidden = panel.getAttribute("data-panel") !== want;
  });
  tab.form.querySelectorAll("button[data-tab]").forEach(function (other) {
    if (other === tab) { other.setAttribute("aria-current", "page"); } else { other.removeAttribute("aria-current"); }
  });
  if (tab.form.elements.tab) { tab.form.elements.tab.value = want; }
}
document.addEventListener("click", function (event) {
  var tab = event.target.closest ? event.target.closest("button[data-tab]") : null;
  if (!tab || !tab.form) { return; }
  event.preventDefault();
  showTab(tab);
});

// A branch of the menu that was folded stays folded on the next page,
// unless the page shown is inside it. Without this script every branch is
// open on every page.
(function () {
  var store;
  try { store = window.localStorage; } catch (e) { return; }
  if (!store) { return; }
  document.querySelectorAll("details[data-menu]").forEach(function (branch) {
    var key = "menu-folded-" + branch.getAttribute("data-menu");
    if (store.getItem(key) === "1" && !branch.querySelector("[aria-current]")) { branch.open = false; }
    branch.addEventListener("toggle", function () {
      if (branch.open) { store.removeItem(key); } else { store.setItem(key, "1"); }
    });
  });
})();

// The list box: a line per entry, and signs at its top to add a line, and
// to delete the selected line or move it up or down. The selected line is
// the one last clicked or typed in. Without this script the signs are
// hidden and the box still works: it ends in one empty line, and a line
// that is emptied is an entry removed.
function listBoxSelect(row) {
  var rows = row.parentNode;
  Array.prototype.forEach.call(rows.children, function (other) {
    other.classList.toggle("sel", other === row);
  });
}
document.addEventListener("focusin", function (event) {
  var row = event.target.closest ? event.target.closest("[data-listbox] .lb-row") : null;
  if (row) { listBoxSelect(row); }
});
document.addEventListener("click", function (event) {
  var button = event.target.closest ? event.target.closest("button[data-lb]") : null;
  if (!button) {
    // A click anywhere in a line selects it.
    var clicked = event.target.closest ? event.target.closest("[data-listbox] .lb-row") : null;
    if (clicked) {
      listBoxSelect(clicked);
      if (event.target === clicked) { clicked.querySelector("input").focus(); }
    }
    return;
  }
  var box = button.closest("[data-listbox]");
  if (!box) { return; }
  var rows = box.querySelector(".lb-rows");
  var what = button.getAttribute("data-lb");
  var row = rows.querySelector(".lb-row.sel");
  function newRow() {
    var fresh = document.createElement("div");
    fresh.className = "lb-row";
    var field = document.createElement("input");
    field.type = "text";
    field.name = box.getAttribute("data-name");
    field.spellcheck = false;
    field.setAttribute("autocapitalize", "none");
    field.setAttribute("autocomplete", "off");
    fresh.appendChild(field);
    return fresh;
  }
  function choose(target) {
    listBoxSelect(target);
    target.querySelector("input").focus();
  }
  if (what === "add") {
    // An empty line that is there already is the one to type in.
    var last = rows.lastElementChild;
    if (!last || last.querySelector("input").value.trim() !== "") {
      last = newRow();
      rows.appendChild(last);
    }
    choose(last);
  } else if (!row) {
    return;
  } else if (what === "del") {
    var next = row.nextElementSibling || row.previousElementSibling;
    rows.removeChild(row);
    if (!next) {
      next = newRow();
      rows.appendChild(next);
    }
    choose(next);
  } else if (what === "up" && row.previousElementSibling) {
    rows.insertBefore(row, row.previousElementSibling);
    choose(row);
  } else if (what === "down" && row.nextElementSibling) {
    rows.insertBefore(row.nextElementSibling, row);
    choose(row);
  }
});

// The filter box of the Overview narrows every list on the page as it is
// typed in: a line stays when each word typed is somewhere in it, in a
// field that shows or in its tags or comment. Without this script the box
// is sent to the gateway, which gives the page back narrowed the same way.
document.addEventListener("input", function (event) {
  var box = event.target;
  if (!box.matches || !box.matches("[data-filter]")) { return; }
  var words = box.value.toLowerCase().split(/\s+/).filter(Boolean);
  document.querySelectorAll("tr[data-find]").forEach(function (row) {
    var text = row.getAttribute("data-find");
    row.hidden = !words.every(function (word) { return text.indexOf(word) >= 0; });
  });
});

// A field that hangs on another is shown only while that one is set.
function dependents(form) {
  form.querySelectorAll("[data-when]").forEach(function (box) {
    var on = form.elements[box.getAttribute("data-when")];
    if (!on) { return; }
    if (on.length && !on.tagName) { on = on[0]; }
    box.hidden = on.type === "checkbox" ? !on.checked : (on.value || "") === "";
  });
}
document.addEventListener("change", function (event) {
  if (event.target && event.target.form) { dependents(event.target.form); }
});
document.addEventListener("input", function (event) {
  if (event.target && event.target.form) { dependents(event.target.form); }
});
document.querySelectorAll("form").forEach(dependents);

// A list marked data-seg, with few and short choices, is shown as a row of
// buttons, every choice at once. The list stays in the form and carries
// the value; a button sets it. Without this script the list is used.
function segments(root) {
  // Marked lists, and every other list of a form that has two to four
  // short choices; not the lists of a table or of a one-line form, and not
  // one marked data-noseg.
  root.querySelectorAll("select[data-seg], form:not(.inline):not(.filter) select:not([data-noseg])").forEach(function (list) {
    if (list.classList.contains("seg-src") || list.disabled || list.multiple || list.options.length < 2 || list.options.length > 4) { return; }
    if (!list.hasAttribute("data-seg")) {
      if (list.closest("table")) { return; }
      var total = 0, longest = 0;
      Array.prototype.forEach.call(list.options, function (option) {
        var n = option.textContent.trim().length;
        total += n;
        longest = Math.max(longest, n);
      });
      if (total > 90 || longest > 44 || longest === 0) { return; }
    }
    var group = document.createElement("div");
    group.className = "seg";
    group.setAttribute("role", "group");
    var named = list.id ? document.querySelector('label[for="' + list.id + '"]') : null;
    group.setAttribute("aria-label", named ? named.textContent.trim() : (list.getAttribute("aria-label") || list.name));
    function show() {
      Array.prototype.forEach.call(group.children, function (button, i) {
        button.setAttribute("aria-pressed", String(list.selectedIndex === i));
      });
      // A three-way setting away from its default is shown filled.
      group.classList.toggle("set", list.hasAttribute("data-seg-default") && list.value !== "");
    }
    Array.prototype.forEach.call(list.options, function (option, i) {
      var button = document.createElement("button");
      button.type = "button";
      button.textContent = option.textContent;
      button.addEventListener("click", function () {
        list.selectedIndex = i;
        show();
        list.dispatchEvent(new Event("change", { bubbles: true }));
      });
      group.appendChild(button);
    });
    list.classList.add("seg-src");
    list.insertAdjacentElement("afterend", group);
    list.addEventListener("change", show);
    show();
  });
}
segments(document);

// A tick box that stands by itself in a form is shown the same way (D235):
// two buttons, Enabled and Disabled (Yes and No when marked data-seg-yes).
// The box stays in the form and carries the value. Not the boxes of a
// list of choices, of a table, or of the theme picker. Without this script
// the box is used, drawn as a switch.
function toggles(root) {
  root.querySelectorAll("form label.check > input[type=checkbox], form fieldset div.check > input[type=checkbox]").forEach(function (box) {
    if (box.classList.contains("seg-src") || box.closest(".checks, .radios, table, .themes")) { return; }
    var yes = box.hasAttribute("data-seg-yes");
    var group = document.createElement("div");
    group.className = "seg";
    group.setAttribute("role", "group");
    var holder = box.closest("label.check, div.check");
    group.setAttribute("aria-label", holder ? holder.textContent.trim() : box.name);
    function show() {
      group.children[0].setAttribute("aria-pressed", String(box.checked));
      group.children[1].setAttribute("aria-pressed", String(!box.checked));
      group.classList.toggle("set", box.checked);
    }
    [[yes ? "Yes" : "Enabled", true], [yes ? "No" : "Disabled", false]].forEach(function (choice) {
      var button = document.createElement("button");
      button.type = "button";
      button.textContent = choice[0];
      button.disabled = box.disabled;
      button.addEventListener("click", function (event) {
        event.preventDefault();
        if (box.checked === choice[1]) { return; }
        box.checked = choice[1];
        show();
        box.dispatchEvent(new Event("change", { bubbles: true }));
      });
      group.appendChild(button);
    });
    box.classList.add("seg-src");
    box.insertAdjacentElement("afterend", group);
    box.addEventListener("change", show);
    show();
  });
}
toggles(document);

// The Overview can reload itself (D378), for a screen in a NOC. The choice
// is kept in this browser. A reload waits while the filter box has the
// focus or text that was not sent, so that nothing typed is lost.
(function () {
  var select = document.querySelector("[data-autoreload]");
  if (!select) { return; }
  var box = select.closest("[data-autoreload-box]");
  if (box) { box.hidden = false; }
  var key = "roswell-overview-reload";
  var saved = null;
  try { saved = window.localStorage.getItem(key); } catch (e) { saved = null; }
  if (saved && select.querySelector('option[value="' + saved + '"]')) { select.value = saved; }
  var timer = null;
  function busy() {
    var filter = document.querySelector("input[data-filter]");
    return filter && (document.activeElement === filter || filter.value !== filter.defaultValue);
  }
  function schedule() {
    if (timer) { clearTimeout(timer); timer = null; }
    var seconds = parseInt(select.value, 10) || 0;
    if (seconds <= 0) { return; }
    timer = setTimeout(function tick() {
      if (busy()) { timer = setTimeout(tick, 5000); return; }
      window.location.reload();
    }, seconds * 1000);
  }
  select.addEventListener("change", function () {
    try { window.localStorage.setItem(key, select.value); } catch (e) { /* no storage: this page only */ }
    schedule();
  });
  schedule();
})();

// A page that shows a task in progress (the Updates tab while the lists
// refresh or an update runs) loads itself again (D386). It waits while a
// field of the page has the focus or was changed, so that nothing typed is
// lost, and it asks for the address as it is now (with its sub-tab) and
// never sends a form again.
(function () {
  var mark = document.querySelector("[data-reload-every]");
  if (!mark) { return; }
  var seconds = parseInt(mark.getAttribute("data-reload-every"), 10) || 0;
  if (seconds <= 0) { return; }
  function changed(field) {
    if (field.type === "checkbox" || field.type === "radio") { return field.checked !== field.defaultChecked; }
    if (field.tagName === "SELECT") {
      return Array.prototype.some.call(field.options, function (o) { return o.selected !== o.defaultSelected; });
    }
    if (field.type === "hidden" || field.type === "submit" || field.type === "button") { return false; }
    return field.value !== field.defaultValue;
  }
  function busy() {
    var active = document.activeElement;
    if (active && active.form && /^(INPUT|SELECT|TEXTAREA)$/.test(active.tagName)) { return true; }
    return Array.prototype.some.call(document.querySelectorAll("form input, form select, form textarea"), changed);
  }
  setTimeout(function tick() {
    if (busy()) { setTimeout(tick, 5000); return; }
    window.location.replace(window.location.href.replace(/#.*$/, ""));
  }, seconds * 1000);
})();

// The sub-tabs of a page (D380, D381) show one part of it without asking
// the gateway: every part is in the page all the time, so nothing typed is
// lost, and Save sends every part. The address and the form's target
// follow, so that a reload or a save opens the same part. The first
// sub-tab (data-default) has no "sub" in the address. Without this script
// a sub-tab is a link that opens the page on that part.
function showSub(link) {
  var nav = link.closest("nav");
  var want = link.getAttribute("data-sub");
  var first = nav.getAttribute("data-default") || nav.querySelector("a[data-sub]").getAttribute("data-sub");
  document.querySelectorAll("[data-subpanel]").forEach(function (panel) { panel.hidden = panel.getAttribute("data-subpanel") !== want; });
  document.querySelectorAll("[data-subhide]").forEach(function (part) { part.hidden = part.getAttribute("data-subhide") === want; });
  nav.querySelectorAll("a[data-sub]").forEach(function (other) {
    if (other === link) { other.setAttribute("aria-current", "page"); } else { other.removeAttribute("aria-current"); }
  });
  // The attribute, not form.action: a button named "action" hides that.
  document.querySelectorAll("form[data-subform]").forEach(function (form) {
    var target = new URL(form.getAttribute("action"), window.location.href);
    if (want === first) { target.searchParams.delete("sub"); } else { target.searchParams.set("sub", want); }
    form.setAttribute("action", target.pathname + target.search);
  });
  if (window.history && window.history.replaceState) { window.history.replaceState(null, "", link.getAttribute("href")); }
}
document.addEventListener("click", function (event) {
  var link = event.target.closest ? event.target.closest("nav[data-subtabs] a[data-sub]") : null;
  if (!link || event.ctrlKey || event.metaKey || event.shiftKey || event.button !== 0) { return; }
  if (!document.querySelector("[data-subpanel]")) { return; }
  event.preventDefault();
  showSub(link);
});

// A field that the browser refuses at Save (an address that is not an
// email address, for example) can be on a part that is not open. The
// browser cannot show a hidden field, and Save then does nothing that the
// admin can see. Thus the part of the first such field opens, and the
// browser then shows the field with its message. The browser sends the
// event for every refused field, in order, and then shows the first: only
// the first event of a Save counts (D386).
var invalidSeen = false;
document.addEventListener("invalid", function (event) {
  if (invalidSeen) { return; }
  invalidSeen = true;
  setTimeout(function () { invalidSeen = false; }, 0);
  var field = event.target;
  if (!field.closest || field.closest("[hidden]") === null) { return; }
  var part = field.closest("[data-subpanel][hidden]");
  if (part) {
    var link = document.querySelector('nav[data-subtabs] a[data-sub="' + part.getAttribute("data-subpanel") + '"]');
    if (link) { showSub(link); }
  }
  part = field.closest("[data-panel][hidden]");
  if (part && field.form) {
    var tab = field.form.querySelector('button[data-tab="' + part.getAttribute("data-panel") + '"]');
    if (tab) { showTab(tab); }
  }
}, true);
