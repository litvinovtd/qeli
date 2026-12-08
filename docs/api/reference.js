"use strict";

const search = document.querySelector("#search");
const surface = document.querySelector("#surface");
const verb = document.querySelector("#verb");
const empty = document.querySelector("#no-results");
const groups = Array.from(document.querySelectorAll(".group"), group => ({
  group,
  nav: document.querySelector('nav a[href="#' + group.id + '"]').closest("li"),
  operations: Array.from(group.querySelectorAll(".operation"), item => ({
    item,
    text: (item.querySelector("summary").textContent + " " +
      item.querySelector(".description").textContent).toLocaleLowerCase(),
  })),
}));

function filter() {
  const words = search.value.toLocaleLowerCase().trim().split(/\s+/).filter(Boolean);
  let total = 0;
  for (const { group, nav, operations } of groups) {
    let count = 0;
    for (const { item, text } of operations) {
      const match = (!surface.value || item.dataset.surface === surface.value) &&
        (!verb.value || item.dataset.verb === verb.value.toLowerCase()) &&
        words.every(word => text.includes(word));
      item.hidden = !match;
      count += Number(match);
    }
    group.hidden = nav.hidden = count === 0;
    total += count;
  }
  empty.hidden = total !== 0;
}

const languageLink = document.querySelector("#language-link");
const otherLanguage = languageLink.getAttribute("href");

function followFragment() {
  languageLink.setAttribute("href", otherLanguage + location.hash);
  const target = document.getElementById(location.hash.slice(1));
  if (!target?.classList.contains("operation")) {
    return;
  }
  if (target.hidden) {
    search.value = surface.value = verb.value = "";
    filter();
  }
  target.open = true;
  target.scrollIntoView({ block: "start" });
}

function copyFallback(code) {
  const range = document.createRange();
  range.selectNodeContents(code);
  const selection = window.getSelection();
  selection.removeAllRanges();
  selection.addRange(range);
  try {
    if (document.execCommand("copy")) {
      selection.removeAllRanges();
      return true;
    }
  } catch {
    // Leave the code selected for a manual copy.
  }
  return false;
}

document.querySelector(".filters").hidden = false;
search.addEventListener("input", filter);
surface.addEventListener("change", filter);
verb.addEventListener("change", filter);
window.addEventListener("hashchange", followFragment);
window.addEventListener("load", followFragment);
document.querySelectorAll(".copy").forEach(button => {
  button.hidden = false;
  button.addEventListener("click", async () => {
    const code = button.closest(".example").querySelector("code");
    let copied = false;
    try {
      await navigator.clipboard.writeText(code.textContent);
      copied = true;
    } catch {
      copied = copyFallback(code);
    }
    button.textContent = copied ? document.body.dataset.copied : document.body.dataset.copyFailed;
    clearTimeout(button.copyTimer);
    button.copyTimer = setTimeout(() => {
      button.textContent = document.body.dataset.copy;
    }, 2200);
  });
});
