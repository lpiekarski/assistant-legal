// Vault form for the assistant bot (Telegram Mini App).
// Encrypts the entry on this device: AES-256-GCM for the data, RSA-OAEP-SHA256 (the bot's public
// key, passed as ?pk=) for the AES key. Only the ciphertext is handed to Telegram via sendData.
"use strict";

const tg = window.Telegram && window.Telegram.WebApp;
const form = document.getElementById("f");
const err = document.getElementById("err");

const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const fromB64url = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

function showError(msg) {
  err.textContent = msg;
  err.hidden = false;
}

function kind() {
  return form.ownerDocument.querySelector("input[name=kind]:checked").value;
}

document.querySelectorAll("input[name=kind]").forEach((r) =>
  r.addEventListener("change", () => {
    document.getElementById("login").hidden = kind() !== "login";
    document.getElementById("card").hidden = kind() !== "card";
    err.hidden = true;
  }),
);

function luhn(digits) {
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = Number(digits[digits.length - 1 - i]);
    if (i % 2 === 1) d = d * 2 > 9 ? d * 2 - 9 : d * 2;
    sum += d;
  }
  return sum % 10 === 0;
}

function collect() {
  const v = (n) => form.elements[n].value.trim();
  const label = v("label");
  if (!label) throw new Error("Podaj nazwę.");
  if (kind() === "login") {
    const domain = v("domain");
    if (!domain || !domain.includes(".")) throw new Error("Podaj domenę strony, np. bahn.de.");
    if (!v("username") || !form.elements.password.value) throw new Error("Podaj login i hasło.");
    return { type: "login", label, domain, username: v("username"), password: form.elements.password.value };
  }
  const number = v("number").replace(/[\s-]/g, "");
  if (!/^\d{12,19}$/.test(number) || !luhn(number)) throw new Error("Numer karty jest nieprawidłowy.");
  const month = Number(v("exp_month"));
  let year = Number(v("exp_year"));
  if (year < 100) year += 2000;
  if (!(month >= 1 && month <= 12) || !(year >= 2024 && year <= 2100)) throw new Error("Sprawdź datę ważności.");
  if (!/^\d{3,4}$/.test(v("cvc"))) throw new Error("CVC to 3 lub 4 cyfry.");
  return { type: "card", label, holder: v("holder"), number, exp_month: month, exp_year: year, cvc: v("cvc") };
}

async function main() {
  const pk = new URLSearchParams(location.search).get("pk");
  if (!pk) {
    showError("Brak klucza bota. Otwórz formularz z Telegrama komendą /sejf.");
    form.querySelector("button").disabled = true;
    return;
  }
  const spki = fromB64url(pk);
  const fp = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", spki)))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
    .slice(0, 8);
  document.getElementById("fp").textContent = fp;
  const rsa = await crypto.subtle.importKey("spki", spki, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["wrapKey"]);
  if (tg) {
    tg.ready();
    tg.expand();
  }

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    err.hidden = true;
    try {
      if (!tg || !tg.sendData) throw new Error("Ten formularz działa tylko w Telegramie.");
      const entry = collect();
      const aes = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const c = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, aes, new TextEncoder().encode(JSON.stringify(entry)));
      const k = await crypto.subtle.wrapKey("raw", aes, rsa, { name: "RSA-OAEP" });
      const envelope = JSON.stringify({ v: 1, k: b64(k), iv: b64(iv), c: b64(c) });
      if (envelope.length > 4096) throw new Error("Za dużo danych.");
      form.reset();
      tg.sendData(envelope); // closes the form
    } catch (x) {
      showError(x.message || String(x));
    }
  });
}

main().catch((x) => showError("Błąd: " + (x.message || x)));
