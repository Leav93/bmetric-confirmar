/*
 * sobre.js — Cifrado de la página del cuestionario a distancia.
 *
 * Es la contraparte EXACTA de src/bm_clinic/services/remote_forms.py
 * (seal / open_sealed): AES-256-GCM, nonce de 12 bytes al frente, todo en
 * base64url sin «=»; el «dato asociado» es el tipo de bloque + la huella
 * SHA-256 (hex) del código del enlace. tests/test_cuestionario_web.py cifra
 * en Python y abre aquí con node, y al revés: si cambias uno, cambia el otro.
 *
 * Usa solo WebCrypto (navegador o node ≥ 20): nada sale de este archivo.
 */
(function (root) {
  "use strict";

  var AAD_FORM = "bmetric-form-v1:";
  var AAD_ANSWERS = "bmetric-answers-v1:";
  var AAD_ENTRY = "bmetric-entry-v1:";      // + huella + ":" + id de la entrada (registros)
  var subtle = root.crypto.subtle;

  function aBytes(b64) {
    var b = String(b64 || "").replace(/-/g, "+").replace(/_/g, "/");
    while (b.length % 4) b += "=";
    var bin = atob(b), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function aTexto64(bytes) {
    var bin = "";
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  async function huella(token) {
    var h = new Uint8Array(await subtle.digest("SHA-256", new TextEncoder().encode(token)));
    return Array.from(h, function (b) { return b.toString(16).padStart(2, "0"); }).join("");
  }

  async function llave(k) {
    var crudo = aBytes(k);
    if (crudo.length !== 32) throw new Error("llave inválida");
    return subtle.importKey("raw", crudo, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  }

  async function cerrar(k, datos, aad) {
    var nonce = root.crypto.getRandomValues(new Uint8Array(12));
    var cifrado = new Uint8Array(await subtle.encrypt(
      { name: "AES-GCM", iv: nonce, additionalData: new TextEncoder().encode(aad) },
      await llave(k), new TextEncoder().encode(JSON.stringify(datos))));
    var todo = new Uint8Array(12 + cifrado.length);
    todo.set(nonce, 0);
    todo.set(cifrado, 12);
    return aTexto64(todo);
  }

  async function abrir(k, bloque, aad) {
    var crudo = aBytes(bloque);
    var claro = await subtle.decrypt(
      { name: "AES-GCM", iv: crudo.slice(0, 12), additionalData: new TextEncoder().encode(aad) },
      await llave(k), crudo.slice(12));
    var datos = JSON.parse(new TextDecoder().decode(claro));
    if (datos === null || typeof datos !== "object" || Array.isArray(datos)) throw new Error("bloque inválido");
    return datos;
  }

  var api = { AAD_FORM: AAD_FORM, AAD_ANSWERS: AAD_ANSWERS, AAD_ENTRY: AAD_ENTRY,
              huella: huella, cerrar: cerrar, abrir: abrir };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  root.BMSobre = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
