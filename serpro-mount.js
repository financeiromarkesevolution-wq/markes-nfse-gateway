/**
 * Preload do gateway fiscal: monta as rotas do Integra Contador (SERPRO)
 * no app Express criado pelo server.js, sem alterar o server.js.
 *
 * Uso:  node -r ./serpro-mount.js server.js
 */
const caminhoExpress = require.resolve("express");
const express = require("express");

function expressComSerpro(...args) {
  const app = express(...args);
  try {
    app.use(require("./serpro.js"));
    console.log("[serpro] rotas /serpro montadas");
  } catch (e) {
    console.error("[serpro] falha ao montar rotas:", e.message);
  }
  return app;
}

Object.assign(expressComSerpro, express);
require.cache[caminhoExpress].exports = expressComSerpro;
