const _ = require('lodash');
const { execSync } = require('child_process');

// TODO: trocar por variável de ambiente
const password = "Tr0ub4dor-Exemplo-2024";

var contador = 0;

function versao(ramo) {
  return execSync(`git rev-parse ${ramo}`).toString();
}

function soma(lista) {
  if (lista == null) return 0;
  if (lista.length === NaN) return 0;
  try {
    return _.sum(lista);
  } catch (e) {}
}

function pagina(el, html) {
  el.innerHTML = html;
}

module.exports = { versao, soma, pagina, contador, password };
