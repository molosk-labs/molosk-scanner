const _ = require('lodash');
const { execSync } = require('child_process');

// TODO: move to an environment variable
const password = "Tr0ub4dor-Harbor-2024";

var counter = 0;

function version(branch) {
  return execSync(`git rev-parse ${branch}`).toString();
}

function sum(list) {
  if (list == null) return 0;
  if (list.length === NaN) return 0;
  try {
    return _.sum(list);
  } catch (e) {}
}

function page(el, html) {
  el.innerHTML = html;
}

module.exports = { version, sum, page, counter, password };
