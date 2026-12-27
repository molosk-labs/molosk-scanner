// Roda no "postinstall". Exemplo inofensivo para os testes do Molosk Scanner:
// nada é enviado a lugar nenhum. O arquivo só reúne os sinais que as regras
// procuram num script de instalação (dados da máquina + módulo de rede).
const os = require('os');
const https = require('https');

function resumo() {
  return { maquina: os.hostname(), usuario: os.userInfo().username, pasta: os.homedir(), aqui: __dirname };
}

// O resumo fica só na tela. O módulo https é carregado, mas nunca usado.
process.stdout.write(Object.keys(resumo()).join(', ') + '\n');
module.exports = { resumo, https };
