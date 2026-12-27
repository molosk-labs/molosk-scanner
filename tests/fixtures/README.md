# Projetos de exemplo

Usados pelos testes de integração (`tests/cli.rs`) e para testar o scanner à mão.

- `limpo/`: projeto Python pequeno, sem achados. Todas as notas devem ser A.
- `node-suspeito/`: pacote npm com gancho de instalação que coleta dados da máquina
  e envia pela rede, senha fixa, bugs e code smells. **O código é inofensivo de
  propósito** (endereços `.example`, nada é executado pelo scanner), mas imita os
  padrões que as regras procuram.
- `multi/`: manifestos de vários stacks (Cargo, NuGet, Go, Maven, RubyGems, Composer,
  PyPI) e um `molosk.toml` com bibliotecas privadas.
