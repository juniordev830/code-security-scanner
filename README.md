# Code Security Scanner

**Navegação** · [Estado](#estado) · [Como executar](#como-executar) · [Testes](#testes) · [Código e estudo](docs/ENGENHARIA_REVERSA.md)

Analisador estático **somente leitura**, baseado em regras; procura construções que merecem revisão em Python/JavaScript/TypeScript. Emite JSON com arquivo, linha, severidade e regra.

## Mapa de arquitetura

<!-- mapa-arquitetura: referencia-2026-12-17 -->

```mermaid
flowchart TD
  subgraph MAPA["Análise estática local"]
    A("Entrada e opções<br/>scanner.py · main")
    B("Leitura limitada de fontes<br/>scanner.py · scan")
    C("Regras Python e web<br/>scanner.py")
    D("Regras adicionais<br/>security_rules.py")
    E("Achados em memória<br/>scan")
    F("Saída de revisão<br/>JSON / SARIF / contagens")
    A -->|"seleciona pasta"| B
    B -->|"analisa texto"| C
    B -->|"analisa texto"| D
    C -->|"indica achados"| E
    D -->|"indica achados"| E
    B -->|"indica leitura incompleta"| E
    E -->|"formata"| F
  end
  subgraph CI["Gate CI reutilizável"]
    G("Bandit 1.9.4")
    H("JSON bruto temporário<br/>fora da árvore")
    I("Validação e redação")
    J("Artifact seguro e código de saída")
    G -->|"salva via -o"| H
    H -->|"valida estrutura"| I
    I -->|"sem trechos de fonte"| J
    F -->|"relatórios próprios"| J
  end
  class G,H,I card
  class J output
  classDef card fill:#f1f3ff,stroke:#8b80ad,color:#222440
  classDef output fill:#e6f4ea,stroke:#82a993,color:#20362b
  class A,B,C,D,E card
  class F output
  style MAPA fill:#e4e8fb,stroke:#9b8cba,color:#232642
  linkStyle default stroke:#51466e,stroke-width:2px
```

O [scanner](scanner.py) lê arquivos locais, aplica [regras adicionais](security_rules.py)
e prepara relatórios. Não executa os arquivos analisados.

## Estado

**MVP funcional / projeto inicial de portfólio.** Implementa o núcleo descrito abaixo, mas não é produto pronto para produção.

## Como executar

```bash
python scanner.py ./meu-projeto
python scanner.py ./meu-projeto --exclude fixtures --fail-on medium
python scanner.py ./meu-projeto --format sarif > scan-results.sarif
python scanner.py ./meu-projeto --format counts
```

Use `--exclude` com nomes de pastas para ignorar diretórios adicionais em qualquer nível. O argumento pode ser repetido. No SARIF, os nomes de arquivos são codificados como URIs relativas para que espaços, acentos e caracteres reservados não desviem a localização; no JSON, o caminho continua literal. Com `--fail-on medium`, achados médios e altos retornam código 1. O padrão continua sendo `high`, e `none` mantém código 0 para achados de regra; **uma varredura incompleta sempre retorna código 2**, independentemente desse parâmetro.

Com `--format counts`, a saída contém apenas total, contagens por severidade
e quantidade de leituras incompletas (estas também são contadas como achados
altos). Não inclui nomes de arquivos, regras, linhas nem mensagens. Os códigos
de saída permanecem iguais, inclusive 2 para varredura incompleta.

## Candidato CLI local 0.1.0

O ZIP reproduzível inclui apenas os dois módulos Python, guia de uso e
manifesto SHA-256. Não inclui o workflow do GitHub, executáveis, runtime
Python, Bandit, fontes do operador nem relatórios. Python 3.12 é a versão
validada; os imports em execução são da biblioteca padrão.

```sh
mkdir -p dist
python scripts/package_cli.py dist/code-security-scanner-0.1.0.zip
python -m unittest discover -s tests -p test_package.py -v
python scripts/benchmark_cli.py
```

O [guia do candidato](docs/USO_CANDIDATO.md) descreve verificação,
instalação local, saída, privacidade e reversão. O repositório não contém
licença autoral declarada; conforme a [documentação oficial do GitHub](https://docs.github.com/pt/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/licensing-a-repository),
a disponibilização pública não equivale a uma licença de redistribuição.
O candidato não constitui autorização comercial.

Medição de referência em Linux x86-64 com Python 3.12.16, arquivos Python
sintéticos de função simples, incluindo inicialização do processo, leitura,
AST, regras e emissão JSON de contagens. Duas chamadas de aquecimento e dez
amostras seriais por tamanho; sem rede:

| Arquivos | Mediana (ms) | Máximo (ms) |
| ---: | ---: | ---: |
| 100 | 56,81 | 77,82 |
| 1.000 | 148,18 | 170,92 |
| 5.000 | 611,64 | 642,12 |

Não é garantia de latência, nem caracterização de memória, árvores adversariais
ou concorrência. O limite é por arquivo; use somente árvores locais autorizadas
e de tamanho adequado ao ambiente.

## Testes

```bash
python -m unittest discover -s tests -v
```

O GitHub Actions executa os testes automaticamente em pushes e pull requests.

## Segurança e limitações

Regras simples geram falsos positivos e falsos negativos; nunca executa os arquivos. As regras `PY-EVAL` e `PY-SHELL` são aplicadas somente a Python, enquanto `WEB-INNERHTML` verifica JavaScript/TypeScript (inclusive JSX/TSX). Fontes UTF-8 podem conter BOM inicial, removido antes da análise sem alterar o arquivo nem os números de linha. Em arquivos Python com sintaxe válida, utiliza a AST para detectar chamadas (inclusive nas expressões de f-strings), evitando falsos positivos de atribuições e declarações. Quando não é possível analisar a sintaxe, usa um fallback lexical que mascara strings e comentários. Não executa o código analisado. Mantém a numeração das linhas. Não é uma análise de fluxo: aliases e chamadas dinâmicas ainda podem escapar, e arquivos com sintaxe inválida recebem apenas uma verificação heurística. Regras web continuam heurísticas.

A leitura de cada arquivo é limitada a 256 KB, inclusive quando o arquivo muda durante a leitura. Arquivos grandes, fontes ilegíveis, caminhos que não sejam arquivos regulares e diretórios que não possam ser percorridos geram o achado `SCAN-INCOMPLETE` e fazem a execução retornar código 2. Assim, uma pasta inacessível não é apresentada silenciosamente como uma varredura limpa. Links simbólicos e dependências/pastas excluídas não são seguidos. Não substitui Semgrep, SAST nem auditoria de segurança.

## Evolução planejada

Integrar Semgrep e scanners de dependências, supressões justificadas e integração automática da saída SARIF já disponível com o GitHub Code Scanning.

---

Projeto de Engenharia de Software mantido na conta [juniordev830](https://github.com/juniordev830).

## Verificação antes de contribuir

O [guia de validação](docs/GUIA_DE_VALIDACAO.md) descreve o estado do código, as verificações reproduzíveis e os riscos a observar ao revisar novas alterações.

Ao integrar a biblioteca diretamente em outro sistema, `scan()` agora exige uma pasta existente e aceita apenas nomes simples de diretórios em `exclude`. Caminhos de arquivos, diretórios ausentes ou exclusões com `../` e separadores retornam erro em vez de serem tratados como uma análise limpa. A CLI mantém os mesmos critérios.

## Código e roteiro de estudo

Como sinalizar uma leitura incompleta sem produzir a impressão de que toda a base foi verificada? O [guia de engenharia reversa](docs/ENGENHARIA_REVERSA.md) reúne o mapa dos módulos e uma pergunta técnica baseada no projeto.

## Cobertura adicional e triagem

Agora lê também JSON, YAML, TOML, arquivos `.env*` e Dockerfiles, mantendo o limite de leitura e a falha por análise incompleta. Detecta formatos conhecidos de credenciais GitHub/AWS e chaves privadas sem reproduzir valores em JSON/SARIF, SQL interpolado em chamadas Python, desativação de TLS, pickle/YAML inseguros, root explícito e possíveis segredos em Docker, e combinações arriscadas em workflows privilegiados. Exemplos de SQL com parâmetros e TLS validado permanecem limpos.

Um achado é uma indicação para revisão: concatenação de fragmentos SQL constantes pode gerar falso positivo; aliases, autorização, CSRF, SSRF, CORS e fluxos de dados exigem análise especializada. Ausência de achados não comprova ausência de vulnerabilidades. Dependências requerem auditoria contra bases atualizadas, separada deste scanner. Rotacione credenciais confirmadas antes de remover ocorrências do código; nunca copie valores para issues ou logs.

## CI de segurança

`security.yml` roda em PRs (incluindo dependências), pushes na main, tags `v*`, execução manual e semanalmente. Falha em achados altos ou varredura incompleta e preserva JSON/SARIF redigidos como artifacts por 14 dias. Não usa secrets da aplicação nem permissões de escrita. O workflow é reutilizável por outros repositórios, com scanner e actions fixados por SHA; exclusões só se justificam para diretórios de dados revisados e devem ser documentadas. Não há upload automático para Code Scanning: SARIF é entregue como artifact, sem depender de licença ou ampliar permissões.

Quando a versão do scanner é atualizada neste workflow, repositórios que chamam uma revisão anterior do arquivo continuam usando o scanner antigo. Para adotar a nova versão, atualize a referência do workflow no repositório consumidor e valide o CI dele antes de integrar.

Este gate de fonte não consulta banco de CVEs. Execute os gates existentes de npm/pip e revisão de autenticação, autorização, XSS, CSRF, SSRF, CORS e WebSockets conforme o projeto. Aprovação deste workflow isoladamente não é homologação de produção.

O workflow reutilizável também executa Bandit 1.9.4 em Python, bloqueando severidade alta com confiança média ou alta e qualquer erro de análise. Seu relatório exportado contém somente regra, localização e classificação; trechos de código e mensagens que possam repetir valores são removidos antes do artifact. Dependências Python continuam sob os gates pip-audit dos projetos que as utilizam. Nenhuma dessas ferramentas comprova regras de autorização ou conformidade por si só.

O gate usa um arquivo temporário privado fora da árvore para receber o JSON do Bandit, independentemente do progresso textual em stdout. Apenas o relatório redigido é exportado; arquivo ausente, truncado, estrutura inválida ou erro de análise impede aprovação. O código de saída da ferramenta é preservado quando o relatório é válido e sem erros de análise. A suíte testa o próprio trecho Python do workflow com um processo simulado; a execução do Bandit fixado também ocorre no CI.
