# Engenharia reversa e estudo — Code Security Scanner

## Objetivo e fluxo

Análise estática local de arquivos e relatórios de triagem. scanner.py concentra leitura, análise e conversão para SARIF. A avaliação defensiva distingue achados de limitações de cobertura e preserva as linhas dos arquivos analisados.

**Tecnologias identificadas** · Python.

**Revisão de referência** · `8156ee109e5f`.

## Mapa do código

| Caminho | Papel de leitura | Símbolos selecionados |
| --- | --- | --- |
| [scanner.py](../scanner.py) | Implementação | `sarif_report`, `mask_python_literals`, `python_call_findings`, `incomplete_finding`, `scan`, `main` |

## Configuração e referências

Referências existentes: [docs/GUIA_DE_VALIDACAO.md](GUIA_DE_VALIDACAO.md).

## Roteiro de estudo e desenvolvimento

1. Comece pelo fluxo descrito acima e localize seus pontos de entrada no mapa. Acompanhe uma entrada válida até a transformação ou a resposta.
2. Abra um teste relacionado ao fluxo e descreva qual regra ele protege. Compare o tratamento esperado para entradas válidas, inválidas e nos limites.
3. Ao adicionar uma regra, determine qual módulo controla o dado e cubra o caso nesse nível. Em seguida, confira o efeito no comando, na API ou na interface de entrada.

**Pergunta de entrevista**

Como sinalizar uma leitura incompleta sem produzir a impressão de que toda a base foi verificada?

## Testes versionados

Arquivos para começar a leitura dos cenários de teste: [tests/test_incomplete_scan.py](../tests/test_incomplete_scan.py), [tests/test_incomplete_scan_regressions.py](../tests/test_incomplete_scan_regressions.py), [tests/test_options.py](../tests/test_options.py), [tests/test_os_system_rule.py](../tests/test_os_system_rule.py), [tests/test_pruned_walk.py](../tests/test_pruned_walk.py), [tests/test_python_call_names.py](../tests/test_python_call_names.py), [tests/test_scanner.py](../tests/test_scanner.py).

Os comandos e versões de runtime usados no CI ficam em [.github/workflows/ci.yml](../.github/workflows/ci.yml).

[Voltar ao README](../README.md).
