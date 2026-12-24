# Code Security Scanner — candidato CLI local 0.1.0

A CLI Python 3.12 é executada somente no computador do operador, sem dependências
de terceiros em execução e sem rede, instalação ou telemetria.
Este candidato é para validação local; não é uma distribuição comercial autorizada.
O repositório não declara licença do código autoral; o proprietário precisa
resolver os direitos antes de distribuir. Não inclua Python, Bandit, workflows,
fontes analisadas, segredos, relatórios ou dependências no ZIP.

Extraia em diretório novo e privado. No Linux, verifique o manifesto na pasta
extraída com `sha256sum -c SHA256SUMS`. Ele identifica integridade, não autenticidade.
Execute:

```sh
python scanner.py --help
python scanner.py /caminho/projeto-ficticio --format counts
python scanner.py /caminho/projeto-ficticio --format json --fail-on medium
python scanner.py /caminho/projeto-ficticio --format sarif
```

Analise apenas pastas próprias ou autorizadas e estáveis, sem editores concorrentes.
Não executa as fontes. Relatórios detalhados incluem caminhos e linhas que podem
ser privados; `counts` evita nomes e regras na saída.
A saída 0 indica ausência de achados no limiar escolhido; 1 indica achados no
limiar; 2 indica análise incompleta ou erro de argumento. Limite de 256.000 bytes
por arquivo. Não segue links simbólicos, ignora dependências e exclusões
explícitas. Regras heurísticas podem gerar falsos positivos e negativos; não há
garantia de segurança, proteção contra todas as mudanças concorrentes da árvore,
análise de fluxo, CVEs ou limite global de arquivos. Use em ambiente confiável.

A versão não inclui o workflow reutilizável, que permanece separado no GitHub,
com Bandit 1.9.4 instalado pelo CI. Dependências desse workflow e respectivas
licenças não são parte da receita da CLI e precisam de revisão separada para uma
distribuição que as inclua.

Atualização e reversão: conserve a versão anterior; extraia a próxima em outra
pasta, confira manifesto e teste a mesma fixture local. Em caso de falha, volte
a executar o scanner anterior. Os arquivos analisados não são migrados nem
modificados pela CLI.
