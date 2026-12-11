# Monitor de cargas Qlik

Verifica todo dia se as tasks do **Qlik Sense Enterprise on Windows** rodaram com sucesso. Para cada falha, baixa o log da execução, diz a causa provável e como resolver. Quando o log não pode ser baixado, avisa "Log indisponível" e deixa anexar o log manualmente.

Roda na sua máquina, com o seu usuário da QMC. Não instala nada no servidor do Qlik.

![Painel do dia](docs/painel.png)

## O que ele faz

- **Seleciona as tasks** pelos mesmos filtros da lista de tasks da QMC: tipo, tags (qualquer uma ou todas), nome (contém, começa, termina, igual ou regex), nomes a excluir, app, stream, dono do app, habilitada, status da última execução, propriedades personalizadas e "modificada por". Também dá para escolher as tasks numa lista, com pré-visualização antes de salvar.
- **Confere a última execução** de cada task: falhou, não rodou hoje, pulada ou sucesso.
- **Baixa o log de cada falha** pelo QRS. Se o QRS falhar, tenta a pasta de logs. Cada download tem um tempo máximo (padrão de 60 s); se passar disso, ele é cancelado e a task fica como "Log indisponível".
- **Diagnostica o erro** com regras dos erros mais comuns do Qlik: arquivo de origem, campo ou tabela inexistente, banco, credencial, timeout, memória, permissão, data connection, disco, sintaxe, QVD corrompido, execução abortada e infraestrutura.
- **Análise com IA (opcional):**
  - com uma chave da API do Claude, a análise é automática;
  - sem chave, o botão **Perguntar ao Claude** copia uma pergunta pronta, com o trecho do log que importa, para colar no claude.ai (funciona no plano gratuito).
- **Painel do dia** com filtros por status e por tipo de erro, gráfico de "Erros por tipo" e histórico por dia.
- **Relatório HTML** do dia, com os mesmos filtros, e um **JSON** com todos os dados.
- **Agendamento** diário no Agendador de Tarefas do Windows. A janela só abre sozinha quando alguma task precisa de atenção.
- **Login:** tenta primeiro o login do Windows (NTLM) e depois a tela de login do Qlik. A senha fica guardada com a criptografia do Windows (DPAPI): só o seu usuário, naquele computador, consegue ler.

![Filtros de tasks](docs/filtros.png)

## Como usar (versão Python, recomendada)

Requisito: **Python 3.8 ou mais novo** no Windows. Não precisa de `pip install`: o programa usa só a biblioteca padrão.

1. Copie a pasta `python/` para um lugar fixo, por exemplo `C:\QlikMonitor\app`.
2. Dê dois cliques em **`Abrir Monitor Qlik.bat`**.
3. Na aba **Configuração**, preencha:
   - **Conexão:** endereço da QMC (se você abre `https://qlik.empresa.local/qmc`, digite `qlik.empresa.local`) e a pasta dos relatórios;
   - **Usuário do Qlik:** o mesmo usuário e senha da QMC;
   - **Quais tasks monitorar:** os filtros ou a lista; depois clique em **Salvar seleção**;
   - **Verificação diária:** o horário; depois clique em **Agendar**.
4. Clique em **Verificar agora**.

Depois de agendar, não mova a pasta, porque o agendamento aponta para o `qlik_monitor.pyw`.

Configuração e senha ficam em `%APPDATA%\QlikMonitor`. Relatórios, JSON e logs ficam na pasta escolhida em Configuração.

## Estrutura

| Pasta | Conteúdo |
| --- | --- |
| `python/` | `qlik_monitor.pyw`, o programa pronto (arquivo único), `qlik_monitor_src.py`, o código-fonte, e o atalho `.bat` |
| `ui/` | `ui.html`, a interface da janela, usada pela versão Python e pela versão Go |
| `tools/build.py` | gera o `qlik_monitor.pyw` juntando o código e a interface |
| `tests/` | testes de integração (login, filtros, verificação, anexo, relatório) e de tempo limite do download |
| `legado/go-exe/` | versão anterior em Go, que gerava um `.exe` (ver abaixo) |
| `legado/powershell/` | primeira versão: script que gera o JSON do dia para uma tag |

### Alterando o código

Edite `python/qlik_monitor_src.py` ou `ui/ui.html` e rode:

```
python tools/build.py
```

### Testes

```
# Qlik simulado (em Go), um terminal para cada modo de login
cd legado/go-exe
FAKE_SERVE=forms   go test -run TestFakeServe .
FAKE_SERVE=windows go test -run TestFakeServe .

# em outro terminal, na raiz do repositório
python tests/test_python_integracao.py
python tests/test_python_timeout.py
```

O Qlik simulado grava o endereço em `/tmp/fake-<modo>`. Os testes foram feitos para Linux ou macOS.

## Versões legadas

- **`legado/go-exe`:** a mesma ideia num `.exe` único, compilado com `GOOS=windows go build -ldflags "-H windowsgui"`. Por não ter assinatura digital, o antivírus pode bloquear. Essa versão não recebeu os recursos mais novos (Perguntar ao Claude, cancelar a verificação, tempo limite de download), e os botões desses recursos não funcionam nela.
- **`legado/powershell`:** script para o Agendador do Windows. Seleciona por uma tag e gera o JSON do dia.

## Notas

- O certificado do Qlik normalmente é autoassinado, por isso a conexão com o QRS não valida o certificado.
- Os logs podem conter nomes de servidor, tabelas e SQL. Antes de enviar trechos para uma IA na nuvem, confirme a política da empresa.
