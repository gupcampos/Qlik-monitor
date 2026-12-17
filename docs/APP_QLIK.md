# App "Monitor de cargas" dentro do Qlik Sense

Faz o mesmo que o Monitor de cargas em Python, mas como um app do Qlik Sense Enterprise on Windows. Não depende de nenhum computador ligado nem de programa instalado fora do Qlik, e o NPrinting usa os dados dele direto.

| O que o app faz | Como |
| --- | --- |
| Lista as tasks e o resultado da última execução | API do QRS, pela mesma conexão REST dos apps de monitoramento (`monitor_apps_REST_task`) |
| Escolhe quais tasks monitorar | Variáveis na aba **Configuração** do script: tags (qualquer uma ou todas), nome e exclusões com curingas, app, stream, propriedade personalizada, só habilitadas |
| Baixa o log de cada falha | Lê o arquivo na pasta **ArchivedLogs**. Quando não encontra, marca "Log indisponível" com o motivo |
| Anexar log à mão | Arquivo salvo na pasta **LogsAnexados**: a próxima recarga usa |
| Diagnóstico e solução | As mesmas regras do monitor, com tipo de erro, causa, linha do erro e passos de solução |
| Perguntar ao Claude | Campo `PerguntaClaude` com a pergunta pronta para colar no claude.ai |
| Histórico | Um QVD com os últimos 120 dias |
| E-mail diário | NPrinting conectado ao app (ver [NPRINTING.md](NPRINTING.md)) |

Arquivo do script: [`qlik/MonitorCargasQlik.qvs`](../qlik/MonitorCargasQlik.qvs).

> **Antes de usar em produção:** o script foi escrito e revisado, mas ainda não foi recarregado num Qlik de verdade. Faça a primeira recarga num app de teste. Se der erro, o log da recarga mostra a linha.

---

## 1. Preparação na QMC

1. **Conexão com o QRS (já existe):**
   - Abra **Data connections > monitor_apps_REST_task**.
   - Anote o início da URL. Ex.: `https://qlik.empresa.local/qrs/...`. Se houver prefixo de virtual proxy, ele aparece antes de `/qrs`.
   - Anote também o valor do cabeçalho **X-Qlik-XrfKey**.
   - O dono do app precisa poder usar essa conexão (normalmente, um RootAdmin pode).
2. **Conexão de pasta `ArchivedLogs`:**
   - Em **Service cluster**, copie o caminho de **Archived logs root folder**.
   - Crie uma Data connection do tipo **Pasta** chamada `ArchivedLogs` apontando para ele.
3. **Conexão de pasta `QlikMonitor`:**
   - Crie uma pasta onde a conta de serviço do Qlik possa **gravar**. Ex.: `\\servidor\QlikShare\QlikMonitor`.
   - Dentro dela, crie a subpasta `LogsAnexados`.
   - Crie uma Data connection do tipo **Pasta** chamada `QlikMonitor` apontando para ela.

## 2. Criar o app

1. Crie um app chamado **Monitor de cargas**.
2. No **Editor de carga de dados**, apague o conteúdo e cole o arquivo `MonitorCargasQlik.qvs`. Ele já vem dividido em abas (Configuração, QRS, Seleção, Logs, Diagnóstico, Dia, Histórico, Variáveis).
3. Na aba **Configuração**, ajuste:
   - `vQRS`: o endereço anotado, terminando em `/qrs`;
   - `vXrfKey`: o mesmo valor de X-Qlik-XrfKey da conexão;
   - `vTags` e os outros filtros: quais tasks monitorar;
   - `vFuso`: `Brasilia` (ou `GMT-03:00`).
4. Recarregue. No log da recarga, a linha `Tasks monitoradas: N` mostra quantas entraram.

**Ajustes possíveis depois da primeira recarga:**

| Sintoma | Ajuste |
| --- | --- |
| Erro HTTP 403 na aba QRS | `vQRS` sem o prefixo do virtual proxy, ou `vXrfKey` diferente do da conexão |
| `Tasks monitoradas: 0` | Confira o nome da tag em `vTags` (as maiúsculas não importam) |
| Texto do log embaralhado (letras separadas por espaços) | Troque `vFormatoLog` para `codepage is 1200` |
| Todas as falhas com "nenhum log deste app foi encontrado" | A conexão `ArchivedLogs` não aponta para a pasta certa, ou a conta de serviço não tem leitura nela |

## 3. Pastas (sheets) sugeridas

Crie estas medidas mestras (`UltimaVerificacao = 'Sim'` é sempre o dia mais recente):

| Medida | Expressão |
| --- | --- |
| Problemas | `Sum({<UltimaVerificacao={'Sim'}>} FlagProblema)` |
| Falhas | `Sum({<UltimaVerificacao={'Sim'}>} FlagFalha)` |
| Falhas sem log | `Sum({<UltimaVerificacao={'Sim'}>} FlagSemLog)` |
| Tasks verificadas | `Count({<UltimaVerificacao={'Sim'}>} DISTINCT TaskId)` |
| Problemas no dia | `Sum(FlagProblema)` (para o histórico) |

**Painel do dia**
- **KPIs:** Problemas (em vermelho quando > 0), Tasks verificadas, Falhas, Falhas sem log e o texto `='Verificado em ' & '$(vVerificadoEm)'` (com aspas em volta da variável).
- **Erros por tipo:** gráfico de barras com a dimensão `TipoErro` e a medida Problemas. Clicar numa barra filtra a página, como no app em Python.
- **Painel de filtros:** `Situacao`, `TipoErro`, `Tag`, `Stream`, `App`, `LogDisponivel`.
- **Tabela de problemas:** colunas Task, App, Situacao, TipoErro, Causa, LinhaErro, MotivoSemLog e Inicio. Adicione a medida Problemas e, em Complementos > Manipulação de dados, desmarque **Incluir valores zero**, para mostrar só as tasks com problema. Deixe a coluna Problemas visível: escondida, ela pode deixar de filtrar.
- **Detalhe da task selecionada:** um objeto de texto com:
  ```
  =If(GetPossibleCount(TaskId) = 1,
      '**' & Only(Task) & '** — ' & Only(TipoErro) & Chr(10) & Only(Causa) & Chr(10) & Chr(10) &
      'Como resolver:' & Chr(10) & Concat(DISTINCT PassoSolucao, Chr(10), Passo),
      'Selecione uma task na tabela para ver o diagnóstico.')
  ```
- **Pergunta para o Claude:** outro objeto de texto com `=If(GetPossibleCount(TaskId) = 1, Only({<UltimaVerificacao={'Sim'}>} PerguntaClaude))`. Selecione o texto, copie e cole numa conversa no claude.ai.

**Histórico**
- Gráfico de linha: dimensão `Data`, medida Problemas no dia.
- Tabela: Task, número de dias com falha (`Sum(FlagFalha)`) e o tipo de erro mais comum (`FirstSortedValue(TipoErro, -Aggr(Count(TipoErro), Task, TipoErro))`).

## 4. Recarga diária

Na QMC, em **Tasks**, crie a tarefa de recarga do app com um horário fixo depois que as cargas monitoradas costumam terminar (ex.: 09:00).

Evite o gatilho "quando a task X terminar": quando a task monitorada falha, esse gatilho pode não disparar, e é justamente esse o dia em que o monitor precisa rodar.

## 5. Anexar um log à mão

Quando uma falha aparecer como **Log indisponível**:

1. Baixe o log na QMC (**Tasks** > selecione a task > histórico > **Download script log**), ou consiga o arquivo de outra forma.
2. Salve em `QlikMonitor\LogsAnexados` com o **ID da task** (`<TaskId>.log`) ou com o **nome da task** (`<nome da task>.log`, sem `\ / : * ? " < > |`).
3. Recarregue o app.

O anexo só é usado se foi salvo **depois** do início da execução que falhou. Assim, um anexo antigo nunca encobre o log de uma falha nova da mesma task.

## 6. Limitações

- O Qlik guarda por padrão só os 4 logs mais recentes de cada app em ArchivedLogs. Para uma verificação diária isso basta, mas uma falha antiga pode ficar sem log.
- O diagnóstico é por regras. Para uma análise mais completa, use a pergunta pronta no claude.ai.
- Só tasks de recarga entram. Tasks de programa externo e de sincronização de usuários ficam de fora.
