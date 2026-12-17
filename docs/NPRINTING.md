# Relatório diário por e-mail com o Qlik NPrinting

O NPrinting monta relatórios a partir de apps do Qlik Sense. Há dois jeitos de alimentar esse app:

- **App "Monitor de cargas" dentro do Qlik (recomendado):** o próprio app consulta o QRS e lê os logs, sem depender de nenhum computador. Monte o app pelo guia [APP_QLIK.md](APP_QLIK.md) e vá direto para a **etapa 3** abaixo. Os campos e as variáveis têm os mesmos nomes. Nesse caso o fluxo é: 09:00 recarga do app → 09:10 metadados do NPrinting → 09:20 envio.
- **Monitor em Python + CSV:** o monitor grava tabelas numa pasta compartilhada e um app simples as carrega. Siga as etapas 1, 2 e 3.

No caminho com o monitor em Python, o envio diário funciona em três etapas:

```
09:00  Monitor de cargas      verifica as tasks e grava 3 CSVs na pasta compartilhada
09:15  Qlik Sense (QMC)       recarrega o app "Monitor de cargas", que lê esses CSVs
09:25  NPrinting              atualiza os metadados da conexão com o app
09:35  NPrinting              gera o relatório HTML e envia no corpo do e-mail
```

Os horários são sugestões. O que importa é a ordem e uma folga entre as etapas.

---

## 1. Monitor: gravar os dados numa pasta que o Qlik enxerga

1. Crie uma pasta compartilhada, por exemplo `\\servidor\QlikMonitor`.
   - Você (ou a conta que roda o monitor) precisa de **escrita** nela.
   - A **conta de serviço do Qlik Sense** precisa de **leitura**.
2. No monitor, vá em **Configuração > Conexão** e preencha **"Pasta compartilhada para o Qlik Sense / NPrinting"** com esse caminho. Clique em **Salvar conexão**.
3. Clique em **Exportar dados para o Qlik agora** e confira se a pasta recebeu:

| Arquivo | Uma linha por | Principais colunas |
| --- | --- | --- |
| `qlik-monitor-execucoes.csv` | verificação (dia) | Data, VerificadoEm, TotalTasks, Problemas, Falhas, NaoRodaram, Puladas, FalhasSemLog |
| `qlik-monitor-tasks.csv` | task por dia | Task, App, Stream, Situacao, Inicio, Duracao, TipoErro, Causa, LinhaErro, LogDisponivel, MotivoSemLog, MensagensQMC |
| `qlik-monitor-solucoes.csv` | passo de solução | Data, TaskId, Passo, Solucao |

Daí em diante, os arquivos são atualizados a cada verificação e a cada log anexado. Eles guardam os últimos 120 dias.

> **O monitor precisa rodar todo dia.** Se ele estiver num computador que fica desligado às 09:00, o e-mail daquele dia sai com o assunto "a verificação de hoje não rodou". Para um envio confiável, deixe o monitor numa máquina Windows sempre ligada (uma VM, por exemplo), com Python, logada com o usuário que tem acesso à QMC.

## 2. Qlik Sense: app "Monitor de cargas"

1. **Data connection:** na QMC, em **Data connections**, crie uma do tipo **Pasta** chamada **`QlikMonitor`**, apontando para `\\servidor\QlikMonitor`.
2. **App:** crie um app novo chamado **Monitor de cargas**. No **Editor de carga de dados**, cole o conteúdo de [`qlik/MonitorCargas.qvs`](../qlik/MonitorCargas.qvs) e recarregue.
3. **Pasta "NPrinting":** crie uma pasta (sheet) chamada **NPrinting** com estes objetos, que o relatório vai usar:

   | Objeto (tabela simples) | Dimensões | Medida |
   | --- | --- | --- |
   | **Falhas da última verificação** | Task, App, Situacao, TipoErro, Causa, LinhaErro, MotivoSemLog | `Sum(FlagProblema)` (deixe a coluna visível) |
   | **Erros por tipo** | TipoErro | `Sum(FlagProblema)` |
   | **Como resolver** | Task, PassoSolucao (ordenar por Passo) | `Sum(FlagProblema)` (deixe a coluna visível) |
   | **Todas as tasks** (opcional) | Task, App, Situacao, Inicio, Duracao | `Count(TaskId)` |

   Em cada tabela, desmarque "Incluir valores zero" para mostrar só as tasks com problema. A tabela "Todas as tasks" é a exceção.
4. **Publicação:** publique o app num stream que a conta do NPrinting consiga ler.
5. **Recarga diária:** na QMC, em **Tasks**, crie uma tarefa de recarga para o app, todo dia às 09:15.

O script já cria as variáveis que o e-mail usa. Elas consideram só a última verificação:

| Variável | Exemplo |
| --- | --- |
| `vAssunto` | "Cargas Qlik 16/12: 3 task(s) precisam de atenção". Se o monitor não rodou hoje: "a verificação de hoje não rodou" |
| `vUltimaData`, `vVerificadoEm` | 16/12/2026, 16/12/2026 09:00 |
| `vTotalTasks`, `vProblemas`, `vFalhas`, `vFalhasSemLog` | totais do dia |
| `vVerificouHoje` | Sim ou Não |

## 3. NPrinting: relatório HTML no corpo do e-mail

O NPrinting só coloca no **corpo** do e-mail relatórios do tipo **HTML** (ou entidades do Qlik como imagem). Os outros tipos vão como anexo. Antes de tudo, o servidor de e-mail (SMTP) precisa estar configurado no NPrinting.

1. **App e conexão**
   - No NPrinting, crie um app (ex.: *Monitor de cargas*).
   - Crie uma **conexão** com o app do Qlik Sense e espere a primeira carga de metadados terminar.
2. **Filtro**
   - Em **Filtros**, crie *Última verificação*, com o campo `UltimaVerificacao` = `Sim`.
3. **Relatório HTML**
   - Em **Relatórios**, crie um relatório do tipo **HTML** (ex.: *Cargas do dia*), aplique o filtro *Última verificação* e abra o **template**.
   - No editor, adicione as tabelas da pasta NPrinting (Falhas da última verificação, Erros por tipo, Como resolver) e as variáveis.
   - Estrutura sugerida:
     - **Título:** "Cargas Qlik — %%vUltimaData%%"
     - **Resumo:** "%%vProblemas%% de %%vTotalTasks%% tasks precisam de atenção · verificado em %%vVerificadoEm%%"
     - Tabela **Falhas da última verificação**
     - Tabela **Erros por tipo**
     - Tabela **Como resolver**
     - **Rodapé:** "Tasks sem log: %%vFalhasSemLog%% — anexe o log no Monitor para refazer o diagnóstico."

     Use os tags que o próprio editor insere; os `%%...%%` acima indicam só onde cada variável entra.
4. **Publish task**
   - Em **Tarefas > Publish tasks**, crie a tarefa e adicione o relatório *Cargas do dia*.
   - Para o relatório ir só no corpo do e-mail, desligue o anexo dele. Se quiser também um Excel ou PDF anexado, crie um segundo relatório e marque só ele como anexo.
   - Em **Destinatários**, inclua os usuários ou grupos que devem receber.
   - Em **Mensagem de e-mail**:
     - **Formato:** HTML
     - **Assunto:** a variável `vAssunto`
     - **Corpo:** o tag do relatório *Cargas do dia*
5. **Agendamento (triggers)**
   - **Metadados:** na conexão, um trigger diário às 09:25 para recarregar os metadados. Sem isso, o relatório sai com os dados da véspera.
   - **Envio:** na publish task, um trigger diário às 09:35.
6. **Teste:** clique em **Executar agora** na publish task e confira o e-mail.

### Opcional

- **E-mail só quando houver problema:** crie uma condição no NPrinting com a expressão `Sum({<UltimaVerificacao={'Sim'}>} FlagProblema) > 0` ou `Max(Data) <> Today()`, e aplique na publish task.
- **Disparo logo após a recarga:** em vez de horários fixos, a recarga do app pode chamar a API do NPrinting para recarregar os metadados e disparar a publish task. Dá mais trabalho de configurar, mas elimina as folgas entre as etapas.

## Problemas comuns

| Sintoma | O que verificar |
| --- | --- |
| A recarga do app falha com "Cannot open file" | A conta de serviço do Qlik não lê a pasta, ou a data connection não se chama `QlikMonitor` |
| O e-mail sai com os dados de ontem | O trigger de metadados do NPrinting não rodou depois da recarga do app, ou o monitor não rodou |
| Assunto "a verificação de hoje não rodou" | O computador do monitor estava desligado ou sem rede às 09:00. Veja `erros.log` na pasta dos relatórios |
| Os CSVs não aparecem na pasta | Veja a mensagem no andamento da verificação ou `erros.log`: normalmente é falta de permissão de escrita |
