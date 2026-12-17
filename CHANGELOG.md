# Histórico de versões

## 3.5.2

- **Mensagem certa quando o servidor de e-mail recusa a senha.** O Gmail fecha a conexão logo depois de recusar a senha, e o app mostrava só "encerrou a conexão na etapa de login". Agora aparece a resposta do servidor, por exemplo "Username and Password not accepted". No caso do Gmail/Google Workspace, a mensagem lembra de usar uma senha de app.

## 3.5.1

- **Correção do envio de e-mail.** Em alguns computadores o servidor de e-mail (o Gmail, por exemplo) encerrava a conexão logo no começo e aparecia só "Connection unexpectedly closed". A causa era o nome do computador, que o programa manda ao servidor e às vezes saía num formato recusado. Agora o nome vai sempre num formato aceito.
- Mensagens de erro do e-mail mais claras: dizem em que etapa a conexão caiu (apresentação, STARTTLS, login ou envio) e a última resposta do servidor.
- As notas da release saem com os acentos certos.

## 3.5.0

- **E-mail pelo próprio app.** Depois da verificação agendada, o monitor manda o relatório por SMTP. O corpo traz as tasks com problema, a causa e os passos para resolver, num formato que funciona no Outlook e no Gmail, e o relatório completo vai em anexo. Dá para enviar só quando houver problema ou todo dia. Se a verificação não conseguir rodar, ele avisa por e-mail. Em Configuração estão o botão de e-mail de teste e, no painel, o botão "Enviar por e-mail". A senha do e-mail fica criptografada, como a do Qlik.
- **Atualização automática.** Ao abrir, o monitor confere se há versão nova no GitHub e atualiza com um clique: baixa, confere o arquivo, troca e reabre, guardando a versão anterior ao lado. Há também uma opção para atualizar sozinho antes da verificação agendada.
- **Versão compilada.** Cada release traz o `QlikMonitor.exe`, que dispensa o Python, além do `qlik_monitor.pyw`.
- O agendamento funciona tanto com o `.exe` quanto com o `.pyw`.

## 3.4

- Exportação de tabelas CSV para uma pasta compartilhada, para alimentar um app do Qlik Sense e o NPrinting.
- App "Monitor de cargas" que roda dentro do Qlik Sense (`qlik/MonitorCargasQlik.qvs`).

## 3.3

- Tempo máximo para baixar cada log (padrão de 60 s) e botão "Cancelar verificação".

## 3.2

- Botão "Perguntar ao Claude": copia uma pergunta pronta com o trecho do log para colar no claude.ai.

## 3.1

- Filtros por tipo de erro e status no painel e no relatório, e gráfico "Erros por tipo".

## 3.0

- Versão em Python, só com a biblioteca padrão, com as mesmas telas da versão em Go.
