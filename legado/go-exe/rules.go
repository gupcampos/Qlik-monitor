package main

// Diagnóstico: regras de erros conhecidos do Qlik e, se houver chave, análise pelo Claude.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
)

type Diag struct {
	Categoria string   `json:"categoria"`
	Causa     string   `json:"causa"`
	Trecho    string   `json:"trecho"`
	Solucao   []string `json:"solucao"`
	Prevencao string   `json:"prevencao,omitempty"`
	Confianca string   `json:"confianca,omitempty"`
	Fonte     string   `json:"fonte,omitempty"`
}

type rule struct {
	re    *regexp.Regexp
	cat   string
	causa string
	sol   []string
}

var rules = []rule{
	{regexp.MustCompile(`(?i)cannot open file|não é possível abrir o arquivo|nao e possivel abrir|path not found|the system cannot find the (file|path)|could not find file|file not found`), "Arquivo de origem",
		"O script tentou ler um arquivo (QVD, Excel, CSV) que não existe no caminho ou que a conta de serviço do Qlik não consegue acessar.",
		[]string{"Confira se o arquivo existe no caminho exato mostrado no log, com data de hoje.", "Se o arquivo é gerado por outra task ou sistema, veja se esse processo terminou antes desta carga (gatilho \"quando a task X terminar\").", "Teste o acesso com a conta de serviço do Qlik (não a sua): leitura na pasta e no compartilhamento.", "Use conexões lib:// em vez de unidades mapeadas (G:\\), que não existem para a conta de serviço."}},
	{regexp.MustCompile(`(?i)field ['"]?[^'"\n]*['"]? not found|campo ['"]?[^'"\n]*['"]? não encontrado|field not found|unknown field`), "Campo inexistente",
		"O script referencia um campo que não existe mais na origem ou foi renomeado.",
		[]string{"Localize no log o nome do campo e a tabela da instrução que falhou.", "Compare com a estrutura atual da tabela/arquivo de origem (coluna renomeada, removida ou com maiúsculas diferentes).", "Ajuste o script ou crie um alias; se a coluna pode faltar, trate antes do LOAD."}},
	{regexp.MustCompile(`(?i)table ['"]?[^'"\n]*['"]? not found|tabela ['"]?[^'"\n]*['"]? não encontrada|table not found`), "Tabela não encontrada",
		"Um RESIDENT, DROP, JOIN ou STORE usa uma tabela que não existe naquele ponto do script.",
		[]string{"Veja se a tabela foi concatenada automaticamente a outra com os mesmos campos (ela some com o nome original). Use NoConcatenate.", "Confira se o LOAD que cria a tabela rodou sem erro e se a ordem das seções está certa.", "Cheque se a tabela foi descartada (DROP) antes do uso."}},
	{regexp.MustCompile(`(?i)login failed|falha (de|no) logon|invalid (user|password|credentials)|senha inválida|authentication failed|password expired|senha expirada|ORA-01017|ORA-28001`), "Credencial do banco",
		"A conexão com o banco recusou o usuário ou a senha (senha expirada, usuário bloqueado ou alterado).",
		[]string{"Abra a conexão no Data load editor ou em QMC > Data connections e teste com as credenciais atuais.", "Peça ao DBA para ver se o usuário está bloqueado ou se a senha expirou; atualize a senha na data connection.", "Se usa autenticação do Windows, confirme que a conta de serviço do Qlik tem acesso ao banco."}},
	{regexp.MustCompile(`(?i)ORA-\d+|SQL##f|SQLSTATE|ErrorSource:|ODBC|OLE ?DB|connector reply error|sql server|could not connect|connection (refused|reset|failed)|network-related|TNS:`), "Conexão / consulta ao banco",
		"A consulta ao banco de dados falhou: banco indisponível, rede, timeout ou erro na própria query.",
		[]string{"Leia a mensagem do banco no log (ErrorMsg / ORA- / SQLSTATE): ela diz se é conexão, permissão ou sintaxe.", "Teste a conexão pela QMC ou pelo Data load editor.", "Rode a query direto no banco para ver se ainda funciona (tabela/coluna alterada, permissão retirada).", "Se for intermitente, veja a janela de manutenção do banco e configure retentativas na task."}},
	{regexp.MustCompile(`(?i)timeout|timed out|tempo limite|tempo esgotado`), "Tempo esgotado",
		"Uma operação demorou mais que o limite (consulta ao banco, rede ou o timeout da própria task).",
		[]string{"Veja no log qual instrução estava rodando quando estourou.", "Otimize a consulta (carga incremental, filtros, índices) ou aumente o timeout do driver.", "Em QMC > Tasks > Execution, confira o \"Task session timeout\".", "Evite que esta task rode junto com outras cargas pesadas."}},
	{regexp.MustCompile(`(?i)out of memory|outofmemory|memória insuficiente|not enough memory|allocated memory|working set|insufficient memory`), "Memória",
		"O motor do Qlik ficou sem memória durante a carga.",
		[]string{"Veja no log a tabela que estava carregando; joins sem chave correta multiplicam linhas.", "Reduza colunas e linhas (carga incremental, só campos usados).", "Verifique o uso de memória do servidor no horário e os limites de working set do Engine na QMC.", "Distribua as cargas pesadas em horários diferentes."}},
	{regexp.MustCompile(`(?i)data connection[^\n]*(not found|could not be found|não encontrad)|lib://[^\n]*(not found|could not|não)|connection ['"][^'"\n]*['"] (not found|does not exist)`), "Data connection",
		"A conexão lib:// usada no script não existe, foi renomeada ou o dono da task não tem permissão sobre ela.",
		[]string{"Confira em QMC > Data connections se o nome está exatamente igual ao do script.", "Verifique as regras de segurança: quem executa a task precisa de leitura na conexão.", "Se a conexão foi recriada, ajuste o nome no script."}},
	{regexp.MustCompile(`(?i)access (is )?denied|acesso negado|permission denied|not authorized|unauthorized|forbidden|\b403\b`), "Permissão",
		"A conta que executa a carga não tem permissão no recurso acessado (pasta, arquivo, banco ou conexão).",
		[]string{"Identifique no log qual recurso foi negado.", "Dê permissão à conta de serviço do Qlik (ou ao dono da task) nesse recurso.", "Confira as regras de segurança da QMC para data connections."}},
	{regexp.MustCompile(`(?i)no space left|not enough space|espaço insuficiente|disk (is )?full|disco cheio`), "Disco cheio",
		"Não há espaço em disco para gravar QVDs, logs ou o próprio app.",
		[]string{"Libere espaço no compartilhamento do Qlik (logs antigos, QVDs obsoletos).", "Monitore o espaço livre do servidor e do share."}},
	{regexp.MustCompile(`(?i)syntax error|erro de sintaxe|unexpected token|unexpected end|unknown statement|instrução desconhecida`), "Sintaxe do script",
		"Há um erro de sintaxe no script de carga (vírgula, parênteses, aspas ou ponto e vírgula).",
		[]string{"Abra o app no Data load editor e use o depurador para achar a linha.", "Veja se alguém editou o script recentemente ou se uma variável vazia gerou um SQL inválido."}},
	{regexp.MustCompile(`(?i)not a valid qvd|corrupt|corrompid|bad qvd|unexpected end of qvd`), "QVD corrompido",
		"O QVD de origem está incompleto ou corrompido, geralmente porque a carga que o gera falhou no meio.",
		[]string{"Rode de novo a task que gera esse QVD e confira se terminou com sucesso.", "Garanta que esta task só comece quando a geradora terminar."}},
	{regexp.MustCompile(`(?i)aborted|abortad|reload was cancelled|cancelad`), "Execução abortada",
		"A recarga foi interrompida, por um usuário, pelo timeout da task ou por reinício de serviço.",
		[]string{"Veja no histórico da task na QMC quem ou qual evento abortou.", "Se foi o timeout, revise o \"Task session timeout\" e o tempo normal da carga.", "Confira se os serviços do Qlik foram reiniciados no horário."}},
	{regexp.MustCompile(`(?i)engine[^\n]*(not available|unavailable|indisponível)|no (available )?engine|node[^\n]*unavailable|scheduler[^\n]*(not|unable)`), "Infraestrutura Qlik",
		"O scheduler não conseguiu um engine/nó disponível para executar a carga.",
		[]string{"Confira em QMC > Nodes e Service cluster se os serviços estão rodando.", "Veja os logs do Scheduler e do Engine no horário da falha.", "Reexecute a task quando o nó estiver disponível."}},
	{regexp.MustCompile(`(?i)general script error|erro geral de script|execution failed|execution of script failed`), "Erro de script",
		"O script parou com erro; a instrução logo acima, no log, é a que falhou.",
		[]string{"Leia as linhas imediatamente anteriores ao erro no log para achar a instrução.", "Abra o app e rode a carga no Data load editor para reproduzir."}},
}

var errLineRe = regexp.MustCompile(`(?i)error|erro|fail|falh|exception|denied|negado|not found|não encontrad|aborted|abortad|ORA-\d|SQLSTATE|timeout`)
var lineNumRe = regexp.MustCompile(`^\d+:\s?`)

func lines(s string) []string { return strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") }

// excerpt: linhas com erro (com contexto) + fim do log.
func excerpt(txt string, max int) string {
	L := lines(txt)
	hit := map[int]bool{}
	for i, l := range L {
		if errLineRe.MatchString(l) {
			for j := i - 6; j <= i+3; j++ {
				if j >= 0 && j < len(L) {
					hit[j] = true
				}
			}
		}
	}
	idx := make([]int, 0, len(hit))
	for i := range hit {
		idx = append(idx, i)
	}
	sort.Ints(idx)
	if len(idx) > 250 {
		idx = idx[len(idx)-250:]
	}
	var b strings.Builder
	b.WriteString("--- linhas com erro (com contexto) ---\n")
	for _, i := range idx {
		fmt.Fprintf(&b, "%d: %s\n", i+1, L[i])
	}
	b.WriteString("--- últimas 120 linhas do log ---\n")
	start := len(L) - 120
	if start < 0 {
		start = 0
	}
	b.WriteString(strings.Join(L[start:], "\n"))
	out := b.String()
	if len(out) > max {
		out = out[len(out)-max:]
	}
	return out
}

func lastErrLine(txt string) string {
	L := lines(txt)
	for i := len(L) - 1; i >= 0; i-- {
		if strings.TrimSpace(L[i]) != "" && errLineRe.MatchString(L[i]) {
			return clip(strings.TrimSpace(L[i]), 400)
		}
	}
	return ""
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

func diagRegras(t *Task, txt string) *Diag {
	if t != nil && t.StatusCode == 9 {
		return &Diag{Categoria: "Task pulada", Causa: "A task foi pulada porque a task da qual ela depende não terminou com sucesso.", Solucao: []string{"Resolva primeiro a falha da task anterior na cadeia.", "Depois reexecute esta task na QMC ou aguarde o próximo gatilho."}, Fonte: "regras"}
	}
	if t != nil && kind(t) == "notrun" {
		return &Diag{Categoria: "Não executou hoje", Causa: "A última execução não é de hoje: a task não foi disparada.", Solucao: []string{"Em QMC > Tasks, veja se a task e o gatilho estão habilitados.", "Se o gatilho depende de outra task, veja se a anterior falhou.", "Confira se o serviço Qlik Sense Scheduler estava rodando no horário."}, Fonte: "regras"}
	}
	src := ""
	if txt != "" {
		src = excerpt(txt, 20000)
	}
	if t != nil {
		src += "\n" + strings.Join(t.Details, "\n")
	}
	for _, r := range rules {
		if r.re.MatchString(src) {
			L := lines(src)
			line := ""
			for i := len(L) - 1; i >= 0; i-- {
				if r.re.MatchString(L[i]) {
					line = clip(strings.TrimSpace(lineNumRe.ReplaceAllString(L[i], "")), 400)
					break
				}
			}
			return &Diag{Categoria: r.cat, Causa: r.causa, Solucao: r.sol, Trecho: line, Fonte: "regras"}
		}
	}
	if txt != "" {
		return &Diag{Categoria: "Não identificado", Causa: "Nenhum padrão conhecido no log. A linha de erro mais provável está abaixo.", Trecho: lastErrLine(txt), Solucao: []string{"Leia o log ao redor da linha marcada.", "Cadastre a chave do Claude em Configuração para uma análise completa do log."}, Fonte: "regras"}
	}
	return &Diag{Categoria: "Não identificado", Causa: "Sem log e sem mensagem que identifique o erro.", Solucao: []string{"Anexe o log manualmente pelo botão “Anexar log” no cartão da task.", "Na QMC: Tasks > selecione a task > histórico > Download script log."}, Fonte: "regras"}
}

const claudeModel = "claude-sonnet-5-5"

func diagClaude(key string, t *Task, txt string) (*Diag, error) {
	name, app, status, start := "(log avulso)", "—", "—", "—"
	var details []string
	if t != nil {
		name, app, status, start, details = t.Name, t.App, t.Status, t.StartTime, t.Details
	}
	det := strings.Join(details, "\n")
	if det == "" {
		det = "(nenhuma)"
	}
	logPart := "O log NÃO está disponível. Baseie-se só nas mensagens da QMC e diga o que falta para confirmar."
	if txt != "" {
		logPart = "Log da recarga (trechos selecionados, com número da linha):\n\"\"\"\n" + excerpt(txt, 30000) + "\n\"\"\""
	}
	prompt := fmt.Sprintf(`Você é especialista em Qlik Sense Enterprise on Windows (QMC, QRS, Scheduler, Engine e script de carga). Analise a falha de uma recarga e diga a causa e como resolver.

Task: %s
App: %s
Status na QMC: %s
Início: %s
Mensagens da QMC:
%s

%s

Responda SOMENTE com um JSON válido, em português do Brasil, neste formato:
{"categoria":"2 a 4 palavras","causa":"1 a 3 frases dizendo o que falhou e por quê","trecho":"a linha exata do log que mostra o erro, ou vazio","solucao":["passo concreto 1","passo 2"],"prevencao":"1 frase","confianca":"alta|média|baixa"}
Seja específico: cite nomes de tabela, campo, arquivo ou conexão que aparecem no log.`, name, app, status, start, det, logPart)

	body, _ := json.Marshal(map[string]any{
		"model": claudeModel, "max_tokens": 2000,
		"messages": []map[string]string{{"role": "user", "content": prompt}},
	})
	req, _ := http.NewRequest("POST", "https://api.anthropic.com/v1/messages", bytes.NewReader(body))
	req.Header.Set("x-api-key", key)
	req.Header.Set("anthropic-version", "2023-06-01")
	req.Header.Set("content-type", "application/json")
	resp, err := (&http.Client{Timeout: 150 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("API do Claude respondeu HTTP %d: %s", resp.StatusCode, clip(string(rb), 200))
	}
	var r struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(rb, &r); err != nil {
		return nil, err
	}
	var sb strings.Builder
	for _, c := range r.Content {
		if c.Type == "text" {
			sb.WriteString(c.Text)
		}
	}
	s := sb.String()
	a, b := strings.Index(s, "{"), strings.LastIndex(s, "}")
	if a < 0 || b < a {
		return nil, errors.New("resposta do Claude fora do formato")
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(s[a:b+1]), &raw); err != nil {
		return nil, err
	}
	str := func(k string) string { v, _ := raw[k].(string); return v }
	d := &Diag{Categoria: str("categoria"), Causa: str("causa"), Trecho: str("trecho"), Prevencao: str("prevencao"), Confianca: str("confianca"), Fonte: "Claude"}
	switch v := raw["solucao"].(type) {
	case []any:
		for _, x := range v {
			d.Solucao = append(d.Solucao, fmt.Sprint(x))
		}
	case string:
		d.Solucao = []string{v}
	}
	return d, nil
}

func diagnosticar(apiKey string, t *Task, txt string) *Diag {
	if apiKey != "" && (t == nil || kind(t) == "fail") {
		if d, err := diagClaude(apiKey, t, txt); err == nil {
			return d
		} else {
			say("Análise pelo Claude indisponível (%v); usando as regras.", err)
		}
	}
	return diagRegras(t, txt)
}

// decodeLog lida com logs em UTF-8 ou UTF-16 (comum no Qlik).
func decodeLog(b []byte) string {
	switch {
	case len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE:
		return u16(b[2:], false)
	case len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF:
		return u16(b[2:], true)
	case len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF:
		return string(b[3:])
	}
	z := 0
	for i := 1; i < len(b) && i < 2000; i += 2 {
		if b[i] == 0 {
			z++
		}
	}
	if z > 300 {
		return u16(b, false)
	}
	return string(b)
}

func u16(b []byte, be bool) string {
	n := len(b) / 2
	u := make([]uint16, n)
	for i := 0; i < n; i++ {
		if be {
			u[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
		} else {
			u[i] = uint16(b[2*i+1])<<8 | uint16(b[2*i])
		}
	}
	return string(utf16.Decode(u))
}

func capLog(s string) string {
	const max = 300 * 1024
	if len(s) <= max {
		return s
	}
	return strings.ToValidUTF8(s[:20000]+"\n...[meio do log cortado pelo monitor]...\n"+s[len(s)-(max-20000):], "")
}
