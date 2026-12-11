//go:build windows

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

var (
	crypt32    = syscall.NewLazyDLL("crypt32.dll")
	kernel32   = syscall.NewLazyDLL("kernel32.dll")
	user32     = syscall.NewLazyDLL("user32.dll")
	pProtect   = crypt32.NewProc("CryptProtectData")
	pUnprotect = crypt32.NewProc("CryptUnprotectData")
	pLocalFree = kernel32.NewProc("LocalFree")
	pMsgBox    = user32.NewProc("MessageBoxW")
)

type dataBlob struct {
	n uint32
	p *byte
}

func newBlob(d []byte) *dataBlob {
	if len(d) == 0 {
		return &dataBlob{}
	}
	return &dataBlob{n: uint32(len(d)), p: &d[0]}
}

func (b *dataBlob) bytes() []byte {
	out := make([]byte, b.n)
	copy(out, unsafe.Slice(b.p, b.n))
	return out
}

const cryptUIForbidden = 0x1

// protect/unprotect: DPAPI do Windows, ligado ao seu usuário neste computador.
func protect(d []byte) ([]byte, error) {
	var out dataBlob
	r, _, err := pProtect.Call(uintptr(unsafe.Pointer(newBlob(d))), 0, 0, 0, 0, cryptUIForbidden, uintptr(unsafe.Pointer(&out)))
	if r == 0 {
		return nil, err
	}
	defer pLocalFree.Call(uintptr(unsafe.Pointer(out.p)))
	return out.bytes(), nil
}

func unprotect(d []byte) ([]byte, error) {
	var out dataBlob
	r, _, err := pUnprotect.Call(uintptr(unsafe.Pointer(newBlob(d))), 0, 0, 0, 0, cryptUIForbidden, uintptr(unsafe.Pointer(&out)))
	if r == 0 {
		return nil, err
	}
	defer pLocalFree.Call(uintptr(unsafe.Pointer(out.p)))
	return out.bytes(), nil
}

func mensagem(titulo, texto string) {
	t, _ := syscall.UTF16PtrFromString(titulo)
	m, _ := syscall.UTF16PtrFromString(texto)
	pMsgBox.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), 0x40)
}

func oculto(name string, args ...string) *exec.Cmd {
	c := exec.Command(name, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	return c
}

func abrir(path string) {
	oculto("rundll32", "url.dll,FileProtocolHandler", path).Start()
}

// abrirJanela: Edge (ou Chrome) em modo aplicativo, sem barra de endereço.
func abrirJanela(url string) {
	var cands []string
	for _, env := range []string{"ProgramFiles(x86)", "ProgramFiles", "LocalAppData"} {
		if base := os.Getenv(env); base != "" {
			cands = append(cands,
				filepath.Join(base, `Microsoft\Edge\Application\msedge.exe`),
				filepath.Join(base, `Google\Chrome\Application\chrome.exe`))
		}
	}
	for _, c := range cands {
		if _, err := os.Stat(c); err == nil {
			if exec.Command(c, "--app="+url, "--window-size=1320,900", "--no-first-run").Start() == nil {
				return
			}
		}
	}
	abrir(url)
}

func criarAgenda(nome, hora string) error {
	exe, _ := os.Executable()
	out, err := oculto("schtasks", "/Create", "/F", "/TN", nome, "/SC", "DAILY", "/ST", hora, "/TR", `"`+exe+`" --auto`).CombinedOutput()
	if err != nil {
		return fmt.Errorf("não consegui criar o agendamento: %s", strings.TrimSpace(string(out)))
	}
	ps := fmt.Sprintf(`$t=Get-ScheduledTask -TaskName '%s'; $t.Settings.StartWhenAvailable=$true; $t.Settings.DisallowStartIfOnBatteries=$false; $t.Settings.StopIfGoingOnBatteries=$false; Set-ScheduledTask -InputObject $t | Out-Null`, strings.ReplaceAll(nome, "'", "''"))
	oculto("powershell", "-NoProfile", "-NonInteractive", "-Command", ps).Run()
	return nil
}

func removerAgenda(nome string) error {
	out, err := oculto("schtasks", "/Delete", "/F", "/TN", nome).CombinedOutput()
	if err != nil {
		return fmt.Errorf("não consegui remover: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func consultarAgenda(nome string) map[string]any {
	ps := fmt.Sprintf(`$t=Get-ScheduledTask -TaskName '%s' -ErrorAction SilentlyContinue
if(-not $t){ '{"existe":false}'; exit }
$i=$t|Get-ScheduledTaskInfo
$f={param($d) if($d -and $d.Year -gt 2000){$d.ToString('dd/MM/yyyy HH:mm')}else{''}}
[pscustomobject]@{existe=$true; hora=([datetime]$t.Triggers[0].StartBoundary).ToString('HH:mm'); proxima=(& $f $i.NextRunTime); ultima=(& $f $i.LastRunTime); exe=$t.Actions[0].Execute} | ConvertTo-Json -Compress`, strings.ReplaceAll(nome, "'", "''"))
	out, err := oculto("powershell", "-NoProfile", "-NonInteractive", "-Command", ps).Output()
	res := map[string]any{"existe": false}
	if err == nil {
		json.Unmarshal([]byte(strings.TrimSpace(string(out))), &res)
	}
	if e, ok := res["exe"].(string); ok {
		me, _ := os.Executable()
		res["outroLocal"] = !strings.EqualFold(strings.Trim(e, `"`), me)
		delete(res, "exe")
	}
	return res
}
