<#
  Monitor de tasks do Qlik Sense (Enterprise on Windows) - versao script (legado)
  Roda uma vez por dia na sua maquina (nao precisa instalar nada no servidor).
  Seleciona as tasks por UMA tag e gera um JSON com o resultado do dia.

  Uso:  powershell -ExecutionPolicy Bypass -File qlik-monitor.ps1 -Servidor qlik.empresa.local -Tag Diario
  Na primeira execucao pede usuario e senha da QMC e guarda criptografado.
#>
param(
  [string]$Servidor   = "qlik.suaempresa.local",
  [string]$Tag        = "Diario",
  [string]$PastaSaida = "C:\QlikMonitor",
  [int]$MaxLogKB      = 300,
  [switch]$NovaCredencial
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# Aceita o certificado autoassinado do Qlik (padrao no QSEoW)
if (-not ("TrustAllCerts" -as [type])) {
Add-Type @"
using System.Net;
using System.Security.Cryptography.X509Certificates;
public class TrustAllCerts : ICertificatePolicy {
  public bool CheckValidationResult(ServicePoint sp, X509Certificate cert, WebRequest req, int problem) { return true; }
}
"@
}
[Net.ServicePointManager]::CertificatePolicy = New-Object TrustAllCerts

# --- Credencial: pedida na primeira execucao e guardada criptografada.
#     So o seu usuario do Windows, nesta maquina, consegue abrir o arquivo.
New-Item -ItemType Directory -Force -Path $PastaSaida | Out-Null
$arqCred = Join-Path $PastaSaida "credencial-qlik.xml"
if ($NovaCredencial -or -not (Test-Path $arqCred)) {
  $c = Get-Credential -Message "Usuario e senha que voce usa na QMC (ex.: DOMINIO\usuario)"
  if (-not $c) { throw "Credencial nao informada." }
  $c | Export-Clixml -Path $arqCred
}
$cred = Import-Clixml -Path $arqCred

$xrf  = "QlikMonitor12345"
$base = "https://$Servidor/qrs"
$sess = New-Object Microsoft.PowerShell.Commands.WebRequestSession
$script:ua = "Windows"   # com "Windows" no User-Agent o Qlik tenta login do Windows com a credencial acima

function Url([string]$Caminho) { $sep = if ($Caminho.Contains("?")) { "&" } else { "?" }; return ($base + $Caminho + $sep + "xrfkey=" + $xrf) }
function Hdr { @{ "X-Qlik-Xrfkey" = $xrf; "User-Agent" = $script:ua } }
function Get-Qrs([string]$Caminho) {
  Invoke-RestMethod -Uri (Url $Caminho) -Headers (Hdr) -Credential $cred -WebSession $sess -Method Get
}
function Save-Qrs([string]$Caminho, [string]$Arquivo) {
  # o log baixado fica so na sua pasta de saida
  Invoke-WebRequest -Uri (Url $Caminho) -Headers (Hdr) -Credential $cred -WebSession $sess -UseBasicParsing -OutFile $Arquivo
}
function Test-Sessao { $a = Get-Qrs "/about"; if (-not $a.buildVersion) { throw "o QRS respondeu com a tela de login" } }
function Connect-Formulario {
  # Tela de login do Qlik: abre a pagina de login e envia usuario e senha, guardando o cookie de sessao
  $script:ua = "Mozilla/5.0"
  $r = Invoke-WebRequest -Uri (Url "/about") -Headers (Hdr) -WebSession $sess -UseBasicParsing
  $form = $null
  if ($r.BaseResponse.ResponseUri) { $form = $r.BaseResponse.ResponseUri.AbsoluteUri }
  elseif ($r.BaseResponse.RequestMessage) { $form = $r.BaseResponse.RequestMessage.RequestUri.AbsoluteUri }
  if (-not $form -or $form -notmatch "forms_authentication") { throw "nao encontrei a tela de login do Qlik (endereco final: $form)" }
  $corpo = @{ username = $cred.UserName; pwd = $cred.GetNetworkCredential().Password }
  Invoke-WebRequest -Uri $form -Method Post -Body $corpo -Headers (Hdr) -WebSession $sess -UseBasicParsing | Out-Null
}

# --- Login: tenta o login do Windows; se o Qlik recusar, usa a tela de login (formulario) ---
try { Test-Sessao; $modo = "Windows" }
catch {
  try { Connect-Formulario; Test-Sessao; $modo = "formulario" }
  catch { throw "Nao consegui entrar no Qlik com o usuario $($cred.UserName). Confira o endereco da QMC e a senha (se a senha mudou, rode de novo com -NovaCredencial). Detalhe: $($_.Exception.Message)" }
}
Write-Host "Conectado ao QRS (login $modo) como $($cred.UserName)"
function To-Local($v) {
  if (-not $v) { return $null }
  if ($v -is [datetime]) { $d = $v } else { $d = [datetime]::Parse([string]$v, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind) }
  if ($d.Year -lt 1900) { return $null }
  return $d.ToLocalTime()
}
function Read-Log([string]$Arquivo) {
  $txt = Get-Content -LiteralPath $Arquivo -Raw
  if ($null -eq $txt) { return "" }
  $max = $MaxLogKB * 1024
  if ($txt.Length -gt $max) {
    $txt = $txt.Substring(0, 20000) + "`r`n...[meio do log cortado pelo monitor]...`r`n" + $txt.Substring($txt.Length - ($max - 20000))
  }
  return $txt
}

$statusNomes = @{ 0="NeverStarted";1="Triggered";2="Started";3="Queued";4="AbortInitiated";5="Aborting";6="Aborted";7="FinishedSuccess";8="FinishedFail";9="Skipped";10="Retry";11="Error";12="Reset" }
$hoje     = (Get-Date).Date
$dataStr  = (Get-Date).ToString("yyyy-MM-dd")
$pastaLog = Join-Path $PastaSaida "logs\$dataStr"
New-Item -ItemType Directory -Force -Path $pastaLog | Out-Null

$filtro = [uri]::EscapeDataString("tags.name eq '$Tag'")
$tasks  = @(Get-Qrs "/reloadtask/full?filter=$filtro")
$saida  = @()

foreach ($t in $tasks) {
  $r      = $t.operational.lastExecutionResult
  $codigo = [int]$r.status
  $inicio = To-Local $r.startTime
  $fim    = To-Local $r.stopTime
  $rodouHoje = ($null -ne $inicio) -and ($inicio.Date -eq $hoje)
  $detalhes = @()
  foreach ($d in @($r.details)) { if ($d.message) { $detalhes += [string]$d.message } }

  $log = [ordered]@{ available = $false; text = $null; error = $null; source = $null; file = $null }
  if ($codigo -in 6,8,11) {
    $arq = Join-Path $pastaLog (($t.name -replace '[\\/:*?"<>|]', '_') + ".log")
    try {
      $ref = [string]$r.fileReferenceID
      if (-not $ref -or $ref -eq "00000000-0000-0000-0000-000000000000") { throw "a execucao nao tem referencia de log (fileReferenceID vazio)" }
      $tok = Get-Qrs "/reloadtask/$($t.id)/scriptlog?fileReferenceId=$ref"
      Save-Qrs "/download/reloadtask/$($tok.value)/scriptlog.txt" $arq
      $log.text = Read-Log $arq; $log.available = $true; $log.source = "QRS"; $log.file = $arq
    } catch {
      $erroQrs = $_.Exception.Message
      try {
        if ($r.scriptLogLocation -and (Test-Path -LiteralPath $r.scriptLogLocation)) {
          Copy-Item -LiteralPath $r.scriptLogLocation -Destination $arq -Force
          $log.text = Read-Log $arq; $log.available = $true; $log.source = "pasta de logs"; $log.file = $arq
        } else { $log.error = "Nao foi possivel baixar o log: $erroQrs" }
      } catch { $log.error = "Nao foi possivel baixar o log: $erroQrs / $($_.Exception.Message)" }
    }
  }

  $saida += [ordered]@{
    id = $t.id; name = $t.name; app = $t.app.name; enabled = $t.enabled
    statusCode = $codigo; status = $statusNomes[$codigo]
    startTime = if ($inicio) { $inicio.ToString("o") } else { $null }
    stopTime  = if ($fim) { $fim.ToString("o") } else { $null }
    duration  = $r.duration; ranToday = $rodouHoje
    details   = $detalhes; log = $log
  }
}

$resultado = [ordered]@{ tool = "qlik-monitor"; version = 1; generatedAt = (Get-Date).ToString("o"); date = $dataStr; server = $Servidor; tag = $Tag; tasks = $saida }
$destino = Join-Path $PastaSaida "qlik-monitor-$dataStr.json"
[IO.File]::WriteAllText($destino, ($resultado | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding $false))
Write-Host "OK: $($saida.Count) tasks com a tag '$Tag'. Arquivo: $destino"
