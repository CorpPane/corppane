<#
.SYNOPSIS
Compila, configura a politica local, pareia e sobe o no processador Linux (`motor`) no Docker Desktop do PC Windows.

.EXAMPLE
.\deploy\no-windows\iniciar-no-processador.ps1 -UrlServidor "wss://servidor.exemplo:8443" -CodigoPareamento "ABCD-1234"

.EXAMPLE
.\deploy\no-windows\iniciar-no-processador.ps1 -CodigoPareamento "corppane-convite:..." -PastasPermitidas @("C:\meus-projetos")
#>
[CmdletBinding()]
param(
  [string]$UrlServidor = "",
  [string]$CodigoPareamento = "",
  [string]$NomeNo = "pc-principal-win",
  [string[]]$PastasPermitidas = @(),
  [string]$NomeAreaPadrao = "trabalho",
  [string]$PastaPadrao = "",
  [switch]$CriarPastas,
  [int]$MaxSessoesAcordadas = 24,
  [int]$MemoriaNoMb = 32768,
  [int]$MemoriaSessaoMb = 4096,
  [string[]]$AgentesPermitidos = @("claude", "opencode", "codex", "gemini", "antigravity", "deepseek"),
  [string[]]$ModosPermitidos = @("pergunta_sempre", "aceita_edicoes", "planejamento", "automatico", "sem_permissao"),
  [string]$NomeContainer = "corppane-no-pc",
  [string]$NomeImagem = "corppane-motor-pc:local",
  [string]$NomeVolume = "corppane-motor-pc-estado",
  [switch]$SemLoginNoAgente,
  [switch]$PermitirLoginNoAgente,
  [switch]$SoloBuild
)

$ErrorActionPreference = "Stop"

function Expandir-Lista {
  param([string[]]$Itens)
  $resultado = New-Object System.Collections.Generic.List[string]
  foreach ($item in $Itens) {
    if ([string]::IsNullOrWhiteSpace($item)) { continue }
    foreach ($parte in ($item -split "[,;]")) {
      $limpo = $parte.Trim()
      if (-not [string]::IsNullOrWhiteSpace($limpo)) {
        $resultado.Add($limpo)
      }
    }
  }
  return ,$resultado.ToArray()
}

function Formatar-ListaToml {
  param([string[]]$Itens)
  $escapados = @()
  foreach ($i in $Itens) {
    $v = $i.Replace("\", "\\").Replace('"', '\"')
    $escapados += "`"$v`""
  }
  return "[" + ($escapados -join ", ") + "]"
}

if ($NomeNo -notmatch "^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$") {
  throw "NomeNo invalido: use 1..63 caracteres alfanumericos, '.', '_' ou '-'."
}
if ($MaxSessoesAcordadas -lt 0 -or $MaxSessoesAcordadas -gt 256) {
  throw "MaxSessoesAcordadas deve ficar entre 0 e 256."
}
if ($MemoriaNoMb -lt 512 -or $MemoriaNoMb -gt 524288) {
  throw "MemoriaNoMb deve ficar entre 512 e 524288."
}
if ($MemoriaSessaoMb -lt 256 -or $MemoriaSessaoMb -gt $MemoriaNoMb) {
  throw "MemoriaSessaoMb deve ficar entre 256 e MemoriaNoMb ($MemoriaNoMb)."
}

if ($NomeAreaPadrao -notmatch "^[a-z0-9][a-z0-9-]{0,30}$") {
  throw "NomeAreaPadrao invalido: use 1..31 letras minusculas, digitos e hifen."
}

$PastasLista = Expandir-Lista -Itens $PastasPermitidas
$UsandoPastaPadrao = $false
if ($PastasLista.Count -eq 0) {
  $UsandoPastaPadrao = $true
  $BaseUsuario = if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) { $env:USERPROFILE } else { $HOME }
  $PastaAuto = if (-not [string]::IsNullOrWhiteSpace($PastaPadrao)) { $PastaPadrao } else { Join-Path (Join-Path (Join-Path $BaseUsuario "corppane") "areas") $NomeAreaPadrao }
  if (-not (Test-Path -LiteralPath $PastaAuto -PathType Container)) {
    Write-Host "Criando pasta padrao do CorpPane em '$PastaAuto'..." -ForegroundColor Cyan
    New-Item -ItemType Directory -Path $PastaAuto -Force | Out-Null
  }
  $PastasLista = @($PastaAuto)
}
$AgentesLista = Expandir-Lista -Itens $AgentesPermitidos
if ($AgentesLista.Count -eq 0) {
  throw "Informe ao menos um agente em -AgentesPermitidos."
}
$ModosLista = Expandir-Lista -Itens $ModosPermitidos
if ($ModosLista.Count -eq 0) {
  throw "Informe ao menos um modo em -ModosPermitidos."
}

$CodigoLimpo = $CodigoPareamento.Trim()
$EhConvite = $CodigoLimpo.StartsWith("corppane-convite:")
$UrlWss = ""
if (-not [string]::IsNullOrWhiteSpace($UrlServidor)) {
  $uri = $null
  if (-not [System.Uri]::TryCreate($UrlServidor.Trim(), [System.UriKind]::Absolute, [ref]$uri)) {
    throw "UrlServidor invalida: $UrlServidor"
  }
  if ($uri.Scheme -ne "wss" -and $uri.Scheme -ne "https") {
    throw "UrlServidor deve usar wss:// ou https://."
  }
  if (-not [string]::IsNullOrEmpty($uri.UserInfo) -or -not [string]::IsNullOrEmpty($uri.Query) -or -not [string]::IsNullOrEmpty($uri.Fragment)) {
    throw "UrlServidor nao pode conter credenciais, query nem fragmento."
  }
  $builder = New-Object System.UriBuilder($uri)
  $builder.Scheme = "wss"
  $UrlWss = $builder.Uri.AbsoluteUri.TrimEnd("/")
} elseif (-not [string]::IsNullOrWhiteSpace($CodigoLimpo) -and -not $EhConvite) {
  throw "Informe -UrlServidor quando -CodigoPareamento nao comeca com 'corppane-convite:'."
}

# 1. Validar Docker Desktop ativo
$null = & docker info --format "{{.ServerVersion}}" 2>$null
if ($LASTEXITCODE -ne 0) {
  throw "Docker Desktop nao esta ativo ou inacessivel. Inicie o Docker Desktop com backend WSL2 e tente novamente."
}

$RaizRepo = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$Dockerfile = Join-Path $PSScriptRoot "Dockerfile.motor-pc"
if (-not (Test-Path -LiteralPath $Dockerfile -PathType Leaf)) {
  throw "Dockerfile nao encontrado: $Dockerfile"
}

Write-Host "[1/5] Construindo imagem '$NomeImagem' a partir de $Dockerfile..." -ForegroundColor Cyan
& docker build -f $Dockerfile -t $NomeImagem $RaizRepo
if ($LASTEXITCODE -ne 0) {
  throw "Falha ao construir a imagem Docker '$NomeImagem'."
}

if ($SoloBuild) {
  Write-Host "Build concluido com -SoloBuild. Nenhuma alteracao aplicada no volume ou container." -ForegroundColor Green
  exit 0
}

# 2. Resolver montagens de workspaces locais -> /workspaces/<nome>
$Montagens = New-Object System.Collections.Generic.List[hashtable]
$DestinosUsados = New-Object System.Collections.Generic.HashSet[string] ([System.StringComparer]::OrdinalIgnoreCase)

foreach ($pasta in $PastasLista) {
  if (-not (Test-Path -LiteralPath $pasta -PathType Container)) {
    if ($CriarPastas.IsPresent) {
      Write-Host "Criando pasta solicitada '$pasta'..." -ForegroundColor Cyan
      New-Item -ItemType Directory -Path $pasta -Force | Out-Null
    } else {
      throw "Pasta permitida nao existe no Windows: $pasta (use -CriarPastas para criar automaticamente ou omita -PastasPermitidas para usar a pasta padrao do CorpPane)."
    }
  }
  $hostReal = (Resolve-Path -LiteralPath $pasta).Path
  $folha = Split-Path -Path $hostReal -Leaf
  if ([string]::IsNullOrWhiteSpace($folha)) { $folha = $NomeAreaPadrao }
  $folhaLimpa = ($folha -replace "[^a-zA-Z0-9._-]", "_")
  $destino = "/workspaces/$folhaLimpa"
  $indice = 2
  while ($DestinosUsados.Contains($destino)) {
    $destino = "/workspaces/$folhaLimpa-$indice"
    $indice++
  }
  $null = $DestinosUsados.Add($destino)
  $Montagens.Add(@{ Host = $hostReal; Container = $destino })
}

$PastasContainer = @()
foreach ($m in $Montagens) {
  $PastasContainer += $m.Container
}

# 3. Garantir volume persistente e gravar politica.toml com dono/permissao 0700/0600 (M-69)
Write-Host "[2/5] Garantindo volume persistente '$NomeVolume' e politica local..." -ForegroundColor Cyan
$null = & docker volume create $NomeVolume 2>$null
if ($LASTEXITCODE -ne 0) {
  throw "Falha ao criar/abrir volume '$NomeVolume'."
}

$LoginAtivo = if ($SemLoginNoAgente.IsPresent) { $false } else { $true }
$PermitirLoginToml = if ($LoginAtivo) { "true" } else { "false" }
$LinhasPolitica = @(
  "# Gerado por deploy/no-windows/iniciar-no-processador.ps1"
  ("pastas_permitidas = " + (Formatar-ListaToml -Itens $PastasContainer))
  ("agentes_permitidos = " + (Formatar-ListaToml -Itens $AgentesLista))
  ("modos_permitidos = " + (Formatar-ListaToml -Itens $ModosLista))
  ("teto_sessoes_acordadas = " + $MaxSessoesAcordadas)
  ("teto_memoria_sessao_mb = " + $MemoriaSessaoMb)
  ("teto_memoria_no_mb = " + $MemoriaNoMb)
  "abrir_sem_limites_impostos = true"
  "permitir_perfis_geridos = true"
  ("permitir_login_no_agente = " + $PermitirLoginToml)
  ("permitir_login_conduzido = " + $PermitirLoginToml)
)
$PoliticaTexto = ($LinhasPolitica -join "`n") + "`n"

$EncodingAnterior = $OutputEncoding
try {
  $OutputEncoding = [System.Text.UTF8Encoding]::new($false)
  $CmdPolitica = "mkdir -p /var/lib/corppane-motor/config/motor /var/lib/corppane-motor/dados && " +
    "chmod 700 /var/lib/corppane-motor /var/lib/corppane-motor/config /var/lib/corppane-motor/config/motor /var/lib/corppane-motor/dados && " +
    "cat > /var/lib/corppane-motor/config/motor/politica.toml && " +
    "chmod 600 /var/lib/corppane-motor/config/motor/politica.toml"
  $PoliticaTexto | & docker run --rm -i -v "${NomeVolume}:/var/lib/corppane-motor" --entrypoint /bin/sh $NomeImagem -c $CmdPolitica
  if ($LASTEXITCODE -ne 0) {
    throw "Falha ao gravar politica.toml no volume '$NomeVolume'."
  }

  # 4. Parear quando informado codigo/convite
  if (-not [string]::IsNullOrWhiteSpace($CodigoLimpo)) {
    Write-Host "[3/5] Pareando no '$NomeNo' com o servidor..." -ForegroundColor Cyan
    if ($EhConvite) {
      ($CodigoLimpo + "`n") | & docker run --rm -i --hostname $NomeNo -v "${NomeVolume}:/var/lib/corppane-motor" $NomeImagem parear --convite - --sim
    } else {
      & docker run --rm --hostname $NomeNo -v "${NomeVolume}:/var/lib/corppane-motor" $NomeImagem parear $UrlWss $CodigoLimpo --sim
    }
    if ($LASTEXITCODE -ne 0) {
      throw "Falha ao parear o no '$NomeNo'."
    }
  } else {
    Write-Host "[3/5] Nenhum -CodigoPareamento informado; conferindo pareamento existente..." -ForegroundColor Cyan
    $estadoSaida = & docker run --rm --hostname $NomeNo -v "${NomeVolume}:/var/lib/corppane-motor" $NomeImagem estado 2>&1
    Write-Host ($estadoSaida -join "`n")
  }
} finally {
  $OutputEncoding = $EncodingAnterior
}

# 5. Subir container persistente
Write-Host "[4/5] Subindo container '$NomeContainer' (--restart unless-stopped)..." -ForegroundColor Cyan
$existente = & docker ps -aq --filter "name=^/${NomeContainer}$" 2>$null
if (-not [string]::IsNullOrWhiteSpace(($existente -join ""))) {
  $null = & docker rm -f $NomeContainer
}

$ArgsRun = New-Object System.Collections.Generic.List[string]
$ArgsRun.Add("run")
$ArgsRun.Add("-d")
$ArgsRun.Add("--init")
$ArgsRun.Add("--name")
$ArgsRun.Add($NomeContainer)
$ArgsRun.Add("--hostname")
$ArgsRun.Add($NomeNo)
$ArgsRun.Add("--restart")
$ArgsRun.Add("unless-stopped")
$ArgsRun.Add("--memory")
$ArgsRun.Add("${MemoriaNoMb}m")
$ArgsRun.Add("-v")
$ArgsRun.Add("${NomeVolume}:/var/lib/corppane-motor")

foreach ($m in $Montagens) {
  $ArgsRun.Add("-v")
  $ArgsRun.Add("$($m.Host):$($m.Container)")
}

$ArgsRun.Add($NomeImagem)
$ArgsRun.Add("executar")

$Cid = & docker @ArgsRun
if ($LASTEXITCODE -ne 0) {
  throw "Falha ao subir o container '$NomeContainer'."
}

Write-Host "[5/5] No processador '$NomeNo' iniciado (container $Cid)." -ForegroundColor Green
Write-Host ""
Write-Host "Workspaces montados no container:" -ForegroundColor Yellow
foreach ($m in $Montagens) {
  Write-Host ("  - " + $m.Host + "  ->  " + $m.Container)
}
Write-Host ""
Write-Host "Proximos passos:" -ForegroundColor Yellow
Write-Host "  1. Conferir estado do no: docker exec $NomeContainer motor estado"
if ($UsandoPastaPadrao) {
  Write-Host "  2. Pasta padrao pronta em $($Montagens[0].Host) -> $($PastasContainer[0]) (vinculada automaticamente a area '$NomeAreaPadrao' quando o no conectar)."
} else {
  Write-Host "  2. Ao conectar, o servidor vincula automaticamente a pasta correspondente (ou ajuste em Conexoes > Maquinas > Areas, ex.: $($PastasContainer[0]))."
}
Write-Host "  3. Para dividir sessoes entre VPS e PC, garanta [distribuicao] ligada = true em servico.toml."
