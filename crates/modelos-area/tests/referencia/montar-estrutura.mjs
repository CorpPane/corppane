#!/usr/bin/env node
// Monta e confere a organização de pastas da casa (marca, produtos, operação) em qualquer pasta.
// O modelo é dado, não código: templates/estrutura-casa/modelo.json (contrato em LEIA.md, o mesmo que o núcleo lê).
//
//   node scripts/montar-estrutura.mjs                       # no terminal: assistente com perguntas
//   node scripts/montar-estrutura.mjs iniciar --empresa "X" [--dono "Y"] [--destino <pasta>] [--aplicar]
//   node scripts/montar-estrutura.mjs produto <slug> [--nome "N"] [--tipo product|component|plan] [--aplicar]
//   node scripts/montar-estrutura.mjs marca <slug> [--nome "N"] [--aplicar]
//   node scripts/montar-estrutura.mjs conferir [--destino <pasta>]
//   --json: saída pra máquina · --modelo <pasta>: outro modelo · sem --aplicar só mostra o plano
//
// Nunca sobrescreve arquivo, nunca segue atalho (symlink/junction) dentro do destino, e com qualquer conflito
// não escreve nada. Sem dependência: roda com o Node 18+ de qualquer máquina (Windows, Mac, Linux).
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'

const AQUI = path.dirname(fileURLToPath(import.meta.url))
const ESTE_SCRIPT = fileURLToPath(import.meta.url)
const MODELO_PADRAO = path.join(AQUI, '..', 'templates', 'estrutura-casa')
const RESERVADOS_WIN = /^(con|prn|aux|nul|com[0-9]|lpt[0-9])$/i
const SLUG = /^[a-z0-9][a-z0-9-]{0,62}$/
const RESERVADOS_SLUG = ['readme', 'catalogo', 'agents', 'claude']

export class ErroUso extends Error {}

// ---------- modelo ----------

export function lerModelo (dir = MODELO_PADRAO) {
  const arq = path.join(dir, 'modelo.json')
  let m
  try { m = JSON.parse(fs.readFileSync(arq, 'utf8')) } catch (e) { throw new ErroUso(`modelo ilegível em ${arq}: ${e.message}`) }
  if (m.formato !== 'estrutura-casa/1') throw new ErroUso(`formato de modelo não suportado: ${m.formato}`)
  const conteudo = (de) => {
    const rel = validarCaminho(de)
    return fs.readFileSync(path.join(dir, ...rel.split('/')), 'utf8')
  }
  return { ...m, dir, conteudo }
}

/** Caminho relativo, com '/', sem '..', sem drive, sem nome reservado do Windows. Devolve normalizado ou lança. */
export function validarCaminho (c) {
  if (typeof c !== 'string' || !c || c.length > 240) throw new ErroUso(`caminho inválido: ${c}`)
  // eslint-disable-next-line no-control-regex
  if (/[\\:\x00-\x1f<>"|?*]/.test(c) || c.startsWith('/')) throw new ErroUso(`caminho inválido: ${c}`)
  const partes = c.split('/')
  for (const p of partes) {
    if (!p || p === '.' || p === '..' || p.endsWith('.') || p.endsWith(' ')) throw new ErroUso(`caminho inválido: ${c}`)
    if (RESERVADOS_WIN.test(p.split('.')[0])) throw new ErroUso(`nome reservado no Windows: ${c}`)
  }
  return partes.join('/')
}

/** Resolve as variáveis de uma parte (ou da base) a partir dos valores dados. Lança ErroUso com a mensagem pra pessoa. */
export function resolverVariaveis (decl, dados, agora = new Date()) {
  const v = { data: dataBR(agora) }
  for (const [nome, d] of Object.entries(decl || {})) {
    let val = dados[nome]
    if (val === undefined || val === null || String(val).trim() === '') {
      if (d.padrao_de) val = v[d.padrao_de] ?? dados[d.padrao_de]
      else if (d.padrao !== undefined) val = d.padrao
      else if (d.obrigatoria) throw new ErroUso(`falta --${nome} (${d.rotulo})`)
      else val = ''
    }
    // eslint-disable-next-line no-control-regex
    val = String(val).replace(/[\x00-\x1f\x7f]/g, ' ').replace(/\{\{|\}\}/g, '').trim()
    if (d.max && val.length > d.max) throw new ErroUso(`--${nome} passa de ${d.max} caracteres`)
    if (d.formato === 'slug') {
      if (!SLUG.test(val)) throw new ErroUso(`--${nome} "${val}": use letras minúsculas, números e hífen (ex.: meu-produto)`)
      if (RESERVADOS_SLUG.includes(val) || (d.reservados || []).includes(val) || RESERVADOS_WIN.test(val)) throw new ErroUso(`--${nome} "${val}" é reservado`)
    }
    if (d.opcoes && !d.opcoes.includes(val)) throw new ErroUso(`--${nome} "${val}": use ${d.opcoes.join(', ')}`)
    v[nome] = val
  }
  return v
}

export function preencher (texto, vars) {
  return texto.replace(/\{\{([a-z_]+)\}\}/g, (_, n) => {
    if (!(n in vars)) throw new ErroUso(`modelo usa {{${n}}}, que não é variável desta parte`)
    return vars[n]
  })
}

function dataBR (d) {
  const z = (n) => String(n).padStart(2, '0')
  return `${z(d.getDate())}/${z(d.getMonth() + 1)}/${d.getFullYear()}`
}

// ---------- plano ----------

/** Estado de um caminho dentro do destino: 'falta' | 'pasta' | 'arquivo' | 'atalho' (algum componente é link). */
function estadoDe (destino, rel) {
  let atual = destino
  const partes = rel.split('/')
  for (let i = 0; i < partes.length; i++) {
    atual = path.join(atual, partes[i])
    let st
    try { st = fs.lstatSync(atual) } catch { return 'falta' }
    if (st.isSymbolicLink()) return 'atalho'
    if (i === partes.length - 1) return st.isDirectory() ? 'pasta' : 'arquivo'
    if (!st.isDirectory()) return 'arquivo-no-caminho'
  }
  return 'falta'
}

/**
 * Plano de uma parte ('base', 'produto', 'marca'): lista de itens {tipo, caminho, estado, motivo?, conteudo?}.
 * estado: criar | ja_existe | conflito | aviso. Nada é escrito aqui.
 */
export function planejar (modelo, parte, dados, destino, { agora = new Date(), copiarScript = true } = {}) {
  const p = parte === 'base' ? modelo : modelo.partes?.[parte]
  if (!p) throw new ErroUso(`parte desconhecida: ${parte}`)
  const vars = resolverVariaveis(p.variaveis, dados, agora)
  const itens = []
  const vistos = new Set()
  const add = (it) => { const k = `${it.tipo}\0${it.caminho}\0${it.linha ?? ''}`; if (!vistos.has(k)) { vistos.add(k); itens.push(it) } }

  for (const pasta of p.pastas || []) {
    const c = validarCaminho(preencher(pasta, vars))
    const e = estadoDe(destino, c)
    add({ tipo: 'pasta', caminho: c, estado: e === 'falta' ? 'criar' : e === 'pasta' ? 'ja_existe' : 'conflito', motivo: motivoDe(e, 'pasta') })
  }
  for (const a of p.arquivos || []) {
    const c = validarCaminho(preencher(a.caminho, vars))
    const e = estadoDe(destino, c)
    const it = { tipo: 'arquivo', caminho: c, estado: e === 'falta' ? 'criar' : e === 'arquivo' ? 'ja_existe' : 'conflito', motivo: motivoDe(e, 'arquivo') }
    if (it.estado === 'criar') it.conteudo = preencher(a.texto ?? modelo.conteudo(a.de), vars)
    add(it)
  }
  if (parte === 'base' && copiarScript) {
    // A pasta montada leva o próprio script e o modelo, pra cadastrar produto e conferir depois.
    const copias = [['scripts/montar-estrutura.mjs', ESTE_SCRIPT]]
    for (const rel of listarArquivos(modelo.dir)) copias.push([`templates/estrutura-casa/${rel}`, path.join(modelo.dir, ...rel.split('/'))])
    for (const [c, origem] of copias) {
      const e = estadoDe(destino, c)
      const it = { tipo: 'copia', caminho: c, estado: e === 'falta' ? 'criar' : e === 'arquivo' ? 'ja_existe' : 'conflito', motivo: motivoDe(e, 'arquivo') }
      if (it.estado === 'criar') it.conteudo = fs.readFileSync(origem, 'utf8')
      add(it)
    }
  }
  for (const r of p.registros || []) {
    const c = validarCaminho(preencher(r.arquivo, vars))
    const chave = preencher(r.chave, vars)
    const valor = JSON.parse(preencher(JSON.stringify(r.valor), vars))
    const e = estadoDe(destino, c)
    const it = { tipo: 'registro', caminho: c, chave, estado: 'criar', valor, objeto: r.objeto }
    if (e === 'falta') {
      const planejado = itens.find((x) => x.caminho === c && x.estado === 'criar')
      it.baseTexto = planejado ? planejado.conteudo : preencher(modelo.conteudo(r.base), vars)
      if (planejado) planejado.estado = 'criar_com_registro'
    } else if (e !== 'arquivo') {
      Object.assign(it, { estado: 'conflito', motivo: motivoDe(e, 'arquivo') })
    } else {
      try {
        const j = JSON.parse(fs.readFileSync(path.join(destino, c), 'utf8'))
        const o = j[r.objeto]
        if (!o || typeof o !== 'object' || Array.isArray(o)) Object.assign(it, { estado: 'conflito', motivo: `sem objeto "${r.objeto}"` })
        else if (Object.hasOwn(o, chave)) it.estado = 'ja_existe'
      } catch (err) { Object.assign(it, { estado: 'conflito', motivo: `JSON inválido: ${err.message}` }) }
    }
    add(it)
  }
  for (const ix of p.indices || []) {
    const c = validarCaminho(preencher(ix.arquivo, vars))
    const linha = preencher(ix.linha, vars)
    const it = { tipo: 'indice', caminho: c, linha, marcador: ix.marcador, estado: 'criar' }
    const planejado = itens.find((x) => x.caminho === c && x.conteudo !== undefined)
    const texto = planejado ? planejado.conteudo : estadoDe(destino, c) === 'arquivo' ? fs.readFileSync(path.join(destino, c), 'utf8') : null
    if (texto === null) Object.assign(it, { estado: 'aviso', motivo: 'índice não existe: acrescente a linha à mão' })
    else if (temLinha(texto, linha)) it.estado = 'ja_existe'
    else if (!texto.split(/\r?\n/).some((l) => l.trim() === ix.marcador)) Object.assign(it, { estado: 'aviso', motivo: 'índice sem o marcador: acrescente a linha à mão' })
    add(it)
  }
  return { parte, destino, vars, itens }
}

function motivoDe (e, quer) {
  if (e === 'atalho') return 'atalho (link) no caminho: o script não segue atalho'
  if (e === 'arquivo-no-caminho') return 'um arquivo ocupa o lugar de uma pasta no caminho'
  if (e === 'pasta' && quer === 'arquivo') return 'existe uma pasta com esse nome'
  if (e === 'arquivo' && quer === 'pasta') return 'existe um arquivo com esse nome'
  return undefined
}

function listarArquivos (dir, pre = '') {
  const out = []
  for (const d of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    if (d.isSymbolicLink()) continue
    const rel = pre ? `${pre}/${d.name}` : d.name
    if (d.isDirectory()) out.push(...listarArquivos(path.join(dir, d.name), rel))
    else if (d.isFile()) out.push(rel)
  }
  return out
}

/** A linha já está no índice se alguma linha tem a mesma primeira célula (a chave: pasta ou nome), com outro texto ou não. */
export function temLinha (texto, linha) {
  const cel = (l) => { const t = l.trim(); return t.startsWith('|') ? t.split('|')[1].trim() : t }
  const k = cel(linha)
  return texto.split(/\r?\n/).some((l) => l.trim() === linha.trim() || (l.trim().startsWith('|') && cel(l) === k))
}

// ---------- aplicar ----------

/** Insere a linha no fim da tabela que vem logo depois do marcador (ou logo depois dele, se não houver tabela). */
export function inserirNoIndice (texto, marcador, linha) {
  const nl = texto.includes('\r\n') ? '\r\n' : '\n'
  const ls = texto.split(/\r?\n/)
  if (temLinha(texto, linha)) return texto
  const i = ls.findIndex((l) => l.trim() === marcador)
  if (i < 0) return null
  let j = i + 1
  while (j < ls.length && ls[j].trimStart().startsWith('|')) j++
  ls.splice(j, 0, linha)
  return ls.join(nl)
}

/** Acrescenta a chave no objeto; se as chaves estavam em ordem, mantém a ordem. Nunca muda chave existente. */
export function registrar (json, objeto, chave, valor) {
  const o = json[objeto]
  if (Object.hasOwn(o, chave)) return json
  const chaves = Object.keys(o)
  const ordenado = chaves.every((k, i) => i === 0 || chaves[i - 1] <= k)
  if (!ordenado) { o[chave] = valor; return json }
  const novo = {}
  let pos = false
  for (const k of chaves) { if (!pos && chave < k) { novo[chave] = valor; pos = true } novo[k] = o[k] }
  if (!pos) novo[chave] = valor
  json[objeto] = novo
  return json
}

function gravarAtomico (alvo, texto) {
  const tmp = `${alvo}.tmp-${process.pid}`
  fs.writeFileSync(tmp, texto, { flag: 'wx' })
  fs.renameSync(tmp, alvo)
}

/** Aplica um plano. Com conflito não escreve nada. Devolve o plano com o estado final de cada item. */
export function aplicar (plano) {
  const conflitos = plano.itens.filter((i) => i.estado === 'conflito')
  if (conflitos.length) return { ...plano, aplicado: false }
  const abs = (c) => path.join(plano.destino, ...c.split('/'))
  for (const it of plano.itens) {
    if (it.tipo === 'pasta' && it.estado === 'criar') { fs.mkdirSync(abs(it.caminho), { recursive: true }); it.estado = 'criado' }
    if ((it.tipo === 'arquivo' || it.tipo === 'copia') && (it.estado === 'criar' || it.estado === 'criar_com_registro')) {
      fs.mkdirSync(path.dirname(abs(it.caminho)), { recursive: true })
      try { fs.writeFileSync(abs(it.caminho), it.conteudo, { flag: 'wx' }); it.estado = 'criado' } catch (e) {
        if (e.code !== 'EEXIST') throw e
        it.estado = 'ja_existe'
      }
      if (it.tipo === 'copia' && it.caminho.endsWith('.mjs') && it.estado === 'criado') { try { fs.chmodSync(abs(it.caminho), 0o755) } catch {} }
    }
  }
  for (const it of plano.itens) {
    if (it.tipo === 'registro' && it.estado === 'criar') {
      const alvo = abs(it.caminho)
      const texto = fs.existsSync(alvo) ? fs.readFileSync(alvo, 'utf8') : it.baseTexto
      const j = registrar(JSON.parse(texto), it.objeto, it.chave, it.valor)
      fs.mkdirSync(path.dirname(alvo), { recursive: true })
      gravarAtomico(alvo, JSON.stringify(j, null, 2) + '\n')
      it.estado = 'criado'
    }
    if (it.tipo === 'indice' && it.estado === 'criar') {
      const alvo = abs(it.caminho)
      const novo = inserirNoIndice(fs.readFileSync(alvo, 'utf8'), it.marcador, it.linha)
      if (novo === null) Object.assign(it, { estado: 'aviso', motivo: 'índice sem o marcador: acrescente a linha à mão' })
      else { gravarAtomico(alvo, novo); it.estado = 'criado' }
    }
  }
  return { ...plano, aplicado: true }
}

// ---------- conferir ----------

/** Confere a organização: o que falta da base, catálogo × disco, par AGENTS/CLAUDE. erros fazem sair 1. */
export function conferir (modelo, destino) {
  const erros = []
  const faltas = []
  for (const pasta of modelo.pastas || []) if (estadoDe(destino, pasta) !== 'pasta') faltas.push(pasta + '/')
  for (const a of modelo.arquivos || []) if (estadoDe(destino, a.caminho) !== 'arquivo') faltas.push(a.caminho)

  const ler = (c) => { try { return fs.readFileSync(path.join(destino, ...c.split('/')), 'utf8') } catch { return null } }
  const claude = ler('CLAUDE.md')
  if (ler('AGENTS.md') !== null && (claude === null || claude.trim() !== '@AGENTS.md')) erros.push('CLAUDE.md da raiz tem que conter só "@AGENTS.md"')

  const contagem = {}
  const P = path.join(destino, 'produtos')
  const catTexto = ler('produtos/catalogo.json')
  if (catTexto !== null && fs.existsSync(P)) {
    let cat
    try { cat = JSON.parse(catTexto) } catch (e) { erros.push(`produtos/catalogo.json inválido: ${e.message}`) }
    if (cat) {
      const itens = cat.itens || {}
      const kinds = Object.keys(cat._kinds || {})
      const ents = fs.readdirSync(P, { withFileTypes: true })
      const pastas = ents.filter((d) => d.isDirectory() || d.isSymbolicLink()).map((d) => d.name).filter((n) => !n.startsWith('.') && !n.startsWith('_'))
      const docs = ents.filter((d) => d.isFile() && d.name.endsWith('.md') && d.name !== 'README.md').map((d) => d.name.slice(0, -3))
      for (const d of pastas) if (!Object.hasOwn(itens, d)) erros.push(`pasta sem entrada no catálogo: produtos/${d}/`)
      for (const d of docs) if (!Object.hasOwn(itens, d)) erros.push(`doc sem entrada no catálogo: produtos/${d}.md`)
      for (const [slug, e] of Object.entries(itens)) {
        contagem[e.kind] = (contagem[e.kind] || 0) + 1
        if (kinds.length && !kinds.includes(e.kind)) erros.push(`${slug}: kind "${e.kind}" fora de _kinds`)
        if (!pastas.includes(slug) && !docs.includes(slug)) erros.push(`entrada fantasma (sem pasta nem doc): ${slug}`)
        if (e.canonical && !Object.hasOwn(itens, e.canonical)) erros.push(`${slug}: canonical "${e.canonical}" não existe no catálogo`)
        if (e.canonical === slug) erros.push(`${slug}: canonical aponta pra si mesmo`)
        if ((e.kind === 'alias' || e.kind === 'arquivado') && !e.canonical) erros.push(`${slug}: kind ${e.kind} exige canonical`)
        if (e.kind === 'product' || e.kind === 'component') {
          if (pastas.includes(slug) && !docs.includes(slug)) erros.push(`${slug}: falta produtos/${slug}.md (negócio e estado)`)
          if (pastas.includes(slug) && estadoDe(P, `${slug}/AGENTS.md`) === 'arquivo' && estadoDe(P, `${slug}/CLAUDE.md`) !== 'arquivo') erros.push(`${slug}: tem AGENTS.md e falta CLAUDE.md (@AGENTS.md)`)
        }
      }
    }
  }
  return { destino, faltas, erros, contagem }
}

// ---------- saída ----------

const SIMBOLO = { criar: '+', criar_com_registro: '+', criado: '+', ja_existe: '=', conflito: '!', aviso: '?' }

function resumo (itens) {
  const r = {}
  for (const i of itens) r[i.estado] = (r[i.estado] || 0) + 1
  return r
}

function mostrarPlano (res, aplicou) {
  const desc = (i) => i.tipo === 'registro' ? `${i.caminho} ← "${i.chave}"` : i.tipo === 'indice' ? `${i.caminho} ← ${i.linha}` : i.caminho + (i.tipo === 'pasta' ? '/' : '')
  for (const i of res.itens) console.log(`  ${SIMBOLO[i.estado] || ' '} ${i.tipo.padEnd(8)} ${desc(i)}${i.motivo ? `  (${i.motivo})` : ''}`)
  const r = resumo(res.itens)
  const novos = (r.criar || 0) + (r.criar_com_registro || 0) + (r.criado || 0)
  console.log(`\n  ${novos} ${aplicou ? 'criados' : 'a criar'}, ${r.ja_existe || 0} já existem${r.conflito ? `, ${r.conflito} conflito(s)` : ''}${r.aviso ? `, ${r.aviso} aviso(s)` : ''}  ·  destino: ${res.destino}`)
  if (r.conflito) console.log('  Com conflito nada é escrito: resolva os itens marcados com "!" e rode de novo.')
  else if (!aplicou && novos) console.log('  Só o plano. Pra criar, rode de novo com --aplicar.')
}

function semItensPesados (res) {
  return { ...res, itens: res.itens.map(({ conteudo, baseTexto, ...i }) => i), resumo: resumo(res.itens) }
}

const AJUDA = `montar-estrutura: monta a organização da casa (marca, produtos, operação) numa pasta.

  iniciar --empresa "Nome" [--dono "Seu nome"]   pasta inteira: _contexto, marca, produtos, operacao, conteudo
  produto <slug> [--nome "Nome"] [--tipo product|component|plan]
  marca <slug> [--nome "Nome"]                   marca separada em marca/<slug>/
  conferir                                       o que falta e catálogo × disco (sai 1 se divergir)

  --destino <pasta>  onde montar (padrão: a pasta atual)     --aplicar  cria (sem ele, só mostra o plano)
  --json             saída pra máquina                       --modelo <pasta>  outro modelo
Nunca sobrescreve arquivo que já existe e não segue atalho. Sem argumentos, no terminal, faz perguntas.`

async function assistente (modelo, destino) {
  const rl = (await import('node:readline/promises')).createInterface({ input: process.stdin, output: process.stdout })
  try {
    console.log('Vou montar a organização da casa nesta pasta:', destino)
    const empresa = (await rl.question('Nome da empresa ou do negócio: ')).trim()
    const dono = (await rl.question('Seu nome (Enter pra pular): ')).trim()
    const prods = (await rl.question('Produtos, separados por vírgula, como slug (ex.: loja, app-de-agenda; Enter pra pular): '))
      .split(',').map((s) => s.trim()).filter(Boolean)
    const planos = [planejar(modelo, 'base', { empresa, dono }, destino)]
    for (const slug of prods) planos.push(planejarDepois(modelo, slug))
    for (const p of planos.filter(Boolean)) mostrarPlano(p, false)
    if ((await rl.question('\nCriar? (s/N) ')).trim().toLowerCase() !== 's') return 0
    const base = aplicar(planos[0])
    mostrarPlano(base, true)
    if (!base.aplicado) return 1
    for (const slug of prods) {
      const r = aplicar(planejar(modelo, 'produto', { slug }, destino))
      mostrarPlano(r, true)
    }
    console.log('\nPróximo: preencher _contexto/empresa.md, preferencias.md e estrategia.md; logo em marca/logos/ e cores em marca/design-guide.md.')
    return 0
  } finally { rl.close() }
  function planejarDepois (m, slug) { try { resolverVariaveis(m.partes.produto.variaveis, { slug }); return null } catch (e) { console.log(`  ! produto "${slug}": ${e.message}`); return null } }
}

export async function main (argv = process.argv.slice(2)) {
  const { values: o, positionals: pos } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      empresa: { type: 'string' }, dono: { type: 'string' }, nome: { type: 'string' }, tipo: { type: 'string' },
      destino: { type: 'string' }, modelo: { type: 'string' }, aplicar: { type: 'boolean' }, json: { type: 'boolean' },
      ajuda: { type: 'boolean', short: 'h' }
    }
  })
  if (o.ajuda) { console.log(AJUDA); return 0 }
  const destinoBruto = path.resolve(o.destino || process.cwd())
  if (!fs.existsSync(destinoBruto)) throw new ErroUso(`destino não existe: ${destinoBruto} (crie a pasta antes)`)
  const destino = fs.realpathSync(destinoBruto)
  const modelo = lerModelo(o.modelo ? path.resolve(o.modelo) : MODELO_PADRAO)
  const [cmd, slug] = pos
  if (!cmd) {
    if (process.stdin.isTTY && process.stdout.isTTY) return assistente(modelo, destino)
    console.log(AJUDA); return 2
  }
  if (cmd === 'conferir') {
    const r = conferir(modelo, destino)
    if (o.json) console.log(JSON.stringify(r, null, 2))
    else {
      const produtos = r.contagem.product || 0
      console.log(`produtos: ${produtos}  ${Object.entries(r.contagem).map(([k, n]) => `${k} ${n}`).join(' · ')}`)
      if (r.faltas.length) console.log(`\nfalta da organização base (${r.faltas.length}):\n${r.faltas.map((f) => '  - ' + f).join('\n')}`)
      if (r.erros.length) console.log(`\n!! ${r.erros.length} divergência(s):\n${r.erros.map((f) => '  - ' + f).join('\n')}`)
      if (!r.faltas.length && !r.erros.length) console.log('organização em dia.')
    }
    return r.erros.length || r.faltas.length ? 1 : 0
  }
  const parte = { iniciar: 'base', produto: 'produto', marca: 'marca' }[cmd]
  if (!parte) throw new ErroUso(`comando desconhecido: ${cmd}\n\n${AJUDA}`)
  const dados = parte === 'base' ? { empresa: o.empresa, dono: o.dono } : { slug, nome: o.nome, tipo: o.tipo }
  let res = planejar(modelo, parte, dados, destino)
  if (o.aplicar) res = aplicar(res)
  if (o.json) console.log(JSON.stringify(semItensPesados(res), null, 2))
  else mostrarPlano(res, !!res.aplicado)
  return res.itens.some((i) => i.estado === 'conflito') ? 1 : 0
}

if (process.argv[1] && fs.realpathSync(process.argv[1]) === fs.realpathSync(ESTE_SCRIPT)) {
  main().then((c) => { process.exitCode = c }, (e) => {
    if (e instanceof ErroUso || e.code === 'ERR_PARSE_ARGS_UNKNOWN_OPTION' || e.code === 'ERR_PARSE_ARGS_INVALID_OPTION_VALUE') { console.error('erro: ' + e.message); process.exitCode = 2 } else { console.error(e); process.exitCode = 3 }
  })
}
