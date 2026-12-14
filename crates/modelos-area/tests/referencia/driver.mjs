// Roda um passo do leitor Node de referência e imprime o resultado em JSON (uma linha).
// Uso (pelo teste tests/equivalencia_node.rs): node driver.mjs '<json>'
//   { "script": "<montar-estrutura.mjs>", "modelo": "<pasta do modelo>", "destino": "<pasta>",
//     "data": [ano, mes, dia], "op": "planejar" | "aplicar" | "conferir", "parte": "...", "dados": {...} }
// O leitor Rust não copia o próprio script pra pasta montada (isso é só do `iniciar` do Node),
// então o plano aqui sai com copiarScript: false.
import { pathToFileURL } from 'node:url'

const pedido = JSON.parse(process.argv[2])
const m = await import(pathToFileURL(pedido.script).href)
const modelo = m.lerModelo(pedido.modelo)
const [ano, mes, dia] = pedido.data
const agora = new Date(ano, mes - 1, dia)

const semItensPesados = (res) => {
  const resumo = {}
  for (const i of res.itens) resumo[i.estado] = (resumo[i.estado] || 0) + 1
  return { ...res, itens: res.itens.map(({ conteudo, baseTexto, ...i }) => i), resumo }
}

let saida
try {
  if (pedido.op === 'conferir') {
    saida = { ok: m.conferir(modelo, pedido.destino) }
  } else {
    let res = m.planejar(modelo, pedido.parte, pedido.dados, pedido.destino, { agora, copiarScript: false })
    if (pedido.op === 'aplicar') res = m.aplicar(res)
    saida = { ok: semItensPesados(res) }
  }
} catch (e) {
  saida = e instanceof m.ErroUso ? { erro: e.message } : { erro_interno: String(e && e.message) }
}
process.stdout.write(JSON.stringify(saida) + '\n')
