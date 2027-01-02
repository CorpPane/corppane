// Arquivos N3-B: Drive (W-54), Wiki (W-55) e Mídia (W-56). Chamado pela VistaConhecimento
// (orq-conhecimento.js), que segue dona da carga, do formulário "Criar pasta" e da busca da Wiki.
// Rotas existentes: /api/orq/drive*, /api/orq/wiki/*. As que faltam (links de compartilhamento,
// lixeira restaurar/esvaziar, página da wiki editar/apagar) estão em ROTAS-FALTANDO-N3B.md.
// CSP: grafo em SVG por createElementNS com atributos (nada de style); mídia só same-origin.

import { abrirDialogo, confirmar } from '../dialogos.js';
import { revelarEm, segmentar } from '../revelar.js';
import { podeEscrever, podeMudarEmpresa, estado, emitir } from '../estado.js';
import { bytes, rotuloAgenteModelo } from '../util.js';
import {
  garantirCss, ler, listaDe, num, quando, dataHoraCurta, T, faixaOcultos, ehPessoa, pegar, mandar, enc, qs,
  ehFaltando, acaoIdem, segmentado, subAbas, rotulado, campoTexto, campoArea, seletor, menuMais, avatarDe,
  copiar, linkConversa, abrirConversa, pedidoNaCaixa, barra, faixaUso, h, botao, limpar, icone, txt, avisar,
} from './n3b-base.js';
import { abrirVisualizador, tipoDeMidia } from './visualizador.js';
import { montarBlocoCodigo } from './realce-codigo.js';
import { renderizarMarkdown, urlHttpSegura } from './markdown-doc.js';
import { reconciliarLista, atualizarSlot } from './dom-patch.js';
import {
  seloNuvem, faixaSomenteNuvem, abrirDialogoEnviarNuvem, executarTrazerDisco, executarDesvincularNuvem,
} from './nuvem-arquivos.js';
import { pedirPraIa, pedirNaSessao, pedidoCorrigirVersaoDrive } from './pedir-ia.js';

const SVG = 'http://www.w3.org/2000/svg';
const s = (tag, attrs = {}, ...filhos) => {
  const el = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) if (v != null) el.setAttribute(k, String(v));
  for (const f of filhos) if (f != null) el.append(f);
  return el;
};

// ---------- Drive (W-54) ----------

/** Migalhas "Drive › a › b" clicáveis. */
export function migalhas(pasta, aoAbrir) {
  const partes = String(pasta || '').split('/').filter(Boolean);
  const itens = [['', 'Drive'], ...partes.map((p, i) => [partes.slice(0, i + 1).join('/'), p])];
  return h('nav.n3b-migalhas', { 'aria-label': 'Caminho no Drive', 'data-drive-pasta': pasta || '' },
    h('ol', itens.map(([cam, rot], i) => h('li',
      i === itens.length - 1
        ? h('span', { 'aria-current': 'page' }, T(rot))
        : botao(rot, { classe: 'fantasma pequeno', 'data-acao': i === 0 ? 'drive-raiz' : 'drive-migalha', 'data-caminho': cam }, () => aoAbrir(cam))))));
}

export function barraCota(uso) {
  if (!uso || typeof uso !== 'object') return null;
  const b = num(uso.bytes);
  const lim = num(uso.limite);
  const pct = lim > 0 ? (b / lim) * 100 : 0;
  const nuvemArqs = num(uso.nuvem_arquivos);
  const nuvemBytes = num(uso.nuvem_bytes);
  const extraNuvem = nuvemArqs > 0 ? ` · ${nuvemArqs} na nuvem (${bytes(nuvemBytes)})` : '';
  return h('div.n3b-cota', { 'aria-label': 'Espaço do Drive' },
    lim > 0 ? barra(b, lim, `Espaço usado: ${Math.round(pct)}%`, faixaUso(pct) === 'normal' ? '' : faixaUso(pct)) : null,
    h('span.apoio', `${num(uso.arquivos)} arquivos · ${bytes(b)}${lim > 0 ? ` de ${bytes(lim)}` : ''}${extraNuvem}`));
}

export function autorDe(it) {
  const p = it && it.por && typeof it.por === 'object' ? it.por : {};
  return { nome: txt(p.nome), func: txt(p.funcionario).replace(/^@/, ''), via: txt(p.via) };
}

function salvoPor(it) {
  const a = autorDe(it);
  if (a.func) return h('span.n3b-chip', avatarDe(a.func, 'livre', 'pp'), h('span.mono', `@${a.func}`));
  if (a.via === 'script') return h('span.n3b-chip', icone('terminal'), 'script');
  return h('span.n3b-chip', icone('equipe'), T(a.nome || '—'));
}

/** Tabela do Drive (Nome, Salvo por, Quando, ações). Pastas mantêm data-acao="drive-entrar". */
export function tabelaDrive(vc, itens) {
  garantirCss('arquivos');
  return h('div.n3b-tabela-wrap',
    h('table.n3b-tabela.n3b-drive-tab',
      h('thead', h('tr', h('th', 'Nome'), h('th.n3b-col-autor', 'Salvo por'), h('th.n3b-col-quando', 'Quando'), h('th', h('span.so-leitor', 'Ações')))),
      h('tbody', itens.map((it) => {
        const pasta = it.eh_pasta === true;
        const nome = pasta
          ? botao(txt(it.nome || it.caminho), { classe: 'fantasma pequeno', icone: 'pasta', 'data-acao': 'drive-entrar', 'data-caminho': txt(it.caminho || it.nome) }, () => vc.abrirPasta(txt(it.caminho || it.nome)))
          : h('button.n3b-tarefa-tit', { type: 'button', 'data-abrir-arquivo': txt(it.id) }, icone(iconeDe(it)), ' ', T(it.nome || it.caminho));
        if (!pasta) nome.addEventListener('click', () => abrirArquivo(vc, it));
        const soNuvem = it.nuvem && it.nuvem.estado === 'somente_nuvem';
        const acoesNuvem = !pasta && podeEscrever()
          ? (soNuvem
            ? [
              ['Trazer pro disco local', () => executarTrazerDisco({ area: it.area_id, origem: 'drive', driveArquivoId: it.id, vinculoId: it.nuvem.vinculo_id, aoConcluir: () => vc.carregar('drive', true) })],
              it.nuvem.vinculo_id ? ['Desvincular da nuvem', () => executarDesvincularNuvem({ area: it.area_id, vinculoId: it.nuvem.vinculo_id, nome: it.nome || it.caminho, aoConcluir: () => vc.carregar('drive', true) }), true] : null,
            ]
            : [
              ['Enviar pra nuvem', () => abrirDialogoEnviarNuvem({ area: it.area_id, origem: 'drive', driveArquivoId: it.id, nome: it.nome || it.caminho, liberarLocal: false, aoConcluir: () => vc.carregar('drive', true) })],
              ['Arquivar na nuvem (liberar espaço)', () => abrirDialogoEnviarNuvem({ area: it.area_id, origem: 'drive', driveArquivoId: it.id, nome: it.nome || it.caminho, liberarLocal: true, aoConcluir: () => vc.carregar('drive', true) })],
            ])
          : [];
        const subMob = !pasta
          ? [Number.isFinite(Number(it.tamanho)) ? bytes(num(it.tamanho)) : '', it.atualizado_em ? quando(it.atualizado_em) : ''].filter(Boolean).join(' · ')
          : (it.atualizado_em ? quando(it.atualizado_em) : '');
        return h('tr', { 'data-drive-item': pasta ? 'pasta' : 'arquivo' },
          h('td', nome, !pasta && it.versao ? h('span.selo', `v${txt(it.versao)}`) : null, !pasta && it.nuvem ? seloNuvem(it.nuvem) : null, pasta && Number.isFinite(Number(it.itens)) ? h('span.apoio', ` ${it.itens} itens`) : null, subMob ? h('span.apoio.n3b-drive-sub', subMob) : null),
          h('td.n3b-col-autor', pasta ? '' : salvoPor(it)),
          h('td.n3b-col-quando', it.atualizado_em ? quando(it.atualizado_em) : ''),
          h('td.num', pasta ? null : menuMais(`Ações de ${txt(it.nome)}`, [
            ['Abrir', () => abrirArquivo(vc, it)],
            ['Baixar', () => baixar(it)],
            ['Compartilhar', () => compartilhar(it)],
            ...acoesNuvem,
            podeEscrever() && !soNuvem ? ['Mover / renomear', () => mover(vc, it)] : null,
            podeEscrever() ? ['Apagar (vai pra lixeira)', () => apagar(vc, it), true] : null,
          ])));
      }))));
}

export function iconeDe(it) {
  const t = `${txt(it.tipo)} ${txt(it.nome)}`.toLowerCase();
  if (/image|\.(png|jpe?g|webp|gif|svg)\b/.test(t)) return 'imagem';
  if (/video|\.(mp4|webm)\b/.test(t)) return 'video';
  if (/audio|\.(mp3|wav|ogg)\b/.test(t)) return 'audio';
  if (/\.(csv|xlsx?)\b/.test(t)) return 'tabela';
  if (/\.(js|mjs|cjs|ts|tsx|jsx|rs|py|go|rb|php|java|kt|swift|c|h|cpp|hpp|cs|html?|css|scss|less|xml|sql|jsonc?|ya?ml|toml|ini|conf|sh|bash|zsh|ps1|vue|svelte|astro|diff|patch|graphql|prisma|proto|tf|hcl|nix)\b/.test(t)) return 'codigo';
  return 'arquivo';
}

export const urlConteudo = (it, versao, baixarJa = false) => `/api/orq/drive/arquivo/${enc(it.id)}/conteudo${qs({ versao, baixar: baixarJa ? 1 : '' })}`;

/** Miniatura feita no servidor (256 na grade, 1024 na prévia): a foto original só sai se pedirem. */
export const urlMiniatura = (it, lado = 256) => `/api/orq/drive/arquivo/${enc(it.id)}/miniatura${qs({ lado })}`;

/** Um pedaço do texto do arquivo (o servidor corta em fim de linha e diz se tem mais). */
export async function lerTextoDrive(it, inicio = 0, etag = '') {
  const { dados } = await pegar(`/api/orq/drive/arquivo/${enc(it.id)}/texto${qs({ inicio, etag })}`);
  return dados;
}

/** Item do Drive no formato do visualizador (lazy/visualizador.js). */
export function itemDoVisualizador(it) {
  const tm = tipoMidia(it);
  const tipo = tm === 'pdf' ? 'outro' : tm || tipoDeMidia(it.nome, it.tipo) || 'outro';
  const a = autorDe(it);
  const conv = ler(it, 'conversa_id');
  return {
    nome: txt(it.nome || it.caminho),
    tipo,
    tamanho: num(it.tamanho),
    detalhe: [a.func ? `@${a.func}` : txt(a.nome), it.atualizado_em ? dataHoraCurta(it.atualizado_em) : ''].filter(Boolean).join(' · '),
    url: urlConteudo(it),
    urlMini: tipo === 'imagem' ? urlMiniatura(it, 1024) : null,
    lerTexto: tipo === 'markdown' || tipo === 'texto' ? (inicio, etag) => lerTextoDrive(it, inicio, etag) : null,
    baixar: () => baixar(it),
    acoes: conv ? [{ rotulo: 'Abrir conversa', aoClicar: (dlg) => { dlg.close(); abrirConversa(conv); } }] : [],
  };
}

function baixar(it, versao) {
  const a = h('a', { href: urlConteudo(it, versao, true), download: txt(it.nome) || 'arquivo', rel: 'noopener' });
  document.body.append(a);
  a.click();
  a.remove();
}

/** Arquivo do Drive: prévia segura + Versões com Restaurar/Baixar esta versão. */
export async function abrirArquivo(vc, it) {
  garantirCss('arquivos');
  const previa = h('div.n3b-previa', { 'aria-live': 'polite' }, h('p.apoio', 'Carregando…'));
  const versoes = h('aside.n3b-versoes', { 'aria-label': 'Versões' }, h('h3', 'Versões'), h('p.apoio', 'Carregando…'));
  const faixaNuvem = it.nuvem && it.nuvem.estado === 'somente_nuvem'
    ? faixaSomenteNuvem({
      nuvem: it.nuvem,
      aoTrazer: podeEscrever()
        ? async () => {
          const ok = await executarTrazerDisco({ area: it.area_id, origem: 'drive', driveArquivoId: it.id, vinculoId: it.nuvem.vinculo_id, aoConcluir: () => vc.carregar('drive', true) });
          if (ok) dlg.close();
        }
        : null,
    })
    : null;
  const dlg = abrirDialogo({
    titulo: txt(it.nome || it.caminho),
    rotulo: 'Arquivo do Drive',
    classe: 'n3b-dlg-arquivo',
    corpo: [faixaNuvem, h('div.n3b-arq-grade', previa, versoes)].filter(Boolean),
    rodape: [
      botao('Baixar', { classe: 'fantasma', icone: 'baixar' }, () => baixar(it)),
      botao('Compartilhar', { classe: 'fantasma', icone: 'link' }, () => compartilhar(it)),
      podeEscrever() ? menuMais('Mais ações do arquivo', [
        ['Mover / renomear', () => { dlg.close(); mover(vc, it); }],
        ['Apagar (vai pra lixeira)', () => { dlg.close(); apagar(vc, it); }, true],
      ]) : null,
      botao('Voltar pra pasta', { classe: 'primario' }, () => dlg.close()),
    ].filter(Boolean),
  });
  const tipo = iconeDe(it);
  if (tipo === 'imagem') {
    // Prévia leve do servidor; se não houver miniatura para o formato, cai no original.
    const img = h('img.n3b-prev-img', { src: urlMiniatura(it, 1024), alt: txt(it.nome), decoding: 'async' });
    let caiu = false;
    img.addEventListener('error', () => { if (!caiu) { caiu = true; img.setAttribute('src', urlConteudo(it)); } });
    limpar(previa, img, botao('Ver em tela cheia', { classe: 'fantasma pequeno', 'data-acao': 'drive-ver' }, () => abrirVisualizador([itemDoVisualizador(it)], 0)));
  }
  else if (tipo === 'video') limpar(previa, h('video.n3b-prev-midia', { src: urlConteudo(it), controls: '', preload: 'metadata' }));
  else if (tipo === 'audio') limpar(previa, h('audio', { src: urlConteudo(it), controls: '', preload: 'metadata' }));
  else if (it.texto !== false) {
    try {
      // Só o primeiro pedaço: arquivo grande continua no visualizador, sem baixar tudo.
      const r = await lerTextoDrive(it);
      const texto = txt(r && r.conteudo);
      const ehMd = tipoDeMidia(it.nome) === 'markdown';
      const resto = r && r.tem_mais ? botao('Continuar lendo', { classe: 'fantasma pequeno', 'data-acao': 'drive-ler-mais' }, () => abrirVisualizador([{ ...itemDoVisualizador(it), tipo: ehMd ? 'markdown' : 'texto', lerTexto: (ini, etag) => lerTextoDrive(it, ini, etag) }], 0)) : null;
      if (ehMd) {
        const { renderizarMarkdown } = await import('./markdown-doc.js');
        const md = renderizarMarkdown(texto, {});
        const box = h('div.n3b-prev-md', md.el);
        limpar(previa, faixaOcultos(box, 'neste arquivo'), box, resto);
      } else {
        const bloco = montarBlocoCodigo(texto, {
          caminho: it.nome || it.caminho,
          mostrarLinhas: true,
          classePre: 'n3b-pre',
          tabindex: 0,
        });
        limpar(previa, faixaOcultos(bloco.el, 'neste arquivo'), bloco.el, resto);
      }
    } catch (e) {
      limpar(previa, h('p.apoio', `Sem prévia: ${txt(e && e.message)}`));
    }
  } else limpar(previa, h('p.apoio', 'Sem prévia para este tipo. Use Baixar.'));
  try {
    const { dados } = await pegar(`/api/orq/drive/arquivo/${enc(it.id)}/versoes`);
    const lista = listaDe(dados, 'versoes').slice().sort((a, b) => num(b.n) - num(a.n));
    limpar(versoes, h('h3', `Versões (${lista.length})`), lista.length ? h('ol.n3b-versoes-lista', lista.map((v) => {
      const chatAlvo = txt(v.sessao_id || v.conversa_id);
      const encerrado = txt(v.conversa_estado).toLowerCase() === 'encerrada';
      // Leo: modelo curto no selo, o id inteiro na dica.
      const ia = v.agente || v.modelo ? rotuloAgenteModelo(v.agente, v.modelo) : null;
      const iaRot = ia ? ia.texto : '';
      const ctxDrive = txt(v.contexto || v.resumo);
      return h('li', { 'data-versao': txt(v.n) },
        h('div.n3b-meta', h('strong', `v${txt(v.n)}`), h('span', dataHoraCurta(v.quando)), h('span', bytes(num(v.tamanho)))),
        h('div.n3b-meta',
          iaRot ? h('span.selo', T(iaRot)) : null,
          v.funcionario ? h('span.mono', `@${txt(v.funcionario)}`) : T(v.autor || v.via),
          v.conversa_id ? linkConversa(v.conversa_id, v.conversa_titulo ? T(`#${txt(v.conversa_id)} · ${txt(v.conversa_titulo)}`) : null) : null,
        ),
        v.nota ? h('p.apoio', T(v.nota)) : null,
        ctxDrive && ctxDrive !== txt(v.nota) ? h('p.apoio', T(ctxDrive)) : null,
        h('div.acoes',
          podeEscrever() ? botao(chatAlvo && !encerrado ? 'Mandar corrigir' : 'Corrigir com IA', {
            classe: 'fantasma pequeno',
            icone: 'conversas',
            'data-acao': 'drive-ver-corrigir',
          }, () => {
            const prompt = pedidoCorrigirVersaoDrive({
              nome: txt(it.nome),
              caminho: txt(it.caminho),
              versao: txt(v.n),
              autor: txt(v.autor || v.via),
              funcionario: txt(v.funcionario),
              conversaId: txt(v.conversa_id),
              nota: txt(v.nota || ctxDrive),
              agente: txt(v.agente),
              modelo: txt(v.modelo),
            });
            dlg.close();
            if (chatAlvo && !encerrado) pedirNaSessao(chatAlvo, prompt, { fallbackCaixa: true });
            else pedirPraIa(prompt);
          }) : null,
          botao('Baixar esta versão', { classe: 'fantasma pequeno' }, () => baixar(it, v.n)),
          podeEscrever() && num(v.n) !== num(it.versao) ? (() => {
            const b = botao('Restaurar', { classe: 'pequeno' });
            b.addEventListener('click', acaoIdem(b, async (k) => {
              if (!(await confirmar({ titulo: `Restaurar a v${v.n}?`, texto: 'Vira uma versão nova; nenhuma versão é apagada.', rotuloOk: 'Restaurar' }))) return false;
              return mandar('POST', `/api/orq/drive/arquivo/${enc(it.id)}/restaurar`, { versao: num(v.n) }, k);
            }, { ok: 'Versão restaurada.', depois: () => { dlg.close(); return vc.carregar('drive', true); } }));
            return b;
          })() : null));
    })) : h('p.apoio', 'Sem versões.'));
  } catch (e) {
    limpar(versoes, h('h3', 'Versões'), h('p.apoio', txt(e && e.message, 'Não deu pra ler.')));
  }
}

async function mover(vc, it) {
  const inp = campoTexto({ 'aria-label': 'Novo caminho', value: txt(it.caminho || it.nome), maxlength: '400' });
  const bt = botao('Mover', { classe: 'primario' });
  bt.addEventListener('click', acaoIdem(bt, async (k) => {
    const novo = inp.value.trim().replace(/^\/+/, '');
    if (!novo) return false;
    await mandar('POST', `/api/orq/drive/arquivo/${enc(it.id)}/mover`, { novo_caminho: novo }, k);
    dlg.close();
    return true;
  }, { ok: 'Arquivo movido.', depois: () => vc.carregar('drive', true) }));
  const dlg = abrirDialogo({ titulo: 'Mover ou renomear', rotulo: 'Mover arquivo', corpo: [h('div.n3b-dlg-corpo', rotulado('Caminho no Drive', inp, 'Mude a pasta, o nome ou os dois.'))], rodape: [botao('Cancelar', { classe: 'fantasma' }, () => dlg.close()), bt] });
}

async function apagar(vc, it) {
  if (!(await confirmar({ titulo: `Apagar ${txt(it.nome)}?`, texto: 'Vai pra lixeira e fica lá 30 dias.', rotuloOk: 'Apagar', perigo: true }))) return;
  try {
    await mandar('DELETE', `/api/orq/drive/arquivo/${enc(it.id)}`);
    avisar('Foi pra lixeira.');
    await vc.carregar('drive', true);
  } catch (e) { avisar(e.message, true); }
}

/** Link de compartilhamento (v1, faltando): quem abre, prazo, senha só no POST, revogar. */
export function compartilhar(it) {
  garantirCss('arquivos');
  const quem = segmentado('Quem pode abrir', [['equipe', 'Só quem entra aqui'], ['senha', 'Com senha'], ['publico', 'Qualquer um com o link']], 'equipe', (q) => { campoSenha.hidden = q !== 'senha'; });
  const senha = h('input.campo', { type: 'password', autocomplete: 'new-password', 'aria-label': 'Senha do link', maxlength: '200' });
  const campoSenha = rotulado('Senha', senha, 'Enviada uma vez; nunca mais aparece.');
  campoSenha.hidden = true;
  const prazo = seletor([['24h', '24 horas'], ['7d', '7 dias'], ['nunca', 'Até revogar']], '7d', { 'aria-label': 'Prazo do link' });
  const saida = h('div.n3b-link-saida');
  const bt = botao('Gerar link', { classe: 'primario' });
  bt.addEventListener('click', acaoIdem(bt, async (k) => {
    const modo = quem.querySelector('[aria-checked="true"]')?.getAttribute('data-valor') || 'equipe';
    const corpo = { quem: modo, prazo: prazo.value };
    if (modo === 'senha') {
      if (!senha.value) { avisar('Defina a senha.', true); return false; }
      corpo.senha = senha.value;
    }
    const { dados } = await mandar('POST', `/api/v1/drive/arquivos/${enc(it.id)}/links`, corpo, k);
    senha.value = '';
    const url = txt(ler(dados, 'url', 'endereco'));
    const idLink = ler(dados, 'id', 'link_id');
    const btRev = botao('Revogar link', { classe: 'perigo pequeno' });
    btRev.addEventListener('click', acaoIdem(btRev, (k2) => mandar('DELETE', `/api/v1/drive/arquivos/${enc(it.id)}/links/${enc(idLink)}`, {}, k2), { ok: 'Link revogado.', depois: () => limpar(saida) }));
    limpar(saida, h('div.n3b-faixa.ok', h('span.mono.n3b-url', url), h('div.acoes', botao('Copiar', { classe: 'pequeno' }, () => copiar(url, 'Link copiado.')), btRev)));
    return true;
  }, { ok: 'Link gerado.' }));
  const dlg = abrirDialogo({
    titulo: `Compartilhar ${txt(it.nome)}`,
    rotulo: 'Compartilhar por link',
    corpo: [h('div.n3b-dlg-corpo.n3b-form', rotulado('Quem pode abrir', quem), campoSenha, rotulado('Prazo', prazo), saida)],
    rodape: [botao('Fechar', { classe: 'fantasma' }, () => dlg.close()), bt],
  });
  return dlg;
}

/** Lixeira (30 dias): lista por `?lixeira=1`; restaurar/esvaziar pela v1 (faltando). */
export async function abrirLixeira(vc) {
  garantirCss('arquivos');
  const corpo = h('div.n3b-dlg-corpo', h('p.apoio', 'Carregando…'));
  const btEsv = podeMudarEmpresa() && ehPessoa() ? botao('Esvaziar lixeira', { classe: 'perigo' }) : null;
  const dlg = abrirDialogo({ titulo: 'Lixeira', rotulo: 'Lixeira do Drive', classe: 'n3b-dlg-arquivo', corpo: [corpo], rodape: [btEsv, botao('Fechar', { classe: 'fantasma' }, () => dlg.close())].filter(Boolean) });
  const carregar = async () => {
    try {
      const { dados } = await pegar(`/api/orq/drive${qs({ lixeira: 1 })}`);
      const itens = listaDe(dados, 'arquivos');
      limpar(corpo, h('p.apoio', 'Itens ficam 30 dias aqui antes de sumir.'), itens.length ? h('ul.orq-mini-lista', itens.map((it) => {
        const b = podeEscrever() ? botao('Restaurar', { classe: 'pequeno' }) : null;
        if (b) b.addEventListener('click', acaoIdem(b, (k) => mandar('POST', `/api/v1/drive/lixeira/${enc(it.id)}/restaurar`, {}, k), { ok: 'Restaurado.', depois: async () => { await carregar(); await vc.carregar('drive', true); } }));
        return h('li', { 'data-lixeira-id': txt(it.id) }, h('span', T(it.nome)), h('span.apoio.mono', `de /${txt(it.caminho).split('/').slice(0, -1).join('/')}`), it.some_em ? h('span.apoio', `some ${quando(it.some_em)}`) : null, b);
      })) : h('p', 'A lixeira está vazia.'));
    } catch (e) { limpar(corpo, h('p.apoio', txt(e && e.message))); }
  };
  if (btEsv) btEsv.addEventListener('click', acaoIdem(btEsv, async (k) => {
    if (!(await confirmar({ titulo: 'Esvaziar a lixeira?', texto: 'Apaga de vez tudo o que está na lixeira. Não dá pra desfazer.', rotuloOk: 'Esvaziar', perigo: true }))) return false;
    return mandar('DELETE', '/api/v1/drive/lixeira', {}, k);
  }, { ok: 'Lixeira esvaziada.', depois: carregar }));
  await carregar();
  return dlg;
}

/** Envia um arquivo individual ao Drive (usado pelo botão Enviar e pelo drag-and-drop). */
export async function enviarArquivoDrive(vc, f) {
  if (!f) return false;
  if (f.size > 25 * 1024 * 1024) {
    avisar(`Arquivo "${txt(f.name)}" maior que 25 MB: envie por outro caminho.`, true);
    return false;
  }
  const caminho = vc.pastaDrive ? `${vc.pastaDrive}/${f.name}` : f.name;
  if (/^text\/|json|xml|yaml|markdown|csv/.test(f.type) || /\.(md|txt|csv|json|ya?ml|log)$/i.test(f.name)) {
    await mandar('POST', '/api/orq/drive/arquivo', { caminho, conteudo: await f.text(), nota: 'enviado pelo portal' });
  } else {
    const buf = new Uint8Array(await f.arrayBuffer());
    let bin = '';
    for (let i = 0; i < buf.length; i += 0x8000) bin += String.fromCharCode.apply(null, buf.subarray(i, i + 0x8000));
    await mandar('POST', '/api/v1/drive/envios', { caminho, conteudo_base64: btoa(bin), tipo: f.type, nota: 'enviado pelo portal' });
  }
  return true;
}

/** Zona de arrastar e soltar arquivos no Drive com feedback via classe CSS (zero el.style). */
export function zonaDropDrive(vc, conteudo) {
  const aviso = h('div.n3b-drive-drop-aviso', { 'aria-hidden': 'true' }, icone('anexar'), h('span', 'Solte para enviar ao Drive'));
  const zona = h('div.n3b-drive-drop', conteudo, aviso);
  if (!podeEscrever()) return zona;
  let prof = 0;
  const temArquivos = (e) => {
    const dt = e && e.dataTransfer;
    if (!dt) return false;
    if (dt.types && typeof dt.types.includes === 'function') return dt.types.includes('Files');
    return Boolean(dt.files && dt.files.length);
  };
  zona.addEventListener('dragenter', (e) => {
    if (!temArquivos(e)) return;
    e.preventDefault();
    prof += 1;
    zona.classList.add('arrastando');
  });
  zona.addEventListener('dragover', (e) => {
    if (!temArquivos(e)) return;
    e.preventDefault();
    zona.classList.add('arrastando');
  });
  zona.addEventListener('dragleave', () => {
    prof = Math.max(0, prof - 1);
    if (prof === 0) zona.classList.remove('arrastando');
  });
  zona.addEventListener('drop', async (e) => {
    prof = 0;
    zona.classList.remove('arrastando');
    const arquivos = e && e.dataTransfer && e.dataTransfer.files ? [...e.dataTransfer.files] : [];
    if (!arquivos.length) return;
    e.preventDefault();
    let enviados = 0;
    try {
      for (const f of arquivos) {
        if (await enviarArquivoDrive(vc, f)) enviados += 1;
      }
      if (enviados) {
        avisar(enviados === 1 ? 'Arquivo enviado.' : `${enviados} arquivos enviados.`);
        await vc.carregar('drive', true);
      }
    } catch (err) {
      avisar(err && err.message ? err.message : 'Não deu pra enviar.', true);
    }
  });
  return zona;
}

/** Envio do computador (POST /api/orq/drive/arquivo, texto em base64 no corpo JSON). */
export function botaoEnviar(vc) {
  if (!podeEscrever()) return null;
  const inp = h('input', { type: 'file', 'aria-label': 'Escolher arquivo pra enviar', tabindex: '-1', hidden: true });
  const b = botao('Enviar', { classe: 'pequeno', icone: 'anexar' }, () => inp.click());
  inp.addEventListener('change', async () => {
    const f = inp.files && inp.files[0];
    if (!f) return;
    try {
      if (await enviarArquivoDrive(vc, f)) {
        avisar('Arquivo enviado.');
        await vc.carregar('drive', true);
      }
    } catch (e) { avisar(e.message, true); }
    inp.value = '';
  });
  return h('span.n3b-enviar', b, inp);
}

// ---------- Wiki (W-55) ----------

export const PARTES_WIKI = [
  ['paginas', 'Páginas'],
  ['grafo', 'Grafo'],
  ['revisao', 'Revisão'],
  ['fontes', 'Fontes'],
  ['rotinas', 'Rotinas'],
];
export const TIPOS_WIKI = [
  ['', 'Todas as categorias'],
  ['regra', 'Regra'],
  ['armadilha', 'Armadilha'],
  ['decisao', 'Decisão'],
  ['procedimento', 'Procedimento'],
  ['conceito', 'Conceito'],
  ['preferencia', 'Preferência'],
  ['produto', 'Produto'],
  ['referencia', 'Referência'],
  ['outro', 'Outro'],
];

const MAPA_TIPO_WIKI = {
  regra: { chave: 'regra', rotulo: 'Regra', tom: 't-0' },
  rule: { chave: 'regra', rotulo: 'Regra', tom: 't-0' },
  armadilha: { chave: 'armadilha', rotulo: 'Armadilha', tom: 't-3' },
  gotcha: { chave: 'armadilha', rotulo: 'Armadilha', tom: 't-3' },
  decisao: { chave: 'decisao', rotulo: 'Decisão', tom: 't-2' },
  decision: { chave: 'decisao', rotulo: 'Decisão', tom: 't-2' },
  procedimento: { chave: 'procedimento', rotulo: 'Procedimento', tom: 't-1' },
  procedure: { chave: 'procedimento', rotulo: 'Procedimento', tom: 't-1' },
  workflow: { chave: 'procedimento', rotulo: 'Procedimento', tom: 't-1' },
  conceito: { chave: 'conceito', rotulo: 'Conceito', tom: 't-4' },
  concept: { chave: 'conceito', rotulo: 'Conceito', tom: 't-4' },
  schema: { chave: 'conceito', rotulo: 'Conceito', tom: 't-4' },
  purpose: { chave: 'conceito', rotulo: 'Conceito', tom: 't-4' },
  preferencia: { chave: 'preferencia', rotulo: 'Preferência', tom: 't-2' },
  preference: { chave: 'preferencia', rotulo: 'Preferência', tom: 't-2' },
  produto: { chave: 'produto', rotulo: 'Produto', tom: 't-1' },
  entity: { chave: 'produto', rotulo: 'Produto', tom: 't-1' },
  referencia: { chave: 'referencia', rotulo: 'Referência', tom: 't-5' },
  source: { chave: 'referencia', rotulo: 'Referência', tom: 't-5' },
  overview: { chave: 'referencia', rotulo: 'Referência', tom: 't-5' },
  synthesis: { chave: 'referencia', rotulo: 'Referência', tom: 't-5' },
  index: { chave: 'referencia', rotulo: 'Referência', tom: 't-5' },
};

export function metaTipoWiki(tipo) {
  const bruto = txt(tipo, 'outro').trim();
  const normTipo = bruto.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');
  if (Object.hasOwn(MAPA_TIPO_WIKI, normTipo)) return MAPA_TIPO_WIKI[normTipo];
  return { chave: normTipo || 'outro', rotulo: bruto || 'Outro', tom: 't-5' };
}

function seloTipoWiki(tipo) {
  const m = metaTipoWiki(tipo);
  return h('span.selo.n3b-cat-selo', { 'data-cat': m.chave }, h(`span.n3b-g-chip.${m.tom}`, { 'aria-hidden': 'true' }), T(m.rotulo));
}

/** Separa o corpo em texto e ligações [[Página]] (válidas navegam; quebradas ficam marcadas). */
export function partesComLigacoes(texto, existe) {
  const out = [];
  const re = /\[\[([^\]\n]{1,200})\]\]/g;
  let ult = 0;
  let m;
  const t = String(texto || '');
  while ((m = re.exec(t))) {
    if (m.index > ult) out.push({ t: t.slice(ult, m.index) });
    const alvo = m[1].split('|')[0].trim();
    out.push({ link: alvo, rot: (m[1].split('|')[1] || alvo).trim(), ok: existe(alvo) });
    ult = re.lastIndex;
  }
  if (ult < t.length) out.push({ t: t.slice(ult) });
  return out;
}

const norm = (x) => txt(x).toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g, '').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');

/** Leitor da página: alinhado ao renderizarMarkdown (markdown-doc.js), com [[wikilinks]] e M-73. */
export function corpoDaPagina(conteudo, existe, aoAbrir) {
  const fonte = String(conteudo || '');
  let tokPrefixo = 'WIKILNKQ';
  while (fonte.includes(tokPrefixo)) tokPrefixo += 'Z';
  const tokens = [];
  // Troca [[...]] fora de cercas e código inline por marcador alfanumérico antes do parser Markdown
  // (evita que revelarEm quebre [[alvo]] com caracteres ocultos M-73 antes de virar botão).
  const prepararLinha = (linha) => {
    let out = '';
    let i = 0;
    while (i < linha.length) {
      if (linha[i] === '`') {
        let len = 1;
        while (linha[i + len] === '`') len += 1;
        const fecha = linha.indexOf('`'.repeat(len), i + len);
        if (fecha > i) {
          out += linha.slice(i, fecha + len);
          i = fecha + len;
          continue;
        }
      }
      if (linha[i] === '[' && linha[i + 1] === '[') {
        const fecha = linha.indexOf(']]', i + 2);
        if (fecha > i + 2 && fecha - (i + 2) <= 200) {
          const bruto = linha.slice(i + 2, fecha);
          if (!bruto.includes('\n')) {
            const idx = tokens.length;
            const sep = bruto.indexOf('|');
            const alvo = (sep >= 0 ? bruto.slice(0, sep) : bruto).trim();
            const rot = (sep >= 0 ? bruto.slice(sep + 1) : alvo).trim();
            tokens.push({ link: alvo, rot, ok: Boolean(existe(alvo)) });
            out += `${tokPrefixo}${idx}Q`;
            i = fecha + 2;
            continue;
          }
        }
      }
      out += linha[i];
      i += 1;
    }
    return out;
  };
  const linhas = fonte.replace(/\r\n?/g, '\n').split('\n');
  let cercaAtiva = '';
  const preparado = linhas.map((linha) => {
    const mf = /^\s{0,3}(`{3,}|~{3,})/.exec(linha);
    if (mf) {
      if (!cercaAtiva) { cercaAtiva = mf[1]; return linha; }
      const limpo = linha.trim();
      if (limpo.startsWith(cercaAtiva[0].repeat(cercaAtiva.length)) && limpo.replace(/[`~]/g, '') === '') {
        cercaAtiva = '';
      }
      return linha;
    }
    return cercaAtiva ? linha : prepararLinha(linha);
  }).join('\n');

  const md = renderizarMarkdown(preparado, { maxBytes: 512 * 1024, maxNos: 4000, maxProf: 16 });
  const reTok = tokens.length ? new RegExp(`${tokPrefixo}(\\d+)Q`, 'g') : null;
  const transformar = (pai) => {
    let mudou = false;
    const novos = [];
    for (const no of [...pai.childNodes]) {
      if (no.nodeType === 1) {
        const tag = no.tagName;
        if (tag !== 'CODE' && tag !== 'PRE' && tag !== 'BUTTON') {
          if (tag === 'H1' || tag === 'H2') {
            const h3 = h('h3');
            if (no.id) h3.id = no.id;
            while (no.firstChild) h3.append(no.firstChild);
            transformar(h3);
            novos.push(h3);
            mudou = true;
            continue;
          }
          transformar(no);
        }
        novos.push(no);
      } else if (reTok && no.nodeType === 3) {
        const val = no.data !== undefined ? no.data : no.textContent;
        reTok.lastIndex = 0;
        if (!reTok.test(val)) { novos.push(no); continue; }
        reTok.lastIndex = 0;
        let ult = 0;
        let m;
        while ((m = reTok.exec(val))) {
          if (m.index > ult) novos.push(document.createTextNode(val.slice(ult, m.index)));
          const p = tokens[Number(m[1])];
          const b = h(`button.n3b-wiki-link${p.ok ? '' : '.quebrado'}`, {
            type: 'button',
            'data-wiki-link': p.link,
            title: p.ok ? `Abrir ${textoRevelado(p.link)}` : `Página "${textoRevelado(p.link)}" não existe`,
          });
          revelarEm(b, p.rot);
          if (p.ok) b.addEventListener('click', () => aoAbrir(p.link));
          novos.push(b);
          ult = reTok.lastIndex;
        }
        if (ult < val.length) novos.push(document.createTextNode(val.slice(ult)));
        mudou = true;
      } else {
        novos.push(no);
      }
    }
    if (mudou) pai.replaceChildren(...novos);
  };
  transformar(md.el);
  return h('div.n3b-wiki-texto', md.el);
}

export function cartaoPagina(vc, pg) {
  const b = h('button.n3b-tarefa-tit', { type: 'button', 'data-abrir-pagina': txt(pg.id || pg.slug) }, T(pg.titulo || pg.caminho || pg.slug));
  b.addEventListener('click', () => abrirPagina(vc, pg));
  const nLinks = Array.isArray(pg.links) ? pg.links.length : num(pg.ligacoes, NaN);
  const nFontes = Array.isArray(pg.fontes) ? pg.fontes.length : num(pg.n_fontes, NaN);
  return h('article.cartao.orq-card.n3b-wiki-cartao', { 'data-wiki-pagina': txt(pg.caminho || pg.slug) },
    h('div.orq-card-cab', b, pg.tipo ? seloTipoWiki(pg.tipo) : null, pg.projeto ? h('span.selo.marca', txt(pg.projeto)) : null),
    pg.resumo || pg.trecho ? h('p.orq-card-texto', T(pg.resumo || pg.trecho)) : null,
    h('div.orq-card-meta',
      pg.atualizado_por ? h('span.mono', `@${txt(pg.atualizado_por).replace(/^@/, '')}`) : null,
      pg.atualizado_em ? h('span', quando(pg.atualizado_em)) : null,
      Number.isFinite(nLinks) ? h('span', `${nLinks} ligações`) : null,
      Number.isFinite(nFontes) ? h('span', `${nFontes} fontes`) : null));
}

function juntarIndiceWiki(vc) {
  const mapa = new Map();
  const adicionar = (arr) => {
    for (const p of Array.isArray(arr) ? arr : []) {
      if (!p || typeof p !== 'object') continue;
      const k = txt(p.caminho) || (p.id != null ? `id:${p.id}` : '') || norm(p.slug) || norm(p.titulo);
      if (k && !mapa.has(k)) mapa.set(k, p);
    }
  };
  adicionar(vc && vc.wikiIndice);
  adicionar(vc && vc.wikiPaginas);
  return [...mapa.values()];
}

export async function abrirPagina(vc, pgOuTitulo) {
  garantirCss('arquivos');
  let todas = juntarIndiceWiki(vc);
  const achar = (alvo) => todas.find((p) => txt(p.caminho) === alvo || String(p.id) === alvo || norm(p.titulo) === norm(alvo) || norm(p.slug) === norm(alvo) || (Array.isArray(p.aliases) && p.aliases.some((a) => norm(a) === norm(alvo))));
  let pg = typeof pgOuTitulo === 'string' ? achar(pgOuTitulo) : pgOuTitulo;
  if (!pg && typeof pgOuTitulo === 'string' && vc && typeof vc.garantirIndiceWiki === 'function' && (!vc.wikiIndice || !vc.wikiIndice.length)) {
    await vc.garantirIndiceWiki();
    todas = juntarIndiceWiki(vc);
    pg = achar(pgOuTitulo);
  }
  if (!pg) { avisar('Página não encontrada.', true); return; }
  const leitor = h('div.n3b-wiki-leitor', h('p.apoio', 'Carregando…'));
  const lado = h('aside.n3b-wiki-lado', { 'aria-label': 'Ligações e fontes' });
  let dados = pg;
  const dlg = abrirDialogo({
    titulo: txt(pg.titulo || pg.slug),
    rotulo: 'Página da Wiki',
    classe: 'n3b-dlg-arquivo',
    corpo: [h('div.n3b-arq-grade', leitor, lado)],
    rodape: [
      menuMais('Mais ações da página', [
        ['Copiar link', () => copiar(`${location.origin}/arquivos/wiki?pagina=${encodeURIComponent(txt(pg.caminho || pg.slug || pg.id))}`, 'Link copiado.')],
        ['Pedir atualização a um agente', () => { dlg.close(); pedidoNaCaixa(`Atualizar a página da Wiki "${txt(pg.titulo)}" com o que mudou. Propor pela Revisão.`); }],
        podeEscrever() ? ['Apagar página', async () => {
          if (!(await confirmar({ titulo: 'Apagar a página?', texto: txt(pg.titulo), rotuloOk: 'Apagar', perigo: true }))) return;
          try { await mandar('DELETE', `/api/v1/wiki/paginas/${enc(pg.id)}`); avisar('Página apagada.'); dlg.close(); vc.carregar('wiki', true); } catch (e) { avisar(ehFaltando(e) ? 'Apagar página ainda não está ligado neste servidor.' : e.message, true); }
        }, true] : null,
      ]),
      podeEscrever() ? botao('Editar', { classe: 'fantasma', icone: 'editar' }, () => { dlg.close(); editarPagina(vc, dados); }) : null,
      botao('Fechar', { classe: 'primario' }, () => dlg.close()),
    ].filter(Boolean),
  });
  try {
    if (pg.id && pg.conteudo == null) dados = ler(await pegar(`/api/orq/wiki/paginas/${enc(pg.id)}`), 'dados') || pg;
    dados = ler(dados, 'pagina') || dados;
  } catch { /* fica com o resumo */ }
  const abrirOutra = (alvo) => { dlg.close(); abrirPagina(vc, alvo); };
  const texto = corpoDaPagina(txt(dados.conteudo || dados.resumo), (alvo) => Boolean(achar(alvo)), abrirOutra);
  limpar(leitor,
    h('div.n3b-meta', dados.tipo ? h('span.selo', txt(dados.tipo)) : null, dados.atualizado_por ? h('span.mono', `@${txt(dados.atualizado_por).replace(/^@/, '')}`) : null, dados.atualizado_em ? h('span', dataHoraCurta(dados.atualizado_em)) : null),
    faixaOcultos(texto, 'nesta página'),
    texto);
  const sai = (Array.isArray(dados.links) ? dados.links : []);
  const entra = todas.filter((p) => Array.isArray(p.links) && p.links.some((l) => norm(l) === norm(dados.titulo) || norm(l) === norm(dados.slug)));
  const listaLig = (itens, rotulo) => h('section', h('h3', `${rotulo} (${itens.length})`), itens.length ? h('ul', itens.map((x) => {
    const alvo = typeof x === 'string' ? x : txt(x.titulo);
    const ok = Boolean(achar(alvo));
    const b = h(`button.n3b-wiki-link${ok ? '' : '.quebrado'}`, { type: 'button' }, alvo);
    if (ok) b.addEventListener('click', () => abrirOutra(alvo));
    return h('li', b);
  })) : h('p.apoio', 'Nenhuma.'));
  limpar(lado,
    h('section', h('h3', `Fontes (${(dados.fontes || []).length})`), (dados.fontes || []).length ? h('ul', dados.fontes.map((f) => h('li.mono', T(f)))) : h('p.apoio', 'Sem fonte.')),
    listaLig(entra, 'Apontam pra esta página'),
    listaLig(sai, 'Esta página aponta pra'));
}

/**
 * Separa o frontmatter YAML do topo da página (o `conteudo` da Wiki vem com ele, wiki.rs).
 * Devolve { blocos: [{ chave, linhas }], corpo }: cada bloco guarda as linhas cruas da chave
 * (listas e valores em várias linhas inclusive), pra regravar sem perder o que a tela não edita.
 */
export function separarFrontmatter(texto) {
  const t = String(texto == null ? '' : texto).replace(/\r\n/g, '\n');
  const m = /^---\n([\s\S]*?)\n---[ \t]*(?:\n|$)/.exec(t);
  if (!m) return { blocos: [], corpo: t };
  const blocos = [];
  for (const linha of m[1].split('\n')) {
    const k = /^([A-Za-z_][\w-]*)\s*:/.exec(linha);
    if (k) blocos.push({ chave: k[1], linhas: [linha] });
    else if (blocos.length) blocos[blocos.length - 1].linhas.push(linha);
    else blocos.push({ chave: '', linhas: [linha] });
  }
  return { blocos, corpo: t.slice(m[0].length).replace(/^\n+/, '') };
}

// Sinônimos que o servidor lê (wiki_grafo.rs, chave em minúsculas; o último valor vence).
const SINONIMOS_FM = {
  title: ['title', 'titulo'],
  type: ['type', 'tipo'],
  summary: ['summary', 'resumo', 'description'],
};

/**
 * Regrava o frontmatter trocando só `mudancas` (title, type, summary) e mantendo os outros campos.
 * Cada chave casa com os sinônimos sem diferenciar maiúscula e é trocada no lugar, em todas as
 * ocorrências e com o nome como estava escrito: o que o servidor ler por último é o valor novo.
 */
export function juntarFrontmatter(blocos, mudancas, corpo) {
  const yaml = (v) => JSON.stringify(String(v));
  const saida = blocos.map((b) => ({ chave: b.chave, linhas: [...b.linhas] }));
  const novos = [];
  for (const [chave, valor] of Object.entries(mudancas)) {
    const vazio = valor == null || String(valor) === '';
    const nomes = SINONIMOS_FM[chave] || [chave];
    let achou = false;
    saida.forEach((b, i) => {
      if (!nomes.includes(String(b.chave).toLowerCase())) return;
      achou = true;
      saida[i] = { chave: b.chave, linhas: [`${b.chave}: ${yaml(vazio ? '' : valor)}`] };
    });
    if (!achou && !vazio) novos.push({ chave, linhas: [`${chave}: ${yaml(valor)}`] });
  }
  const linhas = [...novos, ...saida].flatMap((b) => b.linhas);
  return `---\n${linhas.join('\n')}\n---\n\n${String(corpo == null ? '' : corpo).replace(/^\n+/, '')}`;
}

export function editarPagina(vc, pg = null) {
  const tit = campoTexto({ 'aria-label': 'Título', maxlength: '200', value: txt(pg && pg.titulo) });
  const tipo = seletor(TIPOS_WIKI.slice(1), txt(pg && pg.tipo, 'referencia'), { 'aria-label': 'Categoria' });
  const resumo = campoTexto({ 'aria-label': 'Resumo', maxlength: '400', value: txt(pg && pg.resumo) });
  const fm = separarFrontmatter(txt(pg && pg.conteudo));
  const corpo = campoArea({ 'aria-label': 'Texto', rows: '14', value: fm.corpo });
  const bt = botao(pg ? 'Salvar' : 'Criar página', { classe: 'primario' });
  bt.addEventListener('click', acaoIdem(bt, async (k) => {
    if (!tit.value.trim()) { avisar('Dê um título.', true); return false; }
    const titulo = tit.value.trim();
    const caminho = txt(pg && pg.caminho) || `${tipo.value}/${norm(titulo) || 'pagina'}.md`;
    const conteudo = juntarFrontmatter(fm.blocos, { title: titulo, type: tipo.value, summary: resumo.value.trim() }, corpo.value);
    await mandar('POST', '/api/orq/wiki/paginas', { caminho, conteudo, nota: pg ? 'editada no portal' : 'criada no portal', projeto: vc.projetoAtivo || undefined }, k);
    dlg.close();
    return true;
  }, { ok: pg ? 'Página salva.' : 'Página criada.', depois: () => vc.carregar('wiki', true) }));
  const dlg = abrirDialogo({
    titulo: pg ? `Editar ${txt(pg.titulo)}` : 'Nova página',
    rotulo: pg ? 'Editar página' : 'Nova página',
    classe: 'n3b-dlg-arquivo',
    corpo: [h('div.n3b-dlg-corpo.n3b-form',
      h('div.n3b-form-2', rotulado('Título', tit), rotulado('Categoria', tipo)),
      rotulado('Resumo', resumo),
      rotulado('Texto', corpo, 'Use [[Nome da página]] pra ligar, "## " pra título e "- " pra lista.'))],
    rodape: [botao('Cancelar', { classe: 'fantasma' }, () => dlg.close()), bt],
  });
}

/** Texto puro com os caracteres ocultos trocados pelo marcador visível (title/aria, onde não cabe span). */
export function textoRevelado(texto) {
  return segmentar(txt(texto)).segs.map((x) => (x.t !== undefined ? x.t : x.u)).join('');
}

/** M-73 dentro de <text> do SVG: trechos em texto e cada oculto num <tspan class="u-oculto">. */
export function revelarSvg(el, texto) {
  for (const x of segmentar(txt(texto)).segs) {
    if (x.t !== undefined) el.append(document.createTextNode(x.t));
    else {
      const t = document.createElementNS('http://www.w3.org/2000/svg', 'tspan');
      t.classList.add('u-oculto');
      t.textContent = x.u;
      el.append(t);
    }
  }
  return el;
}

/** Atividade recente combinando páginas salvas e propostas de revisão na Wiki. */
export function atividadesMemoria(paginas = [], revisoes = [], limite = 6) {
  const evs = [];
  const toMs = (v) => {
    if (typeof v === 'number' && Number.isFinite(v)) return v < 1e11 ? v * 1000 : v;
    if (typeof v === 'string' && v.trim()) {
      if (/^\d+$/.test(v.trim())) return toMs(Number(v));
      const t = Date.parse(v);
      return Number.isFinite(t) ? t : NaN;
    }
    return NaN;
  };
  for (const pg of Array.isArray(paginas) ? paginas : []) {
    if (!pg || typeof pg !== 'object') continue;
    const ts = pg.atualizado_em;
    const ms = toMs(ts);
    if (!Number.isFinite(ms)) continue;
    evs.push({
      ms,
      ts,
      quem: txt(pg.atualizado_por).replace(/^@/, ''),
      acao: 'guardou',
      titulo: txt(pg.titulo || pg.caminho || pg.slug),
      alvo: txt(pg.caminho || pg.titulo || pg.id),
      tipo: 'pagina',
    });
  }
  for (const r of Array.isArray(revisoes) ? revisoes : []) {
    if (!r || typeof r !== 'object' || txt(r.origem) === 'checagem') continue;
    const ts = r.atualizado_em || r.criado_em;
    const ms = toMs(ts);
    if (!Number.isFinite(ms)) continue;
    evs.push({
      ms,
      ts,
      quem: txt(r.origem).replace(/^@/, ''),
      acao: 'propôs',
      titulo: txt(r.titulo),
      alvo: txt((r.paginas || [])[0] || ''),
      tipo: 'revisao',
    });
  }
  evs.sort((a, b) => b.ms - a.ms);
  return evs.slice(0, Math.max(1, limite));
}

export function feedMemoria(vc, paginas = [], revisoes = []) {
  const itens = atividadesMemoria(paginas, revisoes, 6);
  if (!itens.length) return null;
  const ult = itens[0];
  const resumoUlt = h('span.apoio.n3b-mem-resumo');
  revelarEm(resumoUlt, `última: ${ult.quem ? `@${ult.quem}` : 'equipe'} ${ult.acao} ${ult.titulo}`);
  return h('details.n3b-mem-feed', { 'aria-label': 'Agora na memória' },
    h('summary.n3b-mem-cab', h('span.led.estado-rodando', { 'aria-hidden': 'true' }), h('strong', 'Agora na memória'), resumoUlt, h('span.apoio.n3b-mem-quando', quando(ult.ts))),
    h('ul.n3b-mem-lista', itens.map((it) => {
      const bt = h('button.n3b-wiki-link.n3b-mem-alvo', { type: 'button' });
      revelarEm(bt, it.titulo);
      bt.addEventListener('click', () => {
        if (it.tipo === 'revisao' && vc && typeof vc.carregarWikiParte === 'function' && !it.alvo) {
          vc.wikiParte = 'revisao';
          vc.carregarWikiParte('revisao');
          vc.render();
          return;
        }
        abrirPagina(vc, it.alvo || it.titulo);
      });
      return h('li.n3b-mem-item',
        it.quem ? avatarDe(it.quem, 'livre', 'pp') : null,
        it.quem ? h('span.mono', `@${it.quem}`) : h('span', 'equipe'),
        h('span.n3b-mem-acao', it.acao),
        bt,
        h('span.apoio.n3b-mem-quando', quando(it.ts)),
      );
    })),
  );
}

/** Posiciona nós determinísticos por comunidade (quando houver) e grau. */
function calcularPosicoesGrafo(nos, W, H) {
  const cx = W / 2;
  const cy = H / 2;
  const R = Math.min(W, H) / 2 - 46;
  const coms = [...new Set(nos.map((n) => (n && n.comunidade !== undefined && n.comunidade !== null ? String(n.comunidade) : '0')))];
  if (coms.length <= 1 || nos.length <= 3) {
    return nos.map((n, i) => {
      const ang = (2 * Math.PI * i) / nos.length - Math.PI / 2;
      const g = num(n.grau ?? (num(n.grau_entrada) + num(n.grau_saida)));
      const fator = nos.length > 5 && g >= 3 ? Math.max(0.45, 1 - Math.min(0.45, (g - 2) * 0.08)) : 1;
      return [Math.round(cx + R * fator * Math.cos(ang)), Math.round(cy + R * fator * Math.sin(ang))];
    });
  }
  const grupos = new Map();
  nos.forEach((n, i) => {
    const k = n && n.comunidade !== undefined && n.comunidade !== null ? String(n.comunidade) : '0';
    if (!grupos.has(k)) grupos.set(k, []);
    grupos.get(k).push(i);
  });
  const pos = new Array(nos.length);
  const listaGrupos = [...grupos.values()];
  listaGrupos.forEach((idxs, gi) => {
    const baseAng = (2 * Math.PI * gi) / listaGrupos.length - Math.PI / 2;
    const setor = (2 * Math.PI) / listaGrupos.length;
    const gcx = cx + R * 0.48 * Math.cos(baseAng);
    const gcy = cy + R * 0.48 * Math.sin(baseAng);
    const rLocal = Math.min(R * 0.48, Math.max(38, idxs.length * 14));
    idxs.forEach((idx, j) => {
      if (idxs.length === 1) {
        pos[idx] = [Math.round(gcx), Math.round(gcy)];
        return;
      }
      const a = baseAng - setor * 0.35 + ((setor * 0.7) * j) / Math.max(1, idxs.length - 1);
      const r = j === 0 && idxs.length > 2 ? rLocal * 0.32 : rLocal;
      pos[idx] = [Math.round(gcx + r * Math.cos(a)), Math.round(gcy + r * Math.sin(a))];
    });
  });
  return pos;
}

/** Grafo em SVG: nós tipados, filtro por categoria, inspetor lateral e feed Agora na memória. */
export function grafoSvg(vc, grafo) {
  const nos = listaDe(grafo, 'nos', 'nodes').slice(0, 120);
  const ids = new Map(nos.map((n, i) => [txt(n.id || n.slug), i]));
  const ares = listaDe(grafo, 'arestas', 'edges').filter((a) => ids.has(txt(a.origem || a.source)) && ids.has(txt(a.destino || a.target)));
  if (!nos.length) return h('div.n3b-vazio', h('h2', 'Sem ligações ainda'), h('p.apoio', 'Quando páginas se ligarem com [[…]], o grafo aparece aqui.'));
  const W = 640;
  const H = 440;
  const pos = calcularPosicoesGrafo(nos, W, H);
  const metas = nos.map((n) => metaTipoWiki(n.tipo));
  const catsUnicas = [];
  const catsMap = new Map();
  metas.forEach((m) => {
    if (!catsMap.has(m.chave)) {
      const reg = { ...m, qtd: 0 };
      catsMap.set(m.chave, reg);
      catsUnicas.push(reg);
    }
    catsMap.get(m.chave).qtd += 1;
  });

  const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, class: 'n3b-grafo', role: 'img', 'aria-label': `Grafo com ${nos.length} páginas e ${ares.length} ligações` });
  const arestasEls = [];
  for (const a of ares) {
    const orig = txt(a.origem || a.source);
    const dest = txt(a.destino || a.target);
    const [x1, y1] = pos[ids.get(orig)];
    const [x2, y2] = pos[ids.get(dest)];
    const elA = s('line', {
      x1, y1, x2, y2,
      class: `n3b-g-aresta${a.direta === false ? ' indireta' : ''}`,
      'data-origem': orig,
      'data-destino': dest,
    });
    arestasEls.push({ el: elA, orig, dest });
    svg.append(elA);
  }

  const nosEls = [];
  const paginasVc = vc && Array.isArray(vc.wikiPaginas) ? vc.wikiPaginas : [];
  const acharPagina = (n) => paginasVc.find((p) => (
    (n.paginaId && Number(p.id) === Number(n.paginaId))
    || txt(p.slug) === txt(n.slug)
    || norm(p.titulo) === norm(n.titulo)
  )) || null;

  const inspetor = h('aside.n3b-grafo-inspetor', { 'aria-label': 'Detalhes da página selecionada' });
  let noAtivoIdx = 0;
  let maiorGrau = -1;
  nos.forEach((n, i) => {
    const g = num(n.grau ?? (num(n.grau_entrada) + num(n.grau_saida)));
    if (g > maiorGrau) { maiorGrau = g; noAtivoIdx = i; }
  });

  function atualizarInspetor(idx) {
    noAtivoIdx = idx;
    const n = nos[idx];
    if (!n) return;
    const idNo = txt(n.id || n.slug);
    nosEls.forEach((el, i) => el.classList.toggle('ativo', i === idx));
    arestasEls.forEach((a) => a.el.classList.toggle('ativa', a.orig === idNo || a.dest === idNo));

    const pg = acharPagina(n);
    const vizinhos = [];
    const vistosViz = new Set();
    for (const a of ares) {
      const o = txt(a.origem || a.source);
      const d = txt(a.destino || a.target);
      const outro = o === idNo ? d : d === idNo ? o : '';
      if (outro && !vistosViz.has(outro) && ids.has(outro)) {
        vistosViz.add(outro);
        vizinhos.push(ids.get(outro));
      }
    }
    const resumo = pg ? txt(pg.resumo || pg.trecho) : '';
    const caminho = pg ? txt(pg.caminho) : '';
    const autor = pg && pg.atualizado_por ? txt(pg.atualizado_por).replace(/^@/, '') : '';
    const qnd = pg && pg.atualizado_em ? quando(pg.atualizado_em) : '';
    const btAbrir = botao('Abrir página', { classe: 'primario pequeno', 'data-acao': 'grafo-abrir-pagina' }, () => {
      abrirPagina(vc, pg || txt(n.titulo));
    });
    limpar(inspetor,
      h('div.n3b-insp-cab',
        seloTipoWiki(n.tipo),
        pg && pg.projeto ? h('span.selo.marca', txt(pg.projeto)) : null,
        autor ? h('span.mono', `@${autor}`) : null,
        qnd ? h('span.apoio', qnd) : null,
      ),
      h('h3.n3b-insp-tit', T(n.titulo)),
      resumo ? h('p.n3b-insp-resumo', T(resumo)) : null,
      caminho ? h('p.mono.apoio.n3b-insp-cam', T(caminho)) : null,
      vizinhos.length ? h('div.n3b-insp-ligs',
        h('span.apoio', 'Ligada a: '),
        ...vizinhos.slice(0, 6).map((vi) => {
          const vn = nos[vi];
          const b = h('button.n3b-wiki-link', { type: 'button' });
          revelarEm(b, txt(vn.titulo));
          b.addEventListener('click', () => atualizarInspetor(vi));
          return b;
        }),
      ) : null,
      h('div.acoes', btAbrir),
    );
  }

  nos.forEach((n, i) => {
    const [x, y] = pos[i];
    const r = 5 + Math.min(14, num(n.grau ?? (num(n.grau_entrada) + num(n.grau_saida))) * 1.5);
    const meta = metas[i];
    const g = s('g', {
      class: `n3b-g-no ${meta.tom}`,
      tabindex: '-1',
      'data-no': txt(n.id || n.slug),
      'data-cat': meta.chave,
    },
      s('title', {}, `${textoRevelado(n.titulo)} · ${textoRevelado(meta.rotulo)} · ${num(n.grau)} ligações`),
      s('circle', { cx: x, cy: y, r }),
      revelarSvg(s('text', { x, y: y + r + 12, 'text-anchor': 'middle' }), [...txt(n.titulo)].slice(0, 22).join('')));
    g.addEventListener('click', () => {
      if (noAtivoIdx === i) abrirPagina(vc, acharPagina(n) || txt(n.titulo));
      else atualizarInspetor(i);
    });
    nosEls.push(g);
    svg.append(g);
  });

  let catAtiva = '';
  const filtrosBtns = [];
  const aplicarFiltro = (chave) => {
    catAtiva = catAtiva === chave ? '' : chave;
    for (const fb of filtrosBtns) {
      fb.setAttribute('aria-pressed', fb.getAttribute('data-cat') === catAtiva ? 'true' : 'false');
    }
    nosEls.forEach((el, i) => {
      const esmaecido = Boolean(catAtiva && metas[i].chave !== catAtiva);
      el.classList.toggle('esmaecido', esmaecido);
    });
    arestasEls.forEach((a) => {
      if (!catAtiva) { a.el.classList.remove('esmaecido'); return; }
      const oi = ids.get(a.orig);
      const di = ids.get(a.dest);
      const vis = (oi !== undefined && metas[oi].chave === catAtiva) || (di !== undefined && metas[di].chave === catAtiva);
      a.el.classList.toggle('esmaecido', !vis);
    });
  };
  const legenda = h('div.n3b-grafo-legenda', catsUnicas.map((c) => {
    const bt = h('button.n3b-g-filtro', { type: 'button', 'aria-pressed': 'false', 'data-cat': c.chave },
      h(`span.n3b-g-chip.${c.tom}`, { 'aria-hidden': 'true' }),
      T(`${c.rotulo} (${c.qtd})`),
    );
    bt.addEventListener('click', () => aplicarFiltro(c.chave));
    filtrosBtns.push(bt);
    return bt;
  }));

  const lista = h('ol.n3b-grafo-lista', { 'aria-label': 'Páginas do grafo' }, nos.map((n, i) => {
    const b = h('button.n3b-wiki-link', { type: 'button' });
    revelarEm(b, `${txt(n.titulo)} (${num(n.grau)})`);
    b.addEventListener('click', () => abrirPagina(vc, acharPagina(n) || txt(n.titulo)));
    b.addEventListener('focus', () => {
      svg.querySelector(`[data-no="${CSS && CSS.escape ? CSS.escape(txt(n.id || n.slug)) : txt(n.id || n.slug)}"]`)?.classList.add('foco');
      atualizarInspetor(i);
    });
    b.addEventListener('blur', () => svg.querySelectorAll('.foco').forEach((x) => x.classList.remove('foco')));
    return h('li', b);
  }));

  atualizarInspetor(noAtivoIdx);
  const feed = vc && Array.isArray(vc.wikiPaginas)
    ? feedMemoria(vc, vc.wikiPaginas, (vc.wikiExtra && vc.wikiExtra.revisoes) || [])
    : null;

  return h('div.n3b-grafo-wrap',
    legenda,
    h('div.n3b-grafo-palco', svg),
    inspetor,
    h('details.n3b-grafo-det', h('summary', 'Lista de páginas (teclado)'), lista),
    feed,
  );
}

export function renderRevisao(vc, revisoes, checagem) {
  const props = revisoes.filter((r) => txt(r.origem) !== 'checagem');
  const sec1 = h('section.n3b-sec', h('div.n3b-sec-cab', h('h2', `Propostas dos agentes (${props.length})`)),
    h('p.apoio', 'Proposta de agente nunca muda a página publicada sem uma pessoa aprovar.'),
    props.length ? h('div.lista', props.map((r) => {
      const det = h('pre.n3b-pre.n3b-diff', { tabindex: '0' });
      for (const linha of txt(r.detalhe).split('\n')) {
        const cls = linha.startsWith('+') ? 'mais' : linha.startsWith('-') ? 'menos' : '';
        const sp = h(`span${cls ? `.${cls}` : ''}`);
        revelarEm(sp, `${linha}\n`);
        det.append(sp);
      }
      // O servidor aceita resolvida|ignorada|aberta ou os apelidos aprovar|resolver|ignorar|descartar.
      const resp = (estadoNovo, rot) => {
        const b = botao(rot, { classe: estadoNovo === 'aprovar' ? 'primario pequeno' : 'perigo pequeno' });
        b.addEventListener('click', acaoIdem(b, (k) => mandar('POST', `/api/orq/wiki/revisoes/${enc(r.id)}/responder`, { estado: estadoNovo, projeto: vc.projetoAtivo || undefined }, k), { ok: estadoNovo === 'aprovar' ? 'Proposta aprovada.' : 'Proposta rejeitada.', depois: () => vc.carregarWikiParte('revisao', true) }));
        return b;
      };
      const ag = txt(r.origem).replace(/^@/, '');
      return h('article.cartao.n3b-cartao', { 'data-revisao-id': txt(r.id) },
        h('div.n3b-cartao-cab', ag ? avatarDe(ag, 'livre', 'pp') : null, h('strong', T(r.titulo)), h('span.selo', txt(r.tipo))),
        (r.paginas || []).length ? h('p.apoio', 'Página: ', r.paginas.map((p) => T(p))) : null,
        faixaOcultos(det, 'nesta proposta'), det,
        podeEscrever() && ehPessoa() ? h('div.acoes', resp('aprovar', 'Aprovar'), resp('ignorar', 'Rejeitar'), (r.paginas || [])[0] ? botao('Abrir a página', { classe: 'fantasma pequeno' }, () => abrirPagina(vc, txt(r.paginas[0]))) : null) : null);
    })) : h('p.apoio', 'Nenhuma proposta aberta.'));
  const probs = listaDe(checagem, 'problemas', 'itens', 'achados');
  const rotProb = { link_quebrado: 'Link quebrado', sem_fontes: 'Sem fonte', sem_fonte: 'Sem fonte', pagina_orfa: 'Página solta', sem_frontmatter: 'Sem cabeçalho', titulo_duplicado: 'Título repetido', fonte_pendente: 'Fonte pendente' };
  const sec2 = h('section.n3b-sec', h('div.n3b-sec-cab', h('h2', `Checagem (${probs.length})`)),
    probs.length ? h('ul.orq-mini-lista', probs.map((p) => {
      const tipo = txt(ler(p, 'codigo', 'tipo', 'regra'));
      const alvo = txt(ler(p, 'caminho', 'pagina', 'titulo'));
      return h('li', { 'data-checagem': tipo }, h('span.selo.vez', rotProb[tipo] || tipo), T(alvo), p.mensagem || p.detalhe ? h('span.apoio', T(p.mensagem || p.detalhe)) : null,
        podeEscrever() && tipo === 'link_quebrado' ? botao('Criar a página', { classe: 'fantasma pequeno' }, () => editarPagina(vc, { titulo: txt(ler(p, 'link', 'destino')) })) : null,
        podeEscrever() && (tipo === 'sem_fonte' || tipo === 'sem_fontes') ? botao('Pedir fonte ao curador', { classe: 'fantasma pequeno' }, () => pedidoNaCaixa(`Achar e vincular fonte para a página da Wiki "${alvo}".`)) : null);
    })) : h('p.apoio', 'Nada a corrigir agora.'));
  return h('div.n3b-corpo', sec1, sec2);
}

export function renderFontes(vc, fontes) {
  return h('div.n3b-corpo',
    podeEscrever() ? h('div.n3b-barra', botao('Adicionar fonte', { classe: 'pequeno', icone: 'novo' }, () => adicionarFonte(vc))) : null,
    fontes.length ? h('div.n3b-tabela-wrap', h('table.n3b-tabela',
      h('thead', h('tr', h('th', 'Fonte'), h('th', 'Tipo'), h('th.num', 'Páginas'), h('th', 'Lida'), h('th', h('span.so-leitor', 'Ações')))),
      h('tbody', fontes.map((f) => {
        const href = urlHttpSegura(txt(ler(f, 'url_origem', 'url')));
        return h('tr', { 'data-fonte-id': txt(f.id) },
          h('td', href ? h('a.n3b-wiki-link', { href, target: '_blank', rel: 'noopener noreferrer' }, T(f.titulo || f.caminho)) : T(f.titulo || f.caminho)),
          h('td', h('span.selo', txt(ler(f, 'tipo', 'origem'), '—'))),
          h('td.num', String(num(ler(f, 'paginas', 'citada_em')))),
          h('td', f.lida_em ? quando(f.lida_em) : '—'),
          h('td', podeEscrever() ? botao('Ler de novo', { classe: 'fantasma pequeno' }, () => pedidoNaCaixa(`Ler de novo a fonte da Wiki "${txt(f.titulo || f.caminho)}" e propor na Revisão o que mudou.`)) : null));
      })))) : h('p.apoio', 'Nenhuma fonte vinculada.'));
}

const SLUGS_ROTINA_WIKI = new Set([
  'wiki-compactar-paginas-inchadas',
  'wiki-enxugar-log-e-indice',
  'wiki-mesclar-duplicatas',
  'wiki-cartoes-executivos',
  'wiki-detector-caducidade',
  'digest-conversas-para-wiki',
  'auditor-doc-vs-codigo',
  'faxina-drive-e-tarefas',
  'triagem-pos-falha-rotinas',
  'otimizador-continuo-seo-geo',
]);

export function ehIdeiaDeWiki(it) {
  if (!it || typeof it !== 'object') return false;
  const slug = txt(it.slug).toLowerCase();
  if (SLUGS_ROTINA_WIKI.has(slug) || slug.startsWith('wiki-')) return true;
  if (it.origem === 'brainstorming') {
    const bloco = `${txt(it.titulo)} ${txt(it.descricao)}`.toLowerCase();
    return /\b(wiki|conhecimento|base da empresa|compactar|enxugar)\b/.test(bloco);
  }
  return false;
}

export function renderRotinasWiki(vc, ideias = []) {
  const paginas = Array.isArray(vc && vc.wikiPaginas) ? vc.wikiPaginas : [];
  const revisoes = Array.isArray(vc && vc.wikiExtra && vc.wikiExtra.revisoes) ? vc.wikiExtra.revisoes : [];
  const tamanhos = paginas.map((p) => num(ler(p, 'tamanho_bytes', 'tamanho', 'bytes'), 0));
  const totalBytes = tamanhos.reduce((a, b) => a + b, 0);
  const inchadas = tamanhos.filter((b) => b > 6144).length;

  const abrirIdeia = (it) => {
    estado.ideiaPendente = { acao: 'instalar', id: txt(it.id || it.slug) };
    emitir('navegar', { vista: 'ideias', subvista: it.origem === 'brainstorming' ? 'para-voce' : 'empresa' });
    emitir('ideias-acao-pendente', {});
  };
  const abrirBrainstormingWiki = () => {
    estado.ideiaPendente = {
      acao: 'brainstorming',
      esfera: 'empresa',
      foco: 'Rotinas opcionais para enxugar e resumir a Wiki dos agentes, criar cartões executivos, destilar conhecimento das conversas e aproveitar cota de modelos rápidos/Antigravity.',
    };
    emitir('navegar', { vista: 'ideias', subvista: 'para-voce' });
    emitir('ideias-acao-pendente', {});
  };

  const resumo = [
    `${paginas.length} ${paginas.length === 1 ? 'página' : 'páginas'}`,
    totalBytes > 0 ? bytes(totalBytes) : null,
    inchadas > 0 ? `${inchadas} acima de 6 KB` : null,
    revisoes.length ? `${revisoes.length} ${revisoes.length === 1 ? 'revisão aberta' : 'revisões abertas'}` : null,
  ].filter(Boolean).join(' · ');

  const secRaioX = h('section.n3b-sec',
    h('div.n3b-sec-cab',
      h('h2', 'Manutenção e otimização da Wiki'),
      podeEscrever()
        ? botao('Brainstorming pra Wiki', { classe: 'primario pequeno', 'data-acao': 'wiki-brainstorming' }, abrirBrainstormingWiki)
        : null,
    ),
    h('p.apoio', resumo ? `Estado atual: ${resumo}. Ligue só as rotinas que quiser — nenhuma roda sem sua confirmação e raw/sources/ nunca é alterado.` : 'Ligue só as rotinas opcionais que quiser para compactar a Wiki, manter cartões curtos e destilar conhecimento das conversas.'),
  );

  const lista = (Array.isArray(ideias) ? ideias : []).filter((it) => it && it.estado_efetivo !== 'dispensada' && ehIdeiaDeWiki(it));
  const secLista = h('section.n3b-sec',
    h('div.n3b-sec-cab',
      h('h2', `Rotinas prontas de Wiki & Conhecimento (${lista.length})`),
      botao('Ver todas em Ideias', { classe: 'fantasma pequeno', 'data-acao': 'wiki-ver-ideias' }, () => emitir('navegar', { vista: 'ideias', subvista: 'empresa' })),
    ),
    lista.length
      ? h('div.lista', { 'data-wiki-rotinas': String(lista.length) }, lista.map((it) => {
        const instalada = Boolean(it.instalada || it.estado_efetivo === 'instalada');
        const freq = it.frequencia_sugerida && txt(it.frequencia_sugerida.rotulo);
        return h('article.cartao.n3b-cartao', { 'data-wiki-rotina-slug': txt(it.slug) },
          h('div.n3b-cartao-cab',
            h('strong', T(it.titulo)),
            h(`span.selo${instalada ? '.ok' : ''}`, instalada ? 'Instalada' : 'Disponível'),
            freq ? h('span.selo', T(freq)) : null,
          ),
          it.descricao ? h('p.apoio', T(it.descricao)) : null,
          h('div.acoes',
            botao(instalada ? 'Reconfigurar na Agenda' : 'Configurar e ligar', {
              classe: instalada ? 'pequeno' : 'primario pequeno',
              'data-acao': 'wiki-configurar-rotina',
              'data-rotina-id': txt(it.id),
            }, () => abrirIdeia(it)),
          ),
        );
      }))
      : h('p.apoio', 'Nenhuma rotina de Wiki carregada agora. Abra a aba Ideias para ver o catálogo completo.'),
  );

  return h('div.n3b-corpo', secRaioX, secLista);
}

function adicionarFonte(vc) {
  const tit = campoTexto({ 'aria-label': 'Título', maxlength: '200' });
  const cam = campoTexto({ 'aria-label': 'Endereço, caminho do Drive ou conversa', maxlength: '800' });
  const bt = botao('Adicionar', { classe: 'primario' });
  bt.addEventListener('click', acaoIdem(bt, async (k) => {
    if (!cam.value.trim()) return false;
    const onde = cam.value.trim();
    const web = /^https?:\/\//i.test(onde);
    await mandar('POST', '/api/orq/wiki/fontes', { titulo: tit.value.trim() || onde, caminho: web ? undefined : onde, conteudo: web ? '' : onde, origem: web ? 'web' : 'manual', url_origem: web ? onde : '', projeto: vc.projetoAtivo || undefined }, k);
    dlg.close();
    return true;
  }, { ok: 'Fonte adicionada.', depois: () => vc.carregarWikiParte('fontes', true) }));
  const dlg = abrirDialogo({ titulo: 'Adicionar fonte', rotulo: 'Adicionar fonte', corpo: [h('div.n3b-dlg-corpo.n3b-form', rotulado('Título', tit), rotulado('Onde está', cam))], rodape: [botao('Cancelar', { classe: 'fantasma' }, () => dlg.close()), bt] });
}

// ---------- Mídia (W-56) ----------

export const TIPOS_MIDIA = [['tudo', 'Tudo'], ['imagem', 'Imagens'], ['video', 'Vídeos'], ['audio', 'Áudios'], ['pdf', 'PDFs']];

export function tipoMidia(it) {
  const t = `${txt(it.tipo)} ${txt(it.nome)}`.toLowerCase();
  if (/pdf/.test(t)) return 'pdf';
  const i = iconeDe(it);
  return ['imagem', 'video', 'audio'].includes(i) ? i : '';
}

export function filtrarMidia(itens, tipo, busca) {
  const q = txt(busca).trim().toLowerCase();
  return itens.filter((it) => {
    const tm = tipoMidia(it);
    if (!tm || it.eh_pasta) return false;
    if (tipo && tipo !== 'tudo' && tm !== tipo) return false;
    if (!q) return true;
    const a = autorDe(it);
    if (q.startsWith('@')) return a.func.toLowerCase().includes(q.slice(1));
    if (q.startsWith('#')) return txt(ler(it, 'conversa_id')).includes(q.slice(1));
    return txt(it.nome).toLowerCase().includes(q);
  });
}

export function gradeMidia(vc, itens) {
  garantirCss('arquivos');
  const u = vc.n3bMidia || (vc.n3bMidia = { tipo: 'tudo', busca: '' });
  const criarCardMidia = (it) => {
    const tm = tipoMidia(it);
    const b = h('button.mid-cartao', { type: 'button', 'data-midia-id': txt(it.id), 'aria-label': `Abrir ${txt(it.nome)}` },
      h(`div.mid-mini.t-${tm}`, tm === 'imagem' ? h('img', { src: urlMiniatura(it, 256), alt: '', loading: 'lazy', decoding: 'async' }) : icone(tm === 'pdf' ? 'arquivo' : tm)),
      h('span.mid-nome', T(it.nome)),
      h('span.apoio.mid-meta', `${tm} · ${bytes(num(it.tamanho))}${it.atualizado_em ? ` · ${quando(it.atualizado_em)}` : ''}`));
    const el = h('div.mid-item', b);
    el._midiaVis = [];
    el._midiaIdx = 0;
    b.addEventListener('click', () => verMidia(el._midiaVis, el._midiaIdx));
    const conv = ler(it, 'conversa_id');
    const a = autorDe(it);
    if (conv) {
      const chip = h('button.n3b-chip-bt', { type: 'button', 'data-abrir-sessao': txt(conv) }, a.func ? avatarDe(a.func, 'livre', 'pp') : null, `conversa #${txt(conv)}`);
      chip.addEventListener('click', () => abrirConversa(conv, chip));
      el.append(chip);
    }
    return el;
  };
  let casca = vc._midiaCasca;
  if (!casca) {
    const pastaInfo = h('p.apoio.n3b-mid-pasta');
    const segSlot = h('div.n3b-mid-seg-slot');
    const busca = campoTexto({ type: 'search', placeholder: 'Buscar por nome, @agente ou #conversa', 'aria-label': 'Buscar mídia', value: u.busca });
    const grade = h('div.mid-grade');
    const vazioTit = h('h2');
    const vazio = h('div.n3b-vazio', vazioTit, h('p.apoio', 'Imagens, vídeos, áudios e PDFs salvos no Drive aparecem aqui.'));
    const raiz = h('div.n3b-corpo', pastaInfo, h('div.n3b-barra', segSlot, busca), grade, vazio);
    let tmr = null;
    casca = { raiz, pastaInfo, segSlot, busca, grade, vazio, vazioTit, itensAtuais: itens, atualizar: null };
    casca.atualizar = (novosItens) => {
      if (novosItens !== undefined) casca.itensAtuais = novosItens;
      const listaAtual = Array.isArray(casca.itensAtuais) ? casca.itensAtuais : [];
      const pastaAtual = txt(vc.pastaDrive).replace(/^\/+|\/+$/g, '');
      casca.pastaInfo.textContent = pastaAtual ? `Pasta atual: /${pastaAtual}` : 'Pasta atual: / (raiz do Drive)';
      const todas = listaAtual.filter((it) => tipoMidia(it));
      const cont = Object.fromEntries(TIPOS_MIDIA.map(([id]) => [id, id === 'tudo' ? todas.length : todas.filter((x) => tipoMidia(x) === id).length]));
      const assinSeg = `${u.tipo}|${TIPOS_MIDIA.map(([id]) => cont[id]).join(',')}`;
      atualizarSlot(casca.segSlot, assinSeg, (slot) => {
        limpar(slot, segmentado('Tipo de mídia', TIPOS_MIDIA.map(([id, rot]) => [id, rot, cont[id]]), u.tipo, (t) => {
          u.tipo = t;
          casca.atualizar();
        }));
      });
      if (typeof document === 'undefined' || document.activeElement !== casca.busca) {
        casca.busca.value = u.busca;
      }
      const vis = filtrarMidia(listaAtual, u.tipo, u.busca);
      casca.grade.hidden = vis.length === 0;
      casca.vazio.hidden = vis.length > 0;
      casca.vazioTit.textContent = u.tipo !== 'tudo' || u.busca ? 'Nada com esse filtro' : 'Nenhuma mídia ainda';
      reconciliarLista(
        casca.grade,
        vis,
        (it, i) => txt(it.id || it.caminho || it.nome || i),
        criarCardMidia,
        (el, it, i) => {
          el._midiaVis = vis;
          el._midiaIdx = i;
          const bt = el.querySelector && el.querySelector('button.mid-cartao');
          if (bt) bt.setAttribute('aria-label', `Abrir ${txt(it.nome)}`);
        },
      );
    };
    busca.addEventListener('input', () => {
      clearTimeout(tmr);
      tmr = setTimeout(() => {
        u.busca = busca.value;
        casca.atualizar();
      }, 200);
    });
    vc._midiaCasca = casca;
  }
  casca.atualizar(itens);
  return casca.raiz;
}

/** Visualizador de mídia do Drive: o módulo comum (setas, zoom, espaço, Baixar), com miniatura e faixa. */
export function verMidia(lista, i0) {
  garantirCss('arquivos');
  return abrirVisualizador(lista.map(itemDoVisualizador), i0);
}

export { subAbas };
