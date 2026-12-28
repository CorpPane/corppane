// Vista Drive & Wiki (Conhecimento): Drive versionado, LLM Wiki e Mídia.

import { h, botao, limpar } from '../dom.js';
import { estado, ouvir, sinalAreaAtual, logado, aindaValido, vistaVisivel, podeEscrever, horaIso } from '../estado.js';
import { api, ehIndisponivel, mensagemAmigavel } from '../api.js';
import { avisar } from '../dialogos.js';
import { revelarEm } from '../revelar.js';
import { esqueleto, estadoVazio } from '../vistas.js';
import { txt, bytes, tempoRelativo } from '../util.js';
import * as N3 from './n3b-arquivos.js';
import { garantirCss, segmentado, seletor, pegar, qs } from './n3b-base.js';

const SUBVISTAS = [
  ['drive', 'Drive'],
  ['wiki', 'Wiki'],
  ['midia', 'Mídia'],
];

const EXT_MIDIA = /\.(png|jpe?g|webp|gif|svg|mp4|webm|mp3|wav|ogg|pdf)$/i;

/**
 * M-4 / A-04: `GET /api/orq/drive` devolve `ListaDrive { pastas, arquivos }` (drive.rs).
 * Junta as duas listas: pastas primeiro (marcadas `eh_pasta`), depois os arquivos.
 */
export function itensDoDrive(dados) {
  const d = dados && typeof dados === 'object' ? dados : {};
  const pastas = (Array.isArray(d.pastas) ? d.pastas : [])
    .filter((p) => p && typeof p === 'object')
    .map((p) => ({ ...p, eh_pasta: true, tipo: 'pasta' }));
  const arquivos = (Array.isArray(d.arquivos) ? d.arquivos : [])
    .filter((a) => a && typeof a === 'object')
    .map((a) => ({ ...a, eh_pasta: false }));
  return [...pastas, ...arquivos];
}

/**
 * M-4: com busca, `GET /api/orq/wiki/paginas` devolve `{ busca: ResultadoBuscaWiki }`
 * (resultados em `busca.resultados`); sem busca, `{ paginas }`.
 */
export function paginasDaWiki(dados) {
  const d = dados && typeof dados === 'object' ? dados : {};
  if (d.busca && typeof d.busca === 'object') return Array.isArray(d.busca.resultados) ? d.busca.resultados : [];
  return Array.isArray(d.paginas) ? d.paginas : [];
}

/** Caminho da pasta-mãe no Drive (`a/b/c` → `a/b`; raiz → ''). */
export function pastaMae(caminho) {
  const partes = String(caminho || '').split('/').filter(Boolean);
  partes.pop();
  return partes.join('/');
}

function textoSeguro(valor, fallback = '') {
  const sp = h('span');
  revelarEm(sp, txt(valor, fallback));
  return sp;
}

let linkInicialLido = false;

export class VistaConhecimento {
  constructor(raiz) {
    this.raiz = raiz;
    this.subvista = 'drive';
    this.lerPaginaDoLink();
    this.pastaDrive = '';
    this.driveItens = [];
    this.wikiProjetos = [];
    this.wikiPaginas = [];
    this.projetoAtivo = '';
    this.buscaWiki = '';
    this.buscaDrive = '';
    this.driveDados = null;
    this.wikiParte = 'paginas';
    this.wikiTipo = '';
    this.wikiExtra = {};
    this.situacao = {};
    this.seq = { drive: 0, wiki: 0 };
    this.corpo = h('div.lista');
    this.abas = new Map();

    const barra = h('div.sub-abas', { role: 'tablist', 'aria-label': 'Sub-vistas de Drive e Wiki' },
      SUBVISTAS.map(([id, rot]) => {
        const b = h('button.sub-aba', {
          type: 'button',
          role: 'tab',
          'aria-selected': id === this.subvista ? 'true' : 'false',
          'data-subvista': id,
        }, rot);
        b.addEventListener('click', () => this.definirSubvista(id));
        this.abas.set(id, b);
        return b;
      }),
    );

    limpar(raiz,
      h('div.vista-cab',
        h('h1', 'Drive & Wiki'),
        botao('Atualizar', { classe: 'pequeno', icone: 'recarregar' }, () => this.carregar(this.subvista, true)),
      ),
      barra,
      this.corpo,
    );

    // PS-C2: troca de área zera tudo (inclusive pasta aberta e busca). L-01: escondida, só
    // zera cache e DOM; busca de novo quando voltar à tela (ativarVistaNaAba chama o render).
    ouvir('area-trocada', () => {
      this._zerar();
      limpar(this.corpo);
      if (vistaVisivel(this.raiz)) this.render();
    });
    ouvir('areas-lista', () => { if (vistaVisivel(this.raiz)) this.render(); });
    // W-95: sair / 401 zera o cache e o que está desenhado, sem buscar nada.
    ouvir('estado-limpo', () => {
      this._zerar();
      limpar(this.corpo);
    });
  }

  _zerar() {
    this.pastaDrive = '';
    this.driveItens = [];
    this.wikiProjetos = [];
    this.wikiPaginas = [];
    this.projetoAtivo = '';
    this.buscaWiki = '';
    this.buscaDrive = '';
    this.driveDados = null;
    this.wikiExtra = {};
    this.situacao = {};
    this.seq.drive += 1;
    this.seq.wiki += 1;
  }

  /** "Copiar link" da Wiki gera /arquivos/wiki?pagina=<caminho>: guarda pra abrir quando as páginas chegarem. */
  // A casca reescreve a URL antes deste módulo chegar: vale a atual ou, uma vez só, a da navegação
  // que abriu a aba (PerformanceNavigationTiming.name guarda o endereço colado).
  lerPaginaDoLink() {
    const ler = (u) => {
      try {
        const url = new URL(u, 'http://x');
        if (!/^\/arquivos\/wiki\/?$/.test(url.pathname)) return '';
        const pg = url.searchParams.get('pagina') || '';
        return pg.length <= 400 ? pg : '';
      } catch { return ''; }
    };
    let pg = typeof location !== 'undefined' ? ler(location.href) : '';
    if (!pg && !linkInicialLido && typeof performance !== 'undefined' && performance.getEntriesByType) {
      linkInicialLido = true;
      const nav = performance.getEntriesByType('navigation')[0];
      pg = nav ? ler(nav.name) : '';
    }
    if (pg) this.paginaPendente = pg;
  }

  abrirPaginaPendente() {
    if (!this.paginaPendente || this.situacao.wiki !== 'ok' || !vistaVisivel(this.raiz)) return;
    const pg = this.paginaPendente;
    this.paginaPendente = null;
    N3.abrirPagina(this, pg);
  }

  definirSubvista(id) {
    if (!SUBVISTAS.some((x) => x[0] === id)) id = 'drive';
    if (id === 'wiki') this.lerPaginaDoLink();
    this.subvista = id;
    estado.subvista.conhecimento = id;
    if (typeof history !== 'undefined' && typeof location !== 'undefined' && estado.vista === 'conhecimento' && !estado.sessaoAberta) {
      const alvo = `/arquivos/${id}`;
      if (location.pathname !== alvo) history.replaceState(null, '', alvo);
    }
    for (const [k, bt] of this.abas) bt.setAttribute('aria-selected', k === id ? 'true' : 'false');
    this.carregar(id, false);
    this.render();
    if (id === 'wiki') this.abrirPaginaPendente();
  }

  async carregar(id, forcar = false) {
    if (!logado()) return;
    if (!forcar && (this.situacao[id] === 'ok' || this.situacao[id] === 'carregando')) return;
    const area = estado.areaAtiva;
    const ger = estado.geracaoArea;
    const sinal = sinalAreaAtual();
    // resposta de outra área, geração ou de um pedido mais antigo (pasta trocada no meio) não grava nada
    const grupo = id === 'wiki' ? 'wiki' : 'drive';
    const seq = ++this.seq[grupo];
    const valido = () => aindaValido(ger, area) && this.seq[grupo] === seq;
    this.situacao[id] = 'carregando';
    this.render();

    try {
      if (id === 'drive' || id === 'midia') {
        const { dados } = this.buscaDrive
          ? await pegar(`/api/orq/drive${qs({ pasta: this.pastaDrive, busca: this.buscaDrive })}`, sinal)
          : await api.orqDrive(this.pastaDrive, sinal);
        if (!valido()) return;
        this.driveDados = dados;
        this.driveItens = itensDoDrive(dados);
        this.situacao.drive = 'ok';
        this.situacao.midia = 'ok';
      } else if (id === 'wiki') {
        const qProj = this.projetoAtivo ? `?projeto=${encodeURIComponent(this.projetoAtivo)}` : '';
        const [{ dados: dp }, { dados: dg }, { dados: dr }] = await Promise.all([
          api.orqWikiProjetos(sinal),
          api.orqWikiPaginas(this.projetoAtivo, this.buscaWiki, sinal).catch(() => ({ dados: { paginas: [] } })),
          pegar(`/api/orq/wiki/revisoes${qProj}`, sinal).catch(() => ({ dados: { revisoes: [] } })),
        ]);
        if (!valido()) return;
        this.wikiProjetos = Array.isArray(dp.projetos) ? dp.projetos : Array.isArray(dp) ? dp : [];
        this.wikiPaginas = paginasDaWiki(dg);
        if (!this.wikiExtra.st_revisao) this.wikiExtra.revisoes = Array.isArray(dr.revisoes) ? dr.revisoes : [];
        this.situacao.wiki = 'ok';
      }
    } catch (e) {
      if (e && e.name === 'AbortError') return;
      if (!valido()) return;
      this.situacao[id] = ehIndisponivel(e) ? 'indisponivel' : 'erro';
    }
    this.render();
    if (id === 'wiki') this.abrirPaginaPendente();
  }

  renderDrive(apenasMidia) {
    if (this.situacao.drive === 'carregando') return esqueleto(2);
    if (this.situacao.drive === 'indisponivel') {
      return h('div.nota', 'Drive da empresa (/api/orq/drive) aguardando integração neste servidor.');
    }
    const itens = apenasMidia
      ? this.driveItens.filter((it) => !it.eh_pasta && EXT_MIDIA.test(txt(it.nome || it.caminho)))
      : this.driveItens;

    garantirCss('arquivos');
    if (apenasMidia) return N3.gradeMidia(this, this.driveItens);
    const partes = [];
    if (!apenasMidia) {
      const dd = this.driveDados || {};
      const nLix = Number(dd.lixeira) || 0;
      const busca = h('input.campo', { type: 'search', placeholder: 'Buscar em todo o Drive…', 'aria-label': 'Buscar no Drive', autocomplete: 'off', value: this.buscaDrive });
      busca.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') { e.preventDefault(); this.buscaDrive = busca.value.trim(); this.carregar('drive', true); }
      });
      partes.push(h('div.n3b-drive-cab',
        N3.migalhas(this.pastaDrive, (c) => this.abrirPasta(c)),
        N3.barraCota(dd.uso)));
      partes.push(h('div.n3b-barra',
        busca,
        this.pastaDrive ? botao('Subir um nível', { classe: 'pequeno fantasma', 'data-acao': 'drive-subir' }, () => this.abrirPasta(pastaMae(this.pastaDrive))) : null,
        N3.botaoEnviar(this),
        botao(nLix ? `Lixeira (${nLix})` : 'Lixeira', { classe: 'pequeno fantasma', icone: 'lixeira', 'data-acao': 'drive-lixeira' }, () => N3.abrirLixeira(this)),
      ));
      if (this.buscaDrive) partes.push(h('p.apoio', `Resultados de "${this.buscaDrive}" em todas as pastas. `, botao('Limpar busca', { classe: 'fantasma pequeno' }, () => { this.buscaDrive = ''; this.carregar('drive', true); })));
      // C-F6: `somente_leitura` na área ativa não cria pasta (o Drive é da empresa; o servidor decide de novo).
      if (podeEscrever()) {
        const inpPasta = h('input.campo', { type: 'text', placeholder: 'Nova pasta no Drive…', 'aria-label': 'Nome da nova pasta', autocomplete: 'off', maxlength: '120' });
        const btNova = botao('Criar pasta', { classe: 'pequeno', tipo: 'submit' });
        const form = h('form.comp-linha', { 'aria-label': 'Criar pasta no Drive' }, inpPasta, btNova);
        form.addEventListener('submit', async (e) => {
          e.preventDefault();
          const nome = inpPasta.value.trim().replace(/^\/+|\/+$/g, '');
          if (!nome) return;
          const area = estado.areaAtiva;
          const ger = estado.geracaoArea;
          btNova.disabled = true;
          try {
            // M-4: o backend lê `{ caminho }` (CorpoDrivePasta); caminho relativo à raiz do Drive.
            const caminho = this.pastaDrive ? `${this.pastaDrive}/${nome}` : nome;
            await api.orqDrivePasta({ caminho });
            if (!aindaValido(ger, area)) return;
            inpPasta.value = '';
            avisar('Pasta criada no Drive.');
            await this.carregar('drive', true);
          } catch (err) {
            if (aindaValido(ger, area)) avisar(mensagemAmigavel(err), true);
          } finally {
            btNova.disabled = false;
          }
        });
        partes.push(form);
      }
    }

    if (!itens.length) {
      partes.push(estadoVazio(
        apenasMidia ? 'midia-vazio' : 'drive-vazio',
        apenasMidia ? 'Nenhuma mídia encontrada' : 'Pasta vazia no Drive',
        apenasMidia ? 'Imagens, PDFs, áudios e vídeos versionados no Drive aparecem aqui.' : 'Arquivos salvos pelo time ou agentes no Drive aparecem aqui com histórico de versões.',
      ));
    } else if (!apenasMidia) {
      partes.push(N3.tabelaDrive(this, itens));
    } else {
      partes.push(h('div.lista', ...itens.map((it) => {
        const ehPasta = it.eh_pasta === true;
        const quando = tempoRelativo(horaIso(it.atualizado_em));
        return h('article.cartao.orq-card', { 'data-drive-item': ehPasta ? 'pasta' : 'arquivo' },
          h('div.orq-card-cab',
            ehPasta
              ? botao(txt(it.nome || it.caminho), { classe: 'fantasma pequeno', icone: 'pasta', 'data-acao': 'drive-entrar', 'data-caminho': txt(it.caminho || it.nome) }, () => {
                this.abrirPasta(txt(it.caminho || it.nome));
              })
              : h('strong', textoSeguro(it.nome || it.caminho)),
            !ehPasta && it.versao ? h('span.selo', `v${txt(it.versao)}`) : null,
          ),
          h('div.orq-card-meta',
            ehPasta && Number.isFinite(Number(it.itens)) ? h('span.num', `${Number(it.itens)} ${Number(it.itens) === 1 ? 'item' : 'itens'}`) : null,
            !ehPasta && Number.isFinite(Number(it.tamanho)) ? h('span.num', bytes(Number(it.tamanho))) : null,
            quando ? h('span', quando) : null,
          ),
        );
      })));
    }
    return h('div.lista', ...partes);
  }

  /** Entra numa pasta do Drive (ou volta) e recarrega a lista dela. */
  abrirPasta(caminho) {
    this.pastaDrive = String(caminho || '').replace(/^\/+|\/+$/g, '');
    this.buscaDrive = '';
    this.carregar('drive', true);
  }

  renderWiki() {
    if (this.situacao.wiki === 'carregando') return esqueleto(2);
    if (this.situacao.wiki === 'indisponivel') {
      return h('div.nota', 'Base de conhecimento (/api/orq/wiki/*) aguardando integração neste servidor.');
    }
    const campo = h('input.campo.wiki-busca', {
      type: 'search',
      value: this.buscaWiki,
      placeholder: 'Buscar páginas da Wiki…',
      'aria-label': 'Buscar páginas da Wiki',
      autocomplete: 'off',
    });
    const bt = botao('Buscar', { classe: 'pequeno' }, () => {
      this.buscaWiki = campo.value.trim();
      this.carregar('wiki', true);
    });
    campo.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        this.buscaWiki = campo.value.trim();
        this.carregar('wiki', true);
      }
    });

    garantirCss('arquivos');
    const ex = this.wikiExtra;
    const cont = { paginas: this.wikiPaginas.length, grafo: ex.grafo ? (ex.grafo.nos || []).length : null, revisao: ex.revisoes ? ex.revisoes.length : null, fontes: ex.fontes ? ex.fontes.length : null, rotinas: ex.rotinas ? ex.rotinas.filter((it) => N3.ehIdeiaDeWiki(it)).length : null };
    const nav = segmentado('Partes da Wiki', N3.PARTES_WIKI.map(([id, rot]) => [id, rot, cont[id]]), this.wikiParte, (p) => { this.wikiParte = p; this.carregarWikiParte(p); this.render(); });
    if (this.wikiParte !== 'paginas') {
      const st = ex[`st_${this.wikiParte}`];
      let corpo;
      if (!st || st === 'carregando') { this.carregarWikiParte(this.wikiParte); corpo = esqueleto(2); } else if (st === 'erro') corpo = h('div.nota', 'Não deu pra carregar esta parte da Wiki.');
      else if (this.wikiParte === 'grafo') corpo = N3.grafoSvg(this, ex.grafo || {});
      else if (this.wikiParte === 'revisao') corpo = N3.renderRevisao(this, ex.revisoes || [], ex.checagem || {});
      else if (this.wikiParte === 'rotinas') corpo = N3.renderRotinasWiki(this, ex.rotinas || []);
      else corpo = N3.renderFontes(this, ex.fontes || []);
      return h('div.lista', nav, corpo);
    }
    const selTipo = seletor(N3.TIPOS_WIKI, this.wikiTipo, { 'aria-label': 'Categoria' });
    selTipo.addEventListener('change', () => { this.wikiTipo = selTipo.value; this.render(); });
    const partes = [nav, h('div.comp-linha.n3b-barra', campo, bt, selTipo, podeEscrever() ? botao('Nova página', { classe: 'primario pequeno', icone: 'novo' }, () => N3.editarPagina(this)) : null)];
    if (this.wikiProjetos.length) {
      partes.push(h('div.acoes',
        this.wikiProjetos.map((p) => {
          const slug = txt(p.slug || p.id || p.nome);
          return botao(txt(p.nome || slug), {
            classe: this.projetoAtivo === slug ? 'primario pequeno' : 'pequeno',
          }, () => {
            this.projetoAtivo = this.projetoAtivo === slug ? '' : slug;
            this.carregar('wiki', true);
          });
        }),
      ));
    }
    if (!this.wikiPaginas.length) {
      partes.push(estadoVazio('wiki-vazio', this.buscaWiki ? 'Nada encontrado na Wiki' : 'Nenhuma página encontrada', this.buscaWiki ? 'Nenhuma página combina com a busca.' : 'Páginas consolidadas da Base de Conhecimento aparecem aqui.'));
    } else {
      if (!this.buscaWiki && !this.wikiTipo) {
        const feed = N3.feedMemoria(this, this.wikiPaginas, this.wikiExtra.revisoes || []);
        if (feed) partes.push(feed);
      }
      const vis = this.wikiTipo ? this.wikiPaginas.filter((pg) => txt(pg.tipo) === this.wikiTipo) : this.wikiPaginas;
      partes.push(h('div.lista', { 'data-wiki-resultados': this.buscaWiki ? 'busca' : 'lista' }, ...vis.map((pg) => N3.cartaoPagina(this, pg))));
    }
    return h('div.lista', ...partes);
  }

  /** Grafo, Revisão (propostas + checagem) e Fontes da Wiki (/api/orq/wiki/*). */
  async carregarWikiParte(parte, forcar = false) {
    const ex = this.wikiExtra;
    if (parte === 'paginas' || (!forcar && ex[`st_${parte}`])) return;
    ex[`st_${parte}`] = 'carregando';
    const area = estado.areaAtiva;
    const ger = estado.geracaoArea;
    const p = this.projetoAtivo ? { projeto: this.projetoAtivo } : {};
    try {
      if (parte === 'grafo') ex.grafo = ((await pegar(`/api/orq/wiki/grafo${qs(p)}`)).dados || {}).grafo || {};
      else if (parte === 'revisao') {
        const [r, c] = await Promise.all([pegar(`/api/orq/wiki/revisoes${qs(p)}`), pegar(`/api/orq/wiki/checagem${qs(p)}`).catch(() => ({ dados: {} }))]);
        ex.revisoes = (r.dados || {}).revisoes || [];
        ex.checagem = (c.dados || {}).checagem || {};
      } else if (parte === 'rotinas') {
        const qId = qs({ esfera: 'empresa', tipo: 'rotina', limite: 200, area: area || undefined });
        const r = await pegar(`/api/v1/ideias${qId}`);
        ex.rotinas = (r.dados && Array.isArray(r.dados.itens)) ? r.dados.itens : [];
      } else ex.fontes = ((await pegar(`/api/orq/wiki/fontes${qs(p)}`)).dados || {}).fontes || [];
      if (!aindaValido(ger, area)) return;
      ex[`st_${parte}`] = 'ok';
    } catch (e) {
      if (!aindaValido(ger, area)) return;
      ex[`st_${parte}`] = 'erro';
    }
    if (this.subvista === 'wiki') this.render();
  }

  render() {
    if (!this.situacao[this.subvista]) {
      this.carregar(this.subvista, false);
      return;
    }
    if (this.subvista === 'drive') limpar(this.corpo, this.renderDrive(false));
    else if (this.subvista === 'midia') limpar(this.corpo, this.renderDrive(true));
    else limpar(this.corpo, this.renderWiki());
  }
}
