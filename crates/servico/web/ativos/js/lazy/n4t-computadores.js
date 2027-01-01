// Sub-vista Conexões › Computadores (lazy):
// - PCs Desktop pareados (GET /api/orq/desktop/aba, com fallback para campos de ResumoDesktop)
// - Prazo do acesso de cada PC + Reconectar quando vence (POST /api/orq/desktop/nos/{id}/reconectar)
// - Tarefas recentes do Desktop + cancelar (POST /api/orq/desktop/tarefas/{id}/cancelar)
// - Guia objetivo de conexão do PC Desktop + bloco dedicado da extensão do Chrome
//   (GET /api/v1/conexoes/navegadores/extensao/pacote.zip, POST .../pareamentos e atalho para Navegadores).
// Invariantes: zero bytes na Faixa 1, só createElement/textContent (C-8/PS-C4), zero style inline.

import { h, botao, limpar } from '../dom.js';
import { cabecalhosAuth } from '../api.js';
import { avisar } from '../dialogos.js';
import { txt } from '../util.js';
import {
  carregarCssN4, seguro, quando, num, lista, obj, enc, ler, mudar, textoErro, vazioN4,
  Recurso, tabela, dialogoForm, confirmarDestrutivo, copiarTexto, cabSecao, resumoTopo, seloEstado,
} from './n4t-comum.js';

/** Mesma janela de `ONLINE_JANELA_MS` em `crates/nucleo-redesenho/src/desktop.rs`. */
export const ONLINE_JANELA_MS = 45_000;
/** O PC tenta de novo a cada 5 s: depois de Reconectar, relê a tela quando ele já deve ter voltado. */
export const RELER_APOS_RECONECTAR_MS = 8_000;
const BASE_EXTENSAO = '/api/v1/conexoes/navegadores/extensao';
const ESTADOS_CANCELAVEIS = new Set(['pendente', 'rodando']);

let cssCarregado = false;
export function garantirCssComputadores() {
  if (cssCarregado || typeof document === 'undefined' || !document.head) return;
  cssCarregado = true;
  if (document.getElementById('css-lazy-n4t-computadores')) return;
  if (!/^(?:https?|tauri|app|corppane|capacitor):/.test(import.meta.url)) return;
  const link = document.createElement('link');
  link.id = 'css-lazy-n4t-computadores';
  link.rel = 'stylesheet';
  link.href = new URL('../../css/lazy/n4t-computadores.css', import.meta.url).href;
  document.head.append(link);
}

/** Faz parse seguro de `NoDesktop.capacidades` (JSON string ou objeto). */
export function lerCapacidades(raw) {
  if (!raw) return {};
  if (typeof raw === 'object' && !Array.isArray(raw)) return raw;
  if (typeof raw !== 'string' || !raw.trim()) return {};
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

/** Calcula se o nó está online com a mesma regra de `NoDesktop::online_em`. */
export function noEstaOnline(no, agoraMs) {
  if (!no || no.estado === 'revogado') return false;
  const visto = Number(no.ultimo_visto_em);
  if (!Number.isFinite(visto) || visto <= 0) return false;
  const ref = Number.isFinite(Number(agoraMs)) ? Number(agoraMs) : Date.now();
  return Math.max(0, ref - visto) <= ONLINE_JANELA_MS;
}

/** Prazo do acesso (ms) e se já venceu, como `NoDesktop::motivo_fora_em`; `null` = sem prazo. */
export function acessoDoNo(no, agoraMs) {
  const prazo = Number(no && no.acesso_expira_em);
  if (!Number.isFinite(prazo) || prazo <= 0) return null;
  const ref = Number.isFinite(Number(agoraMs)) ? Number(agoraMs) : Date.now();
  return { prazo, vencido: no.estado !== 'revogado' && prazo <= ref };
}

function seloNoDesktop(no, agoraMs) {
  const est = txt(no && no.estado);
  if (est === 'revogado') {
    return h('span.selo.erro', { 'data-estado-no': 'revogado' }, 'revogado');
  }
  if (noEstaOnline(no, agoraMs)) {
    const rot = est === 'pausado' ? 'online · pausado' : 'online';
    return h('span.selo.ok', { 'data-estado-no': 'ativo' }, rot);
  }
  if (acessoDoNo(no, agoraMs)?.vencido) {
    return h('span.selo.erro', { 'data-estado-no': 'acesso-vencido' }, 'acesso venceu');
  }
  return h('span.selo', { 'data-estado-no': 'desconectado' }, 'desconectado');
}

function formatarSo(no) {
  const so = txt(no && no.so);
  const arq = txt(no && no.arquitetura);
  if (so && arq) return `${so} (${arq})`;
  return so || arq || '—';
}

function formatarRam(caps) {
  const tot = Number(caps.ramTotalMb);
  const livre = Number(caps.ramLivreMb);
  if (!Number.isFinite(tot) || tot <= 0) return '';
  const totGb = (tot / 1024).toFixed(1).replace('.', ',');
  if (Number.isFinite(livre) && livre >= 0) {
    const livreGb = (livre / 1024).toFixed(1).replace('.', ',');
    return `${livreGb} GB livres / ${totGb} GB`;
  }
  return `${totGb} GB`;
}

function formatarHardware(caps) {
  const partes = [];
  if (Number.isFinite(Number(caps.cpusLogicos)) && Number(caps.cpusLogicos) > 0) {
    const uso = Number.isFinite(Number(caps.cpuUsoPct))
      ? ` (${Math.round(Number(caps.cpuUsoPct))}% uso)`
      : '';
    partes.push(`${num(caps.cpusLogicos)} vCPUs${uso}`);
  }
  const ram = formatarRam(caps);
  if (ram) partes.push(`RAM ${ram}`);
  if (Number.isFinite(Number(caps.discoLivreGb)) && Number(caps.discoLivreGb) >= 0) {
    partes.push(`${Number(caps.discoLivreGb).toFixed(1).replace('.', ',')} GB livres em disco`);
  }
  return partes.length ? partes.join(' · ') : '—';
}

function formatarRecursos(caps) {
  const itens = [];
  if (caps.docker === true) {
    const c = Number(caps.dockerContainers);
    itens.push(Number.isFinite(c) ? `Docker (${num(c)} contêineres)` : 'Docker ativo');
  }
  if (caps.chrome === true) {
    const abas = Number(caps.chromeAbas);
    itens.push(Number.isFinite(abas) ? `Chrome (${num(abas)} abas)` : 'Chrome ativo');
  }
  if (caps.ponte && typeof caps.ponte === 'object') {
    const p = caps.ponte;
    const estadoPonte = p.ativa === false ? 'pausada' : 'ativa';
    itens.push(`Ponte ${estadoPonte} (${num(p.rodandoPesadas || 0)}/${num(p.maxPesadas || 1)} pesadas, ${num(p.rodandoLeves || 0)}/${num(p.maxLeves || 4)} leves)`);
  }
  return itens.length ? itens.join(' · ') : '—';
}

export function lerProcessadorIa(caps) {
  const p = caps && (caps.processador_ia || caps.processadorIa);
  if (!p || typeof p !== 'object' || Array.isArray(p)) return null;
  return {
    ativo: p.ativo === true,
    containerNome: txt(p.container_nome || p.containerNome, 'corppane-no-pc'),
    clis: lista(p.clis_disponiveis || p.clisDisponiveis),
    cpus: Number(p.cpus_logicos ?? p.cpusLogicos),
    ramLivreMb: Number(p.ram_livre_mb ?? p.ramLivreMb),
    distribuicaoPronta: p.distribuicao_pronta !== false && p.distribuicaoPronta !== false,
  };
}

function formatarProcessadorIa(procIa) {
  if (!procIa) return '';
  const partes = [procIa.ativo ? `Ativo (${procIa.containerNome})` : `Parado (${procIa.containerNome})`];
  if (Number.isFinite(procIa.cpus) && procIa.cpus > 0) {
    partes.push(`${num(procIa.cpus)} vCPUs`);
  }
  if (Number.isFinite(procIa.ramLivreMb) && procIa.ramLivreMb >= 0) {
    partes.push(`${(procIa.ramLivreMb / 1024).toFixed(1).replace('.', ',')} GB livres`);
  }
  return partes.join(' · ');
}

function seloProcessadorIa(procIa, caps) {
  if (procIa) {
    if (procIa.ativo) {
      const rotulo = procIa.distribuicaoPronta ? 'Nó IA ativo · divide VPS' : 'Nó IA ativo';
      return h('span.selo.ok', { 'data-processador-ia': 'ativo' }, rotulo);
    }
    return h('span.selo', { 'data-processador-ia': 'parado' }, 'Nó IA parado');
  }
  if (caps.docker === true) {
    return h('span.selo', { 'data-processador-ia': 'docker' }, 'Docker pronto');
  }
  return null;
}

function linhaMeta(rotulo, valor) {
  return h('div', h('dt', rotulo), h('dd', valor));
}

export async function baixarPacoteExtensao({ signal, estaVivo = () => true } = {}) {
  try {
    const r = await fetch(`${BASE_EXTENSAO}/pacote.zip`, {
      headers: cabecalhosAuth({}),
      credentials: 'same-origin',
      cache: 'no-store',
      ...(signal ? { signal } : {}),
    });
    if (!estaVivo()) return;
    if (r.status === 404) {
      avisar('Este servidor ainda não tem a pasta da extensão configurada.', true);
      return;
    }
    if (!r.ok) {
      avisar(`Não deu para baixar a extensão (HTTP ${r.status}).`, true);
      return;
    }
    const disp = r.headers.get('content-disposition') || '';
    const nome = /filename="?([^";]+)"?/.exec(disp)?.[1] || 'corppane-chrome.zip';
    const blob = await r.blob();
    if (!estaVivo()) return;
    const url = URL.createObjectURL(blob);
    const a = h('a', { href: url, download: nome, hidden: true });
    document.body.append(a);
    a.click();
    a.remove();
    const t = setTimeout(() => URL.revokeObjectURL(url), 30000);
    if (t && typeof t.unref === 'function') t.unref();
  } catch (e) {
    if (!estaVivo() || (e && e.name === 'AbortError')) return;
    avisar(textoErro(e), true);
  }
}

export async function abrirPareamentoExtensao({ estaVivo = () => true, aoConcluir } = {}) {
  let dados;
  try {
    ({ dados } = await mudar('POST', `${BASE_EXTENSAO}/pareamentos`, {}));
  } catch (e) {
    if (estaVivo()) avisar(textoErro(e), true);
    return;
  }
  if (!estaVivo()) return;
  const d = obj(dados);
  const codigo = txt(d.codigo);
  const convite = txt(d.convite);
  const link = txt(d.link_conexao);
  const principal = link || convite || codigo;
  const chaveSrv = txt(d.chave_servidor);
  if (!principal) {
    avisar('O servidor não devolveu o código de pareamento.', true);
    return;
  }
  const ehCripto = Boolean(link || convite);
  const statusCopia = h('p.apoio', { role: 'status', 'aria-live': 'polite', 'data-copia-feedback': '', hidden: true });
  const informarCopia = (msg, err) => {
    statusCopia.hidden = false;
    statusCopia.textContent = msg;
    avisar(msg, err);
  };
  const conectarUmClique = async () => {
    if (!convite || typeof window === 'undefined') return;
    const hashAntigo = window.location.hash;
    const hashConvite = `#${convite}`;
    informarCopia('Conectando à extensão CorpPane Chrome…', false);
    let resolvido = false;
    const concluir = (msg, err) => {
      if (resolvido) return;
      resolvido = true;
      window.removeEventListener('corppane-extensao-conectada', aoEvento);
      informarCopia(msg, err);
      if (!err && typeof aoConcluir === 'function') aoConcluir();
    };
    const aoEvento = (ev) => {
      const det = obj(ev?.detail);
      if (det.ok) concluir('Chrome conectado com sucesso!', false);
      else concluir(txt(det.erro, 'Não foi possível conectar pela extensão.'), true);
    };
    window.addEventListener('corppane-extensao-conectada', aoEvento);
    window.location.hash = hashConvite;
    const t = setTimeout(() => {
      if (resolvido) return;
      if (window.location.hash === hashConvite && typeof history !== 'undefined' && typeof history.replaceState === 'function') {
        history.replaceState(null, '', window.location.pathname + window.location.search + hashAntigo);
      }
      concluir('Extensão não detectada neste Chrome. Recarregue a extensão ou copie o link abaixo.', true);
    }, 6000);
    if (t && typeof t.unref === 'function') t.unref();
  };
  dialogoForm({
    titulo: 'Parear a extensão do Chrome',
    rotuloOk: 'Pronto',
    corpo: [
      h('p', ehCripto
        ? 'Clique em "Conectar este Chrome" para parear em 1 clique — ou copie o link abaixo para conectar outro Chrome. Já inclui servidor, segredo de 256 bits e assinatura Ed25519 (uso único).'
        : 'Na extensão do Chrome, abra Parear e digite este código. Ele vale para um único pareamento.'),
      h('p.apoio', 'Ainda sem a extensão? Baixe o .zip, descompacte e carregue em chrome://extensions com o Modo do desenvolvedor ligado.'),
      h('p.n4t-codigo.mono', { 'data-codigo-pareamento': '', 'data-convite-pareamento': ehCripto ? '1' : '' }, principal),
      chaveSrv ? h('p.apoio.mono', `Chave Ed25519 do servidor: ${chaveSrv.slice(0, 12)}…`) : null,
      h('p.apoio', 'Vale até ', quando(d.expira_em), '.'),
      h('div.acoes',
        ehCripto && convite ? botao('Conectar este Chrome (1 clique)', { classe: 'primario pequeno', 'data-acao': 'conectar-extensao-1clique' }, conectarUmClique) : null,
        botao(ehCripto ? 'Copiar link de conexão' : 'Copiar código', { classe: ehCripto && convite ? 'pequeno fantasma' : 'pequeno', 'data-acao': 'copiar-codigo' }, () => copiarTexto(principal, informarCopia)),
        convite && link ? botao('Copiar só a chave', { classe: 'pequeno fantasma', 'data-acao': 'copiar-chave-convite' }, () => copiarTexto(convite, informarCopia)) : null,
      ),
      statusCopia,
    ],
    enviar: async () => { if (typeof aoConcluir === 'function') aoConcluir(); return true; },
  });
}

export class PainelComputadores {
  constructor({ aoMudar, aoIrNavegadores } = {}) {
    carregarCssN4();
    garantirCssComputadores();
    this.aoMudar = aoMudar || (() => {});
    this.aoIrNavegadores = aoIrNavegadores || (() => {});
    this.ativo = true;
    this.geracao = 0;
    this.ctrlAcoes = new AbortController();
    this.cancelando = new Set();
    this.reconectando = new Set();
    this.releitura = null;
    this.rec = new Recurso(async (s) => {
      const r = await ler('/api/orq/desktop/aba', s);
      return obj(r && r.dados);
    }, { aoMudar: () => this.aoMudar() });
  }

  estaVivo(ger) {
    return this.ativo && this.geracao === ger;
  }

  zerar() {
    this.ativo = false;
    this.geracao += 1;
    if (this.ctrlAcoes) {
      this.ctrlAcoes.abort();
      this.ctrlAcoes = null;
    }
    this.cancelando.clear();
    this.reconectando.clear();
    clearTimeout(this.releitura);
    this.releitura = null;
    this.rec.zerar();
  }

  async baixarExtensao() {
    if (!this.ativo) return;
    const ger = this.geracao;
    return baixarPacoteExtensao({
      signal: this.ctrlAcoes?.signal,
      estaVivo: () => this.estaVivo(ger),
    });
  }

  async parearExtensao() {
    if (!this.ativo) return;
    const ger = this.geracao;
    return abrirPareamentoExtensao({
      estaVivo: () => this.estaVivo(ger),
      aoConcluir: () => { if (this.estaVivo(ger)) this.rec.carregar(true); },
    });
  }

  async cancelarTarefa(tarefa) {
    const id = Number(tarefa && tarefa.id);
    if (!this.ativo || !Number.isFinite(id) || id <= 0 || this.cancelando.has(id)) return false;
    const ger = this.geracao;
    const rotulo = txt(tarefa && (tarefa.titulo || tarefa.pedido)) || `Tarefa #${id}`;
    const confirmado = await confirmarDestrutivo({
      titulo: 'Cancelar tarefa do Desktop?',
      texto: `A tarefa #${id} ("${rotulo}") será interrompida no computador.`,
      rotuloOk: 'Cancelar tarefa',
    });
    if (!confirmado || !this.estaVivo(ger) || this.cancelando.has(id)) return false;
    this.cancelando.add(id);
    this.aoMudar();
    try {
      await mudar('POST', `/api/orq/desktop/tarefas/${enc(id)}/cancelar`, {});
      if (!this.estaVivo(ger)) return false;
      avisar(`Tarefa #${id} cancelada.`);
      await this.rec.carregar(true);
      return true;
    } catch (e) {
      if (this.estaVivo(ger)) avisar(textoErro(e), true);
      return false;
    } finally {
      this.cancelando.delete(id);
      if (this.estaVivo(ger)) this.aoMudar();
    }
  }

  async reconectar(no) {
    const id = Number(no && no.id);
    if (!this.ativo || !Number.isFinite(id) || id <= 0 || this.reconectando.has(id)) return false;
    const ger = this.geracao;
    const nome = txt(no.nome) || txt(no.slug) || `Computador #${id}`;
    this.reconectando.add(id);
    this.aoMudar();
    try {
      await mudar('POST', `/api/orq/desktop/nos/${enc(id)}/reconectar`, {});
      if (!this.estaVivo(ger)) return false;
      avisar(`${nome} tem acesso de novo. Se estiver ligado, volta em segundos.`);
      await this.rec.carregar(true);
      if (!this.estaVivo(ger)) return true;
      clearTimeout(this.releitura);
      this.releitura = setTimeout(() => {
        if (this.estaVivo(ger)) this.rec.carregar(true);
      }, RELER_APOS_RECONECTAR_MS);
      return true;
    } catch (e) {
      if (this.estaVivo(ger)) avisar(textoErro(e), true);
      return false;
    } finally {
      this.reconectando.delete(id);
      if (this.estaVivo(ger)) this.aoMudar();
    }
  }

  blocoReconectar(no) {
    const emCurso = this.reconectando.has(Number(no.id));
    return [
      h('p.n4t-comp-nota',
        'O acesso deste computador venceu e ele parou de receber trabalho. Reconecte aqui: se estiver ligado, volta em segundos, sem mexer nele.'),
      h('div.acoes',
        botao(emCurso ? 'Reconectando…' : 'Reconectar', {
          classe: 'primario pequeno',
          icone: 'recarregar',
          disabled: emCurso ? true : undefined,
          'data-acao': 'comp-reconectar',
          'data-computador-id': txt(no.id),
        }, () => this.reconectar(no))),
    ];
  }

  cartaoNo(no, agoraMs) {
    const caps = lerCapacidades(no.capacidades);
    const procIa = lerProcessadorIa(caps);
    const nome = txt(no.nome) || txt(no.slug) || `Computador #${txt(no.id)}`;
    const slug = txt(no.slug);
    const modelos = lista(caps.modelos);
    const clis = lista(caps.clis);
    const ferramentas = lista(caps.ferramentas);
    const acesso = acessoDoNo(no, agoraMs);

    const metas = [
      linhaMeta('Último visto', no.ultimo_visto_em ? quando(no.ultimo_visto_em) : 'Nunca conectou'),
      linhaMeta('Sistema', formatarSo(no)),
      linhaMeta('Versão Desktop', txt(no.versao) || '—'),
      linhaMeta('Hardware', formatarHardware(caps)),
      linhaMeta('Recursos', formatarRecursos(caps)),
      linhaMeta('Execuções', `${num(no.total_execucoes || 0)} (${num(no.total_erros || 0)} erros)`),
    ];
    if (acesso) {
      metas.splice(1, 0, linhaMeta('Acesso', acesso.vencido
        ? `Venceu em ${quando(acesso.prazo)}`
        : `Vale até ${quando(acesso.prazo)}; renova sozinho com o uso`));
    }

    if (procIa) {
      metas.push(linhaMeta('Processador IA', seguro(formatarProcessadorIa(procIa))));
      if (procIa.clis.length) {
        metas.push(linhaMeta('CLIs de IA no PC', seguro(procIa.clis.join(', '))));
      }
    }
    if (modelos.length) metas.push(linhaMeta('Modelos locais', seguro(modelos.join(', '))));
    if (clis.length) metas.push(linhaMeta('CLIs', seguro(clis.join(', '))));
    if (ferramentas.length) metas.push(linhaMeta('Ferramentas', seguro(ferramentas.join(', '))));

    const seloProc = seloProcessadorIa(procIa, caps);

    const resumoBits = [
      formatarSo(no),
      Number.isFinite(Number(caps.cpusLogicos)) && Number(caps.cpusLogicos) > 0 ? `${num(caps.cpusLogicos)} vCPUs` : '',
      `${num(no.total_execucoes || 0)} exec.`,
    ].filter((x) => x && x !== '—');

    return h('article.cartao.orq-card.n4t-comp-card', {
      'data-computador': txt(no.id),
      'data-slug': slug,
    },
    h('div.n4t-comp-cab-card',
      h('div.n4t-comp-nome',
        h('h3', seguro(nome)),
        slug ? h('span.n4t-comp-slug', seguro(`@${slug}`)) : null,
        resumoBits.length ? h('span.n4t-comp-resumo', resumoBits.join(' · ')) : null,
      ),
      h('div.acoes', seloProc, seloNoDesktop(no, agoraMs)),
    ),
    acesso?.vencido ? this.blocoReconectar(no) : null,
    h('details.n4t-comp-detalhes',
      h('summary', 'Detalhes'),
      h('dl.n4t-meta', ...metas)));
  }

  secaoComputadores(resumo, agoraMs) {
    const nos = lista(resumo.nos);
    const corpo = nos.length
      ? h('div.n4t-grade', { 'data-lista-computadores': '' }, nos.map((n) => this.cartaoNo(n, agoraMs)))
      : vazioN4(
        'Nenhum computador conectado ainda',
        'Abra o aplicativo CorpPane Desktop no seu PC Windows ou Linux com esta mesma conta para ele aparecer aqui com status online e recursos.',
      );
    return h('section.n4t-comp-secao', { 'aria-label': 'Computadores pareados', 'data-secao': 'computadores-nos' },
      h('h3.n4t-sub', 'Computadores pareados'),
      corpo);
  }

  secaoTarefas(resumo) {
    const tarefas = lista(resumo.tarefas_recentes);
    const corpo = tarefas.length
      ? tabela('Tarefas recentes do Desktop', ['Tarefa', 'Estado', 'Criada', 'Concluída', 'Ações'],
        tarefas.map((t) => {
          const id = Number(t.id);
          const estadoTar = txt(t.estado, 'pendente');
          const podeCancelar = ESTADOS_CANCELAVEIS.has(estadoTar);
          const emCurso = this.cancelando.has(id);
          const titulo = txt(t.titulo) || txt(t.pedido) || `Tarefa #${id}`;
          const detalhe = txt(t.erro) || txt(t.progresso) || txt(t.cwd);
          return h('tr', { 'data-tarefa-desktop': String(id) },
            h('td',
              h('div.n4t-comp-tarefa-tit',
                h('strong', seguro(titulo)),
                t.funcionario_slug ? h('span.n4t-comp-tarefa-sub', seguro(`@${t.funcionario_slug}`)) : null,
                detalhe ? h('span.n4t-comp-tarefa-sub', seguro(detalhe)) : null,
              )),
            h('td', seloEstado(estadoTar)),
            h('td', quando(t.criado_em)),
            h('td', t.fim_em ? quando(t.fim_em) : '—'),
            h('td',
              podeCancelar
                ? botao(emCurso ? 'Cancelando…' : 'Cancelar', {
                  classe: 'perigo pequeno',
                  disabled: emCurso ? true : undefined,
                  'data-acao': 'cancelar-tarefa-desktop',
                  'data-tarefa-id': String(id),
                }, () => this.cancelarTarefa(t))
                : h('span.apoio', '—')),
          );
        }))
      : h('p.apoio', { 'data-estado': 'vazio-tarefas' }, 'Nenhuma tarefa recente enviada ao Desktop.');

    return h('section.n4t-comp-secao', { 'aria-label': 'Tarefas recentes do Desktop', 'data-secao': 'computadores-tarefas' },
      h('h3.n4t-sub', 'Tarefas recentes do Desktop'),
      corpo);
  }

  secaoGuia(recolher = false) {
    const cardDesktop = h('article.cartao.orq-card.n4t-comp-card', { 'data-guia': 'pc-desktop' },
      h('h3', 'Conectar PC Windows ou Linux'),
      h('p.apoio', 'O vínculo de computador funciona pelo aplicativo CorpPane Desktop instalado na sua máquina.'),
      h('ol.n4t-comp-passos',
        h('li', 'Instale e abra o aplicativo ', h('strong', 'CorpPane Desktop'), ' no seu Windows ou Linux.'),
        h('li', 'Entre com a mesma conta deste portal e ative a conexão na aba ', h('strong', 'Meu PC'), ' do aplicativo.'),
        h('li', 'O aplicativo envia o heartbeat automático para o servidor e passa a aparecer acima em segundos.'),
      ),
      h('p.n4t-comp-nota',
        'Não há comando de CLI avulso para parear o PC pelo navegador. Para rodar tarefas pesadas do portal no seu computador, use o CorpPane Desktop v0.3.41+ com a ponte ativada em Meu PC.'),
      h('details.n4t-comp-nota', { 'data-ajuda-no-processador': '' },
        h('summary', 'Dividir sessões de IA com a VPS (nó processador Docker no PC)'),
        h('p.apoio', 'Para rodar sessões completas do motor no Windows (WSL2 + Docker Desktop), execute no PowerShell da raiz do repositório:'),
        h('p.n4t-codigo.mono', '.\\deploy\\no-windows\\iniciar-no-processador.ps1 -UrlServidor "wss://servidor.exemplo:8443" -CodigoPareamento "<codigo>"'),
        h('p.apoio', 'Depois ligue o nó à área desejada e ative [distribuicao] ligada = true no servidor.'),
      ),
    );

    const cardExtensao = h('article.cartao.orq-card.n4t-comp-card', { 'data-guia': 'extensao-chrome' },
      h('h3', 'Extensão do Chrome (fonte única em Navegadores)'),
      h('p.apoio', 'Usa o mesmo fluxo de pareamento em 1 clique da aba Navegadores para operar com suas sessões abertas.'),
      h('div.acoes',
        botao('Baixar extensão (.zip)', {
          classe: 'pequeno',
          icone: 'baixar',
          'data-acao': 'comp-baixar-extensao',
        }, () => this.baixarExtensao()),
        botao('Gerar link de conexão', {
          classe: 'primario pequeno',
          icone: 'chave',
          'data-acao': 'comp-parear-extensao',
        }, () => this.parearExtensao()),
        botao('Abrir Navegadores', {
          classe: 'pequeno fantasma',
          'data-acao': 'comp-ir-navegadores',
        }, () => this.aoIrNavegadores()),
      ),
    );

    const grade = h('div.n4t-grade', cardDesktop, cardExtensao);
    return h('section.n4t-comp-secao', { 'aria-label': 'Como conectar seu PC e a extensão do Chrome', 'data-secao': 'computadores-guia' },
      recolher
        ? h('details.n4t-comp-guia-det', { 'data-guia-recolhido': '1' },
          h('summary.n4t-comp-guia-sum', 'Como conectar seu PC e a extensão do Chrome'),
          grade)
        : [h('h3.n4t-sub', 'Como conectar seu PC e a extensão do Chrome'), grade]);
  }

  render() {
    this.rec.carregar();
    return this.rec.render((dados) => {
      const d = obj(dados);
      const resumo = obj(d.resumo_desktop && typeof d.resumo_desktop === 'object' ? d.resumo_desktop : d);
      const agoraMs = Number.isFinite(Number(d.agora)) ? Number(d.agora) : Date.now();
      const nos = lista(resumo.nos);
      const online = Number.isFinite(Number(resumo.online))
        ? Number(resumo.online)
        : nos.filter((n) => noEstaOnline(n, agoraMs)).length;
      const total = Number.isFinite(Number(resumo.total)) ? Number(resumo.total) : nos.length;
      const pausados = Number.isFinite(Number(resumo.pausados))
        ? Number(resumo.pausados)
        : nos.filter((n) => n.estado === 'pausado').length;
      const emFila = Number.isFinite(Number(resumo.em_fila)) ? Number(resumo.em_fila) : 0;

      return [
        cabSecao(
          'Computadores',
          'PCs Windows e Linux conectados pelo aplicativo Desktop, tarefas em fila e pareamento da extensão do Chrome.',
          botao('Atualizar', {
            classe: 'pequeno',
            icone: 'recarregar',
            'data-acao': 'comp-atualizar',
          }, () => this.rec.carregar(true)),
        ),
        resumoTopo([
          [online, 'Online', online > 0 ? 'ok' : ''],
          [total, 'Pareados', ''],
          [pausados, 'Pausados', pausados > 0 ? 'vez' : ''],
          [emFila, 'Na fila', emFila > 0 ? 'marca' : ''],
        ]),
        this.secaoComputadores(resumo, agoraMs),
        this.secaoTarefas(resumo),
        this.secaoGuia(nos.length > 0),
      ];
    });
  }
}

export function montarPainelComputadores(raiz, opts = {}) {
  let vivo = true;
  const painel = new PainelComputadores({
    ...opts,
    aoMudar: () => { if (vivo) desenhar(); },
  });
  function desenhar() {
    limpar(raiz, painel.render());
  }
  desenhar();
  return {
    recarregar: () => painel.rec.carregar(true),
    destruir: () => {
      vivo = false;
      painel.zerar();
      limpar(raiz);
    },
  };
}
