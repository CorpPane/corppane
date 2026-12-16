// Rede da base (W-136, W-137, W-139; CADERNO-11 v1.3 C11-38/C11-41).
// A tela só lê e chama a API. Mudança que pode trancar o administrador do lado de fora
// (gestão, portas, emergência, banda raiz, bloqueio amplo, receita) volta do servidor como
// alteração em duas fases: a faixa W-138 (n4t-faixa-rede.js) mostra o prazo e pede gesto novo
// para Confirmar. Nada aqui confirma sozinho, e nenhum dado fictício preenche vazio.

import { h, botao, limpar } from '../dom.js';
import { estado, souAdmin, ehSoApps } from '../estado.js';
import { avisar } from '../dialogos.js';
import { txt } from '../util.js';
import {
  carregarCssN4, seguro, quando, num, bytesCurto, lista, obj, enc, ler, mudar, textoErro, vazioN4, Recurso, segmentos,
  abasInternas, tabela, dialogoForm, confirmarDestrutivo, cabSecao, seloEstado, barraUso, blocoErroN4,
  botaoForaDeOnda, MOTIVO_AJUDANTE, seletor,
} from './n4t-comum.js';
import { obterDesafio } from './n4t-desafio.js';
import { registrarAlteracao } from './n4t-faixa-rede.js';
import { lerFluxo } from './n4t-conexoes.js';
import { botaoPedirIa, pedidoLigarRecurso } from './pedir-ia.js';
import { painelBorda, ROTA_BORDA } from './n4t-borda.js';

export const podeVerRede = () => !!estado.eu && !ehSoApps() && estado.eu.tipo_ator === 'pessoa';
export const souAdminRede = () => podeVerRede() && souAdmin();

const JANELAS = { '24h': { ms: 86400000, grao: 'hora' }, '7d': { ms: 7 * 86400000, grao: 'hora' }, '30d': { ms: 30 * 86400000, grao: 'dia' } };

/** Resposta de mutação que abriu alteração em duas fases → faixa global. */
function talvezAlteracao(dados) {
  const alt = obj(dados && dados.alteracao);
  if (alt.id) {
    registrarAlteracao(alt);
    avisar('Alteração aplicada em duas fases: confirme na faixa do topo antes do prazo, senão ela volta sozinha.');
    return true;
  }
  return false;
}

/**
 * Texto do aviso depois de uma mutação: gravar não é aplicar. O servidor diz em `aplicacao`
 * (`rede_aplicacao.rs`) se a mudança já vale e, se não, quem falta.
 */
export function textoAplicacao(dados) {
  const ap = obj(dados && dados.aplicacao);
  if (ap.aplicado !== false) return 'Feito.';
  const motivos = lista(ap.pendente).map((p) => txt(obj(p).motivo)).filter(Boolean);
  return `Gravado, ainda não aplicado.${motivos.length ? ` ${[...new Set(motivos)].join(' ')}` : ''}`;
}

// =====================================================================
// Painel de uso (W-136 e W-139): taxa ao vivo, histórico, maiores entidades, cota
// =====================================================================
/**
 * Corpo do desafio de Nível 3 da rede (`CorpoCriarDesafio`: `{acao_codigo, alvo}`), com a ação e o
 * alvo de c11_rede.rs: PUT /config/rede → `rede.config.atualizar` e o corpo; POST de bloqueio →
 * `rede.bloqueio.criar` e o corpo; DELETE de bloqueio → `rede.bloqueio.remover` e `{ id }`. Nas
 * rotas em duas fases (porta, banda), que ainda respondem 501 antes da prova, fica o código da tela
 * com a convenção do C3: o corpo sem `desafio_id`, mais o `id` do caminho.
 */
export function desafioRede(metodo, caminho, corpo, nivel3) {
  const c = { ...(corpo || {}) };
  delete c.desafio_id;
  if (metodo === 'PUT' && caminho === '/api/v1/config/rede') return { acao_codigo: 'rede.config.atualizar', alvo: c };
  if (metodo === 'POST' && caminho === '/api/v1/config/rede/bloqueios') return { acao_codigo: 'rede.bloqueio.criar', alvo: c };
  const m = /^\/api\/v1\/config\/rede\/bloqueios\/([^/]+)$/.exec(caminho);
  if (metodo === 'DELETE' && m) return { acao_codigo: 'rede.bloqueio.remover', alvo: { id: decodeURIComponent(m[1]) } };
  const id = /\/([^/]+)$/.exec(caminho);
  return { acao_codigo: String(nivel3), alvo: metodo === 'DELETE' && id ? { ...c, id: decodeURIComponent(id[1]) } : c };
}

// Limites por item (C11-30/C11-31/C11-40, `EntradaLimiteItem` em regras/src/c11/banda_e_contagem.rs,
// deny_unknown_fields): sem `desafio_id` e sem Nível 3 (`MutarAdminSemNivel3` no c11_rede.rs).
export const ROTA_LIMITES = '/api/v1/config/rede/banda/limites';
export const ALVOS_LIMITE = [['app', 'App'], ['publicado', 'Publicado'], ['conteiner', 'Contêiner'], ['unidade', 'Unidade'], ['pessoa', 'Pessoa'], ['porta_local', 'Porta local']];
export const CLASSES_LIMITE = ['servicos', 'agentes', 'outros', 'pesado'];
const KBIT_MIN = 256;
const KBIT_MAX = 100000000;
const COTA_MIN_BYTES = 104857600;

/**
 * Corpo de `POST /config/rede/banda/limites` a partir do formulário (texto cru dos campos), com as
 * mesmas travas do `validar_limite_item`; lança o texto do problema. Cota em GiB na tela, bytes na API.
 */
export function corpoLimite({ alvo_tipo, alvo_ref, classe, teto_saida, teto_entrada, cota_gib, cota_acao, cota_limitar }) {
  if (!ALVOS_LIMITE.some(([v]) => v === alvo_tipo)) throw 'Escolha o tipo do item.';
  const ref = String(alvo_ref || '').trim();
  if (!/^[a-zA-Z0-9@._:-]{1,128}$/.test(ref)) throw 'Item: de 1 a 128 caracteres entre letras, números e @ . _ : -';
  if (!CLASSES_LIMITE.includes(classe)) throw 'A classe interativo não aceita limite.';
  const kbit = (v, nome) => {
    const t = String(v ?? '').trim();
    if (!t) return undefined;
    const n = Number(t);
    if (!Number.isInteger(n) || n < KBIT_MIN || n > KBIT_MAX) throw `${nome}: de 256 a 100.000.000 kbit/s.`;
    return n;
  };
  const corpo = { alvo_tipo, alvo_ref: ref, classe };
  const ts = kbit(teto_saida, 'Teto de saída');
  const te = kbit(teto_entrada, 'Teto de entrada');
  if (ts !== undefined) corpo.teto_saida_kbit = ts;
  if (te !== undefined) corpo.teto_entrada_kbit = te;
  const g = String(cota_gib ?? '').trim();
  if (g) {
    const b = Math.round(Number(g) * 1024 ** 3);
    if (!Number.isFinite(b) || b < COTA_MIN_BYTES) throw 'Cota no mês: no mínimo 0,1 GiB (100 MiB).';
    corpo.cota_mensal_bytes = b;
  }
  corpo.cota_acao = cota_acao === 'limitar' ? 'limitar' : 'avisar';
  if (corpo.cota_acao === 'limitar') {
    const l = kbit(cota_limitar, 'Velocidade depois da cota');
    if (!corpo.cota_mensal_bytes || l === undefined) throw 'Para limitar ao passar da cota, informe a cota e a velocidade depois dela.';
    corpo.cota_limitar_kbit = l;
  }
  if (ts === undefined && te === undefined && !corpo.cota_mensal_bytes) throw 'Informe um teto ou uma cota.';
  return corpo;
}

export class PainelUsoRede {
  constructor({ aoMudar, soMeu = false, no = '' }) {
    carregarCssN4();
    this.aoMudar = aoMudar;
    this.soMeu = soMeu;
    this.no = no;
    this.janela = '24h';
    this.vivo = h('div.n4t-vivo', { role: 'status', 'aria-live': 'off' }, 'Aguardando a primeira amostra…');
    this.ctl = null;
    this.estadoRec = new Recurso((s) => ler('/api/v1/rede/estado', s).then((r) => r.dados), { aoMudar });
    this.usoRec = new Recurso((s) => this.lerUso(s), { aoMudar });
  }

  async lerUso(s) {
    const j = JANELAS[this.janela];
    const ate = Date.now();
    const de = ate - j.ms;
    const q = (por, limite) => `/api/v1/rede/uso?de=${Math.floor(de / 1000)}&ate=${Math.floor(ate / 1000)}&grao=${j.grao}&por=${por}&limite=${limite}`;
    const [tot, ent] = await Promise.all([
      ler(q(this.soMeu ? 'pessoa' : 'interface', 10), s),
      ler(q(this.soMeu ? 'app' : 'unidade', 10), s),
    ]);
    // W-139: membro nunca vê linha `outros` nem entidade de outra pessoa (o servidor já filtra; aqui é defesa extra).
    const limparOutros = (l) => lista(l).filter((x) => x && x.entidade_ref !== 'outros' && x.entidade_tipo !== 'outros');
    return { total: limparOutros(tot.dados.series), entidades: limparOutros(ent.dados.series) };
  }

  zerar() {
    this.parar();
    this.estadoRec.zerar();
    this.usoRec.zerar();
  }

  parar() {
    if (this.ctl) this.ctl.abort();
    this.ctl = null;
  }

  ligarAoVivo() {
    if (this.ctl || typeof AbortController !== 'function') return;
    this.ctl = new AbortController();
    const ctl = this.ctl;
    lerFluxo('/api/v1/rede/ao-vivo', ctl, (ev, d) => {
      if (ev !== 'rede.amostra' && ev !== 'message') return;
      if (!this.vivo.isConnected) { this.parar(); return; }
      const ent = Number(d.bps_entrada ?? d.entrada_bps ?? 0);
      const sai = Number(d.bps_saida ?? d.saida_bps ?? 0);
      limpar(this.vivo,
        h('span', 'Agora: ', h('strong.num', `↓ ${bytesCurto(ent / 8)}/s`), ' · ', h('strong.num', `↑ ${bytesCurto(sai / 8)}/s`)),
        h('span.apoio', ` (amostra das ${quando(d.em || d.hora || Date.now())})`));
    }).catch(() => { if (this.ctl === ctl) { this.ctl = null; this.vivo.textContent = 'Taxa ao vivo indisponível agora.'; } });
  }

  render() {
    this.estadoRec.carregar();
    return this.estadoRec.render((e) => {
      const semAjudante = e.ajudante === false || ['sozinho', 'no'].includes(e.modo_instalacao) || e.contagem_ligada === false;
      if (semAjudante) {
        this.parar();
        const frase = e.contagem_ligada === false && e.ajudante !== false
          ? 'A contagem de tráfego está desligada nesta base. Um administrador liga em Configurações › Rede e firewall.'
          : 'Firewall e banda só existem numa base sempre ligada com o ajudante. Neste modo não há dado de rede para mostrar.';
        return vazioN4('Sem medição de rede aqui',
          frase,
          botaoPedirIa(
            () => pedidoLigarRecurso({ titulo: 'Medição de rede e firewall', detalhe: frase, secaoConfig: 'Configurações › Rede e firewall / ajudante do sistema' }),
            { classe: 'primario pequeno', origem: 'rede-desligada', rotuloAria: 'Pedir pra IA ligar a medição de rede' },
          ));
      }
      if (this.no && e.no_base && e.no_base !== this.no) {
        return vazioN4('Esta máquina não mede a rede', 'Só a base mede tráfego. Abra a rede da base para ver o uso.');
      }
      this.usoRec.carregar();
      this.ligarAoVivo();
      const cota = obj(e.cota);
      return [
        this.vivo,
        cota.limite_bytes ? h('section.cartao.cfg-bloco', { 'aria-label': 'Cota mensal' },
          h('h2', 'Cota do ciclo'),
          barraUso('Usado no ciclo', cota.usado_bytes, cota.limite_bytes, `${bytesCurto(cota.usado_bytes)} de ${bytesCurto(cota.limite_bytes)} · ciclo de ${quando(cota.ciclo_inicio)} a ${quando(cota.ciclo_fim)}`),
          h('dl.no-detalhe',
            h('div', h('dt', 'Projeção até o fim do ciclo'), h('dd.num', bytesCurto(cota.projecao_ciclo_bytes))),
            h('div', h('dt', 'Projeção nos próximos 7 dias'), h('dd.num', bytesCurto(cota.projecao_7d_bytes))),
          )) : h('p.apoio', 'Sem cota mensal definida.'),
        h('section.cartao.cfg-bloco', { 'aria-label': 'Histórico de uso' },
          h('div.n4t-cab', h('h2', 'Histórico'), segmentos('Janela do histórico', [['24h', '24 h'], ['7d', '7 d'], ['30d', '30 d']], this.janela, (v) => { this.janela = v; this.usoRec.carregar(true); }, 'janela-rede')),
          this.usoRec.render((u) => this.blocoUso(u)),
        ),
      ];
    });
  }

  blocoUso(u) {
    const pontos = new Map();
    for (const s of u.total) for (const p of lista(s.pontos)) {
      const [t, ent, sai] = p;
      const atual = pontos.get(t) || [0, 0];
      pontos.set(t, [atual[0] + (Number(ent) || 0), atual[1] + (Number(sai) || 0)]);
    }
    const serie = [...pontos.entries()].sort((a, b) => a[0] - b[0]);
    const somaEnt = (s) => lista(s.pontos).reduce((acc, p) => acc + (Number(p[1]) || 0) + (Number(p[2]) || 0), 0);
    const top = u.entidades.map((s) => ({ s, total: somaEnt(s) })).sort((a, b) => b.total - a.total).slice(0, 10);
    if (!serie.length) return h('p.apoio', { 'data-estado': 'vazio' }, 'Nenhum tráfego registrado nesta janela.');
    const totalGeral = serie.reduce((acc, [, v]) => acc + v[0] + v[1], 0);
    return [
      grafico(serie),
      h('p.apoio', `Total na janela: ${bytesCurto(totalGeral)} (entrada e saída).`),
      h('h3', this.soMeu ? 'Meus itens que mais usam' : 'Maiores entidades'),
      tabela('Maiores entidades', ['Entidade', 'Tipo', 'Total'], top.map(({ s, total }) => h('tr', h('td', seguro(s.entidade_ref)), h('td', txt(s.entidade_tipo)), h('td.num', bytesCurto(total))))),
    ];
  }
}

/** Gráfico de barras em <canvas> 2D (cores lidas dos tokens; nada de style=). */
function grafico(serie) {
  const cv = h('canvas.n4t-grafico', { width: '720', height: '160', role: 'img', 'aria-label': `Histórico de tráfego com ${serie.length} pontos` });
  const pintar = () => {
    const ctx = cv.getContext && cv.getContext('2d');
    if (!ctx) return;
    const cs = typeof getComputedStyle === 'function' ? getComputedStyle(document.documentElement) : null;
    const cor = (v, p) => (cs && cs.getPropertyValue(v).trim()) || p;
    const W = cv.width;
    const H = cv.height;
    ctx.clearRect(0, 0, W, H);
    const max = Math.max(1, ...serie.map(([, v]) => v[0] + v[1]));
    const larg = W / serie.length;
    serie.forEach(([, v], i) => {
      const hEnt = (v[0] / max) * (H - 8);
      const hSai = (v[1] / max) * (H - 8);
      ctx.fillStyle = cor('--marca', '#23211d');
      ctx.fillRect(i * larg + 1, H - hEnt, Math.max(1, larg - 2), hEnt);
      ctx.fillStyle = cor('--vez', '#f6d419');
      ctx.fillRect(i * larg + 1, H - hEnt - hSai, Math.max(1, larg - 2), hSai);
    });
  };
  if (typeof requestAnimationFrame === 'function') requestAnimationFrame(pintar);
  return h('figure.n4t-figura', cv, h('figcaption.apoio', h('span.n4t-leg-ent', 'entrada'), ' · ', h('span.n4t-leg-sai', 'saída')));
}

// =====================================================================
// W-137 · Configurações › Rede e firewall (5 abas + Borda, só administrador)
// =====================================================================
const ABAS_REDE = [['firewall', 'Firewall'], ['bloqueios', 'Bloqueios'], ['banda', 'Banda'], ['exposicao', 'Exposição'], ['borda', 'Borda'], ['versoes', 'Versões']];
const CLASSES = ['interativo', 'servicos', 'agentes', 'outros', 'pesado'];
const ESCUDO = [['desligado', 'Desligado'], ['observar', 'Observar'], ['ligado', 'Ligado']];

function prefixo(cidr) {
  const m = /^([0-9a-fA-F:.]+)\/(\d{1,3})$/.exec(txt(cidr).trim());
  if (!m) return null;
  return { ip: m[1], bits: Number(m[2]), v6: m[1].includes(':') };
}
function ehPrivado(ip) {
  return /^10\./.test(ip) || /^192\.168\./.test(ip) || /^172\.(1[6-9]|2\d|3[01])\./.test(ip) || /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(ip) || /^f[cd][0-9a-f]{2}:/i.test(ip);
}
/** Dias que faltam até `expira_em` (segundos ou ISO); 0 = permanente (sem prazo). Arredonda para cima. */
export function diasRestantes(expira) {
  if (expira === null || expira === undefined || expira === '') return 0;
  const ms = typeof expira === 'number' ? expira * 1000 : Date.parse(String(expira));
  if (!Number.isFinite(ms)) return 0;
  return Math.max(1, Math.ceil((ms - Date.now()) / 86400000));
}

/** Bloqueio que pede Nível 3 (C11-21.2): amplo, permanente, privado ou acima de 7 dias. Vale para criar e desbloquear (C11-38). */
export function bloqueioPedeNivel3(cidr, dias) {
  const p = prefixo(cidr);
  if (!p) return false;
  const amplo = p.v6 ? p.bits < 48 : p.bits < 24;
  return amplo || !dias || dias > 7 || ehPrivado(p.ip);
}

export class PainelRedeAdmin {
  constructor({ aoMudar }) {
    carregarCssN4();
    this.aoMudar = aoMudar;
    this.aba = 'firewall';
    this.abas = abasInternas('Abas de Rede e firewall', ABAS_REDE, this.aba, (id) => { this.aba = id; this.abas.definir(id); this.aoMudar(); }, 'rede');
    const r = (fn) => new Recurso(fn, { aoMudar });
    this.rec = {
      firewall: r(async (s) => {
        const [c, p] = await Promise.all([ler('/api/v1/config/rede', s), ler('/api/v1/config/rede/portas', s)]);
        return { config: c.dados, portas: p.dados };
      }),
      bloqueios: r(async (s) => {
        const [b, p, c] = await Promise.all([ler('/api/v1/config/rede/bloqueios', s), ler('/api/v1/config/rede/protegidos', s), ler('/api/v1/config/rede', s)]);
        return { bloqueios: lista(b.dados.bloqueios), protegidos: lista(p.dados.protegidos), config: c.dados };
      }),
      banda: r(async (s) => {
        const [c, l] = await Promise.all([ler('/api/v1/config/rede/banda/classes', s), ler('/api/v1/config/rede/banda/limites', s)]);
        return { classes: c.dados, limites: lista(l.dados.limites) };
      }),
      exposicao: r(async (s) => {
        const [e, c] = await Promise.all([
          ler('/api/v1/rede/exposicao', s),
          ler('/api/v1/rede/conexoes', s).catch(() => ({ dados: { conexoes: [], fonte: 'indisponivel' } })),
        ]);
        return { exposicao: e.dados, conexoes: lista(c.dados.conexoes), fonteConexoes: txt(c.dados.fonte) };
      }),
      borda: r((s) => ler(ROTA_BORDA, s).then((x) => x.dados)),
      versoes: r((s) => ler('/api/v1/config/rede/politica', s).then((x) => x.dados)),
    };
  }

  zerar() { for (const x of Object.values(this.rec)) x.zerar(); }

  recarregar() { this.rec[this.aba].carregar(true); }

  render() {
    if (!souAdminRede()) return blocoErroN4({ status: 403 }, null);
    const rec = this.rec[this.aba];
    rec.carregar();
    const desenhar = { firewall: (d) => this.firewall(d), bloqueios: (d) => this.bloqueios(d), banda: (d) => this.banda(d), exposicao: (d) => this.exposicao(d), borda: (d) => painelBorda(d, { recarregar: () => this.recarregar() }), versoes: (d) => this.versoes(d) }[this.aba];
    return [this.abas.barra, h('div.n4t-aba-corpo', { 'data-aba-rede': this.aba }, rec.render(desenhar))];
  }

  /**
   * Muda pela API; null = cancelou ou falhou. `tratar[codigo](erro)` devolve o corpo para
   * reenviar (ex.: confirmar_derrubar) ou null para desistir: a tela nunca reenvia sem ação humana.
   */
  async mutar(metodo, caminho, corpo, nivel3, tratar = {}, nova = true) {
    let desafio;
    if (nivel3) {
      // S2-WIRE: o desafio leva a acao e o alvo que a rota do c11_rede.rs recalcula.
      desafio = await obterDesafio('admin_nivel3', desafioRede(metodo, caminho, corpo, nivel3));
      if (!desafio) return null;
    }
    try {
      const { dados } = await mudar(metodo, caminho, { ...corpo, desafio_id: desafio });
      if (!talvezAlteracao(dados)) avisar(textoAplicacao(dados));
      this.recarregar();
      return dados;
    } catch (e) {
      // Desafio vencido ou desconhecido no servidor: pede um novo, uma vez (a pessoa confirma de novo).
      if (nivel3 && nova && e && e.codigo === 'auth.desafio_expirado') return this.mutar(metodo, caminho, corpo, nivel3, tratar, false);
      const t = e && tratar[e.codigo];
      if (t) {
        const novo = await t(e);
        return novo ? this.mutar(metodo, caminho, novo, nivel3) : null;
      }
      avisar(textoErro(e), true);
      this.recarregar();
      return null;
    }
  }

  // ---------- Firewall ----------
  firewall({ config, portas }) {
    const c = obj(config);
    const nossas = lista(portas.regras_nossas || portas.portas);
    const deFora = lista(portas.regras_de_fora);
    const somenteLeitura = c.gestao_firewall === 'somente_leitura';
    return [
      h('section.cartao.cfg-bloco', { 'aria-label': 'Gestão do firewall' },
        h('h2', 'Gestão'),
        h('dl.no-detalhe',
          h('div', h('dt', 'Gestor detectado'), h('dd.mono', txt(c.gestor_detectado, 'nenhum'))),
          h('div', h('dt', 'Política vigente'), h('dd', seguro(c.politica_padrao, '—'))),
          h('div', h('dt', 'Prazo para confirmar'), h('dd.num', `${num(c.prazo_reversao_s || 90)} s`)),
        ),
        c.deriva ? h('div.faixa.vez', { role: 'alert' }, h('span.faixa-tit', 'Deriva: o kernel não bate com a política aplicada'),
          h('span', lista(obj(c.deriva).diferenca).map((x) => txt(x)).join(' · ') || 'Reaplicar é ação de administrador, em duas fases.')) : null,
        h('label.rotulo', 'Modo de gestão', segmentos('Modo de gestão do firewall', [['somente_leitura', 'Só leitura'], ['ufw', 'Pelo UFW'], ['nft_proprio', 'Tabela própria']], txt(c.gestao_firewall, 'somente_leitura'),
          (v) => this.mutar('PUT', '/api/v1/config/rede', { gestao_firewall: v, etag_base: c.etag || undefined }, 'rede_gestao'), 'gestao-firewall')),
        c.gestor_detectado === 'nenhum' || !c.gestor_detectado ? h('div.acoes', botao('Aplicar firewall de base', { classe: 'pequeno', 'data-acao': 'receita-firewall' }, async () => {
          const ok = await confirmarDestrutivo({ titulo: 'Aplicar a receita de firewall de base?', texto: 'Liga o UFW negando entrada por padrão e mantendo a porta de emergência. Abre em duas fases: se você não confirmar no prazo, volta sozinho.', rotuloOk: 'Aplicar em duas fases' });
          if (ok) this.mutar('PUT', '/api/v1/config/rede', { receita: 'firewall_base', etag_base: c.etag || undefined }, 'rede_receita_firewall');
        })) : null,
      ),
      h('section.cartao.cfg-bloco', { 'aria-label': 'Porta de emergência' },
        h('h2', 'Porta de emergência'),
        h('p.apoio', 'O acesso de manutenção da máquina. Trocar o número ou as origens pede prova de acesso: abra uma sessão nova pela porta nova antes de confirmar.'),
        h('dl.no-detalhe',
          h('div', h('dt', 'Porta'), h('dd.mono', txt(c.porta_emergencia, '—'))),
          h('div', h('dt', 'Origens'), h('dd.mono', lista(c.emergencia_origens).map((x) => txt(x)).join(', ') || 'qualquer')),
        ),
        h('div.acoes', botao('Alterar porta de emergência', { classe: 'pequeno', 'data-acao': 'alterar-emergencia' }, () => this.emergencia(c))),
      ),
      h('section.cartao.cfg-bloco', { 'aria-label': 'Regras nossas' },
        cabSecao('Regras nossas', 'Regras que o núcleo gere, marcadas orq:<id>.',
          !somenteLeitura ? botaoForaDeOnda('Abrir porta', { classe: 'primario pequeno', icone: 'novo', acao: 'abrir-porta', nome: 'rede_porta_abrir', motivo: MOTIVO_AJUDANTE }) : null),
        tabela('Regras nossas', ['Regra', 'Ação', 'Porta', 'Origens', 'Comentário', ''], nossas.map((r) => h('tr', { 'data-regra': txt(r.id) },
          h('td.mono', `orq:${txt(r.id)}`), h('td', txt(r.acao)), h('td.mono', `${txt(r.proto)} ${txt(r.porta_inicio)}${r.porta_fim ? '–' + txt(r.porta_fim) : ''}`),
          h('td.mono', lista(r.origens).map((x) => txt(x)).join(', ') || 'qualquer'), h('td', seguro(r.comentario)),
          h('td', !somenteLeitura ? botaoForaDeOnda('Remover', { classe: 'perigo pequeno', acao: 'remover-regra', nome: 'rede_porta_remover', motivo: MOTIVO_AJUDANTE }) : null)))),
        somenteLeitura ? h('p.apoio', 'Modo só leitura: o núcleo não mexe no firewall.') : null,
      ),
      h('section.cartao.cfg-bloco', { 'aria-label': 'Regras de fora' },
        h('h2', 'Regras de fora'),
        h('p.apoio', 'De outro gestor, de contêiner ou do provedor. Só leitura: o núcleo nunca apaga nem reordena.'),
        deFora.length ? h('ul.lista.n4t-mono-lista', deFora.map((r) => h('li.mono', seguro(typeof r === 'string' ? r : r.texto)))) : h('p.apoio', 'Nenhuma.'),
      ),
    ];
  }

  emergencia(c) {
    const porta = h('input.campo.mono', { type: 'number', min: '1', max: '65535', value: txt(c.porta_emergencia), 'aria-label': 'Porta de emergência' });
    const origens = h('input.campo.mono', { type: 'text', autocomplete: 'off', spellcheck: 'false', value: lista(c.emergencia_origens).join(', '), 'aria-label': 'Origens (CIDR, separadas por vírgula; vazio = qualquer)' });
    dialogoForm({
      titulo: 'Porta de emergência',
      rotuloOk: 'Aplicar em duas fases',
      corpo: [
        h('p.alerta', 'Antes, deixe o serviço de acesso remoto escutando na porta antiga E na nova. A prova é medida só na porta nova.'),
        h('label.rotulo', 'Porta', porta), h('label.rotulo', 'Origens', origens),
      ],
      enviar: async () => {
        const p = Number(porta.value);
        if (!Number.isInteger(p) || p < 1 || p > 65535) throw 'Porta inválida.';
        const ori = origens.value.split(',').map((x) => x.trim()).filter(Boolean);
        const r = await this.mutar('PUT', '/api/v1/config/rede', { porta_emergencia: p, emergencia_origens_json: ori.length ? ori : ['qualquer'], etag_base: c.etag || undefined }, 'rede_emergencia');
        return r !== null;
      },
    });
  }

  bloqueios({ bloqueios, protegidos, config }) {
    const c = obj(config);
    return [
      h('section.cartao.cfg-bloco', { 'aria-label': 'Bloqueios ativos' },
        cabSecao('Bloqueios ativos', 'Manuais e automáticos dos escudos. Amplo, permanente, privado ou acima de 7 dias pede Nível 3.',
          botao('Bloquear endereço', { classe: 'primario pequeno', icone: 'novo', 'data-acao': 'bloquear' }, () => this.bloquear())),
        tabela('Bloqueios ativos', ['Endereço', 'Camada', 'Origem', 'Motivo', 'Até', ''], bloqueios.map((b) => h('tr', { 'data-bloqueio': txt(b.id) },
          h('td.mono', seguro(b.cidr)), h('td', txt(b.camada)), h('td', txt(b.origem)), h('td', seguro(b.motivo)), h('td', b.expira_em ? quando(b.expira_em) : 'permanente'),
          h('td', botao('Desbloquear', { classe: 'pequeno', 'data-acao': 'desbloquear' }, () => this.mutar('DELETE', `/api/v1/config/rede/bloqueios/${enc(b.id)}`, {}, bloqueioPedeNivel3(b.cidr, diasRestantes(b.expira_em)) ? 'rede_desbloquear_amplo' : null)))))),
      ),
      h('section.cartao.cfg-bloco', { 'aria-label': 'Proteções' },
        cabSecao('Proteções', 'Endereços que nenhum bloqueio cobre (encerra os bloqueios que já os cobrem).',
          botao('Proteger endereço', { classe: 'pequeno', icone: 'novo', 'data-acao': 'proteger' }, () => this.proteger())),
        tabela('Proteções', ['Endereço', 'Motivo', ''], protegidos.map((p) => h('tr', { 'data-protegido': txt(p.id || p.cidr) },
          h('td.mono', seguro(p.cidr)), h('td', seguro(p.motivo)),
          h('td', botao('Remover', { classe: 'perigo pequeno', 'data-acao': 'remover-protecao' }, () => this.mutar('DELETE', `/api/v1/config/rede/protegidos?id=${enc(p.id)}`, {})))))),
      ),
      h('section.cartao.cfg-bloco', { 'aria-label': 'Escudos' },
        h('h2', 'Escudos'),
        h('p.apoio', 'Observar só registra; ligado bloqueia sozinho por 10 min quem passa do teto (Nível 3).'),
        h('label.rotulo', 'Escudo de conexões (L4)', segmentos('Escudo L4', ESCUDO, txt(c.escudo_l4, 'desligado'), (v) => this.mutar('PUT', '/api/v1/config/rede', { escudo_l4: v, etag_base: c.etag || undefined }, v === 'ligado' ? 'rede_escudo_ligar' : null), 'escudo-l4')),
        h('label.rotulo', 'Escudo de pedidos web (L7)', segmentos('Escudo L7', ESCUDO, txt(c.escudo_l7, 'desligado'), (v) => this.mutar('PUT', '/api/v1/config/rede', { escudo_l7: v, etag_base: c.etag || undefined }, v === 'ligado' ? 'rede_escudo_ligar' : null), 'escudo-l7')),
      ),
    ];
  }

  bloquear() {
    let camada = 'ambas';
    const cidr = h('input.campo.mono', { type: 'text', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Endereço ou faixa (CIDR)', placeholder: '203.0.113.7/32' });
    const motivo = h('input.campo', { type: 'text', autocomplete: 'off', maxlength: '200', 'aria-label': 'Motivo' });
    const dias = h('input.campo', { type: 'number', min: '0', max: '365', value: '1', 'aria-label': 'Dias (0 = permanente)' });
    dialogoForm({
      titulo: 'Bloquear endereço',
      rotuloOk: 'Bloquear',
      corpo: [
        h('label.rotulo', 'Endereço (CIDR)', cidr), h('label.rotulo', 'Motivo', motivo),
        h('label.rotulo', 'Camada', segmentos('Camada', [['l4', 'Conexões'], ['l7', 'Pedidos web'], ['ambas', 'Ambas']], camada, (v) => { camada = v; }, 'camada')),
        h('label.rotulo', 'Duração em dias (0 = permanente)', dias),
      ],
      enviar: async () => {
        const p = prefixo(cidr.value);
        if (!p) throw 'Use o formato endereço/prefixo.';
        if (p.v6 ? p.bits < 16 || p.bits > 128 : p.bits < 8 || p.bits > 32) throw 'Prefixo fora do limite (IPv4 /8 a /32, IPv6 /16 a /128).';
        const d = Number(dias.value);
        if (!Number.isFinite(d) || d < 0 || d > 365) throw 'Duração de 0 a 365 dias.';
        const corpo = { cidr: cidr.value.trim(), camada, motivo: motivo.value.trim(), expira_em: d ? Math.floor(Date.now() / 1000) + Math.round(d * 86400) : undefined };
        const n3 = bloqueioPedeNivel3(corpo.cidr, d) ? 'rede_bloqueio_amplo' : null;
        const r = await this.mutar('POST', '/api/v1/config/rede/bloqueios', corpo, n3, {
          // C11-21.5 / TC11-10: bloqueio manual que cobre a sessão de alguém pede confirmação expressa e reenvio.
          'rede.bloqueio_derruba_sessao': async (e) => {
            const quem = lista(obj(e.detalhes).sessoes || obj(e.detalhes).pessoas).map((x) => txt(x.pessoa || x.nome || x)).filter(Boolean);
            const ok = await confirmarDestrutivo({
              titulo: 'Isto derruba uma sessão',
              texto: `Isto derruba a sessão de ${quem.length ? quem.join(', ') : 'quem entrou desse endereço'}. O bloqueio fica no registro. Bloquear mesmo assim?`,
              rotuloOk: 'Bloquear e derrubar',
            });
            return ok ? { ...corpo, confirmar_derrubar: true } : null;
          },
        });
        return r !== null;
      },
    });
  }

  proteger() {
    const cidr = h('input.campo.mono', { type: 'text', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Endereço (CIDR)' });
    const motivo = h('input.campo', { type: 'text', autocomplete: 'off', 'aria-label': 'Motivo' });
    dialogoForm({
      titulo: 'Proteger endereço',
      corpo: [h('label.rotulo', 'Endereço', cidr), h('label.rotulo', 'Motivo', motivo)],
      enviar: async () => {
        if (!prefixo(cidr.value)) throw 'Use o formato endereço/prefixo.';
        return (await this.mutar('POST', '/api/v1/config/rede/protegidos', { cidr: cidr.value.trim(), motivo: motivo.value.trim() })) !== null;
      },
    });
  }

  // ---------- Banda ----------
  banda({ classes, limites }) {
    const cl = obj(classes);
    const piso = Number(cl.piso_interativo_pct) || 20;
    const atual = new Map(lista(cl.classes).map((x) => [txt(x.classe), x]));
    const campos = CLASSES.map((k) => {
      const x = obj(atual.get(k));
      return {
        k,
        g: h('input.campo.num', { type: 'number', min: k === 'interativo' ? String(piso) : '0', max: '100', value: String(Number(x.garantia_pct) || 0), 'aria-label': `Garantia de ${k} (%)`, 'data-garantia': k }),
        t: h('input.campo.num', { type: 'number', min: '1', max: '100', value: String(Number(x.teto_pct) || 100), 'aria-label': `Teto de ${k} (%)`, 'data-teto': k }),
      };
    });
    const erro = h('p.alerta', { role: 'alert', hidden: true });
    return [
      h('section.cartao.cfg-bloco', { 'aria-label': 'Classes de banda' },
        h('h2', 'Classes fixas'),
        h('p.apoio', `A soma das garantias fica em até 100% e o interativo nunca abaixo de ${piso}%. Aplicar é em duas fases, com Nível 3.`),
        tabela('Classes de banda', ['Classe', 'Garantia %', 'Teto %'], campos.map((c) => h('tr', h('td', c.k), h('td', c.g), h('td', c.t)))),
        erro,
        // Portas e banda: c11_rede.rs porta_criar/porta_remover/classes_gravar respondem 501
        // `rede.duas_fases_sem_ajudante` (a Fase 2 é do ajudante): desligado com o motivo (Leo).
        h('div.acoes', botaoForaDeOnda('Aplicar classes', { classe: 'primario pequeno', acao: 'aplicar-classes', nome: 'rede_banda_classes', motivo: MOTIVO_AJUDANTE })),
      ),
      h('section.cartao.cfg-bloco', { 'aria-label': 'Limites por item' },
        cabSecao('Limites e cotas por item', `Até 64 itens (${limites.length} agora). Nunca na classe interativo nem na porta de emergência.`,
          limites.length < 64 ? botao('Novo limite', { classe: 'pequeno', icone: 'novo', 'data-acao': 'novo-limite' }, () => this.novoLimite()) : null),
        h('p.apoio', 'O limite fica gravado na hora; passa a valer no tráfego quando o ajudante da máquina estiver ligado.'),
        tabela('Limites por item', ['Tipo', 'Item', 'Classe', 'Teto saída/entrada', 'Cota no mês', ''], limites.map((l) => h('tr', { 'data-limite': txt(l.id) },
          h('td', txt(l.alvo_tipo)), h('td.mono', seguro(l.alvo_ref)), h('td', txt(l.classe)),
          h('td.num', `${l.teto_saida_kbit ? num(l.teto_saida_kbit) : '—'} / ${l.teto_entrada_kbit ? num(l.teto_entrada_kbit) : '—'} kbit/s`),
          h('td.num', l.cota_mensal_bytes ? `${bytesCurto(l.cota_mensal_bytes)} (${l.cota_acao === 'limitar' ? 'limita' : 'avisa'})` : '—'),
          h('td', botao('Remover', { classe: 'perigo pequeno', 'data-acao': 'remover-limite' }, () => this.removerLimite(l)))))),
      ),
    ];
  }

  novoLimite() {
    let cotaAcao = 'avisar';
    const tipo = seletor('Tipo do item', ALVOS_LIMITE, 'app', { 'data-campo': 'alvo_tipo' });
    const ref = h('input.campo.mono', { type: 'text', autocomplete: 'off', spellcheck: 'false', maxlength: '128', 'aria-label': 'Item', placeholder: 'achados', 'data-campo': 'alvo_ref' });
    const classe = seletor('Classe', CLASSES_LIMITE.map((c) => [c, c]), 'servicos', { 'data-campo': 'classe' });
    const campoNum = (rotulo, campo, extra = {}) => h('input.campo.num', { type: 'number', min: '0', 'aria-label': rotulo, 'data-campo': campo, ...extra });
    const ts = campoNum('Teto de saída (kbit/s)', 'teto_saida');
    const te = campoNum('Teto de entrada (kbit/s)', 'teto_entrada');
    const cota = campoNum('Cota no mês (GiB)', 'cota_gib', { step: '0.1' });
    const lim = campoNum('Velocidade depois da cota (kbit/s)', 'cota_limitar');
    dialogoForm({
      titulo: 'Novo limite por item',
      rotuloOk: 'Gravar limite',
      corpo: [
        h('label.rotulo', 'Tipo', tipo), h('label.rotulo', 'Item', ref), h('label.rotulo', 'Classe', classe),
        h('label.rotulo', 'Teto de saída (kbit/s)', ts), h('label.rotulo', 'Teto de entrada (kbit/s)', te),
        h('label.rotulo', 'Cota no mês (GiB)', cota),
        h('label.rotulo', 'Ao passar da cota', segmentos('Ao passar da cota', [['avisar', 'Só avisar'], ['limitar', 'Limitar']], cotaAcao, (v) => { cotaAcao = v; }, 'cota-acao')),
        h('label.rotulo', 'Velocidade depois da cota (kbit/s)', lim),
      ],
      enviar: async () => {
        const corpo = corpoLimite({ alvo_tipo: tipo.value, alvo_ref: ref.value, classe: classe.value, teto_saida: ts.value, teto_entrada: te.value, cota_gib: cota.value, cota_acao: cotaAcao, cota_limitar: lim.value });
        return (await this.mutar('POST', ROTA_LIMITES, corpo, null)) !== null;
      },
    });
  }

  async removerLimite(l) {
    const ok = await confirmarDestrutivo({ titulo: 'Remover este limite?', texto: `O item ${txt(l.alvo_ref)} volta a seguir só a classe ${txt(l.classe)}.`, rotuloOk: 'Remover limite' });
    if (!ok) return;
    // c11_rede.rs `limite_remover`: o id vai na consulta (`?id=`), não no caminho; sem corpo.
    await this.mutar('DELETE', `${ROTA_LIMITES}?id=${enc(txt(l.id))}`, {}, null);
  }

  exposicao({ exposicao, conexoes }) {
    const e = obj(exposicao);
    const itens = lista(e.itens);
    return [
      h('section.cartao.cfg-bloco', { 'aria-label': 'Auditoria de exposição' },
        cabSecao('Exposição', `Última auditoria: ${quando(e.verificado_em)}.`,
          botao('Verificar agora', { classe: 'pequeno', icone: 'recarregar', 'data-acao': 'verificar-exposicao' }, async () => {
            try { await mudar('POST', '/api/v1/rede/exposicao/verificar', {}); avisar('Auditoria feita.'); this.recarregar(); } catch (err) { avisar(textoErro(err), true); }
          })),
        // c11_rede.rs `exposicao`: sem o ajudante, o firewall não é lido; "exposto" quer dizer
        // "escutando fora do laço", não "alcançável da internet".
        e.firewall_conferido === false ? h('p.apoio', 'Mostra o que escuta fora de 127.0.0.1. O firewall ainda não é conferido: uma porta aqui pode estar fechada por ele.') : null,
        tabela('Itens expostos', ['Porta', 'Endereço', 'Classificação', 'Processo', 'Mudança', ''], itens.map((x) => h('tr', { 'data-exposto': `${txt(x.proto)}-${txt(x.porta)}` },
          h('td.mono', `${txt(x.proto)} ${txt(x.porta)}`), h('td.mono', seguro(x.endereco)), h('td', seloEstado(x.classificacao)), h('td', seguro(x.processo)), h('td', txt(x.diferenca, '—')),
          h('td', ['exposto', 'exposto_por_conteiner'].includes(x.classificacao) ? botaoForaDeOnda('Fechar exposição', { classe: 'perigo pequeno', acao: 'fechar-exposicao', nome: 'rede_fechar_exposicao', motivo: MOTIVO_AJUDANTE }) : null)))),
      ),
      h('section.cartao.cfg-bloco', { 'aria-label': 'Conexões' },
        h('h2', 'Conexões agora'),
        h('p.apoio', 'Endereço remoto mascarado em /24 ou /48.'),
        conexoes.length
          ? tabela('Conexões', ['Proto', 'Local', 'Remoto', 'Estado', 'Processo'], conexoes.slice(0, 200).map((c) => h('tr',
            h('td', txt(c.proto)), h('td.mono', seguro(c.local)), h('td.mono', seguro(c.remoto)), h('td', txt(c.estado)), h('td', seguro(c.processo)))))
          : h('p.apoio', 'Nenhuma conexão ativa encontrada neste host.'),
      ),
    ];
  }

  // ---------- Versões ----------
  versoes(d) {
    const vs = lista(obj(d).versoes);
    if (!vs.length) return vazioN4('Nenhuma versão ainda', 'Cada mudança de política vira uma versão imutável aqui.');
    return h('section.cartao.cfg-bloco', { 'aria-label': 'Versões da política' },
      h('h2', 'Versões da política'),
      tabela('Versões da política', ['Versão', 'Resumo', 'Motivo', 'Quem', 'Quando', ''], vs.slice(0, 50).map((v) => h('tr', { 'data-versao': txt(v.versao) },
        h('td.num', txt(v.versao)), h('td.mono', txt(v.hash).slice(0, 12)), h('td', seguro(v.motivo)), h('td', seguro(v.autor)), h('td', quando(v.criado_em)),
        h('td', v.aplicada ? h('span.selo.ok', 'aplicada') : null)))));
  }
}

