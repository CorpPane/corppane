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
  interruptor, abasInternas, tabela, dialogoForm, confirmarDestrutivo, cabSecao, seloEstado, barraUso, blocoErroN4,
  botaoForaDeOnda, MOTIVO_AJUDANTE, seletor,
} from './n4t-comum.js';
import { obterDesafio } from './n4t-desafio.js';
import { registrarAlteracao } from './n4t-faixa-rede.js';
import { lerFluxo } from './n4t-conexoes.js';
import { botaoPedirIa, pedidoLigarRecurso, pedidoFecharExposicao } from './pedir-ia.js';
import { painelBorda, ROTA_BORDA } from './n4t-borda.js';
import { criarBarraSalvar } from './n4t-config-a.js';

const PAGINA_REDE = 25;
const ROTULO_ORIGEM_BLQ = { manual: 'Manual', auto_l7: 'Escudo L7', auto_l4: 'Escudo L4' };

function barraPaginacaoRede(pagina, totalPaginas, totalItens, inicio, fim, aoIr) {
  if (totalItens <= PAGINA_REDE) return null;
  return h('div.n4t-paginacao', { 'data-paginacao-rede': '1' },
    h('span.apoio', `Mostrando ${inicio + 1}–${fim} de ${num(totalItens)}`),
    h('div.acoes',
      botao('Anterior', { classe: 'pequeno', disabled: pagina <= 1, 'data-acao': 'pag-ant' }, () => aoIr(pagina - 1)),
      h('span.apoio', `Página ${pagina} de ${totalPaginas}`),
      botao('Próxima', { classe: 'pequeno', disabled: pagina >= totalPaginas, 'data-acao': 'pag-prox' }, () => aoIr(pagina + 1)),
    ),
  );
}

export const podeVerRede = () => !!estado.eu && !ehSoApps() && estado.eu.tipo_ator === 'pessoa';
export const souAdminRede = () => podeVerRede() && souAdmin();

/** Desembrulha `{ ok, config: { ... } }` mantendo compatibilidade com formato plano legado. */
export function cfgRede(d) {
  const o = obj(d);
  return o.config ? obj(o.config) : o;
}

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

export const ROTA_LIMITES = '/api/v1/config/rede/banda/limites';
export const ALVOS_LIMITE = [['app', 'App'], ['publicado', 'Publicado'], ['conteiner', 'Contêiner'], ['unidade', 'Unidade'], ['pessoa', 'Pessoa'], ['porta_local', 'Porta local']];
export const CLASSES_LIMITE = ['servicos', 'agentes', 'outros', 'pesado'];
const KBIT_MIN = 256;
const KBIT_MAX = 100000000;
const COTA_MIN_BYTES = 104857600;

/**
 * Corpo de `POST/PATCH /config/rede/banda/limites` a partir do formulário (texto cru dos campos).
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
    // W-139: membro nunca vê linha `outros` nem entidade de outra pessoa.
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
      if (ev === 'rede.fim') {
        if (this.ctl === ctl) this.ctl = null;
        if (!this.vivo.isConnected) return;
        limpar(this.vivo,
          h('span.apoio', 'Fluxo ao vivo pausado após 30 min. '),
          botao('Reconectar', { classe: 'pequeno fantasma', 'data-acao': 'reconectar-ao-vivo' }, () => { this.vivo.textContent = 'Reconectando…'; this.ligarAoVivo(); }));
        return;
      }
      if (ev !== 'rede.amostra' && ev !== 'message') return;
      if (!this.vivo.isConnected) { this.parar(); return; }
      const wan = obj(d && d.wan);
      const hasWan = wan.entrada_bytes_s !== undefined || wan.saida_bytes_s !== undefined;
      const entBytesS = hasWan ? Number(wan.entrada_bytes_s || 0) : Number(d.bps_entrada ?? d.entrada_bps ?? 0) / 8;
      const saiBytesS = hasWan ? Number(wan.saida_bytes_s || 0) : Number(d.bps_saida ?? d.saida_bps ?? 0) / 8;
      const iface = txt(wan.interface);
      limpar(this.vivo,
        h('span', 'Agora: ', h('strong.num', `↓ ${bytesCurto(entBytesS)}/s`), ' · ', h('strong.num', `↑ ${bytesCurto(saiBytesS)}/s`)),
        iface ? h('span.selo.mono', iface) : null,
        h('span.apoio', ` (amostra das ${quando(d.em || d.hora || Date.now())})`));
    }).catch(() => {
      if (this.ctl === ctl) {
        this.ctl = null;
        limpar(this.vivo,
          h('span.apoio', 'Taxa ao vivo indisponível agora. '),
          botao('Tentar novamente', { classe: 'pequeno fantasma' }, () => this.ligarAoVivo()));
      }
    });
  }

  render() {
    this.estadoRec.carregar();
    return this.estadoRec.render((e) => {
      const modoOff = ['sozinho', 'no'].includes(e.modo_instalacao);
      const desligado = modoOff || e.contagem_ligada === false;
      if (desligado) {
        this.parar();
        const frase = e.contagem_ligada === false && !modoOff
          ? 'A contagem de tráfego está desligada nesta base. Um administrador pode ligar na aba Tráfego e cota.'
          : 'Medição contínua de tráfego só roda na base sempre ligada. Neste modo não há dado de rede para mostrar.';
        return vazioN4('Sem medição de rede aqui',
          frase,
          botaoPedirIa(
            () => pedidoLigarRecurso({ titulo: 'Medição de rede e firewall', detalhe: frase, secaoConfig: 'Configurações › Rede e firewall › Tráfego e cota' }),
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
        h('section.cartao.cfg-bloco', { 'aria-label': 'Taxa de rede ao vivo' },
          h('div.n4t-cab',
            h('div.n4t-cab-txt', h('h2', 'Taxa ao vivo'), this.vivo),
            e.interface_wan ? h('span.selo.mono', `WAN ${txt(e.interface_wan)}`) : null),
          e.ajudante === false
            ? h('p.apoio', 'Medição por interface ativa pelo coletor (/proc/net/dev). Detalhe por unidade/serviço e bloqueios L4 dependem do ajudante do sistema.')
            : null),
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
// W-137 · Configurações › Rede e firewall (7 abas, só administrador)
// =====================================================================
const ABAS_REDE = [
  ['firewall', 'Firewall'],
  ['trafego', 'Tráfego e cota'],
  ['bloqueios', 'Bloqueios e escudos'],
  ['banda', 'Banda'],
  ['exposicao', 'Exposição'],
  ['borda', 'Borda'],
  ['versoes', 'Versões'],
];
const CLASSES = ['interativo', 'servicos', 'agentes', 'outros', 'pesado'];
const ESCUDO = [['desligado', 'Desligado'], ['observar', 'Observar'], ['ligado', 'Ligado']];
const ROTULO_GESTAO = { somente_leitura: 'Só leitura', ufw: 'Pelo UFW', nft_proprio: 'Tabela própria' };
const ROTULO_ESCUDO = { desligado: 'desligado', observar: 'observando', ligado: 'ligado' };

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

function seloEscudo(modo) {
  const m = txt(modo, 'desligado');
  const tom = m === 'ligado' ? '.ok' : m === 'observar' ? '.vez' : '';
  return h(`span.selo${tom}`, ROTULO_ESCUDO[m] || m);
}

function cardResumo(rotulo, valor, detalhe = null) {
  return h('div.n4t-resumo-item',
    h('span.apoio', rotulo),
    valor,
    detalhe ? h('span.apoio', detalhe) : null,
  );
}

export class PainelRedeAdmin {
  constructor({ aoMudar }) {
    carregarCssN4();
    this.aoMudar = aoMudar;
    this.aba = 'firewall';
    this.filtroBloqueio = '';
    this.filtroCamada = 'todas';
    this.paginaBloqueios = 1;
    this.filtroExposicao = 'todas';
    this.filtroConexao = '';
    this.filtroEstadoConexao = 'todos';
    this.paginaConexoes = 1;
    this.conexoesCompleto = false;
    this.usoPainel = new PainelUsoRede({
      aoMudar: () => { if (this.aba === 'trafego') this.aoMudar(); },
    });
    this.abas = abasInternas('Abas de Rede e firewall', ABAS_REDE, this.aba, (id) => {
      if (id !== 'trafego') this.usoPainel.parar();
      this.aba = id;
      this.abas.definir(id);
      this.aoMudar();
    }, 'rede');
    const r = (fn) => new Recurso(fn, { aoMudar });
    this.resumoRec = r(async (s) => {
      const [cfgR, estR] = await Promise.all([
        ler('/api/v1/config/rede', s),
        ler('/api/v1/rede/estado', s).catch(() => ({ dados: {} })),
      ]);
      return { cfgResp: cfgR.dados, estado: obj(estR.dados) };
    });
    this.rec = {
      firewall: r(async (s) => {
        const [c, p] = await Promise.all([ler('/api/v1/config/rede', s), ler('/api/v1/config/rede/portas', s)]);
        return { configResp: c.dados, portas: p.dados };
      }),
      trafego: r(async (s) => {
        const [c, u] = await Promise.all([
          ler('/api/v1/config/rede', s),
          ler('/api/v1/config/rede/unidades', s).catch(() => ({ dados: { unidades: [] } })),
        ]);
        return { configResp: c.dados, unidades: lista(u.dados.unidades), ajudanteUnidades: u.dados.ajudante };
      }),
      bloqueios: r(async (s) => {
        const [b, p, c] = await Promise.all([ler('/api/v1/config/rede/bloqueios', s), ler('/api/v1/config/rede/protegidos', s), ler('/api/v1/config/rede', s)]);
        return { bloqueios: lista(b.dados.bloqueios), resumoBloqueios: b.dados.resumo_escudos, protegidos: lista(p.dados.protegidos), configResp: c.dados };
      }),
      banda: r(async (s) => {
        const [c, l] = await Promise.all([ler('/api/v1/config/rede/banda/classes', s), ler('/api/v1/config/rede/banda/limites', s)]);
        return { classes: c.dados, limites: lista(l.dados.limites) };
      }),
      exposicao: r(async (s) => {
        const q = this.conexoesCompleto ? '?completo=1' : '';
        const [e, c] = await Promise.all([
          ler('/api/v1/rede/exposicao', s),
          ler(`/api/v1/rede/conexoes${q}`, s).catch(() => ({ dados: { conexoes: [], fonte: 'indisponivel' } })),
        ]);
        return { exposicao: e.dados, conexoes: lista(c.dados.conexoes), fonteConexoes: txt(c.dados.fonte, 'indisponivel'), truncado: !!c.dados.truncado };
      }),
      borda: r((s) => ler(ROTA_BORDA, s).then((x) => x.dados)),
      versoes: r((s) => ler('/api/v1/config/rede/politica', s).then((x) => x.dados)),
    };
  }

  zerar() {
    this.usoPainel.zerar();
    this.resumoRec.zerar();
    for (const x of Object.values(this.rec)) x.zerar();
  }

  recarregar() {
    this.resumoRec.carregar(true);
    if (this.aba === 'trafego') {
      this.usoPainel.estadoRec.carregar(true);
      this.usoPainel.usoRec.carregar(true);
    }
    this.rec[this.aba].carregar(true);
  }

  blocoResumo() {
    this.resumoRec.carregar();
    if (this.resumoRec.situacao !== 'ok') return null;
    const { cfgResp, estado: est } = obj(this.resumoRec.dados);
    const meta = obj(cfgResp);
    const c = cfgRede(cfgResp);
    const gestao = txt(c.gestao_firewall).trim() || txt(est.gestao_firewall).trim() || 'somente_leitura';
    const ajudante = meta.ajudante ?? est.ajudante;
    const coletor = meta.coletor_ligado ?? est.coletor_ligado;
    const wan = txt(c.interface_wan).trim() || txt(est.interface_wan).trim() || txt(meta.interface_wan_detectada).trim() || 'automática';
    const esc = obj(meta.resumo_escudos || est.resumo_escudos);
    const blqTotal = esc.bloqueios_ativos_total ?? 0;
    const ev24h = esc.eventos_escudo_24h ?? 0;
    const limMin = c.escudo_l7_por_min ?? obj(esc.escudo_l7).por_min;

    return h('div.n4t-resumo.n4t-rede-resumo', { 'aria-label': 'Resumo da rede' },
      cardResumo('Firewall', h(`span.selo${gestao === 'somente_leitura' ? '' : '.ok'}`, ROTULO_GESTAO[gestao] || gestao), c.porta_emergencia ? `Emergência :${num(c.porta_emergencia)}` : 'Porta padrão'),
      cardResumo('Escudo Web L7', seloEscudo(c.escudo_l7 || est.escudo_l7), limMin ? `${num(limMin)} req/min` : 'Filtro HTTP nativo'),
      cardResumo('Coletor & WAN', h(`span.selo${c.contagem_ligada !== false && coletor !== false ? '.ok' : ''}`, c.contagem_ligada === false ? 'pausado' : (coletor === false ? 'desligado' : 'ativo')), `Interface: ${wan}`),
      cardResumo('Ajudante', h(`span.selo${ajudante ? '.ok' : ''}`, ajudante ? 'conectado' : 'desligado'), ajudante ? 'Kernel e tc ativos' : 'L7 e /proc ativos'),
      cardResumo('Bloqueios', h('strong.n4t-resumo-num', num(blqTotal)), `${num(ev24h)} evento(s) 24 h`),
    );
  }

  render() {
    if (!souAdminRede()) return blocoErroN4({ status: 403 }, null);
    const rec = this.rec[this.aba];
    rec.carregar();
    const desenhar = {
      firewall: (d) => this.firewall(d),
      trafego: (d) => this.trafego(d),
      bloqueios: (d) => this.bloqueios(d),
      banda: (d) => this.banda(d),
      exposicao: (d) => this.exposicao(d),
      borda: (d) => painelBorda(d, { recarregar: () => this.recarregar() }),
      versoes: (d) => this.versoes(d),
    }[this.aba];
    const barraTopo = h('div.n4t-rede-topo',
      this.abas.barra,
      botao('Atualizar', { classe: 'pequeno fantasma', icone: 'recarregar', 'data-acao': 'atualizar-rede' }, () => this.recarregar()),
    );
    return [this.blocoResumo(), barraTopo, h('div.n4t-aba-corpo', { 'data-aba-rede': this.aba }, rec.render(desenhar))];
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
  firewall({ configResp, portas }) {
    const meta = obj(configResp);
    const c = cfgRede(configResp);
    const gestor = txt(meta.gestor_detectado).trim() || txt(c.gestor_detectado).trim() || 'nenhum';
    const ajudante = meta.ajudante === true;
    const nossas = lista(portas.regras_nossas || portas.portas);
    const deFora = lista(portas.regras_de_fora);
    const gestaoAtual = txt(c.gestao_firewall).trim() || 'somente_leitura';
    const somenteLeitura = gestaoAtual === 'somente_leitura';
    const politica = txt(c.politica_padrao).trim() || (somenteLeitura ? 'Só leitura (kernel não gerido)' : 'Gerida pelo núcleo');

    const prazo = h('input.campo.num', {
      type: 'number', min: '30', max: '180', step: '5',
      value: String(Math.min(180, Math.max(30, Number(c.prazo_reversao_s) || 90))),
      'aria-label': 'Prazo para confirmar alterações em duas fases (segundos)',
      'data-campo': 'prazo_reversao_s',
    });

    const salvarPrazo = async () => {
      const p = Number(prazo.value);
      if (!Number.isInteger(p) || p < 30 || p > 180) { avisar('Prazo deve estar entre 30 e 180 segundos.', true); return false; }
      const r = await this.mutar('PUT', '/api/v1/config/rede', { prazo_reversao_s: p, etag_base: txt(c.etag) }, null);
      return r !== null;
    };
    const barraFw = criarBarraSalvar({
      rotuloSalvar: 'Salvar prazo',
      dataAcao: 'salvar-prazo',
      aoSalvar: async () => { if (await salvarPrazo()) barraFw.marcarSalvo(); },
      aoDescartar: () => this.recarregar(),
    });
    prazo.addEventListener('input', () => barraFw.marcarSujo(true));

    const segGestao = segmentos('Modo de gestão do firewall', [['somente_leitura', 'Só leitura'], ['ufw', 'Pelo UFW'], ['nft_proprio', 'Tabela própria']], gestaoAtual,
      (v) => {
        if (!ajudante && v !== 'somente_leitura') {
          avisar(MOTIVO_AJUDANTE, true);
          return false;
        }
        return this.mutar('PUT', '/api/v1/config/rede', { gestao_firewall: v, etag_base: txt(c.etag) }, 'rede_gestao');
      }, 'gestao-firewall');

    const regrasNossasSec = h('section.cartao.cfg-bloco', { 'aria-label': 'Regras nossas' },
      cabSecao('Regras nossas', 'Regras que o núcleo gere, marcadas orq:<id>.',
        !somenteLeitura ? botaoForaDeOnda('Abrir porta', { classe: 'primario pequeno', icone: 'novo', acao: 'abrir-porta', nome: 'rede_porta_abrir', motivo: MOTIVO_AJUDANTE }) : null),
      tabela('Regras nossas', ['Regra', 'Ação', 'Porta', 'Origens', 'Comentário', ''], nossas.map((r) => h('tr', { 'data-regra': txt(r.id) },
        h('td.mono', `orq:${txt(r.id)}`), h('td', txt(r.acao)), h('td.mono', `${txt(r.proto)} ${txt(r.porta_inicio)}${r.porta_fim ? '–' + txt(r.porta_fim) : ''}`),
        h('td.mono', lista(r.origens).map((x) => txt(x)).join(', ') || 'qualquer'), h('td', seguro(r.comentario)),
        h('td', !somenteLeitura ? botaoForaDeOnda('Remover', { classe: 'perigo pequeno', acao: 'remover-regra', nome: 'rede_porta_remover', motivo: MOTIVO_AJUDANTE }) : null)))),
      somenteLeitura ? h('p.apoio', 'Modo só leitura: o núcleo não mexe no firewall.') : null,
    );

    const regrasForaSec = h('section.cartao.cfg-bloco', { 'aria-label': 'Regras de fora' },
      h('h2', 'Regras de fora'),
      h('p.apoio', 'De outro gestor, de contêiner ou do provedor. Só leitura: o núcleo nunca apaga nem reordena.'),
      deFora.length ? h('ul.lista.n4t-mono-lista', deFora.map((r) => h('li.mono', seguro(typeof r === 'string' ? r : r.texto)))) : h('p.apoio', 'Nenhuma.'),
    );

    return [
      h('div.n4t-rede-grid',
        h('section.cartao.cfg-bloco', { 'aria-label': 'Gestão do firewall' },
          h('h2', 'Gestão'),
          h('dl.no-detalhe',
            h('div', h('dt', 'Gestor detectado'), h('dd.mono', gestor)),
            h('div', h('dt', 'Política vigente'), h('dd', seguro(politica))),
            h('div', h('dt', 'Ajudante'), h('dd', ajudante ? 'conectado' : 'não ligado')),
          ),
          c.deriva ? h('div.faixa.vez', { role: 'alert' }, h('span.faixa-tit', 'Deriva: o kernel não bate com a política aplicada'),
            h('span', lista(obj(c.deriva).diferenca).map((x) => txt(x)).join(' · ') || 'Reaplicar é ação de administrador, em duas fases.')) : null,
          h('label.rotulo', 'Modo de gestão', segGestao),
          !ajudante ? h('p.apoio', MOTIVO_AJUDANTE) : null,
          gestor === 'nenhum'
            ? h('div.acoes', ajudante
              ? botao('Aplicar firewall de base', { classe: 'pequeno', 'data-acao': 'receita-firewall' }, async () => {
                const ok = await confirmarDestrutivo({ titulo: 'Aplicar a receita de firewall de base?', texto: 'Liga o UFW negando entrada por padrão e mantendo a porta de emergência. Abre em duas fases: se você não confirmar no prazo, volta sozinho.', rotuloOk: 'Aplicar em duas fases' });
                if (ok) this.mutar('PUT', '/api/v1/config/rede', { gestao_firewall: 'ufw', etag_base: txt(c.etag) }, 'rede_gestao');
              })
              : botaoPedirIa(() => pedidoLigarRecurso({ titulo: 'Firewall de base (UFW / ajudante)', secaoConfig: 'Configurações › Rede e firewall', detalhe: MOTIVO_AJUDANTE }), { rotulo: 'Pedir pra IA configurar firewall', origem: 'rede-firewall-base' }))
            : null,
        ),
        h('section.cartao.cfg-bloco', { 'aria-label': 'Porta de emergência' },
          h('h2', 'Porta de emergência'),
          h('p.apoio', 'O acesso de manutenção da máquina. Trocar a porta ou origens pede sessão nova pela porta nova antes de confirmar.'),
          h('dl.no-detalhe',
            h('div', h('dt', 'Porta'), h('dd.mono', c.porta_emergencia ? String(c.porta_emergencia) : '—')),
            h('div', h('dt', 'Origens'), h('dd.mono', lista(c.emergencia_origens).map((x) => txt(x)).join(', ') || 'qualquer')),
            h('div', h('dt', 'Versão da política'), h('dd.num', c.politica_versao !== undefined ? `v${num(c.politica_versao)}` : '—')),
          ),
          h('div.acoes', ajudante
            ? botao('Alterar porta de emergência', { classe: 'pequeno', 'data-acao': 'alterar-emergencia' }, () => this.emergencia(c))
            : botaoForaDeOnda('Alterar porta de emergência', { classe: 'pequeno', acao: 'alterar-emergencia', nome: 'rede_emergencia', motivo: MOTIVO_AJUDANTE })),
          h('label.rotulo', 'Prazo para confirmar alterações (30–180 s)', prazo),
        ),
      ),
      !ajudante && somenteLeitura
        ? h('details.cartao.cfg-bloco.n4t-detalhe-tecnico', { 'data-detalhe': 'regras-firewall' },
          h('summary', `Regras de firewall (${nossas.length} nossas · ${deFora.length} externas)`),
          h('div.n4t-detalhe-corpo', regrasNossasSec, regrasForaSec))
        : [regrasNossasSec, regrasForaSec],
      barraFw.el,
    ].flat();
  }

  // ---------- Tráfego e cota ----------
  trafego({ configResp, unidades, ajudanteUnidades }) {
    const meta = obj(configResp);
    const c = cfgRede(configResp);
    const ifaces = lista(meta.interfaces_disponiveis);
    const ifaceDet = txt(meta.interface_wan_detectada);
    let contagemLigada = c.contagem_ligada !== false;

    const opIface = [['', ifaceDet ? `Automática (rota padrão · ${ifaceDet})` : 'Automática (rota padrão)']];
    for (const nome of ifaces) opIface.push([nome, nome]);
    if (c.interface_wan && !opIface.some(([v]) => v === c.interface_wan)) opIface.push([c.interface_wan, `${c.interface_wan} (configurada)`]);

    const selWan = seletor('Interface WAN monitorada', opIface, txt(c.interface_wan), { 'data-campo': 'interface_wan' });
    const intervalo = h('input.campo.num', { type: 'number', min: '5', max: '60', value: String(Number(c.intervalo_coleta_s) || 15), 'aria-label': 'Intervalo de coleta (5–60 s)', 'data-campo': 'intervalo_coleta_s' });
    const picoPiso = h('input.campo.num', { type: 'number', min: '1000', max: '100000000', step: '1000', value: String(Number(c.pico_piso_kbit) || 10000), 'aria-label': 'Piso de alerta de pico WAN (kbit/s)', 'data-campo': 'pico_piso_kbit' });

    const cotaGibAtual = c.cota_mensal_bytes ? String(Number((Number(c.cota_mensal_bytes) / 1024 ** 3).toFixed(2))) : '';
    const cotaGib = h('input.campo.num', { type: 'number', min: '1', step: '1', value: cotaGibAtual, placeholder: 'Sem limite', 'aria-label': 'Limite mensal (GiB; mínimo 1 GiB ou vazio)', 'data-campo': 'cota_mensal_gib' });
    const cotaDir = seletor('Direção contada na cota', [['saida', 'Saída (upload)'], ['entrada', 'Entrada (download)'], ['soma', 'Entrada + Saída']], txt(c.cota_direcao, 'soma'), { 'data-campo': 'cota_direcao' });
    const cotaDia = h('input.campo.num', { type: 'number', min: '1', max: '28', value: String(Number(c.cota_dia_inicio) || 1), 'aria-label': 'Dia de virada do ciclo (1–28)', 'data-campo': 'cota_dia_inicio' });
    const cotaFuso = h('input.campo.mono', { type: 'text', value: txt(c.cota_fuso, 'UTC'), 'aria-label': 'Fuso do ciclo', 'data-campo': 'cota_fuso' });
    const cotaAcaoAtual = txt(c.cota_acao) === 'limitar' ? 'limitar_pesado' : txt(c.cota_acao, 'avisar');
    const cotaAcao = seletor('Ao atingir a cota', [['avisar', 'Só avisar'], ['limitar_pesado', 'Limitar tráfego pesado (requer ajudante)']], cotaAcaoAtual, { 'data-campo': 'cota_acao' });
    const cotaLim = h('input.campo.num', { type: 'number', min: '1000', max: '100000000', value: String(Math.max(1000, Number(c.cota_limitar_kbit) || 10000)), 'aria-label': 'Velocidade após atingir a cota (kbit/s)', 'data-campo': 'cota_limitar_kbit' });

    const montarColetor = () => {
      const iv = Number(intervalo.value);
      const pp = Number(picoPiso.value);
      if (!Number.isInteger(iv) || iv < 5 || iv > 60) { avisar('Intervalo de coleta deve ser inteiro entre 5 e 60 s.', true); return null; }
      if (!Number.isInteger(pp) || pp < 1000 || pp > 100000000) { avisar('Piso de pico deve ser entre 1.000 e 100.000.000 kbit/s.', true); return null; }
      return {
        contagem_ligada: contagemLigada,
        interface_wan: selWan.value,
        intervalo_coleta_s: iv,
        pico_piso_kbit: pp,
      };
    };
    const montarCota = () => {
      const rawG = cotaGib.value.trim();
      let bytes = null;
      if (rawG !== '') {
        const b = Math.round(Number(rawG) * 1024 ** 3);
        if (!Number.isFinite(b) || b < 1073741824) { avisar('Cota mensal deve ser no mínimo 1 GiB (ou vazia).', true); return null; }
        bytes = b;
      }
      const dia = Number(cotaDia.value);
      if (!Number.isInteger(dia) || dia < 1 || dia > 28) { avisar('Dia de virada deve estar entre 1 e 28.', true); return null; }
      const lim = Number(cotaLim.value);
      if (cotaAcao.value === 'limitar_pesado' && (!bytes || !Number.isInteger(lim) || lim < 1000 || lim > KBIT_MAX)) {
        avisar('Para limitar após a cota, informe limite mensal (>= 1 GiB) e velocidade entre 1.000 e 100.000.000 kbit/s.', true);
        return null;
      }
      const corpoCota = {
        cota_mensal_bytes: bytes,
        cota_direcao: cotaDir.value,
        cota_dia_inicio: dia,
        cota_fuso: cotaFuso.value.trim() || 'UTC',
        cota_acao: cotaAcao.value,
      };
      if (cotaAcao.value === 'limitar_pesado') corpoCota.cota_limitar_kbit = lim;
      return corpoCota;
    };
    const salvarColetor = async () => {
      const p = montarColetor();
      if (!p) return false;
      return (await this.mutar('PUT', '/api/v1/config/rede', { ...p, etag_base: txt(c.etag) }, null)) !== null;
    };
    const salvarCota = async () => {
      const p = montarCota();
      if (!p) return false;
      return (await this.mutar('PUT', '/api/v1/config/rede', { ...p, etag_base: txt(c.etag) }, null)) !== null;
    };
    let sujoColetor = false;
    let sujoCota = false;
    const barraTraf = criarBarraSalvar({
      rotuloSalvar: 'Salvar alterações',
      dataAcao: 'salvar-trafego',
      aoSalvar: async () => {
        if (!sujoColetor && !sujoCota) return;
        const pCol = sujoColetor ? montarColetor() : {};
        if (!pCol) return;
        const pCota = sujoCota ? montarCota() : {};
        if (!pCota) return;
        const r = await this.mutar('PUT', '/api/v1/config/rede', { ...pCol, ...pCota, etag_base: txt(c.etag) }, null);
        if (r !== null) { sujoColetor = false; sujoCota = false; barraTraf.marcarSalvo(); }
      },
      aoDescartar: () => { sujoColetor = false; sujoCota = false; this.recarregar(); },
    });
    const marcarCol = () => { sujoColetor = true; barraTraf.marcarSujo(true); };
    const marcarCota = () => { sujoCota = true; barraTraf.marcarSujo(true); };
    for (const el of [selWan, intervalo, picoPiso]) el.addEventListener('change', marcarCol);
    for (const el of [cotaGib, cotaDir, cotaDia, cotaFuso, cotaAcao, cotaLim]) el.addEventListener('change', marcarCota);

    return [
      ...[].concat(this.usoPainel.render()),
      h('div.n4t-rede-grid',
        h('section.cartao.cfg-bloco', { 'aria-label': 'Coletor de tráfego' },
          h('div.n4t-linha',
            h('div.n4t-cab-txt', h('h2', 'Coletor de tráfego'), h('p.apoio', 'Lê /proc/net/dev sem privilégio de root e registra baldes por minuto.')),
            interruptor('Contagem de tráfego ativa', contagemLigada, async (v) => {
              contagemLigada = v;
              marcarCol();
              return true;
            }, { id: 'contagem-ligada' }),
          ),
          h('div.n4t-rede-form-grid',
            h('label.rotulo', 'Interface WAN', selWan),
            h('label.rotulo', 'Intervalo de coleta (5–60 s)', intervalo),
            h('label.rotulo', 'Piso de alerta de pico (kbit/s)', picoPiso),
          ),
          h('div.acoes', botao('Salvar coletor', { classe: 'primario pequeno', 'data-acao': 'salvar-coletor' }, async () => { if (await salvarColetor()) { sujoColetor = false; barraTraf.marcarSalvo(); } })),
        ),
        h('section.cartao.cfg-bloco', { 'aria-label': 'Cota mensal da base' },
          h('h2', 'Cota mensal da base'),
          h('p.apoio', 'Calculada sobre o tráfego da WAN no ciclo configurado. Deixe o limite vazio para desativar.'),
          h('div.n4t-rede-form-grid',
            h('label.rotulo', 'Limite mensal (GiB)', cotaGib),
            h('label.rotulo', 'Direção', cotaDir),
            h('label.rotulo', 'Dia de virada (1–28)', cotaDia),
            h('label.rotulo', 'Fuso do ciclo', cotaFuso),
            h('label.rotulo', 'Ao atingir a cota', cotaAcao),
            h('label.rotulo', 'Velocidade após cota (kbit/s)', cotaLim),
          ),
          h('div.acoes', botao('Salvar cota', { classe: 'primario pequeno', 'data-acao': 'salvar-cota' }, async () => { if (await salvarCota()) { sujoCota = false; barraTraf.marcarSalvo(); } })),
        ),
      ),
      h('section.cartao.cfg-bloco', { 'aria-label': 'Unidades monitoradas' },
        cabSecao('Unidades de serviço monitoradas', ajudanteUnidades
          ? 'Unidades systemd associadas às classes de tráfego e banda.'
          : 'Lista base de unidades configuradas; descobrir novas unidades externas depende do ajudante.'),
        tabela('Unidades monitoradas', ['Unidade', 'Classe', 'Contagem'], unidades.map((u) => h('tr',
          h('td.mono', seguro(u.unidade)),
          h('td', txt(u.classe, '—')),
          h('td', h(`span.selo${u.contagem_ligada ? '.ok' : ''}`, u.contagem_ligada ? 'ligada' : 'desligada'))))),
      ),
      barraTraf.el,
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
        const r = await this.mutar('PUT', '/api/v1/config/rede', { porta_emergencia: p, emergencia_origens_json: ori.length ? ori : ['qualquer'], etag_base: txt(c.etag) }, 'rede_emergencia');
        return r !== null;
      },
    });
  }

  // ---------- Bloqueios e escudos ----------
  bloqueios({ bloqueios, resumoBloqueios, protegidos, configResp }) {
    const meta = obj(configResp);
    const c = cfgRede(configResp);
    const res = obj(resumoBloqueios || meta.resumo_escudos);
    const somenteLeitura = (txt(c.gestao_firewall).trim() || 'somente_leitura') === 'somente_leitura';
    const ajudante = meta.ajudante === true;

    const renderTabelaBlq = () => {
      const q = this.filtroBloqueio.trim().toLowerCase();
      const filtrados = bloqueios.filter((b) => {
        if (this.filtroCamada !== 'todas' && txt(b.camada) !== this.filtroCamada) return false;
        if (q) {
          const texto = `${txt(b.cidr)} ${txt(b.motivo)} ${txt(b.origem)}`.toLowerCase();
          if (!texto.includes(q)) return false;
        }
        return true;
      });
      const totalPag = Math.max(1, Math.ceil(filtrados.length / PAGINA_REDE));
      if (this.paginaBloqueios > totalPag) this.paginaBloqueios = totalPag;
      const ini = (this.paginaBloqueios - 1) * PAGINA_REDE;
      const fim = Math.min(filtrados.length, ini + PAGINA_REDE);
      const fatia = filtrados.slice(ini, fim);
      const tab = !filtrados.length && (q || this.filtroCamada !== 'todas')
        ? h('div.n4t-vazio-cta',
          h('p.apoio', 'Nenhum bloqueio encontrado neste filtro.'),
          botao('Limpar filtro', { classe: 'pequeno', 'data-acao': 'limpar-filtro-blq' }, () => {
            this.filtroBloqueio = '';
            this.filtroCamada = 'todas';
            buscaBlq.value = '';
            this.paginaBloqueios = 1;
            limpar(tabelaBlqBox, ...renderTabelaBlq());
          }))
        : tabela('Bloqueios ativos', ['Endereço', 'Camada', 'Origem', 'Motivo', 'Até', ''], fatia.map((b) => h('tr', { 'data-bloqueio': txt(b.id) },
          h('td.mono', seguro(b.cidr)), h('td', h('span.selo', txt(b.camada))), h('td', ROTULO_ORIGEM_BLQ[txt(b.origem)] || txt(b.origem)), h('td', seguro(b.motivo)), h('td', b.expira_em ? quando(b.expira_em) : 'permanente'),
          h('td', botao('Desbloquear', { classe: 'pequeno', 'data-acao': 'desbloquear' }, () => {
            const p = prefixo(b.cidr);
            const amplo = !!p && (p.v6 ? p.bits < 48 : p.bits < 24);
            return this.mutar('DELETE', `/api/v1/config/rede/bloqueios/${enc(b.id)}`, {}, amplo ? 'rede_desbloquear_amplo' : null);
          })))));
      return [
        tab,
        barraPaginacaoRede(this.paginaBloqueios, totalPag, filtrados.length, ini, fim, (np) => {
          this.paginaBloqueios = np;
          limpar(tabelaBlqBox, ...renderTabelaBlq());
        }),
      ];
    };
    const tabelaBlqBox = h('div', ...renderTabelaBlq());

    const buscaBlq = h('input.campo', {
      type: 'search', value: this.filtroBloqueio, placeholder: 'Filtrar CIDR, motivo ou origem…',
      'aria-label': 'Filtrar bloqueios ativos', 'data-campo': 'filtro-bloqueio',
    });
    buscaBlq.addEventListener('input', () => { this.filtroBloqueio = buscaBlq.value; this.paginaBloqueios = 1; limpar(tabelaBlqBox, ...renderTabelaBlq()); });

    const l7MinAtual = Number(c.escudo_l7_por_min) || 300;
    const l7HoraAtual = Number(c.escudo_l7_por_hora) || 3000;
    const l4MinAtual = Number(c.escudo_l4_novas_por_min) || 120;
    const l7Min = h('input.campo.num', { type: 'number', min: '60', max: '60000', value: String(l7MinAtual), 'aria-label': 'Escudo L7 máximo por minuto por IP', 'data-campo': 'escudo_l7_por_min' });
    const l7Hora = h('input.campo.num', { type: 'number', min: '600', max: '1000000', value: String(l7HoraAtual), 'aria-label': 'Escudo L7 máximo por hora por IP', 'data-campo': 'escudo_l7_por_hora' });
    const l4Min = h('input.campo.num', { type: 'number', min: '5', max: '6000', value: String(l4MinAtual), 'aria-label': 'Escudo L4 novas conexões por minuto por IP', 'data-campo': 'escudo_l4_novas_por_min' });

    const salvarEscudos = async () => {
      const m7 = Number(l7Min.value);
      const h7 = Number(l7Hora.value);
      const m4 = Number(l4Min.value);
      if (!Number.isInteger(m7) || m7 < 60 || m7 > 60000) { avisar('L7 req/min deve ser entre 60 e 60.000.', true); return false; }
      if (!Number.isInteger(h7) || h7 < 600 || h7 > 1000000 || h7 < m7) { avisar('L7 req/hora deve ser entre 600 e 1.000.000 e >= req/min.', true); return false; }
      if (!Number.isInteger(m4) || m4 < 5 || m4 > 6000) { avisar('L4 conexões/min deve ser entre 5 e 6.000.', true); return false; }
      const corpoEsc = {
        escudo_l7_por_min: m7,
        escudo_l7_por_hora: h7,
        etag_base: txt(c.etag),
      };
      if (m4 !== l4MinAtual) corpoEsc.escudo_l4_novas_por_min = m4;
      const r = await this.mutar('PUT', '/api/v1/config/rede', corpoEsc, null);
      return r !== null;
    };
    const barraEsc = criarBarraSalvar({
      rotuloSalvar: 'Salvar limiares',
      dataAcao: 'salvar-escudos',
      aoSalvar: async () => { if (await salvarEscudos()) barraEsc.marcarSalvo(); },
      aoDescartar: () => this.recarregar(),
    });
    for (const el of [l7Min, l7Hora, l4Min]) el.addEventListener('input', () => barraEsc.marcarSujo(true));

    return [
      h('div.n4t-rede-resumo', { 'aria-label': 'Contadores de bloqueios e escudos' },
        cardResumo('Ativos agora', h('strong.n4t-resumo-num', num(res.bloqueios_ativos_total ?? bloqueios.length))),
        cardResumo('Manuais', h('strong.n4t-resumo-num', num(res.ativos_manual ?? bloqueios.filter((b) => b.origem === 'manual').length))),
        cardResumo('Auto L7', h('strong.n4t-resumo-num', num(res.ativos_auto_l7 ?? 0))),
        cardResumo('Auto L4', h('strong.n4t-resumo-num', num(res.ativos_auto_l4 ?? 0))),
        cardResumo('Eventos 24 h', h('strong.n4t-resumo-num', num(res.eventos_escudo_24h ?? 0))),
      ),
      h('section.cartao.cfg-bloco', { 'aria-label': 'Bloqueios ativos' },
        cabSecao('Bloqueios ativos', 'Manuais e automáticos dos escudos. Amplo, permanente, privado ou acima de 7 dias pede Nível 3.',
          botao('Bloquear endereço', { classe: 'primario pequeno', icone: 'novo', 'data-acao': 'bloquear' }, () => this.bloquear(somenteLeitura))),
        h('div.n4t-rede-barra-filtros',
          buscaBlq,
          segmentos('Filtrar por camada', [['todas', 'Todas'], ['l7', 'L7'], ['l4', 'L4'], ['ambas', 'Ambas']], this.filtroCamada, (v) => { this.filtroCamada = v; this.paginaBloqueios = 1; limpar(tabelaBlqBox, ...renderTabelaBlq()); }, 'filtro-camada-blq')),
        tabelaBlqBox,
      ),
      h('section.cartao.cfg-bloco', { 'aria-label': 'Proteções' },
        cabSecao('Proteções', 'Endereços que nenhum bloqueio cobre (encerra os bloqueios que já os cobrem).',
          botao('Proteger endereço', { classe: 'pequeno', icone: 'novo', 'data-acao': 'proteger' }, () => this.proteger())),
        tabela('Proteções', ['Endereço', 'Motivo', ''], protegidos.map((p) => h('tr', { 'data-protegido': txt(p.id || p.cidr) },
          h('td.mono', seguro(p.cidr)), h('td', seguro(p.motivo)),
          h('td', botao('Remover', { classe: 'perigo pequeno', 'data-acao': 'remover-protecao' }, () => this.mutar('DELETE', `/api/v1/config/rede/protegidos?id=${enc(p.id)}`, {})))))),
      ),
      h('section.cartao.cfg-bloco', { 'aria-label': 'Escudos' },
        h('h2', 'Escudos automáticos'),
        h('p.apoio', 'Observar registra eventos sem bloquear. Ligado (Nível 3): Escudo Web L7 bloqueia na borda HTTP a partir de 15 min (dobra até 24 h em reincidência); Escudo L4 (10 min) atua no firewall quando o ajudante estiver ligado.'),
        h('div.n4t-rede-grid',
          h('label.rotulo', 'Escudo de pedidos web (L7 · ativo no servidor)', segmentos('Escudo L7', ESCUDO, txt(c.escudo_l7, 'desligado'), (v) => this.mutar('PUT', '/api/v1/config/rede', { escudo_l7: v, etag_base: txt(c.etag) }, v === 'ligado' ? 'rede_escudo_ligar' : null), 'escudo-l7')),
          h('label.rotulo', ajudante ? 'Escudo de conexões (L4)' : 'Escudo de conexões (L4 · aguarda ajudante)', segmentos('Escudo L4', ESCUDO, txt(c.escudo_l4, 'desligado'), (v) => this.mutar('PUT', '/api/v1/config/rede', { escudo_l4: v, etag_base: txt(c.etag) }, v === 'ligado' ? 'rede_escudo_ligar' : null), 'escudo-l4')),
        ),
        h('div.n4t-rede-form-grid',
          h('label.rotulo', 'L7 · req/min por IP (60–60.000)', l7Min),
          h('label.rotulo', 'L7 · req/hora por IP (600–1.000.000)', l7Hora),
          h('label.rotulo', 'L4 · novas conexões/min (5–6.000)', l4Min),
        ),
      ),
      barraEsc.el,
    ];
  }

  bloquear(somenteLeitura = false) {
    let camada = somenteLeitura ? 'l7' : 'ambas';
    const cidr = h('input.campo.mono', { type: 'text', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Endereço ou faixa (CIDR)', placeholder: '203.0.113.7/32' });
    const motivo = h('input.campo', { type: 'text', autocomplete: 'off', maxlength: '200', 'aria-label': 'Motivo' });
    const dias = h('input.campo', { type: 'number', min: '0', max: '365', value: '1', 'aria-label': 'Dias (0 = permanente)' });
    dialogoForm({
      titulo: 'Bloquear endereço',
      rotuloOk: 'Bloquear',
      corpo: [
        somenteLeitura ? h('p.apoio', 'Gestão do firewall em Só leitura: selecione Web (L7) para aplicar imediatamente na borda HTTP.') : null,
        h('label.rotulo', 'Endereço (CIDR)', cidr), h('label.rotulo', 'Motivo', motivo),
        h('label.rotulo', 'Camada', segmentos('Camada', [['l7', 'Pedidos web (L7)'], ['l4', 'Conexões (L4)'], ['ambas', 'Ambas']], camada, (v) => { camada = v; }, 'camada')),
        h('label.rotulo', 'Duração em dias (0 = permanente)', dias),
      ].filter(Boolean),
      enviar: async () => {
        const p = prefixo(cidr.value);
        if (!p) throw 'Use o formato endereço/prefixo.';
        if (p.v6 ? p.bits < 16 || p.bits > 128 : p.bits < 8 || p.bits > 32) throw 'Prefixo fora do limite (IPv4 /8 a /32, IPv6 /16 a /128).';
        const d = Number(dias.value);
        if (!Number.isFinite(d) || d < 0 || d > 365) throw 'Duração de 0 a 365 dias.';
        const duracaoS = d ? Math.max(60, Math.round(d * 86400) - (d === 7 ? 60 : 0)) : 0;
        const corpo = { cidr: cidr.value.trim(), camada, motivo: motivo.value.trim(), expira_em: duracaoS ? Math.floor(Date.now() / 1000) + duracaoS : undefined };
        const n3 = bloqueioPedeNivel3(corpo.cidr, d) ? 'rede_bloqueio_amplo' : null;
        const r = await this.mutar('POST', '/api/v1/config/rede/bloqueios', corpo, n3, {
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
    const somaEl = h('div.n4t-rede-soma');
    const campos = CLASSES.map((k) => {
      const x = obj(atual.get(k));
      return {
        k,
        g: h('input.campo.num', { type: 'number', min: k === 'interativo' ? String(piso) : '0', max: '100', value: String(Number(x.garantia_pct) || 0), 'aria-label': `Garantia de ${k} (%)`, 'data-garantia': k }),
        t: h('input.campo.num', { type: 'number', min: '1', max: '100', value: String(Number(x.teto_pct) || 100), 'aria-label': `Teto de ${k} (%)`, 'data-teto': k }),
      };
    });
    const atualizarSoma = () => {
      const total = campos.reduce((acc, c) => acc + (Number(c.g.value) || 0), 0);
      const inter = Number(campos[0].g.value) || 0;
      const invalido = total > 100 || inter < piso;
      somaEl.setAttribute('data-estado', invalido ? 'erro' : 'ok');
      limpar(somaEl,
        h('span', `Soma das garantias: `, h('strong.num', `${total}%`), ' / 100%'),
        h('span', inter < piso ? `Interativo precisa de pelo menos ${piso}%.` : (total > 100 ? 'Passou de 100%.' : `Livre para empréstimo: ${100 - total}%`)));
    };
    for (const c of campos) c.g.addEventListener('input', atualizarSoma);
    atualizarSoma();

    return [
      h('section.cartao.cfg-bloco', { 'aria-label': 'Classes de banda' },
        h('h2', 'Classes fixas'),
        h('p.apoio', `A soma das garantias fica em até 100% e o interativo nunca abaixo de ${piso}%. Aplicar é em duas fases, com Nível 3.`),
        tabela('Classes de banda', ['Classe', 'Garantia %', 'Teto %'], campos.map((c) => h('tr', h('td', c.k), h('td', c.g), h('td', c.t)))),
        somaEl,
        // Portas e banda: c11_rede.rs porta_criar/porta_remover/classes_gravar respondem 501
        // `rede.duas_fases_sem_ajudante` (a Fase 2 é do ajudante): desligado com o motivo (Leo).
        h('div.acoes', botaoForaDeOnda('Aplicar classes', { classe: 'primario pequeno', acao: 'aplicar-classes', nome: 'rede_banda_classes', motivo: MOTIVO_AJUDANTE })),
      ),
      h('section.cartao.cfg-bloco', { 'aria-label': 'Limites por item' },
        cabSecao('Limites e cotas por item', `Até 64 itens (${limites.length} agora). Nunca na classe interativo nem na porta de emergência.`,
          limites.length < 64 ? botao('Novo limite', { classe: 'pequeno', icone: 'novo', 'data-acao': 'novo-limite' }, () => this.abrirLimite()) : null),
        h('p.apoio', 'O limite fica gravado na hora; passa a valer no tráfego quando o ajudante da máquina estiver ligado.'),
        tabela('Limites por item', ['Tipo', 'Item', 'Classe', 'Teto saída/entrada', 'Cota no mês', ''], limites.map((l) => h('tr', { 'data-limite': txt(l.id) },
          h('td', txt(l.alvo_tipo)), h('td.mono', seguro(l.alvo_ref)), h('td', txt(l.classe)),
          h('td.num', `${l.teto_saida_kbit ? num(l.teto_saida_kbit) : '—'} / ${l.teto_entrada_kbit ? num(l.teto_entrada_kbit) : '—'} kbit/s`),
          h('td.num', l.cota_mensal_bytes ? `${bytesCurto(l.cota_mensal_bytes)} (${l.cota_acao === 'limitar' ? 'limita' : 'avisa'})` : '—'),
          h('td', h('div.acoes',
            botao('Editar', { classe: 'pequeno fantasma', 'data-acao': 'editar-limite' }, () => this.abrirLimite(l)),
            botao('Remover', { classe: 'perigo pequeno', 'data-acao': 'remover-limite' }, () => this.removerLimite(l))))))),
      ),
    ];
  }

  abrirLimite(existente = null) {
    let cotaAcao = existente ? txt(existente.cota_acao, 'avisar') : 'avisar';
    const tipo = seletor('Tipo do item', ALVOS_LIMITE, existente ? txt(existente.alvo_tipo, 'app') : 'app', { 'data-campo': 'alvo_tipo' });
    const ref = h('input.campo.mono', { type: 'text', autocomplete: 'off', spellcheck: 'false', maxlength: '128', value: existente ? txt(existente.alvo_ref) : '', 'aria-label': 'Item', placeholder: 'achados', 'data-campo': 'alvo_ref' });
    const classe = seletor('Classe', CLASSES_LIMITE.map((c) => [c, c]), existente ? txt(existente.classe, 'servicos') : 'servicos', { 'data-campo': 'classe' });
    const campoNum = (rotulo, campo, valor = '', extra = {}) => h('input.campo.num', { type: 'number', min: '0', value: valor, 'aria-label': rotulo, 'data-campo': campo, ...extra });
    const ts = campoNum('Teto de saída (kbit/s)', 'teto_saida', existente && existente.teto_saida_kbit ? String(existente.teto_saida_kbit) : '');
    const te = campoNum('Teto de entrada (kbit/s)', 'teto_entrada', existente && existente.teto_entrada_kbit ? String(existente.teto_entrada_kbit) : '');
    const cotaVal = existente && existente.cota_mensal_bytes ? String(Number((Number(existente.cota_mensal_bytes) / 1024 ** 3).toFixed(2))) : '';
    const cota = campoNum('Cota no mês (GiB)', 'cota_gib', cotaVal, { step: '0.1' });
    const lim = campoNum('Velocidade depois da cota (kbit/s)', 'cota_limitar', existente && existente.cota_limitar_kbit ? String(existente.cota_limitar_kbit) : '');
    dialogoForm({
      titulo: existente ? 'Editar limite por item' : 'Novo limite por item',
      rotuloOk: existente ? 'Atualizar limite' : 'Gravar limite',
      corpo: [
        h('label.rotulo', 'Tipo', tipo), h('label.rotulo', 'Item', ref), h('label.rotulo', 'Classe', classe),
        h('label.rotulo', 'Teto de saída (kbit/s)', ts), h('label.rotulo', 'Teto de entrada (kbit/s)', te),
        h('label.rotulo', 'Cota no mês (GiB)', cota),
        h('label.rotulo', 'Ao passar da cota', segmentos('Ao passar da cota', [['avisar', 'Só avisar'], ['limitar', 'Limitar']], cotaAcao, (v) => { cotaAcao = v; }, 'cota-acao')),
        h('label.rotulo', 'Velocidade depois da cota (kbit/s)', lim),
      ],
      enviar: async () => {
        const corpo = corpoLimite({ alvo_tipo: tipo.value, alvo_ref: ref.value, classe: classe.value, teto_saida: ts.value, teto_entrada: te.value, cota_gib: cota.value, cota_acao: cotaAcao, cota_limitar: lim.value });
        const metodo = existente ? 'PATCH' : 'POST';
        const url = existente ? `${ROTA_LIMITES}?id=${enc(txt(existente.id))}` : ROTA_LIMITES;
        return (await this.mutar(metodo, url, corpo, null)) !== null;
      },
    });
  }

  novoLimite() {
    return this.abrirLimite(null);
  }

  async removerLimite(l) {
    const ok = await confirmarDestrutivo({ titulo: 'Remover este limite?', texto: `O item ${txt(l.alvo_ref)} volta a seguir só a classe ${txt(l.classe)}.`, rotuloOk: 'Remover limite' });
    if (!ok) return;
    await this.mutar('DELETE', `${ROTA_LIMITES}?id=${enc(txt(l.id))}`, {}, null);
  }

  // ---------- Exposição e conexões ----------
  exposicao({ exposicao, conexoes, fonteConexoes, truncado }) {
    const e = obj(exposicao);
    const itens = lista(e.itens);
    const expostosCount = e.total_expostos ?? itens.filter((x) => ['exposto', 'exposto_por_conteiner'].includes(x.classificacao)).length;
    const novosCount = lista(e.novos).length || itens.filter((x) => x.novo || x.diferenca === 'novo' || x.diferenca === 'nova').length;

    const renderTabelaExp = () => {
      const itensVis = itens.filter((x) => {
        if (this.filtroExposicao === 'expostos') return ['exposto', 'exposto_por_conteiner'].includes(x.classificacao);
        if (this.filtroExposicao === 'novos') return x.novo || x.diferenca === 'novo' || x.diferenca === 'nova';
        return true;
      });
      return tabela('Itens expostos', ['Porta', 'Endereço', 'Classificação', 'Processo', 'Mudança', ''], itensVis.map((x) => h('tr', { 'data-exposto': `${txt(x.proto)}-${txt(x.porta)}` },
        h('td.mono', `${txt(x.proto)} ${txt(x.porta)}`), h('td.mono', seguro(x.endereco)), h('td', seloEstado(x.classificacao)), h('td', seguro(x.processo, '—')), h('td', txt(x.diferenca, '—')),
        h('td', ['exposto', 'exposto_por_conteiner'].includes(x.classificacao)
          ? h('div.acoes',
            botaoForaDeOnda('Fechar exposição', { classe: 'perigo pequeno', acao: 'fechar-exposicao', nome: 'rede_fechar_exposicao', motivo: MOTIVO_AJUDANTE }),
            botaoPedirIa(() => pedidoFecharExposicao(x), { rotulo: 'Auditar / fechar com IA', origem: 'rede-exposicao' }))
          : null))));
    };
    const tabelaExpBox = h('div', renderTabelaExp());

    const temProcessoCon = conexoes.some((c) => txt(c.processo).trim());
    const renderTabelaCon = () => {
      const q = this.filtroConexao.trim().toLowerCase();
      const conFiltradas = conexoes.filter((c) => {
        if (this.filtroEstadoConexao !== 'todos' && txt(c.estado).toUpperCase() !== this.filtroEstadoConexao) return false;
        if (q) {
          const texto = `${txt(c.proto)} ${txt(c.local)} ${txt(c.remoto)} ${txt(c.processo)}`.toLowerCase();
          if (!texto.includes(q)) return false;
        }
        return true;
      });
      if (!conFiltradas.length) {
        return [h('div.n4t-vazio-cta',
          h('p.apoio', 'Nenhuma conexão ativa encontrada neste filtro.'),
          botao('Limpar filtro', { classe: 'pequeno', 'data-acao': 'limpar-filtro-con' }, () => {
            this.filtroConexao = '';
            this.filtroEstadoConexao = 'todos';
            buscaCon.value = '';
            this.paginaConexoes = 1;
            limpar(tabelaConBox, ...renderTabelaCon());
          }))];
      }
      const totalPag = Math.max(1, Math.ceil(conFiltradas.length / PAGINA_REDE));
      if (this.paginaConexoes > totalPag) this.paginaConexoes = totalPag;
      const ini = (this.paginaConexoes - 1) * PAGINA_REDE;
      const fim = Math.min(conFiltradas.length, ini + PAGINA_REDE);
      const fatia = conFiltradas.slice(ini, fim);
      const cols = temProcessoCon ? ['Proto', 'Local', 'Remoto', 'Estado', 'Processo'] : ['Proto', 'Local', 'Remoto', 'Estado'];
      const tab = tabela('Conexões', cols, fatia.map((c) => h('tr',
        h('td', txt(c.proto)), h('td.mono', seguro(c.local)), h('td.mono', seguro(c.remoto)), h('td', txt(c.estado)),
        temProcessoCon ? h('td', seguro(c.processo, '—')) : null)));
      tab.classList.add('n4t-tabela-rolavel');
      return [
        tab,
        barraPaginacaoRede(this.paginaConexoes, totalPag, conFiltradas.length, ini, fim, (np) => {
          this.paginaConexoes = np;
          limpar(tabelaConBox, ...renderTabelaCon());
        }),
      ];
    };
    const tabelaConBox = h('div', ...renderTabelaCon());

    const buscaCon = h('input.campo', {
      type: 'search', value: this.filtroConexao, placeholder: 'Buscar porta, IP ou processo…',
      'aria-label': 'Filtrar conexões ativas', 'data-campo': 'filtro-conexao',
    });
    buscaCon.addEventListener('input', () => { this.filtroConexao = buscaCon.value; this.paginaConexoes = 1; limpar(tabelaConBox, ...renderTabelaCon()); });

    return [
      h('div.n4t-rede-resumo', { 'aria-label': 'Resumo da exposição' },
        cardResumo('Portas em escuta', h('strong.n4t-resumo-num', num(e.total_itens ?? itens.length))),
        cardResumo('Fora do laço', h('strong.n4t-resumo-num', num(expostosCount))),
        cardResumo('Novas', h('strong.n4t-resumo-num', num(novosCount))),
        cardResumo('Fonte conexões', h('span.selo.mono', fonteConexoes || 'indisponivel'), truncado ? 'Lista truncada em 2.000' : `${num(conexoes.length)} conexões`),
      ),
      h('section.cartao.cfg-bloco', { 'aria-label': 'Auditoria de exposição' },
        cabSecao('Exposição', `Última auditoria: ${quando(e.verificado_em)}.`,
          h('div.acoes',
            botao('Verificar agora', { classe: 'pequeno', icone: 'recarregar', 'data-acao': 'verificar-exposicao' }, async () => {
              try { await mudar('POST', '/api/v1/rede/exposicao/verificar', {}); avisar('Auditoria feita.'); this.recarregar(); } catch (err) { avisar(textoErro(err), true); }
            }),
            botaoPedirIa(() => 'Monte ou revise uma rotina automática diária de segurança no CorpPane (ronda de portas expostas, revisão da Borda/Access/TLS e triagem do Escudo L7), propondo as melhorias sem aplicar mudanças em produção sem meu ok.', { rotulo: 'Sugerir rotina de segurança', origem: 'rede-rotina-seguranca' }))),
        e.firewall_conferido === false ? h('p.apoio', 'Mostra o que escuta fora de 127.0.0.1. Fechar portas direto pelo firewall depende do ajudante; use "Auditar / fechar com IA" para investigar o processo e propor o fechamento seguro.') : null,
        h('div.n4t-rede-barra-filtros',
          segmentos('Filtrar itens expostos', [['todas', 'Todas'], ['expostos', 'Expostas'], ['novos', 'Novas']], this.filtroExposicao, (v) => { this.filtroExposicao = v; limpar(tabelaExpBox, renderTabelaExp()); }, 'filtro-exposicao')),
        tabelaExpBox,
      ),
      h('section.cartao.cfg-bloco', { 'aria-label': 'Conexões' },
        cabSecao('Conexões agora',
          this.conexoesCompleto ? 'IPs completos exibidos (leitura registrada no log de auditoria).' : 'Endereço remoto mascarado em /24 ou /48.',
          botao(this.conexoesCompleto ? 'Mascarar IPs' : 'Mostrar IPs completos', { classe: 'pequeno', 'data-acao': 'conexoes-completo' }, () => {
            this.conexoesCompleto = !this.conexoesCompleto;
            this.paginaConexoes = 1;
            this.recarregar();
          })),
        h('div.n4t-rede-barra-filtros',
          buscaCon,
          segmentos('Filtrar estado', [['todos', 'Todos'], ['LISTEN', 'LISTEN'], ['ESTAB', 'ESTAB'], ['TIME_WAIT', 'TIME_WAIT'], ['UNCONN', 'UDP'], ['CLOSE_WAIT', 'CLOSE_WAIT']], this.filtroEstadoConexao, (v) => { this.filtroEstadoConexao = v; this.paginaConexoes = 1; limpar(tabelaConBox, ...renderTabelaCon()); }, 'filtro-estado-con')),
        tabelaConBox,
      ),
    ];
  }

  // ---------- Versões ----------
  versoes(d) {
    const dados = obj(d);
    const vs = lista(dados.versoes);
    const aud = lista(dados.auditoria);
    const blocoPolitica = vs.length
      ? h('section.cartao.cfg-bloco', { 'aria-label': 'Versões da política' },
        cabSecao('Versões da política do firewall', dados.versao_aplicada !== undefined ? `Versão aplicada atualmente: v${num(dados.versao_aplicada)}.` : 'Histórico imutável das políticas de rede.'),
        tabela('Versões da política', ['Versão', 'Resumo', 'Motivo', 'Quem', 'Quando', ''], vs.slice(0, 50).map((v) => h('tr', { 'data-versao': txt(v.versao) },
          h('td.num', `v${txt(v.versao)}`),
          h('td.mono', { title: txt(v.hash) }, txt(v.hash).slice(0, 12)),
          h('td', seguro(v.motivo, '—')),
          h('td', seguro(v.quem || v.autor, '—')),
          h('td', quando(v.quando || v.criado_em)),
          h('td', v.aplicada ? h('span.selo.ok', 'aplicada') : null)))))
      : h('section.cartao.cfg-bloco', { 'aria-label': 'Versões da política' },
        cabSecao('Versões da política do firewall', `Política atual: v${num(dados.versao_aplicada ?? 0)} (${ROTULO_GESTAO[txt(dados.gestao_firewall)] || 'Só leitura'}).`),
        h('p.apoio', 'Versões imutáveis de política são gravadas em mudanças em duas fases no firewall do kernel (UFW / tabela própria com ajudante ligado). As alterações de escudos, borda, coletor e bloqueios aparecem no histórico abaixo.'));
    const blocoAud = aud.length
      ? h('section.cartao.cfg-bloco', { 'aria-label': 'Histórico de alterações de rede' },
        cabSecao('Histórico de alterações de rede', `${aud.length} registro(s) recente(s) gravados na auditoria.`),
        tabela('Histórico de alterações de rede', ['Quando', 'Ação', 'Alvo', 'Detalhe', 'Quem'], aud.slice(0, 50).map((a) => h('tr', { 'data-auditoria-rede': txt(a.id) },
          h('td', quando(a.quando)),
          h('td', h('span.selo', seguro(a.acao, '—'))),
          h('td.mono', seguro(a.alvo, '—')),
          h('td', seguro(a.detalhe, '—')),
          h('td', seguro(a.quem, '—'))))))
      : (!vs.length ? vazioN4('Nenhuma alteração registrada ainda', 'Qualquer mudança em Escudos, Borda, Bloqueios, Prazo ou Política de firewall aparece aqui.') : null);
    return [blocoPolitica, blocoAud].filter(Boolean);
  }
}
