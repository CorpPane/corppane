// Leo: login das CLIs dos agentes nas máquinas (GitHub e Cloudflare Wrangler).
// - Faixa no topo de #casca enquanto alguma máquina tem o login pendente (mesmo padrão da faixa de
//   cota): lê `ultimo_estado.logins_cli` de `GET /api/v1/nos`, que o nó manda a cada 30 s.
// - Blocos "GitHub nas máquinas" e "Cloudflare (wrangler) nas máquinas" de Config › Agentes: estado
//   por máquina e o botão que entra com um item do cofre. O token nunca passa por esta tela: o
//   servidor abre o item e o nó o puxa pelo canal dele.

import { h, botao, limpar } from '../dom.js';
import { estado, ouvir, ehSoApps, logado, emitir, rotuloNo } from '../estado.js';
import { avisar } from '../dialogos.js';
import { txt } from '../util.js';
import { carregarCssN4, ler, mudar, textoErro, enc, tabela, seloEstado, cabSecao } from './n4t-comum.js';

const INTERVALO_MS = 60_000;
export const ITEM_PADRAO = 'GITHUB_TOKEN';
export const ITEM_PADRAO_WRANGLER = 'CLOUDFLARE_API_TOKEN';
const NOME_CLI = { github: 'GitHub', wrangler: 'Cloudflare (wrangler)' };
const ROT_MOTIVO = {
  sem_login: 'sem login',
  sem_escopo_repo: 'token sem escopo repo',
  git_sem_credencial: 'git sem credencial',
};
const ROT_FALHA = {
  gh_ausente: 'o gh não está instalado nessa máquina',
  gh_recusou_token: 'o GitHub recusou o token',
  token_sem_escopo: 'o token não tem os escopos repo e read:org',
  setup_git_falhou: 'o gh auth setup-git falhou',
  wrangler_ausente: 'o wrangler não está instalado nessa máquina',
  wrangler_recusou_token: 'a Cloudflare recusou o token',
  wrangler_indisponivel: 'não deu para validar o token na Cloudflare agora',
  interno: 'falha interna no nó',
};

const nomeCli = (cli) => NOME_CLI[cli] || txt(cli);

/** Bloco `logins_cli` do retrato do nó (ou null, se o motor ainda não manda). */
function blocoDoNo(n) {
  const e = n && n.ultimo_estado && typeof n.ultimo_estado === 'object' ? n.ultimo_estado : null;
  const b = e && e.logins_cli && typeof e.logins_cli === 'object' ? e.logins_cli : null;
  return b && Array.isArray(b.clis) ? b : null;
}

/** Pendências de login de CLI nas máquinas: `[{ no, nome, cli, motivo, conta }]`. */
export function pendenciasDosNos(nos) {
  const saida = [];
  for (const n of Array.isArray(nos) ? nos : []) {
    if (!n || n.estado === 'revogado') continue;
    const b = blocoDoNo(n);
    if (!b) continue;
    for (const c of b.clis) {
      if (!c || c.estado !== 'pendente') continue;
      saida.push({ no: txt(n.no), nome: rotuloNo(n) || txt(n.no), cli: txt(c.cli), motivo: txt(c.motivo), conta: txt(c.conta) });
    }
  }
  return saida;
}

function cliDosNos(nos, cli) {
  return (Array.isArray(nos) ? nos : []).filter((n) => n && n.estado !== 'revogado' && n.ultimo_estado).map((n) => {
    const b = blocoDoNo(n);
    const c = b ? b.clis.find((x) => x && x.cli === cli) : null;
    return {
      no: txt(n.no),
      nome: rotuloNo(n) || txt(n.no),
      conectado: n.estado_conexao === 'conectado',
      suporta: !!b,
      estado: c ? txt(c.estado) : (b ? 'nao_conferido' : 'motor_antigo'),
      motivo: c ? txt(c.motivo) : '',
      conta: c ? txt(c.conta) : '',
    };
  });
}

/** Estado do GitHub por máquina: `[{ no, nome, conectado, suporta, estado, motivo, conta }]`. */
export function githubDosNos(nos) {
  return cliDosNos(nos, 'github');
}

/** Estado do Cloudflare (wrangler) por máquina. */
export function wranglerDosNos(nos) {
  return cliDosNos(nos, 'wrangler');
}

/** Passo do guia feito: ao menos uma máquina com o GitHub ok e nenhuma pendente. */
export function githubPronto(nos) {
  const g = githubDosNos(nos);
  return g.some((x) => x.estado === 'ok') && !g.some((x) => x.estado === 'pendente');
}

/** Título curto de uma pendência (o mesmo do sino). */
export function textoPendencia(p) {
  const nome = nomeCli(p.cli);
  if (p.cli === 'github' && p.motivo === 'sem_escopo_repo') return `Token do GitHub sem escopo repo no nó ${p.nome}`;
  if (p.cli === 'github' && p.motivo === 'git_sem_credencial') return `Git sem credencial do GitHub no nó ${p.nome}`;
  return `Login do ${nome} pendente no nó ${p.nome}`;
}

/** Texto da resposta da rota de login, para o aviso da tela. */
export function textoResultado(r, nome) {
  const d = r && typeof r === 'object' ? r : {};
  const label = nomeCli(d.cli || 'github');
  if (d.feito === true) return { erro: false, texto: `${label} ligado em ${nome}${d.conta ? ` como ${txt(d.conta)}` : ''}.` };
  if (d.falha) return { erro: true, texto: `Não ligou em ${nome}: ${ROT_FALHA[d.falha] || txt(d.falha)}.` };
  if (d.motivo) return { erro: true, texto: `Entrou, mas ainda falta em ${nome}: ${ROT_MOTIVO[d.motivo] || txt(d.motivo)}.` };
  return { erro: true, texto: `Não deu para confirmar o login em ${nome}.` };
}

// ---------------------------------------------------------------------------
// Faixa
// ---------------------------------------------------------------------------

let nosVistos = null; // última lista lida (null = ainda não leu; usa estado.nos)
let el = null;
let timer = null;
let ligada = false;
let soltar = [];
let desenhado = '';

const podeVer = () => logado() && !ehSoApps() && !!estado.eu && estado.eu.tipo_ator === 'pessoa';

async function consultar() {
  if (!podeVer()) { desenhar(); return; }
  try {
    const { dados } = await ler('/api/v1/nos');
    if (dados && Array.isArray(dados.nos)) { nosVistos = dados.nos; desenhar(); }
  } catch (e) {
    if (e && (e.status === 403 || e.status === 404 || e.status === 501)) desligar();
  }
}

function desligar() {
  if (timer) clearInterval(timer);
  timer = null;
  ligada = false;
  for (const f of soltar) f();
  soltar = [];
  nosVistos = null;
  desenhar();
}

export function ligarFaixaLoginCli() {
  if (!podeVer()) return;
  carregarCssN4();
  if (!ligada) {
    ligada = true;
    soltar = [
      ouvir('nos-lista', () => { nosVistos = null; desenhar(); }),
      ouvir('n4t-evento', (ev) => { if (ev && ev.nome === 'aviso.criado') consultar(); }),
      ouvir('estado-limpo', () => desligar()),
      ouvir('tela-visivel', () => consultar()),
    ];
    timer = setInterval(() => {
      if (typeof document !== 'undefined' && document.hidden) return;
      consultar();
    }, INTERVALO_MS);
  }
  desenhar();
}

function garantirEl() {
  if (el && el.isConnected) return el;
  const casca = document.getElementById('casca') || document.body;
  el = h('div.n4t-faixa-login-cli', { id: 'n4t-faixa-login-cli', role: 'status', 'aria-live': 'polite', hidden: true });
  const antes = document.getElementById('n4t-faixa-cota') || document.getElementById('n4t-faixa-rede');
  if (antes && antes.parentNode === casca) antes.after(el);
  else casca.prepend(el);
  return el;
}

function desenhar() {
  if (typeof document === 'undefined') return;
  const alvo = garantirEl();
  const pend = podeVer() ? pendenciasDosNos(nosVistos || estado.nos) : [];
  if (!pend.length) {
    alvo.hidden = true;
    limpar(alvo);
    desenhado = '';
    return;
  }
  const sig = pend.map((p) => `${p.no}|${p.cli}|${p.motivo}`).join(';');
  if (sig === desenhado) { alvo.hidden = false; return; }
  desenhado = sig;
  const resto = pend.length > 1 ? ` (e mais ${pend.length - 1})` : '';
  const impacto = pend[0].cli === 'wrangler'
    ? 'Os agentes não conseguem publicar na Cloudflare até alguém entrar.'
    : pend[0].cli === 'github'
      ? 'Os agentes não conseguem clonar nem dar push até alguém entrar.'
      : 'Os agentes ficam bloqueados nessa ferramenta até alguém entrar.';
  limpar(alvo,
    h('div.n4t-faixa-login-cli-linha',
      h('strong', `${textoPendencia(pend[0])}${resto}.`),
      h('span', impacto),
      botao('Resolver', { classe: 'pequeno', 'data-acao': 'resolver-login-cli' }, () => emitir('navegar', { vista: 'config', subvista: 'agentes' })),
    ),
  );
  alvo.hidden = false;
}

// ---------------------------------------------------------------------------
// Blocos de CLI nas máquinas (Config › Agentes)
// ---------------------------------------------------------------------------

const emAndamento = new Set();

function blocoCli({
  cli,
  itemPadrao,
  titulo,
  resumo,
  passos,
  legendaTabela,
  semInstalacao,
  aoMudar,
  nos = nosVistos || estado.nos,
  admin = false,
  eu = estado.eu,
}) {
  const pessoa = eu && eu.pessoa;
  const lista = cliDosNos(nos, cli);
  const campo = h('input.mono', {
    type: 'text',
    value: itemPadrao,
    'data-campo': `item-cofre-${cli}`,
    'aria-label': 'Nome do item do cofre',
    autocomplete: 'off',
    spellcheck: 'false',
  });
  const linhas = lista.map((g) => {
    const n = (Array.isArray(nos) ? nos : []).find((x) => x && x.no === g.no) || {};
    const pode = admin || (pessoa && n.dono === pessoa);
    const selo = g.estado === 'pendente' ? seloEstado(ROT_MOTIVO[g.motivo] ? 'reautenticar' : 'erro')
      : g.estado === 'motor_antigo' || g.estado === 'nao_conferido' ? seloEstado('desligado') : seloEstado(g.estado);
    const detalhe = g.estado === 'pendente' ? (ROT_MOTIVO[g.motivo] || g.motivo)
      : g.estado === 'motor_antigo' ? 'motor sem conferência (atualize o nó)'
        : g.estado === 'nao_conferido' ? 'ainda não conferido'
          : g.estado === 'nao_instalada' ? semInstalacao : '';
    const chave = `${cli}:${g.no}`;
    const ocupado = emAndamento.has(chave);
    const acao = pode && g.suporta && g.conectado
      ? botao(ocupado ? 'Entrando…' : (g.estado === 'ok' ? 'Entrar de novo' : 'Entrar com o token do cofre'), {
        classe: g.estado === 'pendente' ? 'primario pequeno' : 'pequeno',
        'data-acao': `entrar-${cli}`,
        disabled: ocupado,
      }, () => entrar(cli, itemPadrao, g, campo.value, aoMudar))
      : null;
    return h('tr', { [`data-no-${cli}`]: g.no, [`data-estado-${cli}`]: g.estado },
      h('td', h('strong', g.nome)),
      h('td', selo, detalhe ? [' ', h('span.apoio', detalhe)] : null),
      h('td', g.conta ? h('span.mono', g.conta) : '—'),
      h('td', acao));
  });
  return h('section.cartao.cfg-bloco', { 'aria-label': titulo, 'data-bloco': `${cli}-maquinas` },
    cabSecao(titulo, resumo),
    h('ol.apoio.n4t-guia-github', ...passos.map((p) => h('li', p))),
    h('div.acoes',
      h('label.rotulo', 'Nome do item no cofre', campo),
      botao('Abrir Conexões › Chaves', { classe: 'pequeno', 'data-acao': 'abrir-chaves-cofre' }, () => emitir('navegar', { vista: 'conexoes', subvista: 'chaves' }))),
    lista.length
      ? tabela(legendaTabela, ['Máquina', 'Estado', 'Conta', ''], linhas)
      : h('p.apoio', 'Nenhuma máquina ao teu alcance.'));
}

/** Seção "GitHub nas máquinas" de Config › Agentes. `aoMudar` redesenha o painel. */
export function blocoGithub({ aoMudar, nos = nosVistos || estado.nos, admin = false, eu = estado.eu } = {}) {
  return blocoCli({
    cli: 'github',
    itemPadrao: ITEM_PADRAO,
    titulo: 'GitHub nas máquinas',
    resumo: 'Os agentes usam o gh e o git de cada máquina, como o usuário que roda os agentes. Sem login, clone e push por https falham.',
    passos: [
      'No GitHub, crie um token: clássico com os escopos repo e read:org, ou de granularidade fina com acesso aos repositórios.',
      'Grave o token no cofre (Conexões › Chaves) na tua conta pessoal (ou com uso "processo"). Não cole o token no chat.',
      'Clique em entrar na máquina: o servidor abre o item, o nó entra com gh auth login pela entrada padrão e liga o git (gh auth setup-git).',
    ],
    legendaTabela: 'GitHub por máquina',
    semInstalacao: 'gh não instalado',
    aoMudar,
    nos,
    admin,
    eu,
  });
}

/** Seção "Cloudflare (wrangler) nas máquinas" de Config › Agentes. `aoMudar` redesenha o painel. */
export function blocoWrangler({ aoMudar, nos = nosVistos || estado.nos, admin = false, eu = estado.eu } = {}) {
  return blocoCli({
    cli: 'wrangler',
    itemPadrao: ITEM_PADRAO_WRANGLER,
    titulo: 'Cloudflare (wrangler) nas máquinas',
    resumo: 'Os agentes usam CLOUDFLARE_API_TOKEN entregue pelo nó em cada sessão (mascarado nas saídas). Sem token, deploys e comandos do wrangler pedem wrangler login.',
    passos: [
      'Na Cloudflare, crie um API Token com permissão para os Workers/Pages/D1 que os agentes operam.',
      'Grave o token no cofre (Conexões › Chaves) na tua conta pessoal (ou com uso "processo"). Não cole o token no chat.',
      'Clique em entrar na máquina: o servidor abre o item, o nó valida com wrangler whoami, guarda em 0600 e injeta CLOUDFLARE_API_TOKEN nas sessões dos agentes.',
    ],
    legendaTabela: 'Cloudflare (wrangler) por máquina',
    semInstalacao: 'wrangler não instalado',
    aoMudar,
    nos,
    admin,
    eu,
  });
}

async function entrar(cli, itemPadrao, g, item, aoMudar) {
  const nome = String(item || '').trim() || itemPadrao;
  if (!/^[A-Z_][A-Z0-9_]{0,63}$/.test(nome)) { avisar(`O nome do item vai em letras maiúsculas, números e _ (ex.: ${itemPadrao}).`, true); return; }
  const chave = `${cli}:${g.no}`;
  if (emAndamento.has(chave)) return;
  emAndamento.add(chave);
  if (aoMudar) aoMudar();
  try {
    const r = await mudar('POST', `/api/v1/nos/${enc(g.no)}/logins-cli/${enc(cli)}`, { item: nome });
    const t = textoResultado(r && r.dados, g.nome);
    avisar(t.texto, t.erro);
  } catch (e) {
    avisar(textoErro(e), true);
  } finally {
    emAndamento.delete(chave);
    await consultar();
    if (aoMudar) aoMudar();
  }
}

if (typeof window !== 'undefined') {
  ouvir('apps-lista', () => { if (!ligada) ligarFaixaLoginCli(); });
  ligarFaixaLoginCli();
}
