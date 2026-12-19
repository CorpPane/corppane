// Leo: login das CLIs dos agentes nas máquinas (GitHub e Cloudflare Wrangler).
// - Faixa no topo de #casca enquanto alguma máquina tem o login pendente (mesmo padrão da faixa de
//   cota): lê `ultimo_estado.logins_cli` de `GET /api/v1/nos`, que o nó manda a cada 30 s.
// - Blocos "GitHub nas máquinas" e "Cloudflare (wrangler) nas máquinas" de Config › Agentes:
//   detecção de chaves já existentes no cofre, assistente guiado "Guardar token e conectar"
//   (gera token no provedor -> cifra no cofre por HKDF -> autentica na máquina), atalho de terminal
//   e botão "Conferir agora". O token nunca volta na tela, chat ou logs.

import { h, botao, limpar } from '../dom.js';
import { estado, ouvir, ehSoApps, logado, emitir, rotuloNo } from '../estado.js';
import { avisar } from '../dialogos.js';
import { txt } from '../util.js';
import {
  carregarCssN4, ler, mudar, textoErro, enc, tabela, seloEstado, cabSecao,
  dialogoForm, campoSegredo, seletor, preSeguro, copiarTexto, lista,
} from './n4t-comum.js';
import { obterDesafio } from './n4t-desafio.js';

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
const ESCOPO_COFRE = { pessoal: 'só você', time: 'o time', restrito: 'quem tem acesso' };

export const GUIAS_CLI = {
  github: {
    cli: 'github',
    itemPadrao: ITEM_PADRAO,
    servicoPadrao: 'github',
    finalidadePadrao: 'Login do gh e git nas máquinas dos agentes',
    titulo: 'GitHub nas máquinas',
    resumo: 'Os agentes usam o gh e o git de cada máquina, como o usuário que roda os agentes. Sem login, clone e push por https falham.',
    ondeGerar: 'GitHub › Settings › Developer settings › Personal access tokens (clássico com repo + read:org, ou granular com Contents e Pull requests).',
    dicaPermissoes: 'Clássico com os escopos repo e read:org, ou granular com Contents e Pull requests (Read and write) nos repositórios.',
    passos: [
      'No GitHub, crie um token: clássico com os escopos repo e read:org, ou de granularidade fina com acesso aos repositórios.',
      'Grave o token no cofre (Conexões › Chaves) ou use "Guardar token e conectar" abaixo. Não cole o token no chat.',
      'Clique em entrar na máquina: o servidor abre o item, o nó entra com gh auth login pela entrada padrão e liga o git (gh auth setup-git).',
    ],
    cmdTerminal: 'gh auth login && gh auth setup-git',
    notaTerminal: 'Rode no terminal da máquina como o usuário que executa o motor e depois clique em "Conferir agora".',
    legendaTabela: 'GitHub por máquina',
    semInstalacao: 'gh não instalado',
    nomesPreferidos: ['GITHUB_TOKEN', 'GH_TOKEN', 'GITHUB_PAT'],
    padraoNome: /(?:^|_)(?:GITHUB|GH)(?:_|$)/,
    padraoServico: /github/i,
  },
  wrangler: {
    cli: 'wrangler',
    itemPadrao: ITEM_PADRAO_WRANGLER,
    servicoPadrao: 'cloudflare',
    finalidadePadrao: 'Deploy e comandos do Cloudflare Wrangler nas máquinas dos agentes',
    titulo: 'Cloudflare (wrangler) nas máquinas',
    resumo: 'Os agentes usam CLOUDFLARE_API_TOKEN entregue pelo nó em cada sessão (mascarado nas saídas). Sem token, deploys e comandos do wrangler pedem wrangler login.',
    ondeGerar: 'Cloudflare Dashboard › My Profile › API Tokens › Create Token (modelo Edit Cloudflare Workers, ou Workers Scripts, D1, Pages e Account Settings).',
    dicaPermissoes: 'Use o modelo "Edit Cloudflare Workers" ou conceda Account: Workers Scripts (Edit), D1 (Edit), Cloudflare Pages (Edit) e Account Settings (Read).',
    passos: [
      'Na Cloudflare, crie um API Token com permissão para os Workers/Pages/D1 que os agentes operam.',
      'Grave o token no cofre (Conexões › Chaves) ou use "Guardar token e conectar" abaixo. Não cole o token no chat.',
      'Clique em entrar na máquina: o servidor abre o item, o nó valida com wrangler whoami, guarda em 0600 e injeta CLOUDFLARE_API_TOKEN nas sessões dos agentes.',
    ],
    cmdTerminal: 'CLOUDFLARE_API_TOKEN="<SEU_TOKEN>" wrangler whoami',
    notaTerminal: 'No terminal o teste é só da sessão atual; para persistir entre reinícios e em todos os perfis de agente, use "Guardar token e conectar" acima.',
    legendaTabela: 'Cloudflare (wrangler) por máquina',
    semInstalacao: 'wrangler não instalado',
    nomesPreferidos: ['CLOUDFLARE_API_TOKEN', 'CF_API_TOKEN', 'WRANGLER_API_TOKEN'],
    padraoNome: /(?:^|_)(?:CLOUDFLARE|WRANGLER|CF)(?:_|$)/,
    padraoServico: /cloudflare|wrangler/i,
  },
};

const nomeCli = (cli) => NOME_CLI[cli] || txt(cli);
const desafioCofreCli = (escopo, acao_codigo, alvo, obter = obterDesafio) =>
  obter(escopo === 'pessoal' ? 'titular_reauth' : 'admin_nivel3', { acao_codigo, alvo });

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

/** Filtra e prioriza chaves do cofre elegíveis para uma CLI (`api`/`env`, nunca senha/totp/oauth/app). */
export function sugerirChavesCofre(chaves, cli) {
  const guia = GUIAS_CLI[cli] || GUIAS_CLI.github;
  const elegiveis = lista(chaves).filter((c) => {
    if (!c || typeof c !== 'object') return false;
    const nome = txt(c.nome).trim();
    if (!/^[A-Z_][A-Z0-9_]{0,63}$/.test(nome)) return false;
    const escopo = txt(c.escopo).toLowerCase();
    if (escopo === 'app') return false;
    const tipo = txt(c.tipo).toLowerCase();
    return !tipo || tipo === 'api' || tipo === 'env';
  });
  const ponto = (c) => {
    const nome = txt(c.nome).trim();
    if (cli === 'wrangler' && /^(?:CF|CLOUDFLARE)_ACCESS_/i.test(nome)) return 0;
    const idx = guia.nomesPreferidos.indexOf(nome);
    if (idx >= 0) return 100 - idx * 5;
    if (guia.padraoNome.test(nome)) return 60;
    if (guia.padraoServico.test(txt(c.servico))) return 50;
    return 0;
  };
  const ordenadas = [...elegiveis].sort((a, b) => {
    const dp = ponto(b) - ponto(a);
    if (dp !== 0) return dp;
    return txt(a.nome).localeCompare(txt(b.nome));
  });
  const recomendadas = ordenadas.filter((c) => ponto(c) > 0);
  const outras = ordenadas.filter((c) => ponto(c) === 0);
  return {
    recomendadas,
    outras,
    todas: ordenadas,
    melhor: recomendadas[0] || null,
  };
}

/** Título curto de uma pendência (o mesmo do sino). */
export function textoPendencia(p) {
  const nome = nomeCli(p.cli);
  if (p.cli === 'github' && p.motivo === 'sem_escopo_repo') return `Token do GitHub sem escopo repo no nó ${p.nome}`;
  if (p.cli === 'github' && p.motivo === 'git_sem_credencial') return `Git sem credencial do GitHub no nó ${p.nome}`;
  if (p.cli === 'wrangler') return `Login da Cloudflare (wrangler) pendente no nó ${p.nome}`;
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
// Foco vindo da faixa ou do sino (`Por ti › Avisos`)
// ---------------------------------------------------------------------------

let cliFocada = '';

export function solicitarFocoCli(cli) {
  cliFocada = GUIAS_CLI[cli] ? cli : '';
}

function consumirFocoCli(cli) {
  if (cliFocada && cliFocada === cli) {
    cliFocada = '';
    return true;
  }
  return false;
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
      ouvir('n4t-evento', (ev) => { if (ev && (ev.nome === 'aviso.criado' || ev.nome === 'por_ti.aviso')) consultar(); }),
      ouvir('focar-login-cli', (d) => { if (d && d.cli) solicitarFocoCli(d.cli); }),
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
      botao('Conectar', { classe: 'primario pequeno', 'data-acao': 'resolver-login-cli' }, () => {
        solicitarFocoCli(pend[0].cli);
        emitir('navegar', { vista: 'config', subvista: 'agentes' });
      }),
    ),
  );
  alvo.hidden = false;
}

// ---------------------------------------------------------------------------
// Assistente guiado: guardar token no cofre (HKDF) e conectar na(s) máquina(s)
// ---------------------------------------------------------------------------

/** Abre o assistente inline para gravar/atualizar o token no cofre e autenticar na(s) máquina(s). */
export function abrirAssistenteCli({
  cli,
  alvos,
  itemInicial,
  chaves = [],
  cofres = [],
  admin = false,
  eu = estado.eu,
  aoMudar,
  aoRecarregar,
  obter = obterDesafio,
}) {
  const guia = GUIAS_CLI[cli] || GUIAS_CLI.github;
  const locais = lista(cofres).filter((v) => {
    if (!v || !txt(v.id)) return false;
    if (txt(v.provedor, 'local_hkdf') !== 'local_hkdf') return false;
    const esc = txt(v.escopo, 'time');
    return admin || esc === 'pessoal';
  });
  // Prefere o cofre pessoal do usuário; senão o primeiro local acessível.
  locais.sort((a, b) => (txt(a.escopo) === 'pessoal' ? -1 : 0) - (txt(b.escopo) === 'pessoal' ? -1 : 0));

  if (!locais.length) {
    dialogoForm({
      titulo: `Conectar ${nomeCli(cli)}`,
      rotuloOk: 'Abrir Conexões › Chaves',
      corpo: [
        h('p.apoio', 'Nenhum cofre local disponível para guardar o token ainda. Crie um cofre local em Conexões › Chaves e volte para conectar.'),
      ],
      enviar: async () => {
        emitir('navegar', { vista: 'conexoes', subvista: 'chaves' });
      },
    });
    return;
  }

  const nomeInicial = String(itemInicial || '').trim().toUpperCase() || guia.itemPadrao;
  const nomeInp = h('input.campo.mono', {
    type: 'text',
    value: nomeInicial,
    autocomplete: 'off',
    spellcheck: 'false',
    maxlength: '64',
    'data-campo': `assistente-nome-${cli}`,
    'aria-label': 'Nome do item no cofre',
  });
  let cofreId = txt(locais[0].id);
  const selCofre = seletor(
    'Cofre de destino',
    locais.map((v) => [txt(v.id), `${txt(v.nome, txt(v.id))} (${ESCOPO_COFRE[txt(v.escopo)] || txt(v.escopo)})`]),
    cofreId,
    {
      'data-campo': `assistente-cofre-${cli}`,
      'aria-label': 'Cofre de destino',
      on: { change: (e) => { cofreId = e.target.value; atualizarAvisoExistente(); } },
    },
  );
  const seg = campoSegredo(`Token do ${nomeCli(cli)}`);
  const notaExistente = h('p.apoio', { 'data-aviso-existente': cli, hidden: true });

  const buscarExistente = (nome, cid) => lista(chaves).find(
    (c) => c && txt(c.nome).trim().toUpperCase() === nome && txt(c.cofre_id) === cid,
  );
  const atualizarAvisoExistente = () => {
    const nome = nomeInp.value.trim().toUpperCase();
    const ex = buscarExistente(nome, cofreId);
    if (ex) {
      notaExistente.textContent = `${nome} já existe neste cofre: o novo valor vai atualizar a chave existente antes de conectar.`;
      notaExistente.hidden = false;
    } else {
      notaExistente.textContent = '';
      notaExistente.hidden = true;
    }
  };
  nomeInp.addEventListener('input', atualizarAvisoExistente);
  atualizarAvisoExistente();

  const maquinasAlvo = lista(alvos).filter((g) => g && g.suporta && g.conectado);
  let aplicarTodas = maquinasAlvo.length > 1;
  const chkTodas = maquinasAlvo.length > 1
    ? h('input', {
      type: 'checkbox',
      checked: true,
      'data-campo': `assistente-todas-${cli}`,
      on: { change: (e) => { aplicarTodas = !!e.target.checked; } },
    })
    : null;

  const corpo = [
    h('p.apoio', { 'data-onde-gerar': cli }, `1. Gere o token em ${guia.ondeGerar}`),
    h('p.apoio', '2. Guarde no cofre (cifrado por HKDF; nunca volta na tela nem em logs) e o servidor autentica a máquina na hora:'),
    h('label.rotulo', 'Nome do item no cofre', nomeInp),
    h('label.rotulo', 'Cofre', selCofre),
    notaExistente,
    seg.el,
    chkTodas
      ? h('label.n4t-cli-check', chkTodas, ` Aplicar nas ${maquinasAlvo.length} máquinas conectadas`)
      : maquinasAlvo.length === 1
        ? h('p.apoio', `Destino: máquina ${maquinasAlvo[0].nome}.`)
        : null,
  ].filter(Boolean);

  dialogoForm({
    titulo: `Conectar ${nomeCli(cli)} pelo cofre`,
    rotuloOk: 'Guardar e conectar',
    corpo,
    enviar: async () => {
      const nome = nomeInp.value.trim().toUpperCase();
      if (!/^[A-Z_][A-Z0-9_]{0,63}$/.test(nome)) {
        throw `O nome do item vai em letras maiúsculas, números e _ (ex.: ${guia.itemPadrao}).`;
      }
      if (!seg.input.value.trim()) throw 'Cole o token antes de continuar.';
      const alvoCofre = locais.find((v) => txt(v.id) === cofreId) || locais[0];
      const escopo = txt(alvoCofre.escopo, 'pessoal');
      const existente = buscarExistente(nome, txt(alvoCofre.id));
      const dono_ou_app_id = escopo === 'pessoal'
        ? txt(eu && eu.pessoa)
        : (escopo === 'restrito' ? txt(alvoCofre.id) : null);

      let desafio;
      if (existente) {
        desafio = await desafioCofreCli(escopo, 'conexoes.chaves.trocar', { chave_id: txt(existente.id) }, obter);
      } else {
        desafio = await desafioCofreCli(escopo, 'conexoes.chaves.criar', {
          nome,
          escopo,
          cofre_id: txt(alvoCofre.id),
          dono_ou_app_id: dono_ou_app_id || null,
        }, obter);
      }
      if (!desafio) return false;
      const valor = seg.lerEZerar().trim();
      if (existente) {
        await mudar('PUT', `/api/v1/conexoes/chaves/${enc(txt(existente.id))}`, {
          valor,
          etag_base: txt(existente.etag),
          desafio_id: desafio,
        });
      } else {
        await mudar('POST', '/api/v1/conexoes/chaves', {
          nome,
          escopo,
          cofre_id: txt(alvoCofre.id),
          ...(dono_ou_app_id ? { dono_ou_app_id } : {}),
          valor,
          servico: guia.servicoPadrao,
          finalidade: guia.finalidadePadrao,
          desafio_id: desafio,
        });
      }

      const listaExec = aplicarTodas ? maquinasAlvo : maquinasAlvo.slice(0, 1);
      const resultados = [];
      for (const g of listaExec) {
        try {
          const r = await mudar('POST', `/api/v1/nos/${enc(g.no)}/logins-cli/${enc(cli)}`, { item: nome });
          resultados.push(textoResultado(r && r.dados, g.nome));
        } catch (e) {
          resultados.push({ erro: true, texto: `${g.nome}: ${textoErro(e)}` });
        }
      }
      await consultar();
      if (aoRecarregar) aoRecarregar();
      if (aoMudar) aoMudar();
      if (resultados.length === 1) {
        avisar(resultados[0].texto, resultados[0].erro);
      } else if (resultados.length > 1) {
        const erros = resultados.filter((x) => x.erro);
        if (!erros.length) avisar(`${nomeCli(cli)} ligado em ${resultados.length} máquinas.`);
        else avisar(erros.map((x) => x.texto).join(' · '), true);
      } else {
        avisar(`${nome} guardado no cofre.`);
      }
    },
  });
}

// ---------------------------------------------------------------------------
// Blocos de CLI nas máquinas (Config › Agentes)
// ---------------------------------------------------------------------------

const emAndamento = new Set();
const conferindoNos = new Set();

function blocoCli({
  cli,
  aoMudar,
  aoRecarregar = null,
  nos = nosVistos || estado.nos,
  chaves = null,
  cofres = null,
  admin = false,
  eu = estado.eu,
  obter = obterDesafio,
}) {
  const guia = GUIAS_CLI[cli] || GUIAS_CLI.github;
  const itemPadrao = guia.itemPadrao;
  const pessoa = eu && eu.pessoa;
  const listaNos = cliDosNos(nos, cli);
  const temListaCofre = Array.isArray(chaves);
  const sug = temListaCofre ? sugerirChavesCofre(chaves, cli) : { recomendadas: [], outras: [], todas: [], melhor: null };
  const valorInicial = sug.melhor ? txt(sug.melhor.nome) : itemPadrao;

  const campo = h('input.mono', {
    type: 'text',
    value: valorInicial,
    'data-campo': `item-cofre-${cli}`,
    'aria-label': 'Nome do item do cofre',
    autocomplete: 'off',
    spellcheck: 'false',
  });

  const seletorExistentes = sug.todas.length
    ? seletor(
      'Chave já guardada no cofre',
      [
        ...(sug.melhor ? [] : [['', 'Escolher chave existente…']]),
        ...sug.recomendadas.map((c) => [txt(c.nome), `${txt(c.nome)} (recomendada · ${ESCOPO_COFRE[txt(c.escopo)] || txt(c.escopo)})`]),
        ...sug.outras.map((c) => [txt(c.nome), `${txt(c.nome)} (${ESCOPO_COFRE[txt(c.escopo)] || txt(c.escopo)})`]),
      ],
      sug.melhor ? valorInicial : '',
      {
        'data-campo': `escolher-cofre-${cli}`,
        'aria-label': 'Escolher chave existente no cofre',
        on: { change: (e) => { if (e.target.value) campo.value = e.target.value; } },
      },
    )
    : null;

  const estadoCofreEl = temListaCofre
    ? h('p.apoio.n4t-cli-cofre-estado', { 'data-cofre-detectado': sug.melhor ? 'sim' : 'nao' },
      sug.melhor
        ? `✓ Chave ${txt(sug.melhor.nome)} já encontrada no cofre (${ESCOPO_COFRE[txt(sug.melhor.escopo)] || txt(sug.melhor.escopo)}). Basta clicar em entrar na máquina.`
        : `Chave ${itemPadrao} ainda não encontrada no cofre: use "Guardar token e conectar" abaixo para criar e ligar em um passo.`)
    : null;

  const elegiveisConectar = listaNos.filter((g) => {
    const n = (Array.isArray(nos) ? nos : []).find((x) => x && x.no === g.no) || {};
    const pode = admin || (pessoa && n.dono === pessoa);
    return pode && g.suporta && g.conectado;
  });
  const pendentesConectaveis = elegiveisConectar.filter((g) => g.estado === 'pendente');

  const linhas = listaNos.map((g) => {
    const n = (Array.isArray(nos) ? nos : []).find((x) => x && x.no === g.no) || {};
    const pode = admin || (pessoa && n.dono === pessoa);
    const selo = g.estado === 'pendente' ? seloEstado(ROT_MOTIVO[g.motivo] ? 'reautenticar' : 'erro')
      : g.estado === 'motor_antigo' || g.estado === 'nao_conferido' ? seloEstado('desligado') : seloEstado(g.estado);
    const detalhe = g.estado === 'pendente' ? (ROT_MOTIVO[g.motivo] || g.motivo)
      : g.estado === 'motor_antigo' ? 'motor sem conferência (atualize o nó)'
        : g.estado === 'nao_conferido' ? 'ainda não conferido'
          : g.estado === 'nao_instalada' ? guia.semInstalacao : '';
    const chave = `${cli}:${g.no}`;
    const ocupado = emAndamento.has(chave);
    const conferindo = conferindoNos.has(g.no);
    const botoesLinha = [];
    if (pode && g.suporta && g.conectado) {
      botoesLinha.push(botao(ocupado ? 'Entrando…' : (g.estado === 'ok' ? 'Entrar de novo' : 'Entrar com o token do cofre'), {
        classe: g.estado === 'pendente' ? 'primario pequeno' : 'pequeno',
        'data-acao': `entrar-${cli}`,
        disabled: ocupado || conferindo,
      }, () => entrar(cli, itemPadrao, g, campo.value, aoMudar)));
      botoesLinha.push(botao(conferindo ? 'Conferindo…' : 'Conferir agora', {
        classe: 'fantasma pequeno',
        'data-acao': `conferir-${cli}`,
        disabled: ocupado || conferindo,
      }, () => conferirNo(g, aoMudar)));
    }
    return h('tr', { [`data-no-${cli}`]: g.no, [`data-estado-${cli}`]: g.estado },
      h('td', h('strong', g.nome)),
      h('td', selo, detalhe ? [' ', h('span.apoio', detalhe)] : null),
      h('td', g.conta ? h('span.mono', g.conta) : '—'),
      h('td', botoesLinha.length ? h('div.n4t-cli-acoes-no', ...botoesLinha) : null));
  });

  const btAssistente = elegiveisConectar.length
    ? botao('Guardar token e conectar', {
      classe: pendentesConectaveis.length && !sug.melhor ? 'primario pequeno' : 'pequeno',
      icone: 'novo',
      'data-acao': `assistente-${cli}`,
    }, () => abrirAssistenteCli({
      cli,
      alvos: pendentesConectaveis.length ? pendentesConectaveis : elegiveisConectar,
      itemInicial: campo.value,
      chaves: chaves || [],
      cofres: cofres || [],
      admin,
      eu,
      aoMudar,
      aoRecarregar,
      obter,
    }))
    : null;

  const ondeGerarEl = h('p.apoio.n4t-cli-onde', { 'data-onde-gerar': cli }, `Onde gerar: ${guia.ondeGerar}`);

  const helperTerminal = h('details.n4t-cli-terminal', { 'data-helper-terminal': cli },
    h('summary', 'Prefere autenticar direto no terminal da máquina?'),
    h('p.apoio', guia.notaTerminal),
    preSeguro(guia.cmdTerminal, `Comando de terminal para ${nomeCli(cli)}`),
    h('div.acoes',
      botao('Copiar comando', {
        classe: 'pequeno',
        icone: 'copiar',
        'data-acao': `copiar-cmd-${cli}`,
      }, () => copiarTexto(guia.cmdTerminal, avisar))),
  );

  const destacado = consumirFocoCli(cli);
  const sec = h(`section.cartao.cfg-bloco${destacado ? '.n4t-cli-destaque' : ''}`, {
    'aria-label': guia.titulo,
    'data-bloco': `${cli}-maquinas`,
    ...(destacado ? { 'data-destaque': 'sim' } : {}),
  },
  cabSecao(guia.titulo, guia.resumo, btAssistente),
  estadoCofreEl,
  ondeGerarEl,
  h('ol.apoio.n4t-guia-github', ...guia.passos.map((p) => h('li', p))),
  h('div.acoes',
    seletorExistentes ? h('label.rotulo', 'Chave no cofre', seletorExistentes) : null,
    h('label.rotulo', 'Nome do item no cofre', campo),
    botao('Abrir Conexões › Chaves', { classe: 'pequeno', 'data-acao': 'abrir-chaves-cofre' }, () => emitir('navegar', { vista: 'conexoes', subvista: 'chaves' }))),
  listaNos.length
    ? tabela(guia.legendaTabela, ['Máquina', 'Estado', 'Conta', ''], linhas)
    : h('p.apoio', 'Nenhuma máquina ao teu alcance.'),
  helperTerminal);

  if (destacado && typeof requestAnimationFrame === 'function') {
    requestAnimationFrame(() => {
      if (typeof sec.scrollIntoView === 'function') sec.scrollIntoView({ behavior: 'smooth', block: 'center' });
    });
  }
  return sec;
}

/** Seção "GitHub nas máquinas" de Config › Agentes. `aoMudar` redesenha o painel. */
export function blocoGithub({ aoMudar, aoRecarregar = null, nos = nosVistos || estado.nos, chaves = null, cofres = null, admin = false, eu = estado.eu, obter = obterDesafio } = {}) {
  return blocoCli({ cli: 'github', aoMudar, aoRecarregar, nos, chaves, cofres, admin, eu, obter });
}

/** Seção "Cloudflare (wrangler) nas máquinas" de Config › Agentes. `aoMudar` redesenha o painel. */
export function blocoWrangler({ aoMudar, aoRecarregar = null, nos = nosVistos || estado.nos, chaves = null, cofres = null, admin = false, eu = estado.eu, obter = obterDesafio } = {}) {
  return blocoCli({ cli: 'wrangler', aoMudar, aoRecarregar, nos, chaves, cofres, admin, eu, obter });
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

async function conferirNo(g, aoMudar) {
  if (conferindoNos.has(g.no)) return;
  conferindoNos.add(g.no);
  if (aoMudar) aoMudar();
  try {
    await mudar('POST', `/api/v1/nos/${enc(g.no)}/logins-cli/conferir`, {});
    avisar(`Logins de CLI conferidos em ${g.nome}.`);
  } catch (e) {
    avisar(textoErro(e), true);
  } finally {
    conferindoNos.delete(g.no);
    await consultar();
    if (aoMudar) aoMudar();
  }
}

if (typeof window !== 'undefined') {
  ouvir('apps-lista', () => { if (!ligada) ligarFaixaLoginCli(); });
  ligarFaixaLoginCli();
}
