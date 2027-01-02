// Configurações › Agentes e consumo (W-69.1; CADERNO-10 v1.4 C10-29/C10-30, EP10-15; C6-22).
// - Toda pessoa com acesso completo gere as PRÓPRIAS contas; conta do time é do administrador (Nível 3
//   + aceite do aviso de risco). `so_apps` e serviço não chegam aqui (403 e menu escondido).
// - Assinatura é a forma padrão; chave de API pede confirmação de cobrança e nunca vira padrão.
// - Pausar é Nível 1 e renomear/padrão/prioridade é Nível 2 (sem reautenticar); criar, importar e
//   adotar conta não pedem Passkey (: a sessão basta, as travas ficam no servidor);
//   trocar chave, reautenticar e remover pedem o titular (titular_reauth) ou Nível 3 no time.
// - Endereço, código e comando do login só aparecem para quem conduz; o link abre em aba nova
//   com noopener noreferrer. Nada de token, chave ou e-mail inteiro passa pela tela.

import { h, botao, limpar } from '../dom.js';
import { estado, souAdmin, ehSoApps, nomeMaquina, lerPref, salvarPref, removerPref } from '../estado.js';
import { avisar, abrirDialogo } from '../dialogos.js';
import { txt } from '../util.js';
import {
  carregarCssN4, seguro, quando, num, lista, obj, enc, ler, mudar, textoErro, vazioN4, Recurso, segmentos,
  tabela, seletor, dialogoForm, campoSegredo, confirmarDestrutivo, copiarTexto, cabSecao, seloEstado, barraUso, contagem, blocoErroN4,
  abasInternas, resumoTopo,
} from './n4t-comum.js';
import { obterDesafio } from './n4t-desafio.js';
import { comSimbolo, nomeDoAgente } from './simbolos-agentes.js';
import { blocoGithub, blocoWrangler } from './login-cli.js';

const ROTA = '/api/v1/config/agentes';
const ESTADOS_CONTA = ['ativa', 'pausada', 'login_vencido', 'verificacao_pendente', 'indisponivel'];
const REGRAS = [['so_propria', 'Só a própria'], ['sempre_time', 'Sempre a do time'], ['propria_senao_time', 'A própria; senão a do time']];
const MODOS_REDEFINICAO = [
  ['desligado', 'Desligado', 'Não alerta nem aciona redefinição gratuita automaticamente (você ainda pode usar pelo cartão da conta).'],
  ['alerta', 'Só avisar', 'Quando não houver outra conta livre do provedor, avisa no sino com atalho para conferir ou aplicar a redefinição gratuita.'],
  ['chrome_automatico', 'Chrome automático', 'Quando todas as contas do provedor baterem no limite, tenta acionar a redefinição gratuita via extensão Chrome conectada (para se houver login, CAPTCHA ou outra conta logada).'],
];

export function rotuloRedefinicao(redef) {
  const r = obj(redef);
  if (!r.suportada) return '';
  if (r.disponivel) {
    const qtd = Number(r.quantidade) || 1;
    const base = qtd > 1 ? `${num(qtd)} redefinições gratuitas disponíveis` : 'Redefinição gratuita disponível';
    return r.expira_em ? `${base} · vence ${quando(r.expira_em)}` : base;
  }
  const est = txt(r.ultimo_estado);
  if (est === 'aplicada' && r.ultima_aplicacao_em) return `Última redefinição aplicada em ${quando(r.ultima_aplicacao_em)}.`;
  if (est === 'conta_divergente') return 'Redefinição pausada: Chrome logado em outra conta.';
  if (est === 'precisa_login') return 'Redefinição pausada: entre na conta pelo Chrome.';
  if (est === 'bloqueio_antirobo') return 'Redefinição pausada: verificação anti-robô na página oficial.';
  if (est === 'chrome_offline') return 'Extensão Chrome desconectada na última tentativa.';
  if (est === 'indisponivel' && r.ultima_verificacao_em) return `Sem redefinição gratuita disponível (conferido em ${quando(r.ultima_verificacao_em)}).`;
  return '';
}
const ROT_GRUPO = {
  padrao: 'cota única',
  codex: 'Codex',
  grok: 'Grok',
  gemini: 'Gemini',
  claude_gpt: 'Claude/GPT',
  google_ai_plan: 'Google AI Ultra (piloto)',
  google_api: 'Gemini API',
  opencode: 'OpenCode',
  lyber: 'Lyber',
  deepseek: 'DeepSeek',
};
const DICA_CHAVE_API = {
  claude: 'Formato esperado: chave Anthropic começando com sk-ant-…',
  codex: 'Formato esperado: chave OpenAI começando com sk-…',
  grok: 'Formato esperado: chave xAI começando com xai-…',
  gemini: 'Formato esperado: chave Google AI / Gemini começando com AIza…',
  opencode: 'Chave da variante selecionada (Gemini começa com AIza…).',
  deepseek: 'Chave da variante selecionada (DeepSeek ou Lyber).',
};
const GUIA_INSTALAR_CLI = {
  claude: {
    binario: 'claude-agent-acp e claude',
    comando: 'npm install -g @agentclientprotocol/claude-agent-acp@0.120.1',
    nota: 'Além do adaptador acima, instale o CLI oficial claude no PATH do serviço motor.',
  },
  codex: {
    binario: 'codex-acp e codex',
    comando: 'npm install -g @zed-industries/codex-acp @openai/codex',
  },
  gemini: {
    binario: 'gemini',
    comando: 'npm install -g @google/gemini-cli',
  },
  opencode: {
    binario: 'opencode',
    comando: '',
    nota: 'Instale o CLI oficial opencode (versão compatível com dados/agentes.toml) no PATH do serviço motor.',
  },
  grok: {
    binario: 'grok',
    comando: '',
    nota: 'Instale o CLI oficial grok no PATH do serviço motor.',
  },
  deepseek: {
    binario: 'dsh',
    comando: 'npm install -g @deepseek-ai/dsh',
  },
  antigravity: {
    binario: 'antigravity',
    comando: '',
    nota: 'Instale o CLI oficial antigravity no PATH do serviço motor.',
  },
};

/** Estado conhecido da CLI de `provedor` na máquina `noId` a partir de `ultimo_estado.agentes`. */
export function estadoCliNoNo(noId, provedor) {
  const n = lista(estado.nos).find((x) => x && txt(x.no) === txt(noId));
  const arr = n && n.ultimo_estado && Array.isArray(n.ultimo_estado.agentes) ? n.ultimo_estado.agentes : null;
  if (!arr || !arr.length) return 'desconhecido';
  const ag = arr.find((x) => x && (txt(x.agente) === provedor || txt(x.id) === provedor));
  if (!ag) return 'desconhecido';
  if (ag.corrompida === true || ag.estado === 'cli_corrompida') return 'corrompida';
  if (ag.instalado === false || ag.estado === 'cli_ausente') return 'ausente';
  if (ag.instalado === true) return 'instalada';
  return 'desconhecido';
}
const ROT_VARIANTE = { gemini: 'Gemini API', google: 'Gemini API', opencode: 'OpenCode', lyber: 'Lyber', deepseek: 'DeepSeek' };
const ESTADOS_LOGIN_FIM = ['concluido', 'falhou', 'cancelado', 'expirado'];
const ROTULO_MOTIVO = {
  desligado_por_decisao: 'desligado por decisão',
  sem_entrada: 'sem entrada',
  entrada_desligada: 'entrada desligada',
  nao_instalada: 'não instalada',
  nao_conectado: 'não conectado',
  nao_conferido: 'não conferido',
  nao_autenticado: 'não autenticado',
};
const rotuloMotivo = (v) => {
  const s = txt(v);
  return ROTULO_MOTIVO[s] || s.replace(/_/g, ' ').replace(/\bnao\b/gi, 'não');
};
const MOTIVO_LOGIN_HUMANO = {
  conta_ja_conectada: 'Essa conta já está conectada aqui. Para renovar uma conta existente, clique em Reconectar no cartão dela; para conectar outra conta, troque de conta no site antes de autorizar.',
  identidade_divergente: 'A conta autorizada no navegador é diferente da que você está reconectando. Troque para a conta correta no site e tente novamente.',
  codigo_recusado: 'O código foi recusado ou já expirou. Abra o link novamente para gerar um código novo.',
  expirado: 'O prazo deste login venceu. Clique em Tentar de novo para abrir um novo link.',
  tempo_esgotado: 'O prazo deste login venceu. Clique em Tentar de novo para abrir um novo link.',
  cancelado: 'Login cancelado.',
  cli_ausente: 'A CLI deste agente não está instalada na máquina escolhida.',
};
function rotuloEstadoLogin(est) {
  switch (txt(est)) {
    case 'preparando':
    case 'criado': return 'Preparando…';
    case 'aguardando_pessoa': return 'Aguardando código';
    case 'aguardando_administrador': return 'Aguardando admin';
    case 'conferindo': return 'Verificando…';
    case 'concluido': return 'Conectado';
    case 'falhou': return 'Falhou';
    case 'cancelado': return 'Cancelado';
    case 'expirado': return 'Expirado';
    default: return txt(est).replace(/_/g, ' ');
  }
}
function motivoLoginLegivel(motivo) {
  const m = txt(motivo).trim();
  if (!m) return '';
  return MOTIVO_LOGIN_HUMANO[m] || m.replace(/_/g, ' ');
}

function rotuloTipoConta(c) {
  if (c.tipo === 'sem_conta') return 'grátis';
  if (c.tipo === 'chave_api') {
    const v = ROT_VARIANTE[String(c.variante || '').toLowerCase()];
    return v ? `chave de API · ${v}` : 'chave de API';
  }
  return c.provedor === 'opencode' ? 'Google AI Ultra (piloto)' : 'assinatura';
}

// #104672: rótulo do plano que o agente informa (`plano_rotulo`, ex.: `max` do `claude auth status`).
const ROT_PLANO = { max: 'Max', pro: 'Pro', plus: 'Plus', team: 'Team', business: 'Business', enterprise: 'Enterprise', free: 'Grátis', ultra: 'Ultra' };
export function rotuloPlano(plano) {
  const p = txt(plano).trim();
  if (!p) return '';
  return ROT_PLANO[p.toLowerCase()] || p.charAt(0).toUpperCase() + p.slice(1);
}

/** #104672: e-mail mascarado na tela (modo "ocultar e-mails"), igual ao `mascarar_identificacao` do servidor. */
export function mascararEmail(valor) {
  const v = txt(valor).trim();
  if (!v) return '';
  const i = v.indexOf('@');
  if (i < 0) return `${[...v].slice(0, 3).join('')}•••`;
  const l = [...v.slice(0, i)][0] || '';
  const d = [...v.slice(i + 1)][0] || '';
  return l && d ? `${l}•••@${d}•••` : l ? `${l}•••@•••` : '•••@•••';
}

/** Preferência deste navegador: e-mails das contas ocultos (para mostrar a tela a alguém). */
const PREF_OCULTAR_EMAILS = 'portal.ocultarEmails';

export const podeVerAgentes = () => !!estado.eu && !ehSoApps() && estado.eu.tipo_ator === 'pessoa';
const souAdminPessoa = () => podeVerAgentes() && souAdmin();

/** URL de login só se for https e o host bater com o `host_endereco` que o servidor validou (C10-14). */
export function urlLoginSegura(endereco, host) {
  try {
    const u = new URL(String(endereco));
    if (u.protocol !== 'https:' || u.username || u.password) return null;
    if (host && u.hostname !== String(host)) return null;
    return u.href;
  } catch { return null; }
}

export class PainelAgentes {
  constructor({ aoMudar }) {
    carregarCssN4();
    this.aoMudar = aoMudar;
    this.porConsumo = 'funcionario';
    this.abaAtiva = 'contas';
    this.ocultarEmails = lerPref(PREF_OCULTAR_EMAILS) === '1';
    this.logins = new Map(); // login_id → { login, ctl }
    this.rec = new Recurso(async (s) => {
      const q = souAdminPessoa() ? '?escopo=instalacao' : '';
      const [c, l, r, ch, cf] = await Promise.all([
        ler(`${ROTA}/contas${q}`, s),
        ler(`/api/v1/agentes/limites${q}`, s).catch(() => ({ dados: { contas: [] } })),
        souAdminPessoa() ? ler(`${ROTA}/regras`, s).catch(() => ({ dados: { regras: [] } })) : Promise.resolve({ dados: { regras: [] } }),
        ler('/api/v1/conexoes/chaves', s).catch(() => ({ dados: null })),
        ler('/api/v1/conexoes/cofres', s).catch(() => ({ dados: null })),
      ]);
      return {
        ...c.dados,
        limites: lista(l.dados.contas),
        regras: lista(r.dados.regras),
        chavesCofre: ch.dados && Array.isArray(ch.dados.chaves) ? ch.dados.chaves : null,
        cofres: cf.dados && Array.isArray(cf.dados.cofres) ? cf.dados.cofres : null,
      };
    }, { aoMudar });
    this.consumo = new Recurso((s) => ler(`${ROTA}/consumo?agrupar=${this.porConsumo === 'modelo' ? 'modelo' : 'funcionario'}`, s).then((x) => x.dados), { aoMudar });
  }

  zerar() {
    this.rec.zerar();
    this.consumo.zerar();
    for (const x of this.logins.values()) if (x.timer) clearInterval(x.timer);
    this.logins.clear();
  }

  recarregar() { this.rec.carregar(true); }

  render() {
    if (!podeVerAgentes()) return blocoErroN4({ status: 403 }, null);
    this.rec.carregar();
    return this.rec.render((d) => {
      const contas = lista(d.contas);
      const agentes = lista(d.agentes);
      const limites = new Map(lista(d.limites).map((c) => [txt(c.conta_id), c]));
      const admin = souAdminPessoa();
      const pessoais = contas.filter((c) => c.escopo_conta !== 'time');
      const time = contas.filter((c) => c.escopo_conta === 'time');
      const ligados = agentes.filter((a) => a && a.ligado !== false);
      const ativas = contas.filter((c) => !c.pausada && c.estado_conta === 'ativa').length;
      const limitadas = contas.filter((c) => {
        const l = limites.get(txt(c.conta_id));
        return lista(obj(l).grupos).some((g) => g && g.livre === false);
      }).length;
      const alertasAvancado = lista(d.provedores_sem_prova_no_no).length
        + lista(d.provedores_desligados_no_no).length
        + lista(d.residuos).length
        + lista(d.perfis_locais_nao_registrados).length;
      const algumaElegivelRedef = contas.some((c) => {
        const l = limites.get(txt(c.conta_id));
        return obj(obj(l).redefinicao).disponivel === true;
      });
      const subAbas = abasInternas('Seções de Agentes e consumo', [
        ['contas', 'Contas', lista(d.logins_aguardando_administrador).length],
        ['consumo', 'Consumo', 0],
        ['cli', 'CLI e Regras', 0],
        ['avancado', 'Avançado', alertasAvancado],
      ], this.abaAtiva, (id) => {
        this.abaAtiva = id;
        this.aoMudar();
      }, 'ag');
      const redefBloco = contas.length ? this.blocoRedefinicao(d, contas) : null;
      const blocoRedefRecolhivel = redefBloco
        ? h('details.cartao.cfg-bloco.n4t-detalhe-tecnico', {
          open: algumaElegivelRedef ? true : undefined,
          'data-detalhe': 'redefinicao-limite',
        },
        h('summary', algumaElegivelRedef ? 'Redefinição gratuita de limite (disponível)' : 'Redefinição gratuita de limite'),
        h('div.n4t-detalhe-corpo', redefBloco))
        : null;
      const abaContas = h('div.n4t-ag-painel', { 'data-ag-painel': 'contas', hidden: this.abaAtiva !== 'contas' ? true : undefined },
        ...[...this.logins.values()].map((x) => this.painelLogin(x)),
        this.blocoPedidosTime(d),
        alertasAvancado > 0 ? h('div.alerta', { role: 'note' },
          `${alertasAvancado} alerta(s) técnico(s) pendente(s). `,
          botao('Ver em Avançado', { classe: 'fantasma pequeno', 'data-acao': 'ir-ag-avancado' }, () => { this.abaAtiva = 'avancado'; this.aoMudar(); })) : null,
        h('section', { 'aria-label': 'Minhas contas' },
          h('div.n4t-sub-cab', h('h2.n4t-sub', 'Minhas contas'), contas.length ? this.botaoOcultarEmails() : null),
          pessoais.length
            ? this.blocoContasPessoais(pessoais, limites, d, agentes)
            : h('div.n4t-vazio-cta',
              h('p.apoio', 'Nenhuma conta pessoal ainda.'),
              ligados.length ? h('div.acoes', ligados.map((a) => {
                const prov = txt(a.provedor);
                return botao(`+ ${nomeDoAgente(prov)}`, {
                  classe: 'pequeno',
                  'data-acao': 'adicionar-conta-rapido',
                  'data-provedor': prov,
                }, () => this.adicionar(agentes, d, prov));
              })) : null)),
        h('section', { 'aria-label': 'Contas do time' }, h('h2.n4t-sub', 'Contas do time'),
          time.length
            ? h('div.n4t-grade', time.map((c) => this.cartaoConta(c, limites.get(txt(c.conta_id)), d)))
            : h('div.n4t-vazio-cta',
              h('p.apoio', admin ? 'Nenhuma conta do time.' : 'Nenhuma conta do time ao teu alcance.'),
              admin ? botao('Adicionar conta do time', { classe: 'pequeno', 'data-acao': 'adicionar-conta-time-vazio' }, () => this.adicionar(agentes, d)) : null,
            )),
        blocoRedefRecolhivel,
      );
      const abaConsumo = h('div.n4t-ag-painel', { 'data-ag-painel': 'consumo', hidden: this.abaAtiva !== 'consumo' ? true : undefined },
        this.abaAtiva === 'consumo' ? this.blocoConsumo() : null,
      );
      const abaCli = h('div.n4t-ag-painel', { 'data-ag-painel': 'cli', hidden: this.abaAtiva !== 'cli' ? true : undefined },
        blocoGithub({ aoMudar: this.aoMudar, aoRecarregar: () => this.rec.carregar(true), chaves: d.chavesCofre, cofres: d.cofres, admin }),
        blocoWrangler({ aoMudar: this.aoMudar, aoRecarregar: () => this.rec.carregar(true), chaves: d.chavesCofre, cofres: d.cofres, admin }),
        this.blocoAgentes(agentes),
        admin ? this.blocoRegras(d) : null,
      );
      const abaAvancado = h('div.n4t-ag-painel', { 'data-ag-painel': 'avancado', hidden: this.abaAtiva !== 'avancado' ? true : undefined },
        this.blocoProvedoresSemProva(d),
        this.blocoProvedoresDesligados(d),
        this.blocoResiduos(d),
        this.blocoLocais(d),
      );
      return [
        cabSecao('Contas de agentes', 'Assinatura é o padrão: login na máquina, sem senha nem token no navegador.',
          botao('Adicionar conta', { classe: 'primario', icone: 'novo', 'data-acao': 'adicionar-conta' }, () => this.adicionar(agentes, d))),
        resumoTopo([
          [ativas, 'ativas', 'ok'],
          [limitadas, 'no limite', limitadas ? 'vez' : ''],
          [alertasAvancado, 'alertas', alertasAvancado ? 'vez' : ''],
        ]),
        subAbas.barra,
        abaContas,
        abaConsumo,
        abaCli,
        abaAvancado,
      ];
    });
  }

  blocoContasPessoais(pessoais, limites, d, agentes = lista(d && d.agentes)) {
    const ORDEM = ['claude', 'antigravity', 'codex', 'grok', 'gemini', 'opencode', 'deepseek', 'lyber'];
    const ROTULO_BLOCO = {
      claude: 'Claude',
      antigravity: 'Antigravity (Gemini e Claude)',
      codex: 'Codex',
      grok: 'Grok',
      gemini: 'Gemini API',
      opencode: 'OpenCode',
      deepseek: 'DeepSeek',
      lyber: 'Lyber',
    };
    const ligadosSet = new Set(lista(agentes).filter((a) => a && a.ligado !== false).map((a) => txt(a.provedor)));
    const porProv = new Map();
    for (const c of pessoais) {
      const p = txt(c.provedor, 'outro');
      if (!porProv.has(p)) porProv.set(p, []);
      porProv.get(p).push(c);
    }
    const chaves = [...porProv.keys()].sort((a, b) => {
      const ia = ORDEM.indexOf(a);
      const ib = ORDEM.indexOf(b);
      return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib) || a.localeCompare(b);
    });
    return h('div.n4t-contas-bloco', { 'data-bloco-contas': 'pessoais' },
      chaves.map((prov) => h('div.n4t-contas-grupo', { 'data-grupo-provedor': prov },
        h('div.n4t-contas-sep',
          comSimbolo(prov, h('span.selo', ROTULO_BLOCO[prov] || prov)),
          h('span.apoio', `${porProv.get(prov).length} conta${porProv.get(prov).length > 1 ? 's' : ''}`),
          ligadosSet.has(prov)
            ? botao('+ Adicionar conta', { classe: 'fantasma pequeno', 'data-acao': 'adicionar-conta-provedor', 'data-provedor': prov }, () => this.adicionar(agentes, d, prov))
            : null),
        h('div.n4t-grade', porProv.get(prov).map((c) => this.cartaoConta(c, limites.get(txt(c.conta_id)), d))))));
  }

  blocoAgentes(agentes) {
    if (!agentes.length) return null;
    // #104672: sem a coluna "Contas pessoais" (quantas e o teto): conta conectada não tem limite.
    return tabela('Agentes', ['Agente', 'Estado', 'Formas aceitas', 'Regra'], agentes.map((a) => h('tr', { 'data-agente': txt(a.provedor) },
      h('td', comSimbolo(txt(a.provedor), h('strong', txt(a.provedor)))),
      h('td', a.ligado === false ? [seloEstado('desligado'), ' ', seguro(rotuloMotivo(a.motivo_desligado))] : seloEstado(txt(a.estado_agente, 'ligado'))),
      h('td', lista(a.tipos_aceitos).map((t) => (t === 'chave_api' ? 'chave de API' : t === 'sem_conta' ? 'grátis' : 'assinatura')).join(', ')),
      h('td', txt((REGRAS.find((r) => r[0] === a.regra) || [])[1], '—')))));
  }

  // ---------- Cartão de conta ----------
  cartaoConta(c, lim, d) {
    const id = txt(c.conta_id);
    const pode = obj(c.pode);
    const ehTime = c.escopo_conta === 'time';
    const grupos = lista(obj(lim).grupos);
    const restritos = lista(obj(lim).modelos_restritos);
    const redef = obj(obj(lim).redefinicao);
    const txtRedef = rotuloRedefinicao(redef);
    const algumaLimitada = grupos.some((g) => g && g.livre === false);
    const podeRedefinir = c.tipo === 'login_assinatura' && redef.suportada === true && (ehTime ? souAdminPessoa() : pode.manter !== false);
    const est = ESTADOS_CONTA.includes(c.estado_conta) ? c.estado_conta : txt(c.estado_conta, 'ativa');
    const perfis = lista(c.perfis);
    const perfilComFalha = perfis.some((p) => p.estado_local && p.estado_local !== 'pronto');
    const precisaReautenticar = est === 'login_vencido' || est === 'indisponivel' || perfilComFalha;
    // #104674: Renomear é o lápis que aparece com o mouse no nome (no toque fica sempre à vista) e
    // Conferir é só o símbolo, na linha do consumo; sem consumo, fica no fim do cabeçalho.
    const conferir = this.botaoConferir(id);
    return h('article.cartao.orq-card.n4t-conta', { 'data-conta': id, 'data-estado-conta': est },
      h('div.orq-card-cab',
        h('span.n4t-conta-nome',
          h('strong', seguro(c.apelido, id)),
          pode.renomear ? botao('', { classe: 'fantasma pequeno icone n4t-conta-renomear', icone: 'editar', rotuloAria: 'Renomear conta', title: 'Renomear', 'data-acao': 'renomear-conta' }, () => this.renomear(c)) : null),
        h('span.n4t-conta-selos',
          comSimbolo(txt(c.provedor), h('span.selo', txt(c.provedor))),
          h('span.selo', rotuloTipoConta(c)),
          c.padrao ? h('span.selo.marca', 'padrão') : null,
          redef.suportada && redef.disponivel ? h('span.selo.marca', { 'data-redefinicao-selo': 'disponivel' }, Number(redef.quantidade) > 1 ? `${num(redef.quantidade)} redefinições grátis` : 'redefinição grátis') : null,
          seloEstado(c.pausada ? 'pausada' : est),
          grupos.length ? null : conferir),
      ),
      c.provedor === 'opencode' && c.tipo === 'login_assinatura'
        ? h('details.n4t-detalhe-tecnico.n4t-card-detalhe',
          h('summary', 'Piloto Google AI Ultra · regras até 09/01/2027'),
          h('div.n4t-detalhe-corpo', h('p.apoio', 'Reautentica a cada 7 dias, cota mensal única e Unpaid Terms (não usar em código sigiloso).')))
        : null,
      c.motivo_estado ? h('p.apoio', 'Motivo: ', seguro(rotuloMotivo(c.motivo_estado))) : null,
      h('dl.n4t-meta',
        this.linhaEmail(c),
        rotuloPlano(c.plano_rotulo)
          ? h('div', h('dt', 'Plano'), h('dd', { 'data-plano': txt(c.plano_rotulo) }, seguro(rotuloPlano(c.plano_rotulo))))
          : c.tipo === 'login_assinatura' ? h('div', h('dt', 'Plano'), h('dd.apoio', { 'data-plano': '' }, 'não informado pelo agente')) : null,
        obj(c.chave).sufixo_mascarado ? h('div', h('dt', 'Chave'), h('dd.mono', txt(c.chave.sufixo_mascarado), ' · trocada em ', quando(c.chave.rotacionada_em))) : null,
        perfis.length ? h('div', h('dt', 'Máquinas'), h('dd', perfis.map((p) => h('span.n4t-perfil', h('span', { title: txt(p.no_id) }, seguro(nomeMaquina(p.no_id))), ' ', seloEstado(p.estado_local === 'pronto' ? 'ativa' : txt(p.estado_local)))))) : null,
        ehTime && c.quem_usa ? h('div', h('dt', 'Quem usa'), h('dd', c.quem_usa === 'todos' ? 'todos' : lista(c.acessos).map((x) => txt(x)).join(', ') || 'ninguém')) : null,
      ),
      grupos.length ? h('div.n4t-grupos', grupos.map((g, i) => this.faixaGrupo(g, i === 0 ? conferir : null))) : null,
      restritos.length ? h('p.apoio', 'Modelos restritos: ', restritos.map((m) => `${txt(m.modelo)} (${txt(m.motivo).replace(/_/g, ' ')})`).join(', ')) : null,
      txtRedef ? h('p.apoio', { 'data-redefinicao-estado': txt(redef.ultimo_estado, 'desconhecido') }, txtRedef) : null,
      h('div.acoes',
        est === 'verificacao_pendente' && pode.manter !== false ? botao('Já verifiquei', { classe: 'primario pequeno', 'data-acao': 'verificacao-concluida' }, () => this.acaoSimples(id, 'verificacao-concluida', 'Conferindo a conta.')) : null,
        pode.reautenticar && (precisaReautenticar || perfis.length > 0)
          ? botao('Reautenticar', { classe: precisaReautenticar ? 'primario pequeno' : 'pequeno', 'data-acao': 'reautenticar' }, () => this.fluxoNo(c, 'reautenticar', d))
          : null,
        podeRedefinir ? botao(redef.disponivel ? 'Usar redefinição grátis' : 'Redefinir limite', { classe: (redef.disponivel || algumaLimitada) ? 'primario pequeno' : 'pequeno', 'data-acao': 'redefinicao-limite' }, () => this.abrirRedefinicao(c, redef)) : null,
        pode.pausar ? botao(c.pausada ? 'Ativar' : 'Pausar', { classe: 'pequeno', 'data-acao': c.pausada ? 'ativar-conta' : 'pausar-conta' }, () => this.patch(c, { pausada: !c.pausada })) : null,
        pode.tornar_padrao && c.tipo !== 'chave_api' ? botao(c.padrao ? 'Deixar de ser padrão' : 'Tornar padrão', { classe: 'pequeno', 'data-acao': 'tornar-padrao' }, () => this.patch(c, { padrao: !c.padrao })) : null,
        c.tipo === 'chave_api' && pode.manter ? botao('Trocar chave', { classe: 'pequeno', icone: 'cadeado', 'data-acao': 'trocar-chave-conta' }, () => this.trocarChave(c, d)) : null,
        ehTime && souAdminPessoa() ? botao('Quem usa', { classe: 'pequeno', 'data-acao': 'acessos-conta' }, () => this.acessos(c)) : null,
        pode.manter && c.tipo !== 'chave_api' ? botao('Materializar no computador', { classe: 'pequeno', 'data-acao': 'materializar' }, () => this.fluxoNo(c, 'materializar', d)) : null,
        pode.manter ? botao('Ajustes', { classe: 'pequeno', 'data-acao': 'ajustes-conta' }, () => this.ajustes(c)) : null,
        pode.remover ? botao('Remover', { classe: 'perigo pequeno', icone: 'lixeira', 'data-acao': 'remover-conta' }, () => this.remover(c)) : null,
      ),
    );
  }

  /** `extra`: o símbolo de Conferir, na linha do título do primeiro grupo (#104674). */
  faixaGrupo(g, extra = null) {
    const nome = ROT_GRUPO[g.grupo_cota] || txt(g.grupo_cota, 'cota');
    const volta = (t) => (t ? `volta ${quando(t)}` : '');
    const ehPoolMensal = g.grupo_cota === 'google_ai_plan';
    const compacto = { compacto: true };
    return h('div.n4t-grupo', { 'data-grupo': txt(g.grupo_cota), 'data-estado-grupo': txt(g.estado_grupo) },
      h('div.n4t-grupo-tit', h('strong', nome), g.estado_grupo && g.estado_grupo !== 'livre' ? h('span.selo.vez', txt(g.estado_grupo).replace(/_/g, ' ')) : null, extra),
      ...(ehPoolMensal
        ? [barraUso('Franquia mensal', g.uso_semanal_pct ?? g.uso_5h_pct, 100, volta(g.volta_semanal_em || g.volta_5h_em), compacto)]
        : [
          barraUso('Janela de 5 h', g.uso_5h_pct, 100, volta(g.volta_5h_em), compacto),
          barraUso('Semanal', g.uso_semanal_pct, 100, volta(g.volta_semanal_em), compacto),
        ]),
    );
  }

  /** Conferir agora, só o símbolo: gira enquanto o pedido está no ar e não dispara de novo. */
  botaoConferir(id) {
    const b = botao('', { classe: 'fantasma pequeno icone n4t-conta-conferir', icone: 'recarregar', rotuloAria: 'Conferir agora', title: 'Conferir agora', 'data-acao': 'conferir-conta' }, async () => {
      if (b.getAttribute('aria-busy') === 'true') return;
      b.setAttribute('aria-busy', 'true');
      try { await this.acaoSimples(id, 'conferir', 'Conferindo.'); } finally { b.removeAttribute('aria-busy'); }
    });
    return b;
  }

  /**
   * #104672: e-mail da conta. `identificacao` (inteiro) vem só para o dono e, na conta do time, para o
   * administrador; sem ela fica a `identificacao_mascarada`. O modo "ocultar e-mails" mascara todos.
   */
  linhaEmail(c) {
    const inteiro = txt(c.identificacao).trim();
    const masc = txt(c.identificacao_mascarada).trim();
    if (!inteiro && !masc) {
      return c.tipo === 'login_assinatura'
        ? h('div', h('dt', 'Conta'), h('dd.apoio.n4t-email', { 'data-email': '' }, 'não informado pelo agente'))
        : null;
    }
    const oculto = this.ocultarEmails || !inteiro;
    const valor = this.ocultarEmails ? (masc || mascararEmail(inteiro)) : (inteiro || masc);
    const btAtualizar = !this.ocultarEmails && !inteiro && masc
      ? [' ', botao('Atualizar e-mail', { classe: 'fantasma pequeno', 'data-acao': 'atualizar-email' }, () => this.acaoSimples(txt(c.conta_id), 'conferir', 'Conferindo e-mail...'))]
      : [];
    return h('div', h('dt', 'Conta'), h('dd.n4t-email', { 'data-email': oculto ? 'oculto' : 'inteiro' }, seguro(valor), ...btAtualizar));
  }

  botaoOcultarEmails() {
    const oculto = this.ocultarEmails;
    return botao(oculto ? 'Mostrar e-mails' : 'Ocultar e-mails', {
      classe: 'fantasma pequeno', icone: 'olho', 'aria-pressed': oculto ? 'true' : 'false', 'data-acao': 'ocultar-emails',
      title: oculto ? 'Mostrar o e-mail das contas' : 'Ocultar o e-mail de todas as contas (fica guardado neste navegador)',
    }, () => {
      this.ocultarEmails = !this.ocultarEmails;
      if (this.ocultarEmails) salvarPref(PREF_OCULTAR_EMAILS, '1');
      else removerPref(PREF_OCULTAR_EMAILS);
      this.aoMudar();
    });
  }

  // ---------- Mutações ----------
  /** Nível 1/2 (sem reautenticação) em conta pessoal; conta do time pede Nível 3 (pausar: Nível 1). */
  async patch(c, campos) {
    // agentes_rotas.rs PATCH: Nível 3 só em conta do time quando muda apelido, prioridade ou teto;
    // alvo `agente_conta.editar` = `{conta_id}` + só os campos que vieram (apelido aparado).
    const n3 = ['apelido', 'prioridade', 'sessoes_acordadas_max'];
    const alvo = { conta_id: txt(c.conta_id) };
    for (const k of ['apelido', 'pausada', 'prioridade', 'sessoes_acordadas_max']) if (k in campos) alvo[k] = k === 'apelido' ? String(campos[k]).trim() : campos[k];
    const tipo = c.escopo_conta === 'time' && n3.some((k) => k in campos) ? 'admin_nivel3' : null;
    try {
      const r = await provaAg(tipo, 'agente_conta.editar', alvo, (desafio) => mudar('PATCH', `${ROTA}/contas/${enc(c.conta_id)}`, { ...campos, etag_base: txt(c.etag), desafio_id: desafio }));
      if (r) this.recarregar();
    } catch (e) {
      avisar(textoErroAg(e), true);
      if (e && e.status === 409) this.recarregar();
    }
  }

  renomear(c) {
    const inp = h('input.campo', { type: 'text', value: txt(c.apelido), maxlength: '64', autocomplete: 'off', 'aria-label': 'Apelido da conta' });
    dialogoForm({
      titulo: 'Renomear conta',
      corpo: [h('label.rotulo', 'Apelido', inp)],
      enviar: async () => {
        const v = inp.value.trim();
        if (!v) throw 'Informe o apelido.';
        await this.patch(c, { apelido: v });
      },
    });
  }

  ajustes(c) {
    const prio = h('input.campo.num', { type: 'number', min: '0', max: '1000', value: String(Number(c.prioridade) || 100), 'aria-label': 'Prioridade' });
    const max = h('input.campo.num', { type: 'number', min: '0', max: '64', value: c.sessoes_acordadas_max === null || c.sessoes_acordadas_max === undefined ? '' : String(c.sessoes_acordadas_max), 'aria-label': 'Máximo de conversas acordadas (vazio = sem teto)' });
    dialogoForm({
      titulo: `Ajustes de ${txt(c.apelido)}`,
      corpo: [h('label.rotulo', 'Prioridade (maior entra antes)', prio), h('label.rotulo', 'Conversas acordadas ao mesmo tempo', max)],
      enviar: async () => this.patch(c, { prioridade: Number(prio.value) || 0, sessoes_acordadas_max: max.value === '' ? null : Number(max.value) }),
    });
  }

  async acaoSimples(id, acao, msg) {
    try {
      await mudar('POST', `${ROTA}/contas/${enc(id)}/${acao}`, {});
      avisar(msg);
      this.recarregar();
    } catch (e) { avisar(textoErroAg(e), true); }
  }

  abrirRedefinicao(c, redef) {
    const id = txt(c.conta_id);
    const nome = txt(c.apelido, id);
    const r = obj(redef);
    const urlOficial = r.url_uso ? urlLoginSegura(r.url_uso) : null;
    const retorno = h('div.alerta', { role: 'status', hidden: true, 'data-redef-retorno': '' });
    const resumoAtual = h('p.apoio', { 'data-redef-resumo': '' }, rotuloRedefinicao(r) || 'Ainda não conferida no Chrome.');
    const detalheAtual = txt(r.ultimo_detalhe) ? h('p.apoio', seguro(r.ultimo_detalhe)) : null;
    const qtdInp = h('input.campo.num', { type: 'number', min: '0', max: '20', value: String(Math.max(0, Number(r.quantidade) || 1)), 'aria-label': 'Quantidade de redefinições disponíveis' });
    const expInp = h('input.campo', { type: 'datetime-local', 'aria-label': 'Data e hora de vencimento (opcional)' });
    const botoes = [];
    const travar = (v) => { for (const b of botoes) b.disabled = v; };
    const executar = async (corpo, labelBusy) => {
      travar(true);
      retorno.hidden = false;
      retorno.textContent = labelBusy;
      try {
        const res = await mudar('POST', `${ROTA}/contas/${enc(id)}/redefinicao-limite`, corpo);
        const dd = obj(res && res.dados);
        const msg = txt(dd.detalhe) || (dd.aplicada ? 'Redefinição aplicada e cota liberada.' : 'Estado atualizado.');
        retorno.textContent = msg;
        if (dd.redefinicao) resumoAtual.textContent = rotuloRedefinicao(dd.redefinicao) || msg;
        avisar(msg, dd.ok === false);
        this.recarregar();
      } catch (e) {
        const msg = textoErroAg(e);
        retorno.textContent = msg;
        avisar(msg, true);
      } finally {
        travar(false);
      }
    };
    const btVerificar = r.suporta_chrome ? botao('Conferir no Chrome', { classe: 'pequeno', 'data-acao': 'redef-verificar' }, () => executar({ acao: 'verificar' }, 'Conferindo no Chrome…')) : null;
    const btAplicar = r.suporta_chrome ? botao('Aplicar via Chrome', { classe: 'primario pequeno', 'data-acao': 'redef-aplicar' }, () => executar({ acao: 'aplicar' }, 'Aplicando redefinição gratuita via Chrome…')) : null;
    const btConfirmar = botao('Já redefini (liberar cota)', { classe: r.suporta_chrome ? 'pequeno' : 'primario pequeno', 'data-acao': 'redef-confirmar-manual' }, () => executar({ acao: 'confirmar_manual' }, 'Liberando cota da conta…'));
    const btRegistrar = botao('Salvar registro', { classe: 'pequeno', 'data-acao': 'redef-registrar' }, () => {
      const q = Number.parseInt(qtdInp.value, 10);
      if (Number.isNaN(q) || q < 0 || q > 20) { retorno.hidden = false; retorno.textContent = 'Informe uma quantidade entre 0 e 20.'; return; }
      const corpo = { acao: 'registrar_disponivel', quantidade: q };
      if (expInp.value) {
        const ts = Math.floor(new Date(expInp.value).getTime() / 1000);
        if (Number.isFinite(ts) && ts > 0) corpo.expira_em = ts;
      }
      executar(corpo, 'Salvando registro…');
    });
    for (const b of [btVerificar, btAplicar, btConfirmar, btRegistrar]) if (b) botoes.push(b);
    const dlg = abrirDialogo({
      titulo: `Redefinição de limite · ${nome}`,
      classe: 'n4t-dlg',
      corpo: [
        h('div.form-grade',
          r.nota ? h('p.apoio', seguro(r.nota)) : null,
          resumoAtual,
          detalheAtual,
          urlOficial ? h('p', h('a.botao.fantasma.pequeno', { href: urlOficial, target: '_blank', rel: 'noopener noreferrer', referrerpolicy: 'no-referrer', 'data-acao': 'redef-abrir-url' }, 'Abrir página oficial de uso')) : null,
          h('div.acoes', btVerificar, btAplicar, btConfirmar),
          retorno,
          h('details', { 'data-bloco': 'redef-registrar' },
            h('summary', 'Registrar redefinição disponível ou vencimento'),
            h('div.form-grade',
              h('label.rotulo', 'Quantidade disponível (0 = nenhuma)', qtdInp),
              h('label.rotulo', 'Vence em (opcional, avisa 24 h antes)', expInp),
              h('div.acoes', btRegistrar),
            )),
        ),
      ],
      rodape: [botao('Fechar', { 'data-acao': 'dialogo-fechar' }, () => dlg.close())],
    });
    return dlg;
  }

  /** Prova pela conta: Nível 3 no time, titular na pessoal. */
  tipoConta(escopo) {
    return escopo === 'time' ? 'admin_nivel3' : 'titular_reauth';
  }

  async fluxoNo(c, finalidade, d) {
    const perfis = lista(c && c.perfis);
    const nos = finalidade === 'reautenticar' && perfis.length
      ? [...new Set([
          ...perfis.filter((p) => p.estado_local && p.estado_local !== 'pronto').map((p) => txt(p.no_id)),
          ...perfis.map((p) => txt(p.no_id)),
        ])].filter(Boolean)
      : nosDaPessoa(c, d);
    const no = await escolherNo(nos, finalidade === 'materializar' ? 'Materializar em qual máquina?' : 'Reautenticar em qual máquina?');
    if (!no) return;
    // Reautenticar e materializar: administrador em conta do time prova Nível 3; o resto, titular.
    const tipo = c.escopo_conta === 'time' && souAdminPessoa() ? 'admin_nivel3' : 'titular_reauth';
    try {
      const r = await provaAg(tipo, `agente_conta.${finalidade}`, { conta_id: txt(c.conta_id), no_id: no },
        (desafio) => mudar('POST', `${ROTA}/contas/${enc(c.conta_id)}/${finalidade}`, { no_id: no, desafio_id: desafio }));
      if (r) this.abrirLogin(obj(r.dados.login));
    } catch (e) { avisar(textoErroAg(e), true); }
  }

  trocarChave(c) {
    const seg = campoSegredo('Chave nova');
    dialogoForm({
      titulo: `Trocar a chave de ${txt(c.apelido)}`,
      rotuloOk: 'Guardar no cofre',
      corpo: [seg.el],
      enviar: async () => {
        const valor = seg.lerEZerar();
        if (!valor || /[\r\n]/.test(valor)) throw 'A chave é uma linha única.';
        const ver = this.versaoAviso('cobranca');
        const r = await emDialogo(provaAg(this.tipoConta(c.escopo_conta), 'agente_conta.chave', { conta_id: txt(c.conta_id), cobranca_aviso_versao: ver },
          (desafio) => mudar('PUT', `${ROTA}/contas/${enc(c.conta_id)}/chave`, { chave: { valor }, cobranca: { ciente: true, aviso_versao: ver }, desafio_id: desafio, etag_base: txt(c.etag) })));
        if (!r) return false;
        avisar('Chave trocada.');
        this.recarregar();
      },
    });
  }

  versaoAviso(qual) {
    return txt(obj(obj(this.rec.dados).avisos_vigentes)[qual]);
  }

  acessos(c) {
    let quem = txt(c.quem_usa, 'lista');
    const pessoas = h('textarea.campo.mono', { rows: '3', 'aria-label': 'Pessoas (uma por linha)' }, lista(c.acessos).map((x) => txt(x)).join('\n'));
    dialogoForm({
      titulo: `Quem usa ${txt(c.apelido)}`,
      corpo: [segmentos('Quem usa', [['lista', 'Só a lista'], ['todos', 'Todos']], quem, (v) => { quem = v; }, 'quem-usa-conta'), h('label.rotulo', 'Lista', pessoas)],
      enviar: async () => {
        const acessos = quem === 'lista' ? [...new Set(pessoas.value.split('\n').map((x) => x.trim()).filter(Boolean))] : [];
        const r = await emDialogo(provaAg('admin_nivel3', 'agente_conta.acessos', { conta_id: txt(c.conta_id), quem_usa: quem, acessos },
          (desafio) => mudar('PUT', `${ROTA}/contas/${enc(c.conta_id)}/acessos`, { quem_usa: quem, acessos, desafio_id: desafio, etag_base: txt(c.etag) })));
        if (!r) return false;
        this.recarregar();
      },
    });
  }

  async remover(c) {
    const ok = await confirmarDestrutivo({
      titulo: `Remover ${txt(c.apelido)}?`,
      texto: 'Turnos em andamento terminam antes; depois os perfis saem das máquinas. Nada disso apaga a conta no fornecedor.',
      rotuloOk: 'Remover conta',
    });
    if (!ok) return;
    try {
      const r = await provaAg(this.tipoConta(c.escopo_conta), 'agente_conta.remover', { conta_id: txt(c.conta_id) },
        (desafio) => mudar('DELETE', `${ROTA}/contas/${enc(c.conta_id)}`, { desafio_id: desafio, etag_base: txt(c.etag) }));
      if (!r) return;
      const { dados } = r;
      avisar(dados.fase === 'removida' ? 'Conta removida.' : `Remoção em andamento (${txt(dados.fase).replace(/_/g, ' ')}).`);
      this.recarregar();
    } catch (e) { avisar(textoErroAg(e), true); }
  }

  // ---------- Adicionar conta ----------
  adicionar(agentes, d, provedorInicial = '') {
    const admin = souAdminPessoa();
    const ligados = agentes.filter((a) => a.ligado !== false);
    if (!ligados.length) { avisar('Nenhum agente ligado nesta instalação.', true); return; }
    const porProv = new Map(ligados.map((a) => [txt(a.provedor), a]));
    const nos = nosDaPessoa(null, d);
    const noInicial = nos[0] || '';
    const primeiroInstalado = noInicial
      ? ligados.find((a) => estadoCliNoNo(noInicial, txt(a.provedor)) === 'instalada')
      : null;
    let provedor = provedorInicial && porProv.has(provedorInicial)
      ? provedorInicial
      : txt((primeiroInstalado || ligados[0]).provedor);
    let tipo = 'login_assinatura';
    let tipoManual = false;
    let escopo = 'pessoal';
    const rotuloOpcaoAgente = (p, noId) => {
      const nome = nomeDoAgente(p);
      const base = nome === p ? p : `${nome} (${p})`;
      const st = noId ? estadoCliNoNo(noId, p) : 'desconhecido';
      if (st === 'ausente') return `${base} · CLI não instalada nesta máquina`;
      if (st === 'corrompida') return `${base} · CLI corrompida nesta máquina`;
      return base;
    };
    const selProv = seletor('Agente', ligados.map((a) => {
      const p = txt(a.provedor);
      return [p, rotuloOpcaoAgente(p, noInicial)];
    }), provedor);
    const selNo = seletor('Máquina', nos.map((n) => [n, nomeMaquina(n)]), noInicial);
    const blocoCliAusente = h('div.alerta', { hidden: true, 'data-bloco': 'cli-ausente', role: 'note' });
    const atualizarOpcoesAgentesNo = () => {
      const noId = selNo.value;
      for (const opt of selProv.querySelectorAll('option')) {
        opt.textContent = rotuloOpcaoAgente(opt.value, noId);
      }
    };
    const atualizarAvisoCli = () => {
      const noId = selNo.value;
      const st = noId ? estadoCliNoNo(noId, provedor) : 'desconhecido';
      if (st !== 'ausente' && st !== 'corrompida') {
        blocoCliAusente.hidden = true;
        limpar(blocoCliAusente);
        return;
      }
      const guia = GUIA_INSTALAR_CLI[provedor] || { binario: provedor, comando: '', nota: 'Instale a CLI oficial deste provedor no PATH do serviço motor.' };
      const maq = nomeMaquina(noId);
      const msg = st === 'corrompida'
        ? `A CLI do ${nomeDoAgente(provedor)} (${guia.binario}) está marcada como corrompida em ${maq}. Reinstale a versão compatível e reinicie o serviço motor.`
        : `A CLI do ${nomeDoAgente(provedor)} (${guia.binario}) não está instalada em ${maq}. Instale na máquina e reinicie o serviço motor antes de conectar.`;
      const itens = [h('p', msg)];
      if (guia.comando) {
        itens.push(
          h('pre.mono', { 'data-cmd-cli': provedor }, guia.comando),
          h('div.acoes', botao('Copiar comando', { classe: 'pequeno', icone: 'copiar', 'data-acao': 'copiar-cmd-cli' }, () => copiarTexto(guia.comando, avisar))),
        );
      }
      if (guia.nota) {
        itens.push(h('p.apoio', guia.nota));
      }
      limpar(blocoCliAusente, itens);
      blocoCliAusente.hidden = false;
    };
    const apelido = h('input.campo', {
      type: 'text',
      value: '',
      maxlength: '64',
      autocomplete: 'off',
      placeholder: 'Opcional (ex.: claude 1, ou e-mail automático)',
      'aria-label': 'Apelido',
    });
    const selVariante = seletor('Provedor da chave', [
      ['gemini', 'Gemini API (GEMINI_API_KEY · Paid Terms / créditos Ultra)'],
      ['opencode', 'OpenCode (OPENCODE_API_KEY)'],
      ['lyber', 'Lyber (LYBER_API_KEY · modelos lyber/…)'],
    ], 'gemini');
    const blocoVariante = h('label.rotulo', { hidden: true, 'data-bloco': 'variante' }, 'Provedor da chave', selVariante);
    // DeepSeek Harness: a chave da DeepSeek (modelos deepseek-official:…) ou a do Lyber (modelos lyber:…).
    const selVarianteDeepseek = seletor('Provedor da chave', [
      ['deepseek', 'DeepSeek (DEEPSEEK_API_KEY)'],
      ['lyber', 'Lyber (LYBER_API_KEY · modelos lyber:…)'],
    ], 'deepseek');
    const blocoVarianteDeepseek = h('label.rotulo', { hidden: true, 'data-bloco': 'variante-deepseek' }, 'Provedor da chave', selVarianteDeepseek);
    const seg = campoSegredo('Chave de API');
    const sincronizarVariantePelaChave = (v) => {
      const limpa = String(v || '').trim();
      if (!/^lyber_/i.test(limpa)) return;
      if (provedor === 'deepseek') selVarianteDeepseek.value = 'lyber';
      else if (provedor === 'opencode') selVariante.value = 'lyber';
    };
    seg.input.addEventListener('input', () => sincronizarVariantePelaChave(seg.input.value));
    const dicaChave = h('p.apoio', { hidden: true, 'data-bloco': 'dica-chave' });
    const cientePiloto = h('input', { type: 'checkbox', 'aria-label': 'Estou ciente das regras do piloto Google AI Ultra' });
    const risco = h('input', { type: 'checkbox', 'aria-label': 'Li o aviso de risco da conta do time' });
    const blocoChave = h('div.form-grade', { hidden: true, 'data-bloco': 'chave' }, blocoVariante, blocoVarianteDeepseek, seg.el, dicaChave);
    const blocoPiloto = h('label.n4t-check', { hidden: true, 'data-bloco': 'piloto-google-ultra' },
      cientePiloto,
      ' Piloto Google AI Ultra (até 09/01/2027): @gmail.com pessoal com Ultra, reautentica em 7 dias, Unpaid Terms.');
    const blocoRisco = h('label.n4t-check', { hidden: true }, risco, ' Li o aviso: conta do time é usada por várias pessoas e as regras do fornecedor podem restringir esse uso.');
    const segTipo = segmentos('Forma da conta', [['login_assinatura', 'Assinatura (padrão)'], ['chave_api', 'Chave de API']], tipo, (v) => { tipoManual = true; tipo = v; atualizarVisibilidade(); }, 'tipo-conta');
    const atualizarVisibilidade = () => {
      const info = porProv.get(provedor) || {};
      const aceitos = lista(info.tipos_aceitos);
      const aceitaAssinatura = !aceitos.length || aceitos.includes('login_assinatura');
      const aceitaChave = !aceitos.length || aceitos.includes('chave_api');
      if (!tipoManual) {
        if (aceitaAssinatura) tipo = 'login_assinatura';
        else if (aceitaChave) tipo = 'chave_api';
      }
      const btAssin = segTipo.querySelector('[data-valor="login_assinatura"]');
      const btChave = segTipo.querySelector('[data-valor="chave_api"]');
      if (btAssin) btAssin.hidden = !aceitaAssinatura;
      if (btChave) btChave.hidden = !aceitaChave;
      if (tipo === 'chave_api' && !aceitaChave && aceitaAssinatura) tipo = 'login_assinatura';
      else if (tipo === 'login_assinatura' && !aceitaAssinatura && aceitaChave) tipo = 'chave_api';
      if (btAssin) btAssin.setAttribute('aria-checked', tipo === 'login_assinatura' ? 'true' : 'false');
      if (btChave) btChave.setAttribute('aria-checked', tipo === 'chave_api' ? 'true' : 'false');
      blocoChave.hidden = tipo !== 'chave_api';
      blocoVariante.hidden = !(tipo === 'chave_api' && provedor === 'opencode');
      blocoVarianteDeepseek.hidden = !(tipo === 'chave_api' && provedor === 'deepseek');
      const dica = DICA_CHAVE_API[provedor] || '';
      dicaChave.textContent = dica;
      dicaChave.hidden = !(tipo === 'chave_api' && dica);
      blocoPiloto.hidden = !(tipo === 'login_assinatura' && provedor === 'opencode');
      atualizarOpcoesAgentesNo();
      atualizarAvisoCli();
    };
    selProv.addEventListener('change', () => { provedor = selProv.value; tipoManual = false; atualizarVisibilidade(); });
    selNo.addEventListener('change', () => { tipoManual = false; atualizarVisibilidade(); });
    atualizarVisibilidade();
    dialogoForm({
      titulo: 'Adicionar conta',
      rotuloOk: 'Conectar',
      rotuloEnviando: 'Conectando…',
      corpo: [
        h('label.rotulo', 'Agente', selProv),
        h('label.rotulo', 'Forma', segTipo),
        admin ? h('label.rotulo', 'De quem', segmentos('Escopo da conta', [['pessoal', 'Minha'], ['time', 'Do time']], escopo, (v) => { escopo = v; blocoRisco.hidden = v !== 'time'; }, 'escopo-conta')) : null,
        h('label.rotulo', 'Apelido (opcional)', apelido),
        h('label.rotulo', 'Máquina onde o login acontece', selNo),
        blocoCliAusente, blocoPiloto, blocoChave, blocoRisco,
      ],
      enviar: async () => {
        if (!selNo.value) throw 'Nenhuma máquina tua disponível para o login.';
        const stCli = estadoCliNoNo(selNo.value, provedor);
        if (stCli === 'ausente') {
          const guia = GUIA_INSTALAR_CLI[provedor];
          throw `A CLI do ${nomeDoAgente(provedor)} não está instalada em ${nomeMaquina(selNo.value)}.${guia && guia.comando ? ` Rode: ${guia.comando}` : ' Instale a CLI no PATH do motor e reinicie o nó.'}`;
        }
        if (stCli === 'corrompida') {
          throw `A CLI do ${nomeDoAgente(provedor)} está marcada como corrompida em ${nomeMaquina(selNo.value)}. Reinstale a versão esperada e reinicie o serviço motor.`;
        }
        if (tipo === 'login_assinatura' && provedor === 'opencode' && !cientePiloto.checked) throw 'Confirme ciência das regras do piloto Google AI Ultra.';
        if (escopo === 'time' && !risco.checked) throw 'Aceite o aviso de risco da conta do time.';
        const corpo = { provedor, tipo, escopo_conta: escopo, no_id: selNo.value };
        const ap = txt(apelido.value).trim();
        if (ap) corpo.apelido = ap;
        if (escopo === 'time') {
          corpo.quem_usa = 'lista';
          corpo.acessos = [];
          corpo.risco = { aceito: true, aviso_versao: this.versaoAviso('risco_time') };
        }
        if (tipo === 'chave_api') {
          const valor = seg.lerEZerar();
          if (!valor || /[\r\n]/.test(valor)) throw 'A chave é uma linha única.';
          sincronizarVariantePelaChave(valor);
          if (provedor === 'opencode') corpo.variante = selVariante.value;
          if (provedor === 'deepseek') corpo.variante = selVarianteDeepseek.value;
          // Sem cofre escolhido, `cofre_id` fica fora (o esquema pede string; o Rust lê ausente e null igual).
          corpo.chave = { valor };
          corpo.cobranca = { ciente: true, aviso_versao: this.versaoAviso('cobranca') };
        }
        const r = await emDialogo(mudar('POST', `${ROTA}/contas`, corpo));
        if (!r) return false;
        const { dados, status } = r;
        if (status === 202 && dados.login) this.abrirLogin(obj(dados.login));
        else avisar('Conta conectada.');
        this.recarregar();
      },
    });
  }

  // ---------- Painel do fluxo de login (C10-12..C10-15) ----------
  abrirLogin(login) {
    const id = txt(login.login_id);
    if (!/^lg_[A-Za-z0-9]{1,64}$/.test(id)) return;
    if (!this.logins.has(id)) {
      const reg = { login, timer: null };
      this.logins.set(id, reg);
      reg.timer = setInterval(() => this.atualizarLogin(id), 3000);
    }
    this.atualizarLogin(id);
  }

  async atualizarLogin(id) {
    const reg = this.logins.get(id);
    if (!reg) return;
    try {
      const { dados } = await ler(`${ROTA}/contas/logins/${enc(id)}`);
      reg.login = obj(dados.login);
    } catch (e) {
      if (e && (e.status === 403 || e.status === 404)) { clearInterval(reg.timer); this.logins.delete(id); }
    }
    if (reg.login && ESTADOS_LOGIN_FIM.includes(reg.login.estado) && reg.timer) {
      clearInterval(reg.timer);
      reg.timer = null;
      if (reg.login.estado === 'concluido') this.recarregar();
    }
    this.aoMudar();
  }

  painelLogin(reg) {
    const l = obj(reg.login);
    const id = txt(l.login_id);
    const fim = ESTADOS_LOGIN_FIM.includes(l.estado);
    const url = l.conduz ? urlLoginSegura(l.endereco, l.host_endereco) : null;
    const contaAtual = lista(obj(this.rec.dados).contas).find((x) => txt(x.conta_id) === txt(l.conta_id));
    const nomeProv = nomeDoAgente(txt(l.provedor)) || txt(l.provedor);
    const ehReauth = txt(l.finalidade) === 'reautenticar' || Boolean(contaAtual && txt(contaAtual.apelido));
    const tituloLogin = ehReauth && contaAtual && txt(contaAtual.apelido)
      ? `Reconectar ${txt(contaAtual.apelido)} (${nomeProv})`
      : `Conectar ${nomeProv}`;
    const placeholderCod = l.provedor === 'opencode'
      ? 'http://127.0.0.1:...'
      : 'Cole aqui o código exibido após autorizar';
    const codigo = h('input.campo.mono.n4t-login-input', {
      type: 'text',
      autocomplete: 'off',
      spellcheck: 'false',
      maxlength: '2048',
      placeholder: placeholderCod,
      'aria-label': 'Código de retorno',
    });
    const fechar = () => { if (reg.timer) clearInterval(reg.timer); this.logins.delete(id); this.aoMudar(); };
    const enviarCodigo = async () => {
      const v = codigo.value.trim();
      codigo.value = '';
      if (!v || /[\r\n]/.test(v)) { avisar('Cole o código numa linha só.', true); return; }
      try { await mudar('POST', `${ROTA}/contas/logins/${enc(id)}/codigo`, { codigo: v }); this.atualizarLogin(id); } catch (e) { avisar(textoErroAg(e), true); }
    };
    codigo.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' && !ev.shiftKey) {
        ev.preventDefault();
        enviarCodigo();
      }
    });
    const btCancelar = !fim ? botao('Cancelar', { classe: 'fantasma pequeno', 'data-acao': 'cancelar-login' }, async () => {
      try { await mudar('POST', `${ROTA}/contas/logins/${enc(id)}/cancelar`, {}); this.atualizarLogin(id); } catch (e) { avisar(textoErroAg(e), true); }
    }) : null;
    const temInputCodigo = l.conduz && l.pede_codigo && l.estado === 'aguardando_pessoa';
    const tentativaAtual = num((Number(l.tentativas_codigo) || 0) + 1);
    const tentativasMax = num(l.tentativas_max || 3);
    const motivoTxt = motivoLoginLegivel(l.motivo_fim);
    const tomCard = l.estado === 'concluido' ? 'ok' : (l.estado === 'falhou' || l.estado === 'expirado' ? 'erro' : 'ativo');

    return h('section.cartao.n4t-login', {
      'aria-label': 'Login em andamento',
      'data-login': id,
      'data-estado-login': txt(l.estado),
      'data-tom': tomCard,
    },
      h('div.n4t-login-cab',
        h('div.n4t-login-tit',
          comSimbolo(txt(l.provedor), h('strong', tituloLogin)),
          h('span.selo.n4t-login-maq', { title: txt(l.no_id) }, seguro(nomeMaquina(l.no_id)))),
        h('div.n4t-login-meta',
          !fim && l.expira_em ? h('span.n4t-login-prazo', 'Vence em ', contagem(l.expira_em)) : null,
          h(`span.selo.${tomCard === 'ok' ? 'ok' : tomCard === 'erro' ? 'erro' : 'vez'}`, { 'data-estado-item': txt(l.estado) }, rotuloEstadoLogin(l.estado)))),
      l.estado === 'aguardando_administrador' ? h('p.apoio.n4t-login-nota', 'Esperando um administrador assumir este pedido.') : null,
      l.conduz && l.endereco && !url ? h('p.alerta', 'O endereço de login não passou na conferência e não será aberto.') : null,
      !fim && (url || temInputCodigo || (l.conduz && l.codigo_dispositivo))
        ? h('div.n4t-login-passos',
          url ? h('div.n4t-login-passo',
            h('div.n4t-login-passo-cab',
              h('span.n4t-login-num', '1'),
              h('div.n4t-login-passo-txt',
                h('strong', `Autorize no site (${txt(l.host_endereco)})`),
                h('p.apoio', ehReauth && contaAtual && txt(contaAtual.identificacao_mascarada)
                  ? `Entre com a conta ${txt(contaAtual.identificacao_mascarada)} e copie o código ao final.`
                  : 'Entre na conta que deseja conectar e copie o código exibido ao final.'))),
            h('div.n4t-login-passo-corpo',
              h('a.botao.primario.pequeno', {
                href: url,
                target: '_blank',
                rel: 'noopener noreferrer',
                referrerpolicy: 'no-referrer',
                'data-acao': 'abrir-login',
              }, `Abrir ${txt(l.host_endereco)} ↗`))) : null,
          l.conduz && l.codigo_dispositivo ? h('div.n4t-login-passo',
            h('div.n4t-login-passo-cab',
              h('span.n4t-login-num', url ? '2' : '1'),
              h('div.n4t-login-passo-txt', h('strong', 'Informe o código do aparelho'))),
            h('div.n4t-login-passo-corpo.n4t-login-inline',
              h('code.n4t-codigo', seguro(l.codigo_dispositivo)),
              botao('Copiar', { classe: 'pequeno', icone: 'copiar' }, () => copiarTexto(l.codigo_dispositivo, avisar)))) : null,
          temInputCodigo ? h('div.n4t-login-passo',
            h('div.n4t-login-passo-cab',
              h('span.n4t-login-num', url ? '2' : '1'),
              h('div.n4t-login-passo-txt',
                h('strong', l.provedor === 'opencode' ? 'Cole a URL de retorno' : 'Cole o código mostrado pelo site'),
                h('span.apoio', `Tentativa ${tentativaAtual} de ${tentativasMax}`))),
            h('div.n4t-login-passo-corpo',
              codigo,
              h('div.acoes.n4t-login-acoes',
                botao(l.provedor === 'opencode' ? 'Enviar retorno' : 'Enviar código', { classe: 'primario pequeno', 'data-acao': 'enviar-codigo' }, enviarCodigo),
                btCancelar))) : null)
        : null,
      l.conduz && l.comando_terminal ? h('div.n4t-login-passo',
        h('div.n4t-login-passo-cab',
          h('span.n4t-login-num', '1'),
          h('div.n4t-login-passo-txt', h('strong', 'Execute o comando no terminal da máquina'))),
        h('div.n4t-login-passo-corpo',
          h('code.n4t-codigo', seguro(l.comando_terminal)),
          h('div.acoes.n4t-login-acoes',
            botao('Copiar comando', { classe: 'pequeno', icone: 'copiar' }, () => copiarTexto(l.comando_terminal, avisar)),
            l.estado === 'aguardando_pessoa' ? botao('Já entrei', { classe: 'primario pequeno', 'data-acao': 'ja-entrei' }, async () => {
              try { await mudar('POST', `${ROTA}/contas/logins/${enc(id)}/conferir`, {}); this.atualizarLogin(id); } catch (e) { avisar(textoErroAg(e), true); }
            }) : null,
            btCancelar))) : null,
      motivoTxt ? h('div.n4t-login-erro', { role: 'alert' },
        h('strong', l.estado === 'falhou' ? 'Não foi possível concluir o login' : 'Situação'),
        h('p', seguro(motivoTxt))) : null,
      l.estado === 'concluido' ? h('p.n4t-login-ok', 'Conta autenticada e pronta para uso.') : null,
      (!temInputCodigo && !(l.conduz && l.comando_terminal) && btCancelar) || fim
        ? h('div.acoes.n4t-login-acoes',
          !temInputCodigo && !(l.conduz && l.comando_terminal) ? btCancelar : null,
          fim && l.estado !== 'concluido' ? botao('Tentar de novo', { classe: 'primario pequeno', 'data-acao': 'tentar-login' }, () => {
            fechar();
            const c = lista(obj(this.rec.dados).contas).find((x) => txt(x.conta_id) === txt(l.conta_id));
            if (c) this.fluxoNo(c, 'reautenticar', this.rec.dados);
          }) : null,
          fim ? botao('Fechar', { classe: 'fantasma pequeno' }, fechar) : null)
        : null,
    );
  }

  blocoPedidosTime(d) {
    const pedidos = lista(d.logins_aguardando_administrador);
    if (!souAdminPessoa() || !pedidos.length) return null;
    return h('section.n4t-pedidos', { 'aria-label': 'Pedidos de conta do time' },
      h('h2', `Contas do time esperando condução (${pedidos.length})`),
      ...pedidos.map((p) => h('article.cartao.orq-card', { 'data-pedido-login': txt(p.login_id) },
        h('p', seguro(`${txt(p.pessoa, 'alguém')} pediu ${txt(p.finalidade).replace(/_/g, ' ')} de ${txt(p.provedor)} em `), h('span', { title: txt(p.no_id) }, seguro(nomeMaquina(p.no_id)))),
        h('div.acoes', botao('Assumir', { classe: 'primario pequeno', 'data-acao': 'assumir-login' }, async () => {
          try {
            const r = await provaAg('admin_nivel3', 'agente_login.assumir', { login_id: txt(p.login_id) },
              (desafio) => mudar('POST', `${ROTA}/contas/logins/${enc(p.login_id)}/assumir`, { desafio_id: desafio }));
            if (!r) return;
            const { dados } = r;
            this.abrirLogin(obj(dados.login || { login_id: p.login_id }));
            this.recarregar();
          } catch (e) { avisar(textoErroAg(e), true); }
        })))));
  }

  blocoLocais(d) {
    const locais = lista(d.perfis_locais_nao_registrados);
    const admin = souAdminPessoa();
    return h('section.cartao.cfg-bloco', { 'aria-label': 'Perfis locais' },
      h('h2', 'Perfis que já estão nas máquinas'),
      locais.length
        ? h('ul.lista', locais.map((p) => h('li.n4t-linha', { 'data-perfil-local': `${txt(p.no_id)}:${txt(p.perfil)}` },
          h('span', comSimbolo(txt(p.agente), h('strong', txt(p.agente))), ' · ', h('span.mono', seguro(p.perfil)), ' em ', h('span', { title: txt(p.no_id) }, seguro(nomeMaquina(p.no_id)))),
          botao('Adotar perfil local', { classe: 'pequeno', 'data-acao': 'adotar-perfil' }, () => this.adotar(p)))))
        : h('p.apoio', 'Nenhum perfil solto nas tuas máquinas.'),
      admin ? h('div.acoes', botao('Importar de pasta', { classe: 'pequeno', 'data-acao': 'importar-pasta' }, () => this.importar(d))) : null,
    );
  }

  adotar(p) {
    const apelido = h('input.campo', { type: 'text', maxlength: '64', autocomplete: 'off', 'aria-label': 'Apelido', value: txt(p.perfil) });
    let escopo = 'pessoal';
    const risco = h('input', { type: 'checkbox', 'aria-label': 'Li o aviso de risco da conta do time' });
    const blocoRisco = h('label.n4t-check', { hidden: true }, risco, ' Li o aviso: conta do time é usada por várias pessoas e as regras do fornecedor podem restringir esse uso.');
    dialogoForm({
      titulo: 'Adotar perfil local',
      rotuloOk: 'Adotar',
      corpo: [
        h('p.apoio', 'O perfil fica onde está, sem cópia. Só a máquina dona dele adota.'),
        h('label.rotulo', 'Apelido', apelido),
        souAdminPessoa() ? segmentos('Escopo', [['pessoal', 'Minha'], ['time', 'Do time']], escopo, (v) => { escopo = v; blocoRisco.hidden = v !== 'time'; }, 'escopo-adotar') : null,
        blocoRisco,
      ],
      enviar: async () => {
        if (escopo === 'time' && !risco.checked) throw 'Aceite o aviso de risco da conta do time.';
        const riscoVer = escopo === 'time' ? this.versaoAviso('risco_time') : '';
        const corpo = { escopo_conta: escopo, apelido: apelido.value.trim() || txt(p.perfil), no_id: txt(p.no_id), perfil: txt(p.perfil) };
        if (escopo === 'time') corpo.risco = { aceito: true, aviso_versao: riscoVer };
        // : sem Passkey (a sessão basta); a prova só volta se o servidor pedir.
        const r = await emDialogo(provaAg(null, 'agente_conta.adotar', { provedor: txt(p.agente || p.provedor), escopo_conta: escopo, no_id: txt(p.no_id), perfil: txt(p.perfil), risco_aviso_versao: riscoVer },
          (desafio) => mudar('POST', `${ROTA}/contas/adotar`, { ...corpo, desafio_id: desafio })));
        if (!r) return false;
        avisar('Perfil adotado.');
        this.recarregar();
      },
    });
  }

  importar(d) {
    const ag = lista(d.agentes).filter((a) => a.ligado !== false);
    const prov = seletor('Agente', ag.map((a) => [txt(a.provedor), txt(a.provedor)]), txt((ag[0] || {}).provedor));
    const nos = nosDaPessoa(null, d);
    const no = seletor('Máquina', nos.map((n) => [n, nomeMaquina(n)]), nos[0] || '');
    const caminho = h('input.campo.mono', { type: 'text', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Caminho absoluto da pasta na máquina' });
    const apelido = h('input.campo', { type: 'text', maxlength: '64', autocomplete: 'off', 'aria-label': 'Apelido' });
    dialogoForm({
      titulo: 'Importar de pasta',
      rotuloOk: 'Importar',
      corpo: [
        h('p.apoio', 'Só administrador, com aparelho de administrador e a política da máquina liberando. O caminho vai à máquina e não fica gravado no servidor.'),
        h('label.rotulo', 'Agente', prov), h('label.rotulo', 'Máquina', no), h('label.rotulo', 'Pasta', caminho), h('label.rotulo', 'Apelido', apelido),
      ],
      enviar: async () => {
        if (!/^(\/|[A-Za-z]:\\)/.test(caminho.value.trim())) throw 'Use um caminho absoluto.';
        // : sem Passkey (a sessão basta); a prova só volta se o servidor pedir.
        const r = await emDialogo(provaAg(null, 'agente_conta.importar', { provedor: prov.value, escopo_conta: 'pessoal', no_id: no.value, caminho: caminho.value.trim(), risco_aviso_versao: '' },
          (desafio) => mudar('POST', `${ROTA}/contas/importar`, { provedor: prov.value, escopo_conta: 'pessoal', apelido: apelido.value.trim() || 'importada', no_id: no.value, caminho: caminho.value.trim(), desafio_id: desafio })));
        if (!r) return false;
        avisar('Importada.');
        this.recarregar();
      },
    });
  }

  /** "Rodar prova de isolamento" de um provedor num nó; sem Passkey (Leo). */
  botaoProvar(p) {
    return botao('Rodar prova de isolamento', { classe: 'pequeno', 'data-acao': 'provar-provedor' }, async () => {
      try {
        await mudar('POST', `${ROTA}/provedores/${enc(p.provedor)}/provar`, { no_id: txt(p.no_id) });
        avisar('Prova rodando.');
        this.recarregar();
      } catch (e) { avisar(textoErroAg(e), true); }
    });
  }

  /** Provedor que pede prova e nunca foi provado nesta máquina: sem ela, a conta por assinatura não entra. */
  blocoProvedoresSemProva(d) {
    const l = lista(d.provedores_sem_prova_no_no);
    if (!l.length) return null;
    return h('section.cartao.cfg-bloco', { 'aria-label': 'Agentes sem prova de isolamento' },
      h('h2', 'Agentes que pedem prova numa máquina'),
      h('p.apoio', 'Conta por assinatura só entra depois que a prova de isolamento passar nesta máquina.'),
      tabela('Agentes sem prova', ['Agente', 'Máquina', 'Ações'], l.map((p) => h('tr', { 'data-provedor-sem-prova': `${txt(p.provedor)}:${txt(p.no_id)}` },
        h('td', comSimbolo(txt(p.provedor), txt(p.provedor))), h('td', { title: txt(p.no_id) }, seguro(nomeMaquina(p.no_id))),
        h('td', h('div.acoes', this.botaoProvar(p)))))));
  }

  blocoProvedoresDesligados(d) {
    const l = lista(d.provedores_desligados_no_no);
    if (!l.length) return null;
    return h('section.cartao.cfg-bloco', { 'aria-label': 'Provedores desligados' },
      h('h2', 'Agentes desligados numa máquina'),
      h('p.apoio', 'A prova de isolamento reprovou. Rode a prova de novo; liberar é do administrador, só depois de uma prova aprovada.'),
      tabela('Provedores desligados', ['Agente', 'Máquina', 'Motivo', 'Desde', 'Ações'], l.map((p) => h('tr', { 'data-provedor-desligado': `${txt(p.provedor)}:${txt(p.no_id)}` },
        h('td', comSimbolo(txt(p.provedor), txt(p.provedor))), h('td', { title: txt(p.no_id) }, seguro(nomeMaquina(p.no_id))), h('td', rotuloMotivo(p.motivo)), h('td', quando(p.desligado_em)),
        h('td', h('div.acoes',
          this.botaoProvar(p),
          souAdminPessoa() && p.prova_ok_em ? botao('Liberar provedor', { classe: 'primario pequeno', 'data-acao': 'liberar-provedor' }, async () => {
            try {
              const r = await provaAg('admin_nivel3', 'agente_conta.provedor_liberar', { provedor: txt(p.provedor), no_id: txt(p.no_id) },
                (desafio) => mudar('POST', `${ROTA}/provedores/${enc(p.provedor)}/liberar`, { no_id: txt(p.no_id), desafio_id: desafio }));
              if (r) this.recarregar();
            } catch (e) {
              avisar(textoErroAg(e), true);
              if (e && e.codigo === 'provedor.liberacao_invalida') this.recarregar();
            }
          }) : null))))));
  }

  blocoResiduos(d) {
    const l = lista(d.residuos);
    if (!l.length) return null;
    const contas = new Map(lista(d.contas).map((c) => [txt(c.conta_id), c]));
    return h('section.cartao.cfg-bloco', { 'aria-label': 'Resíduos de credencial' },
      h('h2', 'Resíduos de credencial'),
      h('p.apoio', 'Perfis que não saíram de uma máquina. Confira na máquina e declare resolvido.'),
      tabela('Resíduos', ['Conta', 'Máquina', 'Motivo', 'Desde', ''], l.map((r) => h('tr', { 'data-residuo': `${txt(r.conta_id)}:${txt(r.no_id)}` },
        h('td', seguro(txt(obj(contas.get(txt(r.conta_id))).apelido, r.conta_id))), h('td', { title: txt(r.no_id) }, seguro(nomeMaquina(r.no_id))), h('td', rotuloMotivo(r.motivo_local)), h('td', quando(r.desde)),
        h('td', botao('Declarar resolvido', { classe: 'pequeno', 'data-acao': 'resolver-residuo' }, async () => {
          const c = obj(contas.get(txt(r.conta_id)));
          try {
            const ok = await provaAg(this.tipoConta(c.escopo_conta), 'agente_conta.residuo_resolver', { conta_id: txt(r.conta_id), no_id: txt(r.no_id) },
              (desafio) => mudar('POST', `${ROTA}/contas/${enc(r.conta_id)}/residuos`, { no_id: txt(r.no_id), desafio_id: desafio }));
            if (ok) this.recarregar();
          } catch (e) { avisar(textoErroAg(e), true); }
        }))))));
  }

  blocoRegras(d) {
    const regras = lista(d.regras);
    return h('section.cartao.cfg-bloco', { 'aria-label': 'Regras por pessoa e agente' },
      cabSecao('Regra por pessoa e agente', 'Qual conta cada pessoa usa em cada agente.',
        botao('Nova regra', { classe: 'pequeno', icone: 'novo', 'data-acao': 'nova-regra' }, () => this.novaRegra(d))),
      tabela('Regras', ['Pessoa', 'Agente', 'Regra'], regras.map((r) => h('tr', { 'data-regra-conta': `${txt(r.pessoa)}:${txt(r.provedor)}` },
        h('td', seguro(r.pessoa)), h('td', comSimbolo(txt(r.provedor), txt(r.provedor))), h('td', txt((REGRAS.find((x) => x[0] === r.regra) || [])[1], txt(r.regra)))))));
  }

  novaRegra(d) {
    const pessoa = h('input.campo', { type: 'text', autocomplete: 'off', 'aria-label': 'Pessoa' });
    const prov = seletor('Agente', lista(d.agentes).map((a) => [txt(a.provedor), txt(a.provedor)]), txt(obj(lista(d.agentes)[0]).provedor));
    let regra = 'so_propria';
    dialogoForm({
      titulo: 'Regra por pessoa e agente',
      corpo: [h('label.rotulo', 'Pessoa', pessoa), h('label.rotulo', 'Agente', prov), segmentos('Regra', REGRAS, regra, (v) => { regra = v; }, 'regra-conta')],
      enviar: async () => {
        if (!pessoa.value.trim()) throw 'Informe a pessoa.';
        const regras = [{ pessoa: pessoa.value.trim(), provedor: prov.value, regra }];
        const r = await emDialogo(provaAg('admin_nivel3', 'agente_conta.regras', { regras }, (desafio) => mudar('PUT', `${ROTA}/regras`, { regras, desafio_id: desafio })));
        if (!r) return false;
        this.recarregar();
      },
    });
  }

  // ---------- Redefinição gratuita de limite (banked reset, #105307) ----------
  blocoRedefinicao(d, contas) {
    const fila = obj(d.fila);
    const porId = new Map(contas.map((c) => [txt(c.conta_id), c]));
    const itens = lista(fila.itens).map((i) => ({ conta_id: txt(i.conta_id), entra: !!i.entra })).filter((i) => porId.has(i.conta_id));
    for (const c of contas) if (!itens.some((i) => i.conta_id === txt(c.conta_id))) itens.push({ conta_id: txt(c.conta_id), entra: false });
    const redefAtual = MODOS_REDEFINICAO.some(([k]) => k === txt(fila.redefinicao_modo)) ? txt(fila.redefinicao_modo) : 'alerta';
    const conf = {
      troca_automatica: !!fila.troca_automatica,
      retornar_a_primaria: !!fila.retornar_a_primaria,
      esperar_no_limite: !!fila.esperar_no_limite,
      estrategia: txt(fila.estrategia) || 'renova_primeiro',
      redefinicao_modo: redefAtual,
      redefinicao_chrome_sessao: txt(fila.redefinicao_chrome_sessao).trim(),
    };
    const descRedefinicao = (v) => (MODOS_REDEFINICAO.find(([k]) => k === v) || MODOS_REDEFINICAO[1])[2];
    const apoioRedefinicao = h('p.apoio', { 'data-fila-redefinicao-desc': '' }, descRedefinicao(conf.redefinicao_modo));
    const inpSessaoChrome = h('input.campo', {
      type: 'text',
      value: conf.redefinicao_chrome_sessao,
      maxlength: '64',
      autocomplete: 'off',
      placeholder: 'Padrão (primeira extensão Chrome conectada)',
      'aria-label': 'Sessão do Chrome para redefinição automática (opcional)',
      'data-campo': 'redefinicao-chrome-sessao',
    });
    inpSessaoChrome.addEventListener('input', () => { conf.redefinicao_chrome_sessao = inpSessaoChrome.value.trim(); });
    const blocoSessaoChrome = h('label.rotulo', { hidden: conf.redefinicao_modo !== 'chrome_automatico', 'data-bloco': 'redefinicao-chrome-sessao' },
      'Sessão do Chrome (opcional)',
      inpSessaoChrome);
    return h('section.cartao.cfg-bloco', { 'aria-label': 'Redefinição gratuita de limite', 'data-bloco': 'redefinicao-limite' },
      h('h2', 'Redefinição de limite (reset gratuito)'),
      h('div.n4t-linha',
        h('span', 'Quando as contas baterem no limite'),
        segmentos('Modo de redefinição gratuita de limite', MODOS_REDEFINICAO.map(([v, rot]) => [v, rot]), conf.redefinicao_modo, async (v) => {
          if (v === 'chrome_automatico' && conf.redefinicao_modo !== 'chrome_automatico') {
            const ok = await confirmarDestrutivo({
              titulo: 'Ligar redefinição automática via Chrome?',
              texto: 'Quando não houver outra conta livre do provedor, o CorpPane abrirá a página oficial em 2º plano pelo seu Chrome conectado para acionar o reset gratuito. Para imediatamente se encontrar login, CAPTCHA ou outra conta logada.',
              rotuloOk: 'Ligar modo automático',
            });
            if (!ok) return false;
          }
          conf.redefinicao_modo = v;
          apoioRedefinicao.textContent = descRedefinicao(v);
          blocoSessaoChrome.hidden = v !== 'chrome_automatico';
          return true;
        }, 'fila-redefinicao')),
      apoioRedefinicao,
      blocoSessaoChrome,
      h('div.acoes', botao('Salvar preferência', { classe: 'primario pequeno', 'data-acao': 'salvar-redefinicao' }, async () => {
        try {
          await mudar('PUT', `${ROTA}/fila`, {
            ...conf,
            aviso_troca_versao: conf.troca_automatica && fila.troca_automatica ? this.versaoAviso('troca_automatica') : undefined,
            itens: itens.map((i) => ({ conta_id: i.conta_id, entra: i.entra, cobranca_confirmada: i.entra && porId.get(i.conta_id).tipo === 'chave_api' ? true : undefined })),
            etag_base: txt(fila.etag),
          });
          avisar('Preferência salva.');
          this.recarregar();
        } catch (e) { avisar(textoErroAg(e), true); }
      })),
    );
  }

  // ---------- Consumo ----------
  // Ponto de montagem do Consumo do N3-B (aviso): `lazy/n3b-consumo.js` exporta
  // `montarConsumo(raiz, { aba })` e desenha tokens, conversas que mais gastaram e o time aqui.
  // Abre na aba Tokens: os limites 5 h/semanal já estão nos cartões de conta acima. Se o módulo
  // faltar ou falhar, fica a tabela própria abaixo. Import protegido, uma vez só.
  blocoConsumo() {
    if (consumoN3b === undefined) {
      consumoN3b = import('./n3b-consumo.js')
        .then((m) => (m && typeof m.montarConsumo === 'function' ? m.montarConsumo : null))
        .catch(() => null);
    }
    if (!this.montarN3b && !this.esperandoN3b) {
      this.esperandoN3b = true;
      consumoN3b.then((fn) => { if (fn) { this.montarN3b = fn; this.aoMudar(); } });
    }
    if (this.montarN3b) {
      if (!this.raizN3b) {
        this.raizN3b = h('div.n4t-consumo-n3b');
        try { this.montarN3b(this.raizN3b, { aba: 'tokens' }); } catch { this.montarN3b = null; this.raizN3b = null; }
      }
      if (this.raizN3b) return h('section.cartao.cfg-bloco', { 'aria-label': 'Consumo', 'data-consumo': 'n3b' }, h('h2', 'Consumo'), this.raizN3b);
    }
    this.consumo.carregar();
    return h('section.cartao.cfg-bloco', { 'aria-label': 'Consumo' },
      h('div.n4t-cab', h('h2', 'Consumo'), segmentos('Agrupar consumo', [['funcionario', 'Por funcionário'], ['modelo', 'Por modelo']], this.porConsumo, (v) => { this.porConsumo = v; this.consumo.carregar(true); }, 'agrupar-consumo')),
      this.consumo.render((c) => {
        const linhas = lista(c.linhas);
        const tot = obj(c.total);
        if (!linhas.length) return h('p.apoio', { 'data-estado': 'vazio' }, 'Sem consumo no período.');
        return [
          h('p.apoio', `De ${txt(c.de)} a ${txt(c.ate)} · ${num(tot.turnos)} turnos em ${num(tot.sessoes)} conversas.`),
          tabela('Consumo no período', [this.porConsumo === 'modelo' ? 'Modelo' : 'Funcionário', 'Conversas', 'Turnos', 'Entrada', 'Saída', 'Cache', 'Participação'], linhas.map((l) => h('tr',
            h('td', seguro(l.chave)), h('td.num', num(l.sessoes)), h('td.num', num(l.turnos)), h('td.num', num(l.tokens_entrada)), h('td.num', num(l.tokens_saida)),
            h('td.num', num((Number(l.tokens_cache_lida) || 0) + (Number(l.tokens_cache_gravada) || 0))),
            h('td', h('progress.n4t-progresso', { value: String(Math.max(0, Math.min(100, Number(l.participacao_pct) || 0))), max: '100', 'aria-label': `${Number(l.participacao_pct) || 0}%` }), ' ', h('span.num', `${(Number(l.participacao_pct) || 0).toFixed(1).replace('.', ',')}%`))))),
        ];
      }));
  }
}

/**
 * Z14 (main b9ea013): as 15 rotas de contas de agente provam com `i2_comum::exigir_nivel3` /
 * `exigir_titular`. O desafio se cria no C3 com `{acao_codigo, alvo}`, o `desafio_id` vai no corpo
 * da rota e o alvo tem exatamente os campos que a rota monta (ROTAS-FALTANDO-N4T.md §1).
 */
function desafioAg(tipo, codigo, alvo) {
  return obterDesafio(tipo, { acao_codigo: codigo, alvo });
}

const TIPOS_PROVA = new Set(['admin_nivel3', 'titular_reauth']);
const MSG_PROVA_AG = {
  'auth.nivel3_obrigatorio': 'Esta ação pede a confirmação forte (Passkey).',
  'auth.reauth_titular_obrigatoria': 'Esta ação pede que você confirme que é você.',
  'auth.desafio_expirado': 'A confirmação venceu. Faça a ação de novo.',
  'auth.desafio_acao_divergente': 'A confirmação não corresponde a esta ação. Feche e faça de novo pela tela.',
  'auth.dominio_desafio_invalido': 'A confirmação foi feita em outra instalação do núcleo. Faça de novo por esta tela.',
  'servidor.indisponivel': 'O núcleo está indisponível agora. Tente de novo em instantes.',
  'agente.nao_instalado': 'O CLI deste agente não está instalado nesta máquina.',
  'agente.indisponivel': 'O CLI deste agente não respondeu nesta máquina.',
  'cli.integridade_violada': 'O CLI deste agente falhou na verificação de integridade nesta máquina.',
  'provedor.liberacao_invalida': 'A liberação não vale mais: rode a prova de isolamento de novo antes de liberar.',
};

/** Mensagem clara para os erros da prova das contas de agente; o resto segue o `textoErro` comum. */
export function textoErroAg(e) {
  const cod = e && e.codigo;
  if (cod === 'conta.provedor_desligado' && e && e.detalhes && e.detalhes.motivo === 'cli_ausente') {
    return 'A CLI deste provedor não está instalada nesta máquina. Instale a CLI/adaptador no PATH do motor, reinicie o nó e tente novamente.';
  }
  if (cod && MSG_PROVA_AG[cod]) return `${MSG_PROVA_AG[cod]} (${cod})`;
  if (e && e.status === 503 && (!cod || cod === 'servidor.indisponivel') && !txt(e.mensagem)) {
    return `${MSG_PROVA_AG['servidor.indisponivel']} (${cod || 'servidor.indisponivel'})`;
  }
  return textoErro(e);
}

/**
 * Pede a prova (`tipo` null = a tela acha que a rota não pede), chama `enviar(desafio_id)` e repete
 * UMA vez, como em servidores: 403 `auth.nivel3_obrigatorio` / `auth.reauth_titular_obrigatoria`
 * (prova do tipo de `detalhes.tipo`, se a `detalhes.acao` for a mesma) ou `auth.desafio_expirado`
 * (desafio novo). Divergente, domínio, 503 e o resto sobem sem repetir. `undefined` = cancelou.
 */
export async function provaAg(tipo, acao, alvo, enviar, pedir = desafioAg) {
  let t = tipo;
  for (let tentativa = 0; ; tentativa++) {
    let desafio;
    if (t) {
      desafio = await pedir(t, acao, alvo);
      if (!desafio) return undefined;
    }
    try {
      return await enviar(desafio);
    } catch (e) {
      const cod = e && e.codigo;
      const det = obj(e && e.detalhes);
      const pede = cod === 'auth.nivel3_obrigatorio' || cod === 'auth.reauth_titular_obrigatoria';
      const repete = tentativa === 0 && (pede ? (!det.acao || det.acao === acao) : (cod === 'auth.desafio_expirado' && !!t));
      if (!repete) throw e;
      if (pede) t = TIPOS_PROVA.has(det.tipo) ? det.tipo : (cod === 'auth.nivel3_obrigatorio' ? 'admin_nivel3' : 'titular_reauth');
    }
  }
}

/** Em diálogo: o erro vira o texto claro que o `dialogoForm` mostra. */
const emDialogo = (p) => p.catch((e) => { throw textoErroAg(e); });

/** Promise do `montarConsumo` do N3-B (null se o módulo não existe ou não exporta). */
let consumoN3b;

/** Nós onde a pessoa pode conduzir login: os dela na lista de máquinas, mais os já citados nos perfis. */
function nosDaPessoa(c, d) {
  const s = new Set();
  for (const n of lista(estado.nos)) if (n && n.no && (n.dono === (estado.eu && estado.eu.pessoa) || !n.dono || souAdmin())) s.add(txt(n.no));
  for (const p of lista(c && c.perfis)) s.add(txt(p.no_id));
  for (const p of lista(obj(d).perfis_locais_nao_registrados)) s.add(txt(p.no_id));
  return [...s].filter(Boolean);
}

function escolherNo(nos, titulo) {
  return new Promise((ok) => {
    if (nos.length === 1) { ok(nos[0]); return; }
    if (!nos.length) { avisar('Nenhuma máquina tua conectada.', true); ok(null); return; }
    const sel = seletor('Máquina', nos.map((n) => [n, nomeMaquina(n)]), nos[0]);
    let escolhido = null;
    const dlg = dialogoForm({ titulo, rotuloOk: 'Continuar', corpo: [h('label.rotulo', 'Máquina', sel)], enviar: async () => { escolhido = sel.value; } });
    dlg.addEventListener('close', () => ok(escolhido));
  });
}

export { vazioN4 };
