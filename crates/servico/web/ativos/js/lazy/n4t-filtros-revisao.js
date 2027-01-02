// Configurações › Filtros de revisão + atalho "Sempre liberar…" em Por ti › Envios / Permissão.
//
// Permite definir regras que dispensam revisão humana em:
//  - SSH (orq_servidor_executar, tarefa_iniciar, tarefa_parar, sftp_escrever, tunel_abrir, tunel_fechar)
//  - Conectores MCP (ferramentas que mudam coisa em conectores configurados no modo "pede aprovação")
//  - Sessões locais (comandos/ferramentas de agentes quando não estão no modo sem permissão)
//
// Segurança:
//  - Regras SSH/Sessão são seguras por padrão (Portão 2 — sudo, rm -rf, /etc/, authorized_keys,
//    scripts remotos por pipe, reboot, etc. — continua exigindo revisão, salvo marcação explícita `permitir_privilegiado`
//    confirmada com Nível 3).
//  - Todo texto exibido passa por `seguro()` (M-73); zero HTML montado, zero inline style (C-8).

import { h, botao, limpar } from '../dom.js';
import { estado } from '../estado.js';
import { abrirDialogo, avisar } from '../dialogos.js';
import { txt } from '../util.js';
import {
  carregarCssN4, seguro, lista, obj, ler, mudar, textoErro, Recurso,
  interruptor, seletor, cabSecao, resumoTopo, vazioN4, abasInternas,
  dialogoForm, confirmarDestrutivo,
} from './n4t-comum.js';
import { corpoSha256N3 } from './servidores-api.js';
import { obterDesafio } from './n4t-desafio.js';

const ROTA = '/api/v1/config/filtros-revisao';
const ACAO_N3 = 'config.filtros_revisao.privilegiado';

const FLUXOS = Object.freeze([
  ['ssh', 'SSH (Servidores)'],
  ['conector', 'Conectores MCP'],
  ['sessao', 'Sessões locais'],
]);

const MODOS = Object.freeze([
  ['prefixo', 'Prefixo (começa com)'],
  ['exato', 'Exato (igual)'],
  ['glob', 'Curingas (* e ?)'],
]);

const OPS_SSH = Object.freeze([
  ['executar', 'Executar comando'],
  ['tarefa_iniciar', 'Iniciar tarefa'],
  ['tarefa_parar', 'Parar tarefa'],
  ['sftp_escrever', 'Escrever arquivo (SFTP)'],
  ['tunel_abrir', 'Abrir túnel'],
  ['tunel_fechar', 'Fechar túnel'],
]);

const OPS_SESSAO = Object.freeze([
  ['executar', 'Executar comando'],
  ['editar', 'Editar arquivo'],
  ['ler', 'Ler arquivo'],
  ['mcp', 'Ferramenta MCP'],
  ['outro', 'Outro'],
]);

const PRESETS_SEGUROS = Object.freeze([
  {
    rotulo: 'Docker leitura (ps/logs/inspect)',
    regra: { nome: 'Docker logs/ps/inspect', fluxo: 'ssh', operacoes: ['executar'], modo: 'glob', padrao: 'docker *', permitir_privilegiado: false },
  },
  {
    rotulo: 'Git leitura e pull',
    regra: { nome: 'Git pull no SSH', fluxo: 'ssh', operacoes: ['executar'], modo: 'prefixo', padrao: 'git pull', permitir_privilegiado: false },
  },
  {
    rotulo: 'PM2 listar e logs',
    regra: { nome: 'PM2 status/logs', fluxo: 'ssh', operacoes: ['executar'], modo: 'prefixo', padrao: 'pm2', permitir_privilegiado: false },
  },
  {
    rotulo: 'Cargo test/check (Sessão)',
    regra: { nome: 'Cargo test/check local', fluxo: 'sessao', operacoes: ['executar'], modo: 'prefixo', padrao: 'cargo', permitir_privilegiado: false },
  },
  {
    rotulo: 'Node / npm test (Sessão)',
    regra: { nome: 'Testes Node/npm local', fluxo: 'sessao', operacoes: ['executar'], modo: 'prefixo', padrao: 'npm test', permitir_privilegiado: false },
  },
]);

function souAdminPessoa() {
  return Boolean(estado.eu && estado.eu.tipo_ator === 'pessoa' && estado.eu.papel === 'administrador');
}

function rotuloFluxo(f) {
  const m = FLUXOS.find((x) => x[0] === f);
  return m ? m[1] : txt(f);
}

function rotuloModo(m) {
  const x = MODOS.find((i) => i[0] === m);
  return x ? x[1] : txt(m);
}

function rotuloOp(fluxo, op) {
  const base = fluxo === 'ssh' ? OPS_SSH : fluxo === 'sessao' ? OPS_SESSAO : [];
  const achou = base.find((x) => x[0] === op);
  return achou ? achou[1] : op;
}

function assinaturaRegra(r) {
  const ops = lista(r.operacoes).map((x) => String(x || '').trim().toLowerCase()).filter(Boolean).sort();
  return [
    txt(r.fluxo),
    ops.join(','),
    txt(r.alvo).trim().toLowerCase(),
    r.funcionario_id ? String(r.funcionario_id) : '',
    txt(r.modo || 'prefixo'),
    txt(r.padrao).trim(),
    Boolean(r.permitir_privilegiado),
    Boolean(r.permitir_fora_da_pasta),
  ].join('|');
}

export function mudancaExigeNivel3(anteriores, novas) {
  const prev = new Set(
    lista(anteriores)
      .filter((r) => r && r.ativa !== false && (r.permitir_privilegiado || r.permitir_fora_da_pasta))
      .map(assinaturaRegra),
  );
  return lista(novas).some((r) => r
    && r.ativa !== false
    && (r.permitir_privilegiado || r.permitir_fora_da_pasta)
    && !prev.has(assinaturaRegra(r)));
}

async function enviarComNivel3SePreciso(metodo, caminho, payload, exigeN3) {
  if (!exigeN3) {
    return mudar(metodo, caminho, payload);
  }
  const sha = await corpoSha256N3(payload);
  const desafioId = await obterDesafio('admin_nivel3', {
    acao_codigo: ACAO_N3,
    alvo: { operacao: ACAO_N3, corpo_sha256: sha },
  });
  if (!desafioId) return null;
  return mudar(metodo, caminho, { ...payload, desafio_nivel3_id: desafioId });
}

function placeholderPadrao(fluxo, ops) {
  if (fluxo === 'conector') return 'Ex.: add_coupon ou list_* (ferramenta do conector)';
  if (fluxo === 'sessao') {
    if (ops.length === 1 && ops[0] === 'editar') return 'Ex.: /srv/app/config/* ou *.md';
    if (ops.length === 1 && ops[0] === 'mcp') return 'Ex.: orq_ideias ou github_*';
    return 'Ex.: cargo test, npm run build, git status';
  }
  if (ops.length === 1 && ops[0] === 'sftp_escrever') return 'Ex.: /srv/app/config/*';
  if (ops.length === 1 && (ops[0] === 'tunel_abrir' || ops[0] === 'tunel_fechar')) return 'Ex.: 127.0.0.1:5432';
  return 'Ex.: docker compose logs, git pull, systemctl restart app';
}

function opcoesAlvoParaFluxo(fluxo, opcoes) {
  const op = obj(opcoes);
  if (fluxo === 'ssh') {
    return [['', 'Todos os servidores SSH'], ...lista(op.servidores).map((s) => [txt(s.slug || s.id), `${txt(s.nome || s.slug || s.id)} (${txt(s.slug || s.id)})`])];
  }
  if (fluxo === 'conector') {
    return [['', 'Todos os conectores'], ...lista(op.conectores).map((c) => [txt(c.slug), `${txt(c.nome || c.slug)} (${txt(c.slug)})`])];
  }
  return [['', 'Todos os agentes / nós'], ...lista(op.agentes).map((a) => [txt(a), txt(a)])];
}

function opcoesFuncionarios(opcoes) {
  return [
    ['', 'Todos os funcionários'],
    ...lista(obj(opcoes).funcionarios).map((f) => [String(f.id), f.slug ? `@${txt(f.slug)} · ${txt(f.nome)}` : txt(f.nome || f.id)]),
  ];
}

function rotuloAlvoRegra(r, opcoes) {
  const a = txt(r.alvo).trim();
  if (!a) {
    return r.fluxo === 'ssh' ? 'Todos os servidores' : r.fluxo === 'conector' ? 'Todos os conectores' : 'Todos os agentes';
  }
  const op = obj(opcoes);
  if (r.fluxo === 'ssh') {
    const s = lista(op.servidores).find((x) => x && (x.slug === a || x.id === a));
    return s ? `${txt(s.nome || s.slug)} (${txt(s.slug)})` : a;
  }
  if (r.fluxo === 'conector') {
    const c = lista(op.conectores).find((x) => x && x.slug === a);
    return c ? `${txt(c.nome || c.slug)} (${txt(c.slug)})` : a;
  }
  return a;
}

function rotuloFuncionarioRegra(r, opcoes) {
  if (!r.funcionario_id) return 'Todos os funcionários';
  const f = lista(obj(opcoes).funcionarios).find((x) => x && Number(x.id) === Number(r.funcionario_id));
  if (!f) return `Funcionário #${r.funcionario_id}`;
  return f.slug ? `@${txt(f.slug)}` : txt(f.nome || f.id);
}

/**
 * Monta formulário de criação/edição de regra (usado no Painel de Configurações e no atalho de Por ti).
 */
function montarFormularioRegra(inicial, opcoes, { permitirTrocarFluxo = true } = {}) {
  const draft = {
    id: txt(inicial && inicial.id),
    nome: txt(inicial && inicial.nome),
    ativa: inicial ? inicial.ativa !== false : true,
    fluxo: FLUXOS.some((x) => x[0] === (inicial && inicial.fluxo)) ? inicial.fluxo : 'ssh',
    operacoes: lista(inicial && inicial.operacoes).map((x) => txt(x)),
    alvo: txt(inicial && inicial.alvo),
    funcionario_id: inicial && inicial.funcionario_id ? String(inicial.funcionario_id) : '',
    modo: MODOS.some((x) => x[0] === (inicial && inicial.modo)) ? inicial.modo : 'prefixo',
    padrao: txt(inicial && inicial.padrao),
    permitir_privilegiado: Boolean(inicial && inicial.permitir_privilegiado),
    permitir_fora_da_pasta: Boolean(inicial && inicial.permitir_fora_da_pasta),
    observacao: txt(inicial && inicial.observacao),
  };

  const inNome = h('input.campo', { type: 'text', maxlength: '120', placeholder: 'Ex.: Docker logs na VPS', value: draft.nome });
  const selFluxo = seletor('Fluxo', FLUXOS, draft.fluxo, { disabled: permitirTrocarFluxo ? undefined : true });
  const selModo = seletor('Tipo de casamento', MODOS, draft.modo);
  const inPadrao = h('input.campo.mono', { type: 'text', maxlength: '512', value: draft.padrao, placeholder: placeholderPadrao(draft.fluxo, draft.operacoes) });
  const inObs = h('input.campo', { type: 'text', maxlength: '300', placeholder: 'Por que esta regra é segura (opcional)', value: draft.observacao });

  const slotAlvo = h('div');
  const slotOps = h('div');
  const slotExtras = h('div');
  const selFunc = seletor('Funcionário', opcoesFuncionarios(opcoes), draft.funcionario_id);

  let selAlvoEl = null;
  let inAlvoCustom = null;

  const redesenharAlvo = () => {
    const listaOp = opcoesAlvoParaFluxo(draft.fluxo, opcoes);
    const temAtual = !draft.alvo || listaOp.some((x) => x[0] === draft.alvo);
    if (!temAtual && draft.alvo) listaOp.push([draft.alvo, `${draft.alvo} (atual)`]);
    selAlvoEl = seletor('Escopo de alvo', listaOp, draft.alvo);
    selAlvoEl.addEventListener('change', () => { draft.alvo = selAlvoEl.value; });
    inAlvoCustom = draft.fluxo === 'sessao'
      ? h('input.campo', { type: 'text', maxlength: '128', placeholder: 'Ou informe ID de nó / agente específico (opcional)', value: '' })
      : null;
    if (inAlvoCustom) {
      inAlvoCustom.addEventListener('input', () => {
        const v = inAlvoCustom.value.trim();
        if (v) draft.alvo = v;
        else if (selAlvoEl) draft.alvo = selAlvoEl.value;
      });
    }
    const rot = draft.fluxo === 'ssh' ? 'Servidor SSH' : draft.fluxo === 'conector' ? 'Conector MCP' : 'Agente ou nó';
    limpar(slotAlvo, h('label.rotulo', rot, selAlvoEl), inAlvoCustom);
  };

  const redesenharOps = () => {
    const ops = draft.fluxo === 'ssh' ? OPS_SSH : draft.fluxo === 'sessao' ? OPS_SESSAO : [];
    if (!ops.length) {
      limpar(slotOps);
      return;
    }
    const checks = ops.map(([cod, rot]) => {
      const cb = h('input', { type: 'checkbox', checked: draft.operacoes.includes(cod) ? true : undefined });
      cb.addEventListener('change', () => {
        if (cb.checked) {
          if (!draft.operacoes.includes(cod)) draft.operacoes.push(cod);
        } else {
          draft.operacoes = draft.operacoes.filter((x) => x !== cod);
        }
        inPadrao.placeholder = placeholderPadrao(draft.fluxo, draft.operacoes);
      });
      return h('label.n4t-filtro-chk', cb, h('span', rot));
    });
    limpar(slotOps,
      h('fieldset.n4t-filtro-ops',
        h('legend', 'Operações (vazio = todas deste fluxo)'),
        h('div.n4t-filtro-ops-grid', ...checks)),
    );
  };

  const redesenharExtras = () => {
    if (draft.fluxo === 'conector') {
      draft.permitir_privilegiado = false;
      draft.permitir_fora_da_pasta = false;
      limpar(slotExtras, h('p.apoio', 'Só dispensa revisão em conectores no modo "pede aprovação". Conectores em "só leitura" continuam bloqueados para escrita.'));
      return;
    }
    const chkPriv = h('input', { type: 'checkbox', checked: draft.permitir_privilegiado ? true : undefined, 'data-campo-priv': '1' });
    chkPriv.addEventListener('change', () => { draft.permitir_privilegiado = chkPriv.checked; });
    const nos = [
      h('label.n4t-filtro-chk.n4t-filtro-priv',
        chkPriv,
        h('span', 'Liberar também comandos privilegiados / Portão 2 (sudo, rm -rf, /etc/, authorized_keys, scripts remotos por pipe, systemctl restart) — exige Nível 3')),
      h('p.apoio', 'Desmarcado (padrão seguro): mesmo que o padrão case, comandos destrutivos/privilegiados continuam pedindo tua confirmação.'),
    ];
    if (draft.fluxo === 'sessao') {
      const chkFora = h('input', { type: 'checkbox', checked: draft.permitir_fora_da_pasta ? true : undefined, 'data-campo-fora': '1' });
      chkFora.addEventListener('change', () => { draft.permitir_fora_da_pasta = chkFora.checked; });
      nos.push(
        h('label.n4t-filtro-chk.n4t-filtro-priv',
          chkFora,
          h('span', 'Liberar também caminhos fora da pasta da sessão — exige Nível 3')),
      );
    } else {
      draft.permitir_fora_da_pasta = false;
    }
    limpar(slotExtras, ...nos);
  };

  selFluxo.addEventListener('change', () => {
    draft.fluxo = selFluxo.value;
    draft.operacoes = [];
    draft.alvo = '';
    inPadrao.placeholder = placeholderPadrao(draft.fluxo, draft.operacoes);
    redesenharAlvo();
    redesenharOps();
    redesenharExtras();
  });
  selModo.addEventListener('change', () => { draft.modo = selModo.value; });
  selFunc.addEventListener('change', () => { draft.funcionario_id = selFunc.value; });
  inNome.addEventListener('input', () => { draft.nome = inNome.value; });
  inPadrao.addEventListener('input', () => { draft.padrao = inPadrao.value; });
  inObs.addEventListener('input', () => { draft.observacao = inObs.value; });

  redesenharAlvo();
  redesenharOps();
  redesenharExtras();

  const nos = [
    h('div.n4t-rede-form-grid',
      h('label.rotulo', 'Fluxo', selFluxo),
      h('label.rotulo', 'Casamento', selModo),
    ),
    h('label.rotulo', 'Padrão (comando, caminho ou ferramenta)', inPadrao),
    h('p.apoio', 'Em comandos shell, "Prefixo" e "Curingas" bloqueiam encadeamentos ocultos (; && || | $(...)) a menos que estejam no próprio padrão.'),
    h('div.n4t-rede-form-grid', slotAlvo, h('label.rotulo', 'Funcionário', selFunc)),
    slotOps,
    h('label.rotulo', 'Nome amigável (opcional)', inNome),
    h('label.rotulo', 'Observação (opcional)', inObs),
    slotExtras,
  ];

  const lerRegra = () => {
    const padrao = txt(inPadrao.value).trim();
    if (!padrao) throw 'Informe o padrão (comando, caminho ou ferramenta).';
    const fidNum = draft.funcionario_id ? Number(draft.funcionario_id) : null;
    return {
      ...(draft.id ? { id: draft.id } : {}),
      nome: txt(inNome.value).trim(),
      ativa: draft.ativa !== false,
      fluxo: draft.fluxo,
      operacoes: draft.fluxo === 'conector' ? [] : [...draft.operacoes],
      alvo: txt(draft.alvo).trim() || null,
      funcionario_id: Number.isInteger(fidNum) && fidNum > 0 ? fidNum : null,
      modo: draft.modo,
      padrao,
      permitir_privilegiado: draft.fluxo === 'conector' ? false : Boolean(draft.permitir_privilegiado),
      permitir_fora_da_pasta: draft.fluxo === 'sessao' ? Boolean(draft.permitir_fora_da_pasta) : false,
      observacao: txt(inObs.value).trim(),
    };
  };

  return { nos, lerRegra };
}

// ---------------------------------------------------------------------------
// Painel principal em Configurações › Filtros de revisão
// ---------------------------------------------------------------------------
export class PainelFiltrosRevisao {
  constructor({ aoMudar }) {
    carregarCssN4();
    this.aoMudar = aoMudar;
    this.abaFluxo = 'todos';
    this.filtroEstado = 'todas';
    this.busca = '';
    this.teste = { fluxo: 'ssh', operacao: 'executar', alvo: '', funcionario_id: '', texto: '', fora_da_pasta: false, resultado: null, erro: '' };
    this.rec = new Recurso((s) => ler(ROTA, s).then((x) => x.dados), { aoMudar });
  }

  zerar() {
    this.rec.zerar();
  }

  async salvarLista(d, novasRegras, msgOk = 'Filtros salvos.') {
    const anteriores = lista(d.regras);
    const exigeN3 = mudancaExigeNivel3(anteriores, novasRegras);
    const payload = { regras: novasRegras, etag_base: txt(d.etag) || undefined };
    const r = await enviarComNivel3SePreciso('PUT', ROTA, payload, exigeN3);
    if (!r) return false;
    avisar(msgOk);
    await this.rec.carregar(true);
    return true;
  }

  abrirModalRegra(d, existente = null) {
    const opcoes = obj(d.opcoes);
    const form = montarFormularioRegra(existente, opcoes, { permitirTrocarFluxo: true });
    dialogoForm({
      titulo: existente ? 'Editar regra de filtro' : 'Nova regra sem revisão',
      rotuloOk: existente ? 'Salvar regra' : 'Adicionar regra',
      corpo: form.nos,
      enviar: async () => {
        const nova = form.lerRegra();
        const atuais = lista(d.regras);
        const listaNova = existente
          ? atuais.map((r) => (r.id === existente.id ? { ...r, ...nova, id: existente.id } : r))
          : [...atuais, nova];
        const ok = await this.salvarLista(d, listaNova, existente ? 'Regra atualizada.' : 'Regra adicionada.');
        return ok;
      },
    });
  }

  render() {
    this.rec.carregar();
    return this.rec.render((d) => {
      const regras = lista(d.regras);
      const opcoes = obj(d.opcoes);
      const podeEditar = Boolean(d.pode_editar && souAdminPessoa());

      const ativas = regras.filter((r) => r.ativa !== false).length;
      const qtdSsh = regras.filter((r) => r.fluxo === 'ssh').length;
      const qtdCon = regras.filter((r) => r.fluxo === 'conector').length;
      const qtdSes = regras.filter((r) => r.fluxo === 'sessao').length;

      const abas = abasInternas('Filtrar por fluxo', [
        ['todos', 'Todos', regras.length],
        ['ssh', 'SSH', qtdSsh],
        ['conector', 'Conectores', qtdCon],
        ['sessao', 'Sessões', qtdSes],
      ], this.abaFluxo, (id) => { this.abaFluxo = id; this.aoMudar(); }, 'filtros');

      const slotLista = h('div');
      const desenharLista = () => {
        const q = this.busca.trim().toLowerCase();
        const visiveis = regras.filter((r) => {
          if (this.abaFluxo !== 'todos' && r.fluxo !== this.abaFluxo) return false;
          if (this.filtroEstado === 'ativas' && r.ativa === false) return false;
          if (this.filtroEstado === 'pausadas' && r.ativa !== false) return false;
          if (this.filtroEstado === 'portao2' && !r.permitir_privilegiado && !r.permitir_fora_da_pasta) return false;
          if (!q) return true;
          return [r.nome, r.padrao, r.alvo, r.observacao, rotuloAlvoRegra(r, opcoes), rotuloFuncionarioRegra(r, opcoes)]
            .some((x) => txt(x).toLowerCase().includes(q));
        });
        const el = visiveis.length
          ? h('ul.lista.n4t-filtros-lista', ...visiveis.map((r) => this.renderCartaoRegra(d, r, opcoes, podeEditar)))
          : vazioN4(
            regras.length ? 'Nenhuma regra neste filtro' : 'Nenhuma regra cadastrada',
            regras.length
              ? 'Limpe a busca ou troque de aba para ver as outras regras.'
              : 'Comandos SSH fora da lista somente-leitura, ferramentas de escrita em conectores e comandos locais de sessão continuam pedindo revisão até você liberar padrões aqui ou direto em Por ti › Envios.',
            podeEditar ? botao('Criar primeira regra', { classe: 'primario pequeno' }, () => this.abrirModalRegra(d, null)) : null,
          );
        limpar(slotLista, el);
      };
      desenharLista();

      const inBusca = h('input.campo', {
        type: 'search',
        placeholder: 'Buscar padrão, servidor, conector ou funcionário…',
        value: this.busca,
        'data-campo': 'filtros-busca',
        'aria-label': 'Buscar regras de filtro',
      });
      inBusca.addEventListener('input', () => { this.busca = inBusca.value; desenharLista(); });

      const filtrosEstadoEl = h('div.acoes', { role: 'group', 'aria-label': 'Filtrar por estado' },
        [['todas', 'Todas'], ['ativas', 'Ativas'], ['pausadas', 'Pausadas'], ['portao2', 'Portão 2 liberado']].map(([id, rot]) => {
          const bt = h('button.chip', {
            type: 'button',
            'data-filtro-estado': id,
            'aria-pressed': this.filtroEstado === id ? 'true' : 'false',
          }, rot);
          bt.addEventListener('click', () => {
            this.filtroEstado = id;
            this.aoMudar();
          });
          return bt;
        }),
      );

      const presetsEl = podeEditar ? h('details.cartao.cfg-bloco', { 'aria-label': 'Atalhos seguros', open: regras.length === 0 },
        h('summary', 'Atalhos rápidos (seguros, Portão 2 continua protegido)'),
        h('div.acoes', ...PRESETS_SEGUROS.map((pr) => botao(`+ ${pr.rotulo}`, { classe: 'pequeno fantasma', 'data-preset': pr.regra.padrao }, async () => {
          try {
            const { dados } = await mudar('POST', `${ROTA}/regras`, { regra: pr.regra });
            avisar(dados && dados.criada ? `Regra "${pr.rotulo}" adicionada.` : `Regra "${pr.rotulo}" já existia.`);
            this.rec.carregar(true);
          } catch (e) { avisar(textoErro(e), true); }
        }))),
      ) : null;

      return [
        cabSecao(
          'Filtros de revisão',
          podeEditar
            ? 'Libere comandos SSH, ferramentas de conectores e comandos locais que não precisam parar em Por ti. Comandos destrutivos (Portão 2) continuam retidos por padrão.'
            : 'Somente administradores podem alterar filtros de revisão.',
          podeEditar ? botao('Nova regra', { classe: 'primario pequeno', 'data-acao': 'nova-regra-filtro' }, () => this.abrirModalRegra(d, null)) : null,
        ),
        resumoTopo([
          [ativas, 'Ativas', ativas ? 'ok' : ''],
          [qtdSsh, 'SSH'],
          [qtdCon, 'Conectores'],
          [qtdSes, 'Sessões'],
        ]),
        regras.length === 0 ? presetsEl : null,
        h('section.cartao.cfg-bloco', { 'aria-label': 'Regras cadastradas' },
          abas.barra,
          h('div.n4t-rede-barra-filtros', inBusca, filtrosEstadoEl),
          slotLista,
        ),
        regras.length > 0 ? presetsEl : null,
        this.renderTestador(opcoes),
      ];
    });
  }

  renderCartaoRegra(d, r, opcoes, podeEditar) {
    const opsTexto = lista(r.operacoes).length
      ? lista(r.operacoes).map((o) => rotuloOp(r.fluxo, o)).join(', ')
      : (r.fluxo === 'conector' ? 'Ferramenta MCP' : 'Todas as operações');

    const seloSeguranca = r.permitir_privilegiado
      ? h('span.selo.erro', r.permitir_fora_da_pasta ? 'Portão 2 + fora da pasta (N3)' : 'Portão 2 liberado (N3)')
      : r.permitir_fora_da_pasta
        ? h('span.selo.erro', 'Fora da pasta (N3)')
        : h('span.selo.ok', 'Portão 2 protegido');
    const selos = [
      h('span.selo.marca', rotuloFluxo(r.fluxo)),
      seloSeguranca,
    ];
    const metaLinha = [
      rotuloModo(r.modo),
      rotuloAlvoRegra(r, opcoes),
      rotuloFuncionarioRegra(r, opcoes),
    ].filter(Boolean).join(' · ');

    const swAtiva = podeEditar
      ? interruptor(`Ativar regra ${txt(r.nome || r.padrao)}`, r.ativa !== false, async (ligar) => {
        const novas = lista(d.regras).map((x) => (x.id === r.id ? { ...x, ativa: ligar } : x));
        try {
          const ok = await this.salvarLista(d, novas, ligar ? 'Regra ativada.' : 'Regra pausada.');
          return ok !== false;
        } catch (e) { avisar(textoErro(e), true); return false; }
      }, { id: `regra-${r.id}` })
      : h('span.apoio.n4t-filtro-estado', r.ativa !== false ? 'ativa' : 'pausada');

    const acoes = podeEditar ? h('div.acoes',
      botao('Editar', { classe: 'pequeno fantasma', 'data-acao': 'editar-regra' }, () => this.abrirModalRegra(d, r)),
      botao('Remover', { classe: 'pequeno fantasma', 'data-acao': 'remover-regra' }, async () => {
        const ok = await confirmarDestrutivo({
          titulo: 'Remover regra de filtro?',
          texto: `O padrão "${txt(r.padrao)}" voltará a pedir revisão humana.`,
          rotuloOk: 'Remover',
        });
        if (!ok) return;
        try {
          await this.salvarLista(d, lista(d.regras).filter((x) => x.id !== r.id), 'Regra removida.');
        } catch (e) { avisar(textoErro(e), true); }
      }),
    ) : null;

    return h('li.n4t-filtro-item', { 'data-regra-id': txt(r.id), 'data-ativa': r.ativa !== false ? '1' : '0' },
      h('div.n4t-filtro-topo',
        h('div.n4t-filtro-ident',
          r.nome ? h('strong', seguro(r.nome)) : null,
          h('code.n4t-filtro-padrao', seguro(r.padrao)),
          h('span.apoio', opsTexto),
        ),
        swAtiva,
      ),
      h('div.n4t-filtro-selos', ...selos),
      h('p.apoio.n4t-filtro-meta', metaLinha),
      r.observacao ? h('p.apoio', seguro(r.observacao)) : null,
      acoes,
    );
  }

  renderTestador(opcoes) {
    const t = this.teste;
    const selFluxo = seletor('Fluxo do teste', FLUXOS, t.fluxo);
    const opsLista = t.fluxo === 'ssh' ? OPS_SSH : t.fluxo === 'sessao' ? OPS_SESSAO : [['', 'Ferramenta']];
    const opAtual = opsLista.some((x) => x[0] === t.operacao) ? t.operacao : opsLista[0][0];
    t.operacao = opAtual;
    const selOp = seletor('Operação do teste', opsLista, opAtual);
    const selAlvo = seletor('Alvo do teste', opcoesAlvoParaFluxo(t.fluxo, opcoes), t.alvo);
    const selFunc = seletor('Funcionário do teste', opcoesFuncionarios(opcoes), t.funcionario_id);
    const inTexto = h('input.campo.mono', {
      type: 'text',
      value: t.texto,
      'data-campo': 'filtros-teste-texto',
      placeholder: placeholderPadrao(t.fluxo, opAtual ? [opAtual] : []),
      'aria-label': 'Comando, caminho ou ferramenta para testar',
    });
    const chkFora = t.fluxo === 'sessao'
      ? h('input', { type: 'checkbox', checked: t.fora_da_pasta ? true : undefined })
      : null;

    selFluxo.addEventListener('change', () => {
      t.fluxo = selFluxo.value;
      t.alvo = '';
      t.operacao = t.fluxo === 'conector' ? '' : 'executar';
      t.resultado = null;
      this.aoMudar();
    });
    selOp.addEventListener('change', () => { t.operacao = selOp.value; });
    selAlvo.addEventListener('change', () => { t.alvo = selAlvo.value; });
    selFunc.addEventListener('change', () => { t.funcionario_id = selFunc.value; });
    inTexto.addEventListener('input', () => { t.texto = inTexto.value; });
    if (chkFora) chkFora.addEventListener('change', () => { t.fora_da_pasta = chkFora.checked; });

    const btTestar = botao('Testar agora', { classe: 'pequeno primario', 'data-acao': 'testar-filtro' }, async () => {
      t.erro = '';
      t.resultado = null;
      if (!t.texto.trim()) { t.erro = 'Digite um comando, caminho ou nome de ferramenta.'; this.aoMudar(); return; }
      try {
        const fidNum = t.funcionario_id ? Number(t.funcionario_id) : null;
        const { dados } = await mudar('POST', `${ROTA}/testar`, {
          fluxo: t.fluxo,
          operacao: t.operacao,
          alvo: t.alvo || null,
          funcionario_id: Number.isInteger(fidNum) && fidNum > 0 ? fidNum : null,
          texto: t.texto.trim(),
          fora_da_pasta: Boolean(t.fora_da_pasta),
        });
        t.resultado = dados;
      } catch (e) {
        t.erro = textoErro(e);
      }
      this.aoMudar();
    });

    let blocoRes = null;
    if (t.erro) {
      blocoRes = h('p.alerta', { role: 'alert' }, t.erro);
    } else if (t.resultado) {
      const r = t.resultado;
      const tom = r.dispensado ? 'ok' : (r.bloqueado_portao2 || r.bloqueado_fora_da_pasta ? 'erro' : 'vez');
      blocoRes = h('div.n4t-rede-soma', { 'data-estado': tom === 'erro' ? 'erro' : 'ok', 'data-teste-dispensado': r.dispensado ? '1' : '0' },
        h('span',
          h(`span.selo.${tom}`, r.dispensado ? 'Sem revisão (liberado)' : 'Pede revisão'),
          ' ',
          seguro(r.motivo),
          r.regra_casada ? h('span.apoio', ` · Regra: ${txt(r.regra_casada.nome || r.regra_casada.padrao)}`) : null,
        ),
      );
    }

    const aberto = Boolean(t.resultado || t.erro);
    return h('details.cartao.cfg-bloco', { 'aria-label': 'Testar filtro', 'data-detalhe-chave': 'testador-filtro', open: aberto },
      h('summary', 'Simular comando ou ferramenta'),
      h('p.apoio', 'Confira na hora se um comando SSH, ferramenta de conector ou comando local seria liberado pelas regras atuais ou retido pelo Portão 2.'),
      h('div.n4t-rede-form-grid',
        h('label.rotulo', 'Fluxo', selFluxo),
        t.fluxo !== 'conector' ? h('label.rotulo', 'Operação', selOp) : null,
        h('label.rotulo', 'Alvo', selAlvo),
        h('label.rotulo', 'Funcionário', selFunc),
      ),
      h('label.rotulo', 'Comando / caminho / ferramenta', inTexto),
      chkFora ? h('label.n4t-filtro-chk', chkFora, h('span', 'Simular caminho fora da pasta da sessão')) : null,
      h('div.acoes', btTestar),
      blocoRes,
    );
  }
}

// ---------------------------------------------------------------------------
// Atalho "Sempre liberar este padrão" para Por ti › Envios e Cartão de Permissão
// ---------------------------------------------------------------------------

function extrairTextoSessao(p) {
  const tipo = txt(p && p.tipo_ferramenta).trim().toLowerCase();
  const cru = txt(p && p.conteudo_cru);
  if (cru) {
    try {
      const v = JSON.parse(cru);
      const achar = (o, chaves) => {
        for (const c of chaves) {
          const val = o && typeof o === 'object' ? o[c] : null;
          if (typeof val === 'string' && val.trim()) return val.trim();
        }
        return '';
      };
      const tc = obj(v.toolCall);
      const fontes = [obj(tc.rawInput), obj(tc.input), obj(tc.args), obj(v.rawInput), obj(v.input), obj(v.args), v];
      if (tipo === 'executar') {
        for (const f of fontes) {
          const cmd = achar(f, ['command', 'cmd']);
          if (cmd) return cmd;
        }
      } else if (tipo === 'editar' || tipo === 'ler') {
        const caminhos = lista(p && p.caminhos);
        const primeiro = caminhos[0] && (typeof caminhos[0] === 'string' ? caminhos[0] : caminhos[0].caminho);
        if (primeiro) return String(primeiro).trim();
        for (const f of fontes) {
          const path = achar(f, ['file_path', 'path']);
          if (path) return path;
        }
      } else {
        const nm = achar(tc, ['name']) || achar(v, ['name', 'toolName']);
        if (nm) return nm;
      }
    } catch { /* texto não-JSON */ }
  }
  const tit = txt(p && p.titulo).trim();
  return tipo === 'executar' ? tit.replace(/^run\s+/i, '').trim() : tit;
}

function sugerirInicialDePedido(pedido) {
  const tipo = txt(pedido && pedido.tipo);
  if (tipo === 'servidor_ssh') {
    const op = txt(pedido.operacao || pedido.acao || 'executar');
    const cru = txt(pedido.conteudo_cru || pedido.previa).trim();
    const padrao = op === 'sftp_escrever'
      ? cru.split('\n')[0].trim()
      : op === 'tunel_abrir'
        ? cru.split(/\s+/)[0].trim()
        : cru;
    const priv = lista(pedido.motivos).includes('comando_privilegiado');
    return {
      nome: `SSH ${op} (${txt(pedido.servidor_slug || pedido.destino || 'servidor')})`,
      fluxo: 'ssh',
      operacoes: [op],
      alvo: txt(pedido.servidor_slug || pedido.servidor_id || pedido.destino),
      modo: op === 'executar' || op === 'tarefa_iniciar' ? 'prefixo' : 'exato',
      padrao,
      permitir_privilegiado: priv,
      avisoPriv: priv,
    };
  }
  if (tipo === 'conector') {
    return {
      nome: `${txt(pedido.conector_slug || pedido.destino)} · ${txt(pedido.acao)}`,
      fluxo: 'conector',
      operacoes: [],
      alvo: txt(pedido.conector_slug),
      modo: 'exato',
      padrao: txt(pedido.acao),
      permitir_privilegiado: false,
      avisoPriv: false,
    };
  }
  // Sessão local (`permissao.pedida`)
  const tipoFerr = txt(pedido.tipo_ferramenta || 'executar').toLowerCase();
  const texto = extrairTextoSessao(pedido);
  return {
    nome: `Sessão ${tipoFerr}`,
    fluxo: 'sessao',
    operacoes: OPS_SESSAO.some((x) => x[0] === tipoFerr) ? [tipoFerr] : [],
    alvo: txt(pedido.agente),
    modo: tipoFerr === 'executar' ? 'prefixo' : 'exato',
    padrao: texto,
    permitir_privilegiado: false,
    permitir_fora_da_pasta: Boolean(pedido.fora_da_pasta),
    avisoPriv: false,
  };
}

/**
 * Abre o modal de criação rápida de regra a partir de um cartão de Por ti › Envios ou Permissão.
 * Só administradores podem criar regras.
 */
export async function abrirModalCriarFiltroDePedido(pedido, { aoSalvarEAprovar } = {}) {
  carregarCssN4();
  if (!souAdminPessoa()) {
    avisar('Apenas administradores podem criar filtros de revisão.', true);
    return null;
  }
  let opcoes = {};
  try {
    const { dados } = await ler(ROTA);
    opcoes = obj(dados && dados.opcoes);
  } catch { /* segue com opções mínimas */ }

  const sug = sugerirInicialDePedido(pedido);
  const form = montarFormularioRegra(sug, opcoes, { permitirTrocarFluxo: false });
  const erro = h('div.alerta', { role: 'alert', hidden: true });
  const avisoPriv = sug.avisoPriv
    ? h('div.faixa.vez', { role: 'note' }, 'Este pedido acionou o Portão 2 (comando privilegiado/destrutivo). A opção de liberar Portão 2 foi pré-marcada e exigirá confirmação Nível 3.')
    : null;

  const gravar = async (aprovarTambem) => {
    erro.hidden = true;
    try {
      const regra = form.lerRegra();
      const exigeN3 = Boolean(regra.permitir_privilegiado || regra.permitir_fora_da_pasta);
      const r = await enviarComNivel3SePreciso('POST', `${ROTA}/regras`, { regra }, exigeN3);
      if (!r) return;
      avisar(r.dados && r.dados.criada ? 'Filtro salvo: este padrão não pedirá mais revisão.' : 'Este filtro já estava ativo.');
      dlg.close();
      if (aprovarTambem && typeof aoSalvarEAprovar === 'function') {
        await aoSalvarEAprovar();
      }
    } catch (e) {
      erro.hidden = false;
      erro.textContent = typeof e === 'string' ? e : textoErro(e);
    }
  };

  const btSoSalvar = botao('Só salvar filtro', { classe: aoSalvarEAprovar ? '' : 'primario', 'data-acao': 'filtro-so-salvar' }, () => gravar(false));
  const btSalvarEAprovar = aoSalvarEAprovar
    ? botao('Salvar filtro e aprovar agora', { classe: 'primario', 'data-acao': 'filtro-salvar-aprovar' }, () => gravar(true))
    : null;

  const dlg = abrirDialogo({
    titulo: 'Sempre liberar este padrão',
    classe: 'n4t-dlg',
    corpo: [
      h('p.apoio', 'Crie uma regra em Configurações › Filtros de revisão para que chamadas futuras neste padrão rodem sem parar em Por ti.'),
      avisoPriv,
      h('div.form-grade', ...form.nos, erro),
    ],
    rodape: [botao('Cancelar', {}, () => dlg.close()), btSoSalvar, btSalvarEAprovar].filter(Boolean),
  });
  return dlg;
}
