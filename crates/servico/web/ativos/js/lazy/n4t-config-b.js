// Configurações, parte B (W-70, W-71): Empresa, Onde roda (3 modos, assistente de transição com
// cópia verificada + 2FA, cópias, restaurar, exportar, apagar), Atualizações (etapas ao vivo por SSE,
// voltar versão, versões por máquina) e Ajuda (guia, atalhos, sugestões, licenças, sobre, relato revisável).

import { h, botao, limpar } from '../dom.js';
import { estado, ouvir, rotuloNo } from '../estado.js';
import { avisar } from '../dialogos.js';
import { txt } from '../util.js';
import {
  carregarCssN4, seguro, preSeguro, quando, num, bytesCurto, lista, obj, ler, mudar, textoErro, Recurso, interruptor, segmentos,
  tabela, seletor, dialogoForm, campoSegredo, copiarTexto, cabSecao, seloEstado, barraUso,
  botaoForaDeOnda, MOTIVO_FORA_DE_ONDA, MOTIVO_EM_BREVE, MOTIVO_RESTAURAR,
} from './n4t-comum.js';
import { obterDesafio } from './n4t-desafio.js';
import { souAdminPessoaCfg, criarBarraSalvar } from './n4t-config-a.js';
import { githubPronto } from './login-cli.js';
import {
  PALETAS, MATIZES_NOMEADAS, APARENCIA_PADRAO, matizValida, ligarPaleta,
  normalizarAparenciaEmpresa, aplicarPadraoEmpresaSeSemPreferencia,
} from './config.js';

/** Leo: o nome que a pessoa deu à máquina; sem ele, o hostname que veio na lista. */
const nomeDoNo = (id, reserva) => rotuloNo(estado.nos.find((n) => n && n.no === id)) || reserva;

const MATIZ_PADRAO = APARENCIA_PADRAO.matiz;

const C = '/api/v1/config';

// ---------------------------------------------------------------------------
// W-70.1 Empresa
// ---------------------------------------------------------------------------
export const PRIMEIROS_PASSOS = [
  ['areas', 'Escolher ou criar a pasta de trabalho (Áreas)'],
  ['config_projeto', 'Carregar CLAUDE.md, AGENTS.md e .mcp.json das pastas confiáveis', 'trabalho'],
  ['maquinas', 'Conectar a primeira máquina (nó de execução)', 'vista:conexoes'],
  ['empresa', 'Dar nome à empresa e escolher o fuso'],
  ['pessoas', 'Convidar o time'],
  ['agentes', 'Conectar uma conta de agente'],
  // Leo: o passo do GitHub fica em Config › Agentes; feito quando as máquinas têm o login.
  ['github', 'Ligar o GitHub das máquinas', 'agentes'],
  ['avisos', 'Parear o celular para receber avisos'],
  ['instalacao', 'Conferir onde roda e a cópia de segurança'],
];

/** Os feitos do servidor mais o do GitHub, que a tela sabe pelo retrato das máquinas. */
export function feitosDoGuia(feitos, nos = estado.nos) {
  const l = lista(feitos).filter((id) => id !== 'github');
  return githubPronto(nos) ? [...l, 'github'] : l;
}

export async function ativarConfigProjetoConfiavel() {
  const { dados } = await ler(`${C}/roteador`);
  const d = obj(dados);
  const r = obj(d.roteador);
  const rec = obj(d.recuperacao);
  const corpo = {
    roteador: {
      modelo: txt(r.modelo),
      incluir_fora_caixa: Boolean(r.incluir_fora_caixa),
      segundo_plano: r.segundo_plano !== false,
      carregar_config_do_projeto: true,
      admin_chat_direto: Boolean(r.admin_chat_direto),
    },
    classe_modo: txt(d.classe_modo, 'pergunta_sempre'),
    recuperacao: {
      retomar_apos_min: Number(rec.retomar_apos_min) || 30,
      lembrete_fechamento: rec.lembrete_fechamento !== false,
      contingencia_cota: rec.contingencia_cota !== false,
    },
    limites_maquina: lista(d.limites_maquina).map((l) => ({
      no_id: txt(l.no_id || l.no),
      max_sessoes: Number(l.max_sessoes) || 1,
    })),
    etag_base: txt(d.etag),
  };
  await mudar('PUT', `${C}/roteador`, corpo);
}

export function abrirGuia(feitos, aoIrSecao) {
  const set = new Set(feitosDoGuia(feitos));
  dialogoForm({
    titulo: 'Primeiros passos',
    rotuloOk: 'Fechar',
    corpo: [h('ol.n4t-guia', PRIMEIROS_PASSOS.map(([id, rot, secao]) => {
      const feito = set.has(id);
      const btAtivarProjeto = id === 'config_projeto' && !feito && souAdminPessoaCfg()
        ? botao('Ativar agora', { classe: 'pequeno primario', 'data-acao': 'ativar-config-projeto' }, async (ev) => {
          const bt = ev && ev.currentTarget;
          if (bt) bt.disabled = true;
          try {
            await ativarConfigProjetoConfiavel();
            avisar('CLAUDE.md, AGENTS.md e .mcp.json liberados nas áreas confiáveis.');
            const d = document.querySelector('dialog.n4t-dlg[open]');
            if (d) d.close();
          } catch (e) {
            if (bt) bt.disabled = false;
            avisar(textoErro(e), true);
          }
        })
        : null;
      return h('li', { 'data-passo': id, 'data-feito': feito ? 'sim' : 'nao' },
        h('span', feito ? '✓ ' : '', rot), ' ',
        btAtivarProjeto,
        btAtivarProjeto ? ' ' : null,
        botao('Ir', { classe: 'pequeno', 'data-acao': 'ir-passo', rotuloAria: `Ir para: ${rot}` }, () => {
          const d = document.querySelector('dialog.n4t-dlg[open]');
          if (d) d.close();
          aoIrSecao(secao || id);
        }));
    }))],
    enviar: async () => {},
  });
}

function fusos() {
  try { return Intl.supportedValuesOf('timeZone'); } catch { return ['America/Sao_Paulo', 'America/Manaus', 'America/Recife', 'America/Noronha', 'UTC', 'Europe/Lisbon']; }
}

export class PainelEmpresa {
  constructor({ aoMudar, aoIrSecao }) {
    carregarCssN4();
    this.aoMudar = aoMudar;
    this.aoIrSecao = aoIrSecao;
    this.apDraft = null;
    this.apSalvando = false;
    this.rec = new Recurso((s) => ler(`${C}/empresa`, s).then((x) => x.dados), { aoMudar });
    this.recAparencia = new Recurso((s) => ler(`${C}/aparencia`, s).then((x) => x.dados), { aoMudar });
  }

  zerar() {
    this.rec.zerar();
    this.recAparencia.zerar();
    this.apDraft = null;
    this.apSalvando = false;
  }

  blocoAparenciaEmpresa() {
    this.recAparencia.carregar();
    const st = this.recAparencia.estado;
    if (st === 'inicial' || st === 'carregando') {
      return h('section.cartao.cfg-bloco', { 'aria-label': 'Aparência padrão da empresa', 'data-aparencia-empresa': 'carregando' },
        h('h2', 'Aparência padrão da empresa'),
        h('p.apoio', 'Carregando aparência padrão…'));
    }
    if (st === 'indisponivel') {
      return h('section.cartao.cfg-bloco', { 'aria-label': 'Aparência padrão da empresa', 'data-aparencia-empresa': 'indisponivel' },
        h('h2', 'Aparência padrão da empresa'),
        h('p.apoio', 'Aparência padrão da empresa indisponível neste servidor.'));
    }
    if (st === 'erro') {
      return h('section.cartao.cfg-bloco', { 'aria-label': 'Aparência padrão da empresa', 'data-aparencia-empresa': 'erro' },
        h('h2', 'Aparência padrão da empresa'),
        h('p.alerta', { role: 'alert' }, textoErro(this.recAparencia.erro)),
        h('div.acoes', botao('Tentar novamente', { classe: 'pequeno' }, () => this.recAparencia.carregar(true))));
    }
    const base = normalizarAparenciaEmpresa(this.recAparencia.dados);
    if (!this.apDraft) this.apDraft = { paleta: base.paleta, matiz: base.matiz };
    const draft = this.apDraft;
    const nomes = new Map(MATIZES_NOMEADAS);
    const palOpcoes = PALETAS.map(([id, rot, apoio, soEscura]) => {
      ligarPaleta(id);
      const amostra = id === 'grade' ? { 'data-amostra': String(draft.matiz) }
        : id === 'oldschool' ? { 'data-amostra': 'oldschool' } : { 'data-amostra-paleta': id };
      const b = h('button.paleta-opcao', {
        type: 'button',
        'aria-pressed': draft.paleta === id ? 'true' : 'false',
        'data-empresa-paleta': id,
      },
      h('span.amostra-matiz', { 'aria-hidden': 'true', ...amostra }),
      h('span.paleta-txt', h('strong', rot), h('span.apoio', soEscura ? `${apoio} · só escura` : apoio)));
      b.addEventListener('click', () => {
        this.apDraft = { paleta: id, matiz: id === 'grade' ? (matizValida(draft.matiz) ? draft.matiz : MATIZ_PADRAO) : MATIZ_PADRAO };
        this.aoMudar();
      });
      return b;
    });

    let blocoMatiz = null;
    if (draft.paleta === 'grade') {
      const saida = h('output.matiz-valor.mono', { for: 'cfg-empresa-matiz' }, `${draft.matiz}°`);
      const atalhos = MATIZES_NOMEADAS.map(([hue, nome]) => {
        const b = h('button.matiz-atalho', {
          type: 'button',
          'aria-pressed': draft.matiz === hue ? 'true' : 'false',
          'data-empresa-matiz': String(hue),
          title: `${nome} (${hue}°)`,
        }, h('span.amostra-matiz', { 'aria-hidden': 'true', 'data-amostra': String(hue) }), h('span', nome));
        b.addEventListener('click', () => {
          this.apDraft = { ...draft, matiz: hue };
          this.aoMudar();
        });
        return b;
      });
      const regua = h('input.matiz-regua', {
        id: 'cfg-empresa-matiz',
        type: 'range',
        min: '0',
        max: '355',
        step: '5',
        value: String(Math.round(draft.matiz / 5) * 5 % 360),
        'aria-label': 'Matiz padrão da empresa, em graus',
        'aria-valuetext': `${draft.matiz} graus${nomes.has(draft.matiz) ? `, ${nomes.get(draft.matiz)}` : ''}`,
      });
      regua.addEventListener('input', () => {
        const v = Number(regua.value);
        this.apDraft = { ...draft, matiz: v };
        saida.textContent = `${v}°`;
        regua.setAttribute('aria-valuetext', `${v} graus${nomes.has(v) ? `, ${nomes.get(v)}` : ''}`);
        for (const b of atalhos) b.setAttribute('aria-pressed', b.getAttribute('data-empresa-matiz') === String(v) ? 'true' : 'false');
      });
      regua.addEventListener('change', () => this.aoMudar());
      blocoMatiz = h('div.cfg-corpo', { 'data-empresa-matiz-bloco': '1' },
        h('div.matiz-grupo', { role: 'group', 'aria-label': 'Matiz OKLCH padrão da empresa' }, atalhos),
        h('div.matiz-linha', h('label', { for: 'cfg-empresa-matiz' }, 'Ajuste fino (OKLCH)'), regua, saida));
    }

    const btSalvarAp = botao(this.apSalvando ? 'Salvando…' : 'Salvar aparência padrão', {
      classe: 'primario',
      'data-acao': 'salvar-aparencia-empresa',
      disabled: this.apSalvando ? true : undefined,
    }, async () => {
      if (this.apSalvando) return;
      this.apSalvando = true;
      this.aoMudar();
      try {
        const corpo = draft.paleta === 'grade'
          ? { paleta: 'grade', matiz: matizValida(draft.matiz) ? draft.matiz : MATIZ_PADRAO }
          : { paleta: draft.paleta };
        const { dados } = await mudar('PUT', `${C}/aparencia`, corpo);
        const norm = normalizarAparenciaEmpresa(dados && dados.paleta ? dados : corpo);
        estado.aparenciaEmpresa = norm;
        this.apDraft = { paleta: norm.paleta, matiz: norm.matiz };
        await aplicarPadraoEmpresaSeSemPreferencia({ forcar: true });
        avisar('Aparência padrão da empresa salva.');
        this.recAparencia.carregar(true);
      } catch (e) {
        avisar(textoErro(e), true);
      } finally {
        this.apSalvando = false;
        this.aoMudar();
      }
    });

    const amostraPrev = draft.paleta === 'grade'
      ? { 'data-amostra': String(draft.matiz) }
      : draft.paleta === 'oldschool'
        ? { 'data-amostra': 'oldschool' }
        : { 'data-amostra-paleta': draft.paleta };
    const infoPal = PALETAS.find(([id]) => id === draft.paleta);
    const previaEmpresa = h('div.aparencia-empresa-previa', { 'data-previa-empresa': '1' },
      h('div.aparencia-empresa-previa-cab',
        h('span.amostra-matiz', { 'aria-hidden': 'true', ...amostraPrev }),
        h('strong', infoPal ? infoPal[1] : draft.paleta),
        draft.paleta === 'grade' ? h('span.apoio.mono', `${draft.matiz}°`) : null,
      ),
      h('p.apoio', 'Prévia da paleta padrão aplicada à tela de entrar e a quem não escolheu preferência pessoal.'),
    );

    return h('section.cartao.cfg-bloco', { 'aria-label': 'Aparência padrão da empresa', 'data-aparencia-empresa': 'ok' },
      h('h2', 'Aparência padrão da empresa'),
      h('p.apoio', 'Vale na tela de entrar e para quem não escolheu preferência pessoal. As 10 paletas passam no contraste WCAG AA; a tipografia mantém Bricolage Grotesque nos títulos, Geist no texto e Geist Mono em código.'),
      h('div.paleta-grupo', { role: 'group', 'aria-label': 'Selecionar paleta padrão da empresa' }, palOpcoes),
      blocoMatiz,
      previaEmpresa,
      h('div.acoes', btSalvarAp));
  }

  render() {
    this.rec.carregar();
    const admin = souAdminPessoaCfg();
    return this.rec.render((d) => {
      const cfg = { nome: txt(d.nome), fuso: txt(d.fuso, 'America/Sao_Paulo'), idioma: txt(d.idioma, 'pt-BR'), primeiro_dia: txt(d.primeiro_dia, 'domingo') };
      let simbolo = null;
      let marcarEmp = () => {};
      const off = admin ? undefined : true;
      const nome = h('input.campo', { type: 'text', value: cfg.nome, maxlength: '80', autocomplete: 'organization', 'aria-label': 'Nome da empresa', disabled: off });
      nome.addEventListener('change', () => { cfg.nome = nome.value.trim(); marcarEmp(); });
      const lst = fusos();
      const selFuso = seletor('Fuso horário', (lst.includes(cfg.fuso) ? lst : [cfg.fuso, ...lst]).map((f) => [f, f]), cfg.fuso, { disabled: off });
      selFuso.addEventListener('change', () => { cfg.fuso = selFuso.value; marcarEmp(); });
      const selIdioma = seletor('Idioma da interface', [['pt-BR', 'Português (Brasil)']], cfg.idioma, { disabled: off });
      const arq = h('input.campo', { type: 'file', accept: '.svg,.png,image/svg+xml,image/png', 'aria-label': 'Símbolo 16×16 (SVG ou PNG)', disabled: off });
      arq.addEventListener('change', async () => {
        const f = arq.files && arq.files[0];
        if (!f) return;
        if (f.size > 64 * 1024) { avisar('O símbolo passa de 64 KiB.', true); arq.value = ''; return; }
        const b = new Uint8Array(await f.arrayBuffer());
        let s = '';
        for (const x of b) s += String.fromCharCode(x);
        simbolo = { tipo: f.type === 'image/png' ? 'png' : 'svg', conteudo_b64: btoa(s) };
        marcarEmp();
      });
      const barraEmpresa = admin ? criarBarraSalvar({
        rotuloSalvar: 'Salvar',
        dataAcao: 'salvar-empresa',
        aoSalvar: async () => {
          if (!cfg.nome) { avisar('Informe o nome da empresa.', true); return; }
          try {
            await mudar('PUT', `${C}/empresa`, { ...cfg, idioma: selIdioma.value, simbolo: simbolo || undefined, etag_base: txt(d.etag) });
            barraEmpresa.marcarSalvo();
            avisar('Salvo.');
            this.rec.carregar(true);
          } catch (e) { avisar(textoErro(e), true); }
        },
        aoDescartar: () => this.rec.carregar(true),
      }) : null;
      marcarEmp = () => { if (barraEmpresa) barraEmpresa.marcarSujo(true); };
      const projetos = lista(d.projetos);
      const pp = obj(d.primeiros_passos);
      return [
        cabSecao('Empresa', admin ? 'Nome, símbolo, fuso e projetos.' : 'Só administrador muda estes dados.'),
        h('section.cartao.cfg-bloco', { 'aria-label': 'Identidade' },
          h('div.n4t-linha', d.simbolo_url ? h('img.n4t-simbolo', { src: txt(d.simbolo_url), alt: '', width: '16', height: '16' }) : null, h('strong', seguro(d.nome, 'Sem nome'))),
          h('label.rotulo', 'Nome', nome),
          h('label.rotulo', 'Símbolo quadrado 16×16', arq),
          h('p.apoio', 'O servidor limpa o SVG (sem script nem estilo embutido) antes de usar.')),
        h('section.cartao.cfg-bloco', { 'aria-label': 'Região' },
          h('label.rotulo', 'Fuso oficial (rotinas, agendados e silêncio)', selFuso),
          h('label.rotulo', 'Idioma da interface', selIdioma),
          h('label.rotulo', 'Primeiro dia da semana', segmentos('Primeiro dia da semana', [['domingo', 'Domingo'], ['segunda', 'Segunda']], cfg.primeiro_dia, (v) => { if (!admin) return false; cfg.primeiro_dia = v; marcarEmp(); return true; }, 'primeiro-dia'))),
        h('section.cartao.cfg-bloco', { 'aria-label': 'Projetos' },
          cabSecao('Projetos', 'Cada projeto é uma área com pasta própria.', admin ? botao('Novo projeto', { classe: 'pequeno', icone: 'novo', 'data-acao': 'novo-projeto' }, () => this.aoIrSecao('areas')) : null),
          projetos.length
            ? tabela('Projetos', ['Projeto', 'Integrantes', 'Pasta', ''], projetos.map((p) => h('tr', { 'data-projeto': txt(p.id) },
              h('td', seguro(p.nome, p.id)), h('td.num', num(p.integrantes)), h('td.mono', seguro(p.pasta, '—')),
              h('td', p.pasta ? botao('Abrir pasta', { classe: 'pequeno', icone: 'pasta', 'data-acao': 'abrir-pasta-projeto' }, () => this.aoIrSecao(`pasta:${txt(p.pasta)}`)) : null))))
            : h('div.n4t-vazio-cta',
              h('p.apoio', 'Nenhum projeto criado ainda.'),
              admin ? botao('Criar área', { classe: 'pequeno', 'data-acao': 'criar-area-vazio' }, () => this.aoIrSecao('areas')) : null,
            )),
        h('section.cartao.cfg-bloco', { 'aria-label': 'Primeiros passos' },
          h('h2', 'Primeiros passos'),
          barraUso('Configuração inicial', feitosDoGuia(pp.feitos).length, PRIMEIROS_PASSOS.length, `${feitosDoGuia(pp.feitos).length} de ${PRIMEIROS_PASSOS.length}`),
          h('div.acoes', botao('Abrir guia de primeiros passos', { classe: 'pequeno', 'data-acao': 'abrir-guia' }, () => abrirGuia(pp.feitos, this.aoIrSecao)))),
        admin ? this.blocoAparenciaEmpresa() : null,
        barraEmpresa ? barraEmpresa.el : null,
      ];
    });
  }
}

// ---------------------------------------------------------------------------
// W-70.2 Onde roda
// ---------------------------------------------------------------------------
const MODOS_INST = [
  ['sozinho', 'Sozinho neste computador', 'Tudo roda aqui. Para quando o computador desliga.'],
  ['base', 'Base sempre ligada', 'Servidor central com time, conversas e fila; aceita outros computadores como máquinas.'],
  ['no', 'Máquina de uma base', 'Empresta processamento, pastas autorizadas e navegador a uma base que já existe.'],
];

export function normalizarEndpointR2(bruto) {
  const raw = String(bruto || '').trim();
  if (!raw) throw 'Preencha endpoint, bucket e credenciais.';
  let u;
  try {
    u = new URL(raw);
  } catch {
    throw 'Endpoint R2 inválido. Informe uma URL https:// válida.';
  }
  if (u.protocol !== 'https:' || u.username || u.password || u.search || u.hash) {
    throw 'Endpoint R2 deve usar https:// sem usuário, senha, query ou fragmento.';
  }
  const cam = u.pathname.replace(/\/+$/, '');
  return cam ? `${u.origin}${cam}` : u.origin;
}

export class PainelInstalacao {
  constructor({ aoMudar }) {
    carregarCssN4();
    this.aoMudar = aoMudar;
    this.rec = new Recurso(async (s) => {
      const [i, b] = await Promise.all([
        ler(`${C}/instalacao`, s),
        ler(`${C}/backup`, s).catch(() => ({ dados: {} })),
      ]);
      const d = obj(i.dados);
      const bk = obj(b.dados);
      const doms = obj(d.dominios);
      const ultima = obj(bk.ultima_execucao);
      const cfgBk = obj(bk.config);
      const execs = lista(bk.execucoes).map((e) => ({
        id: e.backup_id,
        em: e.concluido_em || e.iniciado_em,
        tamanho: e.tamanho_cifrado_bytes || 0,
        estado: (e.estado === 'ok' || e.estado === 'concluido') ? 'verificada' : txt(e.estado, 'pendente'),
        erro: txt(e.erro_sanitizado),
      }));
      const estUlt = txt(ultima.estado);
      const retObj = obj(cfgBk.retencao);
      const copiaPadrao = {
        ultima_em: ultima.concluido_em || ultima.iniciado_em || null,
        estado: estUlt,
        ok: estUlt ? (estUlt === 'ok' || estUlt === 'concluido' || estUlt === 'verificada') : undefined,
        em_andamento: Boolean(bk.em_andamento) || estUlt === 'rodando',
        agenda: txt(bk.horario_cron) || '0 4 * * *',
        agendado: bk.agendado === true,
        chave_mestra_presente: bk.chave_mestra_presente !== false,
        retencao_dias: Number(retObj.retencao_diarios || retObj.diario) || 14,
      };
      return {
        ...d,
        endereco: txt(d.endereco) || (doms.portal ? `https://${txt(doms.portal)}` : ''),
        tunel: obj(d.tunel).ativo !== undefined ? d.tunel : { ativo: !!doms.portal, tls_ok: true },
        backupConfigurado: Boolean(bk.configurado),
        backupConfig: cfgBk,
        copia: obj(d.copia).agenda || obj(d.copia).ultima_em ? obj(d.copia) : copiaPadrao,
        copias: execs.length ? execs : lista(d.copias),
      };
    }, { aoMudar });
    ouvir('n4t-evento', (ev) => {
      if (ev && typeof ev.nome === 'string' && (ev.nome.startsWith('instalacao.') || ev.nome.startsWith('backup.'))) { this.rec.carregar(true); }
    });
  }

  zerar() { this.rec.zerar(); }

  async fazerCopiaAgora(d) {
    if (!d.backupConfigurado) {
      this.configurarBackup(d);
      return;
    }
    try {
      const desafioId = await obterDesafio('admin_nivel3', { acao_codigo: 'backup.agora', alvo: {} });
      if (!desafioId) return;
      await mudar('POST', `${C}/backup/agora`, { desafio_id: desafioId });
      avisar('Cópia de segurança iniciada em segundo plano.');
      this.rec.carregar(true);
    } catch (e) { avisar(textoErro(e), true); }
  }

  trocarModo(modoAlvo, rotulo) {
    dialogoForm({
      titulo: `Trocar modo para ${rotulo}`,
      rotuloOk: 'Confirmar troca (Nível 3)',
      corpo: [
        h('p.apoio', 'Esta ação atualiza o modo da instalação e exige confirmação Nível 3.'),
        h('details.n4t-detalhe-tecnico',
          h('summary', 'Detalhes técnicos'),
          h('div.n4t-detalhe-corpo',
            h('p.apoio', 'Se mudar exposição de rede ou serviço do sistema, ajuste também o arquivo de configuração do servidor.'),
          )),
      ],
      enviar: async () => {
        const desafioId = await obterDesafio('admin_nivel3', { acao_codigo: 'instalacao.trocar_modo', alvo: { modo: modoAlvo } });
        if (!desafioId) return false;
        const { dados } = await mudar('PUT', `${C}/instalacao/modo`, { modo: modoAlvo, desafio_id: desafioId });
        avisar(txt(dados && dados.aviso, `Modo alterado para ${rotulo}.`));
        this.rec.carregar(true);
        return true;
      },
    });
  }

  trocarEndereco(d) {
    const doms = obj(d.dominios);
    const portalAtual = txt(doms.portal) || txt(d.endereco).replace(/^https?:\/\//, '').replace(/\/+$/, '');
    const inpPortal = h('input.campo.mono', { type: 'text', value: portalAtual, placeholder: 'corppane.exemplo.com', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Domínio do portal' });
    const selModoHosp = seletor('Modo de hospedagem dos apps', [['caminho', 'Mesmo host por caminho (/app/)'], ['subdominio', 'Subdomínios separados (apps / publicados)']], doms.apps ? 'subdominio' : 'caminho');
    const inpApps = h('input.campo.mono', { type: 'text', value: txt(doms.apps), placeholder: 'apps.exemplo.com', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Domínio base de apps' });
    const inpPub = h('input.campo.mono', { type: 'text', value: txt(doms.publicados), placeholder: 'sites.exemplo.com (opcional)', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Domínio base de publicados' });
    const inpHostCaminho = h('input.campo.mono', { type: 'text', value: portalAtual, placeholder: 'apps.exemplo.com ou mesmo host', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Host para hospedagem por caminho' });
    let mesmoSite = true;
    const blocoSub = h('div', h('label.rotulo', 'Domínio de apps', inpApps), h('label.rotulo', 'Domínio de publicados (opcional)', inpPub));
    const blocoCam = h('div', h('label.rotulo', 'Host dos apps por caminho', inpHostCaminho));
    const syncVis = () => {
      const ehCam = selModoHosp.value === 'caminho';
      blocoCam.hidden = !ehCam;
      blocoSub.hidden = ehCam;
    };
    selModoHosp.addEventListener('change', syncVis);
    syncVis();
    dialogoForm({
      titulo: 'Trocar endereço e hospedagem',
      rotuloOk: 'Salvar endereço (Nível 3)',
      corpo: [
        h('p.apoio', 'Atualiza os domínios de hospedagem do portal e dos apps com validação automática e recarrega o roteamento imediatamente.'),
        h('label.rotulo', 'Domínio do portal', inpPortal),
        h('label.rotulo', 'Modo de hospedagem', selModoHosp),
        blocoCam,
        blocoSub,
        h('div.n4t-linha', h('span', 'Permitir mesmo domínio principal entre portal e apps'), interruptor('Permitir mesmo domínio principal', mesmoSite, (v) => { mesmoSite = v; }, { id: 'troca-end-mesmo-site' })),
      ],
      enviar: async () => {
        const portal = inpPortal.value.trim().replace(/^https?:\/\//i, '').replace(/\/+$/, '').toLowerCase();
        if (!portal || !portal.includes('.')) throw 'Informe um domínio válido para o portal (ex.: corppane.exemplo.com).';
        const desafioId = await obterDesafio('admin_nivel3', { acao_codigo: 'instalacao.trocar_endereco', alvo: { portal } });
        if (!desafioId) return false;
        const { dados } = await mudar('PUT', `${C}/instalacao/endereco`, {
          portal,
          modo_hospedagem: selModoHosp.value,
          apps: selModoHosp.value === 'subdominio' ? inpApps.value.trim() : '',
          publicados: selModoHosp.value === 'subdominio' ? inpPub.value.trim() : '',
          host_caminho: selModoHosp.value === 'caminho' ? (inpHostCaminho.value.trim() || portal) : '',
          mesmo_site_aceito: mesmoSite,
          desafio_id: desafioId,
        });
        avisar(txt(dados && dados.aviso, 'Endereço atualizado.'));
        this.rec.carregar(true);
        return true;
      },
    });
  }

  configurarBackup(d) {
    const cfg = obj(d.backupConfig);
    const endpoint = h('input.campo.mono', { type: 'url', value: txt(cfg.endpoint_url), placeholder: ['https:', '', 'conta.r2.cloudflarestorage.com'].join('/'), autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Endpoint R2' });
    const bucket = h('input.campo.mono', { type: 'text', value: txt(cfg.bucket), placeholder: 'corppane-backup', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Bucket R2' });
    const prefixo = h('input.campo.mono', { type: 'text', value: txt(cfg.prefixo, 'nucleo/'), autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Prefixo' });
    const access = h('input.campo.mono', { type: 'text', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Access Key ID' });
    const secret = campoSegredo('Secret Access Key', 'secret_access_key');
    const agendaAtual = txt(obj(d.copia).agenda).trim();
    const cronPadrao = agendaAtual && agendaAtual.split(/\s+/).length === 5 ? agendaAtual : '0 4 * * *';
    const cron = h('input.campo.mono', { type: 'text', value: cronPadrao, placeholder: '0 4 * * *', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Agenda cron UTC (5 campos)' });
    dialogoForm({
      titulo: 'Configurar backup R2',
      rotuloOk: 'Testar e salvar',
      corpo: [
        h('p.apoio', 'O bucket deve ser estritamente privado. Antes de salvar, o servidor testa leitura, escrita e remoção.'),
        h('label.rotulo', 'Endpoint R2 (https://)', endpoint),
        h('label.rotulo', 'Bucket', bucket),
        h('label.rotulo', 'Prefixo', prefixo),
        h('label.rotulo', 'Access Key ID', access),
        secret.el,
        h('label.rotulo', 'Agenda cron (UTC · 5 campos, ex.: 0 4 * * *)', cron),
      ],
      enviar: async () => {
        const ep = normalizarEndpointR2(endpoint.value);
        const bk = bucket.value.trim();
        const pf = prefixo.value.trim() || 'nucleo/';
        const ak = access.value.trim();
        const sk = secret.input.value.trim();
        const cr = cron.value.trim() || '0 4 * * *';
        if (!bk || !ak || !sk) throw 'Preencha endpoint, bucket e credenciais.';
        if (cr.split(/\s+/).length !== 5) throw 'Agenda cron deve ter 5 campos UTC (ex.: 0 4 * * *).';
        const alvo = { endpoint_url: ep, bucket: bk, prefixo: pf, retencao: null, horario_cron: cr };
        const desafioId = await obterDesafio('admin_nivel3', { acao_codigo: 'backup.configurar', alvo });
        if (!desafioId) return false;
        const { dados } = await mudar('PUT', `${C}/backup`, {
          endpoint_url: ep,
          bucket: bk,
          bucket_privado: true,
          prefixo: pf,
          access_key_id: ak,
          secret_access_key: sk,
          horario_cron: cr,
          desafio_id: desafioId,
        });
        secret.lerEZerar();
        avisar(dados && dados.chave_backup_mestra ? 'Backup R2 salvo e chave mestra gerada.' : 'Backup R2 configurado.');
        if (dados && dados.chave_backup_mestra) {
          dialogoForm({
            titulo: 'Guarde a chave mestra do backup',
            rotuloOk: 'Já guardei',
            corpo: [
              h('p.apoio', txt(dados.aviso, 'Esta chave aparece só uma vez. Sem ela não é possível restaurar.')),
              h('pre.n4t-codigo', seguro(dados.chave_backup_mestra)),
              botao('Copiar chave', { classe: 'pequeno', icone: 'copiar' }, () => copiarTexto(dados.chave_backup_mestra, avisar)),
            ],
            enviar: async () => true,
          });
        }
        this.rec.carregar(true);
        return true;
      },
    });
  }

  render() {
    if (!souAdminPessoaCfg()) return h('div.vazio.cartao', { 'data-estado': 'vazio' }, h('p', 'Só administrador vê onde a instalação roda.'));
    this.rec.carregar();
    return this.rec.render((d) => {
      const modo = MODOS_INST.some((m) => m[0] === d.modo) ? d.modo : 'base';
      const copia = obj(d.copia);
      const seloUltima = copia.em_andamento
        ? h('span.selo.marca', 'rodando')
        : (copia.ok === false ? h('span.selo.erro', 'falhou') : (copia.ultima_em ? h('span.selo.ok', 'verificada') : null));
      return [
        cabSecao('Onde roda', 'Mudar o modo ou endereço pede confirmação Nível 3. Nada se perde na troca.'),
        h('section.cartao.cfg-bloco', { 'aria-label': 'Modo' },
          h('h2', 'Modo'),
          h('div.n4t-modos', { role: 'radiogroup', 'aria-label': 'Modo da instalação' }, MODOS_INST.map(([id, rot, apoio]) => {
            const ativo = id === modo;
            const bt = h('button.n4t-modo', { type: 'button', role: 'radio', 'aria-checked': ativo ? 'true' : 'false', 'data-modo': id }, h('strong', rot), h('span.apoio', apoio));
            if (!ativo) bt.addEventListener('click', () => this.trocarModo(id, rot));
            return bt;
          })),
          h('p.apoio', 'Clique em outro modo acima para trocar com confirmação Nível 3.')),
        h('section.cartao.cfg-bloco', { 'aria-label': 'Endereço' },
          h('h2', 'Endereço e exposição'),
          h('dl.n4t-meta',
            h('div', h('dt', 'Endereço'), h('dd.mono', seguro(d.endereco, '—'))),
            h('div', h('dt', 'Túnel'), h('dd', seloEstado(obj(d.tunel).ativo ? 'ativo' : 'desligado'), obj(d.tunel).tls_ok === false ? h('span.selo.erro', ' TLS falhou') : null)),
            h('div', h('dt', 'Escuta'), h('dd', d.escuta_loopback === false ? h('span.selo.erro', 'aberta para fora') : h('span.selo.ok', 'só local (127.0.0.1)')))),
          h('div.acoes',
            d.endereco ? botao('Copiar endereço', { classe: 'pequeno', icone: 'copiar' }, () => copiarTexto(d.endereco, avisar)) : null,
            botao('Trocar endereço', { classe: 'pequeno', 'data-acao': 'trocar-endereco' }, () => this.trocarEndereco(d)))),
        h('section.cartao.cfg-bloco', { 'aria-label': 'Cópia de segurança' },
          cabSecao('Cópia de segurança', 'Cifrada em R2, todo dia de madrugada.',
            h('div.acoes',
              botao('Configurar R2', { classe: 'pequeno', 'data-acao': 'configurar-backup' }, () => this.configurarBackup(d)),
              botao('Fazer agora', { classe: 'primario pequeno', 'data-acao': 'copia-agora', disabled: copia.em_andamento }, () => this.fazerCopiaAgora(d)))),
          h('dl.n4t-meta',
            h('div', h('dt', 'Destino R2'), h('dd', d.backupConfigurado ? h('span.selo.ok', 'configurado') : h('span.selo', 'não configurado'),
              d.backupConfigurado && !copia.chave_mestra_presente ? [' ', h('span.selo.erro', 'chave mestra ausente')] : null)),
            h('div', h('dt', 'Última'), h('dd', quando(copia.ultima_em), ' ', seloUltima)),
            h('div', h('dt', 'Agenda'), h('dd', `${txt(copia.agenda, '0 4 * * *')} UTC · guarda ${num(copia.retencao_dias || 14)} dias`,
              d.backupConfigurado && copia.agendado === false ? [' ', h('span.selo.vez', 'agendamento desligado')] : null))),
          d.copias.length ? tabela('Cópias', ['Quando', 'Tamanho', 'Estado', 'Detalhe', ''], d.copias.slice(0, 20).map((c) => h('tr', { 'data-copia': txt(c.id) },
            h('td', quando(c.em)), h('td.num', bytesCurto(c.tamanho)), h('td', seloEstado(txt(c.estado))),
            h('td', seguro(c.erro, '—')),
            // c3_admin.rs backup_restaurar_interno: 501 depois das travas (baixar, trocar os bancos e religar não rodam).
            h('td', c.estado === 'verificada' ? botaoForaDeOnda('Restaurar cópia', { acao: 'restaurar-copia', nome: 'instalacao_restaurar', motivo: MOTIVO_RESTAURAR }) : null)))) : null),
        h('section.cartao.cfg-bloco', { 'aria-label': 'Portabilidade' },
          h('h2', 'Levar os dados e encerrar'),
          h('div.acoes',
            botaoForaDeOnda('Exportar tudo', { icone: 'baixar', acao: 'exportar-tudo', nome: 'instalacao_exportar', motivo: MOTIVO_EM_BREVE }),
            botaoForaDeOnda('Apagar instalação', { classe: 'perigo pequeno', icone: 'lixeira', acao: 'apagar-instalacao', nome: 'instalacao_apagar', motivo: MOTIVO_EM_BREVE }))),
      ];
    });
  }
}

// ---------------------------------------------------------------------------
// W-71.1 Atualizações
// ---------------------------------------------------------------------------
const ETAPAS_ATUALIZACAO = [
  ['baixar', 'Baixar e verificar a assinatura'], ['copia', 'Criar cópia de segurança'], ['pausar', 'Pausar turnos com segurança'],
  ['substituir', 'Substituir binários e ativos'], ['reiniciar', 'Reiniciar o serviço'], ['saude', 'Validar a saúde'],
];

export class PainelAtualizacoes {
  constructor({ aoMudar }) {
    carregarCssN4();
    this.aoMudar = aoMudar;
    this.etapas = null;
    this.verificando = false;
    this.erroVerificacao = '';
    this.rec = new Recurso((s) => ler(`${C}/atualizacoes`, s).then((x) => x.dados), { aoMudar });
    ouvir('n4t-evento', (ev) => {
      if (!ev || ev.nome !== 'atualizacao.etapa') return;
      const e = obj(ev.dados);
      this.etapas = { ...(this.etapas || {}), [txt(e.etapa)]: { estado: txt(e.estado), pct: Number(e.pct) || 0 } };
      if (e.etapa === 'saude' && e.estado === 'ok') this.rec.carregar(true);
      this.aoMudar();
    });
  }

  zerar() { this.rec.zerar(); this.etapas = null; }

  render() {
    this.rec.carregar();
    const admin = souAdminPessoaCfg();
    return this.rec.render((d) => {
      const est = obj(d.estado);
      const etapas = this.etapas || Object.fromEntries(lista(obj(d.em_curso).etapas).map((e) => [txt(e.id), { estado: txt(e.estado), pct: Number(e.pct) || 0 }]));
      const emCurso = Object.keys(etapas).length > 0;
      const instalada = txt(d.instalada || est.versao_atual || d.versao_binario);
      const buildSha = txt(d.build_sha);
      const instaladaExibicao = instalada
        ? (buildSha && buildSha !== 'dev' ? `${instalada} (${buildSha})` : instalada)
        : '';
      const dispObj = d.disponivel && typeof d.disponivel === 'object' ? obj(d.disponivel) : {};
      const disp = txt(dispObj.versao || (typeof d.disponivel === 'string' ? d.disponivel : ''));
      const novo = !!disp && disp !== instalada;
      const canal = txt(est.canal || d.canal, 'estavel');
      const canalRotulo = canal === 'previa' ? 'Prévia' : 'Estável';
      const rollbackOk = !!(d.anterior_integra || est.rollback_disponivel);
      const notasTxt = txt(dispObj.notas);
      const mudancas = lista(d.mudancas).length
        ? lista(d.mudancas)
        : (notasTxt ? notasTxt.split(/\r?\n/).map((x) => x.trim()).filter(Boolean) : []);
      const maquinas = lista(d.maquinas).length ? lista(d.maquinas) : lista(d.nos_versoes);
      const trocas = lista(d.ultimas_trocas);
      const quarentena = lista(d.quarentena);
      const semConfig = d.verificacao_configurada === false;
      const modoAtu = txt(d.modo_atualizacao, semConfig ? 'nao_configurada' : 'feed');
      const fonteCfg = obj(d.fonte_configurada);
      const aplicadorPronto = d.aplicador_pronto === true;
      const modoRotulo = modoAtu === 'fonte'
        ? `Código-fonte (Git · ${seguro(fonteCfg.remoto, 'origin')}/${seguro(fonteCfg.branch, 'main')}${aplicadorPronto ? ' · 1-clique ativo' : ' · manual'})`
        : (modoAtu === 'feed' ? 'Feed assinado (Minisign)' : 'Não configurado');
      const ultErroSrv = obj(d.ultimo_erro_verificacao);
      const ultErroTxt = this.erroVerificacao
        || (ultErroSrv.detalhe ? `Última tentativa (${quando(ultErroSrv.em)}): ${seguro(ultErroSrv.detalhe)}` : '');
      const cmdFonte = 'bash scripts/atualizar-da-fonte.sh';
      const tomlFonte = '[cadernos.c8_instalacao]\nmodo_atualizacao = "fonte"\nrepo_dir = "/opt/corppane/src"\nrepo_remoto = "origin"\nrepo_branch = "main"\ngatilho_atualizacao = "/var/lib/corppane/prod/atualizar-pedido.json"';
      const cmdChaves = 'node scripts/gerar-chaves-minisign-e-feed.mjs gerar-chaves --saida ./chaves-release';
      const cmdFeed = 'node scripts/gerar-chaves-minisign-e-feed.mjs gerar-feed --chave ./chaves-release/primaria.key --versao 0.2.0 --sha <sha256> --url <url_artefato> --saida ./feed';
      return [
        cabSecao('Atualizações', 'Atualize direto pelo código-fonte (qualquer servidor Git, x86_64/ARM64) ou por feed assinado.',
          admin ? botao(this.verificando ? 'Verificando…' : 'Procurar agora', {
            classe: 'pequeno',
            icone: 'recarregar',
            'data-acao': 'procurar-atualizacao',
            disabled: semConfig || this.verificando,
            title: semConfig ? 'Verificação automática ainda não configurada no servidor.' : undefined,
          }, () => this.verificar()) : null),
        ultErroTxt ? h('p.alerta', { role: 'alert', 'data-erro-atualizacao': '1' }, ultErroTxt) : null,
        semConfig
          ? h('p.alerta', { role: 'note' }, 'Verificação automática não configurada neste servidor. Expanda um dos guias abaixo para ativar.')
          : null,
        semConfig
          ? h('details.cartao.cfg-bloco.n4t-detalhe-tecnico', { 'aria-label': 'Ativar atualização 1-clique do código-fonte', 'data-bloco': 'orientacao-fonte' },
            h('summary', 'Atualizar pelo botão da tela (código-fonte · x86_64 e ARM64)'),
            h('div.n4t-detalhe-corpo',
              h('p.apoio', 'Funciona com qualquer servidor Git (Forgejo/Gitea próprio, Codeberg, GitLab, espelho SSH ou GitHub), sem CI pago. Compila online, faz backup, confere saúde e reverte se falhar.'),
              h('p.apoio', '1. Adicione no arquivo de configuração do servidor e ative o gatilho systemd:'),
              preSeguro(tomlFonte, 'Configuração do atualizador do código-fonte'),
              h('p.apoio', '2. Ou rode direto no servidor quando quiser:'),
              preSeguro(cmdFonte, 'Comando para atualizar do código-fonte'),
              h('div.acoes',
                botao('Copiar bloco de configuração', { classe: 'pequeno', icone: 'copiar', 'data-acao': 'copiar-cmd-fonte' }, () => copiarTexto(tomlFonte, avisar)))))
          : null,
        semConfig
          ? h('details.cartao.cfg-bloco.n4t-detalhe-tecnico', { 'aria-label': 'Como configurar atualizações assinadas', 'data-bloco': 'orientacao-minisign' },
            h('summary', 'Opcional: feed binário assinado (Minisign em R2 ou HTTPS próprio)'),
            h('div.n4t-detalhe-corpo',
              h('p.apoio', '1. Gere as duas chaves Minisign fora do servidor e guarde os arquivos .key em cofre offline/CI:'),
              preSeguro(cmdChaves, 'Comando para gerar chaves Minisign'),
              h('p.apoio', '2. Assine o manifesto com a chave primária para gerar release-manifest.json e .minisig:'),
              preSeguro(cmdFeed, 'Comando para gerar feed assinado'),
              h('p.apoio', '3. Publique os arquivos em HTTPS (ex.: Cloudflare R2), configure o feed no servidor e reinicie.'),
              h('div.acoes',
                botao('Copiar comando de chaves', { classe: 'pequeno', icone: 'copiar', 'data-acao': 'copiar-cmd-minisign' }, () => copiarTexto(cmdChaves, avisar)))))
          : null,
        h('section.cartao.cfg-bloco', { 'aria-label': 'Versão' },
          h('dl.n4t-meta',
            h('div', h('dt', 'Instalada'), h('dd.mono', seguro(instaladaExibicao, '—'))),
            h('div', h('dt', 'Disponível'), h('dd.mono', novo ? seguro(disp) : 'nenhuma mais nova')),
            h('div', h('dt', 'Modo'), h('dd', modoRotulo)),
            h('div', h('dt', 'Canal'), h('dd', canalRotulo)),
            est.ultima_verificacao_em ? h('div', h('dt', 'Última verificação'), h('dd', quando(est.ultima_verificacao_em))) : null),
          mudancas.length ? h('div', h('h3', 'O que muda'), h('ul.n4t-mudancas', mudancas.slice(0, 60).map((m) => h('li', seguro(m))))) : null,
          admin ? h('div.acoes',
            novo && !emCurso ? botao(`Atualizar para ${txt(disp)}`, { classe: 'primario pequeno', 'data-acao': 'aplicar-atualizacao' }, () => this.aplicar(disp)) : null,
            rollbackOk && !emCurso ? botaoForaDeOnda('Voltar para versão anterior', { acao: 'voltar-versao', nome: 'atualizacao_voltar' }) : null) : h('p.apoio', 'Só administrador aplica ou volta versão.'),
          modoAtu === 'feed'
            ? h('details',
              h('summary', 'Trocar para atualização direta pelo Git (código-fonte)'),
              h('p.apoio', 'Se o feed Minisign estiver com manifesto desatualizado ou se você compila direto do repositório Git, adicione em [cadernos.c8_instalacao] no servico.toml:'),
              preSeguro(tomlFonte, 'Configuração do atualizador do código-fonte'),
              h('div.acoes', botao('Copiar bloco servico.toml', { classe: 'pequeno', icone: 'copiar', 'data-acao': 'copiar-cmd-fonte-feed' }, () => copiarTexto(tomlFonte, avisar))))
            : null),
        emCurso ? h('section.cartao.cfg-bloco', { 'aria-label': 'Atualização em andamento' },
          h('h2', 'Atualizando'),
          h('ol.n4t-etapas', ETAPAS_ATUALIZACAO.map(([id, rot]) => {
            const e = etapas[id] || { estado: 'esperando', pct: 0 };
            return h('li', { 'data-etapa': id, 'data-estado-etapa': e.estado },
              h('span', rot, ' ', seloEstado(e.estado)),
              h('progress.n4t-progresso', { value: String(e.estado === 'ok' ? 100 : Math.max(0, Math.min(100, e.pct))), max: '100', 'aria-label': rot }));
          })),
          h('p.apoio', 'Conversas em andamento são retomadas sozinhas depois.')) : null,
        maquinas.length ? h('section.cartao.cfg-bloco', { 'aria-label': 'Versões por máquina' },
          h('h2', 'Versões por máquina'),
          tabela('Versões por máquina', ['Máquina', 'Versão', ''], maquinas.map((m) => {
            const emDia = Boolean(m.sincronizado ?? m.sincronizada);
            return h('tr', { 'data-versao-no': txt(m.no_id) },
              h('td', seguro(nomeDoNo(m.no_id, m.maquina), m.no_id)), h('td.mono', seguro(m.versao, '—')), h('td', emDia ? h('span.selo.ok', 'em dia') : h('span.selo.vez', 'atrasada')));
          }))) : null,
        quarentena.length ? h('section.cartao.cfg-bloco', { 'aria-label': 'Versões em quarentena' },
          h('h2', 'Versões em quarentena'),
          tabela('Versões em quarentena', ['Versão', 'Motivo', 'Bloqueada em'], quarentena.map((q) => h('tr',
            h('td.mono', seguro(q.versao)), h('td', seguro(q.motivo, '—')), h('td', quando(q.bloqueada_em)))))) : null,
        trocas.length ? h('section.cartao.cfg-bloco', { 'aria-label': 'Últimas atualizações' },
          h('h2', 'Histórico de trocas'),
          tabela('Histórico de trocas', ['Origem', 'Alvo', 'Estado', 'Quando'], trocas.map((tr) => h('tr',
            h('td.mono', seguro(tr.versao_origem, '—')), h('td.mono', seguro(tr.versao_alvo, '—')), h('td', seloEstado(tr.estado)), h('td', quando(tr.iniciada_em)))))) : null,
      ];
    });
  }

  async verificar() {
    if (this.rec.dados && this.rec.dados.verificacao_configurada === false) {
      avisar('A verificação automática ainda não está configurada neste servidor. Abra as instruções abaixo para ativar.');
      return;
    }
    this.verificando = true;
    this.erroVerificacao = '';
    this.aoMudar();
    try {
      const { dados } = await mudar('POST', `${C}/atualizacoes/verificar`, {});
      const ha = !!(dados && dados.ha_atualizacao);
      const nova = txt(obj(dados && dados.disponivel).versao);
      avisar(ha && nova ? `Atualização ${nova} disponível.` : 'Nenhuma atualização mais nova encontrada.');
      this.rec.carregar(true);
    } catch (e) {
      const msg = textoErro(e);
      this.erroVerificacao = msg;
      avisar(msg, true);
    } finally {
      this.verificando = false;
      this.aoMudar();
    }
  }

  async aplicar(versao) {
    try {
      const { dados } = await mudar('POST', `${C}/atualizacoes/aplicar`, versao ? { versao: String(versao) } : {});
      avisar(txt(dados && (dados.detalhe || dados.instrucao), 'Solicitação de atualização registrada.'));
      this.rec.carregar(true);
    } catch (e) { avisar(textoErro(e), true); }
  }
}

// ---------------------------------------------------------------------------
// W-71.2 Ajuda
// ---------------------------------------------------------------------------
export const ATALHOS = [
  ['Ctrl/⌘ + K', 'Buscar'],
  ['Ctrl/⌘ + B', 'Recolher ou abrir a barra lateral'],
  ['Ctrl/⌘ + \\', 'Mostrar ou esconder o painel de conversas'],
  ['Ctrl/⌘ + J', 'Ir para Apps'],
  ['Alt + N', 'Pedido novo na Caixa'],
  ['Alt + T', 'Aba nova'],
  ['Alt + W', 'Fechar a aba'],
  ['Alt + [ / ]', 'Aba anterior ou próxima'],
  ['Alt + 1…9', 'Ir para a aba pelo número'],
  ['Alt + \\', 'Dividir o painel (tela larga)'],
  ['Enter', 'Mandar a mensagem no compositor'],
  ['Shift + Enter', 'Quebrar linha no compositor'],
  ['Esc', 'Fechar diálogo ou menu'],
  ['← → ↑ ↓ / Home / End', 'Andar entre abas, opções e segmentos'],
  ['Shift + F10', 'Menu da aba'],
];

// Caminho relativo à pasta web/; o link sai versionado (urlDeAtivo): o servidor só serve
// ativo com o segmento de versão depois de "ativos" (web.rs), e sem ele dá 404.
export const LICENCAS = [
  ['Bricolage Grotesque', 'OFL-1.1', 'ativos/fontes/bricolage-grotesque/OFL.txt'],
  ['Geist', 'OFL-1.1', 'ativos/fontes/geist/OFL.txt'],
  ['Geist Mono', 'OFL-1.1', 'ativos/fontes/geist-mono/OFL.txt'],
];

/** `ativos/x` → o mesmo arquivo sob a versão deste módulo (que mora em ativos/<versão>/js/lazy/). */
export function urlDeAtivo(rel) {
  return new URL(`../../${String(rel).replace(/^ativos\//, '')}`, import.meta.url).pathname;
}

/** Tira do relato o que não deve sair daqui: chaves, tokens, cookies, e-mails e caminhos pessoais. */
export function sanitizarRelato(texto) {
  return String(texto || '')
    .replace(/-----BEGIN [A-Z ]+-----[\s\S]*?-----END [A-Z ]+-----/g, '[chave removida]')
    .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi, '$1 [removido]')
    .replace(/\b(cookie|set-cookie|authorization)\s*:\s*[^\n]+/gi, '$1: [removido]')
    .replace(/\b(sk|pk|rk|ghp|gho|xox[abp]|AKIA)[-_A-Za-z0-9]{12,}/g, '[token removido]')
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}/g, '[jwt removido]')
    .replace(/\b[A-Fa-f0-9]{32,}\b/g, '[hex removido]')
    .replace(/\b[A-Za-z0-9+/_-]{40,}={0,2}/g, '[segredo removido]')
    .replace(/([?&](?:token|key|senha|password|secret|sig)=)[^&\s]+/gi, '$1[removido]')
    .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[e-mail]')
    .replace(/(\/(?:home|Users)\/)[^/\s]+/g, '$1~')
    .replace(/([A-Za-z]:\\Users\\)[^\\\s]+/g, '$1~');
}

export class PainelAjuda {
  constructor({ aoMudar, aoIrSecao }) {
    carregarCssN4();
    this.aoIrSecao = aoIrSecao;
    this.sug = new Recurso((s) => ler('/api/v1/ajuda/sugestoes', s).then((x) => x.dados), { aoMudar });
  }

  zerar() { this.sug.zerar(); }

  resumoDiagnostico() {
    const online = lista(estado.nos).filter((n) => n.estado_conexao === 'conectado').length;
    return [
      `versao: ${txt(estado.versao, '—')}`,
      `area: ${txt(estado.areaAtiva, 'trabalho')}`,
      `maquinas: ${online}/${lista(estado.nos).length}`,
      `papel: ${txt(estado.eu && estado.eu.papel)}`,
      `navegador: ${typeof navigator !== 'undefined' ? navigator.userAgent.slice(0, 120) : '—'}`,
      `tela: ${typeof innerWidth === 'number' ? `${innerWidth}x${innerHeight}` : '—'}`,
    ].join('\n');
  }

  render() {
    this.sug.carregar();
    return [
      cabSecao('Ajuda', 'Guia, atalhos, licenças e como reportar um problema.',
        botao('Reportar problema', { classe: 'primario', 'data-acao': 'reportar-problema' }, () => this.relatar())),
      h('section.cartao.cfg-bloco', { 'aria-label': 'Guia' },
        h('h2', 'Guia de primeiros passos'),
        h('div.acoes', botao('Abrir guia', { classe: 'pequeno', 'data-acao': 'abrir-guia' }, () => abrirGuia([], this.aoIrSecao)))),
      h('section.cartao.cfg-bloco', { 'aria-label': 'Atalhos de teclado' },
        h('h2', 'Atalhos de teclado'),
        tabela('Atalhos de teclado', ['Tecla', 'O que faz'], ATALHOS.map(([k, o]) => h('tr', h('td', h('kbd', k)), h('td', o))))),
      h('section.cartao.cfg-bloco', { 'aria-label': 'Sugestões' },
        cabSecao('Sugestões', 'Vote no que quer ver ou mande uma ideia.', botao('Sugerir', { classe: 'pequeno', icone: 'novo', 'data-acao': 'sugerir' }, () => this.sugerir())),
        this.sug.render((d) => {
          const l = lista(d.sugestoes);
          return l.length ? h('ul.lista', l.slice(0, 50).map((s) => h('li.n4t-linha', { 'data-sugestao': txt(s.id) },
            h('span', seguro(s.texto)),
            botao(`${s.votei ? 'Votado' : 'Votar'} · ${num(s.votos)}`, { classe: 'pequeno', 'aria-pressed': s.votei ? 'true' : 'false', 'data-acao': 'votar-sugestao' }, async () => {
              try { await mudar('POST', '/api/v1/ajuda/sugestoes', { voto: txt(s.id), votar: !s.votei }); this.sug.carregar(true); } catch (e) { avisar(textoErro(e), true); }
            })))) : h('div.n4t-vazio-cta',
              h('p.apoio', { 'data-estado': 'vazio' }, 'Nenhuma sugestão ainda.'),
              botao('Enviar primeira sugestão', { classe: 'pequeno', 'data-acao': 'sugerir-vazio' }, () => this.sugerir()),
            );
        })),
      h('section.cartao.cfg-bloco', { 'aria-label': 'Licenças' },
        h('h2', 'Licenças'),
        h('p.apoio', 'Os componentes do servidor (Rust, MIT e Apache-2.0) estão listados com o texto integral no THIRD-PARTY-NOTICES.md que acompanha a instalação.'),
        tabela('Licenças de terceiros', ['Componente', 'Licença', ''], LICENCAS.map(([n, l, u]) => h('tr', { 'data-licenca': l },
          h('td', n), h('td.mono', l), h('td', h('a', { href: urlDeAtivo(u), target: '_blank', rel: 'noopener noreferrer' }, 'Texto integral')))))),
      h('section.cartao.cfg-bloco', { id: 'cfg-sobre', 'aria-label': 'Sobre' },
        h('h2', 'Sobre'),
        preSeguro(this.resumoDiagnostico(), 'Resumo diagnóstico'),
        h('div.acoes', botao('Copiar resumo', { classe: 'pequeno', icone: 'copiar', 'data-acao': 'copiar-diagnostico' }, () => copiarTexto(this.resumoDiagnostico(), avisar)))),
    ];
  }

  sugerir() {
    const t = h('textarea.campo', { rows: '3', maxlength: '500', 'aria-label': 'Sugestão' });
    dialogoForm({
      titulo: 'Sugerir',
      rotuloOk: 'Mandar',
      corpo: [h('label.rotulo', 'Ideia', t)],
      enviar: async () => {
        if (!t.value.trim()) throw 'Escreva a ideia.';
        await mudar('POST', '/api/v1/ajuda/sugestoes', { texto: t.value.trim() });
        this.sug.carregar(true);
      },
    });
  }

  /** Relato em duas etapas: formulário, depois "Confere antes de mandar" com o texto exato. */
  relatar() {
    const onde = h('input.campo', { type: 'text', maxlength: '120', autocomplete: 'off', 'aria-label': 'Onde ocorreu', value: typeof location !== 'undefined' ? location.pathname : '' });
    const aconteceu = h('textarea.campo', { rows: '4', maxlength: '4000', 'aria-label': 'O que aconteceu' });
    const esperava = h('textarea.campo', { rows: '3', maxlength: '2000', 'aria-label': 'O que esperava' });
    const capt = h('input', { type: 'checkbox', 'aria-label': 'Anexar captura de tela' });
    const logs = h('input', { type: 'checkbox', 'aria-label': 'Anexar os últimos registros' });
    let etapa = 1;
    let texto = '';
    const box = h('div.n4t-relato');
    const desenhar = () => {
      if (etapa === 1) {
        limpar(box, h('label.rotulo', 'Onde ocorreu', onde), h('label.rotulo', 'O que aconteceu', aconteceu), h('label.rotulo', 'O que esperava', esperava),
          h('label.n4t-check', capt, ' Anexar captura de tela'), h('label.n4t-check', logs, ' Anexar os últimos registros'));
      } else {
        limpar(box, h('h3', 'Confere antes de mandar'), h('p.apoio', 'É exatamente isto que vai. Chaves, tokens, cookies, e-mails e caminhos pessoais já saíram.'),
          preSeguro(texto, 'Texto do relato'),
          capt.checked || logs.checked ? h('p.apoio', `Vai junto: ${[capt.checked ? 'captura de tela' : '', logs.checked ? 'últimos registros (também limpos no servidor)' : ''].filter(Boolean).join(' e ')}.`) : null);
      }
    };
    desenhar();
    const dlg = dialogoForm({
      titulo: 'Reportar problema',
      rotuloOk: 'Revisar',
      classe: 'n4t-dlg-largo',
      corpo: [box],
      enviar: async () => {
        if (etapa === 1) {
          if (!aconteceu.value.trim()) throw 'Conte o que aconteceu.';
          texto = sanitizarRelato(`Onde: ${onde.value.trim()}\n\nO que aconteceu:\n${aconteceu.value.trim()}\n\nO que esperava:\n${esperava.value.trim() || '—'}\n\n${this.resumoDiagnostico()}`);
          etapa = 2;
          desenhar();
          const ok = dlg.querySelector('[data-acao="dialogo-ok"]');
          if (ok) ok.lastChild.textContent = 'Enviar relato';
          return false;
        }
        await mudar('POST', '/api/v1/ajuda/relatos', { texto_revisado: texto, anexar_captura: capt.checked, anexar_logs: logs.checked });
        avisar('Relato enviado. Obrigado.');
      },
    });
  }
}
