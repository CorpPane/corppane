// Governança de 3 etapas para Apps usando o roteador do CorpPane (manifesto → admin → pessoa).
// CSP C-8 / Trusted Types: só h() e textContent; nenhum estilo inline.

import { h, botao, limpar } from '../dom.js';
import { abrirDialogo, avisar } from '../dialogos.js';
import { txt } from '../util.js';
import { enc, ler, mudar, seguro, textoErro, obj, seloEstado } from './n4t-comum.js';

const MODOS_ROTEADOR = [
  ['pergunta_sempre', 'Perguntar sempre (mais seguro)'],
  ['aceita_edicoes', 'Aceitar edições automaticamente'],
  ['automatico', 'Automático'],
  ['sem_permissao', 'Sem permissão (acesso total)'],
];

const VISIBILIDADES = [
  ['visivel', 'Só chats visíveis'],
  ['oculto', 'Só chats ocultos'],
  ['escolha', 'Visíveis ou ocultos (o app escolhe)'],
];

const NIVEL_MODO = {
  pergunta_sempre: 0,
  aceita_edicoes: 1,
  automatico: 2,
  sem_permissao: 3,
};

const ROT_MODO = Object.fromEntries(MODOS_ROTEADOR);
const ROT_VIS = Object.fromEntries(VISIBILIDADES);

const ROT_BLOQUEIO = {
  reaprovacao_admin_necessaria: 'O manifesto pediu mais permissões e aguarda nova aprovação do administrador.',
  aprovacao_admin_pendente: 'Aguardando aprovação do administrador para este app usar o roteador.',
  consentimento_pessoa_pendente: 'Falta o teu consentimento para este app acionar o roteador em teu nome.',
  nenhuma_visibilidade_habilitada: 'Nenhuma visibilidade de chat (visível ou oculto) ficou habilitada.',
};

function criarSelect(opcoes, atual, ariaLabel, dataCampo, maxNivel = null) {
  const sel = h('select.campo', { 'aria-label': ariaLabel, 'data-campo': dataCampo });
  for (const [val, rot] of opcoes) {
    const bloqueado = maxNivel !== null && (NIVEL_MODO[val] ?? 0) > maxNivel;
    sel.append(h('option', { value: val, disabled: bloqueado ? true : undefined }, bloqueado ? `${rot} (acima do teto)` : rot));
  }
  sel.value = atual;
  return sel;
}

function criarCheck(rotulo, marcado, dataCampo, desabilitado = false) {
  const inp = h('input', {
    type: 'checkbox',
    'data-campo': dataCampo,
    checked: marcado ? true : undefined,
    disabled: desabilitado ? true : undefined,
  });
  return { inp, el: h('label.n4t-check', inp, ' ', h('span', rotulo)) };
}

/** Abre o diálogo de governança do roteador de IA para um app hospedado. */
export function abrirDialogoRoteadorApp(app, { aoMudar } = {}) {
  const slug = txt(app && (app.slug || app.id));
  const nome = txt(app && app.nome, slug);
  if (!slug) return null;

  const corpo = h('div.n4t-roteador-app', { 'data-roteador-app': slug },
    h('div.esqueleto', { 'aria-busy': 'true' }),
  );
  let dlg = null;

  const desenhar = (dados) => {
    const man = obj(dados.manifesto);
    const ap = obj(dados.aprovacao);
    const cons = obj(dados.consentimento);
    const ef = obj(dados.efetivo);
    const souAdmin = Boolean(dados.sou_admin);

    const erroBox = h('div.alerta', { role: 'alert', hidden: true });
    const mostrarErro = (e) => {
      erroBox.hidden = false;
      erroBox.textContent = textoErro(e);
    };

    // --- Etapa 1: Manifesto ---
    const manCorpo = man.declarado
      ? h('dl.n4t-meta',
        h('div', h('dt', 'Motivo'), h('dd', seguro(man.motivo))),
        h('div', h('dt', 'Modo pedido'), h('dd', ROT_MODO[man.modo] || seguro(man.modo))),
        h('div', h('dt', 'Visibilidade'), h('dd', ROT_VIS[man.visibilidade] || seguro(man.visibilidade))),
        h('div', h('dt', 'Chats simultâneos'), h('dd', String(man.rodando_max || 3))),
      )
      : h('p.apoio', 'Este app não declara bloco "roteador" no manifesto. O administrador pode liberar o acesso manualmente abaixo.');
    const secMan = h('section.n4t-bloco', { 'data-etapa': 'manifesto' },
      h('details.n4t-detalhe-tecnico', { open: ap.precisa_reaprovacao ? true : undefined },
        h('summary', '1. Declaração do manifesto'),
        h('div.n4t-detalhe-corpo', manCorpo),
      ),
    );

    // --- Etapa 2: Aprovação do administrador ---
    let secAdmin;
    if (souAdmin) {
      const chkHab = criarCheck('Habilitar uso do roteador de IA para este app', Boolean(ap.habilitado), 'admin-habilitado');
      const selModoAdmin = criarSelect(MODOS_ROTEADOR, txt(ap.modo_teto, 'pergunta_sempre'), 'Modo máximo permitido', 'admin-modo');
      const selVisAdmin = criarSelect(VISIBILIDADES, txt(ap.visibilidade, 'visivel'), 'Visibilidade permitida', 'admin-visibilidade');
      const inpRod = h('input.campo', {
        type: 'number',
        min: '1',
        max: '12',
        value: String(ap.rodando_max || man.rodando_max || 3),
        'aria-label': 'Máximo de chats simultâneos',
        'data-campo': 'admin-rodando',
      });
      const btSalvarAdmin = botao('Salvar aprovação do admin', {
        classe: 'primario pequeno',
        'data-acao': 'salvar-aprovacao-admin',
      }, async () => {
        erroBox.hidden = true;
        btSalvarAdmin.disabled = true;
        try {
          const rodando = Math.max(1, Math.min(12, Number(inpRod.value) || 3));
          const r = await mudar('PUT', `/api/v1/apps/${enc(slug)}/roteador/aprovacao`, {
            habilitado: chkHab.inp.checked,
            modo_teto: selModoAdmin.value,
            visibilidade: selVisAdmin.value,
            rodando_max: rodando,
          });
          avisar(chkHab.inp.checked ? 'Aprovação do app salva.' : 'Roteador desabilitado para este app.');
          desenhar(r.dados);
          if (aoMudar) aoMudar();
        } catch (e) {
          mostrarErro(e);
        } finally {
          btSalvarAdmin.disabled = false;
        }
      });
      secAdmin = h('section.n4t-bloco', { 'data-etapa': 'aprovacao' },
        h('h3', '2. Liberação do administrador'),
        ap.precisa_reaprovacao
          ? h('div.alerta', { role: 'alert' }, 'O manifesto do app aumentou as permissões pedidas. Revise e salve para reaprovar.')
          : null,
        chkHab.el,
        h('label.rotulo', 'Modo máximo (teto)', selModoAdmin),
        h('label.rotulo', 'Visibilidade de chats', selVisAdmin),
        h('label.rotulo', 'Máx. chats simultâneos (1–12)', inpRod),
        h('div.acoes', btSalvarAdmin),
      );
    } else {
      secAdmin = h('section.n4t-bloco', { 'data-etapa': 'aprovacao' },
        h('h3', '2. Liberação do administrador'),
        ap.ativa
          ? h('p.apoio', `Liberado pelo administrador · teto: ${ROT_MODO[ef.modo_teto_admin] || txt(ef.modo_teto_admin)} · até ${ef.rodando_max || 1} simultâneo(s).`)
          : h('p.apoio', ap.precisa_reaprovacao ? 'Aguardando reaprovação do administrador.' : 'Ainda não liberado pelo administrador.'),
      );
    }

    // --- Etapa 3: Consentimento da pessoa ---
    const maxNivel = ap.ativa ? (NIVEL_MODO[ef.modo_teto_admin] ?? 0) : null;
    const chkCons = criarCheck('Permitir que este app use o roteador em meu nome', Boolean(cons.permitido), 'pessoa-permitido');
    const modoConsAtual = txt(cons.modo_escolhido, txt(ef.modo_teto_admin, 'pergunta_sempre'));
    const selModoCons = criarSelect(MODOS_ROTEADOR, modoConsAtual, 'Meu modo de autonomia', 'pessoa-modo', maxNivel);
    const ocultoLiberadoAdmin = Boolean(ef.permite_oculto_admin);
    const chkOculto = criarCheck(
      ocultoLiberadoAdmin
        ? 'Permitir chats ocultos (listados em /conversas e Por ti)'
        : 'Chats ocultos (não liberado pelo administrador)',
      Boolean(cons.permite_chat_oculto) && ocultoLiberadoAdmin,
      'pessoa-oculto',
      !ocultoLiberadoAdmin,
    );
    const btSalvarCons = botao('Salvar meu consentimento', {
      classe: 'primario pequeno',
      'data-acao': 'salvar-consentimento-pessoa',
    }, async () => {
      erroBox.hidden = true;
      btSalvarCons.disabled = true;
      try {
        const r = await mudar('PUT', `/api/v1/apps/${enc(slug)}/roteador/consentimento`, {
          permitido: chkCons.inp.checked,
          modo_escolhido: selModoCons.value,
          permite_chat_oculto: chkOculto.inp.checked,
        });
        avisar(chkCons.inp.checked ? 'Consentimento salvo.' : 'Consentimento revogado.');
        desenhar(r.dados);
        if (aoMudar) aoMudar();
      } catch (e) {
        mostrarErro(e);
      } finally {
        btSalvarCons.disabled = false;
      }
    });
    const secCons = h('section.n4t-bloco', { 'data-etapa': 'consentimento' },
      h('h3', '3. Seu consentimento'),
      chkCons.el,
      h('label.rotulo', 'Modo que você autoriza (até o teto do admin)', selModoCons),
      chkOculto.el,
      h('div.acoes', btSalvarCons),
    );

    // --- Resumo efetivo ---
    const statusEf = ef.pode_rotear
      ? h('p.nota',
        seloEstado('ok'), ' ',
        `Liberado agora · modo efetivo: ${ROT_MODO[ef.modo] || txt(ef.modo)} · `,
        ef.permite_visivel && ef.permite_oculto
          ? 'chats visíveis e ocultos'
          : ef.permite_oculto
            ? 'somente chats ocultos'
            : 'somente chats visíveis',
        ` · ${Number(ef.chats_ativos) || 0} chat(s) ativo(s), ${Number(ef.chats_ocultos) || 0} oculto(s).`,
      )
      : h('p.apoio', ROT_BLOQUEIO[ef.motivo_bloqueio] || 'Roteamento bloqueado até completar as etapas acima.');

    limpar(corpo,
      statusEf,
      erroBox,
      secMan,
      secAdmin,
      secCons,
    );
  };

  dlg = abrirDialogo({
    titulo: `Roteador IA · ${nome}`,
    classe: 'n4t-dlg-largo',
    corpo: [corpo],
    rodape: [botao('Fechar', { 'data-acao': 'fechar' }, () => dlg && dlg.close())],
  });

  ler(`/api/v1/apps/${enc(slug)}/roteador`)
    .then(({ dados }) => desenhar(dados))
    .catch((e) => {
      limpar(corpo, h('p.alerta', { role: 'alert' }, textoErro(e)));
    });

  return dlg;
}
