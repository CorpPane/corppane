// Equipe › Modelos e reservas (W-46), Trocas e Memória (W-47).
// Memória e disputas usam as rotas que já existem (/api/orq/memorias*); preferências de modelo
// seguem o contrato do caderno (/api/v1/equipe/modelos*). Decisão de disputa: só pessoa (S-8/S-24).

import { estado, podeEscrever } from '../estado.js';
import { abrirDialogo, confirmar } from '../dialogos.js';
import {
  h, botao, limpar, icone, txt, avisar, ler, listaDe, num, T, segmentado, avatarDe, linkConversa, vazioN3b, blocoErroN3b,
  pode, podeDecidir, mandar, enc, acaoIdem, barra, quando, seletor, rotulado, campoTexto, campoArea, avisarOcultos,
  seloEstado, irPara, carregando, milhar,
} from './n3b-base.js';
import { comSimbolo } from './simbolos-agentes.js';
import { abrirFixarModelo } from './n3b-equipe-fixar.js';
import { textoLimpoParaPedido } from './pedir-ia.js';

export function renderSub(v, sv) {
  if (sv === 'modelos') return renderModelos(v);
  if (sv === 'trocas') return renderTrocas(v);
  return renderMemoria(v);
}

const slugPorId = (v, id) => {
  const f = v.equipe && v.equipe.funcionarios.find((x) => String(x.id) === String(id));
  return f ? f : null;
};

// ---------- Modelos e reservas (W-46) ----------

export function perfilAtual(config) {
  const p = txt(ler(config, 'perfil_benchmark', 'perfil')).toLowerCase();
  return /custo|econom/.test(p) ? 'economia' : 'desempenho';
}

export function faixaCusto(e) {
  const p = num(ler(e, 'custo'), NaN);
  const base = Number.isFinite(p) ? p : num(ler(e, 'preco_in')) + num(ler(e, 'preco_out'));
  if (!base) return '—';
  return base < 2 ? '$' : base < 15 ? '$$' : '$$$';
}

const fmtDolar = (v) => {
  const n = num(v, NaN);
  if (!Number.isFinite(n) || n <= 0) return '';
  return n < 1 ? n.toFixed(2).replace(/0$/, '') : Number.isInteger(n) ? String(n) : n.toFixed(1);
};

function precoCurto(e) {
  const pin = fmtDolar(ler(e, 'preco_in'));
  const pout = fmtDolar(ler(e, 'preco_out'));
  if (pin && pout) return `$${pin}/$${pout}`;
  return faixaCusto(e);
}

function precoTitulo(e) {
  const pin = fmtDolar(ler(e, 'preco_in'));
  const pout = fmtDolar(ler(e, 'preco_out'));
  const c = num(ler(e, 'custo'), NaN);
  if (pin && pout) {
    const blend = Number.isFinite(c) && c > 0 ? ` · blended $${fmtDolar(c) || c.toFixed(2)}/1M` : '';
    return `Entrada $${pin} / Saída $${pout} por 1M tokens${blend}`;
  }
  return 'Faixa relativa de custo';
}

function metricaValor(e, perfil) {
  if (perfil === 'economia') {
    const ef = num(ler(e, 'eficiencia'), NaN);
    if (Number.isFinite(ef) && ef > 0) return ef;
  }
  return num(ler(e, 'score', 'pontuacao'));
}

const fmtNota = (v) => {
  const n = num(v, NaN);
  if (!Number.isFinite(n)) return '0';
  return Number.isInteger(n) ? String(n) : n.toFixed(1);
};

function rotuloFonte(f) {
  const s = txt(f);
  if (!s) return 'Medição calibrada';
  if (s.startsWith('manual+')) return `Manual + ${rotuloFonte(s.slice(7))}`;
  if (s.includes('lyber_abliterated')) return 'Catálogo Lyber DSH';
  if (s.includes('designarena')) return 'DesignArena + Artificial Analysis';
  if (s === 'kaggle_benchmarks') return 'Kaggle Benchmarks';
  if (s === 'artificial_analysis_v2') return 'Artificial Analysis v2';
  if (s.includes('+')) {
    const mapa = {
      kaggle: 'Kaggle Benchmarks',
      kaggle_benchmarks: 'Kaggle Benchmarks',
      lmarena: 'LMArena',
      artificial_analysis: 'Artificial Analysis',
      artificial_analysis_v2: 'Artificial Analysis v2',
      interno: 'Score interno 30d',
    };
    return s.split('+').map((p) => mapa[p] || p.replace(/_/g, ' ')).join(' + ');
  }
  return s.replace(/_/g, ' ');
}

const urlSeguraFonte = (u) => {
  const s = txt(u);
  return /^https:\/\/[a-z0-9.-]+\//i.test(s) ? s : '';
};

function alvoAtualizacaoAdaptadores(v) {
  const funcs = (v && v.equipe && Array.isArray(v.equipe.funcionarios)) ? v.equipe.funcionarios : [];
  const ativos = funcs.filter((f) => f && f.ativo !== false);
  return ativos.find((f) => txt(f.slug) === 'dev-infra')
    || ativos.find((f) => txt(f.slug) === 'chefe')
    || null;
}

function montarPedidoAtualizarVersoes(itens) {
  const lista = Array.isArray(itens) ? itens : [itens];
  const linhas = lista.map((it) => {
    const rot = textoLimpoParaPedido(ler(it, 'rotulo', 'componente'), 100);
    const comp = textoLimpoParaPedido(ler(it, 'componente'), 60);
    const fonte = textoLimpoParaPedido(ler(it, 'fonte'), 100);
    const atual = textoLimpoParaPedido(ler(it, 'versao_atual', 'versaoAtual'), 40);
    const disp = textoLimpoParaPedido(ler(it, 'versao_disponivel', 'versaoDisponivel'), 40);
    const reqTab = ler(it, 'requer_tabela', 'requerTabela') === true;
    const obs = reqTab
      ? 'exige atualizar binário nos nós e liberar a faixa em dados/agentes.toml'
      : 'já cabe na faixa atual de dados/agentes.toml; basta atualizar o binário nos nós';
    return `- ${rot} (${comp}${fonte ? `, ${fonte}` : ''}): ${atual} -> ${disp} (${obs})`;
  });
  if (lista.length === 1) {
    const reqTab = ler(lista[0], 'requer_tabela', 'requerTabela') === true;
    return [
      'Atualizar adaptador/CLI detectado em Equipe › Modelos e reservas:',
      linhas[0],
      reqTab
        ? 'Audite changelog, segurança e compatibilidade; se for seguro, atualize dados/agentes.toml em branch com testes, prepare a atualização nos nós sem derrubar sessões em curso e reporte antes de subir/reiniciar.'
        : 'Verifique changelog e compatibilidade; se for seguro, prepare a atualização do binário nos nós conectados sem derrubar sessões em curso e reporte antes de reiniciar qualquer serviço.',
    ].join('\n');
  }
  return [
    `Atualizar ${lista.length} adaptadores/CLIs detectados em Equipe › Modelos e reservas:`,
    ...linhas,
    'Audite changelog, segurança e compatibilidade de cada item (pule e reporte se houver regressão ou falha de segurança). Prepare em branch as liberações necessárias em dados/agentes.toml com testes e a atualização nos nós sem derrubar sessões em curso; reporte antes de subir/reiniciar.',
  ].join('\n');
}

function renderModelos(v) {
  if (!v.equipe) return carregando(3, true);
  const cfg = v.equipe.config || {};
  const admin = pode('equipe_modelos');
  const perfil = perfilAtual(cfg);
  const reserva = ler(cfg, 'troca_no_limite', 'reserva_no_limite') === true;
  const trocaAuto = ler(cfg, 'troca_automatica_benchmark', 'atualizacao_automatica') !== false;
  const salvarPref = async (corpo, chave) => {
    await mandar('PUT', '/api/v1/equipe/modelos', corpo, chave);
    await v.carregarEquipe(true, true);
  };
  const segPerfil = segmentado('Perfil de escolha', [['desempenho', 'Desempenho'], ['economia', 'Economia']], perfil, (p) => {
    if (!admin) return;
    acaoIdem(null, (k) => salvarPref({ perfil: p }, k), { ok: p === 'economia' ? 'Perfil: economia (fixados continuam).' : 'Perfil: desempenho.' })();
  });
  const chkAuto = h('input', { type: 'checkbox', role: 'switch', checked: trocaAuto, disabled: !admin, 'aria-describedby': 'n3b-auto-ajuda', 'data-acao': 'troca-auto-benchmark' });
  chkAuto.addEventListener('change', acaoIdem(null, (k) => salvarPref({ atualizacao_automatica: chkAuto.checked }, k), { ok: () => (chkAuto.checked ? 'Atualização automática pela medição ligada.' : 'Atualização automática desligada (mudanças viram proposta).') }));
  const chk = h('input', { type: 'checkbox', role: 'switch', checked: reserva, disabled: !admin, 'aria-describedby': 'n3b-reserva-ajuda', 'data-acao': 'reserva-limite' });
  chk.addEventListener('change', acaoIdem(null, (k) => salvarPref({ reserva_no_limite: chk.checked }, k), { ok: () => (chk.checked ? 'Reserva automática ligada.' : 'Reserva automática desligada.') }));
  const btSync = admin ? botao('Sincronizar benchmarks', { classe: 'pequeno', icone: 'recarregar', 'data-acao': 'sincronizar-benchmarks' }) : null;
  if (btSync) {
    btSync.addEventListener('click', acaoIdem(btSync, async (k) => {
      const { dados } = await mandar('POST', '/api/v1/equipe/modelos/sincronizar', {}, k);
      await v.carregarEquipe(true, true);
      const nBoards = num(ler(dados, 'boards_com_sucesso', 'boardsComSucesso'));
      const nLm = num(ler(dados, 'lmarena_boards_com_sucesso', 'lmarenaBoardsComSucesso'));
      const nInt = num(ler(dados, 'modelos_telemetria_interna', 'modelosTelemetriaInterna'));
      const nApl = num(ler(dados, 'aplicadas'));
      const nProp = num(ler(dados, 'propostas'));
      const nAa = num(ler(dados, 'modelos_aa_lidos', 'modelosAaLidos'));
      const nVers = listaDe(dados, 'versoes_disponiveis', 'versoesDisponiveis').length;
      const nNovosBm = listaDe(dados, 'modelos_novos_benchmarks', 'modelosNovosBenchmarks').length;
      const extraLm = nLm > 0 ? ` · ${nLm} LMArena` : '';
      const extraInt = nInt > 0 ? ` · ${nInt} score interno 30d` : '';
      const extraAa = nAa > 0 ? ` · ${nAa} modelos AA` : '';
      const extraVer = nVers > 0 ? ` · ${nVers} nova${nVers === 1 ? '' : 's'} vers${nVers === 1 ? 'ão' : 'ões'} disponível${nVers === 1 ? '' : 'is'}` : '';
      const extraBm = nNovosBm > 0 ? ` · ${nNovosBm} novo${nNovosBm === 1 ? '' : 's'} modelo${nNovosBm === 1 ? '' : 's'} nos benchmarks` : '';
      const resumoMud = nApl > 0
        ? `${nApl} troca${nApl === 1 ? '' : 's'} automática${nApl === 1 ? '' : 's'}${nProp > 0 ? ` · ${nProp} proposta${nProp === 1 ? '' : 's'}` : ''}`
        : (nProp > 0 ? `${nProp} proposta${nProp === 1 ? '' : 's'}` : (trocaAuto ? 'rankings já atualizados' : '0 propostas'));
      avisar(`Benchmarks sincronizados (${nBoards} placares Kaggle · ${resumoMud}${extraLm}${extraAa}${extraInt}${extraVer}${extraBm}).`);
    }));
  }

  const bms = v.equipe.benchmarks;
  const slugsKaggle = new Set();
  const slugsLmarena = new Set();
  let maisRecente = 0;
  for (const b of bms) {
    for (const f of listaDe(b, 'fontes')) {
      const sl = txt(ler(f, 'slug'));
      if (!sl) continue;
      if (sl.startsWith('lmarena/')) slugsLmarena.add(sl);
      else slugsKaggle.add(sl);
    }
    const ts = num(ler(b, 'atualizado_em'), 0);
    if (ts > maisRecente) maisRecente = ts;
  }
  const partesFontes = [];
  if (slugsKaggle.size) partesFontes.push(`${slugsKaggle.size} Kaggle`);
  if (slugsLmarena.size) partesFontes.push(`${slugsLmarena.size} LMArena`);
  const resumoFontes = partesFontes.length
    ? `${partesFontes.join(' + ')} + Artificial Analysis + score interno 30d${maisRecente ? ` · atualizado ${quando(maisRecente)}` : ''}`
    : (maisRecente ? `Atualizado ${quando(maisRecente)}` : '');

  const topo = h('section.cartao.n3b-cartao.mod-topo',
    h('div.n3b-barra', h('strong', 'Perfil'), segPerfil, btSync),
    h('p.apoio', perfil === 'economia'
      ? 'Economia: destaca o campeão de eficiência (pontuação ÷ custo) em cada especialidade. Fixados à mão continuam no topo.'
      : 'Desempenho: destaca o #1 em pontuação/Elo medidos nos placares de cada especialidade.'),
    resumoFontes ? h('p.apoio.mod-meta-fontes', resumoFontes) : null,
    h('label.n3b-check', chkAuto, h('span', 'Atualizar modelos automaticamente pela medição')),
    h('p.apoio', { id: 'n3b-auto-ajuda' }, 'O servidor sincroniza Kaggle + LMArena + AA + telemetria interna 30d periodicamente e promove sozinho o novo 1º nas especialidades soltas. Especialidades com modelo fixado à mão seguem travadas até você soltar.'),
    h('label.n3b-check', chk, h('span', 'Reserva automática no limite')),
    h('p.apoio', { id: 'n3b-reserva-ajuda' }, 'Quando a conta principal bate o limite, a conversa segue no próximo modelo da especialidade, com o histórico. Troca no mesmo motor mantém a sessão; troca de motor continua a conversa noutro agente e a tela avisa.'),
    admin ? null : h('p.apoio', 'Só quem administra muda o perfil e os fixados.'),
  );

  const versoesNovas = listaDe(v.equipe, 'versoesDisponiveis', 'versoes_disponiveis');
  const podeAtualizarVersoes = admin && podeEscrever();
  if (!v._versoesPedidas) v._versoesPedidas = new Map();
  const alvoVersao = podeAtualizarVersoes ? alvoAtualizacaoAdaptadores(v) : null;
  const despacharAtualizacao = async (itens, k) => {
    const corpo = {
      texto: montarPedidoAtualizarVersoes(itens),
      area: estado.areaAtiva || 'trabalho',
    };
    if (alvoVersao && alvoVersao.id !== undefined && alvoVersao.id !== null) {
      corpo.funcionario_id = alvoVersao.id;
    }
    const { dados } = await mandar('POST', '/api/orq/itens', corpo, k);
    const pedId = txt(ler(dados, 'id'));
    for (const it of itens) {
      const comp = txt(ler(it, 'componente', 'rotulo'));
      if (comp) v._versoesPedidas.set(comp, pedId || '1');
    }
    const quem = alvoVersao && txt(alvoVersao.slug) ? ` para @${txt(alvoVersao.slug)}` : '';
    const refPed = pedId ? ` #${pedId}` : '';
    if (itens.length === 1) {
      const rot = txt(ler(itens[0], 'rotulo', 'componente'));
      const disp = txt(ler(itens[0], 'versao_disponivel', 'versaoDisponivel'));
      avisar(`Pedido${refPed} enviado${quem} para atualizar ${rot} (${disp}).`);
    } else {
      avisar(`Pedido${refPed} enviado${quem} para atualizar ${itens.length} adaptadores/CLIs.`);
    }
    if (typeof v.render === 'function') v.render();
  };

  const pendentesVersoes = versoesNovas.filter((it) => !v._versoesPedidas.has(txt(ler(it, 'componente', 'rotulo'))));
  const btAtualizarTodas = podeAtualizarVersoes && versoesNovas.length > 1
    ? botao(pendentesVersoes.length ? 'Atualizar todas' : 'Atualização solicitada', {
      classe: 'pequeno primario',
      icone: 'recarregar',
      'data-acao': 'atualizar-versoes-todas',
      disabled: !pendentesVersoes.length,
    })
    : null;
  if (btAtualizarTodas && pendentesVersoes.length) {
    btAtualizarTodas.addEventListener('click', acaoIdem(btAtualizarTodas, (k) => despacharAtualizacao(pendentesVersoes, k)));
  }

  const blocoVersoes = versoesNovas.length
    ? h('section.cartao.n3b-cartao.mod-versoes-novas', { 'aria-label': 'Novas versões disponíveis', 'data-versoes-novas': String(versoesNovas.length) },
        h('div.n3b-barra',
          h('strong', versoesNovas.length === 1 ? 'Nova versão disponível' : `${versoesNovas.length} novas versões disponíveis`),
          btAtualizarTodas,
        ),
        h('ul.mod-versoes-lista', versoesNovas.map((it) => {
          const comp = txt(ler(it, 'componente', 'rotulo'));
          const rot = txt(ler(it, 'rotulo', 'componente'));
          const prov = txt(ler(it, 'provedor'));
          const atual = txt(ler(it, 'versao_atual', 'versaoAtual'));
          const disp = txt(ler(it, 'versao_disponivel', 'versaoDisponivel'));
          const reqTab = ler(it, 'requer_tabela', 'requerTabela') === true;
          const nota = reqTab
            ? 'pode habilitar novos modelos · exige atualizar o binário no nó e liberar em dados/agentes.toml'
            : 'já cabe na faixa atual · basta atualizar o binário no nó';
          const pedidoJa = v._versoesPedidas.get(comp);
          const btAtualizar = podeAtualizarVersoes
            ? botao(
              pedidoJa ? (pedidoJa === '1' ? 'Solicitado' : `Pedido #${pedidoJa}`) : 'Atualizar',
              {
                classe: 'pequeno',
                'data-acao': 'atualizar-versao-adaptador',
                'data-componente': comp,
                disabled: Boolean(pedidoJa),
              },
            )
            : null;
          if (btAtualizar && !pedidoJa) {
            btAtualizar.addEventListener('click', acaoIdem(btAtualizar, (k) => despacharAtualizacao([it], k)));
          }
          return h('li.mod-versao-item',
            h('div.mod-versao-texto',
              comSimbolo(prov, h('strong', T(rot))),
              h('span', T(` ${disp} disponível (atual: ${atual}) — ${nota}.`)),
            ),
            btAtualizar,
          );
        })),
      )
    : null;

  if (!bms.length) return h('div.n3b-corpo', blocoVersoes, topo, vazioN3b('Sem medições ainda', 'Cada especialidade ganha um ranking de modelos quando houver medição.'));

  const espUnica = bms.length === 1 ? txt(ler(bms[0], 'especialidade')) : '';
  const espAberta = v._espAberta && bms.some((b) => txt(ler(b, 'especialidade')) === v._espAberta)
    ? v._espAberta
    : espUnica;

  const campeoes = h('section.mod-campeoes-sec', { 'aria-label': 'Melhores modelos agora' },
    h('div.mod-campeoes-cab',
      h('h2', perfil === 'economia' ? 'Melhores agora (Economia)' : 'Melhores agora (Desempenho)'),
      h('span.apoio', `${bms.length} especialidade${bms.length === 1 ? '' : 's'} · clique para expandir o ranking`),
    ),
    h('div.mod-campeoes', bms.map((b) => {
      const esp = txt(ler(b, 'especialidade'));
      const rotulo = txt(ler(b, 'rotulo'), esp);
      const ranking = listaDe(b, 'ranking');
      const camp = ranking[0];
      const harness = camp ? txt(ler(camp, 'harness', 'motor')) : '';
      const modelo = camp ? txt(ler(camp, 'modelo')) : '';
      const nomeMod = camp ? txt(ler(camp, 'nome'), modelo) : 'Sem medição';
      const fixado = !!(camp && ler(camp, 'fixado') === true);
      const esf = camp ? txt(ler(camp, 'esforco_ativo', 'esforco')) : '';
      const val = camp ? metricaValor(camp, perfil) : 0;
      const elo = camp ? num(ler(camp, 'elo'), 0) : 0;
      const metricStr = camp
        ? (perfil === 'economia'
          ? `Efic. ${fmtNota(val)} · Score ${fmtNota(ler(camp, 'score'))}`
          : (elo > 0 ? `Elo ${Math.round(elo)} · Score ${fmtNota(val)}` : `Score ${fmtNota(val)}`))
        : '—';
      const aberta = espAberta === esp;
      const cardBtn = h('button.mod-camp', {
        type: 'button',
        'data-campeao-esp': esp,
        'aria-expanded': aberta ? 'true' : 'false',
      },
        h('span.mod-camp-esp', T(rotulo)),
        h('span.mod-camp-mod', camp ? comSimbolo(harness, h('strong', T(nomeMod))) : h('span.apoio', 'Sem medição')),
        h('span.mod-camp-meta',
          h('span.num', metricStr),
          esf ? h('span.selo', esf) : null,
          fixado ? h('span.selo.marca', 'fixado') : null,
        ),
      );
      cardBtn.addEventListener('click', () => {
        v._espAberta = aberta ? null : esp;
        if (typeof v.render === 'function') v.render();
      });
      return cardBtn;
    })),
  );

  const cards = bms.map((b) => {
    const esp = txt(ler(b, 'especialidade'));
    const rotulo = txt(ler(b, 'rotulo'), esp);
    const fonte = txt(ler(b, 'fonte'));
    const fontes = listaDe(b, 'fontes');
    const atualizadoEm = ler(b, 'atualizado_em');
    const ranking = listaDe(b, 'ranking');
    const gente = v.equipe.funcionarios.filter((f) => f.especialidade === esp);
    const proposta = txt(ler(b, 'proposta_modelo', 'proposta'));
    const propostaMotivo = txt(ler(b, 'proposta_motivo'));
    const expandida = espAberta === esp;
    const btFixarOutro = admin ? botao('Fixar outro modelo', { classe: 'pequeno', icone: 'fixar', 'data-acao': 'fixar-outro-modelo' }, () => abrirFixarModelo(v, { esp, rotulo, ranking })) : null;
    if (!expandida) {
      const btExpandir = botao('Ver ranking', { classe: 'fantasma pequeno', 'aria-expanded': 'false', 'data-acao': 'expandir-ranking' }, () => {
        v._espAberta = esp;
        if (typeof v.render === 'function') v.render();
      });
      return h('article.cartao.n3b-cartao.mod-card.mod-card-fechado', { id: `mod-esp-${esp}`, 'data-especialidade': esp },
        h('div.n3b-cartao-cab',
          h('div.mod-card-tit',
            h('h3', T(rotulo)),
            atualizadoEm ? h('span.apoio', quando(atualizadoEm)) : null,
          ),
          h('div.acoes', btExpandir, btFixarOutro),
        ),
      );
    }
    const maxMet = Math.max(100, ...ranking.map((e) => metricaValor(e, perfil)));
    const lider = ranking[0] || null;
    const liderMet = lider ? metricaValor(lider, perfil) : 0;

    const resto = ranking.slice(1);
    let blocoLider = null;
    if (lider) {
      const fixado = ler(lider, 'fixado') === true;
      const harness = txt(ler(lider, 'harness', 'motor'));
      const modelo = txt(ler(lider, 'modelo'));
      const score = num(ler(lider, 'score', 'pontuacao'));
      const efic = num(ler(lider, 'eficiencia'));
      const elo = num(ler(lider, 'elo'), 0);
      const esf = txt(ler(lider, 'esforco_ativo', 'esforco'));
      const motivo = txt(ler(lider, 'motivo'));
      const val = metricaValor(lider, perfil);
      const btSoltar = admin && fixado ? botao('Soltar', { classe: 'fantasma pequeno', 'data-acao': 'soltar-modelo' }) : null;
      if (btSoltar) {
        btSoltar.addEventListener('click', acaoIdem(btSoltar, (k) => mandar('PUT', `/api/v1/equipe/modelos/${enc(esp)}`, { soltar: true }, k).then(() => v.carregarEquipe(true, true)), { ok: 'Modelo solto: volta a seguir a medição.' }));
      }
      const candMed = resto[0] || null;
      const usaElo = esp === 'frontend_ui' || esp === 'pesquisa';
      const candElo = candMed ? num(ler(candMed, 'elo'), 0) : 0;
      const candScore = candMed ? num(ler(candMed, 'score', 'pontuacao')) : 0;
      const candVal = candMed ? metricaValor(candMed, perfil) : 0;
      const candSupera = !!(candMed && (perfil === 'economia'
        ? candVal > val + 0.05
        : (usaElo
          ? (candElo > elo || (candElo === elo && candScore > score + 0.05))
          : candScore > score + 0.05)));
      const avisoFixado = fixado && trocaAuto && candSupera
        ? h('p.apoio.mod-motivo', { 'data-aviso-fixado': esp },
          'Fixado na mão: pela medição, o 1º é ',
          T(ler(candMed, 'nome'), txt(ler(candMed, 'modelo'))),
          ' (',
          perfil === 'economia'
            ? `Efic. ${fmtNota(candVal)}`
            : (usaElo && candElo > 0 ? `Elo ${Math.round(candElo)} · Score ${fmtNota(candScore)}` : `Score ${fmtNota(candScore)}`),
          '). Solte para voltar à troca automática.')
        : null;
      const rotuloPos = fixado
        ? '1º · Fixado na mão'
        : (perfil === 'economia' ? '1º · Melhor em Economia' : '1º · Melhor em Desempenho');
      blocoLider = h('div.mod-lider', { 'data-modelo': modelo },
        h('div.mod-lider-cab',
          h('div.mod-lider-id',
            h('span.selo.marca', rotuloPos),
            h('strong.mod-lider-nome', T(ler(lider, 'nome'), modelo)),
            comSimbolo(harness, h('span.apoio.mono', `${harness} · ${modelo}`)),
          ),
          h('div.mod-lider-acoes',
            esf ? h('span.selo', `esforço ${esf}`) : null,
            btSoltar,
          ),
        ),
        h('div.mod-lider-nums',
          h('span.mod-nota',
            barra(val, maxMet, perfil === 'economia' ? `Eficiência ${fmtNota(val)}` : `Pontuação ${fmtNota(val)}`),
            h('strong.num', perfil === 'economia' ? `Efic. ${fmtNota(efic || val)}` : `Score ${fmtNota(score)}`),
          ),
          perfil === 'economia' ? h('span.apoio.num', `Score ${fmtNota(score)}`) : null,
          elo > 0 ? h('span.apoio.num', `Elo ${Math.round(elo)}`) : null,
          h('span.mod-custo.mono', { title: precoTitulo(lider) }, precoCurto(lider)),
        ),
        motivo ? h('p.apoio.mod-motivo', T(motivo)) : null,
        avisoFixado,
      );
    }
    const linha = (e, idx) => {
      const i = idx + 1;
      const fixado = ler(e, 'fixado') === true;
      const harness = txt(ler(e, 'harness', 'motor'));
      const modelo = txt(ler(e, 'modelo'));
      const score = num(ler(e, 'score', 'pontuacao'));
      const esf = txt(ler(e, 'esforco_ativo', 'esforco'));
      const val = metricaValor(e, perfil);
      const diff = liderMet - val;
      const motivo = txt(ler(e, 'motivo'));
      const bt = admin ? (fixado
        ? botao('Soltar', { classe: 'fantasma pequeno', 'data-acao': 'soltar-modelo' })
        : botao('Pôr em 1º', { classe: 'pequeno', 'data-acao': 'fixar-modelo' })) : null;
      if (bt) {
        bt.addEventListener('click', acaoIdem(bt, (k) => mandar('PUT', `/api/v1/equipe/modelos/${enc(esp)}`, fixado ? { soltar: true } : { fixar: { harness, modelo } }, k).then(() => v.carregarEquipe(true, true)), { ok: fixado ? 'Modelo solto: volta a seguir a medição.' : 'Modelo posto em 1º e fixado.' }));
      }
      return h('li.mod-linha', { 'data-modelo': modelo, title: motivo || undefined },
        h('span.mod-pos.num', `${i + 1}º`),
        h('span.mod-nome',
          h('strong', T(ler(e, 'nome'), modelo)),
          comSimbolo(harness, h('span.apoio.mono', `${harness} · ${modelo}${esf ? ` · ${esf}` : ''}`)),
        ),
        h('span.mod-custo.mono', { title: precoTitulo(e) }, precoCurto(e)),
        h('span.mod-nota',
          barra(val, maxMet, `${perfil === 'economia' ? 'Eficiência' : 'Pontuação'} ${fmtNota(val)}`),
          h('span.num.apoio', fmtNota(val)),
          diff > 0.05 ? h('span.mod-dif.num', `−${fmtNota(diff)}`) : null,
        ),
        fixado ? h('span.selo.marca', 'fixado') : h('span'),
        bt || h('span'),
      );
    };

    const detFontes = fontes.length
      ? h('details.mod-fontes',
        h('summary', `${fontes.length} benchmark${fontes.length === 1 ? '' : 's'} · ${rotuloFonte(fonte)}`),
        h('ul.mod-fontes-lista', fontes.map((f) => {
          const u = urlSeguraFonte(ler(f, 'url'));
          const tit = txt(ler(f, 'titulo'), txt(ler(f, 'slug')));
          const pesoPct = Math.round(num(ler(f, 'peso'), 0) * 100);
          const esc = txt(ler(f, 'escala'));
          return h('li.mod-fonte-item',
            u ? h('a', { href: u, target: '_blank', rel: 'noopener noreferrer' }, tit) : h('span', tit),
            h('span.apoio.num', `${pesoPct}%${esc ? ` · ${esc}` : ''}`),
          );
        })),
      )
      : (fonte ? h('p.apoio.mod-fonte-simples', `Fonte: ${rotuloFonte(fonte)}`) : null);

    const decidir = (decisao) => acaoIdem(null, (k) => mandar('POST', `/api/v1/equipe/modelos/${enc(esp)}/proposta`, { decisao }, k).then(() => v.carregarEquipe(true, true)), { ok: decisao === 'aplicar' ? 'Proposta aplicada.' : 'Proposta ignorada.' });
    return h('article.cartao.n3b-cartao.mod-card', { id: `mod-esp-${esp}`, 'data-especialidade': esp },
      h('div.n3b-cartao-cab',
        h('div.mod-card-tit',
          h('h3', T(rotulo)),
          atualizadoEm ? h('span.apoio', quando(atualizadoEm)) : null,
        ),
        h('span.set-pilha', gente.slice(0, 6).map((f) => avatarDe(f.slug, 'livre', 'pp', f.aparencia))),
      ),
      proposta ? h('div.n3b-faixa.vez', { 'data-proposta': esp },
        icone('dif'),
        h('span', 'Proposta pela medição: pôr ', h('strong', T(proposta)), ' em 1º.', propostaMotivo ? [' ', h('span.apoio', T(propostaMotivo))] : null),
        admin ? h('div.acoes', botao('Aplicar', { classe: 'primario pequeno', 'data-acao': 'aplicar-proposta' }, decidir('aplicar')), botao('Ignorar', { classe: 'pequeno', 'data-acao': 'ignorar-proposta' }, decidir('ignorar'))) : null,
      ) : null,
      blocoLider || h('p.apoio', 'Sem ranking medido.'),
      resto.length ? h('ol.mod-ranking', resto.map(linha)) : null,
      detFontes,
      // fixar em 1º um modelo que ainda não está na lista (n3b-equipe-fixar.js)
      admin ? h('div.n3b-barra', botao('Fixar outro modelo', { classe: 'pequeno', icone: 'fixar', 'data-acao': 'fixar-outro-modelo' }, () => abrirFixarModelo(v, { esp, rotulo, ranking }))) : null,
    );
  });
  return h('div.n3b-corpo', blocoVersoes, topo, campeoes, cards.length ? h('div.n3b-lista', cards) : h('p.apoio.mod-dica-ranking', 'Clique em uma especialidade acima para expandir o ranking completo.'));
}

// ---------- Trocas (W-47) ----------

const TIPOS_TROCA = [['todas', 'Todas'], ['consulta', 'Consultas'], ['repasse', 'Repasses'], ['aviso', 'Avisos'], ['revisao', 'Revisões']];
const ROT_TIPO_TROCA = { consulta: 'consulta', repasse: 'repasse', aviso: 'aviso', revisao: 'revisão' };
const ROT_ESTADO_TROCA = { trabalhando: 'trabalhando', na_fila: 'na fila', fila: 'na fila', pendente: 'na fila', lida: 'lida', respondida: 'respondida', aprovada: 'aprovada (revisão entre colegas)', concluida: 'respondida' };

export function tipoTroca(t) {
  const x = txt(ler(t, 'tipo')).toLowerCase();
  if (/consult/.test(x)) return 'consulta';
  if (/repass/.test(x)) return 'repasse';
  if (/aviso/.test(x)) return 'aviso';
  if (/revis/.test(x)) return 'revisao';
  return x || 'consulta';
}

function renderTrocas(v) {
  if (!v.equipe) return carregando(4);
  v.filtroTroca = v.filtroTroca || 'todas';
  const todas = v.equipe.trocas;
  const cont = (id) => (id === 'todas' ? todas.length : todas.filter((t) => tipoTroca(t) === id).length);
  const seg = segmentado('Tipo de troca', TIPOS_TROCA.map(([id, rot]) => [id, rot, cont(id)]), v.filtroTroca, (id) => { v.filtroTroca = id; v.render(); });
  const vis = v.filtroTroca === 'todas' ? todas : todas.filter((t) => tipoTroca(t) === v.filtroTroca);
  const naFila = v.equipe.trocasEsperandoVaga || todas.filter((t) => /fila/.test(txt(ler(t, 'estado'))) && txt(ler(t, 'fila_dados'))).length;
  const aviso = h('div.n3b-faixa', { role: 'note', 'data-fronteira': 'S-24' }, icone('cadeado'),
    h('span', 'Trocas entre funcionários coordenam o trabalho. Nenhuma delas vale como autorização tua: aprovar, gastar, mandar pra fora ou mexer em algo protegido continua pedindo o teu ok. "Aprovada" aqui é só o parecer técnico de um colega.'));
  const fila = naFila ? h('div.n3b-faixa.vez', { 'data-trocas-fila': String(naFila) }, icone('nos'),
    h('span', `${naFila} troca${naFila > 1 ? 's' : ''} esperando vaga numa máquina conectada.`),
    h('div.acoes', botao('Ver Máquinas', { classe: 'pequeno' }, () => irPara('conexoes', 'maquinas')))) : null;
  const card = (t) => {
    const ori = slugPorId(v, ler(t, 'origem_funcionario_id'));
    const des = slugPorId(v, ler(t, 'destino_funcionario_id'));
    const oriSlug = ori ? ori.slug : txt(ler(t, 'origem', 'remetente'), 'tu');
    const desSlug = des ? des.slug : txt(ler(t, 'destino', 'destinatario'), '?');
    const conv = ler(t, 'destino_conversa_id', 'conversa_id', 'origem_conversa_id');
    const est = txt(ler(t, 'estado')).toLowerCase();
    const assunto = T(ler(t, 'assunto'), 'Sem assunto');
    const tipo = tipoTroca(t);
    const resp = txt(ler(t, 'resposta')) || txt(ler(t, 'parecer'));
    return h('article.cartao.n3b-cartao.troca', { 'data-troca': txt(ler(t, 'id')), 'data-tipo': tipo },
      h('div.n3b-cartao-cab',
        h('span.troca-par', avatarDe(oriSlug, 'livre', 'pp', ori && ori.aparencia), icone('chevron'), avatarDe(desSlug, est === 'trabalhando' ? 'rodando' : 'livre', 'pp', des && des.aparencia)),
        conv ? (() => { const b = linkConversa(conv, ''); limpar(b, assunto); b.classList.add('troca-assunto'); return b; })() : h('strong', assunto),
        h('span.selo', ROT_TIPO_TROCA[tipo] || tipo),
      ),
      h('div.n3b-meta', h('span.mono', `@${oriSlug} pra @${desSlug}`), seloEstado(est, ROT_ESTADO_TROCA[est] || est), h('span', quando(ler(t, 'criado_em', 'atualizado_em')))),
      est === 'aprovada' ? h('p.apoio', 'Parecer entre colegas: não substitui a tua autorização (S-24).') : null,
      resp ? h('p.n3b-trecho', T(resp)) : null,
    );
  };
  return avisarOcultos(h('div.n3b-corpo', aviso, fila, h('div.n3b-barra', seg),
    vis.length ? h('div.n3b-lista', vis.map(card)) : vazioN3b('Nenhuma troca', v.filtroTroca === 'todas' ? 'Consultas, repasses, avisos e revisões entre funcionários aparecem aqui.' : 'Nada desse tipo agora.', null, v.filtroTroca !== 'todas', () => { v.filtroTroca = 'todas'; v.render(); })), 'nos assuntos ou respostas');
}

// ---------- Memória (W-47) ----------

const TIPOS_MEM = [['', 'Todos os tipos'], ['regra', 'Regra'], ['preferencia', 'Preferência'], ['fato', 'Fato'], ['metodo', 'Método'], ['licao', 'Lição']];
const CONF_MEM = [['', 'Toda confiança'], ['verificada', 'Verificada por ti'], ['aprendida', 'Aprendida por agente'], ['externa', 'De fora: conferir']];
const ROT_CONF = { verificada: ['ok', 'verificada por ti'], aprendida: ['vez', 'aprendida por agente'], externa: ['erro', 'de fora: conferir'] };

export function rotuloEscopo(m, v) {
  const esc = txt(ler(m, 'escopo'), 'global');
  const id = txt(ler(m, 'escopo_id'));
  if (esc === 'global') return 'Global';
  if (esc === 'funcionario') { const f = v && v.equipe && v.equipe.funcionarios.find((x) => String(x.id) === id || x.slug === id); return `@${f ? f.slug : id}`; }
  if (esc === 'setor') return (v && v.nomeSetor(id)) || `setor ${id}`;
  if (esc === 'startup' || esc === 'projeto') return (v && v.nomeProjeto(id)) || `projeto ${id}`;
  return esc;
}

function renderMemoria(v) {
  const escrever = podeEscrever() && !!estado.eu;
  v.filtroTipo = v.filtroTipo || '';
  v.filtroConf = v.filtroConf || '';
  v.filtroFunc = v.filtroFunc || '';
  const disputas = v.equipe ? v.equipe.disputas : [];

  // Regras em disputa: agente nunca sobrescreve regra verificada (decisão só de pessoa).
  const decide = podeDecidir('memoria_decidir');
  const secDisputa = disputas.length ? h('section.n3b-sec.mem-disputas', { 'aria-label': 'Regras em disputa' },
    h('div.n3b-sec-cab', h('h2', 'Regras em disputa'), h('span.selo.vez', String(disputas.length))),
    disputas.map((d) => {
      const id = ler(d, 'id');
      const antiga = ler(d, 'antiga') || {};
      const agenteId = ler(d, 'fonte_funcionario_id', 'funcionario_id');
      const ag = slugPorId(v, agenteId);
      const agSlug = ag ? ag.slug : txt(ler(d, 'agente', 'autor'), 'agente');
      const responder = (acao) => {
        const bt = botao(acao === 'manter' ? 'Manter a minha' : 'Aceitar a nova', { classe: acao === 'manter' ? 'primario pequeno' : 'pequeno', 'data-acao': `disputa-${acao}` });
        bt.addEventListener('click', acaoIdem(bt, (k) => mandar('POST', `/api/orq/memorias/disputas/${enc(id)}/responder`, { acao, decisao: acao }, k), {
          ok: acao === 'manter' ? 'Mantida a tua regra.' : 'Aceita a regra nova (agora verificada).',
          depois: () => Promise.all([v.carregarEquipe(true, true), v.carregarMemorias(true)]),
        }));
        return bt;
      };
      return h('article.cartao.n3b-cartao.mem-disputa', { 'data-disputa': txt(id) },
        h('div.n3b-meta', avatarDe(agSlug, 'livre', 'pp', ag && ag.aparencia), h('span.mono', `@${agSlug}`), h('span', quando(ler(d, 'criado_em')))),
        h('div.mem-lado',
          h('div.mem-col', h('span.n3b-campo-rot', 'A tua regra, verificada'), h('strong', T(ler(antiga, 'titulo'))), h('p', T(ler(antiga, 'conteudo')))),
          h('div.mem-col.nova', h('span.n3b-campo-rot', 'Proposta do agente'), h('strong', T(ler(d, 'titulo'))), h('p', T(ler(d, 'conteudo')))),
        ),
        decide ? h('div.acoes', responder('manter'), responder('aceitar')) : h('p.apoio', 'Só uma pessoa que administra decide disputa de regra.'),
      );
    })) : null;

  const busca = h('input.campo', { type: 'search', placeholder: 'Buscar no título, conteúdo ou escopo', 'aria-label': 'Buscar memória', value: v.filtroMem || '', autocomplete: 'off' });
  let tmr = null;
  busca.addEventListener('input', () => {
    clearTimeout(tmr);
    tmr = setTimeout(() => { v.filtroMem = busca.value.trim(); v.carregarMemorias(true); }, 250);
  });
  const selTipo = seletor(TIPOS_MEM, v.filtroTipo, { 'aria-label': 'Filtrar por tipo' });
  selTipo.addEventListener('change', () => { v.filtroTipo = selTipo.value; v.render(); });
  const selConf = seletor(CONF_MEM, v.filtroConf, { 'aria-label': 'Filtrar por confiança' });
  selConf.addEventListener('change', () => { v.filtroConf = selConf.value; v.render(); });
  const funcs = v.equipe ? v.equipe.funcionarios : [];
  const selFunc = seletor([['', 'Todo funcionário'], ...funcs.map((f) => [String(f.id), `@${f.slug}`])], v.filtroFunc, { 'aria-label': 'Filtrar por funcionário' });
  selFunc.addEventListener('change', () => { v.filtroFunc = selFunc.value; v.render(); });
  const btNova = escrever ? botao('Nova memória', { classe: 'primario pequeno', icone: 'novo', 'data-acao': 'nova-memoria' }, () => dialogoMemoria(v, null)) : null;

  let lista;
  if (v.memoriasSituacao === 'carregando' && !v.memorias.length) lista = carregando(4);
  else if (v.memoriasSituacao === 'erro') lista = blocoErroN3b(v.memoriasErro, () => v.carregarMemorias(true));
  else {
    const vis = v.memorias.filter((m) => (!v.filtroTipo || txt(ler(m, 'tipo')) === v.filtroTipo)
      && (!v.filtroConf || txt(ler(m, 'confianca')) === v.filtroConf)
      && (!v.filtroFunc || (txt(ler(m, 'escopo')) === 'funcionario' && txt(ler(m, 'escopo_id')) === v.filtroFunc)));
    const filtrado = !!(v.filtroMem || v.filtroTipo || v.filtroConf || v.filtroFunc);
    lista = vis.length ? h('div.n3b-lista', vis.map((m) => cartaoMemoria(v, m))) : vazioN3b(
      filtrado ? 'Nenhuma memória com esse filtro' : 'Nenhuma memória',
      filtrado ? 'Mude a busca ou os filtros.' : 'O que a equipe aprende e o que tu verificas aparece aqui.',
      btNova && !filtrado ? botao('Nova memória', { classe: 'pequeno' }, () => dialogoMemoria(v, null)) : null,
      filtrado, () => { v.filtroMem = ''; v.filtroTipo = ''; v.filtroConf = ''; v.filtroFunc = ''; v.carregarMemorias(true); },
    );
  }
  return avisarOcultos(h('div.n3b-corpo', secDisputa, h('div.n3b-barra', busca, selTipo, selConf, selFunc, btNova), lista), 'nas memórias');
}

function cartaoMemoria(v, m) {
  const conf = txt(ler(m, 'confianca'), 'aprendida');
  const [fam, rot] = ROT_CONF[conf] || ['', conf];
  const b = h('button.mem-abrir', { type: 'button', 'data-memoria': txt(ler(m, 'id')) }, h('strong', T(ler(m, 'titulo'), 'Memória')));
  b.addEventListener('click', () => dialogoLer(v, m));
  return h('article.cartao.n3b-cartao.mem-card', { 'data-confianca': conf },
    h('div.n3b-cartao-cab', b, h('span.apoio.mono', `#${txt(ler(m, 'id'))}`)),
    h('p.n3b-trecho', T(ler(m, 'conteudo'))),
    h('div.n3b-meta',
      h('span.selo', txt(ler(m, 'tipo'), 'fato')),
      h('span', rotuloEscopo(m, v)),
      h('span.mem-conf', h(`span.n3b-led.${fam || 'neutro'}`), rot),
      h('span.num', `${milhar(ler(m, 'usos'))} uso${num(ler(m, 'usos')) === 1 ? '' : 's'} em contexto`),
    ),
  );
}

function dialogoLer(v, m) {
  const id = ler(m, 'id');
  const escrever = podeEscrever() && !!estado.eu;
  const corpo = h('div.n3b-dlg-corpo',
    h('div.n3b-meta', h('span.selo', txt(ler(m, 'tipo'))), h('span', rotuloEscopo(m, v)), h('span', txt(ler(m, 'confianca'))), h('span.mono', `#${txt(id)}`)),
    h('pre.n3b-pre', { tabindex: '0' }, T(ler(m, 'conteudo'))),
  );
  avisarOcultos(corpo, 'nesta memória');
  const verificada = txt(ler(m, 'confianca')) === 'verificada';
  const dlg = abrirDialogo({
    titulo: txt(ler(m, 'titulo'), 'Memória'),
    classe: 'n3b-dlg',
    corpo: [corpo],
    rodape: escrever ? [
      botao('Apagar', { classe: 'perigo pequeno', 'data-acao': 'apagar-memoria' }, async () => {
        if (!(await confirmar({ titulo: 'Apagar memória?', texto: 'Ela sai do contexto de todo mundo. Não dá pra desfazer pela tela.', rotuloOk: 'Apagar', perigo: true }))) return;
        acaoIdem(null, (k) => mandar('DELETE', `/api/orq/memorias/${enc(id)}`, {}, k), { ok: 'Memória apagada.', depois: () => { dlg.close(); return v.carregarMemorias(true); } })();
      }),
      botao('Editar', { classe: 'pequeno' }, () => { dlg.close(); dialogoMemoria(v, m); }),
      verificada ? null : botao('Marcar como verificada', { classe: 'primario pequeno', 'data-acao': 'verificar-memoria' }, acaoIdem(null, (k) => mandar('PATCH', `/api/orq/memorias/${enc(id)}`, { confianca: 'verificada' }, k), { ok: 'Marcada como verificada.', depois: () => { dlg.close(); return v.carregarMemorias(true); } })),
    ] : [botao('Fechar', {}, () => dlg.close())],
  });
}

function dialogoMemoria(v, m) {
  const tit = campoTexto({ maxlength: '160', required: true, value: m ? txt(ler(m, 'titulo')) : '' });
  const tipo = seletor(TIPOS_MEM.slice(1), m ? txt(ler(m, 'tipo')) : 'regra');
  const funcs = v.equipe ? v.equipe.funcionarios : [];
  const escopos = [['global|', 'Global'],
    ...(v.equipe ? v.equipe.projetos.map((p) => [`startup|${p.id}`, `Projeto: ${p.nome}`]) : []),
    ...(v.equipe ? v.equipe.setores.map((s) => [`setor|${s.id}`, `Setor: ${s.nome}`]) : []),
    ...funcs.map((f) => [`funcionario|${f.id}`, `@${f.slug}`])];
  const esc = seletor(escopos, m ? `${txt(ler(m, 'escopo'), 'global')}|${txt(ler(m, 'escopo_id'))}` : 'global|', { disabled: !!m });
  const cont = campoArea({ rows: '7', maxlength: '8000', required: true });
  cont.value = m ? txt(ler(m, 'conteudo')) : '';
  const form = h('form.n3b-form', { 'data-form': 'memoria' },
    rotulado('Título', tit),
    h('div.n3b-form-2', rotulado('Tipo', tipo), rotulado('Escopo', esc, m ? 'O escopo não muda na edição.' : '')),
    rotulado('Conteúdo', cont, 'Memória salva por ti já nasce verificada.'),
  );
  let chave = null;
  const dlg = abrirDialogo({
    titulo: m ? 'Editar memória' : 'Nova memória',
    classe: 'n3b-dlg',
    corpo: [form],
    rodape: [botao('Cancelar', {}, () => dlg.close()), botao(m ? 'Salvar' : 'Criar memória', { classe: 'primario', 'data-acao': 'salvar-memoria' }, () => form.requestSubmit ? form.requestSubmit() : form.dispatchEvent(new Event('submit')))],
  });
  form.addEventListener('submit', acaoIdem(null, async (k) => {
    const chaveIdem = chave || (chave = k);
    const titulo = tit.value.trim();
    const conteudo = cont.value.trim();
    if (!titulo || !conteudo) { avisar('Título e conteúdo são obrigatórios.', true); return false; }
    if (m) return mandar('PATCH', `/api/orq/memorias/${enc(ler(m, 'id'))}`, { titulo, conteudo, tipo: tipo.value }, chaveIdem);
    const [escopo, escopoId] = esc.value.split('|');
    return mandar('POST', '/api/orq/memorias', { titulo, conteudo, tipo: tipo.value, escopo, escopo_id: escopoId || '', confianca: 'verificada', quote_humano: '' }, chaveIdem);
  }, { ok: m ? 'Memória salva.' : 'Memória criada (verificada).', depois: () => { dlg.close(); return v.carregarMemorias(true); } }));
}

export { estado };
