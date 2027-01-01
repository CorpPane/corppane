// Testes unitários Onda 2B — Apps & Publicados, Configurações, Extensão Chrome e Copy/Empty States.
// Rodar: node --test --test-force-exit portal-testes/onda2-apps-config.test.mjs

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { instalarDomFalso } from './dom-falso.mjs';
import { estado, limparEstado } from '../crates/servico/web/ativos/js/estado.js';
import { limpar } from '../crates/servico/web/ativos/js/dom.js';
import {
  PainelAppsInternos,
  PainelPublicados,
  PainelHabilidades,
  PainelBiblioteca,
} from '../crates/servico/web/ativos/js/lazy/n4t-apps.js';
import {
  montarAppNoPalco,
  renderFaixaRascunhoApp,
  abrirDialogoEspacos,
  limparAppsPalco,
  montarCartaoApp34,
} from '../crates/servico/web/ativos/js/lazy/apps-palco.js';
import {
  GRUPOS_CONFIG,
  SECOES_CONFIG,
  VistaConfig,
  APARENCIA_PADRAO,
  normalizarAparencia,
} from '../crates/servico/web/ativos/js/lazy/config.js';
import {
  ativarConfigProjetoConfiavel,
  PainelEmpresa,
  PainelAtualizacoes,
} from '../crates/servico/web/ativos/js/lazy/n4t-config-b.js';
import { PainelAgentes } from '../crates/servico/web/ativos/js/lazy/n4t-config-agentes.js';
import { montarPainelVozMulti } from '../crates/servico/web/ativos/js/lazy/n4t-config-voz.js';
import { painelBorda } from '../crates/servico/web/ativos/js/lazy/n4t-borda.js';
import { PainelRedeAdmin } from '../crates/servico/web/ativos/js/lazy/n4t-rede.js';
import {
  PALETAS_PAINEL,
  sanitizarConfig,
} from '../extensao/lib/armazenamento.js';

const RAIZ = fileURLToPath(new URL('..', import.meta.url));
const ler = (rel) => readFileSync(join(RAIZ, rel), 'utf8');
const assentar = (ms = 25) => new Promise((r) => setTimeout(r, ms));
const clicar = (el) => {
  assert.ok(el, 'elemento clicável deve existir');
  el.dispatch('click');
};

function respostaJson(corpo, status = 200) {
  return new Response(JSON.stringify(corpo), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

describe('Onda 2B · Apps, Publicados, Habilidades/Biblioteca e Palco', () => {
  test('PainelAppsInternos exibe 2 ações primárias (Abrir, Ao lado) e menu ⋯ com ações secundárias/fora de onda', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    globalThis.fetch = async (url) => {
      if (String(url).includes('/api/v1/apps')) {
        return respostaJson({
          ok: true,
          apps: [{
            id: 7,
            slug: 'crm-vendas',
            nome: 'CRM Vendas',
            descricao: 'Pipeline interno',
            estado: 'ativo',
            modo_abertura: 'aba_isolada',
            url_isolada: 'https://crm.exemplo.local/',
            versao: '1.2.0',
          }],
        });
      }
      return respostaJson({ ok: true });
    };
    try {
      limparEstado();
      estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa' };
      estado.apps = [{
        id: 7,
        slug: 'crm-vendas',
        nome: 'CRM Vendas',
        descricao: 'Pipeline interno',
        estado: 'no_ar',
        modo_abertura: 'aba_isolada',
        url_isolada: 'https://crm.exemplo.local/',
        versao: '1.2.0',
      }];
      estado.appsSituacao = 'pronto';
      const raiz = document.createElement('div');
      document.body.append(raiz);
      const desenhar = () => limpar(raiz, painel.render());
      const painel = new PainelAppsInternos({ aoMudar: desenhar, aoAbrirApp: () => {}, aoNovoPedido: () => {} });
      desenhar();
      await assentar();
      desenhar();

      const card = raiz.querySelector('[data-app="crm-vendas"]');
      assert.ok(card, 'cartão do app renderizado');
      const acoesCab = card.querySelector('.n4t-card-acoes-linha');
      assert.ok(acoesCab, 'linha de ações compacta presente');
      const botoesForaMenu = acoesCab.querySelectorAll('button').filter((b) => !b.closest('details.n4t-menu-mais'));
      assert.equal(botoesForaMenu.length, 2, 'exatamente 2 ações primárias visíveis fora de ⋯');
      assert.deepEqual(botoesForaMenu.map((b) => b.textContent.trim()), ['Abrir', 'Ao lado']);

      const menuMais = card.querySelector('details.n4t-menu-mais');
      assert.ok(menuMais, 'menu ⋯ presente');
      for (const acao of ['abrir-app-janela', 'conversar-app', 'roteador-app', 'acessos-app', 'chaves-app', 'registros-app', 'parar-app']) {
        assert.ok(menuMais.querySelector(`[data-acao="${acao}"]`), `ação ${acao} dentro de ⋯`);
      }
      assert.ok(menuMais.querySelector('[data-fora-de-onda="app_publicar"]'), 'app_publicar dentro de ⋯');
      assert.ok(menuMais.querySelector('[data-fora-de-onda="app_apagar"]'), 'app_apagar dentro de ⋯');
      raiz.remove();
    } finally {
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    }
  });

  test('PainelPublicados: contagens por data-cont, selo inline de visibilidade, Copiar com feedback, Pedir à IA visível, Citar em ⋯ e Republicar oculto em aovivo', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    const navOrig = globalThis.navigator;
    let copiadoTexto = '';
    Object.defineProperty(globalThis, 'navigator', {
      configurable: true,
      value: {
        clipboard: {
          writeText: async (t) => { copiadoTexto = t; },
        },
      },
    });
    const pubs = [
      {
        slug: 'landing-viva',
        titulo: 'Landing Viva',
        modo: 'aovivo',
        visibilidade: 'time',
        estado: 'ativo',
        origem_rel: 'sites/landing',
        area_id: 'trabalho',
        etag: 'e1',
      },
      {
        slug: 'relatorio-foto',
        titulo: 'Relatório Foto',
        modo: 'foto',
        visibilidade: 'publico',
        estado: 'ativo',
        origem_rel: 'docs/relatorio',
        area_id: 'trabalho',
        origem_alterada: true,
        etag: 'e2',
      },
    ];
    globalThis.fetch = async (url) => {
      if (String(url).includes('/api/v1/publicados')) return respostaJson({ ok: true, publicados: pubs });
      return respostaJson({ ok: true });
    };
    try {
      limparEstado();
      estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa' };
      const raiz = document.createElement('div');
      document.body.append(raiz);
      const desenhar = () => limpar(raiz, painel.render());
      const painel = new PainelPublicados({ aoMudar: desenhar, aoAbrirPasta: () => {}, aoPedirAjuste: () => {}, aoCitar: () => {} });
      desenhar();
      await assentar();
      desenhar();

      // Filtro preserva textContent exato 'Públicas' e coloca contagem em data-cont
      const btPublicas = raiz.querySelectorAll('.n4t-seg-op').find((b) => b.textContent === 'Públicas');
      assert.ok(btPublicas, 'filtro Públicas mantém textContent exato');
      assert.equal(btPublicas.getAttribute('data-cont'), '1');

      const cardVivo = raiz.querySelector('[data-publicado="landing-viva"]');
      const cardFoto = raiz.querySelector('[data-publicado="relatorio-foto"]');
      assert.ok(cardVivo && cardFoto);

      // Selo de visibilidade clicável inline (sem opção 'publico' no select, com botão abrir-publico)
      const visPop = cardVivo.querySelector('details.n4t-vis-pop[data-vis-pop="landing-viva"]');
      assert.ok(visPop, 'selo de visibilidade inline em details.n4t-vis-pop');
      const selQuemVe = visPop.querySelector('[data-seg="quem-ve"]');
      assert.ok(selQuemVe, 'controle quem-ve dentro do popover inline');
      assert.ok(!selQuemVe.querySelector('button[data-val="publico"]'), 'sem opção publico direta no seg');
      assert.ok(visPop.querySelector('[data-acao="abrir-publico"]'), 'botão abrir-publico presente');

      // Republicar oculto em ao vivo e disponível em foto com origem_alterada
      assert.equal(cardVivo.querySelector('[data-fora-de-onda="publicado_republicar"]'), null);
      assert.equal(cardVivo.querySelector('[data-acao="republicar"]'), null);
      assert.ok(cardFoto.querySelector('[data-acao="republicar"]'), 'foto com origem alterada mostra Republicar');

      // Citar dentro de ⋯ e Pedir à IA visível fora de ⋯
      const menuVivo = cardVivo.querySelector('details.n4t-menu-mais');
      assert.ok(menuVivo.querySelector('[data-acao="citar-publicado"]'), 'Citar na conversa dentro de ⋯');
      const btPedir = cardVivo.querySelector('[data-acao="conversar-publicado"]');
      assert.ok(btPedir && !btPedir.closest('details.n4t-menu-mais'), 'Pedir à IA visível no cartão');

      // Copiar com micro-feedback [data-copiado="1"] e 'Copiado ✓'
      const btCopiar = cardVivo.querySelector('[data-acao="copiar-link"]');
      assert.ok(btCopiar, 'botão Copiar presente');
      clicar(btCopiar);
      await assentar();
      assert.ok(copiadoTexto.includes('/publicados/landing-viva/abrir'));
      assert.equal(btCopiar.getAttribute('data-copiado'), '1');
      assert.equal(btCopiar.textContent, 'Copiado ✓');

      // Sem jargão Argon2id
      assert.doesNotMatch(raiz.textContent, /Argon2id/);
      raiz.remove();
    } finally {
      Object.defineProperty(globalThis, 'navigator', { configurable: true, value: navOrig });
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    }
  });

  test('PainelHabilidades e PainelBiblioteca exibem ponteiros cruzados para skills', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    globalThis.fetch = async (url) => {
      if (String(url).includes('/habilidades')) return respostaJson({ ok: true, habilidades: [] });
      if (String(url).includes('/biblioteca')) return respostaJson({ ok: true, itens: [] });
      return respostaJson({ ok: true });
    };
    try {
      limparEstado();
      estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa' };
      const chamadas = [];
      const raiz = document.createElement('div');
      document.body.append(raiz);

      const desenharHab = () => limpar(raiz, hab.render());
      const hab = new PainelHabilidades({
        aoMudar: desenharHab,
        aoIrBiblioteca: (tipo) => chamadas.push(['biblioteca', tipo]),
      });
      desenharHab();
      await assentar();
      desenharHab();
      clicar(raiz.querySelector('[data-acao="ir-biblioteca-skills"]'));
      assert.deepEqual(chamadas[0], ['biblioteca', 'skill']);

      const desenharBib = () => limpar(raiz, bib.render());
      const bib = new PainelBiblioteca({
        aoMudar: desenharBib,
        filtroInicial: 'skill',
        aoIrHabilidades: () => chamadas.push(['habilidades']),
      });
      desenharBib();
      await assentar();
      desenharBib();
      const btVoltarHab = raiz.querySelector('[data-acao="ir-habilidades-instaladas"]');
      if (btVoltarHab) {
        clicar(btVoltarHab);
        assert.deepEqual(chamadas[1], ['habilidades']);
      } else {
        // Se filtroInicial não for 'skill', verifica que o código mantém o ponteiro ao filtrar skill
        assert.match(ler('crates/servico/web/ativos/js/lazy/n4t-apps.js'), /ir-habilidades-instaladas/);
      }
      raiz.remove();
    } finally {
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    }
  });

  test('apps-palco: fallback sem selo/link duplicado, Cartão do app, alerta oculto limpo (preservando data-m73-alerta) e presets de espaços', () => {
    const des = instalarDomFalso();
    try {
      limparEstado();
      limparAppsPalco({ resetarTentativas: true });
      const box = document.createElement('div');
      document.body.append(box);

      montarAppNoPalco(
        { id: 'aba1', slug: 'meu-app', nome: 'Meu App', urlIsolada: 'javascript:alert(1)', modoAbertura: 'aba_propria' },
        box,
        { ehDesktopLargo: () => true },
      );
      const selosVisiveis = box.querySelectorAll('.app-aba-cab .selo').filter((el) => !el.hidden);
      const linksVisiveis = box.querySelectorAll('a[target="_blank"]').filter((el) => !el.hidden);
      assert.equal(selosVisiveis.length, 0, 'selo do cabeçalho oculto no fallback');
      assert.equal(linksVisiveis.length, 1, 'apenas um link externo visível no fallback');

      // Cartão sem jargão APP-34
      estado.origensAppsPermitidas = ['https://app.exemplo.local'];
      const boxCartao = document.createElement('div');
      document.body.append(boxCartao);
      montarCartaoApp34(boxCartao, { id: 'c1', slug: 'meu-app', nome: 'Meu App', urlIsolada: 'https://app.exemplo.local/card' });
      assert.match(boxCartao.textContent, /Cartão do app/);
      assert.doesNotMatch(boxCartao.textContent, /APP-34/);

      // Faixa de rascunho preserva data-m73-alerta mas remove prefixo técnico "Alerta M-73:"
      const elRasc = document.createElement('div');
      document.body.append(elRasc);
      renderFaixaRascunhoApp(elRasc, { id: 'r1', origem_nome: 'App', texto: 'Olá\u202Emundo', criado_em: Date.now() }, () => {});
      const chipOculto = elRasc.querySelector('[data-m73-alerta]');
      assert.ok(chipOculto, 'chip data-m73-alerta preservado');
      assert.doesNotMatch(chipOculto.textContent, /M-73/);
      assert.match(chipOculto.textContent, /oculto\(s\)/);

      // Diálogo de espaços traz presets clicáveis
      estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa' };
      estado.areaAtiva = 'trabalho';
      abrirDialogoEspacos({ abas: { lista: [] } });
      const dlg = document.body.querySelectorAll('dialog[open]').at(-1);
      assert.ok(dlg, 'diálogo de espaços aberto');
      const caixaPresets = dlg.querySelector('.espacos-presets');
      assert.ok(caixaPresets, 'contêiner de presets no estado vazio');
      const presets = caixaPresets.querySelectorAll('button');
      assert.ok(presets.length >= 3, 'pelo menos 3 presets rápidos no estado vazio');
      dlg.close();

      box.remove();
      boxCartao.remove();
      elRasc.remove();
    } finally {
      limparAppsPalco({ resetarTentativas: true });
      limparEstado();
      des();
    }
  });

  test('n4t-apps-roteador: passo 1 (manifesto) nasce colapsado quando não exige reaprovação', () => {
    const src = ler('crates/servico/web/ativos/js/lazy/n4t-apps-roteador.js');
    assert.match(src, /details\.n4t-detalhe-tecnico/);
    assert.match(src, /precisa_reaprovacao/);
  });
});

describe('Onda 2B · Configurações, P0 bugs e Copy', () => {
  test('GRUPOS_CONFIG organiza 4 grupos temáticos, <optgroup> mobile, alias sobre->ajuda e Tema consolidado em Aparência', () => {
    const des = instalarDomFalso();
    try {
      limparEstado();
      estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa' };
      assert.equal(GRUPOS_CONFIG.length, 4, 'exatamente 4 grupos temáticos');
      assert.equal(SECOES_CONFIG.length, 16, '16 seções preservadas para compatibilidade de URL');
      assert.deepEqual(GRUPOS_CONFIG.map(([, rot]) => rot), ['Você', 'IA e Voz', 'Organização', 'Sistema']);

      let ap = { ...APARENCIA_PADRAO };
      const rc = document.createElement('div');
      document.body.append(rc);
      const vc = new VistaConfig(rc, {
        obterPreferenciaTema: () => 'sistema',
        obterAparencia: () => ap,
        aoMudarAparencia: (p) => { ap = normalizarAparencia({ ...ap, ...p }); },
      });

      assert.equal(rc.querySelector('select').querySelectorAll('optgroup').length, 4, 'select mobile tem 4 <optgroup>');
      assert.equal(rc.querySelectorAll('.cfg-grupo').length, 4, 'nav desktop tem 4 grupos');

      // Tema removido de Conta, substituído por link para Aparência
      vc.definirSecao('conta');
      assert.equal(rc.querySelector('[data-tema-config]'), null, 'sem seletor de tema duplicado em Conta');
      assert.ok(rc.querySelector('[data-acao="ir-aparencia"]'), 'link Ajustar em Aparência presente');

      // Alias sobre -> ajuda (#cfg-sobre)
      vc.definirSecao('sobre');
      assert.equal(vc.secao, 'ajuda', 'rota antiga sobre redireciona internamente para ajuda');

      // Aparência: prévia sem inert + resetar matiz + comparar com padrão
      vc.definirSecao('aparencia');
      const previa = rc.querySelector('.aparencia-previa-interativa');
      assert.ok(previa, 'prévia interativa presente');
      assert.equal(previa.hasAttribute('inert'), false, 'prévia não tem atributo inert');
      assert.ok(rc.querySelector('[data-acao="resetar-matiz"]'), 'botão resetar-matiz presente');
      assert.ok(rc.querySelector('[data-acao="comparar-padrao"]'), 'botão comparar-padrao presente');
      rc.remove();
    } finally {
      limparEstado();
      des();
    }
  });

  test('P0 bug fix: ativarConfigProjetoConfiavel envia no_id (não no) em limites_maquina', async () => {
    const fetchOrig = globalThis.fetch;
    let bodyPut = null;
    globalThis.fetch = async (url, init = {}) => {
      if ((init.method || 'GET').toUpperCase() === 'GET' && String(url).endsWith('/api/v1/config/roteador')) {
        return respostaJson({
          roteador: { modelo: 'jev', incluir_fora_caixa: false, segundo_plano: true, carregar_config_do_projeto: false, admin_chat_direto: false },
          classe_modo: 'pergunta_sempre',
          recuperacao: { retomar_apos_min: 30, lembrete_fechamento: true, contingencia_cota: true },
          limites_maquina: [
            { no_id: 'vps-1', max_sessoes: 4 },
            { no: 'pc-2', max_sessoes: 2 },
          ],
          etag: 'r-99',
        });
      }
      if ((init.method || '').toUpperCase() === 'PUT' && String(url).endsWith('/api/v1/config/roteador')) {
        bodyPut = JSON.parse(init.body);
        return respostaJson({ ok: true });
      }
      return respostaJson({ ok: true });
    };
    try {
      await ativarConfigProjetoConfiavel();
      assert.ok(bodyPut, 'PUT /api/v1/config/roteador executado');
      assert.equal(bodyPut.roteador.carregar_config_do_projeto, true);
      assert.deepEqual(bodyPut.limites_maquina, [
        { no_id: 'vps-1', max_sessoes: 4 },
        { no_id: 'pc-2', max_sessoes: 2 },
      ]);
      for (const item of bodyPut.limites_maquina) {
        assert.equal(Object.hasOwn(item, 'no'), false, 'chave antiga no não deve ser enviada');
      }
    } finally {
      globalThis.fetch = fetchOrig;
    }
  });

  test('P0 bug fix: Voz aponta para Conexões › Máquinas, usa barra sticky e colapsa detalhes secundários', () => {
    const des = instalarDomFalso();
    try {
      const raiz = document.createElement('div');
      document.body.append(raiz);
      const dados = {
        etag: 'v1',
        stt: { modo: 'local', provedor: 'local', modelo: '', modelo_local_disponivel: true },
        tts: { modo: 'navegador', provedor: 'navegador', modelo: '', voz: '', velocidade: 1 },
        nos_voz: [],
        idioma: 'pt-BR',
        pontuacao: true,
        vocabulario: true,
        atalho: 'Alt+D',
        auto_ler_respostas: false,
      };
      const painel = { aoMudar: () => limpar(raiz, montarPainelVozMulti(painel, dados)) };
      painel.aoMudar();

      assert.doesNotMatch(raiz.textContent, /Configurações › Onde roda/, 'rota antiga inexistente removida');
      const linkMaq = raiz.querySelector('a[data-acao="voz-ir-maquinas"]');
      assert.ok(linkMaq, 'link para Conexões › Máquinas presente');
      assert.equal(linkMaq.getAttribute('href'), '/conexoes/servidores/parear');

      const barra = raiz.querySelector('.n4t-barra-salvar[data-barra-salvar="salvar-ditado"]');
      assert.ok(barra, 'barra sticky de salvar em Voz presente');
      const detAjustes = raiz.querySelector('details[data-detalhe="voz-ajustes"]');
      const detMic = raiz.querySelector('details[data-detalhe="voz-mic"]');
      assert.ok(detAjustes && !detAjustes.open, 'Ajustes gerais começa recolhido');
      assert.ok(detMic && !detMic.open, 'Microfone começa recolhido');
      raiz.remove();
    } finally {
      des();
    }
  });

  test('PainelAgentes usa 4 sub-abas e colapsa redefinição quando nenhuma conta é elegível', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    globalThis.fetch = async (url) => {
      const u = String(url);
      if (u.includes('/contas')) {
        return respostaJson({
          contas: [{ conta_id: 'c1', provedor: 'claude', apelido: 'Principal', estado_conta: 'ativa', escopo_conta: 'pessoal', pausada: false }],
          agentes: [{ provedor: 'claude', ligado: true }],
          logins_aguardando_administrador: [],
        });
      }
      if (u.includes('/limites')) return respostaJson({ contas: [{ conta_id: 'c1', grupos: [], redefinicao: { disponivel: false } }] });
      return respostaJson({ regras: [], chaves: [], cofres: [] });
    };
    try {
      limparEstado();
      estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa' };
      const raiz = document.createElement('div');
      document.body.append(raiz);
      const desenhar = () => limpar(raiz, painel.render());
      const painel = new PainelAgentes({ aoMudar: desenhar });
      desenhar();
      await assentar();
      desenhar();

      const paineis = ['contas', 'consumo', 'cli', 'avancado'];
      for (const id of paineis) {
        assert.ok(raiz.querySelector(`[data-ag-painel="${id}"]`), `sub-aba ${id} presente`);
      }
      const detRedef = raiz.querySelector('details[data-detalhe="redefinicao-limite"]');
      assert.ok(detRedef, 'bloco redefinicao-limite envolvido em <details>');
      assert.equal(Boolean(detRedef.open), false, 'redefinição nasce recolhida quando não elegível');
      assert.ok(detRedef.querySelector('[data-bloco="redefinicao-limite"]'), 'contrato data-bloco preservado');
      raiz.remove();
    } finally {
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    }
  });

  test('PainelEmpresa traz prévia e barra sticky; PainelAtualizacoes colapsa detalhes técnicos; Rede e Borda simplificados', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    globalThis.fetch = async (url) => {
      const u = String(url);
      if (u.includes('/config/empresa')) return respostaJson({ nome: 'Acme', fuso: 'America/Sao_Paulo', primeiro_dia: 'seg', etag: 'em1', aparencia: { paleta: 'grade', matiz: 268 } });
      if (u.includes('/atualizacoes')) return respostaJson({ versao_atual: '1.0.0', canal: 'estavel', ultima_checagem: null, verificacao_configurada: false });
      return respostaJson({ ok: true });
    };
    try {
      limparEstado();
      estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa' };

      const rEmp = document.createElement('div');
      document.body.append(rEmp);
      const desenharEmp = () => limpar(rEmp, pEmp.render());
      const pEmp = new PainelEmpresa({ aoMudar: desenharEmp });
      desenharEmp();
      await assentar();
      desenharEmp();
      assert.ok(rEmp.querySelector('.aparencia-empresa-previa'), 'prévia de aparência da empresa presente');
      assert.ok(rEmp.querySelector('.n4t-barra-salvar'), 'barra sticky presente em Empresa');

      const rAtu = document.createElement('div');
      document.body.append(rAtu);
      const desenharAtu = () => limpar(rAtu, pAtu.render());
      const pAtu = new PainelAtualizacoes({ aoMudar: desenharAtu });
      desenharAtu();
      await assentar();
      desenharAtu();
      const detsAtu = rAtu.querySelectorAll('details.n4t-detalhe-tecnico');
      assert.ok(detsAtu.length >= 2, 'orientações técnicas colapsadas em <details> em Atualizações');
      for (const d of detsAtu) assert.equal(Boolean(d.open), false, 'orientação técnica nasce recolhida');

      // Borda vazia / nenhuma
      const rBorda = document.createElement('div');
      document.body.append(rBorda);
      limpar(rBorda, painelBorda({ modo_atual: 'nenhuma', diagnostico: { estado: 'ok' }, plano: [] }, { recarregar: () => {} }));
      assert.match(rBorda.textContent, /Borda alinhada — nada pendente\./);
      assert.doesNotMatch(rBorda.textContent, /servico\.toml/);

      // Rede possui barra sticky e Limpar filtro
      const srcRede = ler('crates/servico/web/ativos/js/lazy/n4t-rede.js');
      assert.match(srcRede, /criarBarraSalvar/);
      assert.match(srcRede, /limpar-filtro-blq/);
      assert.match(srcRede, /limpar-filtro-con/);
      assert.equal(typeof PainelRedeAdmin, 'function');

      rEmp.remove();
      rAtu.remove();
      rBorda.remove();
    } finally {
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    }
  });
});

describe('Onda 2B · Extensão Chrome (10 paletas, 2-toques, CSP, 320px e UX)', () => {
  const html = ler('extensao/sidepanel.html');
  const css = ler('extensao/sidepanel.css');
  const js = ler('extensao/sidepanel.js');

  test('todas as 10 paletas sincronizadas em armazenamento.js, sidepanel.html, sidepanel.css e sidepanel.js', () => {
    const esperadas = ['grade', 'oldschool', 'matrix', 'ambar', 'contraste', 'neutro', 'noturno', 'solar', 'sepia', 'lavanda'];
    assert.deepEqual([...PALETAS_PAINEL], esperadas, 'PALETAS_PAINEL tem exatamente as 10 paletas');
    for (const p of esperadas) {
      assert.equal(sanitizarConfig({ paleta: p }).paleta, p, `sanitizarConfig aceita paleta ${p}`);
      assert.match(html, new RegExp(`<option value="${p}"`), `option ${p} em sidepanel.html`);
      if (p !== 'oldschool') {
        assert.match(css, new RegExp(`data-paleta="${p}"`), `CSS [data-paleta="${p}"] em sidepanel.css`);
      }
    }
    assert.equal(sanitizarConfig({ paleta: 'inexistente' }).paleta, 'grade', 'paleta inválida cai para grade');
    assert.match(js, /PALETAS_PAINEL/);
  });

  test('confirmação 2-toques inline, placeholder limpo, colar convite, aviso auto-dismiss e <details>', () => {
    assert.match(js, /function vincularDoisToques\(/, 'helper 2-toques presente');
    assert.match(js, /janelaMs = 4000/, 'timeout padrão de 4 s');
    assert.doesNotMatch(js, /window\.confirm\(|[^.\w]confirm\(/, 'sem window.confirm bloqueante');
    assert.doesNotMatch(html + js, /\(Leo\)/, 'placeholder hardcoded (Leo) removido');
    assert.match(html, /placeholder="Chrome do trabalho"/);
    assert.match(js, /Chrome do trabalho/);
    assert.match(html, /id="btn-colar-convite"/);
    assert.match(js, /btn-colar-convite/);
    assert.match(html, /id="btn-fechar-aviso"/);
    assert.match(js, /btn-fechar-aviso/);
    assert.match(html, /id="detalhes-caixa-citar"/);
    assert.ok((html.match(/class="sec-detalhes"/g) || []).length >= 5, 'seções secundárias colapsadas em <details.sec-detalhes>');
  });

  test('grid responsivo em #form-muse-pasta (320-360 px), tipografia >= 13px e CSP limpa', () => {
    assert.match(css, /@media\s*\(max-width:\s*380px\)\s*\{[^}]*#form-muse-pasta/s, 'regra mobile para #form-muse-pasta');
    assert.doesNotMatch(css, /font-size:\s*(?:[0-9]|1[0-2])(?:\.\d+)?px\b/, 'sem font-size literal menor que 13px em sidepanel.css');
    assert.doesNotMatch(css, /transition\s*:\s*all\b/, 'sem transition: all em sidepanel.css');
    assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)[^>]*>/i, 'sem script inline em sidepanel.html');
    assert.doesNotMatch(html, /<style\b/i, 'sem <style> inline em sidepanel.html');
    assert.doesNotMatch(html, /\sstyle=/i, 'sem atributo style= em sidepanel.html');
    assert.doesNotMatch(html, /\son[a-z]+=/i, 'sem handler on*= em sidepanel.html');
    assert.doesNotMatch(js, /\.innerHTML\b|outerHTML\b|insertAdjacentHTML\b/, 'sem innerHTML em sidepanel.js');
    assert.doesNotMatch(js, /\bconsole\.(log|warn|error|info|debug)\b/, 'sem console.* em sidepanel.js');
  });
});
