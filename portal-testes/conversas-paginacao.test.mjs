// Testes unitários: paginação de /conversas (VistaConversas + n3a-lembrete + carregar mais).
// Rodar: node --test portal-testes/conversas-paginacao.test.mjs

import test, { describe } from 'node:test';
import assert from 'node:assert/strict';
import { instalarDomFalso } from './dom-falso.mjs';

const desfazerDom = instalarDomFalso();
const domMod = await import(new URL('../crates/servico/web/ativos/js/dom.js', import.meta.url));
const estMod = await import(new URL('../crates/servico/web/ativos/js/estado.js', import.meta.url));
const visMod = await import(new URL('../crates/servico/web/ativos/js/lazy/vista-conversas.js', import.meta.url));
const lembMod = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-lembrete.js', import.meta.url));
lembMod.ligarCasca();
test.after(() => desfazerDom());

function criarSessoes(qtd) {
  estMod.limparEstado();
  estMod.estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
  estMod.estado.sessoesSituacao = 'ok';
  const base = Date.UTC(2026, 11, 27, 15, 0, 0);
  for (let i = 1; i <= qtd; i++) {
    const id = `s-${String(i).padStart(3, '0')}`;
    estMod.estado.sessoes.set(id, {
      sessao: id,
      titulo: `Conversa ${i}`,
      estado: i % 5 === 0 ? 'fechada' : 'dormindo',
      agente: i % 2 === 0 ? 'claude' : 'codex',
      no: 'no-1',
      pasta: '/srv/trabalho',
      ultima_atividade: new Date(base - i * 60_000).toISOString(),
    });
  }
}

describe('Paginação de VistaConversas (/conversas)', () => {
  test('renderiza no máximo POR_PAGINA_CONVERSAS (24) cartões por página, navega entre páginas, reseta no filtro e aciona Carregar mais antigas', () => {
    criarSessoes(60);
    estMod.estado.sessoesCursor = 'cursor-p2';
    let pediuMais = 0;

    const raiz = domMod.h('section');
    document.body.append(raiz);
    const vc = new visMod.VistaConversas(raiz, {
      aoRecarregar: () => {},
      aoNova: () => {},
    });
    vc.aoCarregarMais = () => { pediuMais += 1; };
    vc.render();

    // Página 1: apenas 24 cartões no DOM (não 60)
    assert.equal(vc.lista.childNodes.length, lembMod.POR_PAGINA_CONVERSAS);
    const pag = raiz.querySelector('[data-paginacao="conversas"]');
    assert.ok(pag && !pag.hidden);
    assert.match(pag.textContent, /Mostrando 1–24 de 60\+ · Página 1 de 3/);
    assert.equal(Boolean(pag.querySelector('[data-acao="conv-pag-anterior"]').disabled), true);
    assert.equal(Boolean(pag.querySelector('[data-acao="conv-pag-proxima"]').disabled), false);
    assert.equal(pag.querySelector('[data-acao="conv-carregar-mais"]'), null);

    // Avança para página 2 (itens 25..48)
    pag.querySelector('[data-acao="conv-pag-proxima"]').dispatch('click');
    assert.equal(vc.pagina, 2);
    assert.equal(vc.lista.childNodes.length, 24);
    assert.match(pag.textContent, /Mostrando 25–48 de 60\+ · Página 2 de 3/);

    // Avança para página 3 (itens 49..60 -> 12 cartões) + botão Carregar mais antigas
    pag.querySelector('[data-acao="conv-pag-proxima"]').dispatch('click');
    assert.equal(vc.pagina, 3);
    assert.equal(vc.lista.childNodes.length, 12);
    assert.match(pag.textContent, /Mostrando 49–60 de 60\+ · Página 3 de 3/);
    const btMais = pag.querySelector('[data-acao="conv-carregar-mais"]');
    assert.ok(btMais, 'botão Carregar mais antigas aparece na última página quando há cursor');
    btMais.dispatch('click');
    assert.equal(pediuMais, 1);

    // Trocar filtro reseta para página 1
    vc.definirSubvista('concluidas');
    assert.equal(vc.pagina, 1);
    assert.equal(vc.lista.childNodes.length, 12);

    // Busca reseta para página 1 e esconde paginação quando cabe numa página e sem cursor
    estMod.estado.sessoesCursor = null;
    vc.definirSubvista('todas');
    vc.irPagina(2);
    assert.equal(vc.pagina, 2);
    vc.definirBusca('conversa 5');
    assert.equal(vc.pagina, 1);

    raiz.remove();
    estMod.limparEstado();
  });

  test('arquivos e imagens em dúvidas resolvem para área de trabalho mesmo quando d.area é slug de time (ex. nerd-ofertas/ads-meta)', async () => {
    estMod.limparEstado();
    estMod.estado.areas = [{ id: 'trabalho', nome: 'Trabalho', caminho: '/srv/ratoeira/areas/trabalho' }];
    estMod.estado.areaAtiva = 'trabalho';
    const porti = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-porti.js', import.meta.url));
    const el = domMod.h('div');
    porti.renderizarTextoDuvida(
      el,
      'As 4 artes: conteudo/anuncios/capacete-asx-20261227/folha.jpg\n\nTexto: operacao/hp-cobasi-aviso-20261227/aviso.md.',
      { areaAtiva: 'nerd-ofertas/ads-meta' },
    );
    const chips = [...el.querySelectorAll('.n3a-arq-chip')];
    assert.equal(chips.length, 2);
    assert.equal(chips[0].getAttribute('data-area'), 'trabalho');
    assert.equal(chips[0].getAttribute('data-caminho'), 'conteudo/anuncios/capacete-asx-20261227/folha.jpg');
    assert.equal(chips[1].getAttribute('data-area'), 'trabalho');
    assert.equal(chips[1].getAttribute('data-caminho'), 'operacao/hp-cobasi-aviso-20261227/aviso.md');
    const img = el.querySelector('.n3a-img-arq');
    assert.ok(img, 'prévia de imagem deve ser renderizada com URL da área trabalho');
    assert.match(img.getAttribute('src'), /\/api\/v1\/areas\/trabalho\/arquivos\/conteudo/);
    estMod.limparEstado();
  });
});
