// Testes unitários do palco 3D interativo da Mesa do Chefe (projeção, caminhada/fala/saída,
// hit-test de clique em agente/microfone, câmera orbital e pausa limpa ao destruir).

import test from 'node:test';
import assert from 'node:assert/strict';

import { instalarDomFalso } from './dom-falso.mjs';
import { medirModulosLazy, auditar } from './medir.mjs';

instalarDomFalso();

const { projetarPonto, criarPalcoMesa3D, PRESETS_CAMERA } = await import(
  '../crates/servico/web/ativos/js/lazy/mesa-chefe-3d.js'
);
const { aparencia, inferirPapelAvatar } = await import(
  '../crates/servico/web/ativos/js/avatar.js'
);

function criarCtxFalso() {
  const ops = [];
  const noop = () => {};
  return {
    ops,
    createLinearGradient: () => ({ addColorStop: noop }),
    fillRect: (...a) => ops.push(['fillRect', ...a]),
    beginPath: noop,
    moveTo: noop,
    lineTo: noop,
    quadraticCurveTo: noop,
    closePath: noop,
    fill: () => ops.push(['fill']),
    stroke: () => ops.push(['stroke']),
    arc: noop,
    ellipse: noop,
    save: noop,
    restore: noop,
    measureText: (t) => ({ width: String(t || '').length * 7 }),
    fillText: (t) => ops.push(['text', t]),
  };
}

test('projetarPonto projeta pontos à frente da câmera e descarta pontos atrás do plano próximo', () => {
  const cam = { yaw: 0, pitch: 0.4, dist: 7.4, alvo: [0, 0.9, -0.35] };
  const p = projetarPonto(0, 1, 0, cam, 920, 430);
  assert.ok(p && Number.isFinite(p.sx) && Number.isFinite(p.sy) && p.depth > 0);
  const atras = projetarPonto(0, 1, 20, cam, 920, 430);
  assert.equal(atras, null);
});

test('PalcoMesa3D anima fila, fala, clique em agente/microfone, câmera orbital e limpeza GPU', () => {
  const selecionados = [];
  let clicouAtivo = 0;
  let clicouMic = 0;

  const ctx = criarCtxFalso();
  const palco = criarPalcoMesa3D({
    doc: globalThis.document,
    g: { matchMedia: () => ({ matches: false }) },
    ctx,
    aoSelecionarItem: (k) => selecionados.push(k),
    aoClicarAtivo: () => { clicouAtivo += 1; },
    aoClicarMic: () => { clicouMic += 1; },
  });

  const itens = [
    { chave: 'duvida:1', slug: 'chefe', nome: 'Chefe', tipo: 'duvida', titulo: 'Aprovar subida', corpo: 'Posso subir agora?' },
    { chave: 'duvida:2', slug: 'dev-infra', nome: 'Infra', tipo: 'duvida', titulo: 'Ajustar disco', corpo: 'Liberar 10 GB?' },
  ];

  palco.atualizarEstado({ itens, chaveAtual: 'duvida:1', fase: 'falando' });
  // Avança vários passos para o agente chegar à mesa
  for (let i = 0; i < 40; i++) palco.renderizarQuadro(0.05);

  const ator1 = palco.atores.get('duvida:1');
  const ator2 = palco.atores.get('duvida:2');
  assert.ok(ator1 && ator2, 'dois agentes presentes na cena 3D');
  assert.equal(ator1.andando, false, 'agente ativo chegou à frente da mesa');
  assert.ok(Math.abs(ator1.x) < 0.05 && Math.abs(ator1.z - (-0.45)) < 0.05);
  assert.ok(ator2.z < ator1.z, 'segundo agente aguarda atrás na fila do corredor');
  assert.ok(ctx.ops.some((op) => op[0] === 'text' && String(op[1]).includes('CHEFE')), 'placa CHEFE desenhada');

  // Clique no segundo agente (na fila) dispara seleção
  const hb2 = palco.hitboxes.find((h) => h.chave === 'duvida:2');
  assert.ok(hb2, 'hitbox gerada para agente da fila');
  const okCli2 = palco.processarClique((hb2.x0 + hb2.x1) * 0.5, (hb2.y0 + hb2.y1) * 0.5);
  assert.equal(okCli2, true);
  assert.deepEqual(selecionados, ['duvida:2']);

  // Clique no agente ativo dispara aoClicarAtivo
  const hb1 = palco.hitboxes.find((h) => h.chave === 'duvida:1');
  assert.ok(hb1);
  palco.processarClique((hb1.x0 + hb1.x1) * 0.5, (hb1.y0 + hb1.y1) * 0.5);
  assert.equal(clicouAtivo, 1);

  // Clique no microfone 3D dispara aoClicarMic
  assert.ok(palco.micHitbox);
  palco.processarClique(palco.micHitbox.cx, palco.micHitbox.cy);
  assert.equal(clicouMic, 1);

  // Presets de câmera e zoom
  palco.definirPreset('topo');
  assert.equal(palco.camera.pitchAlvo, PRESETS_CAMERA.topo.pitch);
  const distAntes = palco.camera.distAlvo;
  palco.ajustarZoom(-1);
  assert.ok(palco.camera.distAlvo < distAntes);

  // Remoção do primeiro agente aciona caminhada de saída (saindo = true)
  palco.atualizarEstado({ itens: [itens[1]], chaveAtual: 'duvida:2', fase: 'escutando', micNivel: 0.7 });
  assert.equal(palco.atores.get('duvida:1').saindo, true, 'agente atendido caminha até a saída');

  // Destruição limpa libera GPU (width/height = 0)
  const cv = palco.canvas;
  palco.destruir();
  assert.equal(cv.width, 0);
  assert.equal(cv.height, 0);
  assert.equal(palco.atores.size, 0);
});

test('PalcoMesa3D posiciona até 8 agentes à frente da parede, exibe @slug do funcionário e badge +N na fila', () => {
  const ctx = criarCtxFalso();
  const palco = criarPalcoMesa3D({
    doc: globalThis.document,
    g: { matchMedia: () => ({ matches: false }) },
    ctx,
  });

  const slugs = ['dev-infra', 'front-ui', 'pesquisador', 'chefe', 'rev-codigo', 'ads-meta', 'suporte-nota', 'hp-catalogo', 'release', 'fiscal-subidas'];
  const itens = slugs.map((sl, i) => ({
    chave: `duvida:${i + 1}`,
    slug: sl,
    funcionarioSlug: sl,
    etiqueta: `@${sl}`,
    nome: sl,
    tipo: 'duvida',
    titulo: `Tarefa ${i + 1}`,
    corpo: `Detalhes ${i + 1}`,
  }));

  palco.atualizarEstado({ itens, chaveAtual: 'duvida:1', fase: 'falando' });
  for (let i = 0; i < 60; i++) palco.renderizarQuadro(0.05);

  assert.equal(palco.atores.size, 8, 'exibe no máximo 8 agentes simultâneos no corredor');
  for (const ator of palco.atores.values()) {
    assert.ok(ator.z > -8.0, `agente ${ator.item.etiqueta} dentro da sala à frente da parede (z=${ator.z})`);
  }
  const textos = ctx.ops.filter((op) => op[0] === 'text').map((op) => String(op[1]));
  assert.ok(textos.some((t) => t.includes('@dev-infra')), 'exibe @dev-infra no balão ativo');
  assert.ok(textos.some((t) => t.includes('@front-ui')), 'exibe @front-ui na fila');
  assert.ok(textos.some((t) => t.includes('+2 na fila')), 'exibe contador de excedentes no portal');

  // Atualização de slug (ex.: fallback -> funcionário real) atualiza a aparência do ator
  const apAntes = palco.atores.get('duvida:2').ap.semente;
  const atualizados = itens.map((it) => (it.chave === 'duvida:2' ? { ...it, slug: 'chefe', etiqueta: '@chefe' } : it));
  palco.atualizarEstado({ itens: atualizados, chaveAtual: 'duvida:1', fase: 'falando' });
  assert.notEqual(palco.atores.get('duvida:2').ap.semente, apAntes);
  assert.equal(palco.atores.get('duvida:2').ap.acessorio, 'coroa');

  palco.destruir();
});

test('aparencia e PalcoMesa3D mapeiam slugs compostos e cargos ao papel visual correspondente', () => {
  const casos = [
    ['dev-infra', 'infra', 'laranja', 'viseira'],
    ['front-ui', 'frontend', 'magenta', 'boina'],
    ['pesquisador', 'pesquisa', 'ciano', 'antena'],
    ['rev-codigo', 'revisor', 'ardosia', 'oculos'],
    ['fiscal-subidas', 'revisor', 'ardosia', 'oculos'],
    ['ads-meta', 'midia', 'coral', 'estrela'],
    ['suporte-cliente', 'suporte', 'menta', 'headset'],
    ['catalogo-produtos', 'curador', 'lavanda', 'cartola'],
    ['release', 'release', 'ouro', 'raio'],
    ['dev-backend', 'dev', 'esmeralda', 'bone'],
    ['chefe', 'coordenador', 'ouro', 'coroa'],
  ];
  for (const [slug, papelEsp, palEsp, acEsp] of casos) {
    assert.equal(inferirPapelAvatar(slug), papelEsp, `${slug} -> papel ${papelEsp}`);
    const ap = aparencia(slug);
    assert.equal(ap.paleta, palEsp, `${slug} -> paleta ${palEsp}`);
    assert.equal(ap.acessorio, acEsp, `${slug} -> acessório ${acEsp}`);
  }
  // Fallback por cargo quando o slug é neutro (ex.: nome próprio)
  const apPorCargo = aparencia('joao', 'Especialista de Suporte e Atendimento');
  assert.equal(apPorCargo.paleta, 'menta');
  assert.equal(apPorCargo.acessorio, 'headset');

  // Palco 3D renderiza todos os papéis com props e acessórios sem erro
  const ctx = criarCtxFalso();
  const palco = criarPalcoMesa3D({
    doc: globalThis.document,
    g: { matchMedia: () => ({ matches: false }) },
    ctx,
  });
  const itens = casos.slice(0, 8).map(([slug], i) => ({
    chave: `papel:${i}`,
    slug,
    etiqueta: `@${slug}`,
    nome: slug,
    cargo: '',
    tipo: 'duvida',
    titulo: `Teste ${slug}`,
    corpo: `Teste ${slug}`,
  }));
  palco.atualizarEstado({ itens, chaveAtual: 'papel:0', fase: 'falando' });
  palco.renderizarQuadro(0.05);
  assert.equal(palco.atores.get('papel:0').papel, 'infra');
  assert.equal(palco.atores.get('papel:1').papel, 'frontend');
  assert.equal(palco.atores.get('papel:2').papel, 'pesquisa');
  assert.equal(palco.atores.get('papel:3').papel, 'revisor');
  palco.destruir();
});

test('mesa-chefe-3d.js respeita orçamento lazy <= 60 KiB gzip e auditoria estática TW-16', () => {
  const lazy = medirModulosLazy();
  const mod = lazy.arquivos.find((a) => a.arquivo === 'ativos/js/lazy/mesa-chefe-3d.js');
  assert.ok(mod, 'mesa-chefe-3d.js registrado em ativos/js/lazy/');
  assert.ok(mod.dentro, `mesa-chefe-3d.js dentro do teto 60 KiB (atual: ${mod.gzipKiB.toFixed(2)} KiB)`);
  const aud = auditar();
  const v3d = aud.violacoes.filter((v) => v.arquivo.includes('mesa-chefe'));
  assert.deepEqual(v3d, [], `zero violações TW-16 em mesa-chefe*: ${JSON.stringify(v3d)}`);
});
