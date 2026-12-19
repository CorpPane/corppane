// #105084 · Mandar com a voz gravando: para, transcreve e manda o pedido na hora, sem a pessoa
// parar, ler o texto e clicar em Mandar de novo. Vale na Caixa e no compositor da Conversa.
// Rodar: node --test portal-testes/ditado-mandar.test.mjs

import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';

import { instalarDomFalso } from './dom-falso.mjs';
import { estado, limparEstado } from '../crates/servico/web/ativos/js/estado.js';
import { VistaCaixa } from '../crates/servico/web/ativos/js/caixa.js';
import { Conversa } from '../crates/servico/web/ativos/js/conversa.js';
import { envolverCaixa } from '../crates/servico/web/ativos/js/lazy/n3a-caixa.js';
import { criarDitado } from '../crates/servico/web/ativos/js/lazy/n3a-ditado.js';

const FALA = 'abrir o relatório de vendas de ontem';

// --- navegador mínimo: microfone, gravador e a rota de transcrição do próprio servidor ---
class GravadorFalso {
  static isTypeSupported(m) {
    return m === 'audio/webm';
  }
  constructor(_fluxo, opcoes = {}) {
    this.mimeType = opcoes.mimeType || 'audio/webm';
    this.state = 'inactive';
  }
  bloco() {
    if (this.ondataavailable) this.ondataavailable({ data: new Blob(['voz'], { type: this.mimeType }) });
  }
  start() {
    this.state = 'recording';
    setTimeout(() => this.state === 'recording' && this.bloco(), 1); // o bloco de 1 s que já chegou
  }
  stop() {
    if (this.state === 'inactive') return;
    this.state = 'inactive';
    // como no navegador: o último bloco e o "stop" chegam depois, fora da chamada
    setTimeout(() => {
      this.bloco();
      if (this.onstop) this.onstop();
    }, 5);
  }
}

const json = (obj, status = 200) => new Response(JSON.stringify(obj), { status, headers: { 'Content-Type': 'application/json' } });
const esperar = async (cond, ms = 2000) => {
  const fim = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > fim) throw new Error('condição não chegou a tempo');
    await new Promise((r) => setTimeout(r, 2));
  }
};

const mundo = {
  transcricoes: 0,
  segurar: null, // promessa que a transcrição espera antes de responder
  chamadas: [],
  rotas: () => null, // respostas extras por teste
};

let desfazer = () => {};
before(() => {
  const desDom = instalarDomFalso();
  const nav = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  const fetchOrig = globalThis.fetch;
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    writable: true,
    value: { mediaDevices: { getUserMedia: async () => ({ getTracks: () => [{ stop() {} }] }) } },
  });
  globalThis.MediaRecorder = GravadorFalso;
  globalThis.fetch = async (url, init = {}) => {
    const u = String(url);
    const metodo = (init.method || 'GET').toUpperCase();
    if (u === '/api/v1/ditado/transcrever') {
      mundo.transcricoes++;
      if (mundo.segurar) await mundo.segurar;
      return json({ ok: true, texto: FALA, duracao_ms: 2000, motor_usado: 'teste' });
    }
    let corpo = null;
    try {
      corpo = typeof init.body === 'string' ? JSON.parse(init.body) : null;
    } catch {
      corpo = null;
    }
    mundo.chamadas.push({ metodo, url: u, corpo });
    return mundo.rotas(u, metodo, corpo) || json({});
  };
  desfazer = () => {
    globalThis.fetch = fetchOrig;
    delete globalThis.MediaRecorder;
    if (nav) Object.defineProperty(globalThis, 'navigator', nav);
    else delete globalThis.navigator;
    desDom();
  };
});
after(() => desfazer());

function reiniciarMundo() {
  mundo.transcricoes = 0;
  mundo.segurar = null;
  mundo.chamadas = [];
  mundo.rotas = () => null;
}

/** Trava a próxima transcrição até `soltar()`. */
function segurarTranscricao() {
  let soltar;
  mundo.segurar = new Promise((r) => {
    soltar = r;
  });
  return () => {
    mundo.segurar = null;
    soltar();
  };
}

/** O textarea falso não tem dispatchEvent: inserirNoCursor() dispara `input` por ele. */
const comEventos = (campo) => {
  campo.dispatchEvent = (ev) => campo.dispatch(ev.type);
  return campo;
};

function montarDitado(extra = {}) {
  const campo = comEventos(document.createElement('textarea'));
  campo.value = '';
  const botao = document.createElement('button');
  const painel = document.createElement('div');
  document.body.append(campo, botao, painel);
  const ctl = criarDitado({ campo, botao, painel, recuperar: false, ...extra });
  return { ctl, campo, painel };
}

/** Começa a gravar e finge que já passou mais de meio segundo (o mínimo que não é descartado). */
async function gravar(ctl) {
  await ctl.alternar();
  assert.equal(ctl.estado, 'gravando');
  ctl.inicio -= 2000;
  await esperar(() => ctl.blocos.length > 0);
}

describe('Ditado · Mandar com a gravação ativa', () => {
  test('encerra, transcreve, insere e DEVOLVE o texto: o envio segue sem outro clique', async () => {
    reiniciarMundo();
    const { ctl, campo } = montarDitado();
    await gravar(ctl);
    assert.equal(ctl.pendente(), true);
    const t = await ctl.pararEInserir();
    assert.equal(t, FALA, 'antes voltava null e o envio parava com o texto no campo');
    assert.equal(campo.value, FALA);
    assert.equal(mundo.transcricoes, 1);
    assert.equal(ctl.estado, null, 'painel fecha');
    assert.equal(ctl.pendente(), false);
  });

  test('o painel diz que Mandar já envia e, depois do clique, que está transcrevendo para mandar', async () => {
    reiniciarMundo();
    const { ctl, painel } = montarDitado({ dicaEnvio: 'Mandar já envia o pedido.' });
    await gravar(ctl);
    assert.match(painel.textContent, /Gravando áudio… fale normalmente\. Mandar já envia o pedido\./);
    const soltar = segurarTranscricao();
    const p = ctl.pararEInserir();
    await esperar(() => ctl.estado === 'transcrevendo');
    assert.match(painel.textContent, /Transcrevendo para mandar…/);
    soltar();
    assert.equal(await p, FALA);
  });

  test('sem dicaEnvio o painel fica como antes (dúvidas e outros campos)', async () => {
    reiniciarMundo();
    const { ctl, painel } = montarDitado();
    await gravar(ctl);
    assert.match(painel.textContent, /Gravando áudio… fale normalmente\./);
    assert.doesNotMatch(painel.textContent, /Mandar já envia/);
    await ctl.descartar();
  });

  test('segundo clique em Mandar enquanto transcreve não manda de novo: um áudio, um pedido', async () => {
    reiniciarMundo();
    const { ctl, campo } = montarDitado();
    await gravar(ctl);
    const soltar = segurarTranscricao();
    const p1 = ctl.pararEInserir();
    await esperar(() => ctl.estado === 'transcrevendo');
    const p2 = ctl.pararEInserir();
    soltar();
    assert.equal(await p2, null, 'o segundo clique não leva o áudio');
    assert.equal(await p1, FALA);
    assert.equal(mundo.transcricoes, 1);
    assert.equal(campo.value, FALA, 'texto entra uma vez só');
  });

  test('Parar e logo Mandar: o Mandar espera a transcrição em curso e leva o texto', async () => {
    reiniciarMundo();
    const { ctl, campo } = montarDitado();
    await gravar(ctl);
    const soltar = segurarTranscricao();
    ctl.alternar(); // Parar: texto para revisar
    await esperar(() => ctl.estado === 'transcrevendo');
    assert.equal(ctl.ativo(), false);
    assert.equal(ctl.pendente(), true, 'ainda há áudio a caminho do campo');
    const p = ctl.pararEInserir();
    soltar();
    assert.equal(await p, FALA);
    assert.equal(mundo.transcricoes, 1);
    assert.equal(campo.value, FALA);
  });

  test('Parar clicado duas vezes seguidas transcreve uma vez e insere uma vez', async () => {
    reiniciarMundo();
    const { ctl, campo } = montarDitado();
    await gravar(ctl);
    await Promise.all([ctl.alternar(), ctl.alternar()]);
    assert.equal(mundo.transcricoes, 1);
    assert.equal(campo.value, FALA);
  });

  test('sem áudio a caminho, pararEInserir não faz nada e o envio segue com o que foi digitado', async () => {
    reiniciarMundo();
    const { ctl } = montarDitado();
    assert.equal(ctl.pendente(), false);
    assert.equal(await ctl.pararEInserir(), '');
    assert.equal(mundo.transcricoes, 0);
  });

  test('Parar sozinho continua sem enviar nada: o texto fica no campo para revisar', async () => {
    reiniciarMundo();
    const { ctl, campo } = montarDitado();
    await gravar(ctl);
    await ctl.alternar();
    assert.equal(campo.value, FALA);
    assert.equal(mundo.chamadas.length, 0, 'nenhuma rota além da transcrição');
  });
});

describe('Caixa · Mandar com a voz gravando', () => {
  test('campo vazio + gravando + Mandar: sai um POST /api/orq/itens com a fala, como "ditado", e o campo limpa', async () => {
    reiniciarMundo();
    limparEstado();
    estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa' };
    estado.areaAtiva = 'trabalho';
    estado.nos = [{
      no: 'no-leo', maquina: 'vps-leo', dono: 'leo', estado_conexao: 'conectado', autorizados: [],
      ultimo_estado: { agentes: [{ agente: 'claude', instalado: true }], perfis: [], politica: { valida: true, pastas_permitidas: ['/srv/trabalho'] } },
    }];
    mundo.rotas = (u) => {
      if (u === '/api/orq/equipe') return json({ funcionarios: [{ id: 10, slug: 'front-ui', nome: 'Frontend UI', ativo: true }] });
      if (u.startsWith('/api/orq/estado')) return json({ eu: { modelo: 'jev', esforco: 'low', entrega_servidor: true }, roteador: { ligado: true }, itens: [] });
      if (u === '/api/orq/itens') return json({ id: 77, estado: 'pendente', roteador_vivo: true }, 201);
      return null;
    };
    try {
      envolverCaixa();
      const raiz = document.createElement('div');
      document.body.append(raiz);
      const vc = new VistaCaixa(raiz, { aoRecarregar() {}, aoIrMaquinas() {}, aoParear() {}, aoVerConversas() {} });
      vc.render();
      await vc.n3aP;
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(vc.caixaOrq.emModoRoteado(), true);
      comEventos(vc.campoTexto);
      vc.campoTexto.value = '';

      vc.btDitar.dispatch('click');
      await esperar(() => vc.ditado && vc.ditado.estado === 'gravando');
      assert.match(vc.elDitado.textContent, /Mandar já envia o pedido\./);
      vc.ditado.inicio -= 2000;
      await esperar(() => vc.ditado.blocos.length > 0);

      await vc.mandar();

      const itens = mundo.chamadas.filter((c) => c.metodo === 'POST' && c.url === '/api/orq/itens');
      assert.equal(itens.length, 1, 'o pedido saiu no mesmo clique');
      assert.equal(itens[0].corpo.texto, FALA);
      assert.equal(itens[0].corpo.origem_entrada, 'ditado');
      assert.equal('auxiliado_por_ditado' in itens[0].corpo, false);
      assert.equal(mundo.transcricoes, 1);
      assert.equal(vc.campoTexto.value, '', 'campo limpo depois de mandar');
      assert.equal(vc.ditado.pendente(), false);
      raiz.remove();
    } finally {
      limparEstado();
    }
  });
});

describe('Conversa · Enviar com a voz gravando', () => {
  test('campo vazio + gravando + Enviar: a mensagem sai com a fala, como "ditado", e o campo limpa', async () => {
    reiniciarMundo();
    limparEstado();
    estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa' };
    mundo.rotas = (u, metodo) => (metodo === 'POST' && /\/mensagens$/.test(u) ? json({ resultado: { situacao: 'enviado' } }) : null);
    try {
      const raiz = document.createElement('div');
      document.body.append(raiz);
      const c = new Conversa('s-voz', raiz, {});
      await c.n3aFaz(() => {});
      comEventos(c.texto);
      c.texto.value = '';

      c.btDitar.dispatch('click');
      await esperar(() => c.n3aDitado && c.n3aDitado.estado === 'gravando');
      assert.match(c.elDitado.textContent, /Enviar já manda a mensagem\./);
      c.n3aDitado.inicio -= 2000;
      await esperar(() => c.n3aDitado.blocos.length > 0);

      await c.enviar();

      const msgs = mundo.chamadas.filter((x) => x.metodo === 'POST' && x.url === '/api/v1/sessoes/s-voz/mensagens');
      assert.equal(msgs.length, 1, 'antes o Enviar com o campo vazio não fazia nada');
      assert.equal(msgs[0].corpo.texto, FALA);
      assert.equal(msgs[0].corpo.origem_entrada, 'ditado');
      assert.equal(c.texto.value, '', 'campo limpo depois de enviar (antes a fala ficava no campo)');
      c.fechar();
      raiz.remove();
    } finally {
      limparEstado();
    }
  });

  test('texto digitado + voz gravando + Enviar: sai tudo numa mensagem só e o campo limpa', async () => {
    reiniciarMundo();
    limparEstado();
    estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa' };
    mundo.rotas = (u, metodo) => (metodo === 'POST' && /\/mensagens$/.test(u) ? json({ resultado: { situacao: 'enviado' } }) : null);
    try {
      const raiz = document.createElement('div');
      document.body.append(raiz);
      const c = new Conversa('s-voz-mista', raiz, {});
      await c.n3aFaz(() => {});
      comEventos(c.texto);
      c.texto.value = 'no painel novo:';

      c.btDitar.dispatch('click');
      await esperar(() => c.n3aDitado && c.n3aDitado.estado === 'gravando');
      c.n3aDitado.inicio -= 2000;
      await esperar(() => c.n3aDitado.blocos.length > 0);
      const soltar = segurarTranscricao();
      const envio = c.enviar();
      await esperar(() => c.n3aDitado.estado === 'transcrevendo');
      const repetido = c.enviar(); // segundo toque em Enviar enquanto transcreve
      soltar();
      await Promise.all([envio, repetido]);

      const msgs = mundo.chamadas.filter((x) => x.metodo === 'POST' && x.url === '/api/v1/sessoes/s-voz-mista/mensagens');
      assert.equal(msgs.length, 1, 'um áudio, uma mensagem');
      assert.equal(msgs[0].corpo.texto, `no painel novo: ${FALA}`);
      assert.equal(msgs[0].corpo.origem_entrada, 'ditado');
      assert.equal(mundo.transcricoes, 1);
      assert.equal(c.texto.value, '', 'antes a mensagem saía e o texto ficava no campo');
      c.fechar();
      raiz.remove();
    } finally {
      limparEstado();
    }
  });

  test('Enviar com o campo vazio e sem voz segue sem mandar nada', async () => {
    reiniciarMundo();
    limparEstado();
    try {
      const raiz = document.createElement('div');
      document.body.append(raiz);
      const c = new Conversa('s-vazia', raiz, {});
      await c.n3aFaz(() => {});
      c.texto.value = '   ';
      await c.enviar();
      assert.equal(mundo.chamadas.filter((x) => x.metodo === 'POST').length, 0);
      c.fechar();
      raiz.remove();
    } finally {
      limparEstado();
    }
  });
});
