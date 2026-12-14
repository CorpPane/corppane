// Leitor de Server-Sent Events por fetch + ReadableStream (W-13, W-21, C-21, C-30).
// Usa fetch (e não EventSource) para poder enviar Authorization: Bearer e
// Last-Event-ID sem pôr credencial na URL.

import { cabecalhosAuth } from './api.js';

/** Analisador incremental de text/event-stream (WHATWG HTML §9.2). */
export class AnalisadorSSE {
  constructor(aoEvento) {
    this.aoEvento = aoEvento;
    this.resto = '';
    this.dados = [];
    this.evento = '';
    this.id = null;
  }
  alimentar(pedaco) {
    this.resto += pedaco;
    let i;
    while ((i = this.resto.search(/\r\n|\r|\n/)) >= 0) {
      const linha = this.resto.slice(0, i);
      const tam = this.resto[i] === '\r' && this.resto[i + 1] === '\n' ? 2 : 1;
      // \r no fim do buffer pode ser metade de \r\n: espera o próximo pedaço
      if (this.resto[i] === '\r' && i + 1 === this.resto.length) break;
      this.resto = this.resto.slice(i + tam);
      this.linha(linha);
    }
  }
  linha(l) {
    if (l === '') {
      if (this.dados.length || this.evento) {
        this.aoEvento({ id: this.id, evento: this.evento || 'message', dados: this.dados.join('\n') });
      }
      this.dados = [];
      this.evento = '';
      return;
    }
    if (l.startsWith(':')) return; // comentário / sinal de vida
    const p = l.indexOf(':');
    const campo = p < 0 ? l : l.slice(0, p);
    let valor = p < 0 ? '' : l.slice(p + 1);
    if (valor.startsWith(' ')) valor = valor.slice(1);
    if (campo === 'data') this.dados.push(valor);
    else if (campo === 'event') this.evento = valor;
    else if (campo === 'id' && !valor.includes('\0')) this.id = valor;
  }
}

/**
 * Assinatura resiliente. `opcoes`:
 *   url, ultimoId() → número, aoEvento(nome, envelope), aoEstado(estado),
 *   ao401(), aoErroFatal(status)
 * Estados: 'conectando' | 'aberto' | 'reconectando' | 'parado'.
 */
export class Fluxo {
  constructor(opcoes) {
    this.o = opcoes;
    this.espera = 1000;
    this.parado = false;
    this.ctl = null;
    this.timer = null;
    this.tentativas = 0;
  }
  iniciar() {
    this.parado = false;
    this.conectar();
    return this;
  }
  parar() {
    this.parado = true;
    clearTimeout(this.timer);
    if (this.ctl) this.ctl.abort();
    this.o.aoEstado && this.o.aoEstado('parado');
  }
  agendar(imediato) {
    if (this.parado) return;
    clearTimeout(this.timer);
    const atraso = imediato ? 0 : this.espera;
    if (!imediato) this.espera = Math.min(this.espera * 2, 30000);
    this.o.aoEstado && this.o.aoEstado('reconectando', atraso);
    this.timer = setTimeout(() => this.conectar(), atraso);
  }
  async conectar() {
    if (this.parado) return;
    this.tentativas++;
    const ctl = new AbortController();
    this.ctl = ctl;
    const cab = cabecalhosAuth({ Accept: 'text/event-stream' });
    const ultimo = this.o.ultimoId();
    if (typeof ultimo === 'string' && ultimo) cab['Last-Event-ID'] = ultimo;
    else if (typeof ultimo === 'number' && ultimo > 0) cab['Last-Event-ID'] = `g1:${ultimo}`;
    let imediato = false;
    try {
      const resp = await fetch(this.o.url, { headers: cab, credentials: 'same-origin', cache: 'no-store', signal: ctl.signal });
      if (resp.status === 401) {
        this.parado = true;
        this.o.ao401 && this.o.ao401();
        return;
      }
      if (resp.status === 403 || resp.status === 404 || resp.status === 409) {
        this.parado = true;
        this.o.aoErroFatal && this.o.aoErroFatal(resp.status);
        return;
      }
      if (!resp.ok || !resp.body) throw new Error(`http ${resp.status}`);
      this.o.aoEstado && this.o.aoEstado('aberto');
      this.espera = 1000; // conexão boa: volta ao começo do backoff
      const leitor = resp.body.getReader();
      const dec = new TextDecoder();
      const an = new AnalisadorSSE((ev) => {
        if (ev.evento === 'reconectar') {
          imediato = true; // contrapressão (S-42) ou ressincronização (CM-29)
          let info = null;
          try { info = ev.dados ? JSON.parse(ev.dados) : null; } catch { info = null; }
          this.o.aoReconectar && this.o.aoReconectar(info);
          ctl.abort();
          return;
        }
        let env = null;
        try {
          env = ev.dados ? JSON.parse(ev.dados) : null;
        } catch {
          env = null;
        }
        if (env && typeof env === 'object') this.o.aoEvento(ev.evento, env, ev.id);
      });
      for (;;) {
        const { done, value } = await leitor.read();
        if (done) break;
        an.alimentar(dec.decode(value, { stream: true }));
      }
    } catch (e) {
      // queda de rede ou abort por reconectar
    }
    if (this.ctl === ctl) this.ctl = null;
    if (!this.parado) this.agendar(imediato);
  }
}
